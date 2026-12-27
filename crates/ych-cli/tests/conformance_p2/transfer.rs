use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ych_client::{CallError, Client, ClientConfig};
use ych_proto::ErrorCode;
use ych_proto::xfer::{BEGIN_UNTRUSTED, COMMIT_UNTRUSTED, PUT_CHUNK};

use super::p2_harness::*;

fn client_for(config_path: &Path, budget_s: u64) -> Res<Client> {
    let cfg = ClientConfig::load(config_path)?;
    Ok(Client::new(&cfg, "t", tokio::time::Instant::now() + Duration::from_secs(budget_s))?)
}

fn make_pattern(size: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; size];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed.wrapping_add((i as u8).wrapping_mul(31)).wrapping_add((i >> 8) as u8).wrapping_add((i >> 16) as u8);
    }
    out
}

fn expected_xfer(identity: &str, abs_path: &str, size: u64, sha256: &str) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(identity.as_bytes());
    h.update([0u8]);
    h.update(abs_path.as_bytes());
    h.update([0u8]);
    h.update(size.to_string().as_bytes());
    h.update([0u8]);
    h.update(sha256.as_bytes());
    let d = h.finalize();
    format!("x{}", d[..16].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// The spool named by the transfer metadata, checked to be where the spec puts
/// it: `.ych-<xfer>.part` in the target directory (§16.1), or on Windows in a
/// private `.ych-spool-*` directory under the state root (§12.3 "Files"; the
/// harness keeps target and state root on one volume).
fn spool_of(h: &Harness, xfer: &str) -> Res<PathBuf> {
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.state_dir().join(format!("xfer/{xfer}.json")))?)?;
    let spool = PathBuf::from(meta["spool_path"].as_str().ok_or("missing spool_path")?);
    assert!(spool.is_file(), "spool must exist: {spool:?}");
    let in_target_dir = h.work(&format!(".ych-{xfer}.part"));
    if cfg!(windows) {
        assert!(!in_target_dir.exists(), "no spool in the target directory on Windows");
        let dir = spool.parent().ok_or("spool parent")?;
        let name = dir.file_name().and_then(|n| n.to_str()).ok_or("spool dir name")?;
        assert!(name.starts_with(".ych-spool-"), "spool directory name: {name}");
        let root = dir.parent().ok_or("spool dir parent")?;
        assert_eq!(std::fs::canonicalize(root)?, std::fs::canonicalize(h.state_dir())?);
    } else {
        assert_eq!(std::fs::canonicalize(&spool)?, std::fs::canonicalize(&in_target_dir)?);
    }
    Ok(spool)
}

/// Names of `.ych-*` entries (spools, staging directories) left in `dir`.
fn ych_leftovers(dir: &Path) -> Res<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with(".ych-") {
            names.push(name);
        }
    }
    Ok(names)
}

fn client_fingerprint(h: &Harness) -> Res<String> {
    let out = std::process::Command::new(YCH).args(["fp"]).arg(h.dir.path().join("client/client.cert.pem")).output()?;
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProxyDir {
    ClientToServer,
    ServerToClient,
}

/// Remaining quota and whether the gate has stalled. Protected by the
/// gate's mutex, which also orders the last reservation against
/// forwarding a peer FIN (`forward_fin`).
struct GateState {
    remaining: u64,
    stalled: bool,
}

/// Shared byte gate for one direction of a `ThrottleProxy::gated` proxy.
/// Across all connections the gate reserves at most `k` bytes in its
/// direction, then stays closed forever (there is no release). Reserved
/// quota is never returned: bytes whose write fails are simply lost, so
/// the counters may end up below `k` after a write failure, but the gate
/// still stays closed and never forwards anything more in this direction.
struct Gate {
    dir: Option<ProxyDir>,
    state: Mutex<GateState>,
}

impl Gate {
    fn unlimited() -> Self {
        Gate { dir: None, state: Mutex::new(GateState { remaining: 0, stalled: false }) }
    }

    fn gated(dir: ProxyDir, k: u64) -> Self {
        Gate { dir: Some(dir), state: Mutex::new(GateState { remaining: k, stalled: k == 0 }) }
    }

    fn limits(&self, dir: ProxyDir) -> bool {
        self.dir == Some(dir)
    }

    /// Reserve up to `want` bytes from the shared budget under the gate
    /// mutex. Quota is never returned. The gate counts as stalled as soon
    /// as cumulative reservations reach `k` (or from the start if
    /// `k == 0`).
    fn take(&self, want: usize) -> usize {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.remaining == 0 {
            return 0;
        }
        let take = (want as u64).min(state.remaining);
        state.remaining -= take;
        if state.remaining == 0 {
            state.stalled = true;
        }
        take as usize
    }

    /// True when no quota is left (either already forwarded or reserved
    /// by a write in progress); the gate never reopens.
    fn budget_empty(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).remaining == 0
    }

    /// Forward a peer FIN (write-side shutdown) only if quota still
    /// remains. Holding the gate mutex across the check and the shutdown
    /// orders the last reservation against this FIN: whichever acquires
    /// the lock first wins, and once reservations reach `k` no FIN is
    /// forwarded.
    fn forward_fin(&self, dst: &TcpStream) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.remaining > 0 {
            let _ = dst.shutdown(std::net::Shutdown::Write);
            true
        } else {
            false
        }
    }

    fn stalled(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).stalled
    }
}

struct CopyOpts {
    throttled: Arc<AtomicBool>,
    drop_once_after: Option<Arc<AtomicU64>>,
    counter: Arc<AtomicU64>,
    dir: ProxyDir,
    bytes_per_sec: u64,
    gate: Arc<Gate>,
    stop: Arc<AtomicBool>,
}

struct ThrottleProxy {
    port: u16,
    drop_once_after: Arc<AtomicU64>,
    bytes_c2s: Arc<AtomicU64>,
    bytes_s2c: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    gate: Arc<Gate>,
    listener: Option<JoinHandle<()>>,
    conn_threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    conns: Arc<Mutex<Vec<TcpStream>>>,
}

impl ThrottleProxy {
    /// Raw TCP forwarder to `backend_port` (TLS passes through unmodified).
    /// When `throttled` is true, caps throughput to `bytes_per_sec` in both
    /// directions so budget tests deterministically hit exit 75 on any CPU.
    /// `bytes_per_sec = 0` means unlimited.
    fn start(backend_port: u16, bytes_per_sec: u64) -> Res<Self> {
        Self::spawn(backend_port, bytes_per_sec, true, Gate::unlimited())
    }

    /// Raw TCP forwarder with a byte gate on one direction. Across all
    /// connections, at most `k` bytes are reserved and forwarded in `dir`
    /// (exactly `k` when writes succeed; less after a write failure, since
    /// reserved quota is never returned and counters count actual writes).
    /// Once cumulative reservations reach `k` that direction stops
    /// forwarding without closing the connections (not even forwarding a
    /// peer FIN); the other direction is unlimited. There is no release.
    fn gated(backend_port: u16, dir: ProxyDir, k: u64) -> Res<Self> {
        Self::spawn(backend_port, 0, false, Gate::gated(dir, k))
    }

    fn spawn(backend_port: u16, bytes_per_sec: u64, throttled_init: bool, gate: Gate) -> Res<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let throttled = Arc::new(AtomicBool::new(throttled_init));
        let drop_once_after = Arc::new(AtomicU64::new(0));
        let bytes_c2s = Arc::new(AtomicU64::new(0));
        let bytes_s2c = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let gate = Arc::new(gate);
        let conn_threads = Arc::new(Mutex::new(Vec::new()));
        let conns = Arc::new(Mutex::new(Vec::new()));
        let listener_handle = {
            let throttled = Arc::clone(&throttled);
            let drop_once_after = Arc::clone(&drop_once_after);
            let bytes_c2s = Arc::clone(&bytes_c2s);
            let bytes_s2c = Arc::clone(&bytes_s2c);
            let stop = Arc::clone(&stop);
            let gate = Arc::clone(&gate);
            let conn_threads = Arc::clone(&conn_threads);
            let conns = Arc::clone(&conns);
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let Ok((client, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    };
                    if stop.load(Ordering::SeqCst) {
                        let _ = client.shutdown(std::net::Shutdown::Both);
                        continue;
                    }
                    let Ok(server) = TcpStream::connect(("127.0.0.1", backend_port)) else {
                        let _ = client.shutdown(std::net::Shutdown::Both);
                        continue;
                    };
                    let _ = client.set_nonblocking(false);
                    let _ = server.set_nonblocking(false);
                    // A short read timeout lets each copy thread notice the
                    // proxy's stop flag and exit promptly on drop. Writes
                    // get a long one: on Windows a timed-out send may have
                    // sent part of the data without saying how much, so a
                    // short timeout with a retry garbles the TLS stream.
                    // Drop ends a blocked write by shutting the socket down.
                    for socket in [&client, &server] {
                        let _ = socket.set_read_timeout(Some(Duration::from_millis(100)));
                        let _ = socket.set_write_timeout(Some(Duration::from_secs(10)));
                    }
                    let (Ok(c_r), Ok(s_w), Ok(reg_c), Ok(reg_s)) =
                        (client.try_clone(), server.try_clone(), client.try_clone(), server.try_clone())
                    else {
                        continue;
                    };
                    {
                        let mut reg = conns.lock().unwrap_or_else(|e| e.into_inner());
                        reg.push(reg_c);
                        reg.push(reg_s);
                    }
                    let h1 = {
                        let opts = CopyOpts {
                            throttled: Arc::clone(&throttled),
                            drop_once_after: Some(Arc::clone(&drop_once_after)),
                            counter: Arc::clone(&bytes_c2s),
                            dir: ProxyDir::ClientToServer,
                            bytes_per_sec,
                            gate: Arc::clone(&gate),
                            stop: Arc::clone(&stop),
                        };
                        std::thread::spawn(move || copy_paced(c_r, s_w, opts))
                    };
                    let h2 = {
                        let opts = CopyOpts {
                            throttled: Arc::clone(&throttled),
                            drop_once_after: None,
                            counter: Arc::clone(&bytes_s2c),
                            dir: ProxyDir::ServerToClient,
                            bytes_per_sec,
                            gate: Arc::clone(&gate),
                            stop: Arc::clone(&stop),
                        };
                        std::thread::spawn(move || copy_paced(server, client, opts))
                    };
                    let mut guard = conn_threads.lock().unwrap_or_else(|e| e.into_inner());
                    guard.push(h1);
                    guard.push(h2);
                }
            })
        };
        Ok(ThrottleProxy {
            port,
            drop_once_after,
            bytes_c2s,
            bytes_s2c,
            stop,
            gate,
            listener: Some(listener_handle),
            conn_threads,
            conns,
        })
    }

    /// Whether the byte gate has forwarded its whole budget.
    fn stalled(&self) -> bool {
        self.gate.stalled()
    }
}

impl Drop for ThrottleProxy {
    fn drop(&mut self) {
        // Stop accepting first; joining the listener thread closes the
        // listening socket, so connections still queued on it are
        // rejected by the kernel.
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.listener.take() {
            let _ = handle.join();
        }
        // Shut down both directions of every connection so blocked reads
        // and writes end; unforwarded data is discarded.
        {
            let conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            for conn in conns.iter() {
                let _ = conn.shutdown(std::net::Shutdown::Both);
            }
        }
        // Wait for every per-connection thread before returning, so no
        // connection of this proxy forwards another byte after drop.
        let handles: Vec<_> = self.conn_threads.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect();
        for handle in handles {
            let _ = handle.join();
        }
        self.conns.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

fn is_socket_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
}

fn is_retryable_io(e: &std::io::Error) -> bool {
    is_socket_timeout(e) || e.kind() == std::io::ErrorKind::Interrupted
}

fn copy_paced(mut src: TcpStream, mut dst: TcpStream, opts: CopyOpts) {
    let CopyOpts { throttled, drop_once_after, counter, dir, bytes_per_sec, gate, stop } = opts;
    let mut buf = vec![0u8; 32 * 1024];
    let mut window_start = Instant::now();
    let mut window_bytes = 0u64;
    let gated = gate.limits(dir);
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        if gated && gate.budget_empty() {
            // Gate exhausted: keep the connection open, forward nothing
            // more in this direction (not even a peer FIN), and wait only
            // for the proxy to be dropped. The gate never reopens.
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            return;
        }
        let n = match src.read(&mut buf) {
            Ok(0) => {
                if gated {
                    // The restricted direction forwards a peer FIN only
                    // through forward_fin, which checks the quota under
                    // the same mutex as reservations. If the gate stalled
                    // first, keep the connection open, forward nothing
                    // more, and wait only for the proxy to be dropped.
                    if !gate.forward_fin(&dst) {
                        while !stop.load(Ordering::SeqCst) {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    return;
                }
                break;
            }
            Ok(n) => n,
            Err(ref e) if is_retryable_io(e) => continue,
            Err(_) => break,
        };
        let to_forward = if gated { gate.take(n) } else { n };
        if gated && to_forward == 0 {
            // Either the gate was already exhausted or a concurrent
            // connection took the last quota after our read. The bytes
            // just read have no quota and are discarded; nothing more is
            // forwarded in this direction, including a peer FIN.
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            return;
        }
        let chunk = &buf[..to_forward];
        let mut written = 0usize;
        while written < chunk.len() {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            match dst.write(&chunk[written..]) {
                Ok(0) => break,
                Ok(w) => written += w,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(ref e) if is_socket_timeout(e) => {
                    // The stream cannot be continued (see `spawn`): cut it.
                    let _ = src.shutdown(std::net::Shutdown::Both);
                    let _ = dst.shutdown(std::net::Shutdown::Both);
                    return;
                }
                Err(_) => break,
            }
        }
        // Reserved quota is never returned: bytes not actually written
        // are lost, and the counters only count real writes.
        if written > 0 {
            let total = counter.fetch_add(written as u64, Ordering::Relaxed) + written as u64;
            if let Some(ref d) = drop_once_after {
                let limit = d.load(Ordering::Relaxed);
                if limit > 0 && total >= limit && d.swap(0, Ordering::SeqCst) > 0 {
                    let _ = src.shutdown(std::net::Shutdown::Both);
                    let _ = dst.shutdown(std::net::Shutdown::Both);
                    return;
                }
            }
            if throttled.load(Ordering::Relaxed) && bytes_per_sec > 0 {
                window_bytes += written as u64;
                let expected = Duration::from_secs_f64(window_bytes as f64 / bytes_per_sec as f64);
                let elapsed = window_start.elapsed();
                if expected > elapsed {
                    std::thread::sleep(expected - elapsed);
                }
                if window_start.elapsed() > Duration::from_secs(1) {
                    window_start = Instant::now();
                    window_bytes = 0;
                }
            }
        }
        if written < to_forward {
            return;
        }
        if gated && gate.stalled() {
            // Cumulative reservations reached K: the restricted direction
            // forwards nothing further (not even FIN); wait for stop.
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            return;
        }
    }
    // Only the unrestricted direction forwards FIN here; the restricted
    // direction handles EOF through Gate::forward_fin.
    if !gated && !stop.load(Ordering::SeqCst) {
        let _ = dst.shutdown(std::net::Shutdown::Write);
    }
}

fn wait_for<T>(mut check: impl FnMut() -> Option<T>, what: &str) -> Res<T> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(value) = check() {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn write_proxy_config(h: &Harness, proxy_port: u16, budget_s: u64) -> Res<std::path::PathBuf> {
    let orig = std::fs::read_to_string(h.client_config())?;
    let patched = orig
        .replace(&format!("127.0.0.1:{}", h.port), &format!("127.0.0.1:{proxy_port}"))
        .replace("budget_s = 30", &format!("budget_s = {budget_s}"));
    let cfg = h.dir.path().join("client/proxy.toml");
    std::fs::write(&cfg, patched)?;
    Ok(cfg)
}

/// The way lets only 1.5 MiB through per run (the CLI has the rest of its
/// budget to notice): every run must still complete a chunk of 1 MiB, so that
/// repeating the command gets the file across. v0.4.4 sent 4 at once and
/// stayed at 0.
fn slow_way_makes_progress(op: &str, dir: ProxyDir) -> R {
    let h = Harness::start()?;
    let data = make_pattern(4 * 1024 * 1024, 0x5a);
    let (here, there) = (h.dir.path().join("client/slow.bin"), h.work("slow.bin"));
    std::fs::write(if op == "put" { &here } else { &there }, &data)?;
    let (here, there) = (here.to_string_lossy().into_owned(), format!("t:{}", there.to_string_lossy()));
    let (from, to) = if op == "put" { (&here, &there) } else { (&there, &here) };
    for run in 1..=2 {
        let proxy = ThrottleProxy::gated(h.port, dir, 1536 * 1024)?;
        let cfg = write_proxy_config(&h, proxy.port, 8)?.to_string_lossy().into_owned();
        let out = h.ych(&["--config", &cfg, op, from, to], None)?;
        let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(75), "run {run}: {stdout} {stderr}");
        assert!(stdout.contains(&format!("{op} {run}/4 chunks")), "run {run}: {stdout} {stderr}");
    }
    Ok(())
}

#[test]
fn put_makes_progress_on_a_slow_way() -> R {
    slow_way_makes_progress("put", ProxyDir::ClientToServer)
}

#[test]
fn get_makes_progress_on_a_slow_way() -> R {
    slow_way_makes_progress("get", ProxyDir::ServerToClient)
}

/// put.begin twice gives the same xfer and `have`; begin on a target that
/// already has the content gives `done: true` (spec §16.1, §14.5, §5.8).
#[test]
fn put_begin_deterministic_xfer() -> R {
    let h = Harness::start()?;
    let rt = tokio::runtime::Runtime::new()?;
    let client = client_for(&h.client_config(), 30)?;
    let data = make_pattern(2 * PUT_CHUNK as usize + 512 * 1024, 0x17);
    let digest = sha256_hex(&data);
    let target = h.work("det.bin");
    let target_str = target.to_string_lossy().into_owned();

    // First put.begin creates spool and returns deterministic xfer ID.
    let r1 = h.call(
        "put.begin",
        &serde_json::json!({
            "path": target_str, "size": data.len(), "sha256": digest
        }),
    )?;
    assert!(err_code(&r1).is_none(), "{r1}");
    let xfer = r1["xfer"].as_str().ok_or("missing xfer")?.to_owned();
    let path = r1["path"].as_str().ok_or("missing path")?.to_owned();
    let identity = format!("key:{}", client_fingerprint(&h)?);
    assert_eq!(xfer, expected_xfer(&identity, &path, data.len() as u64, &digest));
    assert_eq!(r1["chunk"], PUT_CHUNK);
    assert_eq!(r1["chunks"], 3);
    assert_eq!(r1["have"], serde_json::json!([]));
    assert_eq!(r1["done"], false);
    assert_eq!(r1["untrusted"], serde_json::json!(BEGIN_UNTRUSTED));
    let spool = spool_of(&h, &xfer)?;
    assert!(h.state_dir().join(format!("xfer/{xfer}.json")).exists());
    assert!(!target.exists(), "target must not exist before commit");

    // Strict query validation on put.chunk (spec §5.8).
    let err = rt
        .block_on(client.put_chunk_query(&format!("xfer={xfer}&index=0&extra=1"), vec![0u8; 4]))
        .err()
        .ok_or("expected unknown_field error")?;
    match err {
        CallError::Api { status, body } => {
            assert_eq!(status, 400);
            assert_eq!(body.error.code, ErrorCode::UnknownField);
            assert_eq!(body.error.detail.as_ref().and_then(|d| d["field"].as_str()), Some("extra"));
        }
        other => return Err(format!("expected 400 unknown_field, got {other}").into()),
    }
    for bad_q in [
        format!("xfer={xfer}"),
        format!("xfer={xfer}&index=0&index=0"),
        format!("xfer={xfer}&index=+0"),
        format!("xfer={xfer}&index=abc"),
        String::new(),
    ] {
        let err = rt.block_on(client.put_chunk_query(&bad_q, vec![0u8; 4])).err().ok_or("expected bad_request")?;
        assert!(
            matches!(err, CallError::Api { status: 400, ref body } if body.error.code == ErrorCode::BadRequest),
            "query {bad_q:?}: {err}"
        );
    }
    // Wrong chunk body length and out-of-range index are 400 bad_request.
    let bad_len = rt.block_on(client.put_chunk(&xfer, 0, vec![0u8; 10])).err().ok_or("expected bad_request")?;
    assert!(matches!(bad_len, CallError::Api { status: 400, ref body } if body.error.code == ErrorCode::BadRequest));
    let bad_idx = rt.block_on(client.put_chunk(&xfer, 3, vec![0u8; 10])).err().ok_or("expected bad_request")?;
    assert!(matches!(bad_idx, CallError::Api { status: 400, ref body } if body.error.code == ErrorCode::BadRequest));

    // Upload chunks 0 and 2 out of order; put.begin again returns same xfer and merged `have`.
    let c0 = rt.block_on(client.put_chunk(&xfer, 0, data[..PUT_CHUNK as usize].to_vec()))?;
    assert_eq!((c0.xfer.as_str(), c0.index, c0.received), (xfer.as_str(), 0, 1));
    let c2 = rt.block_on(client.put_chunk(&xfer, 2, data[2 * PUT_CHUNK as usize..].to_vec()))?;
    assert_eq!((c2.xfer.as_str(), c2.index, c2.received), (xfer.as_str(), 2, 2));

    let r2 = h.call(
        "put.begin",
        &serde_json::json!({
            "path": target_str, "size": data.len(), "sha256": digest
        }),
    )?;
    assert_eq!(r2["xfer"], xfer);
    assert_eq!(r2["done"], false);
    assert_eq!(r2["have"], serde_json::json!([[0, 1], [2, 3]]));

    // Upload chunk 1 and commit.
    let c1 = rt.block_on(client.put_chunk(&xfer, 1, data[PUT_CHUNK as usize..2 * PUT_CHUNK as usize].to_vec()))?;
    assert_eq!(c1.received, 3);
    let committed = h.call("put.commit", &serde_json::json!({"xfer": xfer}))?;
    assert!(err_code(&committed).is_none(), "{committed}");
    assert_eq!(committed["path"], path);
    assert_eq!(committed["sha256"], digest);
    assert_eq!(committed["size"], data.len() as u64);
    assert_eq!(committed["untrusted"], serde_json::json!(COMMIT_UNTRUSTED));
    assert_eq!(std::fs::read(&target)?, data);
    assert!(!spool.exists(), "spool must be gone after commit");

    // Replay of put.commit succeeds while target still has the sha256.
    let replay = h.call("put.commit", &serde_json::json!({"xfer": xfer}))?;
    assert_eq!(replay["sha256"], digest);
    assert_eq!(replay["size"], data.len() as u64);

    // put.begin on target that already has the content returns done: true and keeps no spool.
    let r3 = h.call(
        "put.begin",
        &serde_json::json!({
            "path": target_str, "size": data.len(), "sha256": digest
        }),
    )?;
    assert_eq!(r3["xfer"], xfer);
    assert_eq!(r3["done"], true);
    assert!(!spool.exists(), "done: true must keep no spool");

    // After target changes, replaying old commit returns 404 not_found.
    std::fs::write(&target, b"changed")?;
    let stale = h.call("put.commit", &serde_json::json!({"xfer": xfer}))?;
    assert_eq!(err_code(&stale), Some("not_found"), "{stale}");

    // put.abort removes spool and metadata and is idempotent.
    let abort_target = h.work("aborted.bin");
    let ab = h.call(
        "put.begin",
        &serde_json::json!({
            "path": abort_target.to_string_lossy(), "size": 100, "sha256": sha256_hex(&[1u8; 100])
        }),
    )?;
    let axfer = ab["xfer"].as_str().ok_or("missing abort xfer")?.to_owned();
    let aspool = spool_of(&h, &axfer)?;
    let _ = rt.block_on(client.put_chunk(&axfer, 0, vec![1u8; 100]))?;
    let res = h.call("put.abort", &serde_json::json!({"xfer": axfer}))?;
    assert_eq!(res["aborted"], true);
    assert!(!aspool.exists(), "put.abort must remove the spool");
    assert!(!h.state_dir().join(format!("xfer/{axfer}.json")).exists());
    let res2 = h.call("put.abort", &serde_json::json!({"xfer": axfer}))?;
    assert_eq!(res2["aborted"], false);
    let after_abort =
        rt.block_on(client.put_chunk(&axfer, 0, vec![1u8; 100])).err().ok_or("expected not_found after abort")?;
    assert!(matches!(after_abort, CallError::Api { status: 404, ref body } if body.error.code == ErrorCode::NotFound));

    // Zero-byte file upload and `parents: true` vs missing parent 404 (spec §15.4, §16.1).
    let nested = h.work("missing_parent/sub/empty.bin");
    let empty_hash = sha256_hex(&[]);
    let miss_parent =
        h.call("put.begin", &serde_json::json!({ "path": nested.to_string_lossy(), "size": 0, "sha256": empty_hash }))?;
    assert_eq!(err_code(&miss_parent), Some("not_found"), "{miss_parent}");
    let empty_begin = h.call(
        "put.begin",
        &serde_json::json!({ "path": nested.to_string_lossy(), "size": 0, "sha256": empty_hash, "parents": true }),
    )?;
    assert_eq!(empty_begin["chunks"], 0);
    let empty_xfer = empty_begin["xfer"].as_str().ok_or("missing empty xfer")?;
    let empty_commit = h.call("put.commit", &serde_json::json!({"xfer": empty_xfer}))?;
    assert_eq!(empty_commit["size"], 0);
    assert_eq!(std::fs::read(&nested)?, b"");
    Ok(())
}

/// B1 small: `ych put` of 40 MiB through a 30 MiB byte-gated proxy with a
/// 15 s budget exits 75 once the gate stalls, the target path does not
/// exist meanwhile, re-running through a fresh proxy finishes (with one
/// injected mid-transfer disconnect); sha256 matches (spec §16.1, §16.3).
#[test]
fn put_resumes_without_partial_target() -> R {
    let h = Harness::start()?;
    let size = 40 * 1024 * 1024usize;
    let data = make_pattern(size, 0x42);
    let expected_hash = sha256_hex(&data);
    let local = h.dir.path().join("client/big40.bin");
    std::fs::write(&local, &data)?;
    let remote = h.work("uploaded40.bin");
    let remote_arg = format!("t:{}", remote.to_string_lossy());
    let local_arg = local.to_string_lossy().into_owned();

    // Gate the client->server direction at K = 30 MiB. Why 30 MiB:
    // chunks are 1 MiB (PUT_CHUNK), the CLI keeps at most 8 chunks in
    // flight (MAX_INFLIGHT), and chunk bodies are binary
    // (application/octet-stream). Bytes passing the gate = complete
    // chunks + chunks still in flight (together under 8 MiB) + protocol
    // overhead (TLS handshake, put.begin, HTTP headers, TLS framing — far
    // under 1 MiB on this path). So at least 21 complete chunks pass the
    // gate (30 - 8 - 1) and at most 30, always strictly between 0 and 40,
    // independent of machine load. With a 12 MiB gate as few as 3 chunks
    // could be stored, and the second round (40 - have chunks, plus one
    // re-sent in-flight window after the injected disconnect, plus
    // overhead) could legitimately exceed 40 MiB under load (Windows CI
    // run 50802187670). Do not lower K to around 8 MiB to make the test
    // faster: 8 concurrent chunks plus overhead can consume 8 MiB without
    // completing a single chunk.
    let k = 30 * 1024 * 1024u64;
    let proxy_a = ThrottleProxy::gated(h.port, ProxyDir::ClientToServer, k)?;
    let proxy_cfg_a = write_proxy_config(&h, proxy_a.port, 15)?;
    let cfg_arg_a = proxy_cfg_a.to_string_lossy().into_owned();

    let out1 = h.ych(&["--config", &cfg_arg_a, "put", &local_arg, &remote_arg], None)?;
    assert_eq!(
        out1.status.code(),
        Some(75),
        "expected exit 75 on budget expiry; stdout={} stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(stdout1.contains("ych") && stdout1.contains("put"), "must print resume command: {stdout1}");
    assert!(!remote.exists(), "target path must never hold partial content");
    assert!(
        proxy_a.stalled(),
        "first round never reached the 30 MiB byte gate: the 15 s budget expired before the gate \
         was reached (预算在到达闸门之前就用完了); stdout={stdout1} stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    // The gate only reports stalled once all K bytes are reserved; quota
    // is never returned, so a later write failure could leave bytes_c2s
    // below K. The first-round check therefore relies on stalled() alone.
    drop(proxy_a);

    // Server chunk bookkeeping and CLI exit have no ordering guarantee:
    // the server may still be recording chunks that were in flight when
    // the CLI exited. Wait until `have` is non-empty and has stayed
    // unchanged for a full second before reading it.
    let mut last_have: Option<serde_json::Value> = None;
    let mut unchanged_since: Option<Instant> = None;
    let meta = wait_for(
        || {
            let read_meta = || -> Option<serde_json::Value> {
                let xfer_dir = h.state_dir().join("xfer");
                let meta_files: Vec<_> = std::fs::read_dir(&xfer_dir).ok()?.filter_map(Result::ok).collect();
                if meta_files.len() != 1 {
                    return None;
                }
                let meta: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(meta_files[0].path()).ok()?).ok()?;
                let have = meta["have"].as_array()?;
                (!have.is_empty()).then_some(meta)
            };
            let Some(meta) = read_meta() else {
                last_have = None;
                unchanged_since = None;
                return None;
            };
            let now = Instant::now();
            if last_have.as_ref() == Some(&meta["have"]) {
                let since = unchanged_since.get_or_insert(now);
                if now.duration_since(*since) >= Duration::from_secs(1) {
                    return Some(meta);
                }
            } else {
                last_have = Some(meta["have"].clone());
                unchanged_since = Some(now);
            }
            None
        },
        "server transfer have to stay non-empty and unchanged for 1 s",
    )?;
    let have_chunks: u64 = meta["have"]
        .as_array()
        .ok_or("missing have")?
        .iter()
        .filter_map(|r| Some(r[1].as_u64()? - r[0].as_u64()?))
        .sum();
    assert!(
        (21..=30).contains(&have_chunks),
        "expected 21 <= have_chunks <= 30 after the 30 MiB gate, got {have_chunks}/40"
    );

    // Second round: a fresh unlimited proxy B and a config pointing at
    // it. `drop_once_after` injects one mid-transfer disconnect after
    // 4 MiB; B's counters start at 0 and see only this run's bytes.
    let proxy_b = ThrottleProxy::start(h.port, 0)?;
    assert_eq!(proxy_b.bytes_c2s.load(Ordering::Relaxed), 0);
    assert_eq!(proxy_b.bytes_s2c.load(Ordering::Relaxed), 0);
    let proxy_cfg_b = write_proxy_config(&h, proxy_b.port, 15)?;
    let cfg_arg_b = proxy_cfg_b.to_string_lossy().into_owned();
    proxy_b.drop_once_after.store(4 * 1024 * 1024, Ordering::Relaxed);
    let out2 = h.ych(&["--config", &cfg_arg_b, "put", &local_arg, &remote_arg], None)?;
    assert_eq!(
        out2.status.code(),
        Some(0),
        "resume failed; stdout={} stderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(remote.exists(), "target must exist after commit");
    assert_eq!(sha256_hex(&std::fs::read(&remote)?), expected_hash);
    // Verify it actually resumed rather than re-sending all 40 MiB: the
    // second round sends at most the remaining `40 - have_chunks` chunks,
    // plus one re-sent in-flight window (the injected disconnect after
    // 4 MiB can force at most MAX_INFLIGHT chunks to be sent again), plus
    // protocol overhead (under 1 MiB). Since have_chunks >= 21 the bound
    // is at most 19 + 8 + 1 = 28 MiB, below 40 MiB.
    // ych_client::transfer::MAX_INFLIGHT is private to that crate, so the
    // value (8 chunks in flight) is mirrored here.
    const MAX_INFLIGHT: u64 = 8;
    let sent_second = proxy_b.bytes_c2s.load(Ordering::Relaxed);
    let remaining_bytes = (40 - have_chunks) * PUT_CHUNK;
    let bound = remaining_bytes + MAX_INFLIGHT * PUT_CHUNK + 1024 * 1024;
    assert!(
        sent_second <= bound,
        "resume bound exceeded: have_chunks={have_chunks}, sent_second={sent_second}, bound={bound} \
         (remaining_bytes={remaining_bytes}, MAX_INFLIGHT*PUT_CHUNK={}, overhead<=1 MiB)",
        MAX_INFLIGHT * PUT_CHUNK
    );
    // No spool or staging directory left in the target directory or the state root.
    for dir in [h.dir.path().join("work"), h.state_dir()] {
        let leftover = ych_leftovers(&dir)?;
        assert!(leftover.is_empty(), "leftover spools in {dir:?}: {leftover:?}");
    }
    Ok(())
}

/// Byte-gate self-test with plain TCP peers (no daemon): covers both gate
/// directions, exact K-byte forwarding, `stalled()`, the gate proxy's own
/// counters, connections staying open after K while forwarding nothing
/// more, drop closing the listener and every connection (a probe along
/// the unrestricted direction of a previously idle connection reaches
/// nobody), K shared across connections, and a fresh unlimited proxy B
/// whose counters start at 0, count only its own connections, and
/// transfer fully.
#[test]
fn byte_gate_forwards_exact_bytes_and_drop_closes_connections() -> R {
    for gate_dir in [ProxyDir::ClientToServer, ProxyDir::ServerToClient] {
        gate_case(gate_dir)?;
        gate_shared_across_connections(gate_dir)?;
    }
    Ok(())
}

/// Accept one backend connection within a bounded wait, so a gate self-test
/// fails instead of hanging forever if the proxy never connects through.
fn accept_backend(listener: &TcpListener) -> Res<TcpStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(ref e) if is_socket_timeout(e) => {
                if Instant::now() >= deadline {
                    return Err("timed out waiting for the proxy to connect to the backend".into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

fn gated_counts(proxy: &ThrottleProxy, gate_dir: ProxyDir) -> (u64, u64) {
    if gate_dir == ProxyDir::ClientToServer {
        (proxy.bytes_c2s.load(Ordering::Relaxed), proxy.bytes_s2c.load(Ordering::Relaxed))
    } else {
        (proxy.bytes_s2c.load(Ordering::Relaxed), proxy.bytes_c2s.load(Ordering::Relaxed))
    }
}

fn gate_case(gate_dir: ProxyDir) -> R {
    let backend = TcpListener::bind("127.0.0.1:0")?;
    let backend_port = backend.local_addr()?.port();
    let k = 64 * 1024u64;
    let proxy_a = ThrottleProxy::gated(backend_port, gate_dir, k)?;
    let proxy_a_port = proxy_a.port;

    // Streaming connection: one side writes more than K bytes through A.
    let stream_client = TcpStream::connect(("127.0.0.1", proxy_a.port))?;
    let stream_peer = accept_backend(&backend)?;
    // Idle connection: peer accept confirms A connected it end to end; it
    // stays idle until after A is dropped.
    let idle_client = TcpStream::connect(("127.0.0.1", proxy_a.port))?;
    let idle_peer = accept_backend(&backend)?;
    stream_client.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream_peer.set_read_timeout(Some(Duration::from_secs(10)))?;
    idle_client.set_read_timeout(Some(Duration::from_millis(500)))?;
    idle_peer.set_read_timeout(Some(Duration::from_millis(500)))?;

    let (writer, mut receiver) = if gate_dir == ProxyDir::ClientToServer {
        (spawn_stream_writer(stream_client, k + 512 * 1024), stream_peer)
    } else {
        (spawn_stream_writer(stream_peer, k + 512 * 1024), stream_client)
    };

    let mut got = vec![0u8; k as usize];
    receiver.read_exact(&mut got)?;
    assert_eq!(got.len() as u64, k);
    wait_for(
        || (proxy_a.stalled() && gated_counts(&proxy_a, gate_dir) == (k, 0)).then_some(()),
        "gate proxy A to report stalled with counters (K, 0)",
    )?;
    assert!(proxy_a.stalled(), "gate did not report stalled after forwarding K bytes");
    let (gated_bytes, other_bytes) = gated_counts(&proxy_a, gate_dir);
    assert_eq!(gated_bytes, k, "gated direction counter must count exactly the K forwarded bytes");
    assert_eq!(other_bytes, 0, "unrestricted direction counter must count only bytes actually forwarded");

    receiver.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut extra = [0u8; 64];
    let more = receiver.read(&mut extra);
    assert!(
        matches!(more, Err(ref e) if is_socket_timeout(e)),
        "gate must keep the connection open and forward nothing past K: {more:?}"
    );

    // Drop A: listener closes, both directions of both connections shut
    // down, and every proxy thread exits before drop returns.
    drop(proxy_a);
    let _ = writer.join();
    assert!(TcpStream::connect(("127.0.0.1", proxy_a_port)).is_err(), "dropped proxy must close its listening port");

    // Send a probe along the unrestricted direction of the idle
    // connection; the far end must receive nothing after A was dropped.
    let (mut probe_sender, mut probe_receiver) =
        if gate_dir == ProxyDir::ClientToServer { (idle_peer, idle_client) } else { (idle_client, idle_peer) };
    probe_sender.set_write_timeout(Some(Duration::from_millis(500)))?;
    let _ = probe_sender.write_all(b"probe");
    probe_receiver.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut probe_buf = [0u8; 16];
    let probe_res = probe_receiver.read(&mut probe_buf);
    assert!(
        matches!(probe_res, Ok(0) | Err(_)),
        "dropped proxy forwarded probe data on the unrestricted path: {probe_res:?}"
    );

    // Fresh unlimited proxy B on the same backend: counters start at 0,
    // count only its own connection, and transfer both directions fully.
    let proxy_b = ThrottleProxy::start(backend_port, 0)?;
    assert_eq!(proxy_b.bytes_c2s.load(Ordering::Relaxed), 0);
    assert_eq!(proxy_b.bytes_s2c.load(Ordering::Relaxed), 0);
    assert!(!proxy_b.stalled());
    let mut b_client = TcpStream::connect(("127.0.0.1", proxy_b.port))?;
    let mut b_peer = accept_backend(&backend)?;
    b_client.set_read_timeout(Some(Duration::from_secs(10)))?;
    b_peer.set_read_timeout(Some(Duration::from_secs(10)))?;
    let c2s = make_pattern(48 * 1024 + 123, 0x31);
    let s2c = make_pattern(32 * 1024 + 77, 0x57);
    b_client.write_all(&c2s)?;
    let mut got_peer = vec![0u8; c2s.len()];
    b_peer.read_exact(&mut got_peer)?;
    assert_eq!(got_peer, c2s);
    b_peer.write_all(&s2c)?;
    let mut got_client = vec![0u8; s2c.len()];
    b_client.read_exact(&mut got_client)?;
    assert_eq!(got_client, s2c);
    wait_for(
        || {
            (proxy_b.bytes_c2s.load(Ordering::Relaxed) == c2s.len() as u64
                && proxy_b.bytes_s2c.load(Ordering::Relaxed) == s2c.len() as u64)
                .then_some(())
        },
        "proxy B counters to equal only the bytes forwarded through B",
    )?;
    Ok(())
}

/// The gate budget is shared by all connections: connection 1 forwards
/// 24 KiB first, then connection 2 consumes the remaining 40 KiB and
/// both connections stay open without forwarding anything more.
fn gate_shared_across_connections(gate_dir: ProxyDir) -> R {
    let backend = TcpListener::bind("127.0.0.1:0")?;
    let backend_port = backend.local_addr()?.port();
    let k = 64 * 1024u64;
    let proxy = ThrottleProxy::gated(backend_port, gate_dir, k)?;

    let client1 = TcpStream::connect(("127.0.0.1", proxy.port))?;
    let peer1 = accept_backend(&backend)?;
    let client2 = TcpStream::connect(("127.0.0.1", proxy.port))?;
    let peer2 = accept_backend(&backend)?;
    for stream in [&client1, &client2, &peer1, &peer2] {
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    }
    let (mut writer1, mut receiver1, writer2, mut receiver2) = if gate_dir == ProxyDir::ClientToServer {
        (client1, peer1, client2, peer2)
    } else {
        (peer1, client1, peer2, client2)
    };

    let first = 24 * 1024usize;
    writer1.write_all(&vec![0x11u8; first])?;
    let mut got1 = vec![0u8; first];
    receiver1.read_exact(&mut got1)?;
    assert!(got1.iter().all(|&b| b == 0x11));

    let remaining = (k as usize) - first;
    let writer2_done = spawn_stream_writer(writer2, k + 16 * 1024);
    let mut got2 = vec![0u8; remaining];
    receiver2.read_exact(&mut got2)?;
    assert!(got2.iter().all(|&b| b == 0x5A));

    wait_for(
        || (proxy.stalled() && gated_counts(&proxy, gate_dir) == (k, 0)).then_some(()),
        "shared gate to report stalled after both connections consumed K bytes",
    )?;
    let (gated_bytes, other_bytes) = gated_counts(&proxy, gate_dir);
    assert_eq!(gated_bytes, k, "counters must sum both connections' forwarded bytes to exactly K");
    assert_eq!(other_bytes, 0);

    // Neither connection is closed or forwards more, including after the
    // first connection tries to send extra bytes post-gate.
    receiver1.set_read_timeout(Some(Duration::from_millis(200)))?;
    receiver2.set_read_timeout(Some(Duration::from_millis(200)))?;
    writer1.set_write_timeout(Some(Duration::from_millis(500)))?;
    let _ = writer1.write_all(&[0x22u8; 8 * 1024]);
    let mut extra = [0u8; 64];
    let more1 = receiver1.read(&mut extra);
    assert!(
        matches!(more1, Err(ref e) if is_socket_timeout(e)),
        "first connection must stay open and forward nothing past the shared K: {more1:?}"
    );
    let more2 = receiver2.read(&mut extra);
    assert!(
        matches!(more2, Err(ref e) if is_socket_timeout(e)),
        "second connection must stay open and forward nothing past the shared K: {more2:?}"
    );

    // The opposite direction is unrestricted even while the gated
    // direction is stalled, and its counter tracks only those bytes.
    let reverse = b"reverse-unrestricted";
    receiver1.write_all(reverse)?;
    let mut got_reverse = vec![0u8; reverse.len()];
    writer1.read_exact(&mut got_reverse)?;
    assert_eq!(got_reverse, reverse);
    wait_for(
        || (gated_counts(&proxy, gate_dir) == (k, reverse.len() as u64)).then_some(()),
        "counters to count the unrestricted reverse bytes as well",
    )?;

    drop(proxy);
    let _ = writer2_done.join();
    Ok(())
}

fn spawn_stream_writer(mut stream: TcpStream, total: u64) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
        let buf = vec![0x5Au8; 16 * 1024];
        let mut sent = 0u64;
        while sent < total {
            let want = buf.len().min((total - sent) as usize);
            match stream.write(&buf[..want]) {
                Ok(0) => break,
                Ok(n) => sent += n as u64,
                Err(_) => break,
            }
        }
    })
}

/// B1 small: `ych get` interrupted by budget leaves only LOCAL.ych-part;
/// re-running completes and verifies chunk hashes (spec §16.2, §16.3).
/// The interruption comes from a download-direction byte gate
/// (`ThrottleProxy::gated`, ServerToClient, K = 12 MiB) and a 15 s budget.
#[test]
fn get_resumes_part_file() -> R {
    let h = Harness::start()?;
    let size = 40 * 1024 * 1024usize;
    let data = make_pattern(size, 0x73);
    let expected_hash = sha256_hex(&data);
    let remote = h.work("download40.bin");
    std::fs::write(&remote, &data)?;
    // A dedicated download directory lets the test assert that an
    // interrupted `ych get` leaves *only* the two spec §16.2 files.
    let download_dir = h.dir.path().join("client/download");
    std::fs::create_dir(&download_dir)?;
    let local = download_dir.join("fetched40.bin");
    let part = download_dir.join("fetched40.bin.ych-part");
    let part_meta = download_dir.join("fetched40.bin.ych-part.json");
    let remote_arg = format!("t:{}", remote.to_string_lossy());
    let local_arg = local.to_string_lossy().into_owned();

    // Gate the server->client direction at K = 12 MiB (same K as P2-14's
    // upload test). Why 12 MiB: chunks are 1 MiB (`GET_CHUNK` /
    // `DEFAULT_RANGE_BYTES`), the CLI keeps at most 8 chunks in flight
    // (`MAX_INFLIGHT`), and `fs.read_bytes` reply bodies are binary
    // (application/octet-stream). Bytes passing the gate = complete chunks
    // + chunks still in flight (together under 8 MiB) + protocol overhead
    // (TLS handshake, fs.hash, HTTP headers, TLS framing — far under 1 MiB
    // on this path). So at least 3 complete chunks pass the gate and at
    // most 12, always strictly between 0 and 40, independent of machine
    // load. Do not lower K to around 8 MiB to make the test faster: 8
    // concurrent chunks plus overhead can consume 8 MiB without completing
    // a single chunk.
    let k = 12 * 1024 * 1024u64;
    let proxy_a = ThrottleProxy::gated(h.port, ProxyDir::ServerToClient, k)?;
    let proxy_cfg_a = write_proxy_config(&h, proxy_a.port, 15)?;
    let cfg_arg_a = proxy_cfg_a.to_string_lossy().into_owned();

    let out1 = h.ych(&["--config", &cfg_arg_a, "get", &remote_arg, &local_arg], None)?;
    assert_eq!(
        out1.status.code(),
        Some(75),
        "expected exit 75 on budget expiry; stdout={} stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(stdout1.contains("ych") && stdout1.contains("get"), "must print resume command: {stdout1}");
    assert!(
        proxy_a.stalled(),
        "first round never reached the 12 MiB byte gate: the 15 s budget expired before the gate \
         was reached (预算在到达闸门之前就用完了); stdout={stdout1} stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    // One proxy per round: drop the gated proxy A before round two.
    drop(proxy_a);
    assert!(!local.exists(), "LOCAL must not exist before verification and rename");
    assert!(part.exists(), "LOCAL.ych-part must exist");
    assert!(part_meta.exists(), "LOCAL.ych-part.json must exist");
    let mut entries: Vec<String> = std::fs::read_dir(&download_dir)?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?;
    entries.sort();
    assert_eq!(
        entries,
        vec!["fetched40.bin.ych-part".to_owned(), "fetched40.bin.ych-part.json".to_owned()],
        "spec §16.2: an interrupted download must leave only LOCAL.ych-part and its .json"
    );
    let state: serde_json::Value = serde_json::from_slice(&std::fs::read(&part_meta)?)?;
    assert_eq!(state["size"], size as u64);
    let chunk_count = state["chunks"].as_array().map(Vec::len).ok_or("missing chunk hashes")? as u64;
    assert_eq!(chunk_count, 40);
    // Spec §16.2: `ych get` saves its progress (done chunk ranges) in
    // LOCAL.ych-part.json after each verified chunk. Each range is a
    // half-open [start, end) chunk interval within 0..chunks; ranges are
    // ordered and disjoint so summing them counts each done chunk once.
    let mut ranges = Vec::new();
    let mut prev_end = 0u64;
    for range in state["done"].as_array().ok_or("missing done ranges")? {
        let pair = range.as_array().ok_or("done range is not an array")?;
        assert_eq!(pair.len(), 2, "done range must be [start, end): {state}");
        let start = pair[0].as_u64().ok_or("done range start")?;
        let end = pair[1].as_u64().ok_or("done range end")?;
        assert!(start < end, "done range must be non-empty half-open [start, end): {state}");
        assert!(end <= chunk_count, "done range end must not exceed chunk count {chunk_count}: {state}");
        assert!(start >= prev_end, "done ranges must be ordered, half-open and non-overlapping: {state}");
        prev_end = end;
        ranges.push((start, end));
    }
    let done_chunks: u64 = ranges.iter().map(|(start, end)| end - start).sum();
    assert!(
        (1..=12).contains(&done_chunks),
        "expected 1..=12 chunks done after the 12 MiB gate, got {done_chunks}/40: {state}"
    );

    // Second round: a fresh unlimited proxy B whose counters start at 0
    // and see only this run's bytes.
    let proxy_b = ThrottleProxy::start(h.port, 0)?;
    assert_eq!(proxy_b.bytes_c2s.load(Ordering::Relaxed), 0);
    assert_eq!(proxy_b.bytes_s2c.load(Ordering::Relaxed), 0);
    let proxy_cfg_b = write_proxy_config(&h, proxy_b.port, 15)?;
    let cfg_arg_b = proxy_cfg_b.to_string_lossy().into_owned();
    let out2 = h.ych(&["--config", &cfg_arg_b, "get", &remote_arg, &local_arg], None)?;
    assert_eq!(
        out2.status.code(),
        Some(0),
        "get resume failed; stdout={} stderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(local.exists(), "LOCAL must exist after completion");
    assert_eq!(sha256_hex(&std::fs::read(&local)?), expected_hash);
    assert!(!part.exists(), "LOCAL.ych-part must be renamed away");
    assert!(!part_meta.exists(), "LOCAL.ych-part.json must be removed");
    assert!(proxy_b.bytes_s2c.load(Ordering::Relaxed) < size as u64, "resume should not re-download all 40 MiB");
    Ok(())
}

/// put.commit with a wrong declared sha256 is 409 conflict (reason `sha256`),
/// discards the spool, and leaves the target unchanged; missing chunks and
/// `if_match` mismatches are rejected (spec §16.1, §15.4).
#[test]
fn put_commit_rejects_bad_hash() -> R {
    let h = Harness::start()?;
    let rt = tokio::runtime::Runtime::new()?;
    let client = client_for(&h.client_config(), 30)?;
    let target = h.work("keep.bin");
    let original = b"original-target-content";
    std::fs::write(&target, original)?;
    let orig_hash = sha256_hex(original);

    // 1. Wrong declared sha256 → 409 conflict (reason `sha256`), spool discarded, target untouched.
    let wrong_hash = "0".repeat(64);
    let b1 = h.call(
        "put.begin",
        &serde_json::json!({
            "path": target.to_string_lossy(), "size": 1024, "sha256": wrong_hash
        }),
    )?;
    let xfer1 = b1["xfer"].as_str().ok_or("missing xfer1")?.to_owned();
    let spool1 = spool_of(&h, &xfer1)?;
    rt.block_on(client.put_chunk(&xfer1, 0, vec![b'Z'; 1024]))?;
    let c1 = h.call("put.commit", &serde_json::json!({"xfer": xfer1}))?;
    assert_eq!(err_code(&c1), Some("conflict"), "{c1}");
    assert_eq!(c1["error"]["detail"]["reason"], "sha256", "{c1}");
    assert_eq!(std::fs::read(&target)?, original, "target must remain unchanged");
    assert!(!spool1.exists(), "bad-hash commit must discard spool");
    assert!(!h.state_dir().join(format!("xfer/{xfer1}.json")).exists(), "bad-hash commit must discard metadata");
    let after =
        rt.block_on(client.put_chunk(&xfer1, 0, vec![b'Z'; 1024])).err().ok_or("expected not_found after discard")?;
    assert!(matches!(after, CallError::Api { status: 404, ref body } if body.error.code == ErrorCode::NotFound));

    // 2. Missing chunks → 409 conflict (reason `missing`, `have`).
    let payload = make_pattern(PUT_CHUNK as usize + 128, 0x55);
    let good_hash = sha256_hex(&payload);
    let b2 = h.call(
        "put.begin",
        &serde_json::json!({
            "path": target.to_string_lossy(), "size": payload.len(), "sha256": good_hash
        }),
    )?;
    let xfer2 = b2["xfer"].as_str().ok_or("missing xfer2")?.to_owned();
    rt.block_on(client.put_chunk(&xfer2, 0, payload[..PUT_CHUNK as usize].to_vec()))?;
    let miss = h.call("put.commit", &serde_json::json!({"xfer": xfer2}))?;
    assert_eq!(err_code(&miss), Some("conflict"), "{miss}");
    assert_eq!(miss["error"]["detail"]["reason"], "missing", "{miss}");
    assert_eq!(miss["error"]["detail"]["have"], serde_json::json!([[0, 1]]));

    // 3. Complete chunk 1, then test if_match: "absent" (409 exists) and stale hash (409 conflict).
    rt.block_on(client.put_chunk(&xfer2, 1, payload[PUT_CHUNK as usize..].to_vec()))?;
    let exists_err = h.call("put.commit", &serde_json::json!({"xfer": xfer2, "if_match": "absent"}))?;
    assert_eq!(err_code(&exists_err), Some("exists"), "{exists_err}");
    assert_eq!(std::fs::read(&target)?, original);

    let stale_err = h.call("put.commit", &serde_json::json!({"xfer": xfer2, "if_match": "f".repeat(64)}))?;
    assert_eq!(err_code(&stale_err), Some("conflict"), "{stale_err}");
    assert_eq!(stale_err["error"]["detail"]["sha256"], orig_hash, "{stale_err}");
    assert_eq!(std::fs::read(&target)?, original);

    // Matching if_match succeeds.
    let ok = h.call("put.commit", &serde_json::json!({"xfer": xfer2, "if_match": orig_hash}))?;
    assert!(err_code(&ok).is_none(), "{ok}");
    assert_eq!(std::fs::read(&target)?, payload);
    Ok(())
}

/// Commit while chunk writes (including a repeated, different-content
/// chunk) are in flight: the committed target always hashes to the
/// declared sha256 or commit fails; chunks after commit are 404 (spec §16.1).
#[test]
fn put_commit_waits_for_inflight_chunks() -> R {
    let h = Harness::start()?;
    let rt = tokio::runtime::Runtime::new()?;
    let client = Arc::new(client_for(&h.client_config(), 30)?);
    let chunks = 4usize;
    let good = make_pattern(chunks * PUT_CHUNK as usize, 0x99);
    let good_hash = sha256_hex(&good);
    let corrupt_chunk = vec![0xFFu8; PUT_CHUNK as usize];

    for round in 0..8usize {
        let target = h.work(&format!("race-{round}.bin"));
        let b = h.call(
            "put.begin",
            &serde_json::json!({
                "path": target.to_string_lossy(), "size": good.len(), "sha256": good_hash
            }),
        )?;
        let xfer = b["xfer"].as_str().ok_or("missing xfer")?.to_owned();

        // Upload all valid chunks first.
        for idx in 0..chunks {
            let slice = good[idx * PUT_CHUNK as usize..(idx + 1) * PUT_CHUNK as usize].to_vec();
            rt.block_on(client.put_chunk(&xfer, idx as u64, slice))?;
        }

        // Concurrently spam repeated corrupted writes AND invoke put.commit.
        let commit_res: Result<ych_proto::xfer::PutCommitResult, CallError> = rt.block_on(async {
            let mut tasks = tokio::task::JoinSet::new();
            for w in 0..4usize {
                let c = Arc::clone(&client);
                let x = xfer.clone();
                let bad = corrupt_chunk.clone();
                tasks.spawn(async move {
                    let _ = c.put_chunk(&x, (w % chunks) as u64, bad).await;
                });
            }
            let c = Arc::clone(&client);
            let x = xfer.clone();
            let commit_task = tokio::spawn(async move {
                c.call::<_, ych_proto::xfer::PutCommitResult>(
                    "put.commit",
                    &ych_proto::xfer::PutCommitArgs { xfer: x, if_match: None, note: None },
                )
                .await
            });
            let res = commit_task.await.map_err(|e| CallError::Transport(e.into()))?;
            while tasks.join_next().await.is_some() {}
            res
        });

        match commit_res {
            Ok(res) => {
                assert_eq!(res.sha256, good_hash);
                let on_disk = std::fs::read(&target)?;
                assert_eq!(
                    sha256_hex(&on_disk),
                    good_hash,
                    "round {round}: committed target must ALWAYS match declared sha256"
                );
            }
            Err(CallError::Api { status: 409, body }) => {
                assert_eq!(body.error.code, ErrorCode::Conflict);
                assert_eq!(body.error.detail.as_ref().and_then(|d| d["reason"].as_str()), Some("sha256"));
                assert!(!target.exists(), "round {round}: failed commit must not create target");
            }
            Err(other) => return Err(format!("round {round}: unexpected commit error: {other}").into()),
        }

        // Any chunk arriving after commit (succeeded or rejected) MUST be 404 not_found.
        let late =
            rt.block_on(client.put_chunk(&xfer, 0, corrupt_chunk.clone())).err().ok_or("expected 404 after commit")?;
        assert!(
            matches!(late, CallError::Api { status: 404, ref body } if body.error.code == ErrorCode::NotFound),
            "round {round}: chunk after commit must be 404, got {late}"
        );
    }
    Ok(())
}
