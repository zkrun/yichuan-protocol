//! P3-06: the `wait` op (spec §19). Use local listeners started by the test
//! and the harness daemon's own bearer listener for HTTP statuses.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::p2_harness::{Harness, Opts, R, Res, err_code, http_plain, sha256_hex};

type SeenRequests = Arc<Mutex<Vec<String>>>;

fn pstr(path: &Path) -> Res<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| "path is not UTF-8".into())
}

fn no_view() -> Value {
    json!({ "mode": "none" })
}

fn call_wait(h: &Harness, args: Value) -> Res<Value> {
    h.call("wait", &args)
}

fn assert_ok(r: &Value) -> Res<()> {
    assert_eq!(err_code(r), None, "{r}");
    Ok(())
}

fn conditions(r: &Value) -> Res<&Vec<Value>> {
    r["conditions"].as_array().ok_or_else(|| "conditions array".into())
}

fn job_of(r: &Value) -> Res<String> {
    assert_eq!(err_code(r), None, "{r}");
    r["job"].as_str().map(str::to_owned).ok_or_else(|| "job id".into())
}

fn exec_job(h: &Harness, mut args: Value) -> Res<String> {
    if let Some(obj) = args.as_object_mut() {
        obj.entry("view").or_insert_with(no_view);
    }
    let r = h.call("exec", &args)?;
    job_of(&r)
}

fn gone_pid() -> Res<u32> {
    let mut child = Command::new("true").spawn()?;
    let pid = child.id();
    child.wait()?;
    Ok(pid)
}

fn assert_no_connection(listener: &TcpListener) -> R {
    listener.set_nonblocking(true)?;
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
        Ok(_) => Err("a wait probe connected to the test listener".into()),
        Err(e) => Err(format!("listener accept failed: {e}").into()),
    }
}

fn bearer_auth(h: &Harness, name: &str, extra: &str) -> Res<String> {
    let token = ych_auth::bearer::generate()?;
    let path = h.host_dir().join("tokens");
    let mut text = fs::read_to_string(&path)?;
    text.push_str(&format!("sha256:{} name={name}{extra}\n", sha256_hex(token.as_bytes())));
    fs::write(&path, text)?;
    Ok(format!("Bearer {token}"))
}

fn raw_call(h: &Harness, auth: &str, op: &str, body: &Value) -> Res<(u16, Value)> {
    let port = h.bearer_port.ok_or("bearer port")?;
    let bytes = serde_json::to_vec(body)?;
    let headers = [("Authorization", auth), ("Content-Type", "application/json")];
    let resp = http_plain(port, "POST", &format!("/v1/{op}"), &headers, &bytes)?;
    let value = resp.json().unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&resp.body) }));
    Ok((resp.status, value))
}

/// One local HTTP server answering one request with `response` after `delay`.
/// Returns its port, the requests it saw, and the thread handle.
fn spawn_http_server(response: String, delay: Duration) -> Res<(u16, SeenRequests, std::thread::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_thread = seen.clone();
    let handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_nonblocking(false);
                    let mut req = Vec::new();
                    let mut buf = [0u8; 512];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 8192 {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    seen_thread.lock().expect("seen lock").push(String::from_utf8_lossy(&req).into_owned());
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return,
            }
        }
    });
    Ok((port, seen, handle))
}

#[derive(Clone)]
enum Reply {
    Silent,
    Status(u16),
    Raw(&'static str),
    FirstThenSilent { line: &'static str, first: Arc<AtomicBool> },
}

/// A local TCP server that records each accept instant, and optionally each
/// connection end: `Ok(0)` as EOF, any other non-timeout read error as an
/// error with its kind; a connection with no end before the server stops
/// records nothing.
struct RecordingServer {
    port: u16,
    accepts: Arc<Mutex<Vec<Instant>>>,
    eofs: Arc<Mutex<Vec<Instant>>>,
    errors: Arc<Mutex<Vec<(Instant, std::io::ErrorKind)>>>,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl RecordingServer {
    fn start(reply: Reply) -> Res<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let accepts = Arc::new(Mutex::new(Vec::new()));
        let eofs = Arc::new(Mutex::new(Vec::new()));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let accepts_thread = accepts.clone();
        let eofs_thread = eofs.clone();
        let errors_thread = errors.clone();
        let stop_thread = stop.clone();
        let join = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        accepts_thread.lock().expect("accepts lock").push(Instant::now());
                        let reply = reply.clone();
                        let eofs = eofs_thread.clone();
                        let errors = errors_thread.clone();
                        let stop = stop_thread.clone();
                        std::thread::spawn(move || handle_recording_conn(stream, reply, eofs, errors, stop));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self { port, accepts, eofs, errors, stop, join: Some(join) })
    }

    fn start_silent() -> Res<Self> {
        Self::start(Reply::Silent)
    }

    fn start_status(code: u16) -> Res<Self> {
        Self::start(Reply::Status(code))
    }

    fn start_raw(raw: &'static str) -> Res<Self> {
        Self::start(Reply::Raw(raw))
    }

    fn start_first_then_silent(line: &'static str) -> Res<Self> {
        Self::start(Reply::FirstThenSilent { line, first: Arc::new(AtomicBool::new(true)) })
    }

    fn accept_times(&self) -> Vec<Instant> {
        self.accepts.lock().expect("accepts lock").clone()
    }

    fn eof_times(&self) -> Vec<Instant> {
        self.eofs.lock().expect("eofs lock").clone()
    }

    fn read_errors(&self) -> Vec<(Instant, std::io::ErrorKind)> {
        self.errors.lock().expect("errors lock").clone()
    }
}

impl Drop for RecordingServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn record_eof(eofs: &Mutex<Vec<Instant>>) {
    eofs.lock().expect("eofs lock").push(Instant::now());
}

fn record_read_error(errors: &Mutex<Vec<(Instant, std::io::ErrorKind)>>, e: &std::io::Error) {
    errors.lock().expect("errors lock").push((Instant::now(), e.kind()));
}

fn read_retry(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
}

fn handle_recording_conn(
    mut stream: std::net::TcpStream,
    reply: Reply,
    eofs: Arc<Mutex<Vec<Instant>>>,
    errors: Arc<Mutex<Vec<(Instant, std::io::ErrorKind)>>>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(20)));
    let until = Instant::now() + Duration::from_secs(20);
    let mut req = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        if stop.load(Ordering::SeqCst) || Instant::now() >= until {
            return;
        }
        match stream.read(&mut buf) {
            Ok(0) => {
                record_eof(&eofs);
                return;
            }
            Ok(n) => {
                req.extend_from_slice(&buf[..n]);
                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if read_retry(&e) => {}
            Err(e) => {
                record_read_error(&errors, &e);
                return;
            }
        }
    }
    let hang = match &reply {
        Reply::Silent => true,
        Reply::Status(code) => {
            let response = format!("HTTP/1.1 {code} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            false
        }
        Reply::Raw(raw) => {
            let _ = stream.write_all(raw.as_bytes());
            let _ = stream.flush();
            false
        }
        Reply::FirstThenSilent { line, first } => {
            if first.swap(false, Ordering::SeqCst) {
                let _ = stream.write_all(line.as_bytes());
                let _ = stream.flush();
                false
            } else {
                true
            }
        }
    };
    if !hang {
        return;
    }
    loop {
        if stop.load(Ordering::SeqCst) || Instant::now() >= until {
            return;
        }
        match stream.read(&mut buf) {
            Ok(0) => {
                record_eof(&eofs);
                return;
            }
            Ok(_) => {}
            Err(e) if read_retry(&e) => {}
            Err(e) => {
                record_read_error(&errors, &e);
                return;
            }
        }
    }
}

/// A test TLS server answering one request with `response` on the given
/// protocol versions only.
struct TlsServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl TlsServer {
    fn start(versions: &[&'static rustls::SupportedProtocolVersion], response: String) -> Res<Self> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let identity = ych_auth::Identity::generate()?;
        let cert = CertificateDer::from_pem_slice(identity.cert_pem.as_bytes())
            .map_err(|e| format!("test certificate PEM: {e}"))?;
        let key =
            PrivateKeyDer::from_pem_slice(identity.key_pem.as_bytes()).map_err(|e| format!("test key PEM: {e}"))?;
        let config = rustls::ServerConfig::builder_with_provider(ych_auth::provider())
            .with_protocol_versions(versions)
            .map_err(|e| format!("TLS versions: {e}"))?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .map_err(|e| format!("TLS server config: {e}"))?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let join = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime");
            rt.block_on(async move {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
                let deadline = Instant::now() + Duration::from_secs(15);
                while !thread_stop.load(Ordering::SeqCst) && Instant::now() < deadline {
                    match tokio::time::timeout(Duration::from_millis(50), listener.accept()).await {
                        Ok(Ok((tcp, _))) => {
                            let acceptor = acceptor.clone();
                            let response = response.clone();
                            tokio::spawn(async move {
                                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                                let mut buf = [0u8; 1024];
                                let _ = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf)).await;
                                let _ = tls.write_all(response.as_bytes()).await;
                                let _ = tls.flush().await;
                                let _ = tls.shutdown().await;
                            });
                        }
                        Ok(Err(_)) => break,
                        Err(_) => {}
                    }
                }
            });
        });
        Ok(Self { port, stop, join: Some(join) })
    }
}

impl Drop for TlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// §19 `tcp`: a port the test listens on is `met` with `index: 0`; a closed port is `not_met` with `note: refused` after `wait_ms`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn tcp_listening_and_refused() -> R {
    let h = Harness::start()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let r = call_wait(&h, json!({ "any": [{ "tcp": format!("127.0.0.1:{port}") }] }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    assert_eq!(r["index"], 0, "{r}");
    assert_eq!(r["untrusted"], json!(["conditions[].line.text"]), "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs.len(), 1, "{r}");
    assert_eq!(cs[0]["state"], "met", "{r}");
    assert!(cs[0].get("note").is_none(), "{r}");
    drop(listener);

    // §19: nothing is journaled by `wait`.
    let journal = h.state_dir().join("journal/journal.jsonl");
    if journal.exists() {
        assert!(fs::read_to_string(&journal)?.trim().is_empty(), "wait wrote to the journal");
    }

    let started = Instant::now();
    let r = call_wait(&h, json!({ "any": [{ "tcp": format!("127.0.0.1:{port}") }], "wait_ms": 300 }))?;
    assert_ok(&r)?;
    let wall = started.elapsed();
    assert_eq!(r["met"], false, "{r}");
    assert!(r.get("index").is_none() || r["index"].is_null(), "{r}");
    let elapsed = r["elapsed_ms"].as_u64().ok_or("elapsed_ms")?;
    assert!(elapsed >= 300, "elapsed_ms {elapsed} must reach wait_ms: {r}");
    assert!(wall < Duration::from_millis(300 + 500), "wait took {wall:?}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "not_met", "{r}");
    assert_eq!(cs[0]["note"], "refused", "{r}");
    Ok(())
}

/// §19 `http`: the bearer listener's `/v1/whoami` without token answers 401: `status: [401]` is met, the default (2xx) is `not_met` with `status: 401`; no redirect is followed.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn http_status_rules() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let bearer = h.bearer_port.ok_or("bearer port")?;
    let url = format!("http://127.0.0.1:{bearer}/v1/whoami");
    // §19: `status: [401]` with a GET that sends no credentials.
    let r = call_wait(&h, json!({ "any": [{ "http": url, "status": [401] }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    assert_eq!(r["index"], 0, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "met", "{r}");
    assert_eq!(cs[0]["status"], 401, "{r}");

    // §19: default statuses are 2xx; a 401 is reported with `status`.
    let r = call_wait(&h, json!({ "any": [{ "http": url }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "not_met", "{r}");
    assert_eq!(cs[0]["status"], 401, "{r}");
    assert!(cs[0].get("note").is_none(), "{r}");

    // §19: no redirect is followed; the request is a GET with Host,
    // Connection: close and User-Agent: ych, and only the status line is read.
    let target = TcpListener::bind("127.0.0.1:0")?;
    let target_port = target.local_addr()?.port();
    let response = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/v1/whoami\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (port, seen, server) = spawn_http_server(response, Duration::ZERO)?;
    let r = call_wait(
        &h,
        json!({ "any": [{ "http": format!("http://127.0.0.1:{port}/x?y=1"), "status": [302] }], "wait_ms": 0 }),
    )?;
    server.join().map_err(|_| "redirect server panicked")?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "met", "{r}");
    assert_eq!(cs[0]["status"], 302, "{r}");
    let requests = seen.lock().expect("seen lock").clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let req = &requests[0];
    assert!(req.starts_with("GET /x?y=1 HTTP/1.1\r\n"), "{req:?}");
    assert!(req.contains(&format!("Host: 127.0.0.1:{port}\r\n")), "{req:?}");
    assert!(req.contains("Connection: close\r\n"), "{req:?}");
    assert!(req.contains("User-Agent: ych\r\n"), "{req:?}");
    assert!(!req.to_ascii_lowercase().contains("authorization:"), "{req:?}");
    assert_no_connection(&target)?;
    Ok(())
}

/// §19: an `ro` bearer token gets `403 forbidden` for `tcp` and `http` conditions, also when mixed with `job`/`file` ones, before any probe (a listener the test owns sees no connection); `job`, `file` and `pid` alone work.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn http_and_tcp_need_admin() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let ro = bearer_auth(&h, "ro", " role=ro")?;
    let admin_job = exec_job(&h, json!({ "sh": "true", "wait_ms": 5000 }))?;
    let file = h.work("allowed.txt");
    fs::write(&file, b"hello\n")?;
    let file_s = pstr(&file)?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let tcp = format!("127.0.0.1:{port}");
    let http = format!("http://127.0.0.1:{port}/");
    for body in [
        json!({ "any": [{ "tcp": tcp }] }),
        json!({ "any": [{ "http": http }] }),
        json!({ "any": [{ "file": file_s }, { "tcp": tcp }] }),
        json!({ "any": [{ "job": admin_job }, { "file": file_s }, { "http": http }] }),
    ] {
        let (status, v) = raw_call(&h, &ro, "wait", &body)?;
        assert_eq!(status, 403, "{body} → {v}");
        assert_eq!(err_code(&v), Some("forbidden"), "{body} → {v}");
    }
    assert_no_connection(&listener)?;

    // Allowed conditions alone work for `ro`.
    let (status, v) = raw_call(&h, &ro, "wait", &json!({ "any": [{ "job": admin_job }] }))?;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["met"], true, "{v}");
    assert_eq!(conditions(&v)?[0]["job_state"], "exited", "{v}");
    let (status, v) = raw_call(&h, &ro, "wait", &json!({ "any": [{ "file": file_s }] }))?;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["met"], true, "{v}");
    let pid = gone_pid()?;
    let (status, v) = raw_call(&h, &ro, "wait", &json!({ "any": [{ "pid": pid }] }))?;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["met"], true, "{v}");
    Ok(())
}

/// §19 `file`: met when created (relative path against the session cwd), `exists: false` met when removed; `grep` matches the masked text (a `ghp_…` value is never matched by `ghp_`, `REDACTED` is); a file over 16 MiB never matches (`note: too_large`).
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn file_exists_absent_and_grep() -> R {
    let h = Harness::start()?;
    let cwd = h.work("wait-cwd");
    fs::create_dir_all(&cwd)?;
    assert_ok(&h.call("session.open", &json!({ "name": "main" }))?)?;
    assert_ok(&h.call("session.set", &json!({ "name": "main", "cwd": pstr(&cwd)? }))?)?;

    // §19: relative path against the session cwd; met when created.
    let target = cwd.join("created.txt");
    let writer_path = target.clone();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        let _ = fs::write(&writer_path, b"now here\n");
    });
    let r = call_wait(
        &h,
        json!({ "any": [{ "file": "created.txt", "exists": true }], "session": "main", "wait_ms": 3000 }),
    )?;
    writer.join().map_err(|_| "writer panicked")?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "relative path must resolve against the session cwd: {r}");
    assert_eq!(conditions(&r)?[0]["state"], "met", "{r}");

    // §19: `exists: false` is met once the path is removed.
    let remover_path = target.clone();
    let remover = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        let _ = fs::remove_file(&remover_path);
    });
    let r = call_wait(
        &h,
        json!({ "any": [{ "file": "created.txt", "exists": false }], "session": "main", "wait_ms": 3000 }),
    )?;
    remover.join().map_err(|_| "remover panicked")?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    assert_eq!(conditions(&r)?[0]["state"], "met", "{r}");

    // §19: with `grep`, the text is masked as `fs.read` would mask it.
    let token = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    let source = h.work("grep.txt");
    let long_tail = "x".repeat(240);
    let content = format!("first line\ntoken={token}\nREADY marker\nLONG {long_tail}\n");
    fs::write(&source, &content)?;
    let source_s = pstr(&source)?;

    let r = call_wait(&h, json!({ "any": [{ "file": source_s, "grep": "ghp_" }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "the raw token prefix must not be matchable: {r}");
    assert_eq!(conditions(&r)?[0]["state"], "not_met", "{r}");

    let r = call_wait(&h, json!({ "any": [{ "file": source_s, "grep": "REDACTED" }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "met", "{r}");
    assert_eq!(cs[0]["line"]["n"], 2, "{r}");
    let line = cs[0]["line"]["text"].as_str().ok_or("line text")?;
    assert!(line.starts_with("token=[REDACTED:"), "{line:?}");
    assert!(!line.contains(&token) && !line.contains("ghp_"), "masked token leaked: {line:?}");

    // §19: `line` text is shortened to 200 characters with `…`.
    let r = call_wait(&h, json!({ "any": [{ "file": source_s, "grep": "^LONG" }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["line"]["n"], 4, "{r}");
    let long_line = cs[0]["line"]["text"].as_str().ok_or("long line")?;
    assert_eq!(long_line.chars().count(), 201, "{long_line:?}");
    assert!(long_line.ends_with('…'), "{long_line:?}");
    assert_eq!(long_line.chars().take(200).collect::<String>(), format!("LONG {}", "x".repeat(195)));

    // §19: a file over 16 MiB never matches.
    let big = h.work("big.txt");
    {
        let mut f = fs::File::create(&big)?;
        f.write_all(b"needle\n")?;
        f.set_len(16 * 1024 * 1024 + 1)?;
    }
    let r = call_wait(&h, json!({ "any": [{ "file": pstr(&big)?, "grep": "needle" }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "not_met", "{r}");
    assert_eq!(cs[0]["note"], "too_large", "{r}");
    Ok(())
}

/// §19 `job`: without `grep` met when final with `job_state`; with `grep` met with `line {n, text}` as `job.lines` finds it; `failed` when the job ends without a hit; the call returns early when all conditions failed.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim")]
fn job_final_and_grep() -> R {
    let h = Harness::start()?;
    let final_job = exec_job(&h, json!({ "sh": "echo done", "wait_ms": 5000 }))?;

    // §19: without `grep`, a final job is met with `job_state`.
    let r = call_wait(&h, json!({ "any": [{ "job": final_job }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "met", "{r}");
    assert_eq!(cs[0]["job_state"], "exited", "{r}");

    // §19: with `grep`, `line {n, text}` is the hit of `job.lines` (§12.8).
    let direct = h.call("job.lines", &json!({ "job": final_job, "grep": "^done$", "context": 0, "max_matches": 1 }))?;
    assert_ok(&direct)?;
    let expected_line = &direct["lines"][0];
    assert_eq!(expected_line["hit"], true, "{direct}");
    let r = call_wait(&h, json!({ "any": [{ "job": final_job, "grep": "^done$" }], "wait_ms": 1000 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "met", "{r}");
    assert_eq!(cs[0]["line"]["n"], expected_line["n"], "{r}");
    assert_eq!(cs[0]["line"]["text"], expected_line["text"], "{r}");
    assert_eq!(cs[0]["job_state"], "exited", "{r}");

    // §19: a running job meets `grep` as soon as the line appears.
    let running_job = exec_job(&h, json!({ "sh": "sleep 0.7; echo later-hit", "wait_ms": 0 }))?;
    let r = call_wait(&h, json!({ "any": [{ "job": running_job, "grep": "later-hit" }], "wait_ms": 5000 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["line"]["n"], 1, "{r}");
    assert_eq!(cs[0]["line"]["text"], "later-hit", "{r}");

    // §19: `failed` when the job is final and there is no hit.
    let empty_job = exec_job(&h, json!({ "sh": "echo nothing-matches", "wait_ms": 5000 }))?;
    let r = call_wait(&h, json!({ "any": [{ "job": empty_job, "grep": "NEVER_MATCH" }], "wait_ms": 5000 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "failed", "{r}");
    assert_eq!(cs[0]["job_state"], "exited", "{r}");

    // §19: the call returns early when all conditions failed.
    let started = Instant::now();
    let r = call_wait(
        &h,
        json!({ "any": [{ "job": empty_job, "grep": "A" }, { "job": final_job, "grep": "B" }], "wait_ms": 10000 }),
    )?;
    let wall = started.elapsed();
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    for c in conditions(&r)? {
        assert_eq!(c["state"], "failed", "{r}");
    }
    assert!(wall < Duration::from_secs(2), "all-failed wait took {wall:?}");
    Ok(())
}

/// §19 `pid`: met once the process ended, also while it is an unreaped zombie of the test.
#[test]
#[cfg_attr(windows, ignore = "unix-only: /proc pid probe and POSIX child")]
fn pid_gone_including_zombie() -> R {
    let h = Harness::start()?;
    let mut child = Command::new("sleep").arg("30").stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    let pid = child.id();

    // §19: a running process is not met.
    let r = call_wait(&h, json!({ "any": [{ "pid": pid }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    assert_eq!(conditions(&r)?[0]["state"], "not_met", "{r}");

    // Kill but do not reap: the child is a zombie, which does not run.
    child.kill()?;
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        #[cfg(target_os = "macos")]
        if Command::new("ps").args(["-o", "stat=", "-p", &pid.to_string()]).output()?.stdout.starts_with(b"Z") {
            break;
        }
        let stat = fs::read(format!("/proc/{pid}/stat")).unwrap_or_default();
        let zombie = stat.iter().rposition(|&b| b == b')').is_some_and(|close| {
            stat[close + 1..].iter().find(|b| !b.is_ascii_whitespace()).is_some_and(|&b| b == b'Z')
        });
        if zombie {
            break;
        }
        assert!(Instant::now() < until, "child {pid} never became a zombie: {:?}", String::from_utf8_lossy(&stat));
        std::thread::sleep(Duration::from_millis(10));
    }
    let r = call_wait(&h, json!({ "any": [{ "pid": pid }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "a zombie does not run: {r}");
    assert_eq!(conditions(&r)?[0]["state"], "met", "{r}");

    child.wait()?;
    let r = call_wait(&h, json!({ "any": [{ "pid": pid }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    Ok(())
}

/// §19: `index` is the first met condition in request order when several are met in the same round; with `[{file: <slow>}, {job: <final job>}]` (daemon env `YCH_TEST_SLOW_FILE=<slow>`, debug builds: the probe of that path sleeps 5 s) the call answers `met`, `index: 1` after that round (≤ 1.5 s), condition 0 `not_met` with `note: timeout`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn any_reports_first_met_index() -> R {
    let slow = h_slow_path()?;
    let h = Harness::start_with(Opts {
        daemon_env: vec![("YCH_TEST_SLOW_FILE".to_owned(), pstr(&slow)?)],
        ..Default::default()
    })?;
    let job = exec_job(&h, json!({ "sh": "true", "wait_ms": 5000 }))?;

    // Both met in the same (first) round: index is the lowest in request order.
    let pid = gone_pid()?;
    let r = call_wait(&h, json!({ "any": [{ "pid": pid }, { "job": job }], "wait_ms": 5000 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    assert_eq!(r["index"], 0, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "met", "{r}");
    assert_eq!(cs[1]["state"], "met", "{r}");

    let started = Instant::now();
    let r = call_wait(&h, json!({ "any": [{ "file": pstr(&slow)? }, { "job": job }], "wait_ms": 5000 }))?;
    let wall = started.elapsed();
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    assert_eq!(r["index"], 1, "{r}");
    assert!(wall <= Duration::from_millis(1500), "first round took {wall:?}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "not_met", "{r}");
    assert_eq!(cs[0]["note"], "timeout", "{r}");
    assert_eq!(cs[1]["state"], "met", "{r}");
    Ok(())
}

fn h_slow_path() -> Res<std::path::PathBuf> {
    // The daemon needs the path before it starts, so it lives in its own
    // temp dir rather than under the harness.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ych-p3-06-slow-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir)?;
    let path = dir.join("slow-file");
    fs::write(&path, b"slow\n")?;
    Ok(path)
}

/// §19: unmet conditions (including an HTTP probe to an address that never answers) return `met: false` within `wait_ms` + 0.5 s, `elapsed_ms` ≥ `wait_ms`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn returns_by_the_deadline() -> R {
    let h = Harness::start()?;
    // A listener that only listens and never accepts: connections wait forever.
    let never = TcpListener::bind("127.0.0.1:0")?;
    let port = never.local_addr()?.port();
    let missing = h.work("does-not-exist");
    let started = Instant::now();
    let r = call_wait(
        &h,
        json!({
            "any": [
                { "http": format!("http://127.0.0.1:{port}/") },
                { "file": pstr(&missing)? }
            ],
            "wait_ms": 2500
        }),
    )?;
    let wall = started.elapsed();
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    let elapsed = r["elapsed_ms"].as_u64().ok_or("elapsed_ms")?;
    assert!(elapsed >= 2500, "elapsed_ms {elapsed} must reach wait_ms: {r}");
    assert!(wall <= Duration::from_millis(2500 + 500), "call took {wall:?}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "not_met", "{r}");
    assert_eq!(cs[0]["note"], "timeout", "{r}");
    assert_eq!(cs[1]["state"], "not_met", "{r}");
    drop(never);
    Ok(())
}

/// §19: invalid pattern → `400` with `detail {reason: pattern, index}`; unknown job → `404` with `detail.index`; 0 or 17 conditions, invalid field combinations → `400`; unknown field in a condition → `400 unknown_field`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn bad_requests() -> R {
    let h = Harness::start()?;
    let file = h.work("bad.txt");
    fs::write(&file, b"x\n")?;
    let file_s = pstr(&file)?;

    // Invalid patterns name the index; validation happens before any probe.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let body = json!({ "any": [{ "tcp": format!("127.0.0.1:{port}") }, { "file": file_s, "grep": "(" }] });
    let r = call_wait(&h, body)?;
    assert_eq!(err_code(&r), Some("bad_request"), "{r}");
    assert_eq!(r["error"]["detail"]["reason"], "pattern", "{r}");
    assert_eq!(r["error"]["detail"]["index"], 1, "{r}");
    assert_no_connection(&listener)?;
    let r = call_wait(&h, json!({ "any": [{ "file": file_s, "grep": "(" }] }))?;
    assert_eq!(err_code(&r), Some("bad_request"), "{r}");
    assert_eq!(r["error"]["detail"]["reason"], "pattern", "{r}");
    assert_eq!(r["error"]["detail"]["index"], 0, "{r}");
    // Patterns are checked before job existence.
    let r = call_wait(&h, json!({ "any": [{ "job": "j999999", "grep": "[" }] }))?;
    assert_eq!(err_code(&r), Some("bad_request"), "{r}");
    assert_eq!(r["error"]["detail"]["index"], 0, "{r}");

    // Unknown job: 404 with detail.index.
    let r = call_wait(&h, json!({ "any": [{ "job": "j999999" }] }))?;
    assert_eq!(err_code(&r), Some("not_found"), "{r}");
    assert_eq!(r["error"]["detail"]["index"], 0, "{r}");
    let r = call_wait(&h, json!({ "any": [{ "file": file_s }, { "job": "j999999" }] }))?;
    assert_eq!(err_code(&r), Some("not_found"), "{r}");
    assert_eq!(r["error"]["detail"]["index"], 1, "{r}");

    // Invalid URLs: only http:// and https://, no user info, valid host/port.
    for url in [
        "ftp://example.com/",
        "http://user:pw@127.0.0.1/",
        "http://127.0.0.1:0/",
        "http:///x",
        "http://[zz]/",
        "http://[]/",
        "http://host:1:2/",
        "http://127.0.0.1:70000/",
    ] {
        let r = call_wait(&h, json!({ "any": [{ "http": url }] }))?;
        assert_eq!(err_code(&r), Some("bad_request"), "{url} → {r}");
    }

    // Condition count and field combinations.
    assert_eq!(err_code(&call_wait(&h, json!({ "any": [] }))?), Some("bad_request"));
    let seventeen: Vec<Value> = (0..17).map(|_| json!({ "pid": 0 })).collect();
    let r = call_wait(&h, json!({ "any": seventeen }))?;
    assert_eq!(err_code(&r), Some("bad_request"), "{r}");
    for cond in [
        json!({ "tcp": "127.0.0.1:1", "file": file_s }),
        json!({ "pid": 1, "status": [200] }),
        json!({ "job": "j999999", "exists": true }),
        json!({ "file": file_s, "status": [200] }),
        json!({ "file": file_s, "exists": false, "grep": "x" }),
        json!({ "file": file_s, "grep": null }),
        json!({ "pid": 1, "tcp": "127.0.0.1:1" }),
    ] {
        let r = call_wait(&h, json!({ "any": [cond.clone()] }))?;
        assert_eq!(err_code(&r), Some("bad_request"), "{cond} → {r}");
    }

    // Unknown field inside a condition and at the top level.
    let r = call_wait(&h, json!({ "any": [{ "file": file_s, "bogus": 1 }] }))?;
    assert_eq!(err_code(&r), Some("unknown_field"), "{r}");
    assert_eq!(r["error"]["detail"]["field"], "bogus", "{r}");
    let r = call_wait(&h, json!({ "any": [{ "pid": 0 }], "bogus": 1 }))?;
    assert_eq!(err_code(&r), Some("unknown_field"), "{r}");
    Ok(())
}

/// §19: a local probe that blocks (`{file: <slow>}` with `YCH_TEST_SLOW_FILE`) gives up after 1 s (`note: timeout`); with `wait_ms: 3000` the call returns `met: false` by 3.5 s; a FIFO with `grep` is `not_met` with `note: not_file` at once (never opened).
#[test]
#[cfg_attr(windows, ignore = "unix-only: FIFO and POSIX shim")]
fn slow_local_probe_is_bounded() -> R {
    let slow = h_slow_path()?;
    let slow_s = pstr(&slow)?;
    let h = Harness::start_with(Opts {
        daemon_env: vec![("YCH_TEST_SLOW_FILE".to_owned(), slow_s.clone())],
        ..Default::default()
    })?;

    // §19: one local probe gives up after WAIT_LOCAL_MS (1 s).
    let started = Instant::now();
    let r = call_wait(&h, json!({ "any": [{ "file": slow_s }], "wait_ms": 0 }))?;
    let wall = started.elapsed();
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    assert_eq!(conditions(&r)?[0]["state"], "not_met", "{r}");
    assert_eq!(conditions(&r)?[0]["note"], "timeout", "{r}");
    assert!(wall >= Duration::from_millis(900), "gave up too early: {wall:?}");
    assert!(wall <= Duration::from_millis(2000), "local probe took {wall:?}");

    // §19: later rounds are cut at wait_ms (3000), also with the probe still
    // running in the background.
    let started = Instant::now();
    let r = call_wait(&h, json!({ "any": [{ "file": slow_s }], "wait_ms": 3000 }))?;
    let wall = started.elapsed();
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    assert!(wall <= Duration::from_millis(3500), "call took {wall:?}");
    assert_eq!(conditions(&r)?[0]["note"], "timeout", "{r}");

    // §19: a FIFO with `grep` is never opened: `note: not_file` at once.
    let fifo = h.work("wait.fifo");
    let status = Command::new("mkfifo").arg(&fifo).status()?;
    assert!(status.success(), "mkfifo failed: {status}");
    let started = Instant::now();
    let r = call_wait(&h, json!({ "any": [{ "file": pstr(&fifo)?, "grep": "x" }], "wait_ms": 0 }))?;
    let wall = started.elapsed();
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "not_met", "{r}");
    assert_eq!(cs[0]["note"], "not_file", "{r}");
    assert!(wall < Duration::from_millis(800), "FIFO probe was not immediate: {wall:?}");
    Ok(())
}

/// §19: `wait_ms: 0` runs exactly one round: a met condition is reported, an unmet one answers `met: false` within 2.5 s.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn zero_wait_runs_one_round() -> R {
    let h = Harness::start()?;
    let file = h.work("met.txt");
    fs::write(&file, b"yes\n")?;
    let r = call_wait(&h, json!({ "any": [{ "file": pstr(&file)? }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    assert_eq!(r["index"], 0, "{r}");

    // §19: the first round always runs to its end (an HTTP probe waits 2 s).
    let never = TcpListener::bind("127.0.0.1:0")?;
    let port = never.local_addr()?.port();
    let started = Instant::now();
    let r = call_wait(&h, json!({ "any": [{ "http": format!("http://127.0.0.1:{port}/") }], "wait_ms": 0 }))?;
    let wall = started.elapsed();
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    assert_eq!(conditions(&r)?[0]["state"], "not_met", "{r}");
    assert_eq!(conditions(&r)?[0]["note"], "timeout", "{r}");
    assert!(wall <= Duration::from_millis(2500), "one round took {wall:?}");
    assert!(wall >= Duration::from_millis(1900), "HTTP probe limit (2 s) not respected: {wall:?}");
    drop(never);
    Ok(())
}

/// §19 round timing: with `YCH_TEST_SLOW_FILE` making condition 0 take 1 s (limit reached), round 2 starts when round 1 ends, not 500 ms after it started: a `pid` condition for a process the test kills at 1.2 s is reported `met` within 2.2 s, `elapsed_ms` < 2500.
#[test]
#[cfg_attr(windows, ignore = "unix-only: /proc pid probe and POSIX shim")]
fn rounds_start_after_the_previous_one_ends() -> R {
    let slow = h_slow_path()?;
    let slow_s = pstr(&slow)?;
    let h = Harness::start_with(Opts {
        daemon_env: vec![("YCH_TEST_SLOW_FILE".to_owned(), slow_s.clone())],
        ..Default::default()
    })?;
    let child = Command::new("sleep").arg("30").stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    let pid = child.id();

    let started = Instant::now();
    let killer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1200));
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
    });
    let r = call_wait(&h, json!({ "any": [{ "file": slow_s }, { "pid": pid }], "wait_ms": 10000 }))?;
    let wall = started.elapsed();
    killer.join().map_err(|_| "killer panicked")?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    assert_eq!(r["index"], 1, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "not_met", "{r}");
    assert_eq!(cs[0]["note"], "timeout", "{r}");
    assert_eq!(cs[1]["state"], "met", "{r}");
    assert!(wall <= Duration::from_millis(2200), "met reported after {wall:?}");
    let elapsed = r["elapsed_ms"].as_u64().ok_or("elapsed_ms")?;
    assert!(elapsed < 2500, "elapsed_ms {elapsed}: {r}");
    Ok(())
}

/// §19: when conditions 0 and 1 are both met in the same round and condition 0's probe is the slower one, `index` is 0; a later round still running at `wait_ms` is cut (`met: false`, by `wait_ms` + 0.5 s).
#[test]
#[cfg_attr(windows, ignore = "unix-only: /proc pid probe and POSIX shim")]
fn same_round_lowest_index_and_cut_round() -> R {
    let h = Harness::start()?;
    // §19: both met in the same round, condition 0 slower -> index 0.
    let (port, seen, server) = spawn_http_server(
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
        Duration::from_millis(300),
    )?;
    let pid = gone_pid()?;
    let started = Instant::now();
    let r = call_wait(
        &h,
        json!({ "any": [{ "http": format!("http://127.0.0.1:{port}/") }, { "pid": pid }], "wait_ms": 0 }),
    )?;
    let wall = started.elapsed();
    server.join().map_err(|_| "slow HTTP server panicked")?;
    assert_ok(&r)?;
    assert_eq!(seen.lock().expect("seen lock").len(), 1, "slow server request");
    assert_eq!(r["met"], true, "{r}");
    assert_eq!(r["index"], 0, "the slower condition 0 must still win: {r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "met", "{r}");
    assert_eq!(cs[0]["status"], 200, "{r}");
    assert_eq!(cs[1]["state"], "met", "{r}");
    assert!(wall >= Duration::from_millis(250), "round did not wait for condition 0: {wall:?}");

    // §19: a later round still running at wait_ms is cut at wait_ms.
    let never = TcpListener::bind("127.0.0.1:0")?;
    let never_port = never.local_addr()?.port();
    let started = Instant::now();
    let r = call_wait(&h, json!({ "any": [{ "http": format!("http://127.0.0.1:{never_port}/") }], "wait_ms": 2500 }))?;
    let wall = started.elapsed();
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "not_met", "{r}");
    assert_eq!(cs[0]["note"], "timeout", "{r}");
    assert!(wall <= Duration::from_millis(2500 + 500), "cut round took {wall:?}");
    let elapsed = r["elapsed_ms"].as_u64().ok_or("elapsed_ms")?;
    assert!(elapsed >= 2500, "elapsed_ms {elapsed}: {r}");
    drop(never);
    Ok(())
}

/// §19 `file` grep: line numbers and text come from the same masked lines as
/// `fs.read` (a multi-line PEM does not renumber later lines); an empty file
/// and a trailing LF produce no extra empty line; UTF-16LE with BOM decodes.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn file_grep_line_numbers_and_edges() -> R {
    let h = Harness::start()?;

    // Multi-line masked block on lines 9-11; line 12 keeps its number.
    let pem_body = "U0VDUkVUQk9EWUxJTkUwMTIzNDU2Nzg5QUJDREVGR0g=";
    let begin = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");
    let end = concat!("-----END ", "RSA PRIVATE KEY-----");
    let pem = format!("{begin}\n{pem_body}\n{end}");
    let mut lines: Vec<String> = (1..=8).map(|i| format!("line{i}")).collect();
    lines.push(pem);
    lines.push("line12".to_owned());
    let path = h.work("wait-masked.txt");
    fs::write(&path, lines.join("\n") + "\n")?;
    let path_s = pstr(&path)?;
    let direct = h.call("fs.read", &json!({ "path": path_s, "from": 12, "to": 12 }))?;
    assert_ok(&direct)?;
    assert_eq!(direct["from"], 12, "{direct}");
    let r = call_wait(&h, json!({ "any": [{ "file": path_s, "grep": "^line12$" }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "met", "{r}");
    assert_eq!(cs[0]["line"]["n"], direct["from"], "line number must match fs.read: {r}");
    assert_eq!(cs[0]["line"]["text"], "line12", "{r}");

    // Empty file: no lines at all, so ^$ never matches.
    let empty = h.work("wait-empty.txt");
    fs::write(&empty, b"")?;
    let r = call_wait(&h, json!({ "any": [{ "file": pstr(&empty)?, "grep": "^$" }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "empty file has no line: {r}");
    assert_eq!(conditions(&r)?[0]["state"], "not_met", "{r}");

    // A trailing LF does not create an extra empty line; an interior empty line does.
    let trailing = h.work("wait-trailing.txt");
    fs::write(&trailing, b"a\n")?;
    let r = call_wait(&h, json!({ "any": [{ "file": pstr(&trailing)?, "grep": "^$" }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "\"a\\n\" has only line 1: {r}");
    assert_eq!(conditions(&r)?[0]["state"], "not_met", "{r}");

    let interior = h.work("wait-interior.txt");
    fs::write(&interior, b"a\n\nb")?;
    let r = call_wait(&h, json!({ "any": [{ "file": pstr(&interior)?, "grep": "^$" }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["line"]["n"], 2, "{r}");
    assert_eq!(cs[0]["line"]["text"], "", "{r}");

    // UTF-16LE with BOM is decoded like fs.read before matching.
    let utf16 = h.work("wait-utf16.txt");
    let mut bytes = vec![0xFF, 0xFE];
    for unit in "alpha\nready\n".encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(&utf16, bytes)?;
    let r = call_wait(&h, json!({ "any": [{ "file": pstr(&utf16)?, "grep": "^ready$" }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], true, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["line"]["n"], 2, "{r}");
    assert_eq!(cs[0]["line"]["text"], "ready", "{r}");
    Ok(())
}

/// §19 `https`: probes accept TLS 1.3 and TLS 1.2-only servers.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn https_accepts_tls12_and_tls13() -> R {
    let h = Harness::start()?;
    let response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
    for versions in [&[&rustls::version::TLS13][..], &[&rustls::version::TLS12][..]] {
        let server = TlsServer::start(versions, response.clone())?;
        let url = format!("https://127.0.0.1:{}/", server.port);
        let r = call_wait(&h, json!({ "any": [{ "http": url }], "wait_ms": 0 }))?;
        assert_ok(&r)?;
        assert_eq!(r["met"], true, "{url} (TLS versions {versions:?}): {r}");
        let cs = conditions(&r)?;
        assert_eq!(cs[0]["state"], "met", "{r}");
        assert_eq!(cs[0]["status"], 200, "{r}");
    }
    Ok(())
}

/// §19 status line: only `HTTP/1.0`/`HTTP/1.1`, one space and a 100-599 code
/// followed by a space or end of line; a bad line is `note: http`. A later
/// hanging round keeps the status of the last real response.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn http_status_line_and_status_across_rounds() -> R {
    let h = Harness::start()?;

    let bad = RecordingServer::start_raw("HTTP/9.9 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    let url = format!("http://127.0.0.1:{}/", bad.port);
    let r = call_wait(&h, json!({ "any": [{ "http": url }], "wait_ms": 0 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "not_met", "{r}");
    assert_eq!(cs[0]["note"], "http", "{r}");
    assert!(cs[0].get("status").is_none(), "{r}");
    drop(bad);

    let flaky = RecordingServer::start_first_then_silent(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )?;
    let url = format!("http://127.0.0.1:{}/", flaky.port);
    let r = call_wait(&h, json!({ "any": [{ "http": url, "status": [200] }], "wait_ms": 3000 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    let cs = conditions(&r)?;
    assert_eq!(cs[0]["state"], "not_met", "{r}");
    assert_eq!(cs[0]["note"], "timeout", "{r}");
    assert_eq!(cs[0]["status"], 503, "status must survive later timeout rounds: {r}");
    Ok(())
}

/// §19 concurrency and rounds: probes start in parallel; a hanging probe is
/// not restarted until it ends; the next round starts 500 ms after the
/// previous round's start, max with its end.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn network_probes_concurrency_and_round_spacing() -> R {
    let h = Harness::start()?;

    // (a) Two http conditions to silent servers connect at nearly the same time.
    let a = RecordingServer::start_silent()?;
    let b = RecordingServer::start_silent()?;
    let r = call_wait(
        &h,
        json!({
            "any": [
                { "http": format!("http://127.0.0.1:{}/", a.port) },
                { "http": format!("http://127.0.0.1:{}/", b.port) }
            ],
            "wait_ms": 0
        }),
    )?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    let ta = a.accept_times();
    let tb = b.accept_times();
    assert_eq!(ta.len(), 1, "a accepts: {ta:?}");
    assert_eq!(tb.len(), 1, "b accepts: {tb:?}");
    let diff = if ta[0] >= tb[0] { ta[0] - tb[0] } else { tb[0] - ta[0] };
    assert!(diff < Duration::from_millis(100), "first accepts differed by {diff:?}");
    drop(a);
    drop(b);

    // (b) One silent condition, wait_ms 5000: the second accept is ~2 s
    // after the first (when the first round's 2 s limit ended).
    let one = RecordingServer::start_silent()?;
    let r = call_wait(&h, json!({ "any": [{ "http": format!("http://127.0.0.1:{}/", one.port) }], "wait_ms": 5000 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    let times = one.accept_times();
    assert!(times.len() >= 2, "accepts: {times:?}");
    assert!(times[1] - times[0] >= Duration::from_millis(1900), "second accept after {:?}", times[1] - times[0]);
    drop(one);

    // (c) Fast 500 server, status [200], wait_ms 1200: rounds at 0, 500, 1000 ms.
    let fast = RecordingServer::start_status(500)?;
    let r = call_wait(
        &h,
        json!({
            "any": [{ "http": format!("http://127.0.0.1:{}/", fast.port), "status": [200] }],
            "wait_ms": 1200
        }),
    )?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    let times = fast.accept_times();
    assert_eq!(times.len(), 3, "accepts: {times:?}");
    for pair in times.windows(2) {
        assert!(pair[1] - pair[0] >= Duration::from_millis(450), "round interval {:?}", pair[1] - pair[0]);
    }
    Ok(())
}

/// §19: a slow blocking file probe is started only once per call while it is
/// still running (debug hook appends one line per start to `<path>.starts`).
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn slow_file_probe_starts_once() -> R {
    let slow = h_slow_path()?;
    let slow_s = pstr(&slow)?;
    let h = Harness::start_with(Opts {
        daemon_env: vec![("YCH_TEST_SLOW_FILE".to_owned(), slow_s.clone())],
        ..Default::default()
    })?;
    let r = call_wait(&h, json!({ "any": [{ "file": slow_s }], "wait_ms": 3000 }))?;
    assert_ok(&r)?;
    assert_eq!(r["met"], false, "{r}");
    assert_eq!(conditions(&r)?[0]["note"], "timeout", "{r}");
    let starts_path = format!("{slow_s}.starts");
    let starts = fs::read_to_string(&starts_path).map_err(|e| format!("{starts_path}: {e}"))?;
    assert_eq!(starts.lines().count(), 1, "slow file probe started more than once: {starts:?}");
    Ok(())
}

/// §19: role check happens before validation, so `ro` with an invalid pattern
/// plus `tcp` gets 403 and probes nothing.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn forbidden_role_beats_validation_and_probes_nothing() -> R {
    let slow = h_slow_path()?;
    let slow_s = pstr(&slow)?;
    let h = Harness::start_with(Opts {
        bearer: true,
        daemon_env: vec![("YCH_TEST_SLOW_FILE".to_owned(), slow_s.clone())],
        ..Default::default()
    })?;
    let ro = bearer_auth(&h, "ro", " role=ro")?;
    let target = RecordingServer::start_silent()?;
    let body = json!({
        "any": [
            { "file": slow_s, "grep": "(" },
            { "tcp": format!("127.0.0.1:{}", target.port) }
        ]
    });
    let (status, v) = raw_call(&h, &ro, "wait", &body)?;
    assert_eq!(status, 403, "{v}");
    assert_eq!(err_code(&v), Some("forbidden"), "{v}");
    assert!(!Path::new(&format!("{slow_s}.starts")).exists(), "the file probe ran despite 403");
    std::thread::sleep(Duration::from_millis(100));
    assert!(target.accept_times().is_empty(), "a tcp probe connected despite 403");
    Ok(())
}

/// §19: when the handler is cancelled (client disconnects), its network probe
/// tasks are aborted and the connection is closed.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn client_disconnect_closes_probe_connection() -> R {
    let h = Harness::start()?;
    let target = RecordingServer::start_silent()?;
    let url = format!("http://127.0.0.1:{}/", target.port);
    let mut child = h.spawn_call("wait", &json!({ "any": [{ "http": url }], "wait_ms": 10000 }))?;
    let until = Instant::now() + Duration::from_secs(3);
    while target.accept_times().is_empty() {
        assert!(Instant::now() < until, "the probe never connected");
        std::thread::sleep(Duration::from_millis(10));
    }
    let accepted = target.accept_times()[0];
    std::thread::sleep(Duration::from_millis(300));
    let kill = child.kill();
    assert!(kill.is_ok(), "kill CLI failed: {kill:?}");
    let waited = child.wait();
    assert!(waited.is_ok(), "wait CLI failed: {waited:?}");
    let until = accepted + Duration::from_millis(2500);
    while target.eof_times().is_empty() && target.read_errors().is_empty() {
        assert!(Instant::now() < until, "server saw neither EOF nor a read error within 2.5 s after accept");
        std::thread::sleep(Duration::from_millis(10));
    }
    let errors = target.read_errors();
    assert!(errors.is_empty(), "server saw read errors instead of EOF: {errors:?}");
    let eofs = target.eof_times();
    assert_eq!(eofs.len(), 1, "expected exactly one EOF after accept: {eofs:?}");
    let eof = eofs[0];
    assert!(eof <= accepted + Duration::from_millis(2500), "EOF after {:?}", eof - accepted);
    Ok(())
}

/// §19 "no writes": a `wait` request creates and writes no file or directory.
/// After removing `<state_dir>/sessions`, tcp, job, pid, absolute-path file
/// and relative-path file waits all answer 200; the relative path resolves
/// against home (no session exists) and hits a file prepared there; the
/// sessions directory still does not exist afterwards.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim/daemon")]
fn wait_writes_nothing() -> R {
    let home = tempfile::tempdir()?;
    fs::write(home.path().join("home-file.txt"), b"home\n")?;
    let home_s = pstr(home.path())?;
    let h = Harness::start_with(Opts {
        daemon_env: vec![("HOME".to_owned(), home_s.clone()), ("USERPROFILE".to_owned(), home_s)],
        ..Default::default()
    })?;
    // A finished job for the `job` condition (exec opens the "main" session).
    let job = exec_job(&h, json!({ "sh": "true", "wait_ms": 5000 }))?;

    let sessions = h.state_dir().join("sessions");
    let mut entries = Vec::new();
    for entry in fs::read_dir(&sessions)? {
        entries.push(entry?.file_name().to_string_lossy().into_owned());
    }
    entries.sort();
    assert!(
        entries.is_empty() || entries == ["sessions.json"],
        "expected an empty sessions dir or only sessions.json, found {entries:?}"
    );
    fs::remove_dir_all(&sessions)?;
    assert!(!sessions.exists(), "sessions dir must be gone before the waits");

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let tcp = format!("127.0.0.1:{}", listener.local_addr()?.port());
    let pid = gone_pid()?;
    let abs_file = h.work("abs-file.txt");
    fs::write(&abs_file, b"abs\n")?;
    let abs_s = pstr(&abs_file)?;

    let requests = [
        json!({ "any": [{ "tcp": tcp }], "wait_ms": 0 }),
        json!({ "any": [{ "job": job }], "wait_ms": 0 }),
        json!({ "any": [{ "pid": pid }], "wait_ms": 0 }),
        json!({ "any": [{ "file": abs_s }], "wait_ms": 0 }),
        json!({ "any": [{ "file": "home-file.txt" }], "wait_ms": 0 }),
    ];
    for args in requests {
        let r = call_wait(&h, args.clone())?;
        assert_eq!(err_code(&r), None, "{args} → {r}");
        assert_eq!(r["met"], true, "{args} → {r}");
    }
    assert!(!sessions.exists(), "wait created <state_dir>/sessions");
    Ok(())
}
