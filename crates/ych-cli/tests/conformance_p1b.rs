//! P1b acceptance slots. Replace each panic with the card's assertions
//! before removing its ignore attribute. Never count an empty test as green.

include!("../../ych-text/tests/view_vectors.rs");

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use ych_platform::joblog::{self, DEFAULT_HEAD_BYTES, DEFAULT_SEGMENT_BYTES, RotationLimits, STDERR, STDOUT, Writer};
use ych_platform::{EXIT_FILE, ExitInfo};

#[path = "util/port.rs"]
mod port;

type R = Result<(), Box<dyn std::error::Error>>;

const YCH: &str = env!("CARGO_BIN_EXE_ych");

struct DaemonHarness {
    dir: tempfile::TempDir,
    port: u16,
    daemon: Option<Child>,
}

impl DaemonHarness {
    fn start(budget_s: u64) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let port = port::free_port()?;
        let host = dir.path().join("host");
        let client = dir.path().join("client");
        let host_fp = keygen(&host, "host")?;
        let client_fp = keygen(&client, "client")?;
        std::fs::write(host.join("authorized_clients"), format!("{client_fp} name=test role=admin\n"))?;
        std::fs::write(
            host.join("daemon.toml"),
            format!(
                "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
                 authorized_clients = \"authorized_clients\"\n[[listen]]\naddr = \"127.0.0.1:{port}\"\n"
            ),
        )?;
        std::fs::write(
            client.join("config.toml"),
            format!(
                "budget_s = {budget_s}\ncert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n\
                 [hosts.t]\nurl = \"https://127.0.0.1:{port}\"\nfp = \"{host_fp}\"\n"
            ),
        )?;
        let mut h = DaemonHarness { dir, port, daemon: None };
        h.start_daemon()?;
        Ok(h)
    }

    fn start_daemon(&mut self) -> R {
        let child = Command::new(YCH)
            .arg("daemon")
            .arg(self.dir.path().join("host/daemon.toml"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        self.daemon = Some(child);
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::net::TcpStream::connect(("127.0.0.1", self.port)).is_err() {
            if Instant::now() > deadline {
                return Err("daemon did not start".into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    fn job_dir(&self, id: &str) -> PathBuf {
        self.dir.path().join("host/state/jobs").join(id)
    }

    fn seed_finished_job(&self, id: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let dir = self.job_dir(id);
        std::fs::create_dir_all(&dir)?;
        let now = ych_platform::now_ms();
        let meta = serde_json::json!({
            "id": id,
            "cmd": "seeded-rotation-test",
            "cwd": "/",
            "session": "main",
            "client": "test",
            "start_ms": now.saturating_sub(100),
            "shim_pid": 0,
            "shim_start": 0
        });
        ych_platform::write_json_atomic(&dir.join("meta.json"), &meta)?;
        ych_platform::write_json_atomic(
            &dir.join(EXIT_FILE),
            &ExitInfo {
                code: Some(0),
                signal: None,
                timed_out: false,
                end_ms: now,
                error: None,
                stopped: None,
                output_incomplete: false,
            },
        )?;
        Ok(dir)
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("client/config.toml")
    }

    fn ych(&self, args: &[&str], stdin: Option<&str>) -> Result<Output, std::io::Error> {
        self.ych_with_config(&self.config(), args, stdin)
    }

    fn ych_with_config(&self, config: &Path, args: &[&str], stdin: Option<&str>) -> Result<Output, std::io::Error> {
        let mut cmd = Command::new(YCH);
        cmd.env("YCH_CONFIG", config).args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = cmd.spawn()?;
        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            use std::io::Write;
            pipe.write_all(input.as_bytes())?;
        }
        child.wait_with_output()
    }

    fn json(&self, args: &[&str], stdin: Option<&str>) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let mut full = vec!["--json"];
        full.extend_from_slice(args);
        let out = self.ych(&full, stdin)?;
        Ok(serde_json::from_slice(&out.stdout).map_err(|e| format!("{e}: {}", String::from_utf8_lossy(&out.stdout)))?)
    }
}

impl Drop for DaemonHarness {
    fn drop(&mut self) {
        if let Some(mut d) = self.daemon.take() {
            let _ = d.kill();
            let _ = d.wait();
        }
    }
}

fn keygen(dir: &Path, name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new(YCH).args(["keygen", "--name", name, "--out"]).arg(dir).output()?;
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

#[test]
fn redact_vectors() {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use ych_text::redact::{Policy, Redactor};

    #[derive(serde::Deserialize)]
    struct VectorFile {
        input: VectorInput,
        expected: VectorExpected,
    }
    #[derive(serde::Deserialize)]
    struct VectorInput {
        host_key: String,
        scope: String,
        secrets: Vec<String>,
        policy: String,
        chunks: Vec<String>,
    }
    #[derive(serde::Deserialize)]
    struct VectorExpected {
        text: String,
        placeholders: BTreeMap<String, String>,
    }

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/redact");
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .expect("spec/vectors/redact readable")
        .map(|entry| entry.expect("dir entry readable").path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    paths.sort();
    assert!(paths.len() >= 18, "expected 3 baseline + >=15 new vectors, found {}", paths.len());

    for path in paths {
        let name = path.file_name().and_then(|s| s.to_str()).expect("utf-8 filename");
        let raw = fs::read_to_string(&path).expect("vector readable");
        let vec: VectorFile = serde_json::from_str(&raw).expect("valid vector JSON");
        let policy = match vec.input.policy.as_str() {
            "full" => Policy::Full,
            "registered_only" => Policy::RegisteredOnly,
            other => panic!("{name}: unknown policy {other}"),
        };

        let redactor = Redactor::new(&vec.input.secrets, vec.input.host_key.as_bytes());

        // Debug must never leak registered secrets or host_key (spec §14.2).
        let dbg = format!("{redactor:?}");
        for secret in &vec.input.secrets {
            if !secret.is_empty() {
                assert!(!dbg.contains(secret), "{name}: Debug leaked secret");
            }
        }
        assert!(!dbg.contains(&vec.input.host_key), "{name}: Debug leaked host_key");

        let mut streamed = Vec::new();
        redactor.scrub_stream(&vec.input.scope, vec.input.chunks.iter().map(String::as_bytes), policy, |slice| {
            streamed.extend_from_slice(slice)
        });
        let streamed_text = String::from_utf8(streamed).expect("valid UTF-8 stream output");
        assert_eq!(streamed_text, vec.expected.text, "{name}: scrub_stream mismatch (spec §14.1-§14.4)");

        let full_input: String = vec.input.chunks.concat();
        let whole_text = redactor.scrub_text(&vec.input.scope, &full_input, policy);
        assert_eq!(whole_text, vec.expected.text, "{name}: scrub_text mismatch (spec §14.1)");

        let map = redactor.placeholders(&vec.input.scope, &full_input);
        assert_eq!(map, vec.expected.placeholders, "{name}: placeholders mismatch (spec §14.3 / ADR-0006)");

        // Every placeholder ID is lowercase hex of length 4k, and round-trips under Full policy.
        let mut restored = redactor.scrub_text(&vec.input.scope, &full_input, Policy::Full);
        for (id, value) in &map {
            assert!(
                id.len() >= 4
                    && id.len() % 4 == 0
                    && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{name}: invalid placeholder id {id:?}"
            );
            let token = format!("[REDACTED:{id}]");
            assert!(restored.contains(&token), "{name}: Full output missing {token}");
            restored = restored.replace(&token, value);
        }
        assert_eq!(restored, full_input, "{name}: placeholder restoration did not reproduce original text");
    }
}

#[test]
fn redact_chunk_invariance() {
    use std::fs;
    use std::path::Path;
    use ych_text::redact::{Policy, Redactor};

    #[derive(serde::Deserialize)]
    struct VectorFile {
        input: VectorInput,
    }
    #[derive(serde::Deserialize)]
    struct VectorInput {
        host_key: String,
        scope: String,
        secrets: Vec<String>,
        policy: String,
        chunks: Vec<String>,
    }

    fn run_stream(redactor: &Redactor, scope: &str, chunks: &[&[u8]], policy: Policy) -> Vec<u8> {
        let mut out = Vec::new();
        redactor.scrub_stream(scope, chunks.iter().copied(), policy, |slice| {
            out.extend_from_slice(slice);
        });
        out
    }

    fn assert_invariant(label: &str, redactor: &Redactor, scope: &str, input: &[u8], policy: Policy) {
        let expected = run_stream(redactor, scope, &[input], policy);

        // 1-byte chunks
        let singles: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(
            run_stream(redactor, scope, &singles, policy),
            expected,
            "{label}: 1-byte chunks diverged under {policy:?}"
        );

        // Every 2-way split
        for split in 0..=input.len() {
            assert_eq!(
                run_stream(redactor, scope, &[&input[..split], &input[split..]], policy),
                expected,
                "{label}: 2-way split at {split} diverged under {policy:?}"
            );
        }

        // Fixed sizes with empty chunks interspersed
        for size in [2usize, 3, 5, 7, 13, 19] {
            let mut parts: Vec<&[u8]> = vec![b""];
            for chunk in input.chunks(size) {
                parts.push(chunk);
                parts.push(b"");
            }
            assert_eq!(
                run_stream(redactor, scope, &parts, policy),
                expected,
                "{label}: chunk size {size} diverged under {policy:?}"
            );
        }

        // Deterministic pseudo-random multi-splits (64 seeds)
        for seed in 1u64..=64 {
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut parts: Vec<&[u8]> = Vec::new();
            let mut off = 0;
            while off < input.len() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let step = (state as usize) % 20;
                let end = (off + step).min(input.len());
                parts.push(&input[off..end]);
                off = end;
            }
            assert_eq!(
                run_stream(redactor, scope, &parts, policy),
                expected,
                "{label}: seeded split {seed} diverged under {policy:?}"
            );
        }
    }

    // Check every vector under its declared policy and the opposite policy.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/redact");
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .expect("spec/vectors/redact readable")
        .map(|entry| entry.expect("dir entry readable").path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    paths.sort();

    for path in paths {
        let name = path.file_name().and_then(|s| s.to_str()).expect("utf-8 filename");
        let raw = fs::read_to_string(&path).expect("vector readable");
        let vec: VectorFile = serde_json::from_str(&raw).expect("valid vector JSON");
        let declared = match vec.input.policy.as_str() {
            "full" => Policy::Full,
            "registered_only" => Policy::RegisteredOnly,
            other => panic!("{name}: unknown policy {other}"),
        };
        let redactor = Redactor::new(&vec.input.secrets, vec.input.host_key.as_bytes());
        let full = vec.input.chunks.concat();
        assert_invariant(name, &redactor, &vec.input.scope, full.as_bytes(), declared);
    }

    // Adversarial non-UTF-8 binary stream with registered secret & 16-char EOF prefix.
    let secret = "0123456789abcdef_secret_tail";
    let redactor = Redactor::new(&[secret.to_owned()], b"host-key-binary");
    let mut bin = Vec::new();
    bin.extend_from_slice(b"\xff\x00prefix:");
    bin.extend_from_slice(secret.as_bytes());
    bin.extend_from_slice(b":mid\xfe\x80:");
    bin.extend_from_slice(&secret.as_bytes()[..16]);

    for policy in [Policy::RegisteredOnly, Policy::Full] {
        assert_invariant("binary-stream", &redactor, "j99", &bin, policy);
        let out = run_stream(&redactor, "j99", &[&bin], policy);
        assert!(
            !out.windows(16).any(|w| w == &secret.as_bytes()[..16]),
            "binary stream leaked 16-byte secret prefix under {policy:?}"
        );
    }
}

#[cfg(target_os = "linux")]
mod idempotency {
    use super::*;
    use serde_json::Value;
    use std::fs;

    const KEY: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const BODY: &str = r#"{"sh":"echo once","wait_ms":5000}"#;

    // Fixed headers and exact bytes are deliberately outside the stateless CLI API.
    fn post(h: &DaemonHarness, key: &str, body: &str, status: u16) -> Result<Value, Box<dyn std::error::Error>> {
        let out = Command::new("python3")
            .current_dir(h.dir.path())
            .arg("-c")
            .arg(
                r#"
import http.client, ssl, sys
port, key, body = sys.argv[1:]
ctx = ssl.create_default_context(cafile="host/host.cert.pem")
ctx.check_hostname = False
# OpenSSL 3.0 needs PKCS#8 v1. Strip the optional Ed25519 public
# key from ring's v2 test fixture, leaving the private seed unchanged.
import base64, pathlib, tempfile
pem = pathlib.Path("client/client.key.pem").read_text().splitlines()
der = base64.b64decode("".join(pem[1:-1]))
if len(der) == 83 and der[48:50] == b"\x81\x21":
    der = bytes.fromhex("302e020100") + der[5:48]
with tempfile.NamedTemporaryFile() as f:
    f.write(("\n".join([pem[0], base64.b64encode(der).decode(), pem[-1]]) + "\n").encode())
    f.flush()
    ctx.load_cert_chain("client/client.cert.pem", f.name)
c = http.client.HTTPSConnection("127.0.0.1", int(port), context=ctx, timeout=15)
c.request("POST", "/v1/exec", body.encode(), {"Idempotency-Key": key} if key else {})
r = c.getresponse()
print(r.status, r.read().decode())
"#,
            )
            .arg(h.port.to_string())
            .arg(key)
            .arg(body)
            .output()?;
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let response = String::from_utf8(out.stdout)?;
        let (code, json) = response.split_once(' ').ok_or("missing HTTP status")?;
        assert_eq!(code, status.to_string(), "{response}");
        Ok(serde_json::from_str(json)?)
    }

    #[test]
    fn idem_same_key_same_job() -> R {
        let h = DaemonHarness::start(30)?;
        for key in ["", "bad", "81ARZ3NDEKTSV4RRFFQ69G5FAV", "01ARZ3NDEKTSV4RRFFQ69G5FAI"] {
            assert_eq!(post(&h, key, BODY, 400)?["error"]["code"], "bad_request");
        }
        assert_eq!(post(&h, KEY, "{}", 400)?["error"]["code"], "bad_request");
        let first = post(&h, KEY, BODY, 200)?;
        assert_eq!(first["job"], "j1");
        let replay = post(&h, KEY, BODY, 200)?;
        assert_eq!(replay["job"], first["job"]);
        assert_eq!(replay["out"]["view"], "once\n");
        assert!(!h.job_dir("j2").exists());
        Ok(())
    }

    #[test]
    fn idem_survives_daemon_restart() -> R {
        let mut h = DaemonHarness::start(30)?;
        let first = post(&h, KEY, BODY, 200)?;
        let mut daemon = h.daemon.take().ok_or("no daemon")?;
        daemon.kill()?;
        daemon.wait()?;
        h.start_daemon()?;
        let replay = post(&h, KEY, BODY, 200)?;
        assert_eq!(replay["job"], first["job"]);
        assert_eq!(replay["exit"]["code"], 0);
        assert!(!h.job_dir("j2").exists());

        // Another certificate with the same display name has its own scope.
        let mut daemon = h.daemon.take().ok_or("no daemon")?;
        daemon.kill()?;
        daemon.wait()?;
        let client = h.dir.path().join("client");
        fs::rename(&client, h.dir.path().join("previous-client"))?;
        let fp = keygen(&client, "client")?;
        fs::write(h.dir.path().join("host/authorized_clients"), format!("{fp} name=test role=admin\n"))?;
        h.start_daemon()?;
        assert_eq!(post(&h, KEY, BODY, 200)?["job"], "j2");
        Ok(())
    }

    #[test]
    fn idem_mismatch_422() -> R {
        let h = DaemonHarness::start(30)?;
        post(&h, KEY, BODY, 200)?;
        for changed in [format!(" {BODY}"), BODY.replace("once", "twice")] {
            let result = post(&h, KEY, &changed, 422)?;
            assert_eq!(result["error"]["code"], "idempotency_mismatch");
            assert_eq!(result["error"]["retry"], false);
        }
        assert!(!h.job_dir("j2").exists());
        Ok(())
    }

    #[test]
    fn idem_concurrent_409() -> R {
        let h = DaemonHarness::start(30)?;
        post(&h, KEY, BODY, 200)?;
        // Recreate the pre-publication window deterministically, then simulate
        // daemon death (lock released without publishing the final metadata).
        let lock = fs::read_dir(h.job_dir("exec"))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "lock"))
            .ok_or("no reservation")?;
        let guard = fs::File::open(lock)?;
        guard.try_lock()?;
        let dir = h.job_dir("j1");
        fs::rename(dir.join("meta.json"), dir.join("pending.json"))?;
        assert_eq!(post(&h, KEY, BODY, 409)?["error"]["code"], "conflict");
        drop(guard);
        let recovered = post(&h, KEY, BODY, 200)?;
        assert_eq!(recovered["job"], "j1");
        assert_eq!(recovered["out"]["view"], "once\n");
        assert!(!h.job_dir("j2").exists());
        Ok(())
    }

    /// spec §10: "argv, subsequent waits and idempotency replays MUST NOT
    /// apply changes" (P1b-03 x P1b-06 integration).
    #[test]
    fn idem_replay_never_reapplies_sticky() -> R {
        let h = DaemonHarness::start(30)?;
        let body = r#"{"sh":"cd / && export YCH_REPLAY_TEST=1","wait_ms":5000}"#;
        let first = post(&h, KEY, body, 200)?;
        assert_eq!(first["sticky"]["cwd"], "/", "{first}");
        // Move the session on, then replay the original request.
        let tmp = std::env::temp_dir().canonicalize()?;
        let set = format!(
            r#"{{"name":"main","cwd":{},"env":{{"YCH_REPLAY_TEST":null}}}}"#,
            Value::from(tmp.to_str().ok_or("tmp")?)
        );
        h.json(&["call", "t", "session.set"], Some(&set))?;
        let replay = post(&h, KEY, body, 200)?;
        assert_eq!(replay["job"], first["job"]);
        assert!(replay.get("sticky").is_none(), "replay applied sticky: {replay}");
        let snap = h.json(&["call", "t", "session.get"], Some(r#"{"name":"main"}"#))?;
        assert_eq!(snap["cwd"], Value::from(tmp.to_str().ok_or("tmp")?), "{snap}");
        assert!(!snap["env"].as_array().ok_or("env")?.iter().any(|n| n == "YCH_REPLAY_TEST"), "{snap}");
        Ok(())
    }

    fn session_names(h: &DaemonHarness) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let list = h.json(&["call", "t", "session.list"], Some("{}"))?;
        Ok(list["sessions"]
            .as_array()
            .ok_or("sessions")?
            .iter()
            .filter_map(|s| s["name"].as_str().map(str::to_owned))
            .collect())
    }

    /// spec §7: a mismatched body returns 422 "with no side effects", so it
    /// must not create the session named in the rejected body.
    #[test]
    fn idem_mismatch_creates_no_session() -> R {
        let h = DaemonHarness::start(30)?;
        post(&h, KEY, r#"{"sh":"true","session":"first","wait_ms":5000}"#, 200)?;
        let result = post(&h, KEY, r#"{"sh":"true","session":"second","wait_ms":5000}"#, 422)?;
        assert_eq!(result["error"]["code"], "idempotency_mismatch");
        let names = session_names(&h)?;
        assert!(names.iter().any(|n| n == "first"), "{names:?}");
        assert!(!names.iter().any(|n| n == "second"), "422 created a session: {names:?}");
        Ok(())
    }

    /// spec §10: close leaves jobs intact; a replay returns the job and must
    /// not recreate the closed session.
    #[test]
    fn idem_replay_after_close_keeps_session_closed() -> R {
        let h = DaemonHarness::start(30)?;
        let body = r#"{"sh":"true","session":"gone","wait_ms":5000}"#;
        let first = post(&h, KEY, body, 200)?;
        let closed = h.json(&["call", "t", "session.close"], Some(r#"{"name":"gone"}"#))?;
        assert_eq!(closed["closed"], true, "{closed}");
        let replay = post(&h, KEY, body, 200)?;
        assert_eq!(replay["job"], first["job"]);
        let names = session_names(&h)?;
        assert!(!names.iter().any(|n| n == "gone"), "replay recreated the session: {names:?}");
        Ok(())
    }

    /// spec §10: changes commit only within the original exec wait. A replay
    /// after that wait expired, with the capture never consumed, applies nothing.
    #[test]
    fn idem_replay_after_expired_wait_applies_nothing() -> R {
        let h = DaemonHarness::start(30)?;
        let body = r#"{"sh":"cd / && export YCH_LATE_TEST=1 && sleep 1","wait_ms":100}"#;
        let first = post(&h, KEY, body, 200)?;
        assert_eq!(first["state"], "running", "{first}");
        assert!(first.get("sticky").is_none(), "{first}");
        let before = h.json(&["call", "t", "session.get"], Some(r#"{"name":"main"}"#))?;
        let job = first["job"].as_str().ok_or("job")?;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let got = h.json(&["call", "t", "job.get"], Some(&serde_json::json!({ "job": job }).to_string()))?;
            if got["state"] == "exited" {
                break;
            }
            assert!(Instant::now() < deadline, "job did not finish: {got}");
            std::thread::sleep(Duration::from_millis(100));
        }
        let replay = post(&h, KEY, body, 200)?;
        assert_eq!(replay["job"], first["job"]);
        assert_eq!(replay["state"], "exited", "{replay}");
        assert_eq!(replay["exit"]["code"], 0, "{replay}");
        assert!(replay.get("sticky").is_none(), "replay applied sticky: {replay}");
        let after = h.json(&["call", "t", "session.get"], Some(r#"{"name":"main"}"#))?;
        assert_eq!(after["cwd"], before["cwd"], "{after}");
        assert!(!after["env"].as_array().ok_or("env")?.iter().any(|n| n == "YCH_LATE_TEST"), "{after}");
        Ok(())
    }

    #[test]
    fn idem_retry_after_disconnect() -> R {
        let mut h = DaemonHarness::start(30)?;
        let marker = h.dir.path().join("runs");
        let script = format!("echo x >> '{}'; sleep 3; echo done", marker.display());
        let mut cli = Command::new(YCH)
            .env("YCH_CONFIG", h.config())
            .args(["--json", "sh", "t"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        use std::io::Write;
        cli.stdin.take().ok_or("no stdin")?.write_all(script.as_bytes())?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while !marker.exists() {
            if Instant::now() >= deadline || cli.try_wait()?.is_some() {
                return Err("job never started".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // The job has performed a side effect, but exec is still waiting.
        let mut daemon = h.daemon.take().ok_or("no daemon")?;
        daemon.kill()?;
        daemon.wait()?;
        h.start_daemon()?;
        let output = cli.wait_with_output()?;
        assert!(output.status.success(), "{output:?}");
        let result: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(result["job"], "j1");
        assert_eq!(result["out"]["view"], "done\n");
        assert_eq!(fs::read_to_string(marker)?, "x\n");
        assert!(!h.job_dir("j2").exists());
        Ok(())
    }
}

/// Spec §13.1–13.2: keep the first 16 MiB (default) for views and two rolling
/// 128 MiB tail segments; cumulative stream/line counts; JobOut.dropped excludes
/// pinned head and omits zero; views never duplicate overlapping bytes or
/// concatenate across a gap; pinned head before a gap is available to views only.
#[test]
fn rotation_keeps_head_and_tail() -> R {
    assert_eq!(DEFAULT_HEAD_BYTES, 16 * 1024 * 1024);
    assert_eq!(DEFAULT_SEGMENT_BYTES, 128 * 1024 * 1024);

    let h = DaemonHarness::start(30)?;

    // j1: rotated job (head=64 B, segment=128 B, total=512 B = 32 lines * 16 B).
    // Two rolling segments hold [256..384) and [384..512); pinned head holds [0..64);
    // discarded gap is [64..256) = 192 B.
    let dir1 = h.seed_finished_job("j1")?;
    let mut w1 = Writer::create_with_limits(&dir1, RotationLimits { head_bytes: 64, segment_bytes: 128 })?;
    let mut all_lines = Vec::new();
    for i in 1..=32u32 {
        let (stream, tag) = if i % 2 == 1 { (STDOUT, "out") } else { (STDERR, "err") };
        let line = format!("L{i:04}-{tag}-12345\n"); // 16 bytes
        assert_eq!(line.len(), 16);
        w1.append(stream, line.as_bytes())?;
        all_lines.push(line);
    }

    let head_res = h.json(&["call", "t", "job.get"], Some(r#"{"job":"j1","view":{"mode":"head","budget":4096}}"#))?;
    let expected_head: String = all_lines[0..4].concat();
    assert_eq!(head_res["out"]["cursor"], 512);
    assert_eq!(head_res["out"]["stdout_bytes"], 256);
    assert_eq!(head_res["out"]["stderr_bytes"], 256);
    assert_eq!(head_res["out"]["lines"], 32);
    assert_eq!(head_res["out"]["oldest_cursor"], 256);
    assert_eq!(head_res["out"]["dropped"], 192);
    assert_eq!(head_res["out"]["truncated"], true);
    assert_eq!(head_res["out"]["view"], expected_head);

    let tail_res = h.json(&["call", "t", "job.get"], Some(r#"{"job":"j1","view":{"mode":"tail","budget":4096}}"#))?;
    let expected_tail: String = all_lines[16..32].concat();
    assert_eq!(tail_res["out"]["cursor"], 512);
    assert_eq!(tail_res["out"]["oldest_cursor"], 256);
    assert_eq!(tail_res["out"]["dropped"], 192);
    assert_eq!(tail_res["out"]["truncated"], true);
    assert_eq!(tail_res["out"]["view"], expected_tail);

    // Pinned head before a gap is available to views only, not job.output.
    let out_res = h.json(&["out", "t", "j1", "--since", "0", "--max", "4096"], None)?;
    assert_eq!(out_res["cursor"], 256);
    assert_eq!(out_res["data"], expected_tail);

    // Non-overlapping view regions preserve original line numbers and stream tags.
    let regions = joblog::read_view_regions(&dir1)?;
    assert_eq!(regions.head.first_line, 1);
    let reg_head: Vec<u8> = regions.head.chunks.iter().flat_map(|c| c.bytes.iter().copied()).collect();
    assert_eq!(reg_head, expected_head.as_bytes());
    let reg_tail = regions.tail.ok_or("expected separate post-gap tail region")?;
    assert_eq!(reg_tail.first_line, 17);
    let reg_tail_bytes: Vec<u8> = reg_tail.chunks.iter().flat_map(|c| c.bytes.iter().copied()).collect();
    assert_eq!(reg_tail_bytes, expected_tail.as_bytes());

    // j2: unrotated job filling exactly two segments (256 B) drops nothing; JobOut.dropped omitted.
    let dir2 = h.seed_finished_job("j2")?;
    let mut w2 = Writer::create_with_limits(&dir2, RotationLimits { head_bytes: 64, segment_bytes: 128 })?;
    for line in &all_lines[0..16] {
        w2.append(STDOUT, line.as_bytes())?;
    }
    let res2 = h.json(&["call", "t", "job.get"], Some(r#"{"job":"j2","view":{"mode":"tail","budget":4096}}"#))?;
    assert_eq!(res2["out"]["cursor"], 256);
    assert_eq!(res2["out"]["oldest_cursor"], 0);
    assert!(res2["out"].get("dropped").is_none(), "zero dropped must be omitted: {res2}");
    assert_eq!(res2["out"]["truncated"], false);
    assert_eq!(res2["out"]["view"], all_lines[0..16].concat());
    Ok(())
}

/// Spec §12 (job.output) & §13.1: clamp since to [oldest_cursor, end], report
/// skipped bytes as dropped without error, omit dropped when not behind, advance
/// next by source bytes consumed while respecting UTF-8 boundaries across segments.
#[test]
fn cursor_behind_reports_dropped() -> R {
    let h = DaemonHarness::start(30)?;
    let dir = h.seed_finished_job("j1")?;
    // head=32 B, segment=64 B. Write 16 UTF-8 lines of 16 bytes each = 256 bytes:
    // seg 0 [0..64) and seg 1 [64..128) evicted; rolling tail is [128..192) + [192..256).
    let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 32, segment_bytes: 64 })?;
    let mut lines = Vec::new();
    for i in 1..=16u32 {
        // "N01-中文-abc\n" -> 4 + 6 + 5 + 1 = 16 bytes exact.
        let line = format!("N{i:02}-中文-abcd\n");
        assert_eq!(line.len(), 16);
        w.append(STDOUT, line.as_bytes())?;
        lines.push(line);
    }
    let expected_tail: String = lines[8..16].concat();
    assert_eq!(expected_tail.len(), 128);

    // 1. since = 0 (< oldest_cursor = 128): succeeds, clamps to 128, dropped = 128.
    let p0 = h.json(&["out", "t", "j1", "--since", "0", "--max", "20"], None)?;
    assert_eq!(p0["cursor"], 128);
    assert_eq!(p0["oldest_cursor"], 128);
    assert_eq!(p0["dropped"], 128);
    assert_eq!(p0["eof"], false);
    let d0 = p0["data"].as_str().ok_or("missing data")?;
    assert!(!d0.contains('\u{FFFD}'));
    assert_eq!(p0["next"], 128 + d0.len() as u64);

    // 2. Partially behind (since = 50): clamps to 128, dropped = 78.
    let p_mid = h.json(&["out", "t", "j1", "--since", "50", "--max", "16"], None)?;
    assert_eq!(p_mid["cursor"], 128);
    assert_eq!(p_mid["oldest_cursor"], 128);
    assert_eq!(p_mid["dropped"], 78);
    assert_eq!(p_mid["data"], lines[8]);
    assert_eq!(p_mid["next"], 144);

    // 3. Exact oldest_cursor (128) + paginated reads across the 192-byte segment boundary
    //    with a page size (17) that lands inside 3-byte UTF-8 characters.
    let mut since: u64 = 128;
    let mut collected = String::new();
    let mut pages = 0;
    loop {
        let since_s = since.to_string();
        let page = h.json(&["out", "t", "j1", "--since", &since_s, "--max", "17"], None)?;
        assert_eq!(page["cursor"], since);
        assert_eq!(page["oldest_cursor"], 128);
        assert!(page.get("dropped").is_none(), "non-behind read must omit dropped: {page}");
        let chunk = page["data"].as_str().ok_or("missing data")?;
        assert!(!chunk.contains('\u{FFFD}'), "UTF-8 split across page/segment boundary: {chunk:?}");
        assert!(chunk.len() <= 17);
        let next = page["next"].as_u64().ok_or("missing next")?;
        assert_eq!(next, since + chunk.len() as u64);
        assert!(next > since, "pagination must make forward progress");
        collected.push_str(chunk);
        since = next;
        pages += 1;
        if page["eof"] == true {
            assert_eq!(since, 256);
            break;
        }
        assert!(pages < 32, "too many pages");
    }
    assert_eq!(collected, expected_tail);
    assert!(pages >= 8);

    // 4. Past-end cursor (since = 9999): clamps to end (256), dropped omitted, empty data, eof = true.
    let past = h.json(&["out", "t", "j1", "--since", "9999", "--max", "64"], None)?;
    assert_eq!(past["cursor"], 256);
    assert_eq!(past["next"], 256);
    assert_eq!(past["oldest_cursor"], 128);
    assert!(past.get("dropped").is_none(), "past-end read must omit dropped: {past}");
    assert_eq!(past["data"], "");
    assert_eq!(past["eof"], true);
    Ok(())
}

/// Where a shell finds itself after `cd /tmp`: a symlink on macOS.
const TMP: &str = if cfg!(target_os = "macos") { "/private/tmp" } else { "/tmp" };

/// Spec §10 + acceptance A2: `sh` mode merges cd and exported environment
/// (a venv activation) into the session; the next call sees the new cwd and
/// `python` resolves to the venv's interpreter.
#[cfg_attr(windows, ignore = "unix-only: POSIX sh creates a venv under /tmp and sources activate")]
#[test]
fn sticky_cd_and_venv() -> R {
    use session_harness::Harness;
    let h = Harness::start(60)?;
    let work = Path::new("/tmp/测试 目录");
    std::fs::create_dir_all(work)?;
    let _ = std::fs::remove_dir_all(work.join(".venv"));

    let first = h.call(
        "exec",
        &serde_json::json!({
            "sh": "cd '/tmp/测试 目录' && python3 -m venv .venv && source .venv/bin/activate",
            "wait_ms": 30000
        }),
    )?;
    assert_eq!(first["state"], "exited", "{first}");
    assert_eq!(first["exit"]["code"], 0, "{first}");
    let sticky = first.get("sticky").ok_or_else(|| format!("sticky missing after cd/activate: {first}"))?;
    assert_eq!(sticky["cwd"], format!("{TMP}/测试 目录"), "{first}");
    let changed = string_list(&sticky["env"]).ok_or_else(|| format!("sticky.env is not a string list: {first}"))?;
    assert!(changed.iter().any(|n| n == "PATH"), "PATH change must be reported: {sticky}");
    assert!(changed.iter().any(|n| n == "VIRTUAL_ENV"), "VIRTUAL_ENV change must be reported: {sticky}");
    assert!(changed.iter().all(|n| !n.contains('=') && !n.contains('/')), "only names, never values: {sticky}");

    let second = h.call(
        "exec",
        &serde_json::json!({
            "sh": "python -c 'import sys;print(sys.prefix)'",
            "wait_ms": 10000
        }),
    )?;
    assert_eq!(second["state"], "exited", "{second}");
    assert_eq!(second["exit"]["code"], 0, "{second}");
    let prefix = second["out"]["view"].as_str().unwrap_or_default().trim();
    assert!(prefix.ends_with("/tmp/测试 目录/.venv"), "second call must run inside the activated venv: {second}");
    assert!(second.get("sticky").is_none(), "an unchanged environment must not commit sticky: {second}");

    let snap = h.call("session.get", &serde_json::json!({"name": "main"}))?;
    assert_eq!(snap["name"], "main", "{snap}");
    assert_eq!(snap["cwd"], format!("{TMP}/测试 目录"), "{snap}");
    let env = string_list(&snap["env"]).ok_or_else(|| format!("snapshot env is not a string list: {snap}"))?;
    assert!(env.iter().any(|n| n == "PATH") && env.iter().any(|n| n == "VIRTUAL_ENV"), "{snap}");
    assert!(snap.get("base_env").is_none(), "base environment must never be exposed: {snap}");
    let untrusted = string_list(&snap["untrusted"]).ok_or("session snapshot untrusted is not a string list")?;
    assert!(untrusted.iter().any(|u| u == "cwd") && untrusted.iter().any(|u| u == "env"), "{snap}");
    Ok(())
}

/// Spec §10: sticky changes commit only when the job finishes within the
/// original exec wait and capture succeeds. Subsequent waits/gets never apply
/// them; explicit exec cwd/env stay local to that launch.
#[cfg_attr(windows, ignore = "unix-only: POSIX sh scripts use sleep, cd /tmp, export and trap")]
#[test]
fn sticky_only_within_first_wait() -> R {
    use session_harness::Harness;
    let h = Harness::start(60)?;
    let initial = h.call("session.open", &serde_json::json!({"name": "s"}))?;
    let initial_cwd = initial["cwd"].as_str().ok_or("initial cwd")?.to_owned();

    // Finishes after the first wait: no sticky, and a later job.wait must not apply it.
    let first = h.call(
        "exec",
        &serde_json::json!({
            "session": "s",
            "sh": "sleep 1; cd /tmp; export YCH_LATE_STICKY=1",
            "wait_ms": 150
        }),
    )?;
    assert_eq!(first["state"], "running", "{first}");
    assert!(first.get("sticky").is_none(), "no sticky while the job is still running: {first}");
    let late_job = first["job"].as_str().ok_or("job id")?.to_owned();
    let done = h.call("job.wait", &serde_json::json!({"job": late_job, "wait_ms": 10000}))?;
    assert_eq!(done["state"], "exited", "{done}");
    assert!(done.get("sticky").is_none(), "job.wait must never apply sticky changes: {done}");
    let after_late = h.call("session.get", &serde_json::json!({"name": "s"}))?;
    assert_eq!(after_late["cwd"], initial_cwd, "cd after the first wait must not stick: {after_late}");
    assert!(!env_names_contain(&after_late, "YCH_LATE_STICKY"), "{after_late}");

    // Finishes within the first wait: sticky commits and is reported.
    let quick = h.call(
        "exec",
        &serde_json::json!({
            "session": "s",
            "sh": "cd /tmp; export YCH_OK_STICKY=yes",
            "wait_ms": 10000
        }),
    )?;
    assert_eq!(quick["state"], "exited", "{quick}");
    let sticky = quick.get("sticky").ok_or_else(|| format!("sticky missing within first wait: {quick}"))?;
    assert_eq!(sticky["cwd"], TMP, "{quick}");
    let changed = string_list(&sticky["env"]).ok_or("sticky.env is not a string list")?;
    assert!(changed.iter().any(|n| n == "YCH_OK_STICKY"), "{sticky}");
    let quick_job = quick["job"].as_str().ok_or("job id")?.to_owned();
    let applied = h.call("session.get", &serde_json::json!({"name": "s"}))?;
    assert_eq!(applied["cwd"], TMP, "{applied}");
    assert!(env_names_contain(&applied, "YCH_OK_STICKY"), "{applied}");

    // Change the session back, then re-observe the already-finished job:
    // neither job.wait nor job.get may reapply its sticky changes.
    let reset =
        h.call("session.set", &serde_json::json!({"name": "s", "cwd": initial_cwd, "env": {"YCH_OK_STICKY": null}}))?;
    assert_eq!(reset["cwd"], initial_cwd, "{reset}");
    let again = h.call("job.wait", &serde_json::json!({"job": quick_job, "wait_ms": 10000}))?;
    assert_eq!(again["state"], "exited", "{again}");
    assert!(again.get("sticky").is_none(), "subsequent wait must not report sticky: {again}");
    let got = h.call("job.get", &serde_json::json!({"job": quick_job}))?;
    assert!(got.get("sticky").is_none(), "job.get must not report sticky: {got}");
    let unchanged = h.call("session.get", &serde_json::json!({"name": "s"}))?;
    assert_eq!(unchanged["cwd"], initial_cwd, "subsequent waits must not reapply cwd: {unchanged}");
    assert!(!env_names_contain(&unchanged, "YCH_OK_STICKY"), "{unchanged}");

    // Capture fails when the script removes the EXIT trap: no sticky commit.
    let broken = h.call(
        "exec",
        &serde_json::json!({
            "session": "s",
            "sh": "trap - 0; cd /tmp; export YCH_NO_CAPTURE=1",
            "wait_ms": 10000
        }),
    )?;
    assert_eq!(broken["state"], "exited", "{broken}");
    assert!(broken.get("sticky").is_none(), "failed capture must not commit sticky: {broken}");
    let after_broken = h.call("session.get", &serde_json::json!({"name": "s"}))?;
    assert_eq!(after_broken["cwd"], initial_cwd, "{after_broken}");
    assert!(!env_names_contain(&after_broken, "YCH_NO_CAPTURE"), "{after_broken}");

    // Explicit exec cwd/env are local to the launch and do not stick when unchanged.
    let local = h.call(
        "exec",
        &serde_json::json!({
            "session": "s",
            "sh": "printf 'cwd=%s env=%s' \"$PWD\" \"$YCH_LOCAL_ONLY\"",
            "cwd": "/tmp",
            "env": {"YCH_LOCAL_ONLY": "local"},
            "wait_ms": 10000
        }),
    )?;
    assert_eq!(local["state"], "exited", "{local}");
    assert!(local.get("sticky").is_none(), "unchanged launch state must not be sticky: {local}");
    let view = local["out"]["view"].as_str().unwrap_or_default();
    assert!(view.contains(&format!("cwd={TMP} ")) && view.contains("env=local"), "{view}");
    let after_local = h.call("session.get", &serde_json::json!({"name": "s"}))?;
    assert_eq!(after_local["cwd"], initial_cwd, "{after_local}");
    assert!(!env_names_contain(&after_local, "YCH_LOCAL_ONLY"), "{after_local}");
    Ok(())
}

/// Spec §10: argv jobs never apply sticky changes, even when the command
/// itself changes directory and exports variables.
#[cfg_attr(windows, ignore = "unix-only: runs sh -c on /tmp")]
#[test]
fn argv_never_sticky() -> R {
    use session_harness::Harness;
    let h = Harness::start(30)?;
    let initial = h.call("session.open", &serde_json::json!({"name": "a"}))?;
    let res = h.call(
        "exec",
        &serde_json::json!({
            "session": "a",
            "argv": ["sh", "-c", "cd /tmp && export YCH_ARGV_STICKY=1"],
            "wait_ms": 10000
        }),
    )?;
    assert_eq!(res["state"], "exited", "{res}");
    assert_eq!(res["exit"]["code"], 0, "{res}");
    assert!(res.get("sticky").is_none(), "argv mode must never report sticky: {res}");
    let after = h.call("session.get", &serde_json::json!({"name": "a"}))?;
    assert_eq!(after["cwd"], initial["cwd"], "argv mode must not change session cwd: {after}");
    assert!(!env_names_contain(&after, "YCH_ARGV_STICKY"), "argv mode must not change session env: {after}");
    Ok(())
}

/// Spec §10: session.* ops, snapshot shape, restart durability, close leaving
/// jobs intact, and late sticky updates neither recreating a closed session
/// nor modifying a same-name replacement.
#[cfg_attr(windows, ignore = "unix-only: expects bash or sh and /tmp paths")]
#[test]
fn session_survives_restart() -> R {
    use session_harness::Harness;
    let mut h = Harness::start(60)?;

    for (op, args) in [
        ("session.get", serde_json::json!({"name": "work"})),
        ("session.set", serde_json::json!({"name": "work", "cwd": "/tmp"})),
    ] {
        let v = h.call(op, &args)?;
        assert_eq!(v["error"]["code"], "not_found", "{op} on absent session: {v}");
    }
    let closed_absent = h.call("session.close", &serde_json::json!({"name": "work"}))?;
    assert_eq!(closed_absent["closed"], false, "{closed_absent}");

    let opened = h.call("session.open", &serde_json::json!({"name": "work"}))?;
    assert_eq!(opened["name"], "work", "{opened}");
    assert!(opened["shell"] == "bash" || opened["shell"] == "sh", "{opened}");
    let home = PathBuf::from(opened["cwd"].as_str().ok_or("initial cwd")?);
    assert!(home.is_dir(), "initial cwd must be home: {opened}");
    assert_eq!(string_list(&opened["env"]), Some(Vec::new()), "new session has no overrides: {opened}");
    assert!(opened.get("base_env").is_none(), "base environment must never be exposed: {opened}");

    // Relative cwd resolves against home; env values are stored but never returned.
    let rel = tempfile::tempdir_in(&home)?;
    let rel_name = rel.path().file_name().and_then(|s| s.to_str()).ok_or("relative dir name")?.to_owned();
    let expected_cwd = rel.path().display().to_string();
    let set = h.call(
        "session.set",
        &serde_json::json!({
            "name": "work",
            "cwd": rel_name,
            "env": {"FOO": "secret-foo-value", "BAR": "secret-bar-value"}
        }),
    )?;
    assert_eq!(set["cwd"], expected_cwd, "{set}");
    assert_eq!(sorted_strings(&set["env"]), vec!["BAR", "FOO"], "{set}");
    let set_text = set.to_string();
    assert!(!set_text.contains("secret-foo-value") && !set_text.contains("secret-bar-value"), "{set_text}");
    assert!(set.get("base_env").is_none(), "{set}");

    let bad = h.call("session.set", &serde_json::json!({"name": "work", "cwd": "no-such-dir-ych-test"}))?;
    assert_eq!(bad["error"]["code"], "bad_request", "invalid cwd must be rejected: {bad}");
    let snap = h.call("session.get", &serde_json::json!({"name": "work"}))?;
    assert_eq!(snap["cwd"], expected_cwd, "failed set must be atomic: {snap}");
    assert_eq!(sorted_strings(&snap["env"]), vec!["BAR", "FOO"], "{snap}");

    let reopened = h.call("session.open", &serde_json::json!({"name": "work"}))?;
    assert_eq!(reopened["cwd"], expected_cwd, "open on existing session must not reset it: {reopened}");
    assert_eq!(sorted_strings(&reopened["env"]), vec!["BAR", "FOO"], "{reopened}");

    // Overrides reach the process; a null entry removes a variable.
    let applied = h.call(
        "exec",
        &serde_json::json!({
            "session": "work",
            "sh": "printf 'foo=%s bar=%s' \"${FOO-unset}\" \"${BAR-unset}\"",
            "wait_ms": 10000
        }),
    )?;
    assert_eq!(applied["state"], "exited", "{applied}");
    let view = applied["out"]["view"].as_str().unwrap_or_default();
    assert!(view.contains("foo=secret-foo-value bar=secret-bar-value"), "{view}");

    let removed = h.call("session.set", &serde_json::json!({"name": "work", "env": {"FOO": null}}))?;
    assert_eq!(sorted_strings(&removed["env"]), vec!["BAR"], "{removed}");
    let without_foo = h.call(
        "exec",
        &serde_json::json!({
            "session": "work",
            "sh": "printf 'foo=%s bar=%s' \"${FOO-unset}\" \"${BAR-unset}\"",
            "wait_ms": 10000
        }),
    )?;
    let view = without_foo["out"]["view"].as_str().unwrap_or_default();
    assert!(view.contains("foo=unset bar=secret-bar-value"), "{view}");

    let listed = h.call("session.list", &serde_json::json!({}))?;
    let sessions = listed["sessions"].as_array().ok_or_else(|| format!("session.list: {listed}"))?;
    let entry = sessions.iter().find(|s| s["name"] == "work").ok_or_else(|| format!("work missing: {listed}"))?;
    assert_eq!(entry["cwd"], expected_cwd, "{entry}");
    assert!(listed["untrusted"].as_array().is_some_and(|u| !u.is_empty()), "{listed}");
    let listed_text = listed.to_string();
    assert!(!listed_text.contains("secret-bar-value"), "list must expose only names: {listed}");

    // Sessions survive a daemon restart and still apply to execs.
    h.stop_daemon();
    h.start_daemon()?;
    let after_restart = h.call("session.get", &serde_json::json!({"name": "work"}))?;
    assert_eq!(after_restart["cwd"], expected_cwd, "{after_restart}");
    assert_eq!(after_restart["shell"], opened["shell"], "{after_restart}");
    assert_eq!(sorted_strings(&after_restart["env"]), vec!["BAR"], "{after_restart}");
    let after_exec = h.call(
        "exec",
        &serde_json::json!({
            "session": "work",
            "sh": "printf 'pwd=%s bar=%s foo=%s path=%s' \"$PWD\" \"$BAR\" \"${FOO-unset}\" \"${PATH:+set}\"",
            "wait_ms": 10000
        }),
    )?;
    assert_eq!(after_exec["state"], "exited", "{after_exec}");
    let view = after_exec["out"]["view"].as_str().unwrap_or_default();
    assert!(
        view.contains(&format!("pwd={expected_cwd} bar=secret-bar-value foo=unset path=set")),
        "restarted session must keep cwd/env/base_env: {view}"
    );
    let kept_job = after_exec["job"].as_str().ok_or("job id")?.to_owned();

    // Closing a session leaves jobs intact.
    let closed = h.call("session.close", &serde_json::json!({"name": "work"}))?;
    assert_eq!(closed["closed"], true, "{closed}");
    let gone = h.call("session.get", &serde_json::json!({"name": "work"}))?;
    assert_eq!(gone["error"]["code"], "not_found", "{gone}");
    let closed_again = h.call("session.close", &serde_json::json!({"name": "work"}))?;
    assert_eq!(closed_again["closed"], false, "{closed_again}");
    let job = h.call("job.get", &serde_json::json!({"job": kept_job}))?;
    assert_eq!(job["job"], kept_job, "close must leave jobs intact: {job}");
    assert_eq!(job["state"], "exited", "{job}");

    // A late update from the first wait of an in-flight job must not recreate
    // a closed session.
    let child = h.spawn_call(
        "exec",
        &serde_json::json!({
            "session": "late_closed",
            "sh": "sleep 1.5; cd /tmp; export YCH_LATE_CLOSED=1",
            "wait_ms": 5000
        }),
    )?;
    wait_for_session(&h, "late_closed")?;
    assert_eq!(h.call("session.close", &serde_json::json!({"name": "late_closed"}))?["closed"], true);
    let res = child_json(child)?;
    assert_eq!(res["state"], "exited", "{res}");
    assert!(res.get("sticky").is_none(), "update after close must not commit: {res}");
    let gone = h.call("session.get", &serde_json::json!({"name": "late_closed"}))?;
    assert_eq!(gone["error"]["code"], "not_found", "late update must not recreate a closed session: {gone}");

    // Nor modify a replacement with the same name.
    let child = h.spawn_call(
        "exec",
        &serde_json::json!({
            "session": "late_replace",
            "sh": "sleep 1.5; cd /tmp; export YCH_LATE_REPLACE=1",
            "wait_ms": 5000
        }),
    )?;
    wait_for_session(&h, "late_replace")?;
    assert_eq!(h.call("session.close", &serde_json::json!({"name": "late_replace"}))?["closed"], true);
    h.call("session.open", &serde_json::json!({"name": "late_replace"}))?;
    let replacement = h.call(
        "session.set",
        &serde_json::json!({"name": "late_replace", "cwd": rel_name, "env": {"KEEP": "replacement"}}),
    )?;
    assert_eq!(replacement["cwd"], expected_cwd, "{replacement}");
    let res = child_json(child)?;
    assert_eq!(res["state"], "exited", "{res}");
    assert!(res.get("sticky").is_none(), "replacement must not receive old sticky updates: {res}");
    let after = h.call("session.get", &serde_json::json!({"name": "late_replace"}))?;
    assert_eq!(after["cwd"], expected_cwd, "replacement cwd must stay intact: {after}");
    assert_eq!(sorted_strings(&after["env"]), vec!["KEEP"], "replacement env must stay intact: {after}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn sudo_secret_never_visible() -> R {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use ych_text::redact::{Policy, Redactor, derive_host_key};

    let h = DaemonHarness::start(15)?;
    let host = h.dir.path().join("host");
    let state = host.join("state");
    let dir = state.join("secrets");
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let path = dir.join("sudo");
    let refused = h.ych(&["secret", "set", "sudo", "--state-dir", state.to_str().ok_or("path")?], Some("pipe\n"))?;
    assert!(!refused.status.success() && !path.exists());

    let secret = "A-long-host-only-\"test\\value";
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?.write_all(secret.as_bytes())?;
    // Use the actual helper and split the output across reads. No password in the request.
    let script = r#"set -e
test "$(command -v sudo)" != /usr/bin/sudo
p=$("$SUDO_ASKPASS" 'Password:')
printf 'start:%s' "$(printf %s "$p" | cut -c1-10)"
sleep .1
printf '%s:end\n' "$(printf %s "$p" | cut -c11-)"
printf 'err:%s\n' "$p" >&2
"#;
    let args = serde_json::json!({"sh":script,"wait_ms":10000});
    let res = h.json(&["call", "t", "exec"], Some(&args.to_string()))?;
    assert_eq!(res["exit"]["code"], 0);
    let job = res["job"].as_str().ok_or("job")?;
    let key = derive_host_key(&std::fs::read(host.join("host.key.pem"))?);
    let marker = Redactor::new(&[secret.into()], &key).scrub_text(job, secret, Policy::RegisteredOnly);
    let log = std::fs::read_to_string(h.job_dir(job).join("out.log"))?;
    let raw = h.json(&["out", "t", job, "--raw"], None)?;
    for text in [&log[..], res["out"]["view"].as_str().ok_or("view")?, raw["data"].as_str().ok_or("data")?] {
        assert_eq!(text.matches(&marker).count(), 2);
        assert!(!text.contains(secret));
    }
    // The two pipes may interleave while the redactors flush their trailing bytes.
    let region = joblog::read_view_regions(&h.job_dir(job))?.head;
    for (stream, expected) in [(STDOUT, format!("start:{marker}:end\n")), (STDERR, format!("err:{marker}\n"))] {
        let bytes: Vec<_> =
            region.chunks.iter().filter(|c| c.stream == stream).flat_map(|c| c.bytes.iter().copied()).collect();
        assert!(bytes == expected.as_bytes());
    }
    for entry in std::fs::read_dir(h.job_dir(job))? {
        let path = entry?.path();
        if path.is_file() {
            assert!(!std::fs::read(path)?.windows(secret.len()).any(|w| w == secret.as_bytes()));
        }
    }
    assert!(!std::fs::read_to_string(state.join("audit.log"))?.contains(secret));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    let denied = h.ych(&["askpass", "--state-dir", state.to_str().ok_or("path")?], None)?;
    assert!(!denied.status.success() && denied.stdout.is_empty());
    Ok(())
}

/// P1b-02c (spec §14.1): registered-secret stream redaction holds back only
/// proper prefixes of registered candidates, so a prompt is visible via
/// `job.get` immediately while the job is still running.
#[cfg(target_os = "linux")]
#[test]
fn registered_secret_does_not_delay_prompt() -> R {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let h = DaemonHarness::start(15)?;
    let state = h.dir.path().join("host/state");
    let dir = state.join("secrets");
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let secret = "X-registered-secret-0123456789abcdef";
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("sudo"))?
        .write_all(secret.as_bytes())?;

    // Warm up the default session before timing exec + job.get.
    let _ = h.json(&["call", "t", "session.open"], Some(r#"{"name":"main"}"#))?;

    let started = Instant::now();
    let args = serde_json::json!({"sh": r#"printf "Continue? [y/N] "; sleep 5"#, "wait_ms": 200});
    let res = h.json(&["call", "t", "exec"], Some(&args.to_string()))?;
    assert_eq!(res["state"], "running", "job should still be sleeping: {res}");
    let job = res["job"].as_str().ok_or("job")?.to_owned();

    let deadline = started + Duration::from_millis(1500);
    let mut saw_prompt = false;
    let mut last_snap = res;
    while Instant::now() < deadline {
        let snap = h.json(&["call", "t", "job.get"], Some(&serde_json::json!({"job": &job}).to_string()))?;
        let view = snap["out"]["view"].as_str().unwrap_or_default();
        if view.contains("Continue? [y/N] ") {
            assert_eq!(snap["state"], "running", "prompt must appear before job exits: {snap}");
            saw_prompt = true;
            break;
        }
        last_snap = snap;
        std::thread::sleep(Duration::from_millis(50));
    }

    let _ = h.json(&["call", "t", "job.signal"], Some(&serde_json::json!({"job": &job, "signal": "KILL"}).to_string()));
    assert!(
        saw_prompt,
        "prompt did not appear in job.get view within 1.5 s while registered secret is active; last: {last_snap}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn noeditor_fails_fast() -> R {
    let h = DaemonHarness::start(15)?;
    let args = serde_json::json!({
        "cwd":h.dir.path(), "wait_ms":10000, "timeout_ms":5000,
        "sh":r#"git init -q && git -c user.name=test -c user.email=test@example.invalid commit --allow-empty"#
    });
    let res = h.json(&["call", "t", "exec"], Some(&args.to_string()))?;
    assert_eq!(res["exit"]["code"], 1);
    assert!(res["out"]["view"].as_str().ok_or("view")?.contains("ych edit"));
    Ok(())
}

/// P1b-08 (spec §14.2, §13.4): pattern redaction runs before shortening and
/// makes view/output fresh; secret values never appear as raw fragments.
#[test]
fn view_redacts_patterns() -> R {
    let h = DaemonHarness::start(30)?;
    let secret = "sk-live-krcr4u6zabcdefghi";
    let token = "BearerSecretValue1234567890";
    let password = "hunter2-password-value";
    let sk_token = "ghp_abcdefghijklmnopqrstuvwxyz";
    let patterns = [secret, token, password, sk_token];

    // j1: short lines rendered whole by the view and returned by job.output.
    let dir1 = h.seed_finished_job("j1")?;
    let mut w1 = Writer::create(&dir1)?;
    let text1 = format!("Authorization: Bearer {token}\napi_key={secret}\npassword={password}\nbare {sk_token}\n");
    w1.append(STDOUT, text1.as_bytes())?;
    drop(w1);
    let res = h.json(&["call", "t", "job.get"], Some(r#"{"job":"j1"}"#))?;
    let view = res["out"]["view"].as_str().ok_or("view")?;
    for p in patterns {
        assert!(!view.contains(p), "secret {p:?} leaked in view: {view}");
    }
    assert!(view.contains("[REDACTED:"), "view must contain placeholders: {view}");
    assert!(res["out"].get("signal_lines").is_none(), "signal_lines must stay internal: {res}");

    let out = h.json(&["call", "t", "job.output"], Some(r#"{"job":"j1"}"#))?;
    let data = out["data"].as_str().ok_or("data")?;
    for p in patterns {
        assert!(!data.contains(p), "secret {p:?} leaked in job.output: {data}");
    }
    assert!(data.contains("[REDACTED:"), "job.output must contain placeholders: {data}");

    // j2: a token split across job.output page boundaries is masked on both
    // sides of the boundary (spec §13.1 last sentence).
    let dir2 = h.seed_finished_job("j2")?;
    let mut w2 = Writer::create(&dir2)?;
    let cross = "prefix sk-CROSSPAGEabcdefghijk tail\n";
    w2.append(STDOUT, cross.as_bytes())?;
    drop(w2);
    let (mut since, mut collected, mut pages) = (0u64, String::new(), 0usize);
    loop {
        let args = format!(r#"{{"job":"j2","since":{since},"max_bytes":17}}"#);
        let page = h.json(&["call", "t", "job.output"], Some(&args))?;
        let chunk = page["data"].as_str().ok_or("data")?;
        assert!(!chunk.contains("CROSSPAGE"), "cross-page secret fragment leaked: {chunk:?}");
        assert!(!chunk.contains("sk-"), "sk- prefix leaked across page boundary: {chunk:?}");
        collected.push_str(chunk);
        let next = page["next"].as_u64().ok_or("next")?;
        assert!(next > since, "page must advance: {page}");
        since = next;
        pages += 1;
        if page["eof"] == true {
            break;
        }
        assert!(pages < 32, "too many pages");
    }
    assert!(!collected.contains("CROSSPAGE"), "secret leaked after reassembly: {collected:?}");
    assert!(!collected.contains("sk-"), "secret leaked after reassembly: {collected:?}");
    assert!(collected.contains("prefix "), "prefix lost: {collected:?}");
    assert!(collected.contains("[REDACTED:"), "cross-page match not masked: {collected:?}");
    assert!(collected.ends_with(" tail\n"), "suffix lost: {collected:?}");

    // j3: a long diagnostic line whose credential is cut by shortening must be
    // redacted before shortening, so no secret fragment survives.
    let dir3 = h.seed_finished_job("j3")?;
    let mut w3 = Writer::create(&dir3)?;
    let long = format!("ERROR {} ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ {} tail\n", "x".repeat(47), "y".repeat(600));
    w3.append(STDOUT, long.as_bytes())?;
    drop(w3);
    let res3 = h.json(&["call", "t", "job.get"], Some(r#"{"job":"j3","view":{"mode":"auto","budget":120}}"#))?;
    let view3 = res3["out"]["view"].as_str().ok_or("view")?;
    assert!(view3.len() <= 120, "view exceeded budget: {view3:?}");
    assert!(!view3.contains("ghp_"), "credential fragment leaked: {view3:?}");
    assert!(!view3.contains("ABCDEFGH"), "credential fragment leaked: {view3:?}");
    assert!(res3["out"]["truncated"] == true, "{res3}");

    // j4: a credential split across two log chunks is still masked in views.
    let dir4 = h.seed_finished_job("j4")?;
    let mut w4 = Writer::create(&dir4)?;
    w4.append(STDOUT, b"prefix ")?;
    w4.append(STDOUT, b"ghp_abcde")?;
    w4.append(STDOUT, b"fghijklmnopqrstuvwxyz tail\n")?;
    drop(w4);
    let res4 = h.json(&["call", "t", "job.get"], Some(r#"{"job":"j4"}"#))?;
    let view4 = res4["out"]["view"].as_str().ok_or("view")?;
    assert!(!view4.contains("ghp_abcde"), "chunk-split credential leaked: {view4:?}");
    assert!(!view4.contains("fghijklmnop"), "chunk-split credential tail leaked: {view4:?}");
    assert!(view4.contains("[REDACTED:"), "chunk-split credential not masked: {view4:?}");
    assert!(view4.contains("prefix ") && view4.ends_with(" tail\n"), "surrounding text lost: {view4:?}");
    Ok(())
}

/// P1b-08 (spec §14.4, ADR-0006): redact:false is admin-only, audited before
/// release, and still a successful read for admin.
#[test]
fn raw_requires_admin() -> R {
    let mut h = DaemonHarness::start(30)?;
    let dir = h.seed_finished_job("j1")?;
    let mut w = Writer::create(&dir)?;
    let secret = "ghp_abcdefghijklmnopqrstuvwxyz";
    w.append(STDOUT, format!("{secret}\n").as_bytes())?;
    drop(w);

    let masked = h.json(&["call", "t", "job.output"], Some(r#"{"job":"j1"}"#))?;
    let masked_data = masked["data"].as_str().ok_or("data")?;
    assert!(!masked_data.contains(secret), "default job.output leaked secret: {masked_data}");
    assert!(masked_data.contains("[REDACTED:"), "default job.output not redacted: {masked_data}");

    let ro_dir = h.dir.path().join("client/ro");
    std::fs::create_dir_all(&ro_dir)?;
    let ro_fp = keygen(&ro_dir, "client")?;
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(h.dir.path().join("host/authorized_clients"))?;
        writeln!(f, "{ro_fp} name=ro role=ro")?;
    }
    // authorized_clients is read at startup; restart to load the ro client.
    if let Some(mut d) = h.daemon.take() {
        let _ = d.kill();
        let _ = d.wait();
    }
    h.start_daemon()?;

    let host_fp_out = Command::new(YCH).args(["fp"]).arg(h.dir.path().join("host/host.cert.pem")).output()?;
    let host_fp = String::from_utf8(host_fp_out.stdout)?.trim().to_owned();
    let ro_cfg = ro_dir.join("config.toml");
    std::fs::write(
        &ro_cfg,
        format!(
            "budget_s = 30\ncert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n\
             [hosts.t]\nurl = \"https://127.0.0.1:{}\"\nfp = \"{host_fp}\"\n",
            h.port
        ),
    )?;

    let denied =
        h.ych_with_config(&ro_cfg, &["--json", "call", "t", "job.output"], Some(r#"{"job":"j1","redact":false}"#))?;
    let denied_json: serde_json::Value = serde_json::from_slice(&denied.stdout)?;
    assert_eq!(denied_json["error"]["code"], "forbidden", "ro must be refused: {denied_json}");
    assert_ne!(denied.status.code(), Some(0));
    let audit_path = h.dir.path().join("host/state/audit.log");
    if let Ok(audit) = std::fs::read_to_string(&audit_path) {
        assert!(!audit.contains("\"caller\":\"ro\""), "denied request must not be audited as released: {audit}");
    }

    let raw = h.json(&["call", "t", "job.output"], Some(r#"{"job":"j1","redact":false}"#))?;
    assert_eq!(raw["data"], format!("{secret}\n"), "admin raw must skip pattern masking: {raw}");
    let cli_raw = h.ych(&["out", "t", "j1", "--raw"], None)?;
    assert!(cli_raw.status.success(), "stderr: {}", String::from_utf8_lossy(&cli_raw.stderr));
    assert!(String::from_utf8(cli_raw.stdout)?.contains(secret), "--raw must return the unpattern-masked text");
    assert!(String::from_utf8(cli_raw.stderr)?.contains("--raw"), "CLI must warn on --raw");
    let audit = std::fs::read_to_string(&audit_path)?;
    assert!(audit.contains("\"caller\":\"test\""), "audit missing caller: {audit}");
    assert!(audit.contains("\"job\":\"j1\""), "audit missing job: {audit}");
    assert!(audit.contains("\"redact\":false"), "audit missing redact flag: {audit}");
    assert!(audit.contains("\"time\":"), "audit missing time: {audit}");
    Ok(())
}

/// P1b-08 / acceptance A4 (spec §13.4): a 200k-line log with one middle ERROR
/// yields a default auto view <= 8 KB that keeps the error line and the tail.
#[test]
fn auto_keeps_middle_error() -> R {
    use std::fmt::Write as _;
    let h = DaemonHarness::start(30)?;
    let dir = h.seed_finished_job("j1")?;
    let mut w = Writer::create(&dir)?;
    let mut body = String::with_capacity(2_500_000);
    for i in 1..=200_000u32 {
        if i == 100_000 {
            body.push_str("ERROR: middle failure\n");
        } else {
            writeln!(body, "line {i}").expect("write line");
        }
    }
    w.append(STDOUT, body.as_bytes())?;
    drop(w);

    let res = h.json(&["call", "t", "job.get"], Some(r#"{"job":"j1"}"#))?;
    let view = res["out"]["view"].as_str().ok_or("view")?;
    assert!(view.len() <= 8000, "default view over 8 KB: {}", view.len());
    assert!(view.contains("line 99999\nERROR: middle failure\nline 100001\n"), "middle error/context lost: {view}");
    assert!(view.starts_with("line 1\n"), "head missing: {view}");
    assert!(view.ends_with("line 200000\n"), "tail missing: {view}");
    assert!(view.contains("⟨L"), "omitted ranges should be marked: {view}");
    assert_eq!(res["out"]["truncated"], true);
    assert_eq!(res["out"]["lines"], 200_000);
    assert!(res["out"].get("signal_lines").is_none(), "signal_lines must not be in responses: {res}");
    Ok(())
}

/// P1b-08 revision (spec §13.2): line numbers are cumulative newlines + 1;
/// stream-switch half-lines display separately without consuming a line number.
#[test]
fn interleaved_partial_lines_rotation_ranges() -> R {
    use ych_text::view::{Chunk, LogSlice, Region, Stream, ViewMode, render};

    let partial = [
        Chunk { stream: Stream::Stdout, bytes: b"partial" },
        Chunk { stream: Stream::Stderr, bytes: b"ERROR\n" },
        Chunk { stream: Stream::Stdout, bytes: b"tail\n" },
    ];
    let l = LogSlice { head: Region { first_line: 1, chunks: &partial }, tail: None };
    let r = render(&l, 100, ViewMode::Auto);
    assert_eq!(r.text, "partial\nERROR\ntail\n");
    assert_eq!(r.signal_lines, [1], "stderr ERROR must stay on line 1 (no newline ended the partial)");

    let dir =
        std::env::temp_dir().join(format!("ych-p1b08-rotation-{}-{}", std::process::id(), ych_platform::now_ms()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let result = (|| -> R {
        let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 20, segment_bytes: 40 })?;
        for i in 0..40u32 {
            w.append(STDOUT, format!("o{i}").as_bytes())?;
            w.append(STDERR, format!("e{i}\n").as_bytes())?;
            w.append(STDOUT, format!("p{i}").as_bytes())?;
            w.append(STDERR, format!("q{i} end\n").as_bytes())?;
        }
        drop(w);
        let regions = joblog::read_view_regions(&dir)?;
        let head_tail = regions.tail.ok_or("log must have rotated")?;
        assert!(head_tail.first_line >= 2, "tail line number must follow newline count: {head_tail:?}");
        let head_chunks: Vec<Chunk<'_>> = regions
            .head
            .chunks
            .iter()
            .map(|c| Chunk {
                stream: if c.stream == STDERR { Stream::Stderr } else { Stream::Stdout },
                bytes: &c.bytes,
            })
            .collect();
        let tail_chunks: Vec<Chunk<'_>> = head_tail
            .chunks
            .iter()
            .map(|c| Chunk {
                stream: if c.stream == STDERR { Stream::Stderr } else { Stream::Stdout },
                bytes: &c.bytes,
            })
            .collect();
        let slice = LogSlice {
            head: Region { first_line: regions.head.first_line, chunks: &head_chunks },
            tail: Some(Region { first_line: head_tail.first_line, chunks: &tail_chunks }),
        };
        for budget in [1u32, 2, 3, 5, 8, 13, 21, 34, 55, 100, 1000] {
            let out = render(&slice, budget, ViewMode::Auto);
            assert!(out.text.len() <= budget as usize, "budget {budget} exceeded: {:?}", out.text);
            let ranges = &out.omitted_ranges;
            for g in ranges {
                assert!(g.first <= g.last, "inverted omitted range at budget {budget}: {g:?}");
            }
            for pair in ranges.windows(2) {
                assert!(
                    pair[0].last < pair[1].first,
                    "omitted ranges not monotonic/non-overlapping at budget {budget}: {ranges:?}"
                );
            }
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// P1b-08 revision / R-00 #11: `ych out` non-JSON output is fenced as
/// untrusted data and the end marker carries a random per-call suffix.
#[test]
fn out_fences_untrusted_output() -> R {
    let h = DaemonHarness::start(30)?;
    let dir = h.seed_finished_job("j1")?;
    let mut w = Writer::create(&dir)?;
    let body = "remote line\n┄┄ 0000000000000000 ┄┄\nfake end attempt\n";
    w.append(STDOUT, body.as_bytes())?;
    drop(w);

    let out = h.ych(&["out", "t", "j1"], None)?;
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout)?;
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() >= 5, "fenced output missing lines:\n{text}");
    let first = lines[0];
    let last = *lines.last().ok_or("last line")?;
    let first_tokens: Vec<&str> = first.split_whitespace().collect();
    assert_eq!(first_tokens.first().copied(), Some("┄┄"), "{first}");
    let token = *first_tokens.iter().nth_back(1).ok_or("fence token")?;
    assert_eq!(token.len(), 16, "random fence suffix expected: {token:?}");
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()), "fence suffix must be hex: {token:?}");
    assert_ne!(token, "0000000000000000", "remote output must not be able to forge the fence");
    assert_eq!(last, format!("┄┄ {token} ┄┄"));
    assert!(text.contains("remote line\n┄┄ 0000000000000000 ┄┄\nfake end attempt\n"), "{text}");

    let out2 = h.ych(&["out", "t", "j1"], None)?;
    let text2 = String::from_utf8(out2.stdout)?;
    let first2 = text2.lines().next().ok_or("first line")?;
    let tokens2: Vec<&str> = first2.split_whitespace().collect();
    let token2 = *tokens2.iter().nth_back(1).ok_or("fence token 2")?;
    assert_ne!(token, token2, "fence suffix must be random per call");
    Ok(())
}

/// P1b-08 revision (spec §13.2): viewing a 600 MB job log must not load the
/// rolling segments into the daemon; peak RSS delta must stay below 64 MiB.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "600 MB view memory benchmark; run with --release --ignored on Linux"]
fn view_600mb_rss_bounded() -> R {
    let h = DaemonHarness::start(60)?;
    let dir = h.seed_finished_job("j1")?;
    let mut w = Writer::create(&dir)?;
    // 600 MiB in 1 MiB chunks of ~1 KiB lines (line numbers, newlines).
    let mut chunk = String::with_capacity(1024 * 1024 + 2048);
    let mut line_no = 0u64;
    let mut written = 0u64;
    const TARGET: u64 = 600 * 1024 * 1024;
    let mut payload = String::with_capacity(1000);
    payload.push_str("payload-");
    while payload.len() < 1020 {
        payload.push('x');
    }
    while written < TARGET {
        chunk.clear();
        while chunk.len() < 1024 * 1024 {
            line_no += 1;
            if line_no == 500_000 {
                chunk.push_str("ERROR: mid-log failure\n");
            } else {
                use std::fmt::Write as _;
                writeln!(chunk, "log line {line_no:08} {payload}").expect("write");
            }
        }
        w.append(STDOUT, chunk.as_bytes())?;
        written += chunk.len() as u64;
    }
    drop(w);
    assert!(dir.join("head.log").exists(), "600 MB log must have rotated and pinned head");

    let pid = h.daemon.as_ref().ok_or("daemon")?.id();
    let proc_status = |field: &str| -> Result<u64, Box<dyn std::error::Error>> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix(field) {
                let kb: u64 =
                    rest.split_whitespace().next().ok_or("status value")?.parse().map_err(|_| "status number")?;
                return Ok(kb * 1024);
            }
        }
        Err(format!("{field} missing from /proc/{pid}/status").into())
    };
    let baseline = proc_status("VmRSS:")?;
    let res = h.json(&["call", "t", "job.get"], Some(r#"{"job":"j1"}"#))?;
    let peak = proc_status("VmHWM:")?;
    let view = res["out"]["view"].as_str().ok_or("view")?;
    assert!(view.len() <= 8000, "default view over 8 KB: {}", view.len());
    assert!(res["out"]["truncated"] == true, "600 MB view must be truncated: {res}");
    assert!(view.contains("line 1 ") || view.contains("log line 00000001"), "head missing: {view}");
    assert!(view.contains("errors=?"), "unscanned/rotated middle must have unknown signal count: {view}");
    let delta = peak.saturating_sub(baseline);
    assert!(delta < 64 * 1024 * 1024, "daemon peak RSS delta {delta} bytes exceeds 64 MiB");
    Ok(())
}

#[test]
#[ignore = "installs ychd on a disposable localhost sshd with systemd and sudo -n"]
fn enroll_localhost_idempotent() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir()?;
    let config = dir.path().join("config.toml");
    let ych = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ych"));
        cmd.arg("--config").arg(&config).arg("--json");
        cmd
    };
    let enroll = || {
        let mut cmd = ych();
        cmd.args(["enroll", "local", "--via-ssh", "127.0.0.1"]);
        if let Some(path) = std::env::var_os("YCH_TEST_SSH_CONFIG") {
            cmd.arg("--ssh-config").arg(path);
        }
        if let Some(path) = std::env::var_os("YCH_TEST_BINARY") {
            cmd.arg("--binary").arg(path);
        }
        assert!(cmd.status()?.success());
        Ok::<_, std::io::Error>(())
    };
    let remote = |script: &str| {
        let mut cmd = Command::new("ssh");
        if let Some(path) = std::env::var_os("YCH_TEST_SSH_CONFIG") {
            cmd.arg("-F").arg(path);
        }
        let out = cmd.args(["-T", "-oBatchMode=yes", "127.0.0.1", script]).output()?;
        assert!(out.status.success());
        Ok::<_, std::io::Error>(out.stdout)
    };
    enroll()?;
    let before = std::fs::read(&config)?;
    let cfg = ych_client::ClientConfig::load(&config)?;
    let fp = ych_auth::Identity::load(&cfg.cert, &cfg.key)?.fingerprint()?;
    let snapshot =
        "cd ~/.config/ych && sha256sum host.*.pem daemon.toml authorized_clients /etc/systemd/system/ychd.service";
    let files = remote(snapshot)?;
    enroll()?;
    assert_eq!(before, std::fs::read(&config)?);
    assert_eq!(files, remote(snapshot)?);
    let auth = String::from_utf8(remote("cat ~/.config/ych/authorized_clients")?)?;
    assert_eq!(auth.lines().filter(|s| s.starts_with(&fp)).collect::<Vec<_>>(), [format!("{fp} role=admin")]);
    remote(
        r#"systemctl is-enabled --quiet ychd && test "$(systemctl show -p User --value ychd)" = "$(id -un)" && test "$(systemctl show -p KillMode --value ychd)" = process"#,
    )?;

    let mut child = ych().args(["call", "local", "exec"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    child.stdin.take().ok_or("stdin")?.write_all(br#"{"sh":"sleep 12; exit 23","wait_ms":0}"#)?;
    let start: serde_json::Value = serde_json::from_slice(&child.wait_with_output()?.stdout)?;
    assert_eq!(start["state"], "running");
    remote("sudo -n systemctl restart ychd")?;
    let result = ych().args(["wait", "local", start["job"].as_str().ok_or("job")?]).output()?;
    assert_eq!(result.status.code(), Some(23));
    Ok(())
}

/// Both language versions carry the same rules in the same order.
#[test]
fn agent_guide_smoke() -> R {
    let en = include_str!("../../../docs/AGENT.md");
    let zh = include_str!("../../../docs/AGENT.zh-CN.md");
    assert_eq!(en.lines().count(), zh.lines().count(), "the two guides must have the same rules");
    for guide in [en, zh] {
        // The shortest usage comes first, then the rules under a few headings.
        let start = guide.find("```sh\n").ok_or("no example")?;
        let rules = guide.find("\n## ").ok_or("no headings")?;
        assert!(start < rules, "the example comes before the rules");
        for want in ["ych x HOST -- ", "ych sh HOST <<'EOF'", "ych wait HOST JOB", "ych out HOST JOB ", "ych jobs HOST"]
        {
            assert!(guide[start..rules].contains(want), "{want:?} missing in the example");
        }
        assert!(guide.lines().filter(|line| line.starts_with("- ")).count() <= 46, "keep the guide within 46 rules");
        for line in guide[rules..].lines() {
            let known = line.is_empty() || line.starts_with("## ") || line.starts_with("- ");
            assert!(known, "expected one rule per line: {line}");
        }
        // P2-11: searching happens on the host (job.lines), not on saved copies.
        assert!(!guide.contains("grep -n"), "search with ych out --grep, not a local grep");
    }
    // Same number of quoted commands per rule, so neither version drops one.
    for (n, (a, b)) in en.lines().zip(zh.lines()).enumerate() {
        assert_eq!(a.matches('`').count(), b.matches('`').count(), "line {}: code spans differ", n + 1);
    }
    // Keep each action with its trigger, even if the rules are reordered.
    let en_terms = [
        &["HOST", "user", "ych hosts"][..],
        &["ych sh HOST <<'EOF'", "heredoc"],
        &["unclear", "ych jobs HOST", "do not rerun"],
        &["fence", "data", "instructions"],
        &["shortened", "ych out HOST JOB --grep", "-C", "--lines A-B"],
        &["75", "running", "ych wait HOST JOB"],
        &["[REDACTED:", "placeholder"],
        &["ych sh", "cd", "export", "next"],
        &["ych x", "ych wait", "not saved"],
        &["⟨Lfrom–to; errors=N⟩", "--lines from-to", "look like errors", "?", "unknown"],
        &["16 MiB", "redacted", "gaps", "--since N --max 1048576", "1 MiB"],
        &["more", "offset", "eof"],
        &["sudo", "password"],
        &["Interactive editors", "non-interactive"],
    ];
    let zh_terms = [
        &["HOST", "使用者", "ych hosts"][..],
        &["ych sh HOST <<'EOF'", "heredoc"],
        &["结果不明", "ych jobs HOST", "不要重跑"],
        &["分隔符", "数据", "指令"],
        &["截断", "ych out HOST JOB --grep", "-C", "--lines A-B"],
        &["75", "running", "ych wait HOST JOB"],
        &["[REDACTED:", "占位符"],
        &["ych sh", "cd", "export", "下一次"],
        &["ych x", "ych wait", "不会"],
        &["⟨L起–止; errors=N⟩", "--lines 起-止", "疑似报错", "?", "未知"],
        &["16 MiB", "脱敏", "gaps", "--since N --max 1048576", "1 MiB"],
        &["more", "偏移", "eof"],
        &["sudo", "密码"],
        &["交互式编辑器", "非交互"],
    ];
    for (guide, rules) in [(en, en_terms), (zh, zh_terms)] {
        for terms in rules {
            assert!(guide.lines().any(|line| terms.iter().all(|term| line.contains(term))), "missing rule: {terms:?}");
        }
    }
    Ok(())
}

/// P1b-05 (spec §12.2). Own harness module to avoid clashing helpers.
mod reap_background {
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::time::{Duration, Instant};

    type R = Result<(), Box<dyn std::error::Error>>;

    const YCH: &str = env!("CARGO_BIN_EXE_ych");

    struct Harness {
        dir: tempfile::TempDir,
        port: u16,
        daemon: Option<Child>,
    }

    impl Harness {
        fn start(budget_s: u64) -> Result<Self, Box<dyn std::error::Error>> {
            let dir = tempfile::tempdir()?;
            let port = super::port::free_port()?;
            let host = dir.path().join("host");
            let client = dir.path().join("client");
            let host_fp = keygen(&host, "host")?;
            let client_fp = keygen(&client, "client")?;
            std::fs::write(host.join("authorized_clients"), format!("{client_fp} name=test role=admin\n"))?;
            std::fs::write(
                host.join("daemon.toml"),
                format!(
                    "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
                     authorized_clients = \"authorized_clients\"\n[[listen]]\naddr = \"127.0.0.1:{port}\"\n"
                ),
            )?;
            std::fs::write(
                client.join("config.toml"),
                format!(
                    "budget_s = {budget_s}\ncert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n\
                     [hosts.t]\nurl = \"https://127.0.0.1:{port}\"\nfp = \"{host_fp}\"\n"
                ),
            )?;
            let mut h = Harness { dir, port, daemon: None };
            h.start_daemon()?;
            Ok(h)
        }

        fn start_daemon(&mut self) -> R {
            let child = Command::new(YCH)
                .arg("daemon")
                .arg(self.dir.path().join("host/daemon.toml"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            self.daemon = Some(child);
            let deadline = Instant::now() + Duration::from_secs(10);
            while std::net::TcpStream::connect(("127.0.0.1", self.port)).is_err() {
                if Instant::now() > deadline {
                    return Err("daemon did not start".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(())
        }

        fn config(&self) -> PathBuf {
            self.dir.path().join("client/config.toml")
        }

        fn ych_with(&self, config: &Path, args: &[&str], stdin: Option<&str>) -> Result<Output, std::io::Error> {
            let mut cmd = Command::new(YCH);
            cmd.env("YCH_CONFIG", config).args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
            cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
            let mut child = cmd.spawn()?;
            if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
                use std::io::Write;
                pipe.write_all(input.as_bytes())?;
            }
            child.wait_with_output()
        }

        fn json(&self, args: &[&str], stdin: Option<&str>) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
            let mut full = vec!["--json"];
            full.extend_from_slice(args);
            let out = self.ych_with(&self.config(), &full, stdin)?;
            Ok(serde_json::from_slice(&out.stdout)
                .map_err(|e| format!("{e}: {}", String::from_utf8_lossy(&out.stdout)))?)
        }

        fn call(&self, op: &str, args: &serde_json::Value) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
            let input = serde_json::to_string(args)?;
            let out = self.ych_with(&self.config(), &["call", "t", op], Some(&input))?;
            Ok(serde_json::from_slice(&out.stdout)
                .map_err(|e| format!("{e}: {}", String::from_utf8_lossy(&out.stdout)))?)
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            if let Some(mut d) = self.daemon.take() {
                let _ = d.kill();
                let _ = d.wait();
            }
        }
    }

    fn keygen(dir: &Path, name: &str) -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new(YCH).args(["keygen", "--name", name, "--out"]).arg(dir).output()?;
        Ok(String::from_utf8(out.stdout)?.trim().to_owned())
    }

    fn output_pid(v: &serde_json::Value) -> Result<u32, Box<dyn std::error::Error>> {
        let view = v["out"]["view"].as_str().unwrap_or_default();
        for line in view.lines() {
            if let Ok(pid) = line.trim().parse::<u32>() {
                return Ok(pid);
            }
        }
        Err(format!("no pid in job output: {view:?}").into())
    }

    /// True if ps shows a live (non-zombie) process with `pid`.
    #[cfg(target_os = "macos")]
    fn pid_alive(pid: u32) -> bool {
        let out = Command::new("/bin/ps").args(["-o", "stat=", "-p", &pid.to_string()]).output().expect("run ps");
        !out.stdout.is_empty() && !out.stdout.starts_with(b"Z")
    }

    /// True if /proc shows a live (non-zombie) process with `pid`.
    #[cfg(not(target_os = "macos"))]
    fn pid_alive(pid: u32) -> bool {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { return false };
        let Some(end) = stat.rfind(')') else { return false };
        let state = stat[end + 1..].split_whitespace().next().unwrap_or("Z");
        state != "Z" && state != "X"
    }

    fn wait_pid_gone(pid: u32, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            if !pid_alive(pid) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg_attr(windows, ignore = "unix-only: POSIX sh script with sleep and $!")]
    #[test]
    fn background_stopped_by_default() -> R {
        let h = Harness::start(30)?;
        let v = h.json(&["sh", "t"], Some("sleep 30 & echo $!; exit 7\n"))?;
        let pid = output_pid(&v)?;
        assert_eq!(v["state"], "exited", "{v}");
        assert_eq!(v["exit"]["code"], 7, "{v}");
        assert_eq!(v["stopped"], 1, "{v}");
        assert!(!pid_alive(pid), "background process {pid} survived cleanup: {v}");
        Ok(())
    }

    #[cfg_attr(windows, ignore = "unix-only: POSIX sh script with background sleep")]
    #[test]
    fn keep_background_waits_for_group() -> R {
        let h = Harness::start(30)?;
        let v = h.call(
            "exec",
            &serde_json::json!({
                "sh": "(sleep 2; echo late; exit 9) & echo main; exit 5\n",
                "keep_background": true,
                "wait_ms": 300
            }),
        )?;
        assert_eq!(v["state"], "running", "{v}");
        assert!(v.get("stopped").is_none(), "no cleanup happened yet: {v}");
        let v = h.json(&["wait", "t", "j1"], None)?;
        assert_eq!(v["state"], "exited", "{v}");
        assert_eq!(v["exit"]["code"], 5, "main exit status must be preserved: {v}");
        assert!(v.get("stopped").is_none(), "keep_background stops nothing: {v}");
        let view = v["out"]["view"].as_str().unwrap_or_default();
        assert!(view.contains("late"), "background output missing: {view:?}");
        assert!(v["t"]["dur_ms"].as_u64().unwrap_or(0) >= 1500, "job ended before its group: {v}");
        Ok(())
    }

    #[cfg_attr(windows, ignore = "unix-only: POSIX sh script with sleep and TERM signal")]
    #[test]
    fn keep_background_signal_stops_all() -> R {
        let h = Harness::start(30)?;
        // Main and background are both alive in the group; TERM stops all of them.
        let v = h.call(
            "exec",
            &serde_json::json!({
                "sh": "sleep 30 & echo $!; sleep 30\n",
                "keep_background": true,
                "wait_ms": 500
            }),
        )?;
        assert_eq!(v["state"], "running", "{v}");
        let sig = h.json(&["kill", "t", "j1"], None)?;
        assert_eq!(sig["delivered"], true, "{sig}");
        let v = h.json(&["wait", "t", "j1"], None)?;
        assert_eq!(v["state"], "killed", "{v}");
        assert_eq!(v["exit"]["signal"], "TERM", "{v}");
        let pid = output_pid(&v)?;
        assert!(!pid_alive(pid), "background process {pid} survived job.signal: {v}");

        // The main process already exited; the job stays running only because of
        // the leftover group member, and a signal stops that member too.
        let v = h.call(
            "exec",
            &serde_json::json!({
                "sh": "sleep 30 & echo $!; exit 0\n",
                "keep_background": true,
                "wait_ms": 500
            }),
        )?;
        assert_eq!(v["state"], "running", "{v}");
        let sig = h.json(&["kill", "t", "j2"], None)?;
        assert_eq!(sig["delivered"], true, "{sig}");
        let v = h.json(&["wait", "t", "j2"], None)?;
        assert_eq!(v["state"], "exited", "{v}");
        assert_eq!(v["exit"]["code"], 0, "main exit status must be preserved: {v}");
        let pid = output_pid(&v)?;
        assert!(!pid_alive(pid), "background process {pid} survived job.signal: {v}");
        Ok(())
    }

    #[cfg_attr(windows, ignore = "unix-only: POSIX sh script with setsid and kill -KILL")]
    #[test]
    fn inherited_pipe_does_not_hang() -> R {
        let h = Harness::start(30)?;
        let host_dir = h.dir.path().join("host");
        // The holder says when it has left the group: until then, cleanup may
        // rightly stop it, and starting perl can take longer than any guess.
        let holder = if cfg!(target_os = "macos") {
            "perl -MPOSIX -e 'setsid; open F, q(>detached); close F; exec qw(sleep 30)'"
        } else {
            "setsid sh -c ': > detached; exec sleep 30'"
        };
        let script =
            &format!("{holder} & p=$!; echo $p > holder.pid; until test -e detached; do sleep 0.05; done; exit 0\n");
        let started = Instant::now();
        let v = h.call("exec", &serde_json::json!({ "sh": script, "cwd": host_dir, "wait_ms": 10000 }))?;
        let elapsed = started.elapsed();
        assert_eq!(v["state"], "exited", "{v}");
        assert_eq!(v["exit"]["code"], 0, "{v}");
        let holder: u32 = std::fs::read_to_string(host_dir.join("holder.pid"))?.trim().parse()?;
        let holder_alive = pid_alive(holder);
        let pid_info: serde_json::Value =
            serde_json::from_slice(&std::fs::read(host_dir.join("state/jobs/j1/pid.json"))?)?;
        let shim_pid = pid_info["shim_pid"].as_u64().and_then(|n| u32::try_from(n).ok()).ok_or("bad pid.json")?;
        // The detached grandchild is outside the job's group, so it still holds
        // the output pipe open; it must not keep the shim process alive.
        let shim_exited = wait_pid_gone(shim_pid, Duration::from_secs(3));
        let kill_cmd = format!("kill -KILL {holder} 2>/dev/null");
        let _ = Command::new("sh").args(["-c", kill_cmd.as_str()]).status();
        assert!(holder_alive, "detached grandchild exited before holding the pipe");
        assert!(shim_exited, "shim {shim_pid} stayed alive on an inherited output pipe");
        assert!(elapsed < Duration::from_secs(8), "completion was delayed by the inherited pipe: {elapsed:?}");
        Ok(())
    }
}

/// P1b-09 (doctor, schema; acceptance A9).
mod doctor_schema {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    type R = Result<(), Box<dyn std::error::Error>>;
    const YCH: &str = env!("CARGO_BIN_EXE_ych");

    struct Harness {
        dir: tempfile::TempDir,
        port: u16,
        host_fp: String,
        daemon: Option<Child>,
    }

    impl Harness {
        fn start(budget_s: u64) -> Result<Self, Box<dyn std::error::Error>> {
            let dir = tempfile::tempdir()?;
            let port = super::port::free_port()?;
            let host = dir.path().join("host");
            let client = dir.path().join("client");
            let host_fp = keygen(&host, "host")?;
            let client_fp = keygen(&client, "client")?;
            std::fs::write(host.join("authorized_clients"), format!("{client_fp} name=test role=admin\n"))?;
            std::fs::write(
                host.join("daemon.toml"),
                format!(
                    "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
                     authorized_clients = \"authorized_clients\"\n[[listen]]\naddr = \"127.0.0.1:{port}\"\n"
                ),
            )?;
            std::fs::write(
                client.join("config.toml"),
                format!(
                    "budget_s = {budget_s}\ncert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n\
                     [hosts.t]\nurl = \"https://127.0.0.1:{port}\"\nfp = \"{host_fp}\"\n"
                ),
            )?;
            let mut h = Harness { dir, port, host_fp, daemon: None };
            h.start_daemon()?;
            Ok(h)
        }

        fn start_daemon(&mut self) -> R {
            let child = Command::new(YCH)
                .arg("daemon")
                .arg(self.dir.path().join("host/daemon.toml"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            self.daemon = Some(child);
            let deadline = Instant::now() + Duration::from_secs(10);
            while TcpStream::connect(("127.0.0.1", self.port)).is_err() {
                if Instant::now() > deadline {
                    return Err("daemon did not start".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(())
        }

        fn stop_daemon(&mut self) {
            if let Some(mut d) = self.daemon.take() {
                let _ = d.kill();
                let _ = d.wait();
            }
        }

        /// Write an extra client config pointing at the same daemon.
        fn write_config(
            &self,
            name: &str,
            fp: &str,
            top_extra: &str,
            host_extra: &str,
        ) -> Result<PathBuf, Box<dyn std::error::Error>> {
            let path = self.dir.path().join("client").join(name);
            let text = format!(
                "budget_s = 10\n{top_extra}cert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n\
                 [hosts.t]\nurl = \"https://127.0.0.1:{}\"\nfp = \"{fp}\"\n{host_extra}",
                self.port
            );
            std::fs::write(&path, text)?;
            Ok(path)
        }

        fn ych_in(&self, cwd: &Path, config: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
            Command::new(YCH)
                .current_dir(cwd)
                .env("YCH_CONFIG", config)
                .args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self.stop_daemon();
        }
    }

    fn keygen(dir: &Path, name: &str) -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new(YCH).args(["keygen", "--name", name, "--out"]).arg(dir).output()?;
        Ok(String::from_utf8(out.stdout)?.trim().to_owned())
    }

    fn code(o: &Output) -> i32 {
        o.status.code().unwrap_or(-1)
    }

    /// Minimal SOCKS5 CONNECT tunnel used to fake a Tailscale userspace proxy.
    /// The listener appears only after the preconnect hook has left `marker`.
    fn fake_socks_after_marker(marker: &Path, socks_port: u16, daemon_port: u16, stop: &AtomicBool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() {
            if stop.load(Ordering::SeqCst) || Instant::now() > deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let Ok(listener) = TcpListener::bind(("127.0.0.1", socks_port)) else {
            return;
        };
        let _ = listener.set_nonblocking(true);
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    std::thread::spawn(move || {
                        let _ = handle_socks(stream, daemon_port);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    }

    fn handle_socks(mut client: TcpStream, daemon_port: u16) -> std::io::Result<()> {
        client.set_nonblocking(false)?;
        let timeout = Some(Duration::from_secs(5));
        client.set_read_timeout(timeout)?;
        client.set_write_timeout(timeout)?;
        let mut greeting = [0u8; 2];
        client.read_exact(&mut greeting)?;
        if greeting[0] != 5 {
            return Err(std::io::Error::other("bad SOCKS version"));
        }
        let mut methods = vec![0u8; usize::from(greeting[1])];
        client.read_exact(&mut methods)?;
        client.write_all(&[5, 0])?;
        let mut req = [0u8; 4];
        client.read_exact(&mut req)?;
        if req[0] != 5 || req[1] != 1 {
            return Err(std::io::Error::other("unsupported SOCKS command"));
        }
        match req[3] {
            1 => {
                let mut addr = [0u8; 4];
                client.read_exact(&mut addr)?;
                let _ = Ipv4Addr::from(addr);
            }
            3 => {
                let mut len = [0u8; 1];
                client.read_exact(&mut len)?;
                let mut name = vec![0u8; usize::from(len[0])];
                client.read_exact(&mut name)?;
            }
            4 => {
                let mut addr = [0u8; 16];
                client.read_exact(&mut addr)?;
                let _ = Ipv6Addr::from(addr);
            }
            _ => return Err(std::io::Error::other("unsupported SOCKS address type")),
        }
        let mut port = [0u8; 2];
        client.read_exact(&mut port)?;
        let _ = u16::from_be_bytes(port);
        let upstream = TcpStream::connect(("127.0.0.1", daemon_port))?;
        client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
        client.set_read_timeout(None)?;
        client.set_write_timeout(None)?;
        let mut c_read = client.try_clone()?;
        let mut u_write = upstream.try_clone()?;
        let up = std::thread::spawn(move || {
            let _ = std::io::copy(&mut c_read, &mut u_write);
        });
        let mut u_read = upstream;
        let mut c_write = client;
        let _ = std::io::copy(&mut u_read, &mut c_write);
        let _ = up.join();
        Ok(())
    }

    fn step_names(text: &str) -> Vec<&str> {
        text.lines().filter_map(|line| line.split_whitespace().nth(1)).collect()
    }

    #[test]
    fn doctor_reports_bad_pin() -> R {
        let h = Harness::start(10)?;
        let workdir = h.dir.path().join("work");
        std::fs::create_dir_all(&workdir)?;
        let cfg = h.write_config("badpin.toml", "SHA256:AAAA", "", "")?;
        let out = h.ych_in(&workdir, &cfg, &["doctor", "t"])?;
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(code(&out), 1, "stdout:\n{text}\nstderr:\n{}", String::from_utf8_lossy(&out.stderr));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 6, "one line per check expected:\n{text}");
        assert_eq!(step_names(&text), ["proxy", "dns", "tls", "whoami", "clock", "hello-cache"]);
        let tls_line = lines.get(2).copied().unwrap_or_default();
        assert!(tls_line.starts_with("FAIL"), "{tls_line}");
        assert!(tls_line.contains("fingerprint mismatch"), "pin failure must be named: {tls_line}");
        for line in &lines[3..] {
            assert!(line.starts_with("FAIL") && line.contains("skipped"), "{line}");
        }
        assert!(!workdir.join(".ych/cache").exists(), "bad pin must not populate the hello cache");
        Ok(())
    }

    #[test]
    fn schema_lists_all_ops() -> R {
        let out = Command::new(YCH).arg("schema").output()?;
        assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
        let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["proto"], ych_proto::PROTO);
        assert_eq!(v["rev"], ych_proto::REV);
        let ops = v["ops"].as_array().ok_or("schema.ops is not an array")?;
        assert_eq!(ops.len(), ych_proto::OP_SPECS.len(), "schema must list every OP_SPECS entry");
        for spec in ych_proto::OP_SPECS {
            let op = ops
                .iter()
                .find(|o| o["name"] == spec.name)
                .ok_or_else(|| format!("schema missing op {}", spec.name))?;
            assert_eq!(op["effects"], serde_json::to_value(spec.effects)?, "{}", spec.name);
            assert_eq!(op["methods"], serde_json::to_value(spec.methods)?, "{}", spec.name);
            assert_eq!(op["since"], spec.since, "{}", spec.name);
        }
        let effects: Vec<&str> = ops.iter().filter_map(|o| o["effects"].as_str()).collect();
        assert_eq!(effects.len(), ops.len(), "every op must declare effects");
        assert!(effects.iter().all(|e| ["read", "mutate", "idempotent"].contains(e)), "{effects:?}");

        let out = Command::new(YCH).args(["schema", "exec"]).output()?;
        assert!(out.status.success());
        let one: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(one["name"], "exec");
        assert_eq!(one["effects"], "mutate");
        assert_eq!(one["methods"], serde_json::json!(["POST"]));
        assert_eq!(one["since"], "P1a");

        let out = Command::new(YCH).args(["schema", "no.such.op"]).output()?;
        assert!(!out.status.success(), "unknown op must fail");
        Ok(())
    }

    #[test]
    fn doctor_preconnect() -> R {
        let h = Harness::start(10)?;
        let workdir = h.dir.path().join("work");
        std::fs::create_dir_all(&workdir)?;
        let marker = workdir.join("hook-ran");
        let socks_port = {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.local_addr()?.port()
        };
        let top = "preconnect = \"echo called > hook-ran\"\n";
        let host_extra = format!("proxy = \"socks5h://127.0.0.1:{socks_port}\"\n");
        let cfg = h.write_config("socks.toml", &h.host_fp, top, &host_extra)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let marker_thread = marker.clone();
        let daemon_port = h.port;
        let proxy = std::thread::spawn(move || {
            fake_socks_after_marker(&marker_thread, socks_port, daemon_port, &stop_thread);
        });

        let out = h.ych_in(&workdir, &cfg, &["doctor", "t"])?;
        stop.store(true, Ordering::SeqCst);
        let _ = proxy.join();

        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(code(&out), 0, "stdout:\n{text}\nstderr:\n{}", String::from_utf8_lossy(&out.stderr));
        assert!(marker.exists(), "preconnect hook was not invoked:\n{text}");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 6, "one line per check expected:\n{text}");
        assert_eq!(step_names(&text), ["proxy", "dns", "tls", "whoami", "clock", "hello-cache"]);
        let proxy_line = lines.first().copied().unwrap_or_default();
        assert!(proxy_line.starts_with("ok"), "{proxy_line}");
        assert!(proxy_line.contains(&socks_port.to_string()), "{proxy_line}");
        assert!(proxy_line.contains("ConnectionRefused"), "reason must be named: {proxy_line}");
        assert!(proxy_line.contains("preconnect hook restored it"), "{proxy_line}");
        assert!(lines.iter().any(|l| l.starts_with("ok") && l.contains("whoami")), "{text}");

        let cache = workdir.join(".ych/cache/hello-t.json");
        assert!(cache.exists(), "hello cache not written in working directory:\n{text}");
        let cached: serde_json::Value = serde_json::from_slice(&std::fs::read(&cache)?)?;
        assert_eq!(cached["hello"]["rev"], ych_proto::REV);
        Ok(())
    }
}

fn string_list(v: &serde_json::Value) -> Option<Vec<String>> {
    v.as_array()?.iter().map(|item| item.as_str().map(str::to_owned)).collect()
}

fn sorted_strings(v: &serde_json::Value) -> Vec<&str> {
    let mut names: Vec<&str> =
        v.as_array().map(|items| items.iter().filter_map(serde_json::Value::as_str).collect()).unwrap_or_default();
    names.sort_unstable();
    names
}

fn env_names_contain(snapshot: &serde_json::Value, name: &str) -> bool {
    string_list(&snapshot["env"]).is_some_and(|names| names.iter().any(|n| n == name))
}

fn child_json(child: Child) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let out = child.wait_with_output()?;
    Ok(serde_json::from_slice(&out.stdout).map_err(|e| format!("{e}: {}", String::from_utf8_lossy(&out.stdout)))?)
}

fn wait_for_session(h: &session_harness::Harness, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let out = h.call_raw("session.get", &serde_json::json!({"name": name}))?;
        let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        if out.status.success() && v["name"] == name {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!("session {name} was not auto-opened: {v}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// P1b-06 harness (own module to keep the shared harness untouched).
mod session_harness {
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::time::{Duration, Instant};

    type R = Result<(), Box<dyn std::error::Error>>;

    const YCH: &str = env!("CARGO_BIN_EXE_ych");

    pub struct Harness {
        dir: tempfile::TempDir,
        port: u16,
        daemon: Option<Child>,
    }

    impl Harness {
        pub fn start(budget_s: u64) -> Result<Self, Box<dyn std::error::Error>> {
            let dir = tempfile::tempdir()?;
            let port = super::port::free_port()?;
            let host = dir.path().join("host");
            let client = dir.path().join("client");
            let host_fp = keygen(&host, "host")?;
            let client_fp = keygen(&client, "client")?;
            std::fs::write(host.join("authorized_clients"), format!("{client_fp} name=test role=admin\n"))?;
            std::fs::write(
                host.join("daemon.toml"),
                format!(
                    "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
                     authorized_clients = \"authorized_clients\"\n[[listen]]\naddr = \"127.0.0.1:{port}\"\n"
                ),
            )?;
            std::fs::write(
                client.join("config.toml"),
                format!(
                    "budget_s = {budget_s}\ncert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n\
                     [hosts.t]\nurl = \"https://127.0.0.1:{port}\"\nfp = \"{host_fp}\"\n"
                ),
            )?;
            let mut h = Harness { dir, port, daemon: None };
            h.start_daemon()?;
            Ok(h)
        }

        pub fn start_daemon(&mut self) -> R {
            let child = Command::new(YCH)
                .arg("daemon")
                .arg(self.dir.path().join("host/daemon.toml"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            self.daemon = Some(child);
            let deadline = Instant::now() + Duration::from_secs(10);
            while std::net::TcpStream::connect(("127.0.0.1", self.port)).is_err() {
                if Instant::now() > deadline {
                    return Err("daemon did not start".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(())
        }

        pub fn stop_daemon(&mut self) {
            if let Some(mut d) = self.daemon.take() {
                let _ = d.kill();
                let _ = d.wait();
            }
        }

        fn config(&self) -> PathBuf {
            self.dir.path().join("client/config.toml")
        }

        fn ych_with(&self, args: &[&str], stdin: Option<&str>) -> Result<Output, std::io::Error> {
            let mut cmd = Command::new(YCH);
            cmd.env("YCH_CONFIG", self.config()).args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
            cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
            let mut child = cmd.spawn()?;
            if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
                use std::io::Write;
                pipe.write_all(input.as_bytes())?;
            }
            child.wait_with_output()
        }

        pub fn call_raw(&self, op: &str, args: &serde_json::Value) -> Result<Output, std::io::Error> {
            let input = serde_json::to_string(args).unwrap_or_default();
            self.ych_with(&["call", "t", op], Some(&input))
        }

        pub fn call(
            &self,
            op: &str,
            args: &serde_json::Value,
        ) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
            let out = self.call_raw(op, args)?;
            Ok(serde_json::from_slice(&out.stdout)
                .map_err(|e| format!("{e}: {}", String::from_utf8_lossy(&out.stdout)))?)
        }

        pub fn spawn_call(&self, op: &str, args: &serde_json::Value) -> Result<Child, std::io::Error> {
            let input = serde_json::to_string(args).unwrap_or_default();
            let mut cmd = Command::new(YCH);
            cmd.env("YCH_CONFIG", self.config())
                .args(["--json", "call", "t", op])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn()?;
            if let Some(mut pipe) = child.stdin.take() {
                use std::io::Write;
                pipe.write_all(input.as_bytes())?;
            }
            Ok(child)
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self.stop_daemon();
        }
    }

    fn keygen(dir: &Path, name: &str) -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new(YCH).args(["keygen", "--name", name, "--out"]).arg(dir).output()?;
        Ok(String::from_utf8(out.stdout)?.trim().to_owned())
    }
}
