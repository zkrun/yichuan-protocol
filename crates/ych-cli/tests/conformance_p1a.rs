//! Black-box conformance tests for P1a (STATUS.md lists which acceptance
//! cases they cover). Each test starts a real daemon on a free loopback port
//! and drives it through the `ych` binary, exactly as an AI agent would.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

#[path = "util/port.rs"]
mod port;

type R = Result<(), Box<dyn std::error::Error>>;

const YCH: &str = env!("CARGO_BIN_EXE_ych");

struct Harness {
    dir: tempfile::TempDir,
    port: u16,
    daemon: Option<Child>,
    /// `HOME` of the daemon; `None` inherits the test's.
    home: Option<PathBuf>,
}

impl Harness {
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
        let mut h = Harness { dir, port, daemon: None, home: None };
        h.start_daemon()?;
        Ok(h)
    }

    fn start_daemon(&mut self) -> R {
        let mut cmd = Command::new(YCH);
        cmd.arg("daemon").arg(self.dir.path().join("host/daemon.toml")).stdout(Stdio::null()).stderr(Stdio::null());
        if let Some(home) = &self.home {
            cmd.env("HOME", home);
        }
        let child = cmd.spawn()?;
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

    fn stop_daemon(&mut self) {
        if let Some(mut d) = self.daemon.take() {
            let _ = d.kill();
            let _ = d.wait();
        }
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("client/config.toml")
    }

    fn ych(&self, args: &[&str]) -> Result<Output, std::io::Error> {
        self.ych_with(&self.config(), args, None)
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
        Ok(serde_json::from_slice(&out.stdout).map_err(|e| format!("{e}: {}", String::from_utf8_lossy(&out.stdout)))?)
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

/// A11: whoami returns host/proto/rev with a valid key.
#[test]
fn whoami() -> R {
    let h = Harness::start(30)?;
    let v = h.json(&["whoami", "t"], None)?;
    assert_eq!(
        (&v["host"], &v["proto"], &v["rev"]),
        (&serde_json::json!("t"), &serde_json::json!("ych/1"), &serde_json::json!(ych_proto::REV))
    );
    // Rev 3 adds host_id (ADR-0010); nothing else may appear.
    let extra: Vec<_> = v
        .as_object()
        .map(|o| o.keys().filter(|k| !["host", "proto", "rev", "host_id"].contains(&k.as_str())).collect())
        .unwrap_or_default();
    assert!(extra.is_empty(), "unexpected whoami fields {extra:?}");
    assert!(v.get("host_id").is_none_or(|id| id.as_str().is_some_and(ych_proto::is_host_id)), "{v}");
    Ok(())
}

/// A12: unknown request fields are rejected and named.
#[test]
fn unknown_field_rejected() -> R {
    let h = Harness::start(30)?;
    let out = h.ych_with(&h.config(), &["call", "t", "job.wait"], Some(r#"{"job":"j1","wait_m":5}"#))?;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["error"]["code"], "unknown_field");
    assert_eq!(v["error"]["detail"]["field"], "wait_m");
    assert_eq!(code(&out), 1);
    Ok(())
}

/// A1: argv arrives byte-identical (no shell in between).
#[cfg_attr(windows, ignore = "unix-only: runs POSIX printf to echo argv")]
#[test]
fn argv_is_not_reinterpreted() -> R {
    let h = Harness::start(30)?;
    let tricky = [
        "",
        "a b",
        "$HOME",
        "`id`",
        "'single'",
        "\"double\"",
        "back\\slash",
        "line\nbreak",
        "中文 路径",
        "emoji 🚀",
        "--flag",
        "*",
        "; rm -rf /",
    ];
    let mut args = vec!["--json", "x", "t", "--", "printf", "%s\\0"];
    args.extend(tricky);
    let v = h.json(&args[1..], None)?;
    assert_eq!(v["exit"]["code"], 0, "{v}");
    let echoed: Vec<&str> = v["out"]["view"].as_str().unwrap_or_default().split('\0').collect();
    assert_eq!(&echoed[..tricky.len()], &tricky[..]);
    Ok(())
}

/// sh mode: script runs once in the host shell; exit code and stderr pass through.
#[cfg_attr(windows, ignore = "unix-only: POSIX sh script uses cd /tmp and exit")]
#[test]
fn sh_script_exit_code() -> R {
    let h = Harness::start(30)?;
    let out = h.ych_with(&h.config(), &["sh", "t"], Some("cd /tmp && pwd; echo oops >&2; exit 3\n"))?;
    assert_eq!(code(&out), 3);
    let text = String::from_utf8(out.stdout)?;
    assert!(text.contains("/tmp") && text.contains("oops"), "{text}");
    Ok(())
}

/// A3 + A3b: a call returns within the budget with exit 75; the job survives a
/// daemon restart and its real exit code is recovered.
#[cfg_attr(windows, ignore = "unix-only: POSIX sh script with sleep and exit")]
#[test]
fn budget_and_daemon_restart() -> R {
    let mut h = Harness::start(8)?; // 8 s budget − 5 s reserve ≈ 3 s per call
    let started = Instant::now();
    let out = h.ych_with(&h.config(), &["sh", "t"], Some("sleep 6; echo done; exit 7\n"))?;
    let took = started.elapsed();
    assert_eq!(
        code(&out),
        75,
        "after {took:?}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(took < Duration::from_secs(8), "{took:?}");

    h.stop_daemon();
    h.start_daemon()?;
    let mut last = -1;
    for _ in 0..5 {
        last = code(&h.ych(&["wait", "t", "j1"])?);
        if last != 75 {
            break;
        }
    }
    assert_eq!(last, 7);
    Ok(())
}

/// spec §11: the time to open the session (a slow login profile) is part of
/// the exec's `wait_ms`, so the first command on a host still ends with 75
/// inside a short budget, not with a transport timeout.
#[cfg_attr(windows, ignore = "unix-only: no login environment is captured on Windows")]
#[test]
fn slow_login_profile_stays_in_budget() -> R {
    let mut h = Harness::start(8)?; // ≈ 3 s of waiting, HTTP timeout ≈ 5.5 s
    h.stop_daemon();
    let home = h.dir.path().join("home");
    std::fs::create_dir(&home)?;
    std::fs::write(home.join(".bash_profile"), "sleep 3\n")?;
    h.home = Some(home);
    h.start_daemon()?;
    let started = Instant::now();
    let out = h.ych_with(&h.config(), &["sh", "t"], Some("sleep 8; exit 7\n"))?;
    let took = started.elapsed();
    assert_eq!(code(&out), 75, "after {took:?}\nstderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(took >= Duration::from_secs(3), "the profile did not run: {took:?}");
    Ok(())
}

/// Signals reach the job's process group; timeouts are enforced by the shim.
#[cfg_attr(windows, ignore = "unix-only: runs sleep and sends POSIX signals")]
#[test]
fn kill_and_timeout() -> R {
    let h = Harness::start(8)?; // ≈ 3 s of waiting per call
    assert_eq!(code(&h.ych(&["x", "t", "--", "sleep", "60"])?), 75);
    let v = h.json(&["kill", "t", "j1"], None)?;
    assert_eq!(v["delivered"], true);
    assert_eq!(code(&h.ych(&["wait", "t", "j1"])?), 137);

    let out = h.ych(&["x", "t", "--timeout", "1", "--", "sleep", "60"])?;
    let mut rc = code(&out);
    if rc == 75 {
        rc = code(&h.ych(&["wait", "t", "j2"])?);
    }
    assert_eq!(rc, 124);
    Ok(())
}

/// spec §13.1: tiny max_bytes still advances by whole UTF-8 sequences.
#[cfg_attr(windows, ignore = "unix-only: exec sh runs POSIX printf")]
#[test]
fn output_tiny_pages_advance() -> R {
    let h = Harness::start(30)?;
    let v = h.json(&["call", "t", "exec"], Some(r#"{"sh":"printf 中文中文","wait_ms":10000}"#))?;
    assert_eq!(v["state"], "exited", "{v}");
    let (mut since, mut text) = (0, String::new());
    for _ in 0..4 {
        let args = format!(r#"{{"job":"j1","since":{since},"max_bytes":2}}"#);
        let page = h.json(&["call", "t", "job.output"], Some(&args))?;
        let data = page["data"].as_str().ok_or("data")?;
        assert_eq!(data.chars().count(), 1, "{page}");
        assert_eq!(page["next"], since + 3, "{page}");
        since = page["next"].as_u64().ok_or("next")?;
        text.push_str(data);
    }
    assert_eq!(text, "中文中文");
    Ok(())
}

/// A8 (partial): stdin is /dev/null and pagers are disabled.
#[cfg_attr(windows, ignore = "unix-only: POSIX sh script with PAGER and read")]
#[test]
fn noninteractive_defaults() -> R {
    let h = Harness::start(30)?;
    let out = h.ych_with(&h.config(), &["sh", "t"], Some("echo \"pager=$PAGER\"; read x; echo \"read=$?\"\n"))?;
    let text = String::from_utf8(out.stdout)?;
    assert!(text.contains("pager=cat") && text.contains("read=1"), "{text}");
    Ok(())
}

/// A6: an unknown client key and a wrong server pin are both refused.
#[test]
fn rejects_unknown_key_and_bad_pin() -> R {
    let h = Harness::start(10)?;
    let rogue = h.dir.path().join("rogue");
    keygen(&rogue, "client")?;
    let cfg = std::fs::read_to_string(h.config())?;
    let rogue_cfg = rogue.join("config.toml");
    std::fs::write(&rogue_cfg, &cfg)?;
    let out = h.ych_with(&rogue_cfg, &["whoami", "t"], None)?;
    assert_eq!(code(&out), 255);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("authorized_clients"), "{err}");

    let bad_pin = h.dir.path().join("client/badpin.toml");
    let replaced: String = cfg
        .lines()
        .map(|l| if l.starts_with("fp = ") { "fp = \"SHA256:AAAA\"".to_owned() } else { l.to_owned() })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&bad_pin, replaced)?;
    let out = h.ych_with(&bad_pin, &["whoami", "t"], None)?;
    assert_eq!(code(&out), 255);
    assert!(String::from_utf8_lossy(&out.stderr).contains("fingerprint mismatch"));
    Ok(())
}

/// The hint of a running job carries the cursor; with it `ych wait` shows only
/// what is new. The client keeps nothing between the calls.
#[cfg_attr(windows, ignore = "unix-only: POSIX sh script")]
#[test]
fn wait_since_shows_only_new_output() -> R {
    let h = Harness::start(8)?; // a few seconds of waiting per call
    let out = h.ych_with(&h.config(), &["sh", "t"], Some("echo part-one; sleep 7; echo part-two; exit 7\n"))?;
    let mut text = String::from_utf8(out.stdout)?;
    assert_eq!(out.status.code(), Some(75), "{text}");
    assert!(text.contains("part-one"), "{text}");
    let (mut last, mut later) = (75, String::new());
    for _ in 0..10 {
        let (_, hint) = text.rsplit_once("keep waiting: ych wait t j1 --since ").ok_or("no hint")?;
        let since = hint.trim().to_owned();
        assert_eq!(since, "9", "the end of part-one");
        let out = h.ych(&["wait", "t", "j1", "--since", &since])?;
        (last, text) = (code(&out), String::from_utf8(out.stdout)?);
        later.push_str(&text);
        if last != 75 {
            break;
        }
    }
    assert_eq!(last, 7, "{later}");
    assert!(later.contains("part-two") && !later.contains("part-one"), "{later}");

    let v = h.json(&["wait", "t", "j1", "--since", "9"], None)?;
    assert_eq!((&v["out"]["view"], &v["out"]["cursor"]), (&"part-two\n".into(), &18.into()), "{v}");
    let v = h.json(&["wait", "t", "j1", "--since", "18"], None)?;
    assert_eq!(v["out"]["view"], "", "{v}");

    // Too much for one answer: the shortened view of everything, as without --since.
    let out = h.ych_with(&h.config(), &["sh", "t"], Some("echo begin; seq 100000 109999; echo end\n"))?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = h.ych(&["wait", "t", "j2", "--since", "6"])?;
    let text = String::from_utf8(out.stdout)?;
    assert!(text.len() < 10_000 && text.contains("begin") && text.contains("end"), "{} bytes", text.len());
    assert!(String::from_utf8_lossy(&out.stderr).contains("too many to show"));
    Ok(())
}

#[cfg_attr(windows, ignore = "unix-only: POSIX sh script")]
#[test]
fn env_options_reach_the_job() -> R {
    let h = Harness::start(30)?;
    let run = |args: &[&str]| {
        Command::new(YCH).env("YCH_CONFIG", h.config()).env("T_LOCAL", "a b").env_remove("T_UNSET").args(args).output()
    };
    let show = ["--", "sh", "-c", "echo \"<$T_ONE|$T_LOCAL>\""];
    let out = run(&[&["x", "t", "--env", "T_ONE=1=2", "--env-from", "T_LOCAL"][..], &show[..]].concat())?;
    let text = String::from_utf8(out.stdout)?;
    assert!(text.contains("<1=2|a b>"), "{text}\n{}", String::from_utf8_lossy(&out.stderr));

    for (args, want) in [
        (["--env-from", "T_UNSET"], "T_UNSET"),
        (["--env", "synthetic-secret"], "NAME=VALUE"),
        (["--env", "=x"], "NAME=VALUE"),
    ] {
        let out = run(&[&["x", "t"][..], &args[..], &show[..]].concat())?;
        let err = String::from_utf8(out.stderr)?;
        assert!(!out.status.success() && err.contains(want), "{args:?}: {err}");
    }
    let v = h.json(&["jobs", "t"], None)?;
    assert_eq!(v["jobs"].as_array().map(Vec::len), Some(1), "a refused option starts nothing: {v}");
    Ok(())
}

#[cfg_attr(windows, ignore = "unix-only: runs sleep")]
#[test]
fn jobs_can_be_filtered() -> R {
    let h = Harness::start(30)?;
    assert_eq!(code(&h.ych(&["x", "t", "--no-wait", "--", "sleep", "60"])?), 75);
    for _ in 0..2 {
        assert_eq!(code(&h.ych(&["x", "t", "--", "echo", "hi"])?), 0);
    }
    let ids = |args: &[&str]| -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let v = h.json(&[&["jobs", "t"][..], args].concat(), None)?;
        let jobs = v["jobs"].as_array().ok_or("jobs")?;
        Ok(jobs.iter().filter_map(|j| j["job"].as_str().map(str::to_owned)).collect())
    };
    assert_eq!(ids(&[])?, ["j3", "j2", "j1"]);
    assert_eq!(ids(&["--running"])?, ["j1"]);
    assert_eq!(ids(&["--last", "2"])?, ["j3", "j2"]);
    h.ych(&["kill", "t", "j1"])?;
    Ok(())
}

/// Output is retrievable by cursor and never splits a UTF-8 character.
#[cfg_attr(windows, ignore = "unix-only: sh script runs POSIX printf")]
#[test]
fn output_by_cursor() -> R {
    let h = Harness::start(30)?;
    h.ych_with(&h.config(), &["sh", "t"], Some("printf '中文中文'\n"))?;
    let a = h.json(&["out", "t", "j1", "--since", "0", "--max", "4"], None)?;
    assert_eq!(a["data"], "中");
    assert_eq!(a["next"], 3);
    let b = h.json(&["out", "t", "j1", "--since", "3"], None)?;
    assert_eq!(b["data"], "文中文");
    assert_eq!(b["eof"], true);
    Ok(())
}

#[tokio::test]
async fn whoami_checks_post_body() -> R {
    let h = Harness::start(30)?;
    let cfg = ych_client::ClientConfig::load(&h.config())?;
    let client = ych_client::Client::new(&cfg, "t", tokio::time::Instant::now() + cfg.budget())?;
    let err = client.call::<_, serde_json::Value>("whoami", &serde_json::json!({"bogus":1})).await;
    let Err(ych_client::CallError::Api { status, body }) = err else {
        return Err(format!("expected API error, got {err:?}").into());
    };
    assert_eq!(status, 400);
    assert_eq!(body.error.code, ych_proto::ErrorCode::UnknownField);
    assert_eq!(body.error.detail.ok_or("detail")?["field"], "bogus");
    Ok(())
}

#[test]
fn counter_damage_cannot_replace_a_job() -> R {
    let h = Harness::start(30)?;
    let jobs = h.dir.path().join("host/state/jobs");
    assert_eq!(h.json(&["x", "t", "--", "true"], None)?["job"], "j1");
    let old = std::fs::read(jobs.join("j1/spec.json"))?;
    std::fs::write(jobs.join("next"), "1")?;
    let fresh = h.json(&["call", "t", "exec"], Some(r#"{"sh":"echo replacement"}"#))?;
    assert_eq!(fresh["job"], "j2");
    assert_eq!(std::fs::read_to_string(jobs.join("next"))?, "3");
    assert!(std::fs::read(jobs.join("j1/spec.json"))? == old);
    for invalid in ["", "18446744073709551615"] {
        std::fs::write(jobs.join("next"), invalid)?;
        let v = h.json(&["call", "t", "exec"], Some(r#"{"sh":"echo replacement"}"#))?;
        assert_eq!(v["error"]["code"], "internal");
        assert!(std::fs::read(jobs.join("j1/spec.json"))? == old);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn advertised_job_limit_survives_restart() -> R {
    use serde_json::{Value, json};
    let mut h = Harness::start(120)?;
    let cfg = ych_client::ClientConfig::load(&h.config())?;
    let connect = || ych_client::Client::new(&cfg, "t", tokio::time::Instant::now() + cfg.budget());
    let client = connect()?;
    let limit = client.hello().await?.limits.max_jobs;
    assert_eq!(limit, 32);
    let mut ids = Vec::new();
    for _ in 0..limit {
        let job: Value = client.call("exec", &json!({"argv":["sleep","120"],"wait_ms":0})).await?;
        assert_eq!(job["state"], "running");
        ids.push(job["job"].clone());
    }
    h.stop_daemon();
    h.start_daemon()?;
    let client = connect()?;
    let extra = json!({"argv":["true"]});
    let result = client.call::<_, Value>("exec", &extra).await;
    for job in &ids {
        let _: Value = client.call("job.signal", &json!({"job":job,"signal":"KILL"})).await?;
    }
    let Err(ych_client::CallError::Api { status, body }) = result else {
        return Err(format!("expected busy, got {result:?}").into());
    };
    assert_eq!(status, 429);
    assert_eq!(body.error.code, ych_proto::ErrorCode::Busy);
    assert!(body.error.retry);
    let done: Value = client.call("job.wait", &json!({"job":ids[0]})).await?;
    assert_eq!(done["state"], "killed");
    assert_eq!(client.call::<_, Value>("exec", &extra).await?["exit"]["code"], 0);
    Ok(())
}

#[test]
fn stalled_handshakes_are_bounded() -> R {
    use std::io::Read;
    use std::net::TcpStream;
    let h = Harness::start(30)?;
    let connect = || TcpStream::connect(("127.0.0.1", h.port));
    let mut held = (0..64).map(|_| connect()).collect::<std::io::Result<Vec<_>>>()?;
    let mut extra = connect()?;
    extra.set_read_timeout(Some(Duration::from_secs(2)))?;
    assert_eq!(extra.read(&mut [0])?, 0);
    let first = &mut held[0];
    first.set_read_timeout(Some(Duration::from_secs(13)))?;
    let start = Instant::now();
    assert_eq!(first.read(&mut [0])?, 0);
    assert!(start.elapsed() >= Duration::from_secs(7));
    drop(held);
    assert_eq!(h.json(&["whoami", "t"], None)?["host"], "t");
    Ok(())
}

#[cfg(unix)]
#[test]
fn private_job_files() -> R {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::start(30)?;
    assert_eq!(h.json(&["x", "t", "--", "echo", "private"], None)?["exit"]["code"], 0);
    let state = h.dir.path().join("host/state");
    let job = state.join("jobs/j1");
    let mode = |p: &Path| std::fs::metadata(p).map(|m| m.permissions().mode() & 0o777);
    for dir in [&state, &state.join("jobs"), &job] {
        assert_eq!(mode(dir)?, 0o700, "{dir:?}");
    }
    assert_eq!(mode(&job.join("spec.json"))?, 0o600);
    for entry in std::fs::read_dir(job)? {
        let path = entry?.path();
        assert_eq!(mode(&path)?, 0o600, "{path:?}");
    }
    Ok(())
}

#[test]
fn unknown_field_preserves_punctuation() -> R {
    let h = Harness::start(30)?;
    let key = "中文`a\\\"b`, expected x";
    let args = serde_json::json!({"job":"j1","view":{(key):true}});
    let v = h.json(&["call", "t", "job.get"], Some(&args.to_string()))?;
    assert_eq!(v["error"]["code"], "unknown_field");
    assert_eq!(v["error"]["detail"]["field"], key);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn signal_requires_matching_unreaped_leader() -> R {
    let h = Harness::start(30)?;
    let v = h.json(&["call", "t", "exec"], Some(r#"{"sh":"sleep 60 &","keep_background":true,"wait_ms":200}"#))?;
    assert_eq!(v["state"], "running");
    let path = h.dir.path().join("host/state/jobs/j1/pid.json");
    let deadline = Instant::now() + Duration::from_secs(5);
    let pid = loop {
        if let Some(pid) = ych_platform::read_json::<ych_platform::PidInfo>(&path)
            && std::fs::read_to_string(format!("/proc/{}/stat", pid.child_pid))?.contains(") Z ")
        {
            break pid;
        }
        assert!(Instant::now() < deadline, "expected retained zombie");
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stale = pid.clone();
    stale.child_start = Some(pid.child_start.ok_or("missing start")? + 1);
    ych_platform::write_json_atomic(&path, &stale)?;
    let rejected = h.json(&["kill", "t", "j1"], None)?;
    assert_eq!(rejected["state"], "running");
    assert_eq!(rejected["delivered"], false);
    ych_platform::write_json_atomic(&path, &pid)?;
    assert_eq!(h.json(&["kill", "t", "j1"], None)?["delivered"], true);
    assert_eq!(h.json(&["wait", "t", "j1"], None)?["state"], "exited");
    Ok(())
}

#[test]
fn zero_timeout_and_corrupt_list_entries() -> R {
    let h = Harness::start(30)?;
    let v = h.json(&["call", "t", "exec"], Some(r#"{"sh":"true","timeout_ms":0}"#))?;
    assert_eq!(v["error"]["code"], "bad_request");
    assert_eq!(h.json(&["x", "t", "--", "true"], None)?["job"], "j1");
    let jobs = h.dir.path().join("host/state/jobs");
    for n in 2..=51 {
        let dir = jobs.join(format!("j{n}"));
        std::fs::create_dir(&dir)?;
        std::fs::write(dir.join("meta.json"), "{")?;
    }
    let v = h.json(&["call", "t", "job.list"], None)?;
    assert_eq!(v["jobs"].as_array().ok_or("jobs")?.len(), 1);
    assert_eq!(v["jobs"][0]["job"], "j1");
    Ok(())
}

#[cfg(unix)]
#[test]
fn unknown_key_closes_after_unauthorized() -> R {
    let h = Harness::start(30)?;
    let fp = keygen(&h.dir.path().join("rogue"), "client")?;
    let out = Command::new("python3")
        .current_dir(h.dir.path())
        .arg("-c")
        .arg(
            r#"
import base64, http.client, json, pathlib, socket, ssl, sys, tempfile
port, fp = sys.argv[1:]
ctx = ssl.create_default_context(cafile="host/host.cert.pem")
ctx.check_hostname = False
# Same PKCS#8 v2 to v1 conversion as conformance_p1b for OpenSSL 3.0.
pem = pathlib.Path("rogue/client.key.pem").read_text().splitlines()
der = base64.b64decode("".join(pem[1:-1]))
if len(der) == 83 and der[48:50] == b"\x81\x21":
    der = bytes.fromhex("302e020100") + der[5:48]
with tempfile.NamedTemporaryFile() as f:
    f.write(("\n".join([pem[0], base64.b64encode(der).decode(), pem[-1]]) + "\n").encode())
    f.flush()
    ctx.load_cert_chain("rogue/client.cert.pem", f.name)

def connect(proto):
    ctx.set_alpn_protocols([proto])
    s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", int(port)), timeout=5))
    assert s.selected_alpn_protocol() == proto
    return s

def check(body):
    error = json.loads(body)["error"]
    assert error["code"] == "unauthorized" and error["detail"]["fingerprint"] == fp

def frame(kind, flags, stream, data):
    return len(data).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + data

with connect("h2") as s:
    # HPACK GET, https, :authority localhost, :path /v1/whoami.
    headers = b"\x82\x87\x01\x09localhost\x04\x0a/v1/whoami"
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"") + frame(1, 5, 1, headers))
    body, goaway, ended, unauthorized = bytearray(), False, False, False
    # Deliberately leave shutdown PING unanswered. GOAWAY alone must not
    # keep the slot alive indefinitely. Require EOF and a complete response.
    with s.makefile("rb") as reader:
        while head := reader.read(9):
            assert len(head) == 9
            size = int.from_bytes(head[:3], "big")
            data = reader.read(size)
            assert len(data) == size
            kind, flags, stream = head[3], head[4], int.from_bytes(head[5:], "big")
            if kind == 1 and stream == 1:
                # HPACK :status (name index 8), literal or Huffman-encoded "401".
                unauthorized = data[0] in (8, 24, 72) and data[1:].startswith((b"\x03401", b"\x82\x68\x01"))
            if kind == 7:
                assert data[4:8] == bytes(4)
                goaway = True
            if kind == 0 and stream == 1:
                body.extend(data)
                ended = bool(flags & 1)
    assert unauthorized and goaway and ended, (unauthorized, goaway, ended)
    check(body)

with connect("http/1.1") as s:
    s.sendall(b"GET /v1/whoami HTTP/1.1\r\nHost: localhost\r\n\r\n")
    r = http.client.HTTPResponse(s)
    r.begin()
    assert r.status == 401 and r.getheader("Connection", "").lower() == "close"
    check(r.read())
    assert not s.recv(1)

"#,
        )
        .arg(h.port.to_string())
        .arg(fp)
        .output()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    Ok(())
}
