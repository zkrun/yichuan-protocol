#[allow(unused_imports)]
use super::p2_harness::*;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn spawn_cli(h: &Harness, args: &[&str], stdin: Option<&str>) -> Result<Child, std::io::Error> {
    let mut cmd = Command::new(YCH);
    cmd.env("YCH_CONFIG", h.client_config())
        .current_dir(h.dir.path().join("client"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = cmd.spawn()?;
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        use std::io::Write;
        pipe.write_all(input.as_bytes())?;
    }
    Ok(child)
}

/// Append a fresh bearer token to the harness's `tokens` file and return
/// its `Authorization` header value (spec §6.6).
fn bearer_auth(h: &Harness, name: &str) -> Res<String> {
    let token = ych_auth::bearer::generate()?;
    let path = h.host_dir().join("tokens");
    let mut text = std::fs::read_to_string(&path)?;
    text.push_str(&format!("sha256:{} name={name}\n", sha256_hex(token.as_bytes())));
    std::fs::write(&path, text)?;
    Ok(format!("Bearer {token}"))
}

fn wait_for<T>(mut check: impl FnMut() -> Option<T>, what: &str, diag: impl Fn() -> String) -> Res<T> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(value) = check() {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}; {}", diag()).into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One `op.get` call whose CLI budget is capped at `budget_s` seconds (the
/// remaining wait budget), so a single hung call cannot outlive the bounded
/// wait. Any CLI, transport or JSON error is returned as an error.
fn op_get_with_budget(h: &Harness, key: &str, budget_s: u64) -> Res<serde_json::Value> {
    let orig = std::fs::read_to_string(h.client_config())?;
    let patched = orig
        .lines()
        .map(|line| if line.starts_with("budget_s = ") { format!("budget_s = {budget_s}") } else { line.to_owned() })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let cfg = h.dir.path().join("client/opget-budget.toml");
    std::fs::write(&cfg, patched)?;
    let mut cmd = Command::new(YCH);
    cmd.env("YCH_CONFIG", &cfg)
        .current_dir(h.dir.path().join("client"))
        .args(["--json", "call", "t", "op.get"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(mut pipe) = child.stdin.take() {
        use std::io::Write;
        pipe.write_all(&serde_json::to_vec(&serde_json::json!({ "key": key }))?)?;
    }
    let out = child.wait_with_output()?;
    serde_json::from_slice(&out.stdout).map_err(|e| {
        format!("{e}: {} / {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)).into()
    })
}

/// Wait for an exec key to reach op.get state `done` (spec §7.1). Only an
/// explicit `state == "pending"` ("acceptance is still incomplete, ask
/// again") is retried; CLI/transport/JSON errors and any other state are
/// returned immediately instead of being swallowed until the timeout.
/// Each query gets only the remaining wait budget.
fn wait_op_get_done(h: &Harness, key: &str, what: &str, diag: impl Fn() -> String) -> Res<serde_json::Value> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("timed out waiting for {what}; {}", diag()).into());
        }
        let remaining = deadline.saturating_duration_since(now);
        // The CLI budget is whole seconds: never give a single call more
        // than the time left before the wait deadline.
        let budget_s = remaining.as_secs();
        if budget_s == 0 {
            return Err(format!("timed out waiting for {what}; {}", diag()).into());
        }
        let got = op_get_with_budget(h, key, budget_s)?;
        match got["state"].as_str() {
            Some("done") => return Ok(got),
            Some("pending") => {}
            _ => return Err(format!("op.get for {what} returned unexpected response: {got}; {}", diag()).into()),
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}; {}", diag()).into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn pending_dir(h: &Harness) -> PathBuf {
    h.dir.path().join("client/.ych/pending")
}

fn pending_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect()
}

/// Timeout diagnostics: every entry in the pending directory with its
/// contents, and the marker file's contents.
fn pending_diag(dir: &Path, marker: &Path) -> String {
    let mut listing = Vec::new();
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                let body = std::fs::read_to_string(&path).unwrap_or_else(|e| format!("<unreadable: {e}>"));
                listing.push(format!("{name}: {body}"));
            }
        }
        Err(e) => listing.push(format!("<dir unreadable: {e}>")),
    }
    let marker_text = std::fs::read_to_string(marker).unwrap_or_else(|e| format!("<{e}>"));
    format!("pending dir {}: [{}]; marker {}: {:?}", dir.display(), listing.join(", "), marker.display(), marker_text)
}

/// Safety net for tests whose remote command waits for a release file:
/// if the test returns early or panics before writing it, create the file
/// while the harness temp directory still exists so the remote job ends
/// instead of lingering as an orphan shim/shell. Declared after `Harness`
/// so it drops before the harness stops the daemon and removes its dir.
struct ReleaseOnDrop {
    path: PathBuf,
}

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        if !self.path.exists() {
            let _ = std::fs::write(&self.path, b"release-on-drop");
        }
    }
}

/// op.get on an exec key returns `done` with the job's JobResult and
/// `untrusted` prefixed with `result.`; an unknown key is 404; another
/// identity's key is 404.
#[cfg_attr(windows, ignore = "unix-only: sh script loops with test -e/-d and sleep")]
#[test]
fn op_get_by_key() -> R {
    let mut h = Harness::start()?;
    let marker = h.dir.path().join("op-get-runs");
    let release = h.dir.path().join("op-get-release");
    let _release_guard = ReleaseOnDrop { path: release.clone() };
    let script = format!(
        "echo started >> '{m}'; i=0; while [ ! -e '{r}' ] && [ -d '{d}' ] && [ \"$i\" -lt 1200 ]; do \
         sleep 0.05; i=$((i+1)); done; echo hello",
        m = marker.display(),
        r = release.display(),
        d = h.dir.path().display(),
    );
    let child = spawn_cli(&h, &["--json", "sh", "t", "--timeout", "60"], Some(&script))?;
    let dir = pending_dir(&h);
    let files = wait_for(
        || {
            let files = pending_files(&dir);
            (!files.is_empty()).then_some(files)
        },
        "pending record",
        || pending_diag(&dir, &marker),
    )?;
    assert_eq!(files.len(), 1, "{files:?}");
    let raw = std::fs::read_to_string(&files[0])?;
    assert!(!raw.contains("op-get-runs"), "pending record stored the request body: {raw}");
    assert!(!raw.contains("echo hello"), "pending record stored the request body: {raw}");
    let record: serde_json::Value = serde_json::from_str(&raw)?;
    let key = record["key"].as_str().ok_or("key")?.to_owned();
    assert_eq!(record["op"], "exec", "{record}");
    assert_eq!(record["host"], "t", "{record}");
    assert_eq!(key.len(), 26, "{record}");
    assert!(record.get("body").is_none() && record.get("sh").is_none(), "{record}");
    assert!(record["body_sha256"].as_str().is_some_and(|h| h.starts_with("SHA256:")), "{record}");
    assert!(record["time_ms"].as_u64().is_some(), "{record}");

    // spec §7.1: the server publishes the exec index before it starts the
    // remote command, so waiting for the marker (written by the remote
    // command itself) guarantees the key is already accepted with `done`
    // or an explicit `pending`; querying before the index exists would
    // legitimately answer `not_found`. The shim may still be publishing
    // job metadata when the marker appears ("acceptance is still
    // incomplete, so ask again"), so after the bounded marker wait, wait
    // for op.get to report `done`.
    wait_for(|| marker.exists().then_some(()), "remote command start", || pending_diag(&dir, &marker))?;
    let got = wait_op_get_done(&h, &key, "op.get to report done for the exec key", || pending_diag(&dir, &marker))?;

    // spec §7.1: accepted exec key -> state done, result is the current
    // JobResult rendered with view, untrusted = op list prefixed result.
    assert_eq!(got["state"], "done", "{got}");
    assert_eq!(got["op"], "exec", "{got}");
    assert_eq!(got["key"], key.as_str(), "{got}");
    assert_eq!(got["result"]["job"], "j1", "{got}");
    let own = got["result"]["untrusted"].as_array().ok_or("result.untrusted")?;
    assert!(!own.is_empty(), "{got}");
    let prefixed: Vec<String> = own.iter().filter_map(|v| v.as_str().map(|s| format!("result.{s}"))).collect();
    let untrusted: Vec<String> =
        got["untrusted"].as_array().ok_or("untrusted")?.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect();
    assert_eq!(untrusted, prefixed, "{got}");

    // Release the blocked remote command and let the CLI finish.
    std::fs::write(&release, b"go")?;
    let output = child.wait_with_output()?;
    assert!(output.status.success(), "{output:?}");
    let finished = h.call("op.get", &serde_json::json!({ "key": key }))?;
    assert_eq!(finished["state"], "done", "{finished}");
    assert_eq!(finished["result"]["state"], "exited", "{finished}");
    assert_eq!(finished["result"]["exit"]["code"], 0, "{finished}");
    assert!(finished["result"]["out"]["view"].as_str().is_some_and(|v| v.contains("hello")), "{finished}");

    // spec §7.1: unknown key is 404 not_found.
    let unknown = h.call("op.get", &serde_json::json!({ "key": "01ARZ3NDEKTSV4RRFFQ69G5FAV" }))?;
    assert_eq!(err_code(&unknown), Some("not_found"), "{unknown}");

    // spec §7: keys are scoped to the authenticated identity; another
    // certificate's op.get cannot see this caller's key.
    let client_cfg = std::fs::read_to_string(h.client_config())?;
    let host_fp = client_cfg
        .lines()
        .find_map(|line| line.strip_prefix("fp = \"")?.strip_suffix('"'))
        .ok_or("host fp")?
        .to_owned();
    let other_dir = h.dir.path().join("other");
    std::fs::create_dir_all(&other_dir)?;
    let other_fp = keygen(&other_dir, "other")?;
    let auth_path = h.host_dir().join("authorized_clients");
    let mut auth = std::fs::read_to_string(&auth_path)?;
    auth.push_str(&format!("{other_fp} name=other role=admin\n"));
    std::fs::write(&auth_path, auth)?;
    h.restart_daemon()?;
    let other_cfg = other_dir.join("config.toml");
    std::fs::write(
        &other_cfg,
        format!(
            "budget_s = 30\ncert = \"other.cert.pem\"\nkey = \"other.key.pem\"\n\
             [hosts.t]\nurl = \"https://127.0.0.1:{}\"\nfp = \"{host_fp}\"\n",
            h.port
        ),
    )?;
    let mut cmd = Command::new(YCH);
    cmd.args(["--config", other_cfg.to_str().ok_or("other config")?, "--json", "call", "t", "op.get"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut other = cmd.spawn()?;
    {
        use std::io::Write;
        other.stdin.take().ok_or("stdin")?.write_all(&serde_json::to_vec(&serde_json::json!({ "key": key }))?)?;
    }
    let out = other.wait_with_output()?;
    let response: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(err_code(&response), Some("not_found"), "{response}");
    Ok(())
}

/// B7: kill the CLI during `ych x`; `ych pending` reports the job id, the
/// command ran exactly once, and the pending record is gone afterwards.
#[cfg_attr(windows, ignore = "unix-only: sh -c script loops with test -e/-d and sleep")]
#[test]
fn pending_resolves_killed_exec() -> R {
    let h = Harness::start_with(Opts { budget_s: Some(30), ..Opts::default() })?;
    let marker = h.dir.path().join("pending-b7-runs");
    let release = h.dir.path().join("pending-b7-release");
    let _release_guard = ReleaseOnDrop { path: release.clone() };
    let script = format!(
        "echo start >> '{m}'; i=0; while [ ! -e '{r}' ] && [ -d '{d}' ] && [ \"$i\" -lt 1200 ]; do \
         sleep 0.05; i=$((i+1)); done; echo end >> '{m}'",
        m = marker.display(),
        r = release.display(),
        d = h.dir.path().display(),
    );
    let args = ["--json", "x", "t", "--timeout", "60", "--", "sh", "-c", script.as_str()];
    let mut child = spawn_cli(&h, &args, None)?;
    let dir = pending_dir(&h);
    wait_for(|| (!pending_files(&dir).is_empty()).then_some(()), "pending record", || pending_diag(&dir, &marker))?;
    // The marker only shows the remote command started (spec §5.10: all
    // checks passed before anything ran); it does not show the shim has
    // published job metadata yet, so op.get below waits for `done`.
    wait_for(|| marker.exists().then_some(()), "remote command start", || pending_diag(&dir, &marker))?;
    child.kill()?;
    let _ = child.wait();
    let files = pending_files(&dir);
    assert_eq!(files.len(), 1, "pending record must survive a killed CLI: {files:?}");

    // spec §7.1: op.get state `done` for exec means the key is bound to
    // the job and its metadata is published; while acceptance is
    // incomplete op.get answers `pending` ("ask again; never resend").
    // The remote command is still blocked on the release file here, so
    // `ych pending` below resolves a still-running job to its job id.
    let raw = std::fs::read_to_string(&files[0])?;
    let record: serde_json::Value = serde_json::from_str(&raw)?;
    let key = record["key"].as_str().ok_or("pending record missing key")?.to_owned();
    wait_op_get_done(&h, &key, "op.get to report done for the killed request's key", || pending_diag(&dir, &marker))?;

    let out = h.ych(&["pending"], None)?;
    let stdout = String::from_utf8(out.stdout)?;
    assert!(out.status.success(), "ych pending failed: {stdout} / {}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("j1"), "ych pending must report the job id: {stdout}");
    assert!(stdout.contains("exec") && stdout.contains("done"), "{stdout}");
    assert!(pending_files(&dir).is_empty(), "pending record must be gone after ych pending");

    // Let the remote command finish; it runs to completion once and
    // `ych pending` never re-executes it.
    std::fs::write(&release, b"go")?;
    wait_for(
        || std::fs::read_to_string(&marker).ok().is_some_and(|text| text.contains("end")).then_some(()),
        "remote command end",
        || pending_diag(&dir, &marker),
    )?;
    assert_eq!(std::fs::read_to_string(&marker)?, "start\nend\n");
    let jobs = h.call("job.list", &serde_json::json!({}))?;
    let ids: Vec<&str> = jobs["jobs"].as_array().ok_or("jobs")?.iter().filter_map(|job| job["job"].as_str()).collect();
    assert_eq!(ids, ["j1"], "pending resolution re-executed the request: {jobs}");
    Ok(())
}

/// New pending records name the host they were sent to, so `ych pending`
/// asks only that host. Records written before host routing (no `host`)
/// still fall back to every configured host.
#[cfg_attr(windows, ignore = "unix-only: sh -c script loops with test -e/-d and sleep")]
#[test]
fn pending_routes_by_recorded_host_and_legacy_falls_back() -> R {
    let h = Harness::start_with(Opts { budget_s: Some(30), ..Opts::default() })?;
    // A second config entry for the same daemon, sorting before "t": if
    // ych pending iterates all hosts it reaches "a-other" first.
    let cfg_path = h.client_config();
    let cfg = std::fs::read_to_string(&cfg_path)?;
    let fp = cfg.lines().find_map(|line| line.strip_prefix("fp = \"")?.strip_suffix('"')).ok_or("host fp")?.to_owned();
    std::fs::write(
        &cfg_path,
        format!("{cfg}\n[hosts.a-other]\nurl = \"https://127.0.0.1:{}\"\nfp = \"{fp}\"\n", h.port),
    )?;
    let marker = h.dir.path().join("pending-host-runs");
    let release = h.dir.path().join("pending-host-release");
    let _release_guard = ReleaseOnDrop { path: release.clone() };
    let script = format!(
        "echo start >> '{m}'; i=0; while [ ! -e '{r}' ] && [ -d '{d}' ] && [ \"$i\" -lt 1200 ]; do \
         sleep 0.05; i=$((i+1)); done; echo end >> '{m}'",
        m = marker.display(),
        r = release.display(),
        d = h.dir.path().display(),
    );
    let args = ["--json", "x", "t", "--timeout", "60", "--", "sh", "-c", script.as_str()];
    let mut child = spawn_cli(&h, &args, None)?;
    let dir = pending_dir(&h);
    let files = wait_for(
        || {
            let files = pending_files(&dir);
            (!files.is_empty()).then_some(files)
        },
        "pending record",
        || pending_diag(&dir, &marker),
    )?;
    wait_for(|| marker.exists().then_some(()), "remote command start", || pending_diag(&dir, &marker))?;
    child.kill()?;
    let _ = child.wait();
    let raw = std::fs::read_to_string(&files[0])?;
    let record: serde_json::Value = serde_json::from_str(&raw)?;
    assert_eq!(record["host"], "t", "{record}");
    let key = record["key"].as_str().ok_or("key")?.to_owned();
    // A legacy record with the same key and no host field.
    let legacy = serde_json::json!({
        "op": "exec", "key": key, "body_sha256": "SHA256:00", "time_ms": 0
    });
    std::fs::write(dir.join("legacy.json"), serde_json::to_vec(&legacy)?)?;

    // spec §7.1: op.get for exec is `done` once the key is bound to the
    // job and its metadata is published, with `result` being the current
    // JobResult (the job may still be running). Wait for `done` while the
    // remote command is blocked on the release file, so the single
    // `ych pending` call below sees both records as done; `pending` only
    // covers incomplete acceptance.
    wait_op_get_done(&h, &key, "op.get to report done for the killed request's key", || pending_diag(&dir, &marker))?;
    let out = h.ych(&["--json", "pending"], None)?;
    let stdout = String::from_utf8(out.stdout)?;
    assert!(out.status.success(), "ych pending failed: {stdout} / {}", String::from_utf8_lossy(&out.stderr));
    let entries: Vec<serde_json::Value> = serde_json::from_str(&stdout)?;
    assert_eq!(entries.len(), 2, "{stdout}");
    assert_eq!(entries[0]["host"], "a-other", "{stdout}");
    assert_eq!(entries[1]["host"], "t", "{stdout}");
    for entry in &entries {
        assert_eq!(entry["state"], "done", "{stdout}");
        assert_eq!(entry["result"]["job"], "j1", "{stdout}");
    }
    assert!(pending_files(&dir).is_empty(), "pending records must be gone: {:?}", pending_files(&dir));
    std::fs::write(&release, b"go")?;
    wait_for(
        || std::fs::read_to_string(&marker).ok().is_some_and(|text| text.contains("end")).then_some(()),
        "remote command end",
        || pending_diag(&dir, &marker),
    )?;
    let jobs = h.call("job.list", &serde_json::json!({}))?;
    let ids: Vec<&str> = jobs["jobs"].as_array().ok_or("jobs")?.iter().filter_map(|job| job["job"].as_str()).collect();
    assert_eq!(ids, ["j1"], "pending resolution re-executed the request: {jobs}");
    Ok(())
}

/// Review of #29 (low): end to end, `ych pending HOST` touches only that
/// host's records and host-less (old) ones; a 404 removes a record only
/// when it is final (the record names the host asked, or every
/// configured host was asked), otherwise the record is kept and reported
/// `unresolved` (spec §7.1, §4.1). Records use keys never sent, so every
/// op.get is a 404.
#[test]
fn pending_host_keeps_other_and_legacy_records() -> R {
    let h = Harness::start_with(Opts { budget_s: Some(30), ..Opts::default() })?;
    let cfg_path = h.client_config();
    let cfg = std::fs::read_to_string(&cfg_path)?;
    let fp = cfg.lines().find_map(|line| line.strip_prefix("fp = \"")?.strip_suffix('"')).ok_or("host fp")?.to_owned();
    std::fs::write(
        &cfg_path,
        format!("{cfg}\n[hosts.b-other]\nurl = \"https://127.0.0.1:{}\"\nfp = \"{fp}\"\n", h.port),
    )?;
    let dir = pending_dir(&h);
    std::fs::create_dir_all(&dir)?;
    let record = |key: &str, host: Option<&str>| {
        let mut r = serde_json::json!({"op": "exec", "key": key, "body_sha256": "SHA256:00", "time_ms": 0});
        if let Some(host) = host {
            r["host"] = serde_json::json!(host);
        }
        serde_json::to_vec(&r)
    };
    let (on_t, on_b, legacy) = (dir.join("on-t.json"), dir.join("on-b.json"), dir.join("legacy.json"));
    std::fs::write(&on_t, record("01JAAAAAAAAAAAAAAAAAAAAAA1", Some("t"))?)?;
    std::fs::write(&on_b, record("01JAAAAAAAAAAAAAAAAAAAAAA2", Some("b-other"))?)?;
    std::fs::write(&legacy, record("01JAAAAAAAAAAAAAAAAAAAAAA3", None)?)?;

    let out = h.ych(&["--json", "pending", "t"], None)?;
    let stdout = String::from_utf8(out.stdout)?;
    assert!(out.status.success(), "ych pending t: {stdout} / {}", String::from_utf8_lossy(&out.stderr));
    let entries: Vec<serde_json::Value> = serde_json::from_str(&stdout)?;
    let state = |key: &str| entries.iter().find(|e| e["key"] == key).map(|e| e["state"].clone());
    assert_eq!(state("01JAAAAAAAAAAAAAAAAAAAAAA1"), Some(serde_json::json!("not_found")), "{stdout}");
    assert_eq!(state("01JAAAAAAAAAAAAAAAAAAAAAA2"), None, "other host's record must not be asked: {stdout}");
    assert_eq!(state("01JAAAAAAAAAAAAAAAAAAAAAA3"), Some(serde_json::json!("unresolved")), "{stdout}");
    assert!(!on_t.exists(), "the record for t is final on a 404");
    assert!(on_b.exists(), "the record for b-other must stay");
    assert!(legacy.exists(), "a host-less record asked on one of two hosts must stay");

    // Every configured host asked: both remaining 404s are final.
    let out = h.ych(&["--json", "pending"], None)?;
    assert!(out.status.success(), "ych pending: {}", String::from_utf8_lossy(&out.stderr));
    assert!(pending_files(&dir).is_empty(), "left: {:?}", pending_files(&dir));
    Ok(())
}

/// Keys are scoped per op (spec §7): one key used for an exec and an
/// fs.edit runs both; op.get without `op` is 400 `ambiguous_key`, with
/// `op` it finds each. Spec §7, §7.1, §5.5.
#[cfg_attr(windows, ignore = "unix-only: uses POSIX true for exec")]
#[test]
fn op_get_key_scope_per_op() -> R {
    use serde_json::json;
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let auth = bearer_auth(&h, "scoped")?;
    let path = h.work("scope.txt");
    std::fs::write(&path, b"a=1\n")?;
    let path_s = path.to_string_lossy().into_owned();
    let key = "00000000000000000000000002";

    // §7: "the same key may name one `exec` and one `fs.edit`, never two
    // requests of one op." Both requests must execute.
    let exec_body = serde_json::to_vec(&json!({"argv": ["true"], "wait_ms": 10000}))?;
    let exec_resp = http_plain(
        bp,
        "POST",
        "/v1/exec",
        &[("Authorization", &auth), ("Content-Type", "application/json"), (ych_proto::headers::IDEMPOTENCY_KEY, key)],
        &exec_body,
    )?;
    assert_eq!(exec_resp.status, 200, "{}", String::from_utf8_lossy(&exec_resp.body));
    let exec_json = exec_resp.json()?;
    assert_eq!(err_code(&exec_json), None, "{exec_json}");
    assert_eq!(exec_json["state"], "exited", "exec must have run: {exec_json}");
    assert_eq!(exec_json["exit"]["code"], 0, "{exec_json}");

    let edit_body = serde_json::to_vec(&json!({
        "path": path_s,
        "edits": [{"old": "a=1", "new": "a=2"}]
    }))?;
    let edit_resp = http_plain(
        bp,
        "POST",
        "/v1/fs.edit",
        &[("Authorization", &auth), ("Content-Type", "application/json"), (ych_proto::headers::IDEMPOTENCY_KEY, key)],
        &edit_body,
    )?;
    assert_eq!(edit_resp.status, 200, "{}", String::from_utf8_lossy(&edit_resp.body));
    let edit_json = edit_resp.json()?;
    assert_eq!(err_code(&edit_json), None, "{edit_json}");
    assert_eq!(edit_json["path"], path_s.as_str(), "{edit_json}");
    assert_eq!(edit_json["sha256"], sha256_hex(b"a=2\n").as_str(), "{edit_json}");
    assert_eq!(edit_json["replaced"], 1, "{edit_json}");
    assert_eq!(std::fs::read(&path)?, b"a=2\n", "fs.edit with the shared key must have executed");

    let op_get = |args: &serde_json::Value| -> Res<Http> {
        http_plain(
            bp,
            "POST",
            "/v1/op.get",
            &[("Authorization", &auth), ("Content-Type", "application/json")],
            &serde_json::to_vec(args)?,
        )
    };

    // §7.1: "If it exists for more than one op and `op` is absent, answer
    // `400 bad_request` with `detail: {reason: "ambiguous_key", ops}`."
    let ambiguous = op_get(&json!({"key": key}))?;
    assert_eq!(ambiguous.status, 400, "{}", String::from_utf8_lossy(&ambiguous.body));
    let ambiguous_json = ambiguous.json()?;
    assert_eq!(err_code(&ambiguous_json), Some("bad_request"), "{ambiguous_json}");
    assert_eq!(ambiguous_json["error"]["detail"]["reason"], "ambiguous_key", "{ambiguous_json}");
    let mut ops = ambiguous_json["error"]["detail"]["ops"].as_array().ok_or("ambiguous ops")?.clone();
    ops.sort_by_key(|a| a.to_string());
    assert_eq!(ops, [json!("exec"), json!("fs.edit")], "{ambiguous_json}");

    // §7.1: with `op`, each binding is found and done, with its stored result.
    let by_exec = op_get(&json!({"key": key, "op": "exec"}))?.json()?;
    assert_eq!(err_code(&by_exec), None, "{by_exec}");
    assert_eq!(by_exec["key"], key, "{by_exec}");
    assert_eq!(by_exec["op"], "exec", "{by_exec}");
    assert_eq!(by_exec["state"], "done", "{by_exec}");
    assert_eq!(by_exec["result"]["state"], "exited", "{by_exec}");
    assert_eq!(by_exec["result"]["exit"]["code"], 0, "{by_exec}");

    let by_edit = op_get(&json!({"key": key, "op": "fs.edit"}))?.json()?;
    assert_eq!(err_code(&by_edit), None, "{by_edit}");
    assert_eq!(by_edit["key"], key, "{by_edit}");
    assert_eq!(by_edit["op"], "fs.edit", "{by_edit}");
    assert_eq!(by_edit["state"], "done", "{by_edit}");
    assert_eq!(by_edit["result"], edit_json, "{by_edit}");
    Ok(())
}
