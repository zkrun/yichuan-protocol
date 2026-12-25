//! P3-01: stdin, `job.input`, the input log, `op.get` by job (spec §12.9,
//! §7, §7.1, §17.1, ADR-0016). Keys must be set explicitly where a test
//! replays (raw HTTP on the bearer listener, see conformance_p2 `pending`).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::p2_harness::{Harness, Opts, R, Res, err_code, http_plain, sha256_hex};

fn bearer_auth(h: &Harness, name: &str) -> Res<String> {
    let token = ych_auth::bearer::generate()?;
    let path = h.host_dir().join("tokens");
    let mut text = fs::read_to_string(&path)?;
    text.push_str(&format!("sha256:{} name={name}\n", sha256_hex(token.as_bytes())));
    fs::write(&path, text)?;
    Ok(format!("Bearer {token}"))
}

fn key(n: u64) -> String {
    format!("{n:026}")
}

fn raw_post(h: &Harness, auth: &str, op: &str, idem: Option<&str>, body: &Value) -> Res<(u16, Value)> {
    let port = h.bearer_port.ok_or("bearer port")?;
    let bytes = serde_json::to_vec(body)?;
    let mut headers = vec![("Authorization", auth), ("Content-Type", "application/json")];
    if let Some(key) = idem {
        headers.push((ych_proto::headers::IDEMPOTENCY_KEY, key));
    }
    let resp = http_plain(port, "POST", &format!("/v1/{op}"), &headers, &bytes)?;
    let value = resp.json().unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&resp.body) }));
    Ok((resp.status, value))
}

fn job_input(h: &Harness, auth: &str, key: &str, job: &str, items: Value) -> Res<(u16, Value)> {
    raw_post(h, auth, "job.input", Some(key), &json!({ "job": job, "items": items }))
}

fn job_of(r: &Value) -> Res<String> {
    assert_eq!(err_code(r), None, "{r}");
    r["job"].as_str().map(str::to_owned).ok_or_else(|| "job id".into())
}

fn exec_pipe(h: &Harness, script: &str, wait_ms: u64) -> Res<String> {
    let r = h.call("exec", &json!({ "sh": script, "stdin": "pipe", "wait_ms": wait_ms }))?;
    job_of(&r)
}

fn get_job(h: &Harness, job: &str, wait_ms: u64) -> Res<Value> {
    h.call("job.wait", &json!({ "job": job, "wait_ms": wait_ms, "view": { "mode": "all", "budget": 200000 } }))
}

fn wait_for<T>(what: &str, mut check: impl FnMut() -> Res<Option<T>>) -> Res<T> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(value) = check()? {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Confirm the crashed daemon exited before restarting on the same state
/// directory: neither listener accepts connections any more.
fn wait_old_daemon_gone(h: &Harness) -> R {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let listening = std::iter::once(h.port)
            .chain(h.bearer_port)
            .any(|port| std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
        if !listening {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("the old daemon still accepts connections".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Stage one record whose journal line is past an unpublished `head` (a
/// directory at `journal/head.tmp`): the call is `409 audit_pending` and
/// leaves the record staged.
fn stage_unpublished(h: &Harness, auth: &str, job: &str, k: &str, body: &Value, n: u64) -> R {
    let tmp = h.state_dir().join("journal/head.tmp");
    fs::create_dir(&tmp)?;
    let (status, res) = job_input(h, auth, k, job, body.clone())?;
    assert_eq!(status, 409, "{res}");
    assert_eq!(res["error"]["detail"], json!({ "reason": "audit_pending", "n": n }), "{res}");
    fs::remove_dir(&tmp)?;
    Ok(())
}

fn job_dir(h: &Harness, job: &str) -> PathBuf {
    h.state_dir().join("jobs").join(job)
}

fn input_log_values(h: &Harness, job: &str) -> Res<Vec<Value>> {
    let path = job_dir(h, job).join("input.jsonl");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    Ok(bytes
        .split(|&b| b == b'\n')
        .filter(|line| !line.is_empty())
        .map(serde_json::from_slice)
        .collect::<Result<_, _>>()?)
}

fn input_commit_n(h: &Harness, job: &str) -> u64 {
    fs::read(job_dir(h, job).join("input.commit"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v["n"].as_u64())
        .unwrap_or(0)
}

fn input_ack(h: &Harness, job: &str) -> Value {
    fs::read(job_dir(h, job).join("input.ack"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .unwrap_or_else(|| json!({ "n": 0 }))
}

fn journal_text(h: &Harness) -> Res<String> {
    Ok(fs::read_to_string(h.state_dir().join("journal/journal.jsonl")).unwrap_or_default())
}

fn journal_input_events(h: &Harness, job: &str) -> Res<Vec<Value>> {
    let text = journal_text(h)?;
    Ok(text
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| v["op"] == "job.input" && v["job"] == job)
        .collect())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> R {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> R {
    Err("unix-only".into())
}

#[cfg(unix)]
fn register_secret(h: &Harness, name: &str, value: &str) -> R {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = h.state_dir().join("secrets");
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let path = dir.join(name);
    let _ = fs::remove_file(&path);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
    file.write_all(value.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn register_secret(_h: &Harness, _name: &str, _value: &str) -> R {
    Err("unix-only".into())
}

fn remove_secret(h: &Harness, name: &str) -> R {
    let path = h.state_dir().join("secrets").join(name);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn assert_no_bytes(path: &Path, needle: &[u8]) -> R {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            assert_no_bytes(&entry?.path(), needle)?;
        }
    } else if meta.is_file() {
        let data = fs::read(path)?;
        assert!(
            !data.windows(needle.len()).any(|window| window == needle),
            "secret value leaked in {}",
            path.display()
        );
    }
    Ok(())
}

/// §12.9 `{text}`: the job reads exactly the text, then end of file; the result has no `input`; the `stdin` file is in the job dir (0600) and nowhere in the journal.
#[test]
#[cfg_attr(windows, ignore = "unix-only: shim and POSIX cat")]
fn stdin_text_is_read_then_eof() -> R {
    let h = Harness::start()?;
    let text = "line one\nline two\n";
    let r = h.call(
        "exec",
        &json!({ "argv": ["cat"], "stdin": { "text": text }, "wait_ms": 10000, "view": { "mode": "all", "budget": 8000 } }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "exited", "{r}");
    assert_eq!(r["exit"]["code"], 0, "{r}");
    assert_eq!(r["out"]["view"], text, "{r}");
    assert!(r.get("input").is_none(), "a {{text}} job has no input: {r}");
    let job = job_of(&r)?;
    let path = job_dir(&h, &job).join("stdin");
    assert_eq!(fs::read(&path)?, text.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    }
    let journal = journal_text(&h)?;
    assert!(!journal.contains("line one") && !journal.contains("line two"), "stdin text in journal: {journal}");
    Ok(())
}

/// §12.9 `pipe` + `{line}`: `read x; echo got:$x` gets `got:hi`; `job.input` answers `n: 1`, `delivered: true`, `input: {mode: pipe, open: true, queued: 0}`; after the job ends `input.open` is false.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn pipe_line_roundtrip() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "pipe")?;
    // Keep the job running until the first answer is observed, so
    // input.open is deterministically true before the release.
    let release = h.work("pipe-line-release");
    let script = format!("read x; echo got:$x; while [ ! -e '{}' ]; do sleep 0.05; done", release.display());
    let r = h.call("exec", &json!({ "sh": script, "stdin": "pipe", "wait_ms": 0, "timeout_ms": 5000 }))?;
    let job = job_of(&r)?;
    let (status, res) = job_input(&h, &auth, &key(1), &job, json!([{ "line": "hi" }]))?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["n"], 1, "{res}");
    assert_eq!(res["delivered"], true, "{res}");
    assert_eq!(res["state"], "running", "{res}");
    assert_eq!(res["input"], json!({ "mode": "pipe", "open": true, "queued": 0 }), "{res}");
    assert_eq!(res["untrusted"], json!([]), "{res}");
    fs::write(&release, b"go")?;
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["out"]["view"], "got:hi\n", "{done}");
    assert_eq!(done["input"]["open"], false, "{done}");
    assert_eq!(done["input"]["mode"], "pipe", "{done}");
    Ok(())
}

/// §12.9 delivery order: several calls with `text`/`line` items into `cat` produce exactly their concatenation, in `n` order; `n` counts 1, 2, 3.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn items_delivered_in_order() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "order")?;
    let job = exec_pipe(&h, "cat", 0)?;
    let calls = [
        json!([{ "text": "a" }, { "line": "b" }]),
        json!([{ "line": "c" }, { "text": "d" }]),
        json!([{ "text": "e" }, { "eof": true }]),
    ];
    for (i, items) in calls.iter().enumerate() {
        let (status, res) = job_input(&h, &auth, &key(i as u64 + 1), &job, items.clone())?;
        assert_eq!(status, 200, "{res}");
        assert_eq!(res["n"], i as u64 + 1, "{res}");
        assert_eq!(res["input"]["queued"], 0, "{res}");
    }
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["out"]["view"], "ab\nc\nde", "{done}");
    let ns: Vec<u64> = input_log_values(&h, &job)?.iter().filter_map(|v| v["n"].as_u64()).collect();
    assert_eq!(ns, [1, 2, 3]);
    Ok(())
}

/// §12.9 `{eof}`: `cat; echo after-eof; sleep 30` sees end of file after the preceding items (cat ends, the marker is printed after it); a later `job.input` is `409 conflict` reason `input_closed` and records nothing; once the job is final `input.queued` is 0 and `input.ack.closed` is `"eof"`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn eof_closes_pipe_then_input_closed() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "eof")?;
    let r = h.call(
        "exec",
        &json!({ "sh": "cat; echo after-eof; sleep 30", "stdin": "pipe", "wait_ms": 0, "timeout_ms": 4000 }),
    )?;
    let job = job_of(&r)?;
    let (status, res) = job_input(&h, &auth, &key(1), &job, json!([{ "line": "hello" }]))?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["delivered"], true, "{res}");
    let (status, res) = job_input(&h, &auth, &key(2), &job, json!([{ "text": "bye" }, { "eof": true }]))?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["delivered"], true, "{res}");
    assert_eq!(res["input"]["open"], false, "{res}");
    wait_for("cat output after eof", || {
        let r = get_job(&h, &job, 0)?;
        Ok((r["out"]["view"] == "hello\nbyeafter-eof\n").then_some(()))
    })?;
    let running = get_job(&h, &job, 0)?;
    assert!(
        running["out"]["view"].as_str().is_some_and(|view| view.contains("after-eof")),
        "the child did not continue after cat saw eof: {running}"
    );
    let log_before = fs::read(job_dir(&h, &job).join("input.jsonl"))?;
    let events_before = journal_input_events(&h, &job)?.len();
    let (status, refused) = job_input(&h, &auth, &key(3), &job, json!([{ "line": "more" }]))?;
    assert_eq!(status, 409, "{refused}");
    assert_eq!(err_code(&refused), Some("conflict"), "{refused}");
    assert_eq!(refused["error"]["detail"]["reason"], "input_closed", "{refused}");
    assert_eq!(fs::read(job_dir(&h, &job).join("input.jsonl"))?, log_before, "refusal recorded something");
    assert_eq!(input_commit_n(&h, &job), 2, "refusal advanced input.commit");
    assert_eq!(journal_input_events(&h, &job)?.len(), events_before, "refusal was journaled");
    let running = get_job(&h, &job, 0)?;
    assert_eq!(running["state"], "running", "{running}");
    assert_eq!(running["input"]["open"], false, "{running}");
    assert_eq!(running["input"]["queued"], 0, "{running}");
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "timed_out", "{done}");
    assert_eq!(done["input"]["open"], false, "{done}");
    assert_eq!(done["input"]["queued"], 0, "{done}");
    let ack = input_ack(&h, &job);
    assert_eq!(ack["n"], 2, "{ack}");
    assert_eq!(ack["closed"], "eof", "{ack}");
    Ok(())
}

/// §7 + §12.9 step 1: the same key and body twice give the same `n` and the text is typed once; the same key with another body is `422 idempotency_mismatch`; a replay after a daemon restart and after the job ended still answers the original `n`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn replay_never_types_twice() -> R {
    let mut h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "replay")?;
    let job = exec_pipe(&h, "cat", 0)?;
    let k1 = key(1);
    let (status, first) = job_input(&h, &auth, &k1, &job, json!([{ "line": "once" }]))?;
    assert_eq!(status, 200, "{first}");
    assert_eq!(first["n"], 1, "{first}");
    assert_eq!(first["delivered"], true, "{first}");
    let (status, again) = job_input(&h, &auth, &k1, &job, json!([{ "line": "once" }]))?;
    assert_eq!(status, 200, "{again}");
    assert_eq!(again["n"], 1, "{again}");
    assert_eq!(again["input"]["queued"], 0, "{again}");
    let (status, mismatch) = job_input(&h, &auth, &k1, &job, json!([{ "line": "twice" }]))?;
    assert_eq!(status, 422, "{mismatch}");
    assert_eq!(err_code(&mismatch), Some("idempotency_mismatch"), "{mismatch}");
    assert_eq!(mismatch["error"]["retry"], false, "{mismatch}");
    let (status, closed) = job_input(&h, &auth, &key(2), &job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200, "{closed}");
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["out"]["view"], "once\n", "text must be typed exactly once: {done}");
    let (status, ended) = job_input(&h, &auth, &k1, &job, json!([{ "line": "once" }]))?;
    assert_eq!(status, 200, "{ended}");
    assert_eq!(ended["n"], 1, "{ended}");
    h.restart_daemon()?;
    let (status, after) = job_input(&h, &auth, &k1, &job, json!([{ "line": "once" }]))?;
    assert_eq!(status, 200, "{after}");
    assert_eq!(after["n"], 1, "{after}");
    assert_eq!(after["state"], "exited", "{after}");
    assert_eq!(after["delivered"], true, "{after}");
    assert_eq!(get_job(&h, &job, 0)?["out"]["view"], "once\n");
    assert_eq!(journal_input_events(&h, &job)?.len(), 2, "a replay was journaled");
    Ok(())
}

/// §7 rev 4: one key used for `job.input` on two different jobs is accepted on both (scope = identity and job).
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn keys_are_scoped_per_job() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "scoped")?;
    let (first, second) = (exec_pipe(&h, "cat", 0)?, exec_pipe(&h, "cat", 0)?);
    let shared = key(1);
    for job in [&first, &second] {
        let (status, res) = job_input(&h, &auth, &shared, job, json!([{ "line": "hello" }]))?;
        assert_eq!(status, 200, "{job}: {res}");
        assert_eq!(res["n"], 1, "{job}: {res}");
        assert_eq!(res["delivered"], true, "{job}: {res}");
    }
    let shared_eof = key(2);
    for job in [&first, &second] {
        let (status, res) = job_input(&h, &auth, &shared_eof, job, json!([{ "eof": true }]))?;
        assert_eq!(status, 200, "{job}: {res}");
        assert_eq!(res["n"], 2, "{job}: {res}");
        assert_eq!(res["delivered"], true, "{job}: {res}");
        let done = get_job(&h, job, 10000)?;
        assert_eq!(done["out"]["view"], "hello\n", "{job}: {done}");
    }
    Ok(())
}

/// §12.9 step 2: `no_input` (stdin null and `{text}`), `job_final` with `detail.state`, `not_pty` (key on a pipe), `items` (eof not last, 0 or 65 items, two fields), `unknown_secret` with `detail.name`, unknown job 404 — each leaves `input.jsonl` unchanged, and the same key works afterwards.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn refusals_record_nothing() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "refuse")?;
    let null_job = job_of(&h.call("exec", &json!({ "argv": ["true"], "wait_ms": 10000 }))?)?;
    let text_job = job_of(&h.call("exec", &json!({ "argv": ["true"], "stdin": { "text": "x" }, "wait_ms": 10000 }))?)?;
    let pipe_job = exec_pipe(&h, "cat", 0)?;
    let final_job = job_of(&h.call("exec", &json!({ "argv": ["true"], "stdin": "pipe", "wait_ms": 10000 }))?)?;
    let fixed = key(1);
    let log_path = job_dir(&h, &pipe_job).join("input.jsonl");
    let log_before = fs::read(&log_path).ok();
    let commit_before = fs::read(job_dir(&h, &pipe_job).join("input.commit")).ok();
    let cases: Vec<(&str, Value, u16, &str, &str)> = vec![
        (&null_job, json!([{ "line": "x" }]), 409, "conflict", "no_input"),
        (&text_job, json!([{ "line": "x" }]), 409, "conflict", "no_input"),
        (&pipe_job, json!([{ "key": "Enter" }]), 400, "bad_request", "not_pty"),
        (&pipe_job, json!([{ "eof": true }, { "line": "x" }]), 400, "bad_request", "items"),
        (&pipe_job, json!([]), 400, "bad_request", "items"),
        (&pipe_job, Value::Array((0..65).map(|_| json!({ "text": "x" })).collect()), 400, "bad_request", "items"),
        (&pipe_job, json!([{ "text": "a", "line": "b" }]), 400, "bad_request", "items"),
        (&pipe_job, json!([{ "secret": "nope" }]), 400, "bad_request", "unknown_secret"),
        (&final_job, json!([{ "line": "x" }]), 409, "conflict", "job_final"),
        ("j999", json!([{ "line": "x" }]), 404, "not_found", ""),
    ];
    for (job, items, want_status, want_code, want_reason) in cases {
        let (status, res) = job_input(&h, &auth, &fixed, job, items.clone())?;
        assert_eq!(status, want_status, "{job} {items} -> {res}");
        assert_eq!(err_code(&res), Some(want_code), "{job} {items} -> {res}");
        match want_reason {
            "job_final" => {
                assert_eq!(res["error"]["detail"]["reason"], "job_final", "{res}");
                assert_eq!(res["error"]["detail"]["state"], "exited", "{res}");
            }
            "unknown_secret" => {
                assert_eq!(res["error"]["detail"]["reason"], "unknown_secret", "{res}");
                assert_eq!(res["error"]["detail"]["name"], "nope", "{res}");
            }
            reason if !reason.is_empty() => {
                assert_eq!(res["error"]["detail"]["reason"], reason, "{job} {items} -> {res}")
            }
            _ => {}
        }
        assert_eq!(fs::read(&log_path).ok(), log_before, "refusal changed input.jsonl: {job} {items}");
        assert_eq!(
            fs::read(job_dir(&h, &pipe_job).join("input.commit")).ok(),
            commit_before,
            "refusal changed input.commit"
        );
        assert!(journal_input_events(&h, &pipe_job)?.is_empty(), "refusal was journaled");
        for other in [&null_job, &text_job, &final_job] {
            assert!(!job_dir(&h, other).join("input.jsonl").exists(), "refusal recorded for {other}");
        }
    }
    let (status, res) = job_input(&h, &auth, &fixed, &pipe_job, json!([{ "line": "ok" }]))?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["n"], 1, "{res}");
    assert_eq!(res["delivered"], true, "{res}");
    let (status, res) = job_input(&h, &auth, &key(2), &pipe_job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["n"], 2, "{res}");
    let done = get_job(&h, &pipe_job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["out"]["view"], "ok\n", "{done}");
    assert_eq!(journal_input_events(&h, &pipe_job)?.len(), 2, "only the two accepted calls are journaled");
    Ok(())
}

/// §12.9 step 2 ordering: when one request meets two refusal conditions at
/// once, the one earlier in the spec order is reported: final job + `eof` not
/// last → 400 `items`; final job + unknown secret → 400 `unknown_secret`;
/// `stdin: null` job + `key` → 400 `not_pty`; final job with an accepted
/// `eof` → 409 `job_final`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn refusal_order_combined() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "order")?;
    let final_pipe = job_of(&h.call("exec", &json!({ "argv": ["true"], "stdin": "pipe", "wait_ms": 10000 }))?)?;
    let null_job = job_of(&h.call("exec", &json!({ "argv": ["true"], "wait_ms": 10000 }))?)?;
    let (status, res) = job_input(&h, &auth, &key(1), &final_pipe, json!([{ "eof": true }, { "line": "x" }]))?;
    assert_eq!(status, 400, "{res}");
    assert_eq!(err_code(&res), Some("bad_request"), "{res}");
    assert_eq!(res["error"]["detail"]["reason"], "items", "{res}");
    let (status, res) = job_input(&h, &auth, &key(2), &final_pipe, json!([{ "secret": "nope" }]))?;
    assert_eq!(status, 400, "{res}");
    assert_eq!(err_code(&res), Some("bad_request"), "{res}");
    assert_eq!(res["error"]["detail"]["reason"], "unknown_secret", "{res}");
    assert_eq!(res["error"]["detail"]["name"], "nope", "{res}");
    let (status, res) = job_input(&h, &auth, &key(3), &null_job, json!([{ "key": "Enter" }]))?;
    assert_eq!(status, 400, "{res}");
    assert_eq!(err_code(&res), Some("bad_request"), "{res}");
    assert_eq!(res["error"]["detail"]["reason"], "not_pty", "{res}");
    let eof_job = exec_pipe(&h, "cat", 0)?;
    let (status, res) = job_input(&h, &auth, &key(4), &eof_job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200, "{res}");
    let done = get_job(&h, &eof_job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["input"]["open"], false, "{done}");
    let (status, refused) = job_input(&h, &auth, &key(5), &eof_job, json!([{ "line": "x" }]))?;
    assert_eq!(status, 409, "{refused}");
    assert_eq!(err_code(&refused), Some("conflict"), "{refused}");
    assert_eq!(refused["error"]["detail"]["reason"], "job_final", "{refused}");
    assert_eq!(refused["error"]["detail"]["state"], "exited", "{refused}");
    Ok(())
}

/// §12.9 `{secret}`: the job receives the exact value plus end of line (it prints only a SHA-256 of what it read); the value appears in no response, `input.jsonl`, `out.log`, journal or other job-dir file.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn secret_value_never_visible() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "secret")?;
    let value = "registered-secret-4f3a9c";
    register_secret(&h, "sample", value)?;
    let job = exec_pipe(&h, "sha256sum", 0)?;
    let (status, res) = job_input(&h, &auth, &key(1), &job, json!([{ "secret": "sample" }, { "eof": true }]))?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["n"], 1, "{res}");
    assert!(!serde_json::to_string(&res)?.contains(value), "response leaked the secret");
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    let expected = sha256_hex(format!("{value}\n").as_bytes());
    let view = done["out"]["view"].as_str().ok_or("out.view")?;
    assert!(view.contains(&expected), "job did not read value + end of line: {view:?}");
    assert!(!view.contains(value), "output leaked the secret");
    assert_no_bytes(&job_dir(&h, &job), value.as_bytes())?;
    assert_no_bytes(&h.state_dir().join("journal"), value.as_bytes())?;
    Ok(())
}

/// §12.9: a secret removed after acceptance stops delivery: nothing more is written, the pipe is closed, `input.open` false, later records stay `queued`; the child's stdin holds exactly the records before the failed one.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn unreadable_secret_stops_delivery() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "gone")?;
    register_secret(&h, "gone", "secret-gone-1234567890")?;
    let release = h.work("release-gone");
    let got = h.work("stdin-gone");
    let script = format!("while [ ! -e '{}' ]; do sleep 0.05; done; cat > '{}'", release.display(), got.display());
    let job = exec_pipe(&h, &script, 0)?;
    let big = "x".repeat(900_000);
    for (n, items) in [
        json!([{ "text": big }]),
        json!([{ "text": big }]),
        json!([{ "secret": "gone" }]),
        json!([{ "text": "after" }]),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, res) = job_input(&h, &auth, &key(n as u64 + 1), &job, items)?;
        assert_eq!(status, 200, "{res}");
        assert_eq!(res["n"], n as u64 + 1, "{res}");
        assert_eq!(res["delivered"], false, "{res}");
    }
    remove_secret(&h, "gone")?;
    fs::write(&release, b"go")?;
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["out"]["view"], "", "bytes were written after delivery stopped: {done}");
    assert_eq!(done["input"]["open"], false, "{done}");
    assert_eq!(done["input"]["queued"], 2, "later records must stay queued: {done}");
    let ack = input_ack(&h, &job);
    assert_eq!(ack["n"], 2, "{ack}");
    assert_eq!(ack["closed"], "secret", "{ack}");
    assert_eq!(input_commit_n(&h, &job), 4);
    let expected = [big.as_bytes(), big.as_bytes()].concat();
    assert_eq!(fs::read(&got)?, expected, "the child received bytes from the failed record or after it");
    Ok(())
}

/// §12.9: a job that closed its stdin (`exec 0<&-; sleep 30`) breaks delivery: `input.open` false and the next `job.input` is `409 input_closed`; the daemon and shim keep running.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn broken_pipe_closes_input() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "broken")?;
    let marker = h.work("stdin-closed");
    let script = format!("exec 0<&-; echo closed > '{}'; sleep 30", marker.display());
    let r = h.call("exec", &json!({ "sh": script, "stdin": "pipe", "wait_ms": 0, "timeout_ms": 4000 }))?;
    let job = job_of(&r)?;
    wait_for("closed stdin", || Ok(marker.exists().then_some(())))?;
    let (status, res) = job_input(&h, &auth, &key(1), &job, json!([{ "line": "x" }]))?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["n"], 1, "{res}");
    assert_eq!(res["delivered"], false, "{res}");
    assert_eq!(res["input"]["open"], false, "{res}");
    let ack = input_ack(&h, &job);
    assert_eq!(ack["closed"], "broken", "{ack}");
    assert_eq!(ack["n"], 0, "{ack}");
    let log_before = fs::read(job_dir(&h, &job).join("input.jsonl"))?;
    let (status, refused) = job_input(&h, &auth, &key(2), &job, json!([{ "line": "y" }]))?;
    assert_eq!(status, 409, "{refused}");
    assert_eq!(refused["error"]["detail"]["reason"], "input_closed", "{refused}");
    assert_eq!(fs::read(job_dir(&h, &job).join("input.jsonl"))?, log_before);
    let running = get_job(&h, &job, 0)?;
    assert_eq!(running["state"], "running", "daemon or shim stopped: {running}");
    assert_eq!(running["input"]["open"], false, "{running}");
    assert_eq!(running["input"]["queued"], 1, "{running}");
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "timed_out", "{done}");
    Ok(())
}

/// ADR-0016: a record accepted while the job is not reading yet (`sleep 2; cat`) is delivered after a daemon restart; `queued` is 1 before and 0 after delivery.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn queued_input_survives_daemon_restart() -> R {
    let mut h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "queued")?;
    let job = exec_pipe(&h, "sleep 3; cat", 0)?;
    let text = "y".repeat(512_000);
    let (status, res) = job_input(&h, &auth, &key(1), &job, json!([{ "text": text }]))?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["delivered"], false, "{res}");
    assert_eq!(res["input"], json!({ "mode": "pipe", "open": true, "queued": 1 }), "{res}");
    h.restart_daemon()?;
    wait_for("delivery after restart", || {
        let r = get_job(&h, &job, 0)?;
        Ok((r["input"]["queued"] == 0).then_some(()))
    })?;
    let after = get_job(&h, &job, 0)?;
    assert_eq!(after["input"]["queued"], 0, "{after}");
    assert_eq!(after["input"]["open"], true, "{after}");
    let (status, res) = job_input(&h, &auth, &key(2), &job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200, "{res}");
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["out"]["stdout_bytes"], 512_000, "{done}");
    assert_eq!(done["input"]["open"], false, "{done}");
    Ok(())
}

/// §7.1 rev 4: `op.get {key, op: job.input, job}` → `done` with the replay result; without `job` → 404; `job` with `op: exec` → 400.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn op_get_finds_input_key_with_job() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "opget")?;
    let job = exec_pipe(&h, "cat", 0)?;
    let k = key(1);
    let (status, res) = job_input(&h, &auth, &k, &job, json!([{ "line": "hi" }]))?;
    assert_eq!(status, 200, "{res}");
    let (status, got) = raw_post(&h, &auth, "op.get", None, &json!({ "key": k, "op": "job.input", "job": job }))?;
    assert_eq!(status, 200, "{got}");
    assert_eq!(got["state"], "done", "{got}");
    assert_eq!(got["op"], "job.input", "{got}");
    assert_eq!(got["key"], k.as_str(), "{got}");
    assert_eq!(got["result"]["job"], job.as_str(), "{got}");
    assert_eq!(got["result"]["n"], 1, "{got}");
    assert_eq!(got["result"]["state"], "running", "{got}");
    assert_eq!(got["result"]["delivered"], true, "{got}");
    assert_eq!(got["result"]["input"], json!({ "mode": "pipe", "open": true, "queued": 0 }), "{got}");
    assert_eq!(got["result"]["untrusted"], json!([]), "{got}");
    assert_eq!(got["untrusted"], json!([]), "{got}");
    let (status, without) = raw_post(&h, &auth, "op.get", None, &json!({ "key": k }))?;
    assert_eq!(status, 404, "{without}");
    assert_eq!(err_code(&without), Some("not_found"), "{without}");
    let (status, wrong) = raw_post(&h, &auth, "op.get", None, &json!({ "key": k, "op": "exec", "job": job }))?;
    assert_eq!(status, 400, "{wrong}");
    assert_eq!(err_code(&wrong), Some("bad_request"), "{wrong}");
    let (status, _) = job_input(&h, &auth, &key(2), &job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200);
    Ok(())
}

/// §17.1 rev 4: exactly one `event` per accepted call with `job`, `n`, `key`, `items` (kinds) and `bytes`; no text and no secret value; replays and refusals add nothing.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn journal_event_without_text() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "journal")?;
    let secret_value = "journal-val-42";
    register_secret(&h, "sample", secret_value)?;
    let job = exec_pipe(&h, "cat > /dev/null", 0)?;
    let k1 = key(1);
    let (status, res) = job_input(&h, &auth, &k1, &job, json!([{ "text": "hello" }, { "line": "world" }]))?;
    assert_eq!(status, 200, "{res}");
    let (status, _) = job_input(&h, &auth, &k1, &job, json!([{ "text": "hello" }, { "line": "world" }]))?;
    assert_eq!(status, 200);
    let (status, mismatch) = job_input(&h, &auth, &k1, &job, json!([{ "line": "other" }]))?;
    assert_eq!(status, 422, "{mismatch}");
    let (status, refused) = job_input(&h, &auth, &key(2), &job, json!([{ "secret": "missing" }]))?;
    assert_eq!(status, 400, "{refused}");
    let (status, res) = job_input(&h, &auth, &key(2), &job, json!([{ "secret": "sample" }, { "eof": true }]))?;
    assert_eq!(status, 200, "{res}");
    let events = journal_input_events(&h, &job)?;
    assert_eq!(events.len(), 2, "one event per accepted call: {events:?}");
    assert_eq!(events[0]["job"], job.as_str(), "{events:?}");
    assert_eq!(events[0]["n"], 1, "{events:?}");
    assert_eq!(events[0]["key"], k1.as_str(), "{events:?}");
    assert_eq!(events[0]["items"], json!(["text", "line"]), "{events:?}");
    assert_eq!(events[0]["bytes"], 10, "{events:?}");
    assert_ne!(events[0]["recovered"], true, "{events:?}");
    assert_eq!(events[1]["n"], 2, "{events:?}");
    assert_eq!(events[1]["key"], key(2).as_str(), "{events:?}");
    assert_eq!(events[1]["items"], json!(["secret", "eof"]), "{events:?}");
    assert_eq!(events[1]["bytes"], 0, "{events:?}");
    let journal = journal_text(&h)?;
    for forbidden in ["hello", "world", secret_value] {
        assert!(!journal.contains(forbidden), "journal leaked {forbidden:?}: {journal}");
    }
    Ok(())
}

/// §17.1 rev 4: a journal line must not contain a registered secret. With a registered secret whose value equals the call's `Idempotency-Key`, the `job.input` journal event masks `key` (like `exec` masks `by`/`auth`/`key`), the value is absent from the journal, and the same key still replays as `n: 1`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn input_event_is_masked() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "masked")?;
    let secret_key = "1".repeat(26);
    register_secret(&h, "keylike", &secret_key)?;
    let job = exec_pipe(&h, "cat > /dev/null", 0)?;
    let body = json!([{ "line": "hi" }]);
    let (status, res) = job_input(&h, &auth, &secret_key, &job, body.clone())?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["n"], 1, "{res}");
    let (status, replay) = job_input(&h, &auth, &secret_key, &job, body)?;
    assert_eq!(status, 200, "{replay}");
    assert_eq!(replay["n"], 1, "{replay}");
    let journal = journal_text(&h)?;
    assert!(!journal.contains(secret_key.as_str()), "journal leaked the secret key: {journal}");
    let events = journal_input_events(&h, &job)?;
    assert_eq!(events.len(), 1, "replay was journaled: {events:?}");
    let masked = events[0]["key"].as_str().ok_or("event key")?;
    assert_ne!(masked, secret_key.as_str(), "{events:?}");
    assert!(masked.starts_with("[REDACTED:"), "event key is not masked: {masked:?}");
    Ok(())
}

/// §12.9: `hello.features` contains `stdin_pipe` on Linux.
#[test]
fn hello_lists_stdin_pipe() -> R {
    let h = Harness::start()?;
    let hello = h.call("hello", &json!({}))?;
    let features: Vec<&str> =
        hello["features"].as_array().ok_or("features")?.iter().filter_map(Value::as_str).collect();
    if cfg!(target_os = "linux") {
        assert!(features.contains(&"stdin_pipe"), "hello.features = {features:?}");
    } else {
        assert!(!features.contains(&"stdin_pipe"), "hello.features = {features:?}");
    }
    Ok(())
}

/// §12.9 step 3, crash after staging (daemon env `YCH_TEST_CRASH=input.staged`, debug builds only: abort after the input log fsync, before the journal): after `set_daemon_env(vec![])` and a restart on the same state directory, the record is journaled once (`recovered: true`) and delivered without any further call; a replay answers its `n`; the journal has exactly one `job.input` event for (job, n).
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn crash_after_staging_recovers_once() -> R {
    let mut h = Harness::start_with(Opts {
        bearer: true,
        daemon_env: vec![("YCH_TEST_CRASH".into(), "input.staged".into())],
        ..Default::default()
    })?;
    let auth = bearer_auth(&h, "crash1")?;
    let job = exec_pipe(&h, "cat", 0)?;
    let k = key(1);
    let crashed = job_input(&h, &auth, &k, &job, json!([{ "line": "hello" }]));
    assert!(crashed.is_err(), "the crashing call must fail before any HTTP response: {crashed:?}");
    assert_eq!(input_log_values(&h, &job)?.len(), 1, "record must be staged before the crash");
    assert_eq!(input_commit_n(&h, &job), 0, "record must not be committed");
    assert!(journal_input_events(&h, &job)?.is_empty(), "journal event was written before the crash");
    wait_old_daemon_gone(&h)?;
    h.set_daemon_env(vec![]);
    h.restart_daemon()?;
    // The shim writes input.ack after the bytes, so the output can show first.
    wait_for("delivery after recovery and its ack", || {
        let r = get_job(&h, &job, 0)?;
        Ok((r["out"]["view"] == "hello\n" && input_ack(&h, &job)["n"] == 1).then_some(()))
    })?;
    let events = journal_input_events(&h, &job)?;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["n"], 1, "{events:?}");
    assert_eq!(events[0]["recovered"], true, "{events:?}");
    assert_eq!(input_commit_n(&h, &job), 1);
    assert_eq!(input_ack(&h, &job)["n"], 1);
    let (status, replay) = job_input(&h, &auth, &k, &job, json!([{ "line": "hello" }]))?;
    assert_eq!(status, 200, "{replay}");
    assert_eq!(replay["n"], 1, "{replay}");
    assert_eq!(replay["delivered"], true, "{replay}");
    let (status, _) = job_input(&h, &auth, &key(2), &job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200);
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["out"]["view"], "hello\n", "{done}");
    let events = journal_input_events(&h, &job)?;
    assert_eq!(events.iter().filter(|e| e["n"] == 1).count(), 1, "{events:?}");
    Ok(())
}

/// §12.9 step 3, crash after the journal (`YCH_TEST_CRASH=input.journaled`: abort after the journal append, before `input.commit`): after `set_daemon_env(vec![])` and a restart the record is committed and delivered, the journal still has exactly one event for (job, n) (no `recovered` duplicate), and a replay answers its `n`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn crash_after_journal_no_duplicate_event() -> R {
    let mut h = Harness::start_with(Opts {
        bearer: true,
        daemon_env: vec![("YCH_TEST_CRASH".into(), "input.journaled".into())],
        ..Default::default()
    })?;
    let auth = bearer_auth(&h, "crash2")?;
    let job = exec_pipe(&h, "cat", 0)?;
    let k = key(1);
    let crashed = job_input(&h, &auth, &k, &job, json!([{ "line": "hi" }]));
    assert!(crashed.is_err(), "the crashing call must fail before any HTTP response: {crashed:?}");
    let events = journal_input_events(&h, &job)?;
    assert_eq!(events.len(), 1, "journal event must be written before the crash: {events:?}");
    assert_ne!(events[0]["recovered"], true, "{events:?}");
    assert_eq!(input_commit_n(&h, &job), 0, "record must not be committed yet");
    std::thread::sleep(Duration::from_millis(150));
    assert!(fs::read(job_dir(&h, &job).join("out.log")).unwrap_or_default().is_empty(), "uncommitted record delivered");
    wait_old_daemon_gone(&h)?;
    h.set_daemon_env(vec![]);
    h.restart_daemon()?;
    wait_for("delivery after restart", || {
        let r = get_job(&h, &job, 0)?;
        Ok((r["out"]["view"] == "hi\n").then_some(()))
    })?;
    let events = journal_input_events(&h, &job)?;
    assert_eq!(events.iter().filter(|e| e["n"] == 1).count(), 1, "duplicate event: {events:?}");
    assert_ne!(events[0]["recovered"], true, "no recovered duplicate: {events:?}");
    assert_eq!(input_commit_n(&h, &job), 1);
    let (status, replay) = job_input(&h, &auth, &k, &job, json!([{ "line": "hi" }]))?;
    assert_eq!(status, 200, "{replay}");
    assert_eq!(replay["n"], 1, "{replay}");
    assert_eq!(replay["delivered"], true, "{replay}");
    assert_eq!(journal_input_events(&h, &job)?.len(), 1, "replay was journaled");
    let (status, _) = job_input(&h, &auth, &key(2), &job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200);
    Ok(())
}

/// §12.9 step 3: before `input.commit` covers a record the shim never delivers it, even if its line is complete in `input.jsonl` (test appends a valid staged line itself while the daemon is stopped, with no commit; the job's output stays empty until the daemon starts and recovers it).
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn uncommitted_record_not_delivered() -> R {
    let mut h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "late")?;
    let job = exec_pipe(&h, "cat", 0)?;
    h.stop_daemon();
    let head_seq = fs::read(h.state_dir().join("journal/head"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v["seq"].as_u64())
        .unwrap_or(0);
    let record = json!({
        "n": 1,
        "key": key(1),
        "by": "bearer:late",
        "client": "late",
        "body_sha256": sha256_hex(b"manual"),
        "items": [{ "line": "late" }],
        "t": 1,
        "after_seq": head_seq
    });
    {
        use std::io::Write as _;
        let path = job_dir(&h, &job).join("input.jsonl");
        let mut file = fs::OpenOptions::new().create(true).append(true).open(&path)?;
        writeln!(file, "{}", serde_json::to_string(&record)?)?;
        file.sync_all()?;
    }
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(input_commit_n(&h, &job), 0);
    assert_eq!(input_ack(&h, &job)["n"], 0);
    assert!(fs::read(job_dir(&h, &job).join("out.log")).unwrap_or_default().is_empty(), "uncommitted record delivered");
    h.start_daemon()?;
    wait_for("delivery after recovery", || {
        let r = get_job(&h, &job, 0)?;
        Ok((r["out"]["view"] == "late\n").then_some(()))
    })?;
    let events = journal_input_events(&h, &job)?;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["recovered"], true, "{events:?}");
    assert_eq!(input_commit_n(&h, &job), 1);
    let (status, res) = job_input(&h, &auth, &key(2), &job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200, "{res}");
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["out"]["view"], "late\n", "{done}");
    Ok(())
}

/// §12.9 step 3, journal not written (T1): after one delivered record (n=1), `journal/journal.jsonl` is mode 0400 while `head` stays readable, so `head_seq()` and staging succeed and the append fails on open (`NotWritten`): `job.input` is `500 internal`; `input.jsonl` is byte-identical to before; `input.commit` is still 1; nothing new is delivered; journal is unchanged; after restoring the mode the same key succeeds as n=2 and is delivered once.
#[test]
#[cfg_attr(windows, ignore = "unix-only: chmod 0400 and stdin_pipe need Linux")]
fn journal_failure_rolls_back() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "rollback")?;
    let job = exec_pipe(&h, "cat", 0)?;
    let log_path = job_dir(&h, &job).join("input.jsonl");
    let journal_path = h.state_dir().join("journal/journal.jsonl");
    let k1 = key(1);
    let (status, first) = job_input(&h, &auth, &k1, &job, json!([{ "line": "first" }]))?;
    assert_eq!(status, 200, "{first}");
    assert_eq!(first["n"], 1, "{first}");
    assert_eq!(first["delivered"], true, "{first}");
    wait_for("first delivery", || {
        Ok((fs::read(job_dir(&h, &job).join("out.log")).unwrap_or_default() == b"first\n").then_some(()))
    })?;
    let log_before = fs::read(&log_path)?;
    let journal_before = fs::read(&journal_path)?;
    set_mode(&journal_path, 0o400)?;
    let k2 = key(2);
    let body = json!([{ "line": "second" }]);
    let (status, failed) = job_input(&h, &auth, &k2, &job, body.clone())?;
    assert_eq!(status, 500, "{failed}");
    assert_eq!(err_code(&failed), Some("internal"), "{failed}");
    assert_eq!(fs::read(&log_path)?, log_before, "input.jsonl must be byte-identical to before the failed call");
    assert_eq!(input_commit_n(&h, &job), 1, "failed call advanced input.commit");
    assert_eq!(fs::read(&journal_path)?, journal_before, "journal.jsonl changed");
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(input_ack(&h, &job)["n"], 1, "failed call was delivered");
    assert_eq!(fs::read(job_dir(&h, &job).join("out.log"))?, b"first\n", "failed call was delivered");
    set_mode(&journal_path, 0o600)?;
    let (status, res) = job_input(&h, &auth, &k2, &job, body)?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["n"], 2, "same key must succeed as a new call with n=2: {res}");
    assert_eq!(res["delivered"], true, "{res}");
    let events = journal_input_events(&h, &job)?;
    assert_eq!(events.len(), 2, "one event for n=1 and one for n=2: {events:?}");
    assert_eq!(events.iter().filter(|e| e["n"] == 1).count(), 1, "{events:?}");
    let n2: Vec<_> = events.iter().filter(|e| e["n"] == 2).collect();
    assert_eq!(n2.len(), 1, "{events:?}");
    assert_ne!(n2[0]["recovered"], true, "{events:?}");
    assert_eq!(input_ack(&h, &job)["n"], 2, "n=2 must be delivered once");
    let (status, res) = job_input(&h, &auth, &key(3), &job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200, "{res}");
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["out"]["view"], "first\nsecond\n", "{done}");
    Ok(())
}

/// §12.9: `cat` with `stdin: "pipe"` exits as soon as it reads end of file,
/// so the shim's `finish` races with the ack write. One call
/// `[{line: "x"}, {eof: true}]` still reports the record delivered: after the
/// job is final `input.queued` is 0, `input.ack` is `n: 1, closed: "eof"`,
/// replaying the same key answers `n: 1, delivered: true`, and the output is
/// exactly `x\n`. Run with 3 jobs to cover the race timing.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn eof_then_exit_counts_delivered() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "eofexit")?;
    let k = key(1);
    let body = json!([{ "line": "x" }, { "eof": true }]);
    for attempt in 1..=3 {
        let job = exec_pipe(&h, "cat", 0)?;
        let (status, res) = job_input(&h, &auth, &k, &job, body.clone())?;
        assert_eq!(status, 200, "job {attempt} ({job}): {res}");
        assert_eq!(res["n"], 1, "job {attempt} ({job}): {res}");
        let done = get_job(&h, &job, 10000)?;
        assert_eq!(done["state"], "exited", "job {attempt} ({job}): {done}");
        assert_eq!(done["input"]["queued"], 0, "job {attempt} ({job}): {done}");
        let ack = input_ack(&h, &job);
        assert_eq!(ack["n"], 1, "job {attempt} ({job}): {ack}");
        assert_eq!(ack["closed"], "eof", "job {attempt} ({job}): {ack}");
        let (status, replay) = job_input(&h, &auth, &k, &job, body.clone())?;
        assert_eq!(status, 200, "job {attempt} ({job}) replay: {replay}");
        assert_eq!(replay["n"], 1, "job {attempt} ({job}) replay: {replay}");
        assert_eq!(replay["delivered"], true, "job {attempt} ({job}) replay: {replay}");
        assert_eq!(done["out"]["view"], "x\n", "job {attempt} ({job}): {done}");
    }
    Ok(())
}

/// §12.9 step 2: once an accepted call contains `eof`, a new key is `409 input_closed` even while that call is still `queued` (`sleep 2; cat`); a replay of the `eof` call still answers its `n`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn eof_accepted_closes_before_delivery() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "eofq")?;
    let job = exec_pipe(&h, "sleep 3; cat > /dev/null", 0)?;
    let k = key(1);
    let body = json!([{ "text": "z".repeat(512_000) }, { "eof": true }]);
    let (status, res) = job_input(&h, &auth, &k, &job, body.clone())?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["n"], 1, "{res}");
    assert_eq!(res["delivered"], false, "the eof call must still be queued: {res}");
    assert_eq!(res["input"]["open"], true, "{res}");
    assert_eq!(res["input"]["queued"], 1, "{res}");
    let (status, refused) = job_input(&h, &auth, &key(2), &job, json!([{ "line": "x" }]))?;
    assert_eq!(status, 409, "{refused}");
    assert_eq!(refused["error"]["detail"]["reason"], "input_closed", "{refused}");
    assert_eq!(input_log_values(&h, &job)?.len(), 1, "the new key was recorded");
    let (status, replay) = job_input(&h, &auth, &k, &job, body)?;
    assert_eq!(status, 200, "{replay}");
    assert_eq!(replay["n"], 1, "{replay}");
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["input"]["open"], false, "{done}");
    assert_eq!(done["input"]["queued"], 0, "{done}");
    Ok(())
}

/// §7.1 rev 4: one key used for an `exec` and for a `job.input`: `op.get {key}` answers the exec without `ambiguous_key`; `op.get {key, job}` answers the input record only.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn op_get_job_scope_is_separate() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "scope")?;
    let k = key(1);
    let (status, exec) = raw_post(&h, &auth, "exec", Some(&k), &json!({ "argv": ["true"], "wait_ms": 10000 }))?;
    assert_eq!(status, 200, "{exec}");
    let exec_job = job_of(&exec)?;
    assert_eq!(exec["state"], "exited", "{exec}");
    let input_job = exec_pipe(&h, "cat", 0)?;
    let (status, res) = job_input(&h, &auth, &k, &input_job, json!([{ "line": "hi" }]))?;
    assert_eq!(status, 200, "{res}");
    let (status, got) = raw_post(&h, &auth, "op.get", None, &json!({ "key": k }))?;
    assert_eq!(status, 200, "{got}");
    assert_eq!(err_code(&got), None, "must not be ambiguous_key: {got}");
    assert_eq!(got["op"], "exec", "{got}");
    assert_eq!(got["state"], "done", "{got}");
    assert_eq!(got["result"]["job"], exec_job.as_str(), "{got}");
    let (status, got) = raw_post(&h, &auth, "op.get", None, &json!({ "key": k, "job": input_job }))?;
    assert_eq!(status, 200, "{got}");
    assert_eq!(got["op"], "job.input", "{got}");
    assert_eq!(got["state"], "done", "{got}");
    assert_eq!(got["result"]["job"], input_job.as_str(), "{got}");
    assert_eq!(got["result"]["n"], 1, "{got}");
    let (status, _) = job_input(&h, &auth, &key(2), &input_job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200);
    Ok(())
}

/// §12.9 step 3, journal outcome unknown: with a directory at `journal/head.tmp` the line is written but `head` cannot be published: `job.input` is `409 conflict` with `detail {reason: audit_pending, n}`, nothing is delivered, a replay answers the same 409; after removing the directory and restarting the daemon the record is delivered once, the journal has exactly one event for (job, n) (not `recovered`), `journal.verify` is ok, and a replay answers `delivered: true` with that `n`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn journal_outcome_unknown_is_audit_pending() -> R {
    let mut h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "pending")?;
    let job = exec_pipe(&h, "cat", 0)?;
    let k = key(1);
    let body = json!([{ "line": "hi" }]);
    let tmp = h.state_dir().join("journal/head.tmp");
    fs::create_dir(&tmp)?;
    let (status, res) = job_input(&h, &auth, &k, &job, body.clone())?;
    assert_eq!(status, 409, "{res}");
    assert_eq!(err_code(&res), Some("conflict"), "{res}");
    assert_eq!(res["error"]["detail"], json!({ "reason": "audit_pending", "n": 1 }), "{res}");
    std::thread::sleep(Duration::from_millis(150));
    assert!(fs::read(job_dir(&h, &job).join("out.log")).unwrap_or_default().is_empty(), "uncommitted record delivered");
    assert_eq!(input_commit_n(&h, &job), 0);
    assert_eq!(input_ack(&h, &job)["n"], 0);
    assert_eq!(journal_input_events(&h, &job)?.len(), 1, "the line must be in the journal file");
    let (status, replay) = job_input(&h, &auth, &k, &job, body.clone())?;
    assert_eq!(status, 409, "{replay}");
    assert_eq!(replay["error"]["detail"], json!({ "reason": "audit_pending", "n": 1 }), "{replay}");
    assert_eq!(input_log_values(&h, &job)?.len(), 1);
    assert_eq!(journal_input_events(&h, &job)?.len(), 1);
    fs::remove_dir(&tmp)?;
    h.restart_daemon()?;
    wait_for("delivery after restart", || {
        let r = get_job(&h, &job, 0)?;
        Ok((r["out"]["view"] == "hi\n").then_some(()))
    })?;
    let events = journal_input_events(&h, &job)?;
    assert_eq!(events.iter().filter(|e| e["n"] == 1).count(), 1, "{events:?}");
    assert_ne!(events[0]["recovered"], true, "{events:?}");
    assert_eq!(h.call("journal.verify", &json!({}))?["ok"], true);
    let (status, replay) = job_input(&h, &auth, &k, &job, body)?;
    assert_eq!(status, 200, "{replay}");
    assert_eq!(replay["n"], 1, "{replay}");
    assert_eq!(replay["delivered"], true, "{replay}");
    assert_eq!(journal_input_events(&h, &job)?.len(), 1, "replay was journaled");
    let (status, _) = job_input(&h, &auth, &key(2), &job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200);
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["out"]["view"], "hi\n", "{done}");
    Ok(())
}

/// §12.9 step 3, stalled recovery blocks new keys (PR #48 ruling 4-3): with a directory at `journal/head.tmp` a first call leaves n=1 staged but unpublished (`Unpublished`); while that record is still uncommitted (`input.commit.n` is 0), a new key is `409 conflict` with `detail {reason: audit_pending, n: 1}` and stages, journals and commits nothing: `input.jsonl` bytes unchanged, `input.commit` still 0, nothing delivered, the journal gets no new `input_accepted` event; after removing the directory and restarting the daemon, journal recovery publishes n=1 as `Durable`, recovery commits it, and a new key then succeeds with `n: 2`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn stalled_recovery_blocks_new_keys() -> R {
    let mut h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "stalled")?;
    let job = exec_pipe(&h, "cat", 0)?;
    let tmp = h.state_dir().join("journal/head.tmp");
    fs::create_dir(&tmp)?;
    let (status, first) = job_input(&h, &auth, &key(1), &job, json!([{ "line": "a" }]))?;
    assert_eq!(status, 409, "{first}");
    assert_eq!(first["error"]["detail"], json!({ "reason": "audit_pending", "n": 1 }), "{first}");
    std::thread::sleep(Duration::from_millis(150));
    let log_path = job_dir(&h, &job).join("input.jsonl");
    let journal_path = h.state_dir().join("journal/journal.jsonl");
    let log_before = fs::read(&log_path)?;
    let journal_before = fs::read(&journal_path)?;
    assert_eq!(input_commit_n(&h, &job), 0);
    assert!(fs::read(job_dir(&h, &job).join("out.log")).unwrap_or_default().is_empty(), "unpublished record delivered");
    let (status, second) = job_input(&h, &auth, &key(2), &job, json!([{ "line": "b" }]))?;
    assert_eq!(status, 409, "{second}");
    assert_eq!(second["error"]["detail"], json!({ "reason": "audit_pending", "n": 1 }), "{second}");
    assert_eq!(fs::read(&log_path)?, log_before, "new key staged into input.jsonl");
    assert_eq!(fs::read(&journal_path)?, journal_before, "new key wrote a journal event");
    assert_eq!(input_commit_n(&h, &job), 0, "new key advanced input.commit");
    assert_eq!(journal_input_events(&h, &job)?.len(), 1);
    assert!(fs::read(job_dir(&h, &job).join("out.log")).unwrap_or_default().is_empty(), "new key was delivered");
    fs::remove_dir(&tmp)?;
    h.restart_daemon()?;
    // The shim writes input.ack after the bytes, so the output can show first.
    wait_for("recovered delivery and its ack", || {
        let r = get_job(&h, &job, 0)?;
        Ok((r["out"]["view"] == "a\n" && input_ack(&h, &job)["n"] == 1).then_some(()))
    })?;
    assert_eq!(input_commit_n(&h, &job), 1);
    assert_eq!(input_ack(&h, &job)["n"], 1);
    let events = journal_input_events(&h, &job)?;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_ne!(events[0]["recovered"], true, "{events:?}");
    let (status, res) = job_input(&h, &auth, &key(2), &job, json!([{ "line": "b" }]))?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["n"], 2, "{res}");
    assert_eq!(res["delivered"], true, "{res}");
    assert_eq!(input_commit_n(&h, &job), 2);
    assert_eq!(journal_input_events(&h, &job)?.len(), 2);
    let (status, res) = job_input(&h, &auth, &key(3), &job, json!([{ "eof": true }]))?;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["n"], 3, "{res}");
    let done = get_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["out"]["view"], "a\nb\n", "{done}");
    Ok(())
}

/// §12.9 step 1: when the journal is damaged, all staged records stay put:
/// n=2 (`Unpublished` via `head.tmp`) and a manual staged n=3 both stay out
/// of `input.commit`; a new key is `409 audit_pending {n: 2}`; replaying n=3
/// with the same body is 409, another body 422; `op.get {key, job}` is
/// `pending` without `result`; nothing is delivered and the journal is
/// unchanged.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn damaged_journal_keeps_records_staged() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "damaged")?;
    let job = exec_pipe(&h, "cat", 0)?;
    let (status, first) = job_input(&h, &auth, &key(1), &job, json!([{ "line": "one" }]))?;
    assert_eq!(status, 200, "{first}");
    assert_eq!(first["delivered"], true, "{first}");
    wait_for("first delivery", || {
        Ok((fs::read(job_dir(&h, &job).join("out.log")).unwrap_or_default() == b"one\n").then_some(()))
    })?;
    let k2 = key(2);
    stage_unpublished(&h, &auth, &job, &k2, &json!([{ "line": "two" }]), 2)?;
    let k3 = key(3);
    let body3 = json!([{ "line": "three" }]);
    let head_seq = fs::read(h.state_dir().join("journal/head"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v["seq"].as_u64())
        .unwrap_or(0);
    let record3 = json!({
        "n": 3,
        "key": &k3,
        "by": "bearer:damaged",
        "client": "damaged",
        "body_sha256": sha256_hex(&serde_json::to_vec(&json!({ "job": &job, "items": &body3 }))?),
        "items": &body3,
        "t": 1,
        "after_seq": head_seq
    });
    {
        use std::io::Write as _;
        let path = job_dir(&h, &job).join("input.jsonl");
        let mut file = fs::OpenOptions::new().append(true).open(&path)?;
        writeln!(file, "{}", serde_json::to_string(&record3)?)?;
        file.sync_all()?;
    }
    let journal_path = h.state_dir().join("journal/journal.jsonl");
    let text = fs::read_to_string(&journal_path)?;
    let (first_line, rest) = text.split_once('\n').ok_or("journal has no first line")?;
    fs::write(&journal_path, format!("{}\n{rest}", &first_line[1..]))?;
    let journal_before = journal_text(&h)?;
    let lines_before = journal_before.lines().count();
    let log_before = fs::read(job_dir(&h, &job).join("input.jsonl"))?;
    let (status, res) = job_input(&h, &auth, &key(4), &job, json!([{ "line": "four" }]))?;
    assert_eq!(status, 409, "{res}");
    assert_eq!(res["error"]["detail"], json!({ "reason": "audit_pending", "n": 2 }), "{res}");
    let (status, same) = job_input(&h, &auth, &k3, &job, body3.clone())?;
    assert_eq!(status, 409, "{same}");
    assert_eq!(same["error"]["detail"], json!({ "reason": "audit_pending", "n": 3 }), "{same}");
    let (status, other) = job_input(&h, &auth, &k3, &job, json!([{ "line": "other" }]))?;
    assert_eq!(status, 422, "{other}");
    assert_eq!(err_code(&other), Some("idempotency_mismatch"), "{other}");
    let (status, got) = raw_post(&h, &auth, "op.get", None, &json!({ "key": &k3, "job": &job }))?;
    assert_eq!(status, 200, "{got}");
    assert_eq!(got["state"], "pending", "{got}");
    assert!(got.get("result").is_none(), "{got}");
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(input_ack(&h, &job)["n"], 1, "staged records were delivered");
    assert_eq!(fs::read(job_dir(&h, &job).join("out.log"))?, b"one\n", "staged records were delivered");
    assert_eq!(input_commit_n(&h, &job), 1, "refusals advanced input.commit");
    assert_eq!(fs::read(job_dir(&h, &job).join("input.jsonl"))?, log_before, "refusals changed input.jsonl");
    assert_eq!(journal_text(&h)?.lines().count(), lines_before, "refusals wrote journal lines");
    Ok(())
}

/// §12.9 step 1 / M2: when the audit evidence cannot be read (`journal/head`
/// is mode 000), recovery stops like `Damaged` instead of returning 500: a
/// new key is `409 audit_pending {n: 2}`, replaying n=2 with the same body is
/// 409, another body 422, and `op.get {key, job}` is `pending` without
/// `result`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: chmod 000 and stdin_pipe need Linux")]
fn audit_error_keeps_record_staged() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let auth = bearer_auth(&h, "auditerr")?;
    let job = exec_pipe(&h, "cat", 0)?;
    let (status, first) = job_input(&h, &auth, &key(1), &job, json!([{ "line": "one" }]))?;
    assert_eq!(status, 200, "{first}");
    assert_eq!(first["delivered"], true, "{first}");
    wait_for("first delivery", || {
        Ok((fs::read(job_dir(&h, &job).join("out.log")).unwrap_or_default() == b"one\n").then_some(()))
    })?;
    let k2 = key(2);
    let body2 = json!([{ "line": "two" }]);
    stage_unpublished(&h, &auth, &job, &k2, &body2, 2)?;
    let head_path = h.state_dir().join("journal/head");
    set_mode(&head_path, 0o000)?;
    let journal_before = journal_text(&h)?;
    let lines_before = journal_before.lines().count();
    let log_before = fs::read(job_dir(&h, &job).join("input.jsonl"))?;
    let (status, res) = job_input(&h, &auth, &key(3), &job, json!([{ "line": "three" }]))?;
    assert_eq!(status, 409, "{res}");
    assert_eq!(res["error"]["detail"], json!({ "reason": "audit_pending", "n": 2 }), "{res}");
    let (status, same) = job_input(&h, &auth, &k2, &job, body2.clone())?;
    assert_eq!(status, 409, "{same}");
    assert_eq!(same["error"]["detail"], json!({ "reason": "audit_pending", "n": 2 }), "{same}");
    let (status, other) = job_input(&h, &auth, &k2, &job, json!([{ "line": "other" }]))?;
    assert_eq!(status, 422, "{other}");
    assert_eq!(err_code(&other), Some("idempotency_mismatch"), "{other}");
    let (status, got) = raw_post(&h, &auth, "op.get", None, &json!({ "key": &k2, "job": &job }))?;
    assert_eq!(status, 200, "{got}");
    assert_eq!(got["state"], "pending", "{got}");
    assert!(got.get("result").is_none(), "{got}");
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(input_ack(&h, &job)["n"], 1, "staged record was delivered");
    assert_eq!(fs::read(job_dir(&h, &job).join("out.log"))?, b"one\n", "staged record was delivered");
    assert_eq!(input_commit_n(&h, &job), 1, "refusals advanced input.commit");
    assert_eq!(fs::read(job_dir(&h, &job).join("input.jsonl"))?, log_before, "refusals changed input.jsonl");
    assert_eq!(journal_text(&h)?.lines().count(), lines_before, "refusals wrote journal lines");
    set_mode(&head_path, 0o600)?;
    Ok(())
}
