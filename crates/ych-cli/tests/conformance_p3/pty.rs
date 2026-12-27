//! P3-04: terminal jobs on a per-job tmux server (spec §12.12, ADR-0016).
//! Tests need tmux ≥ 3.2 on the test machine; fail (do not skip) when it is
//! missing, except `tmux_missing_is_unsupported`, which hides it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::p2_harness::{Harness, Opts, R, Res, err_code};

fn view() -> Value {
    json!({ "mode": "all", "budget": 200_000 })
}

fn job_of(r: &Value) -> Res<String> {
    assert_eq!(err_code(r), None, "{r}");
    r["job"].as_str().map(str::to_owned).ok_or_else(|| "job id".into())
}

fn job_dir(h: &Harness, job: &str) -> PathBuf {
    h.state_dir().join("jobs").join(job)
}

fn socket_of(h: &Harness, job: &str) -> PathBuf {
    h.state_dir().join("pty").join(format!("{job}.sock"))
}

fn sq(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn sq_path(path: &Path) -> String {
    sq(&path.to_string_lossy())
}

fn wait_for<T>(what: &str, mut check: impl FnMut() -> Res<Option<T>>) -> Res<T> {
    let deadline = Instant::now() + Duration::from_secs(20);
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

fn wait_file(path: &Path, what: &str) -> R {
    wait_for(what, || Ok(path.exists().then_some(())))?;
    Ok(())
}

fn wait_pid_file(h: &Harness, job: &str) -> Res<Value> {
    let path = job_dir(h, job).join("pid.json");
    wait_for("pid.json", || {
        if !path.exists() {
            return Ok(None);
        }
        let Ok(bytes) = fs::read(&path) else { return Ok(None) };
        Ok(serde_json::from_slice::<Value>(&bytes).ok())
    })
}

fn wait_job(h: &Harness, job: &str, wait_ms: u64) -> Res<Value> {
    h.call("job.wait", &json!({ "job": job, "wait_ms": wait_ms, "view": view() }))
}

/// Poll `job.get` until the job is final and return the result and how long
/// it took since `started` (so the bound includes the CLI poll overhead).
fn wait_final_within(h: &Harness, job: &str, started: Instant, limit: Duration) -> Res<Value> {
    loop {
        let r = h.call("job.get", &json!({ "job": job, "view": view() }))?;
        assert_eq!(err_code(&r), None, "{r}");
        let state = r["state"].as_str().unwrap_or("");
        if matches!(state, "exited" | "killed" | "timed_out" | "lost") {
            let elapsed = started.elapsed();
            assert!(elapsed <= limit, "job {job} became {state} after {elapsed:?}, bound {limit:?}: {r}");
            return Ok(r);
        }
        if started.elapsed() >= limit {
            return Err(format!("job {job} not final within {limit:?}: {r}").into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn start_pty(h: &Harness, script: &str, cols: u32, rows: u32) -> Res<String> {
    let r =
        h.call("exec", &json!({ "sh": script, "pty": { "cols": cols, "rows": rows }, "wait_ms": 0, "view": view() }))?;
    job_of(&r)
}

fn job_input(h: &Harness, job: &str, items: Value) -> Res<Value> {
    let r = h.call("job.input", &json!({ "job": job, "items": items }))?;
    assert_eq!(err_code(&r), None, "{r}");
    Ok(r)
}

fn read_pid(path: &Path) -> Res<u32> {
    let text = fs::read_to_string(path)?;
    text.trim().parse::<u32>().map_err(|e| format!("bad pid in {}: {e}", path.display()).into())
}

/// A live (not zombie) process for `pid`.
fn process_running(pid: u32) -> bool {
    let Ok(bytes) = fs::read(format!("/proc/{pid}/stat")) else { return false };
    let Some(close) = bytes.iter().rposition(|&b| b == b')') else { return false };
    let rest = String::from_utf8_lossy(&bytes[close + 1..]);
    let state = rest.trim_start().chars().next().unwrap_or(' ');
    state != 'Z' && state != 'X'
}

fn wait_not_running(pid: u32, what: &str) -> R {
    let deadline = Instant::now() + Duration::from_secs(10);
    while process_running(pid) {
        if Instant::now() >= deadline {
            return Err(format!("{what} (pid {pid}) is still running").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn contains_any_piece(haystack: &str, value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    chars.windows(6).any(|piece| {
        let piece: String = piece.iter().collect();
        haystack.contains(&piece)
    })
}

/// Card P3-04 (T11): any 6-character piece of `value` that contains no space.
fn contains_piece_without_spaces(haystack: &str, value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    chars.windows(6).filter(|piece| !piece.contains(&' ')).any(|piece| {
        let piece: String = piece.iter().collect();
        haystack.contains(&piece)
    })
}

fn exit_json(h: &Harness, job: &str) -> Res<Value> {
    let path = job_dir(h, job).join("exit.json");
    Ok(serde_json::from_slice(&fs::read(&path)?)?)
}

fn assert_complete(exit: &Value, what: &str) {
    assert!(
        exit.get("output_incomplete").is_none() || exit["output_incomplete"] == false,
        "{what}: exit.json must not report output_incomplete: {exit}"
    );
}

#[cfg(unix)]
fn write_script(path: &Path, body: &str) -> R {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_script(_path: &Path, _body: &str) -> R {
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

fn tmux_command(socket: &Path, args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("tmux").arg("-S").arg(socket).args(args).stdin(Stdio::null()).output()
}

fn tmux_has_session(socket: &Path) -> bool {
    tmux_command(socket, &["has-session", "-t", "ych"]).is_ok_and(|out| out.status.success())
}

fn find_in_path(name: &str) -> Res<PathBuf> {
    let path = std::env::var_os("PATH").ok_or("PATH is not set")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(format!("{name} not found in PATH").into())
}

fn job_entries(h: &Harness) -> Res<Vec<String>> {
    let root = h.state_dir().join("jobs");
    let mut entries: Vec<String> = fs::read_dir(&root)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.strip_prefix('j').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
        .collect();
    entries.sort();
    Ok(entries)
}

/// §12.12: `sh -c 'tty; stty size'` with `pty {cols: 100, rows: 30}` prints a `/dev/pts/` path and `30 100`; exit 0; `stderr_bytes` 0; `input.mode` is `pty`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn runs_in_a_terminal_of_the_given_size() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({ "sh": "tty; stty size", "pty": { "cols": 100, "rows": 30 }, "wait_ms": 10000, "view": view() }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "exited", "{r}");
    assert_eq!(r["exit"]["code"], 0, "{r}");
    assert_eq!(r["out"]["stderr_bytes"], 0, "{r}");
    assert_eq!(r["input"]["mode"], "pty", "{r}");
    let out = r["out"]["view"].as_str().ok_or("out.view")?;
    assert!(out.contains("/dev/pts/"), "tty did not report a pty: {out:?}");
    assert!(out.contains("30 100"), "stty size did not report the pty size: {out:?}");
    Ok(())
}

/// §12.12: "runs the program in a terminal of that size", at both ends of the allowed range (20x5 and 500x200).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn terminal_size_limits() -> R {
    let h = Harness::start()?;
    for (cols, rows) in [(20, 5), (500, 200)] {
        let r = h.call(
            "exec",
            &json!({ "sh": "stty size", "pty": { "cols": cols, "rows": rows }, "wait_ms": 10000, "view": view() }),
        )?;
        assert_eq!(err_code(&r), None, "{r}");
        assert_eq!(r["state"], "exited", "{r}");
        assert_eq!(r["exit"]["code"], 0, "{r}");
        let out = r["out"]["view"].as_str().ok_or("out.view")?;
        assert_eq!(out.trim(), format!("{rows} {cols}"), "wrong terminal size: {r}");
    }
    Ok(())
}

/// §12.12 `exit`: `exit 7` → `exited` code 7; `kill -TERM $$` → `killed` with signal `TERM`; `job.signal TERM` on `sleep 100` → `killed` with `TERM` (the gate is not signalled and records it; tmux 3.2 does not report signals).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn exit_status_code_and_signal() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({ "sh": "exit 7", "pty": { "cols": 80, "rows": 10 }, "wait_ms": 10000, "view": view() }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "exited", "{r}");
    assert_eq!(r["exit"]["code"], 7, "{r}");

    let r = h.call(
        "exec",
        &json!({ "sh": "kill -TERM $$", "pty": { "cols": 80, "rows": 10 }, "wait_ms": 10000, "view": view() }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "killed", "{r}");
    assert_eq!(r["exit"]["signal"], "TERM", "{r}");

    let job = start_pty(&h, "sleep 100", 80, 10)?;
    wait_pid_file(&h, &job)?;
    // Give the gate a moment to start the program before signalling it.
    std::thread::sleep(Duration::from_millis(100));
    let sig = h.call("job.signal", &json!({ "job": job, "signal": "TERM" }))?;
    assert_eq!(err_code(&sig), None, "{sig}");
    assert_eq!(sig["delivered"], true, "the gate must not be signalled and the member must get TERM: {sig}");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "killed", "{done}");
    assert_eq!(done["exit"]["signal"], "TERM", "{done}");
    Ok(())
}

/// §12.9 on a terminal: `{line: hi}` into `read x; echo got:$x` gives `got:hi`; `{key: C-c}` into `sleep 30` ends it `killed` with `INT`; `{eof}` is `400 not_pipe`.
/// §12.12: `{text}` through `load-buffer -` + `paste-buffer -d -r` sends text starting with `-` and a raw LF byte intact.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn input_line_text_and_keys() -> R {
    let h = Harness::start()?;
    let job = start_pty(&h, "read x; echo got:$x", 80, 10)?;
    wait_pid_file(&h, &job)?;
    let res = job_input(&h, &job, json!([{ "line": "hi" }]))?;
    assert_eq!(res["delivered"], true, "{res}");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    let out = done["out"]["view"].as_str().ok_or("out.view")?;
    assert!(out.contains("got:hi"), "line was not typed into the terminal: {out:?}");

    let job = start_pty(&h, "sleep 30", 80, 10)?;
    wait_pid_file(&h, &job)?;
    let refused = h.call("job.input", &json!({ "job": job, "items": [{ "eof": true }] }))?;
    assert_eq!(err_code(&refused), Some("bad_request"), "{refused}");
    assert_eq!(refused["error"]["detail"]["reason"], "not_pipe", "{refused}");
    std::thread::sleep(Duration::from_millis(100));
    let res = job_input(&h, &job, json!([{ "key": "C-c" }]))?;
    assert_eq!(res["delivered"], true, "{res}");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "killed", "{done}");
    assert_eq!(done["exit"]["signal"], "INT", "{done}");

    // `load-buffer -b ych-in -` reads the text from tmux's stdin; `-r` keeps
    // LF as 0x0a and a leading `-` is not an option. Raw mode + od shows the
    // exact bytes the pty received.
    let ready = h.work("raw-ready");
    let script = format!("stty raw -echo; touch {}; head -c 3 | od -An -tx1", sq_path(&ready));
    let job = start_pty(&h, &script, 80, 10)?;
    wait_file(&ready, "raw ready marker")?;
    let res = job_input(&h, &job, json!([{ "text": "-x\n" }]))?;
    assert_eq!(res["delivered"], true, "{res}");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    let out = done["out"]["view"].as_str().ok_or("out.view")?;
    assert!(out.contains("2d 78 0a"), "expected bytes 2d 78 0a for '-x\\n', got {out:?}");
    Ok(())
}

/// §12.9 + §14: a `{secret}` typed into `cat` (terminal echo on) appears only as `[REDACTED:…]` in the output.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn echoed_secret_is_masked() -> R {
    let h = Harness::start()?;
    let value = "T3stS3cretV4lue-8xk2m9";
    register_secret(&h, "sample", value)?;
    let job = start_pty(&h, "cat", 80, 10)?;
    wait_pid_file(&h, &job)?;
    let res = job_input(&h, &job, json!([{ "secret": "sample" }, { "key": "C-c" }]))?;
    assert_eq!(res["delivered"], true, "{res}");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "killed", "{done}");
    assert_eq!(done["exit"]["signal"], "INT", "{done}");
    let out = done["out"]["view"].as_str().ok_or("out.view")?;
    assert!(out.contains("[REDACTED:"), "echoed secret was not masked: {out:?}");
    assert!(!out.contains(value), "output leaked the secret: {out:?}");
    Ok(())
}

/// C2 part, §12.12: after a daemon restart a running terminal job still accepts `job.input` and finishes with its real exit code.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn survives_daemon_restart() -> R {
    let mut h = Harness::start()?;
    let job = start_pty(&h, "read x; echo done:$x; exit 4", 80, 10)?;
    wait_pid_file(&h, &job)?;
    h.restart_daemon()?;
    let res = job_input(&h, &job, json!([{ "line": "after-restart" }]))?;
    assert_eq!(res["delivered"], true, "{res}");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 4, "{done}");
    let out = done["out"]["view"].as_str().ok_or("out.view")?;
    assert!(out.contains("done:after-restart"), "{out:?}");
    Ok(())
}

/// §12.12: `job.signal KILL` also ends a process the program put into another process group of the terminal's session (`set -m; sleep 100 & echo $! > pid; wait`).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn signals_reach_the_whole_session() -> R {
    let h = Harness::start()?;
    let pid_file = h.work("whole-session-pid");
    let script = format!("set -m; sleep 100 & echo $! > {}; wait", sq_path(&pid_file));
    let job = start_pty(&h, &script, 80, 10)?;
    wait_file(&pid_file, "background pid file")?;
    let child = read_pid(&pid_file)?;
    assert!(process_running(child), "background sleep never started");
    std::thread::sleep(Duration::from_millis(100));
    let sig = h.call("job.signal", &json!({ "job": job, "signal": "KILL" }))?;
    assert_eq!(err_code(&sig), None, "{sig}");
    assert_eq!(sig["delivered"], true, "{sig}");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "killed", "{done}");
    assert_eq!(done["exit"]["signal"], "KILL", "{done}");
    wait_not_running(child, "background sleep in another process group")?;
    Ok(())
}

/// §12.12 + §12 `timeout_ms`: a terminal job past its timeout is `timed_out` (not `killed`), and no process of its session survives (checked by pid).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn timeout_ends_the_session() -> R {
    let h = Harness::start()?;
    let pid_file = h.work("timeout-pid");
    let script = format!("sleep 100 & echo $! > {}; wait", sq_path(&pid_file));
    let r = h.call(
        "exec",
        &json!({
            "sh": script,
            "pty": { "cols": 80, "rows": 10 },
            "timeout_ms": 1500,
            "wait_ms": 0,
            "view": view()
        }),
    )?;
    let job = job_of(&r)?;
    wait_file(&pid_file, "background pid file")?;
    let child = read_pid(&pid_file)?;
    assert!(process_running(child), "background sleep never started");
    let done = wait_job(&h, &job, 15000)?;
    assert_eq!(done["state"], "timed_out", "{done}");
    wait_not_running(child, "session member after timeout")?;
    Ok(())
}

/// §12.12 terminal gone: the program starts a member that ignores HUP (`(trap '' HUP; exec sleep 100) & echo $! > pid; sleep 100`); the test runs `tmux -S <socket> kill-server`: within 10 s the job is `killed` with signal `HUP` and the `pid` process no longer runs.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn terminal_gone_is_killed_hup() -> R {
    let h = Harness::start()?;
    let pid_file = h.work("terminal-gone-pid");
    let script = format!("(trap '' HUP; exec sleep 100) & echo $! > {}; sleep 100", sq_path(&pid_file));
    let job = start_pty(&h, &script, 80, 10)?;
    wait_file(&pid_file, "HUP-ignoring member pid")?;
    let member = read_pid(&pid_file)?;
    assert!(process_running(member), "HUP-ignoring member never started");
    let socket = socket_of(&h, &job);
    // Card P3-04 (T1): time from before the trigger; at the instant the job
    // is final the HUP-ignoring member must already be gone.
    let started = Instant::now();
    let killed = tmux_command(&socket, &["kill-server"])?;
    assert!(killed.status.success(), "tmux kill-server failed: {}", String::from_utf8_lossy(&killed.stderr));
    let done = wait_final_within(&h, &job, started, Duration::from_secs(10))?;
    assert_eq!(done["state"], "killed", "{done}");
    assert_eq!(done["exit"]["signal"], "HUP", "{done}");
    assert!(!process_running(member), "HUP-ignoring member still runs when the job is final");
    let exit = exit_json(&h, &job)?;
    assert_eq!(exit["output_incomplete"], true, "server killed: exit.json reports output_incomplete: {exit}");
    assert_eq!(done["out"]["incomplete"], true, "{done}");
    Ok(())
}

/// §12.11, §12.12: after the job is final, `screen.json` exists and the tmux socket no longer accepts commands.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn final_screen_saved_and_server_stopped() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({ "sh": "printf 'header\\nhello-screen\\n'; exit 0", "pty": { "cols": 80, "rows": 10 }, "wait_ms": 10000, "view": view() }),
    )?;
    let job = job_of(&r)?;
    assert_eq!(r["state"], "exited", "{r}");
    assert_eq!(r["exit"]["code"], 0, "{r}");
    let screen_path = job_dir(&h, &job).join("screen.json");
    assert!(screen_path.is_file(), "screen.json was not saved");
    let screen: Value = serde_json::from_slice(&fs::read(&screen_path)?)?;
    let lines: Vec<&str> = screen["lines"].as_array().ok_or("screen.lines")?.iter().filter_map(Value::as_str).collect();
    assert!(lines.iter().any(|line| line.contains("hello-screen")), "saved screen lost the output: {screen}");
    assert_eq!(screen["context"], 0, "{screen}");
    assert_eq!(screen["top_cut"], false, "{screen}");
    // The screen is trimmed (mask_window) and the context is not saved.
    assert_eq!(screen["history"], 0, "{screen}");
    let socket = socket_of(&h, &job);
    assert!(!tmux_has_session(&socket), "the tmux server still accepts commands on {}", socket.display());
    Ok(())
}

/// §12.12: a daemon whose `PATH` has no tmux (or only a `tmux 3.1`) answers `501 unsupported_feature` with `detail {feature: pty, reason: tmux}` and creates no job: `<state>/jobs` has no new entry and the next job gets the id it would have had; `hello.features` lacks `pty`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn tmux_missing_is_unsupported() -> R {
    for version in [None, Some("3.1")] {
        let bin = tempfile::tempdir()?;
        if let Some(version) = version {
            write_script(&bin.path().join("tmux"), &format!("#!/bin/sh\necho \"tmux {version}\"\n"))?;
        }
        let path = bin.path().to_string_lossy().into_owned();
        let h = Harness::start_with(Opts { daemon_env: vec![("PATH".into(), path)], ..Default::default() })?;
        let hello = h.call("hello", &json!({}))?;
        let features: Vec<&str> =
            hello["features"].as_array().ok_or("features")?.iter().filter_map(Value::as_str).collect();
        assert!(!features.contains(&"pty"), "version {version:?}: hello.features = {features:?}");
        let before = job_entries(&h)?;
        assert!(before.is_empty(), "version {version:?}: {before:?}");
        let refused = h.call("exec", &json!({ "sh": "true", "pty": {} }))?;
        assert_eq!(err_code(&refused), Some("unsupported_feature"), "version {version:?}: {refused}");
        assert_eq!(
            refused["error"]["detail"],
            json!({ "feature": "pty", "reason": "tmux" }),
            "version {version:?}: {refused}"
        );
        assert_eq!(job_entries(&h)?, before, "version {version:?}: a refused exec created a job");
        let next = h.call("exec", &json!({ "argv": ["/bin/true"], "wait_ms": 10000, "view": view() }))?;
        assert_eq!(err_code(&next), None, "version {version:?}: {next}");
        assert_eq!(next["job"], "j1", "version {version:?}: the refused exec consumed a job id: {next}");
        assert_eq!(next["state"], "exited", "version {version:?}: {next}");
    }
    Ok(())
}

/// §12.9: with tmux ≥ 3.2 `hello.features` contains `pty`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn hello_lists_pty() -> R {
    let h = Harness::start()?;
    let hello = h.call("hello", &json!({}))?;
    let features: Vec<&str> =
        hello["features"].as_array().ok_or("features")?.iter().filter_map(Value::as_str).collect();
    assert!(features.contains(&"pty"), "hello.features = {features:?}");
    Ok(())
}

/// §12.9: a `{secret}`, `{text}` and `{line}` typed into a terminal never appear in the argv or environment of any tmux command: the daemon's `PATH` starts with a wrapper `tmux` that appends its argv and environment to a log and then execs the real tmux (stdin passed through); the secret value and the text are absent from the log, the program still receives them.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn typed_text_never_in_tmux_argv_or_env() -> R {
    let real_tmux = find_in_path("tmux")?;
    let extra = tempfile::tempdir()?;
    let wrap_dir = extra.path().join("bin");
    let log_dir = extra.path().join("log");
    fs::create_dir_all(&wrap_dir)?;
    fs::create_dir_all(&log_dir)?;
    let wrapper = format!(
        "#!/bin/sh\nd={dir}\nn=\"$d/$$\"\ni=0\nwhile [ -e \"$n.$i\" ]; do i=$((i+1)); done\n{{\n  printf 'argv:'\n  for a in \"$@\"; do printf ' [%s]' \"$a\"; done\n  printf '\\n'\n  env\n}} > \"$n.$i\" 2>&1\nexec {real} \"$@\"\n",
        dir = sq_path(&log_dir),
        real = sq_path(&real_tmux)
    );
    write_script(&wrap_dir.join("tmux"), &wrapper)?;
    let orig_path = std::env::var_os("PATH").ok_or("PATH is not set")?;
    let mut dirs = vec![wrap_dir.clone()];
    dirs.extend(std::env::split_paths(&orig_path));
    let daemon_path = std::env::join_paths(dirs)?.to_string_lossy().into_owned();

    let h = Harness::start_with(Opts { daemon_env: vec![("PATH".into(), daemon_path)], ..Default::default() })?;
    let text_value = "-n raw-text-4f9a2b 9c2f";
    let line_value = "line-typed-7e1d3c";
    let secret_value = "S3cr3t-typed-7Qm2xZ9p";
    register_secret(&h, "sample", secret_value)?;
    let received = h.work("typed-received");
    let script = format!("IFS= read -r a; IFS= read -r b; printf '%s\\n%s\\n' \"$a\" \"$b\" > {}", sq_path(&received));
    let job = start_pty(&h, &script, 100, 30)?;
    wait_pid_file(&h, &job)?;
    // Card P3-04 (T2): one run submits a `text`, a `line` and a `secret`
    // item; `text` has no Enter, so its bytes and the line value arrive as
    // the first program line, the secret value as the second.
    let res = job_input(&h, &job, json!([{ "text": text_value }, { "line": line_value }, { "secret": "sample" }]))?;
    assert_eq!(res["delivered"], true, "{res}");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    let got = fs::read_to_string(&received)?;
    let expected = format!("{text_value}{line_value}\n{secret_value}\n");
    assert_eq!(got, expected, "the program did not receive the typed text, line and secret");

    let mut log = String::new();
    for entry in fs::read_dir(&log_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            log.push_str(&fs::read_to_string(entry.path())?);
            log.push('\n');
        }
    }
    assert!(log.contains("argv:"), "the tmux wrapper never logged a call");
    assert!(log.contains("PATH="), "the tmux wrapper never logged its environment");
    assert!(log.contains("load-buffer"), "the tmux wrapper never saw load-buffer: {log}");
    assert!(log.contains("paste-buffer"), "the tmux wrapper never saw paste-buffer: {log}");
    for (name, value) in [("text", text_value), ("line", line_value), ("secret", secret_value)] {
        assert!(!log.contains(value), "typed {name} value appeared in tmux argv or env: {log}");
    }
    Ok(())
}

/// §12.12 end of job: `printf 'last-%s\n' $i; exit 0` run 5 times: every final job's output ends with its `last-…` line (the FIFO is drained to EOF before `exit.json`).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn last_output_is_logged_before_final() -> R {
    let h = Harness::start()?;
    for i in 0..5 {
        let script = format!("printf 'last-%s\\n' {i}; exit 0");
        let r = h.call(
            "exec",
            &json!({ "sh": script, "pty": { "cols": 80, "rows": 10 }, "wait_ms": 10000, "view": view() }),
        )?;
        assert_eq!(err_code(&r), None, "run {i}: {r}");
        assert_eq!(r["state"], "exited", "run {i}: {r}");
        assert_eq!(r["exit"]["code"], 0, "run {i}: {r}");
        let out = r["out"]["view"].as_str().ok_or("out.view")?;
        let want = format!("last-{i}");
        assert!(out.trim_end().ends_with(&want), "run {i}: output does not end with {want:?}: {out:?}");
    }
    Ok(())
}

/// §12.2 + §12.12: `sleep 100 & echo $! > pid; exit 0` — once the job is final that pid no longer runs.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn background_reaped_after_exit() -> R {
    let h = Harness::start()?;
    let pid_file = h.work("background-pid");
    let script = format!("sleep 100 & echo $! > {}; exit 0", sq_path(&pid_file));
    let job = start_pty(&h, &script, 80, 10)?;
    wait_file(&pid_file, "background pid file")?;
    let child = read_pid(&pid_file)?;
    assert!(process_running(child), "background sleep never started");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    wait_not_running(child, "background sleep after job exit")?;
    Ok(())
}

/// §12.11 + §12.12: the copy saved at the end masks registered secrets (`screen.json` on disk does not contain the value).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn saved_screen_masks_secrets() -> R {
    let h = Harness::start()?;
    let value = "T3stS3cretV4lue-8xk2m9";
    register_secret(&h, "sample", value)?;
    let job = start_pty(&h, "printf 'header\\n'; exec cat", 80, 10)?;
    wait_pid_file(&h, &job)?;
    wait_for("header line in output", || {
        let r = h.call("job.get", &json!({ "job": job, "view": view() }))?;
        let seen = r["out"]["view"].as_str().is_some_and(|out| out.contains("header"));
        Ok(seen.then_some(()))
    })?;
    let res = job_input(&h, &job, json!([{ "secret": "sample" }]))?;
    assert_eq!(res["delivered"], true, "{res}");
    wait_for("masked echo in output", || {
        let r = h.call("job.get", &json!({ "job": job, "view": view() }))?;
        let seen = r["out"]["view"].as_str().is_some_and(|out| out.contains("[REDACTED:"));
        Ok(seen.then_some(()))
    })?;
    let res = job_input(&h, &job, json!([{ "key": "C-c" }]))?;
    assert_eq!(res["delivered"], true, "{res}");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "killed", "{done}");
    let path = job_dir(&h, &job).join("screen.json");
    assert!(path.is_file(), "screen.json was not saved");
    let text = fs::read_to_string(&path)?;
    assert!(!text.contains(value), "saved screen leaked the secret: {text}");
    assert!(text.contains("[REDACTED:"), "saved screen did not show the masked value: {text}");
    Ok(())
}

/// §12.12 gate gone: a job running `sleep 100` plus a HUP-ignoring member started at least 2 s earlier (so the shim's 1 s checks pinned it as an anchor); `kill -KILL <gate pid>` (from `pid.json`): within 10 s the job is `killed` with `HUP`, every session member is gone, and `exit.json` has no `output_incomplete`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn gate_killed_cleans_up_session() -> R {
    let h = Harness::start()?;
    let member_file = h.work("gate-killed-member-pid");
    let program_file = h.work("gate-killed-program-pid");
    let script = format!(
        "echo $$ > {}; (trap '' HUP; exec sleep 100) & echo $! > {}; sleep 100",
        sq_path(&program_file),
        sq_path(&member_file)
    );
    let job = start_pty(&h, &script, 80, 10)?;
    wait_file(&program_file, "program pid file")?;
    wait_file(&member_file, "HUP-ignoring member pid file")?;
    let program = read_pid(&program_file)?;
    let member = read_pid(&member_file)?;
    let pid = wait_pid_file(&h, &job)?;
    let gate = pid["child_pid"].as_u64().ok_or("pid.json child_pid")? as u32;
    assert!(process_running(gate), "gate is not running: {pid}");
    assert!(process_running(member), "HUP-ignoring member is not running");
    // Let the shim's 1 s checks pin the member as an anchor.
    std::thread::sleep(Duration::from_millis(2200));
    assert!(process_running(gate), "gate exited before it was killed");
    // Card P3-04 (T1): time from before the trigger; at the instant the job
    // is final the member and the program must no longer run.
    let started = Instant::now();
    let killed = Command::new("kill").args(["-KILL", &gate.to_string()]).status()?;
    assert!(killed.success(), "kill -KILL {gate} failed");
    let done = wait_final_within(&h, &job, started, Duration::from_secs(10))?;
    assert_eq!(done["state"], "killed", "{done}");
    assert_eq!(done["exit"]["signal"], "HUP", "{done}");
    assert!(!process_running(member), "HUP-ignoring member still runs when the job is final");
    assert!(!process_running(program), "program still runs when the job is final");
    let exit = exit_json(&h, &job)?;
    assert_complete(&exit, "gate killed");
    Ok(())
}

/// §12.11 "Context" + §12.12 `history-limit`: a 20-column job prints a registered 30-character value (two rows), then exactly enough lines that its first row is the row just above the 2000 saved history rows and its second row is the oldest saved row (use `#{history_size}` to place it), then exits 0: `screen.json` has 2000 history rows plus the visible ones, and no 6-character piece of the value appears in it.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn saved_screen_masks_value_cut_by_the_history_window() -> R {
    let h = Harness::start()?;
    let value = "Qw3rTy5uIo7pAs9dFg1hJk2lZxC4vB";
    assert_eq!(value.len(), 30);
    register_secret(&h, "sample", value)?;
    let value_file = h.work("history-value");
    fs::write(&value_file, value)?;
    let rows = 10u32;
    let pty_dir = h.state_dir().join("pty");
    // The program's environment has no TMUX (spec §12.12), so the test script
    // finds the job's socket itself instead of relying on tmux's pane env.
    let script = format!(
        "v=$(cat {file})\nprintf '%s\\n' \"$v\"\nsock=\"\"\nfor f in {pty_dir}/j*.sock; do sock=\"$f\"; done\nwhile :; do\n  h=$(tmux -S \"$sock\" display -p -t ych '#{{history_size}}')\n  if [ \"$h\" -ge 2001 ]; then break; fi\n  n=$((2001 - h))\n  if [ \"$n\" -gt 50 ]; then n=50; fi\n  i=0\n  while [ $i -lt \"$n\" ]; do printf 'x\\n'; i=$((i+1)); done\n  sleep 0.05\ndone\nexit 0\n",
        file = sq_path(&value_file),
        pty_dir = pty_dir.display()
    );
    let job = start_pty(&h, &script, 20, rows)?;
    let done = wait_job(&h, &job, 20000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    let screen_path = job_dir(&h, &job).join("screen.json");
    assert!(screen_path.is_file(), "screen.json was not saved");
    let screen: Value = serde_json::from_slice(&fs::read(&screen_path)?)?;
    assert_eq!(screen["history"], 2000, "{screen}");
    assert_eq!(screen["context"], 0, "{screen}");
    assert_eq!(screen["top_cut"], false, "{screen}");
    let lines: Vec<String> =
        screen["lines"].as_array().ok_or("screen.lines")?.iter().filter_map(Value::as_str).map(str::to_owned).collect();
    assert_eq!(lines.len(), 2000 + rows as usize, "saved copy must have 2000 history rows plus the visible rows");
    // The value's first row is the single context row above the window and
    // may continue into the window's first row; with a cut context the long
    // line rule replaces that first window row.
    assert_eq!(lines[0], "[REDACTED:partial]", "value's first row must be the context row above the window: {lines:?}");
    let joined = lines.join("\n");
    assert!(!contains_any_piece(&joined, value), "saved screen contains a 6-character piece of the value");
    Ok(())
}

/// §12.12 "Session identity": the gate does not exit before the cleanup — for `(trap '' TERM HUP; exec sleep 100) & exit 0` the gate's pid (from `pid.json`) stays in `/proc` with its start time until that member is gone, `pty.release` appears only after the member is gone, and the gate has exited when the job is final.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn gate_held_until_cleanup() -> R {
    let h = Harness::start()?;
    let pid_file = h.work("gate-held-member-pid");
    let script = format!("(trap '' TERM HUP; exec sleep 100) & echo $! > {}; exit 0", sq_path(&pid_file));
    let job = start_pty(&h, &script, 80, 10)?;
    wait_pid_file(&h, &job)?;
    wait_file(&pid_file, "member pid file")?;
    let member = read_pid(&pid_file)?;
    let pid = wait_pid_file(&h, &job)?;
    let gate = pid["child_pid"].as_u64().ok_or("pid.json child_pid")? as u32;
    let gate_start = ych_platform::proc::leader_start(gate).ok_or("gate missing from /proc")?;
    let release = job_dir(&h, &job).join("pty.release");
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut saw_gate_while_member_alive = false;
    loop {
        if release.exists() {
            assert!(!process_running(member), "pty.release appeared while the member still runs");
            break;
        }
        if process_running(member) {
            assert_eq!(
                ych_platform::proc::leader_start(gate),
                Some(gate_start),
                "gate left /proc while the member runs"
            );
            saw_gate_while_member_alive = true;
        }
        if Instant::now() >= deadline {
            return Err("pty.release never appeared".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(saw_gate_while_member_alive, "never observed the gate alive while the member ran");
    let done = wait_job(&h, &job, 5000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    assert!(
        !ych_platform::proc::same_process_alive(gate, gate_start),
        "gate {gate} must have exited when the job is final"
    );
    assert!(!process_running(member), "member still runs after the job is final");
    Ok(())
}

/// Card P3-04 (T3): with `PATH=/nonexistent` in the job environment, an
/// absolute-path program still logs all of its output: the pipe forwarder
/// is `ych pty-pipe` by absolute path, not `cat` from the job's PATH.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn path_without_cat_still_logs() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({
            "argv": ["/bin/sh", "-c", "printf '%s\\n' no-cat-ok"],
            "env": { "PATH": "/nonexistent" },
            "pty": { "cols": 80, "rows": 10 },
            "wait_ms": 10000,
            "view": view()
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    let job = job_of(&r)?;
    assert_eq!(r["state"], "exited", "{r}");
    assert_eq!(r["exit"]["code"], 0, "{r}");
    let out = r["out"]["view"].as_str().ok_or("out.view")?;
    assert!(out.contains("no-cat-ok"), "output was lost without cat on PATH: {out:?}");
    let exit = exit_json(&h, &job)?;
    assert_complete(&exit, "path without cat");
    Ok(())
}

/// Card P3-04 (T4): about 2 MiB of output followed immediately by exit 0;
/// the last line `TAIL-END` is in the log, all bytes are present, and
/// `exit.json` has no `output_incomplete`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn tail_output_complete_at_end() -> R {
    let h = Harness::start()?;
    let count = 2_097_152usize;
    let script = format!("head -c {count} /dev/zero | tr '\\0' x; printf '\\nTAIL-END\\n'");
    let r = h.call(
        "exec",
        &json!({
            "sh": script,
            "pty": { "cols": 120, "rows": 40 },
            "wait_ms": 20000,
            "view": view()
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    let job = job_of(&r)?;
    assert_eq!(r["state"], "exited", "{r}");
    assert_eq!(r["exit"]["code"], 0, "{r}");
    // The log is one 2 MiB line of x's; `job.output` pages start mid-line and
    // apply the cut-line masking rule, so read the job's active log directly.
    let log = fs::read(job_dir(&h, &job).join("out.log"))?;
    let xs = log.iter().filter(|&&b| b == b'x').count();
    assert_eq!(xs, count, "the log is missing output bytes (log has {} bytes)", log.len());
    assert!(log.windows(b"TAIL-END".len()).any(|w| w == b"TAIL-END"), "the last line TAIL-END is not in the log");
    let exit = exit_json(&h, &job)?;
    assert_complete(&exit, "2 MiB tail output");
    Ok(())
}

/// Card P3-04 (T5): argv elements containing literal semicolons and a
/// trailing backslash reach the program unchanged (argv does not pass
/// through tmux's command parser).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn args_with_semicolons_reach_program() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({
            "argv": ["/usr/bin/printf", "%s|", "a;", "\\;", ";", "b\\"],
            "pty": { "cols": 80, "rows": 10 },
            "wait_ms": 10000,
            "view": view()
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    let job = job_of(&r)?;
    assert_eq!(r["state"], "exited", "{r}");
    assert_eq!(r["exit"]["code"], 0, "{r}");
    let out = r["out"]["view"].as_str().ok_or("out.view")?;
    assert!(out.contains("a;|\\;|;|b\\|"), "semicolon arguments were changed: {out:?}");
    let exit = exit_json(&h, &job)?;
    assert_complete(&exit, "semicolon argv");
    Ok(())
}

/// Card P3-04 (T6): the same explicit environment in a pty job and a pipe
/// job yields the same environment except `TERM`; the pty job has no
/// `TMUX` or `TMUX_PANE`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn env_is_the_job_env_plus_term() -> R {
    use std::collections::BTreeMap;

    let h = Harness::start()?;
    let explicit = json!({ "YCH_ENV_A": "one", "YCH_ENV_B": "two words" });
    let pipe = h.call("exec", &json!({ "argv": ["env"], "env": explicit, "wait_ms": 10000, "view": view() }))?;
    assert_eq!(err_code(&pipe), None, "{pipe}");
    assert_eq!(pipe["state"], "exited", "{pipe}");
    let pty = h.call(
        "exec",
        &json!({
            "argv": ["env"],
            "env": explicit,
            "pty": { "cols": 120, "rows": 40 },
            "wait_ms": 10000,
            "view": view()
        }),
    )?;
    assert_eq!(err_code(&pty), None, "{pty}");
    assert_eq!(pty["state"], "exited", "{pty}");
    let parse = |r: &Value| -> Res<BTreeMap<String, String>> {
        let out = r["out"]["view"].as_str().ok_or("out.view")?;
        let mut map = BTreeMap::new();
        for line in out.lines() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if let Some((key, value)) = line.split_once('=') {
                map.insert(key.to_owned(), value.to_owned());
            }
        }
        Ok(map)
    };
    let mut pipe_env = parse(&pipe)?;
    let mut pty_env = parse(&pty)?;
    assert!(!pty_env.contains_key("TMUX"), "TMUX leaked into the program environment");
    assert!(!pty_env.contains_key("TMUX_PANE"), "TMUX_PANE leaked into the program environment");
    assert!(pty_env.contains_key("TERM"), "the terminal must set TERM");
    pipe_env.remove("TERM");
    pty_env.remove("TERM");
    assert_eq!(pty_env, pipe_env, "pty env must equal the pipe job env plus TERM");
    Ok(())
}

/// Card P3-04 (T7): `timeout_ms: 1000` on a program with a member that
/// ignores TERM and HUP: timed out, final between 5.5 s and 8.5 s after
/// start (KILL 5 s after the timeout TERM), and the member is gone.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn timeout_kills_term_ignoring_member_on_time() -> R {
    let h = Harness::start()?;
    let pid_file = h.work("timeout-ignoring-pid");
    let script = format!("(trap '' TERM HUP; exec sleep 100) & echo $! > {}; wait", sq_path(&pid_file));
    let started = Instant::now();
    let r = h.call(
        "exec",
        &json!({
            "sh": script,
            "pty": { "cols": 80, "rows": 10 },
            "timeout_ms": 1000,
            "wait_ms": 0,
            "view": view()
        }),
    )?;
    let job = job_of(&r)?;
    wait_file(&pid_file, "TERM/HUP-ignoring member pid")?;
    let member = read_pid(&pid_file)?;
    let done = wait_final_within(&h, &job, started, Duration::from_secs(12))?;
    let elapsed = started.elapsed();
    assert_eq!(done["state"], "timed_out", "{done}");
    assert!(elapsed >= Duration::from_millis(5500), "final after {elapsed:?}, KILL must be at t0 + 5 s");
    assert!(elapsed <= Duration::from_millis(8500), "final after {elapsed:?}, bound is 8.5 s");
    assert!(!process_running(member), "TERM/HUP-ignoring member still runs when the job is final");
    Ok(())
}

/// Card P3-04 (T11): 20 columns, a registered value with two consecutive
/// spaces at the wrap boundary (first row ends with the two spaces); the
/// saved `screen.json` contains no 6-character piece of the value without
/// spaces (CI has tmux 3.4, which captures with `-T`).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn saved_screen_masks_value_with_spaces_at_wrap() -> R {
    let h = Harness::start()?;
    let value = "Ab3dEf7hIj9kLm2nOp  Qr5tUv8wXy";
    assert_eq!(value.len(), 30);
    assert_eq!(&value[18..20], "  ", "the two spaces must straddle the 20-column wrap");
    register_secret(&h, "sample", value)?;
    let value_file = h.work("wrap-value");
    fs::write(&value_file, value)?;
    let script = format!("v=$(cat {}); printf '%s\\n' \"$v\"; exit 0", sq_path(&value_file));
    let job = start_pty(&h, &script, 20, 10)?;
    let done = wait_job(&h, &job, 20000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    let screen_path = job_dir(&h, &job).join("screen.json");
    assert!(screen_path.is_file(), "screen.json was not saved");
    let text = fs::read_to_string(&screen_path)?;
    assert!(text.contains("[REDACTED:"), "the wrapped value was not masked: {text}");
    assert!(
        !contains_piece_without_spaces(&text, value),
        "saved screen contains a 6-character piece of the wrapped value: {text}"
    );
    Ok(())
}

/// §12.13: macOS does not offer terminal jobs, and says that tmux is not the
/// reason; no job is created.
#[cfg(target_os = "macos")]
#[test]
fn macos_refuses_terminal_jobs() -> R {
    let h = Harness::start()?;
    let hello = h.call("hello", &json!({}))?;
    assert!(!hello["features"].as_array().ok_or("features")?.contains(&json!("pty")), "{hello}");
    let refused = h.call("exec", &json!({ "sh": "true", "pty": {} }))?;
    assert_eq!(err_code(&refused), Some("unsupported_feature"), "{refused}");
    assert_eq!(refused["error"]["detail"], json!({ "feature": "pty", "reason": "platform" }), "{refused}");
    assert!(job_entries(&h)?.is_empty());
    Ok(())
}
