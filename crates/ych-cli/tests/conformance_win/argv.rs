//! W-02: Windows shim: Job Object, suspended start, command line, pipes, timeout, exit records.
//!
//! Each test names the sentence of spec §12.3 (and §12 / §12.2 where §12.3
//! defers to them) that it checks.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ych_platform::windows::job;
use ych_platform::{EXIT_FILE, ExitInfo, PID_FILE, PidInfo, SPEC_FILE, STDIN_FILE, ShimSpec, ShimStdin};

use super::harness::{Harness, Opts, R, Res, YCH, err_code};

fn work_view() -> Value {
    json!({ "mode": "all", "budget": 200_000 })
}

fn job_dir(h: &Harness, job: &str) -> PathBuf {
    h.state_dir().join("jobs").join(job)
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

fn wait_gone(pid: u32, limit: Duration) -> Res<()> {
    let deadline = Instant::now() + limit;
    loop {
        if ych_platform::os::process_start(pid).is_none() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("process {pid} is still alive").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn clean_env() -> Vec<(String, String)> {
    let mut vars: Vec<(String, String)> = std::env::vars()
        .filter(|(k, v)| !k.is_empty() && !k.contains('=') && !k.contains('\0') && !v.contains('\0'))
        .collect();
    vars.sort_by(|a, b| a.0.cmp(&b.0));
    vars
}

fn base_spec(program: &[&str], cwd: &Path, stdin: ShimStdin, timeout_ms: Option<u64>) -> ShimSpec {
    ShimSpec {
        program: program.iter().map(|s| (*s).to_owned()).collect(),
        cwd: cwd.to_path_buf(),
        env: clean_env(),
        timeout_ms,
        keep_background: false,
        stdin,
        pty: None,
    }
}

fn start_shim_process(dir: &Path, fail_keys: Option<&str>) -> Res<Child> {
    let mut cmd = Command::new(YCH);
    cmd.arg("shim")
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env("YCH_TEST_SHIM_IN_JOB", "1");
    if let Some(keys) = fail_keys {
        cmd.env("YCH_TEST_SHIM_FAIL", keys);
    }
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&[0u8; 32])?;
    }
    Ok(child)
}

fn finish_shim_process(mut child: Child, timeout: Duration) -> Res<(ExitStatus, String)> {
    let mut stderr = child.stderr.take().ok_or("shim stderr missing")?;
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = std::io::Read::read_to_string(&mut stderr, &mut text);
        text
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return Err(format!("shim did not exit within {timeout:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stderr = reader.join().map_err(|_| "stderr reader panicked")?;
    Ok((status, stderr))
}

fn run_shim(dir: &Path, fail_keys: Option<&str>, timeout: Duration) -> Res<(ExitStatus, String)> {
    let child = start_shim_process(dir, fail_keys)?;
    finish_shim_process(child, timeout)
}

fn read_pid_json(dir: &Path) -> Res<PidInfo> {
    Ok(serde_json::from_slice(&fs::read(dir.join(PID_FILE))?)?)
}

fn read_exit_json(dir: &Path) -> Res<ExitInfo> {
    Ok(serde_json::from_slice(&fs::read(dir.join(EXIT_FILE))?)?)
}

fn pid_after_child(text: &str) -> Res<u32> {
    let marker = "child ";
    let start = text.find(marker).ok_or_else(|| format!("no \u{201c}{marker}\u{201d} in {text:?}"))? + marker.len();
    let digits: String = text[start..].chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().map_err(|_| format!("no child pid in {text:?}").into())
}

fn log_text(dir: &Path) -> String {
    String::from_utf8_lossy(&fs::read(dir.join("out.log")).unwrap_or_default()).into_owned()
}

/// spec §12.3 "Exit records": "Any other value is `code` (the 32-bit value
/// read as signed)." The CLI exits with that code.
#[test]
fn exit_code_passes_through() -> R {
    let h = Harness::start()?;
    let out = h.ych(&["--json", "x", "t", "--", "cmd", "/c", "exit", "3"], None)?;
    assert_eq!(out.status.code(), Some(3), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["state"], "exited", "{v}");
    assert_eq!(v["exit"]["code"], 3, "{v}");
    Ok(())
}

/// spec §12 "these environment defaults ... `PAGER=cat`" via §12.3
/// "Environment and paths": the complete environment reaches the job.
#[test]
fn noninteractive_env_reaches_job() -> R {
    let h = Harness::start()?;
    let v =
        h.call("exec", &json!({ "argv": ["cmd", "/c", "echo", "%PAGER%"], "wait_ms": 10000, "view": work_view() }))?;
    assert_eq!(err_code(&v), None, "{v}");
    assert_eq!(v["state"], "exited", "{v}");
    assert_eq!(v["exit"]["code"], 0, "{v}");
    let view = v["out"]["view"].as_str().unwrap_or_default();
    assert!(view.contains("cat"), "expected PAGER=cat in output, got {view:?}");
    Ok(())
}

/// spec §12.3 "Programs and shell": "A program name without a directory is
/// looked up in the job's `PATH` ... Only `.exe` and `.com` files run; any
/// other file (`.bat`, ...) is a start error that says to use `sh`."
#[test]
fn start_errors() -> R {
    let h = Harness::start()?;
    let v = h.call(
        "exec",
        &json!({
            "argv": ["definitely-not-a-real-program-ych"],
            "wait_ms": 10000,
            "view": work_view()
        }),
    )?;
    assert_eq!(v["state"], "exited", "{v}");
    assert_eq!(v["exit"]["code"], 127, "{v}");
    let view = v["out"]["view"].as_str().unwrap_or_default();
    assert!(view.contains("not found"), "expected not-found message, got {view:?}");

    let bat_dir = h.work("batdir");
    fs::create_dir_all(&bat_dir)?;
    fs::write(bat_dir.join("x.bat"), "@echo off\r\n")?;
    let v = h.call(
        "exec",
        &json!({
            "argv": [".\\x.bat"],
            "cwd": bat_dir.display().to_string(),
            "wait_ms": 10000,
            "view": work_view()
        }),
    )?;
    assert_eq!(v["state"], "exited", "{v}");
    assert_eq!(v["exit"]["code"], 126, "{v}");
    let view = v["out"]["view"].as_str().unwrap_or_default();
    assert!(view.contains("sh"), "a .bat start error must point at sh, got {view:?}");
    Ok(())
}

/// spec §12.3 "Programs and shell": "An `argv` element (the program name or
/// any argument) that contains NUL is a start error with code 126 whose
/// `error` names NUL, as on Linux; the shim never starts a program with a
/// truncated command line."
#[test]
fn argv_with_nul_is_start_error() -> R {
    let h = Harness::start()?;
    let v = h.call(
        "exec",
        &json!({
            "argv": ["cmd", "/c", "echo", "before\0after"],
            "wait_ms": 10000,
            "view": work_view()
        }),
    )?;
    assert_eq!(err_code(&v), None, "{v}");
    assert_eq!(v["state"], "exited", "{v}");
    assert_eq!(v["exit"]["code"], 126, "{v}");
    let id = v["job"].as_str().ok_or("job id")?;
    let dir = job_dir(&h, id);
    let exit = read_exit_json(&dir)?;
    assert_eq!(exit.code, Some(126), "exit {exit:?}");
    let error = exit.error.as_deref().unwrap_or_default();
    assert!(error.contains("NUL"), "start error must name NUL, got {error:?}");
    assert!(!error.contains('\0'), "raw NUL in exit error: {error:?}");
    let output = log_text(&dir);
    let view = v["out"]["view"].as_str().unwrap_or_default();
    assert!(!output.contains("before"), "job output must not show the truncated command: {output:?}");
    assert!(!view.contains("before"), "job view must not show the truncated command: {view:?}");
    Ok(())
}

/// spec §12.3 "Signals and timeouts": "`timeout_ms` (§12) ... terminate[s]
/// at once too"; "Exit records": "`TERM` (also used by the timeout)" sets
/// `exit.signal` with no `code`.
#[test]
fn timeout_terminates_job() -> R {
    let h = Harness::start()?;
    let out = h.ych(&["--json", "x", "t", "--timeout", "1", "--", "ping", "-n", "30", "127.0.0.1"], None)?;
    assert_eq!(out.status.code(), Some(124), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["state"], "timed_out", "{v}");
    assert_eq!(v["exit"]["signal"], "TERM", "{v}");
    assert!(v["exit"]["code"].is_null(), "TERM must not record a code: {v}");
    // The job's own time, without CLI start-up and connecting. A 5 s grace
    // period before the kill would make it at least 1 s + 5 s.
    let dur_ms = v["t"]["dur_ms"].as_u64().ok_or_else(|| format!("dur_ms missing: {v}"))?;
    assert!(dur_ms < 6000, "timeout did not terminate at once: {v}");
    Ok(())
}

/// spec §12.3 "Exit records": "Cleanup (§12.2) runs if the job still has
/// processes 500 ms after the main process exited ... `stopped` counts the
/// processes in the job when cleanup terminated it, as the job reports
/// them" (a console host included, so only `>= 1` is fixed), and "`KILL`
/// (also used by §12.2 cleanup ...)".
#[test]
fn cleanup_after_main_exit() -> R {
    let h = Harness::start()?;
    let bg = h.work("cleanup-bg.txt");
    let _ = fs::remove_file(&bg);
    // The main process stays for two seconds: cleanup starts when it exits,
    // and on a busy machine the background ping may not have written by then.
    let command = format!("start /b cmd /c ping -n 30 127.0.0.1 ^> {} & ping -n 3 127.0.0.1 >nul", bg.display());
    let started = Instant::now();
    let v = h.call(
        "exec",
        &json!({
            "argv": ["cmd", "/c", command],
            "wait_ms": 10000,
            "view": work_view()
        }),
    )?;
    let elapsed = started.elapsed();
    assert_eq!(err_code(&v), None, "{v}");
    assert_eq!(v["state"], "exited", "{v}");
    assert_eq!(v["exit"]["code"], 0, "{v}");
    let stopped = v["stopped"].as_u64().ok_or_else(|| format!("cleanup must report stopped: {v}"))?;
    assert!(stopped >= 1, "stopped must count the background processes: {v}");
    // Without cleanup the background ping runs for 29 s. The time includes
    // starting the CLI: a busy CI machine took 6.8 s (PR #28).
    assert!(elapsed < Duration::from_secs(10), "cleanup did not finish within 10 s: {elapsed:?}");
    // The background ping really ran (its redirected output became non-empty)
    // and really stopped: after the exit record, the file does not grow for
    // 2.5 s (ping writes a line every second while alive).
    let size_at_exit = wait_for("background ping output", || {
        Ok(match fs::metadata(&bg) {
            Ok(meta) if meta.len() > 0 => Some(meta.len()),
            Ok(_) => None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        })
    })?;
    std::thread::sleep(Duration::from_millis(2500));
    let size_later = fs::metadata(&bg)?.len();
    assert_eq!(size_at_exit, size_later, "background ping kept writing after cleanup: {v}");
    Ok(())
}

/// spec §12.3 "Exit records": `stopped` is reported only when cleanup
/// terminated the job. A job whose processes end on their own within the
/// 500 ms window after the main process exits reports no `stopped`.
#[test]
fn plain_exit_has_no_stopped() -> R {
    let h = Harness::start()?;
    for _ in 0..10 {
        let v = h.call(
            "exec",
            &json!({
                "argv": ["cmd", "/c", "exit", "3"],
                "wait_ms": 10000,
                "view": work_view()
            }),
        )?;
        assert_eq!(err_code(&v), None, "{v}");
        assert_eq!(v["state"], "exited", "{v}");
        assert_eq!(v["exit"]["code"], 3, "{v}");
        assert!(v.get("stopped").is_none(), "a plain exit must not report stopped: {v}");
    }
    for _ in 0..10 {
        let v = h.call(
            "exec",
            &json!({
                "argv": ["ping", "-n", "1", "127.0.0.1"],
                "wait_ms": 10000,
                "view": work_view()
            }),
        )?;
        assert_eq!(err_code(&v), None, "{v}");
        assert_eq!(v["state"], "exited", "{v}");
        assert_eq!(v["exit"]["code"], 0, "{v}");
        assert!(v.get("stopped").is_none(), "a plain exit must not report stopped: {v}");
    }
    Ok(())
}

/// spec §12.2 via §12.3: "With `keep_background: true`, keep the job running
/// until the group is empty" (here the job's processes).
#[test]
fn keep_background_waits_for_job() -> R {
    let h = Harness::start()?;
    let v = h.call(
        "exec",
        &json!({
            "argv": ["cmd", "/c", "start /b ping -n 30 127.0.0.1"],
            "keep_background": true,
            "wait_ms": 0
        }),
    )?;
    assert_eq!(err_code(&v), None, "{v}");
    let id = v["job"].as_str().ok_or("job id")?.to_owned();
    assert_eq!(v["state"], "running", "{v}");
    std::thread::sleep(Duration::from_secs(3));
    let mid = h.call("job.wait", &json!({ "job": id, "wait_ms": 0 }))?;
    assert_eq!(mid["state"], "running", "job must still wait for the background process: {mid}");
    let final_v = h.call("job.wait", &json!({ "job": id, "wait_ms": 40000 }))?;
    assert_eq!(final_v["state"], "exited", "{final_v}");
    assert_eq!(final_v["exit"]["code"], 0, "{final_v}");
    assert!(final_v["stopped"].is_null(), "keep_background must not report stopped: {final_v}");
    Ok(())
}

/// spec §12.3 "Revision 4 (§12.9)" / §12: stdin defaults to `"null"`, which
/// is the NUL device, so a reader gets immediate end of file.
#[test]
fn default_stdin_is_empty() -> R {
    let h = Harness::start()?;
    let started = Instant::now();
    let v = h.call(
        "exec",
        &json!({
            "argv": ["powershell", "-NoProfile", "-Command",
                     "[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput())"],
            "wait_ms": 10000,
            "view": work_view()
        }),
    )?;
    let elapsed = started.elapsed();
    assert_eq!(err_code(&v), None, "{v}");
    assert_eq!(v["state"], "exited", "{v}");
    assert_eq!(v["exit"]["code"], 0, "{v}");
    assert_eq!(v["out"]["stdout_bytes"], 0, "{v}");
    assert!(elapsed < Duration::from_secs(8), "default stdin waited: {elapsed:?}");
    Ok(())
}

/// spec §12.3 "Revision 4 (§12.9)": "`exec.stdin: {text}` is supported."
/// The shim opens `<job>/stdin` read-only and passes it as the child's stdin;
/// the child reads it to EOF and writes the same bytes.
#[test]
fn text_stdin_reads_to_eof() -> R {
    let h = Harness::start()?;
    let content = b"line one\nsecond line\n";
    let dir = h.work("direct-stdin-file");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    fs::write(dir.join(STDIN_FILE), content)?;
    let program = [
        "powershell",
        "-NoProfile",
        "-Command",
        "[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput())",
    ];
    let spec = base_spec(&program, &dir, ShimStdin::File, None);
    ych_platform::write_json_atomic(&dir.join(SPEC_FILE), &spec)?;
    let (status, stderr) = run_shim(&dir, None, Duration::from_secs(20))?;
    assert!(status.success(), "shim failed: {stderr}");
    let exit = read_exit_json(&dir)?;
    assert_eq!(exit.code, Some(0), "exit {exit:?}");
    assert_eq!(exit.signal, None, "exit {exit:?}");
    let output = fs::read(dir.join("out.log"))?;
    assert_eq!(output, content, "output must equal the stdin file bytes");
    Ok(())
}

/// spec §12.3 "Revision 4 (§12.9)": "`exec.stdin: {text}` is supported" —
/// end to end through the daemon (P3-01 writes `<job>/stdin`).
#[test]
fn text_stdin_exec_reads_to_eof() -> R {
    let h = Harness::start()?;
    let text = "hello stdin\nline two\n";
    let v = h.call(
        "exec",
        &json!({
            "argv": ["powershell", "-NoProfile", "-Command",
                     "[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput())"],
            "stdin": { "text": text },
            "wait_ms": 10000,
            "view": work_view()
        }),
    )?;
    assert_eq!(err_code(&v), None, "{v}");
    assert_eq!(v["state"], "exited", "{v}");
    assert_eq!(v["exit"]["code"], 0, "{v}");
    let id = v["job"].as_str().ok_or("job id")?;
    let output = fs::read(job_dir(&h, id).join("out.log"))?;
    assert_eq!(output, text.as_bytes(), "child output must equal the text");
    Ok(())
}

fn job_dirs(h: &Harness) -> Res<usize> {
    match fs::read_dir(h.state_dir().join("jobs")) {
        // `jobs/exec` holds the idempotency index, not a job.
        Ok(entries) => Ok(entries.filter(|e| e.as_ref().is_ok_and(|e| e.file_name() != "exec")).count()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e.into()),
    }
}

/// spec §12.3 "Revision 4 (§12.9)": "`stdin: "pipe"` ... answer[s] `501
/// unsupported_feature` with `detail.feature` `"stdin_pipe"`" — before any
/// job directory exists, never a job exit code 126.
#[test]
fn unsupported_stdin_mode_is_501_pipe() -> R {
    let h = Harness::start()?;
    let v = h.call("exec", &json!({ "argv": ["cmd", "/c", "exit", "0"], "stdin": "pipe", "wait_ms": 1000 }))?;
    assert_eq!(err_code(&v), Some("unsupported_feature"), "{v}");
    assert_eq!(v["error"]["detail"]["feature"], "stdin_pipe", "{v}");
    assert_eq!(job_dirs(&h)?, 0, "a 501 must not create a job");
    Ok(())
}

/// spec §12.3 "Revision 4 (§12.9)": "`stdin: "pipe"` and `pty` are not:
/// they answer `501 unsupported_feature` with `detail.feature` ... `"pty"`"
/// — a valid pty-only request, not 400 and not a job exit code 126.
#[test]
fn unsupported_stdin_mode_is_501_pty() -> R {
    let h = Harness::start()?;
    let v = h.call("exec", &json!({ "argv": ["cmd", "/c", "exit", "0"], "pty": { "cols": 80, "rows": 24 } }))?;
    assert_eq!(err_code(&v), Some("unsupported_feature"), "{v}");
    assert_eq!(v["error"]["detail"]["feature"], "pty", "{v}");
    assert_eq!(job_dirs(&h)?, 0, "a 501 must not create a job");
    Ok(())
}

fn verify_live_job(pid: &PidInfo) -> R {
    let handle = match job::open_verified(pid) {
        Ok(handle) => handle,
        Err(e) => return Err(format!("open_verified failed: {e:?}").into()),
    };
    let active = job::active_processes(&handle)?;
    assert!(active > 0, "job must have an active process");
    Ok(())
}

/// spec §12.3 "Job Object": "The shim itself is started detached from the
/// daemon's Job Object ... so stopping or restarting the service does not
/// affect running jobs"; verified through the same name and identity before
/// and after the daemon restart.
#[test]
fn job_survives_daemon_restart() -> R {
    // budget_s = 13 leaves about 8 s of wait after the client's 5 s reserve.
    let mut h = Harness::start_with(Opts { budget_s: Some(13), ..Default::default() })?;
    let stop_file = h.work("restart-stop");
    let _ = fs::remove_file(&stop_file);
    let stop_lit = stop_file.display().to_string().replace('\'', "''");
    let script = format!(
        "$f='{stop_lit}'; $end=(Get-Date).AddSeconds(30); \
         while(-not (Test-Path -LiteralPath $f) -and (Get-Date) -lt $end){{Start-Sleep -Milliseconds 200}}; \
         if(Test-Path -LiteralPath $f){{exit 7}}else{{exit 8}}"
    );
    let started = Instant::now();
    let out = h.ych(&["--json", "x", "t", "--", "powershell", "-NoProfile", "-Command", &script], None)?;
    let elapsed = started.elapsed();
    assert_eq!(out.status.code(), Some(75), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(elapsed < Duration::from_secs(12), "ych x did not return at its budget: {elapsed:?}");
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["state"], "running", "{v}");
    let id = v["job"].as_str().ok_or("job id")?.to_owned();

    let pid_path = job_dir(&h, &id).join(PID_FILE);
    let before = read_pid_json(&job_dir(&h, &id))?;
    assert_eq!(
        job::name(before.shim_pid, before.shim_start),
        format!("Global\\ych-{}-{}", before.shim_pid, before.shim_start)
    );
    verify_live_job(&before)?;

    h.stop_daemon();
    let after_stop: PidInfo = serde_json::from_slice(&fs::read(&pid_path)?)?;
    assert_eq!(after_stop, before, "pid.json must not change when the daemon stops");
    verify_live_job(&after_stop)?;

    h.start_daemon()?;
    let after_restart: PidInfo = serde_json::from_slice(&fs::read(&pid_path)?)?;
    assert_eq!(after_restart, before, "the same shim/child/job must survive the restart");
    verify_live_job(&after_restart)?;

    fs::write(&stop_file, b"stop")?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let out = h.ych(&["--json", "wait", "t", &id], None)?;
        let code = out.status.code().unwrap_or(-1);
        if code == 7 {
            let v: Value = serde_json::from_slice(&out.stdout)?;
            assert_eq!(v["state"], "exited", "{v}");
            assert_eq!(v["exit"]["code"], 7, "{v}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "wait did not finish with 7: code {code}, stderr {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// spec §12.3 "Job Object": "Any failure after the child was created
/// terminates the job and waits for the child before `exit.json` is
/// published with `error`"; and "if a TERM or KILL ... call fails ... the
/// shim writes `child <pid> unterminated` to stderr, exits non-zero and does
/// not publish `exit.json`."
#[test]
fn failed_start_leaves_no_process() -> R {
    let h = Harness::start()?;
    let program = ["ping", "-n", "30", "127.0.0.1"];

    // YCH_TEST_SHIM_FAIL=start: fails before pid.json; cleanup succeeds.
    let dir = h.work("direct-fail-start");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let spec = base_spec(&program, &dir, ShimStdin::Null, None);
    ych_platform::write_json_atomic(&dir.join(SPEC_FILE), &spec)?;
    let (_status, _stderr) = run_shim(&dir, Some("start"), Duration::from_secs(15))?;
    let exit = read_exit_json(&dir)?;
    assert_eq!(exit.code, Some(126), "start fault exit {exit:?}");
    let err = exit.error.unwrap_or_default();
    let pid = pid_after_child(&err)?;
    assert!(err.contains(&format!("child {pid} terminated")), "{err}");
    assert!(!dir.join(PID_FILE).exists(), "start fault must fail before pid.json is written");
    wait_gone(pid, Duration::from_secs(3))?;

    // YCH_TEST_SHIM_FAIL=resume: fails after pid.json is published.
    let dir = h.work("direct-fail-resume");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let spec = base_spec(&program, &dir, ShimStdin::Null, None);
    ych_platform::write_json_atomic(&dir.join(SPEC_FILE), &spec)?;
    let (_status, _stderr) = run_shim(&dir, Some("resume"), Duration::from_secs(15))?;
    let exit = read_exit_json(&dir)?;
    assert_eq!(exit.code, Some(126), "resume fault exit {exit:?}");
    let pid_info = read_pid_json(&dir)?;
    let err = exit.error.unwrap_or_default();
    assert!(err.contains(&format!("child {} terminated", pid_info.child_pid)), "{err}");
    wait_gone(pid_info.child_pid, Duration::from_secs(3))?;

    // YCH_TEST_SHIM_FAIL=terminate: the timeout's TERM fails; no exit.json.
    let dir = h.work("direct-fail-terminate");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let spec = base_spec(&program, &dir, ShimStdin::Null, Some(1000));
    ych_platform::write_json_atomic(&dir.join(SPEC_FILE), &spec)?;
    let (status, stderr) = run_shim(&dir, Some("terminate"), Duration::from_secs(10))?;
    assert!(!status.success(), "terminate fault must exit non-zero: {status:?}");
    assert!(!dir.join(EXIT_FILE).exists(), "terminate fault must not publish exit.json");
    let pid_info = read_pid_json(&dir)?;
    let expected = format!("child {} unterminated", pid_info.child_pid);
    assert!(stderr.contains(&expected), "stderr {stderr:?}");
    assert!(log_text(&dir).contains(&expected), "log {}", log_text(&dir));
    wait_gone(pid_info.child_pid, Duration::from_secs(3))?;

    // YCH_TEST_SHIM_FAIL=start,terminate: the start failure is recorded, and
    // the cleanup failure still exits non-zero with no exit.json.
    let dir = h.work("direct-fail-start-terminate");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let spec = base_spec(&program, &dir, ShimStdin::Null, None);
    ych_platform::write_json_atomic(&dir.join(SPEC_FILE), &spec)?;
    let (status, stderr) = run_shim(&dir, Some("start,terminate"), Duration::from_secs(10))?;
    assert!(!status.success(), "start,terminate must exit non-zero: {status:?}");
    assert!(!dir.join(EXIT_FILE).exists(), "start,terminate must not publish exit.json");
    assert!(stderr.contains("start"), "start failure record missing from stderr {stderr:?}");
    assert!(log_text(&dir).contains("start"), "start failure record missing from log {}", log_text(&dir));
    assert!(stderr.contains("unterminated"), "unterminated message missing from stderr {stderr:?}");
    let pid = pid_after_child(&stderr)?;
    wait_gone(pid, Duration::from_secs(3))?;
    Ok(())
}

fn system_ping() -> Res<PathBuf> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
    Ok(Path::new(&root).join("System32").join("ping.exe"))
}

fn image_running(image: &str) -> Res<bool> {
    let out = Command::new("tasklist").args(["/FI", &format!("IMAGENAME eq {image}"), "/FO", "CSV", "/NH"]).output()?;
    let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    Ok(text.contains(&image.to_ascii_lowercase()))
}

fn wait_image_gone(image: &str, limit: Duration) -> Res<()> {
    let deadline = Instant::now() + limit;
    loop {
        if !image_running(image)? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("process image {image} is still running").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// spec §12.3 "Job Object": a failed KILL or a failed TERM in the timeout
/// path writes `child <pid> unterminated`, exits non-zero and publishes no
/// `exit.json`; when the shim exits, the closing job handle ends the
/// remaining processes (`KILL_ON_JOB_CLOSE`).
#[test]
fn cleanup_failure_publishes_no_result() -> R {
    let h = Harness::start()?;

    // Cleanup path: the main process exits leaving a background descendant;
    // the KILL call fails.
    let dir = h.work("direct-cleanup-fail");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let unique = format!("ych-bg-{}-{}.exe", std::process::id(), ych_platform::now_ms());
    fs::copy(system_ping()?, dir.join(&unique))?;
    let cmdline = format!("start /b .\\{unique} -n 30 127.0.0.1");
    let program = ["cmd", "/c", cmdline.as_str()];
    let spec = base_spec(&program, &dir, ShimStdin::Null, None);
    ych_platform::write_json_atomic(&dir.join(SPEC_FILE), &spec)?;
    let started = Instant::now();
    let (status, stderr) = run_shim(&dir, Some("terminate"), Duration::from_secs(10))?;
    let elapsed = started.elapsed();
    assert!(!status.success(), "cleanup failure must exit non-zero: {status:?}");
    assert!(elapsed < Duration::from_secs(5), "cleanup failure took {elapsed:?}");
    assert!(!dir.join(EXIT_FILE).exists(), "cleanup failure must not publish exit.json");
    let pid_info = read_pid_json(&dir)?;
    let expected = format!("child {} unterminated", pid_info.child_pid);
    assert!(stderr.contains(&expected), "stderr {stderr:?}");
    assert!(log_text(&dir).contains(&expected), "log {}", log_text(&dir));
    wait_image_gone(&unique, Duration::from_secs(5))?;
    wait_gone(pid_info.child_pid, Duration::from_secs(3))?;

    // Timeout path: TERM delivery fails and wakes the supervision loop.
    let dir = h.work("direct-timeout-fail");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let program = ["ping", "-n", "30", "127.0.0.1"];
    let spec = base_spec(&program, &dir, ShimStdin::Null, Some(1000));
    ych_platform::write_json_atomic(&dir.join(SPEC_FILE), &spec)?;
    let started = Instant::now();
    let (status, stderr) = run_shim(&dir, Some("terminate"), Duration::from_secs(10))?;
    let elapsed = started.elapsed();
    assert!(!status.success(), "timeout TERM failure must exit non-zero: {status:?}");
    assert!(elapsed < Duration::from_secs(5), "timeout TERM failure took {elapsed:?}");
    assert!(!dir.join(EXIT_FILE).exists(), "timeout TERM failure must not publish exit.json");
    let pid_info = read_pid_json(&dir)?;
    let expected = format!("child {} unterminated", pid_info.child_pid);
    assert!(stderr.contains(&expected), "stderr {stderr:?}");
    assert!(log_text(&dir).contains(&expected), "log {}", log_text(&dir));
    wait_gone(pid_info.child_pid, Duration::from_secs(3))?;
    Ok(())
}

/// spec §12.3 "Job Object" / "Signals and timeouts": TERM delivery succeeded
/// but `ActiveProcesses` never reaches zero; after the fixed 5 s
/// confirmation bound the shim reports `child <pid> unterminated`, exits
/// non-zero and publishes no `exit.json`; the job really is still active.
#[test]
fn term_confirm_timeout_is_unterminated() -> R {
    let h = Harness::start()?;
    let dir = h.work("direct-term-never-zero");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let program = ["ping", "-n", "60", "127.0.0.1"];
    let spec = base_spec(&program, &dir, ShimStdin::Null, Some(1000));
    ych_platform::write_json_atomic(&dir.join(SPEC_FILE), &spec)?;
    let started = Instant::now();
    let child = start_shim_process(&dir, Some("term_never_zero"))?;

    let pid_path = dir.join(PID_FILE);
    let pid_info: PidInfo = wait_for("pid.json", || {
        Ok(match fs::read(&pid_path) {
            Ok(bytes) => Some(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        })
    })?;
    // Let the 1 s timeout fire (the fake TERM leaves the job running).
    let until = Duration::from_millis(1500).saturating_sub(started.elapsed());
    std::thread::sleep(until);
    {
        let handle = match job::open_verified(&pid_info) {
            Ok(handle) => handle,
            Err(e) => return Err(format!("live job must verify: {e:?}").into()),
        };
        let active = job::active_processes(&handle)?;
        assert!(active > 0, "the job must really still have active processes after term_never_zero");
    }

    let (status, stderr) = finish_shim_process(child, Duration::from_secs(15))?;
    let elapsed = started.elapsed();
    assert!(!status.success(), "term_never_zero must exit non-zero: {status:?}");
    assert!(elapsed >= Duration::from_secs(5), "shim gave up before the 5 s confirmation bound: {elapsed:?}");
    assert!(elapsed <= Duration::from_secs(10), "shim did not exit within its bound: {elapsed:?}");
    assert!(!dir.join(EXIT_FILE).exists(), "term_never_zero must not publish exit.json");
    let expected = format!("child {} unterminated", pid_info.child_pid);
    assert!(stderr.contains(&expected), "stderr {stderr:?}");
    assert!(log_text(&dir).contains(&expected), "log {}", log_text(&dir));
    wait_gone(pid_info.child_pid, Duration::from_secs(3))?;
    Ok(())
}
