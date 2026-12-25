//! W-04: `signal_job` outcome and Windows termination (spec §12.3 "Signals
//! and timeouts", "Exit records", "Lockdown").
//!
//! Each test names the sentence of spec §12.3 it checks. Local commands
//! (`ych lockdown`/`unlock`/`panic`) run against a test-only `service.json`
//! under the harness's state directory and a fixed `service_config` fixture
//! (`YCH_TEST_SERVICE_CONFIG=<account name>|<ImagePath>`, debug builds
//! only): the SID and the state path agree, no W-06 service is installed and
//! `run_as` is never consulted.

use std::fs;
use std::os::windows::io::OwnedHandle;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ych_platform::os;
use ych_platform::windows::account::{account_name_for_sid, daemon_config_arg, normalize_path};
use ych_platform::windows::job::{self, Verify};
use ych_platform::windows::security::current_user_sid;
use ych_platform::{EXIT_FILE, ExitInfo, PID_FILE, PidInfo};

use super::harness::{Harness, R, Res, YCH, err_code};

/// Default client budget: a short one leaves the daemon only 2.5 s beyond the
/// job wait to answer, which a loaded CI runner can exceed.
fn start() -> Res<Harness> {
    Harness::start()
}

/// Write the test-only `service.json` (`sid` = current token SID,
/// `state_dir` = resolved absolute state path) and return the environment for
/// the local commands: `YCH_TEST_SERVICE_CONFIG=<account name>|<ImagePath>`
/// with an ImagePath whose `--daemon-config` names the harness's
/// `daemon.toml` (its relative `state_dir` resolves to the same state path).
fn service_env(h: &Harness) -> Res<Vec<(String, String)>> {
    service_env_for_config(h, &h.daemon_toml())
}

/// The same fixture with the service's ImagePath `--daemon-config` naming
/// `config` instead of the harness's `daemon.toml` (the caller's own
/// `--daemon-config` stays the harness config).
fn service_env_for_config(h: &Harness, config: &std::path::Path) -> Res<Vec<(String, String)>> {
    let sid = current_user_sid()?;
    let start_name = account_name_for_sid(&sid)?;
    let state = normalize_path(&h.state_dir())?;
    let record = json!({ "sid": sid, "state_dir": state.to_string_lossy() });
    fs::write(state.join("service.json"), serde_json::to_vec(&record)?)?;
    let binary_path = format!("\"C:\\Program Files\\ych\\ych.exe\" daemon --service {}", daemon_config_arg(config));
    Ok(vec![("YCH_TEST_SERVICE_CONFIG".to_owned(), format!("{start_name}|{binary_path}"))])
}

fn toml_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn journal_bytes(h: &Harness) -> Res<Vec<u8>> {
    let path = h.state_dir().join("journal").join("journal.jsonl");
    match fs::read(&path) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Run `ych lockdown` with the caller's harness config and a service config
/// at `config`; the identity check must refuse before any write.
fn assert_lockdown_refused(h: &Harness, config: &std::path::Path) -> R {
    let env = service_env_for_config(h, config)?;
    let before = journal_bytes(h)?;
    let out = local(h, "lockdown", &env)?;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    assert_eq!(
        stderr_of(&out),
        "ych lockdown: refused: this command must be run as the service account\n",
        "a refusal prints the fixed refused line"
    );
    assert!(!h.state_dir().join("lockdown").exists(), "a refused lockdown must not write the lock file");
    assert_eq!(journal_bytes(h)?, before, "a refused lockdown must not change the journal");
    Ok(())
}

fn with_env(base: &[(String, String)], extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut env = base.to_vec();
    for (k, v) in extra {
        env.push(((*k).to_owned(), (*v).to_owned()));
    }
    env
}

fn local(h: &Harness, cmd: &str, env: &[(String, String)]) -> Res<Output> {
    let mut command = Command::new(YCH);
    command.args([cmd]).arg("--daemon-config").arg(h.daemon_toml());
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for (k, v) in env {
        command.env(k, v);
    }
    Ok(command.output()?)
}

fn local_ok(h: &Harness, cmd: &str, env: &[(String, String)]) -> Res<Output> {
    let out = local(h, cmd, env)?;
    if !out.status.success() {
        return Err(format!(
            "ych {cmd} failed: code {:?}\nstdout: {}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(out)
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn job_dir(h: &Harness, job: &str) -> PathBuf {
    h.state_dir().join("jobs").join(job)
}

fn read_pid(h: &Harness, job: &str) -> Res<PidInfo> {
    Ok(serde_json::from_slice(&fs::read(job_dir(h, job).join(PID_FILE))?)?)
}

/// Wait until the shim has published `pid.json` (an exec with `wait_ms: 0`
/// can return before the shim writes it).
fn wait_pid(h: &Harness, job: &str, within: Duration) -> Res<PidInfo> {
    let deadline = Instant::now() + within;
    loop {
        if let Ok(bytes) = fs::read(job_dir(h, job).join(PID_FILE))
            && let Ok(pid) = serde_json::from_slice::<PidInfo>(&bytes)
        {
            return Ok(pid);
        }
        if Instant::now() >= deadline {
            return Err(format!("{job} wrote no pid.json within {within:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn exit_of(h: &Harness, job: &str) -> Option<ExitInfo> {
    let bytes = fs::read(job_dir(h, job).join(EXIT_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn wait_exit(h: &Harness, job: &str, within: Duration) -> Res<ExitInfo> {
    let deadline = Instant::now() + within;
    loop {
        if let Some(exit) = exit_of(h, job) {
            return Ok(exit);
        }
        if Instant::now() >= deadline {
            return Err(format!("{job} wrote no exit.json within {within:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn signal(h: &Harness, job: &str, sig: &str) -> Res<Value> {
    h.call("job.signal", &json!({ "job": job, "signal": sig }))
}

/// Start a long-running job, wait until the shim has published `pid.json` and
/// return the job id.
fn start_job(h: &Harness) -> Res<String> {
    let v = h.call("exec", &json!({ "argv": ["ping", "-n", "60", "127.0.0.1"], "wait_ms": 1000 }))?;
    assert_eq!(err_code(&v), None, "{v}");
    assert_eq!(v["state"], "running", "{v}");
    let job = v["job"].as_str().ok_or("job id in exec result")?.to_owned();
    wait_pid(h, &job, Duration::from_secs(10))?;
    Ok(job)
}

fn wait_daemon_state(h: &Harness, job: &str, want: &str, within: Duration) -> Res<Value> {
    let deadline = Instant::now() + within;
    loop {
        let v = h.call("job.get", &json!({ "job": job }))?;
        if v["state"] == want {
            return Ok(v);
        }
        if Instant::now() >= deadline {
            return Err(format!("{job} did not reach state {want} within {within:?}: {v}").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether the job's termination is confirmed: its Job Object is gone, or
/// the verified handle reports `ActiveProcesses == 0` (spec §12.3
/// "Lockdown"). A transient refusal while the shim exits counts as not yet
/// confirmed.
fn confirmed_zero(h: &Harness, job: &str) -> Res<bool> {
    let pid = read_pid(h, job)?;
    match job::open_verified(&pid) {
        Ok(handle) => Ok(job::active_processes(&handle)? == 0),
        Err(Verify::Gone) => Ok(true),
        Err(Verify::Refused(_)) => Ok(false),
    }
}

fn wait_confirmed_zero(h: &Harness, job: &str, within: Duration) -> Res<()> {
    let deadline = Instant::now() + within;
    loop {
        if confirmed_zero(h, job)? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("{job} still has active processes after {within:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Forge `id` under `jobs/` with a `pid.json` pointing to a Job Object made
/// by `job::create_denied_for_test` (its DACL grants only SYSTEM, and this
/// test holds the handle), so verification for this account is refused.
fn forge_denied_job(h: &Harness, id: &str) -> Res<OwnedHandle> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let marker = (u64::from(std::process::id())) * 1_000_000 + NEXT.fetch_add(1, Ordering::Relaxed) + 1;
    let handle = job::create_denied_for_test(&job::name(0, marker))?;
    let dir = job_dir(h, id);
    fs::create_dir_all(&dir)?;
    let pid = json!({
        "shim_pid": 0u32,
        "shim_start": marker,
        "child_pid": 0u32,
        "child_start": 1u64,
        "pgid": 0u32,
    });
    fs::write(dir.join(PID_FILE), serde_json::to_vec(&pid)?)?;
    Ok(handle)
}

/// spec §12.3 "Signals and timeouts": "`KILL` and `TERM` terminate every
/// process of the job at once (`TerminateJobObject`) ... `delivered` is true
/// only when a verified job was terminated (`TerminateJobObject` succeeded)";
/// "Exit records": "A main process that ends with one of these values is
/// reported with that `exit.signal` and no `code`."
#[test]
fn kill_and_term_end_job() -> R {
    let h = start()?;
    assert_eq!(start_job(&h)?, "j1");
    let v = signal(&h, "j1", "KILL")?;
    assert_eq!(v["delivered"], true, "{v}");
    let out = h.ych(&["wait", "t", "j1"], None)?;
    assert_eq!(out.status.code(), Some(137), "{}", stderr_of(&out));
    let exit = wait_exit(&h, "j1", Duration::from_secs(5))?;
    assert_eq!(exit.signal.as_deref(), Some("KILL"), "{exit:?}");
    assert!(exit.code.is_none(), "KILL must not record a code: {exit:?}");
    let v = h.call("job.get", &json!({ "job": "j1" }))?;
    assert_eq!(v["state"], "killed", "{v}");
    assert_eq!(v["exit"]["signal"], "KILL", "{v}");
    assert!(v["exit"]["code"].is_null(), "{v}");

    // TERM: the job becomes killed with exit.signal TERM.
    assert_eq!(start_job(&h)?, "j2");
    let v = signal(&h, "j2", "TERM")?;
    assert_eq!(v["delivered"], true, "{v}");
    let v = wait_daemon_state(&h, "j2", "killed", Duration::from_secs(5))?;
    assert_eq!(v["exit"]["signal"], "TERM", "{v}");
    assert!(v["exit"]["code"].is_null(), "TERM must not record a code: {v}");
    Ok(())
}

/// spec §12.3 "Signals and timeouts": "`INT` and `HUP` are never delivered
/// (`delivered: false`, the job keeps running)."
#[test]
fn int_and_hup_not_delivered() -> R {
    let h = start()?;
    let job = start_job(&h)?;
    for sig in ["INT", "HUP"] {
        let v = signal(&h, &job, sig)?;
        assert_eq!(v["delivered"], false, "{sig}: {v}");
        let v = h.call("job.get", &json!({ "job": job }))?;
        assert_eq!(v["state"], "running", "{sig} must leave the job running: {v}");
    }
    let v = signal(&h, &job, "KILL")?;
    assert_eq!(v["delivered"], true, "{v}");
    assert_eq!(h.ych(&["wait", "t", &job], None)?.status.code(), Some(137));
    Ok(())
}

/// spec §12.3 "Signals and timeouts": "`KILL` and `TERM` terminate every
/// process of the job at once"; "Identity": verification and delivery work
/// after the main process exited while descendants remain (the recorded
/// child exited, so the name and the live matching shim prove ownership).
#[test]
fn kill_reaches_background_after_main_exit() -> R {
    let h = start()?;
    let v = h.call(
        "exec",
        &json!({
            "argv": ["cmd", "/c", "start /b ping -n 60 127.0.0.1"],
            "keep_background": true,
            "wait_ms": 0
        }),
    )?;
    assert_eq!(err_code(&v), None, "{v}");
    assert_eq!(v["state"], "running", "{v}");
    let job = v["job"].as_str().ok_or("job id")?.to_owned();
    let pid = wait_pid(&h, &job, Duration::from_secs(5))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while os::process_start(pid.child_pid).is_some() {
        if Instant::now() >= deadline {
            return Err("the main process did not exit".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let v = h.call("job.get", &json!({ "job": job }))?;
    assert_eq!(v["state"], "running", "keep_background keeps the job running after the main process exits: {v}");
    let v = signal(&h, &job, "KILL")?;
    assert_eq!(v["delivered"], true, "{v}");
    // The job reaches a final state within 5 s; the main process already
    // exited with its own status, which the exit record preserves.
    let deadline = Instant::now() + Duration::from_secs(5);
    let v = loop {
        let v = h.call("job.get", &json!({ "job": job }))?;
        let state = v["state"].as_str().unwrap_or_default();
        if state != "running" {
            break v;
        }
        if Instant::now() >= deadline {
            return Err(format!("{job} did not reach a final state within 5 s: {v}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(exit_of(&h, &job).is_some(), "the job must have an exit record: {v}");
    assert!(v["state"] == "exited" || v["state"] == "killed", "{v}");
    wait_confirmed_zero(&h, &job, Duration::from_secs(5))?;
    Ok(())
}

/// spec §12.3 "Identity": "a missing piece of the proof required in the
/// case at hand makes the result `Refused`"; "Signals and timeouts":
/// `delivered` is true only when a verified job was terminated. A tampered
/// `shim_start` and a missing `child_start` are `Refused` (never `Gone`) and
/// the job keeps running; the restored record delivers `KILL`.
#[test]
fn tampered_records_refused() -> R {
    let h = start()?;
    let job = start_job(&h)?;
    let path = job_dir(&h, &job).join(PID_FILE);
    let original = fs::read(&path)?;
    let pid: PidInfo = serde_json::from_slice(&original)?;
    let original_value: Value = serde_json::from_slice(&original)?;

    // A live shim whose recorded shim_start differs: Refused, never Gone.
    let mut bad_start = original_value.clone();
    bad_start["shim_start"] = json!(pid.shim_start.wrapping_add(1));
    fs::write(&path, serde_json::to_vec(&bad_start)?)?;
    let tampered: PidInfo = serde_json::from_slice(&fs::read(&path)?)?;
    assert!(
        matches!(job::open_verified(&tampered), Err(Verify::Refused(_))),
        "tampered shim_start must be Refused, not Gone"
    );
    let v = signal(&h, &job, "KILL")?;
    assert_eq!(v["delivered"], false, "{v}");
    // The job is still running: no exit record and the child process is alive.
    // (The daemon derives job state from the record, so the tampered
    // shim_start reads as `lost`; the process itself is untouched.)
    assert!(exit_of(&h, &job).is_none(), "a refused KILL must not terminate the job");
    assert_eq!(os::process_start(pid.child_pid), pid.child_start, "the job's child must still be running");

    // Restore shim_start and drop child_start: still Refused.
    let mut no_child_start = original_value.clone();
    no_child_start.as_object_mut().ok_or("pid.json object")?.remove("child_start");
    fs::write(&path, serde_json::to_vec(&no_child_start)?)?;
    let incomplete: PidInfo = serde_json::from_slice(&fs::read(&path)?)?;
    assert!(incomplete.child_start.is_none());
    assert!(
        matches!(job::open_verified(&incomplete), Err(Verify::Refused(_))),
        "missing child_start must be Refused, not Gone"
    );
    let v = signal(&h, &job, "KILL")?;
    assert_eq!(v["delivered"], false, "{v}");
    let v = h.call("job.get", &json!({ "job": job }))?;
    assert_eq!(v["state"], "running", "{v}");
    assert!(exit_of(&h, &job).is_none(), "{v}");
    assert_eq!(os::process_start(pid.child_pid), pid.child_start, "{v}");

    // Restore the original record: KILL succeeds.
    fs::write(&path, &original)?;
    let v = signal(&h, &job, "KILL")?;
    assert_eq!(v["delivered"], true, "{v}");
    assert_eq!(h.ych(&["wait", "t", &job], None)?.status.code(), Some(137));
    let exit = wait_exit(&h, &job, Duration::from_secs(5))?;
    assert_eq!(exit.signal.as_deref(), Some("KILL"), "{exit:?}");
    Ok(())
}

/// spec §12.3 "Lockdown": "An authorized `ych panic` writes the lock first
/// ... it polls `ActiveProcesses` on the same verified handle to zero within
/// a fixed bound (10 s) before counting the job as stopped"; "A job whose
/// Job Object no longer exists counts as stopped"; "When `ych panic` ...
/// cannot terminate a job (not verified, or access refused), it records the
/// job as refused, names each such job and exits with status 1; the lock
/// stays in place"; "a missing or unreadable `pid.json` is `Refused` (panic
/// does not skip such a job)."
#[test]
fn panic_kills_and_reports() -> R {
    let h = start()?;
    let env = service_env(&h)?;
    let j1 = start_job(&h)?;
    let j2 = start_job(&h)?;
    let out = local(&h, "panic", &env)?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    for job in [&j1, &j2] {
        let exit = wait_exit(&h, job, Duration::from_secs(5))?;
        assert_eq!(exit.signal.as_deref(), Some("KILL"), "{job}: {exit:?}");
        wait_confirmed_zero(&h, job, Duration::from_secs(5))?;
    }
    assert!(h.state_dir().join("lockdown").is_file(), "panic keeps the lock");
    local_ok(&h, "unlock", &env)?;
    for job in [&j1, &j2] {
        let v = h.call("job.get", &json!({ "job": job }))?;
        assert_eq!(v["state"], "killed", "{job}: {v}");
        assert_eq!(v["exit"]["signal"], "KILL", "{job}: {v}");
    }

    // A forged denied-access job (j99) is refused: nonzero exit, listed,
    // lock kept.
    local_ok(&h, "unlock", &env)?;
    let denied = forge_denied_job(&h, "j99")?;
    let out = local(&h, "panic", &env)?;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let err = stderr_of(&out);
    assert_eq!(
        err.trim_end(),
        "ych panic: could not stop j99 (not verified or access denied); the host stays locked",
        "{err}"
    );
    assert!(h.state_dir().join("lockdown").is_file(), "the lock stays after refused jobs");

    // Two more forged jobs: one without pid.json, one with an unreadable
    // pid.json. Both are listed, nonzero exit, lock kept.
    local_ok(&h, "unlock", &env)?;
    fs::create_dir_all(job_dir(&h, "j98"))?;
    let corrupt = job_dir(&h, "j97");
    fs::create_dir_all(&corrupt)?;
    fs::write(corrupt.join(PID_FILE), b"not json")?;
    let out = local(&h, "panic", &env)?;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let err = stderr_of(&out);
    assert_eq!(
        err.trim_end(),
        "ych panic: could not stop j97, j98, j99 (not verified or access denied); the host stays locked",
        "{err}"
    );
    assert!(!err.contains("delivered but not stopped"), "{err}");
    assert!(h.state_dir().join("lockdown").is_file(), "the lock stays after refused jobs");
    drop(denied);
    Ok(())
}

/// spec §12.3 "Lockdown": "When `ych panic` (§17.4) cannot terminate a job
/// (not verified, or access refused), it records the job as refused, names
/// each such job and exits with status 1; the lock stays in place." A
/// running job's `pid.json` with a mismatched `shim_start` is refused and
/// the job is not terminated.
#[test]
fn panic_identity_mismatch_refused() -> R {
    let h = start()?;
    let env = service_env(&h)?;
    let job = start_job(&h)?;
    let path = job_dir(&h, &job).join(PID_FILE);
    let original = fs::read(&path)?;
    let pid: PidInfo = serde_json::from_slice(&original)?;
    let mut value: Value = serde_json::from_slice(&original)?;
    value["shim_start"] = json!(pid.shim_start.wrapping_add(1));
    fs::write(&path, serde_json::to_vec(&value)?)?;

    let out = local(&h, "panic", &env)?;
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let err = stderr_of(&out);
    assert!(err.contains(&format!("could not stop {job}")), "{err}");
    assert!(err.contains("the host stays locked"), "{err}");
    assert!(h.state_dir().join("lockdown").is_file(), "the lock stays");

    // The job was not terminated: no exit record, the child is still running.
    assert!(exit_of(&h, &job).is_none(), "a refused job must not be terminated");
    let tampered: PidInfo = serde_json::from_slice(&fs::read(&path)?)?;
    assert!(
        matches!(job::open_verified(&tampered), Err(Verify::Refused(_))),
        "the tampered record must still be Refused"
    );
    assert_eq!(os::process_start(pid.child_pid), pid.child_start, "the job's child must still be running");

    // Restore the record and clean the job up.
    fs::write(&path, &original)?;
    local_ok(&h, "unlock", &env)?;
    let v = signal(&h, &job, "KILL")?;
    assert_eq!(v["delivered"], true, "{v}");
    assert_eq!(h.ych(&["wait", "t", &job], None)?.status.code(), Some(137));
    Ok(())
}

/// spec §12.3 "Lockdown": "Enumeration or query errors always fail the
/// command and are never treated as zero active processes". The debug hook
/// `YCH_TEST_PANIC_FAIL=jobs_read` makes the enumeration of `jobs/` fail:
/// `ych panic` exits non-zero and the lock it wrote first stays.
#[test]
fn panic_jobs_enumeration_failure_nonzero() -> R {
    let h = start()?;
    let env = with_env(&service_env(&h)?, &[("YCH_TEST_PANIC_FAIL", "jobs_read")]);
    let out = local(&h, "panic", &env)?;
    assert_ne!(out.status.code(), Some(0), "an enumeration error must not exit 0: {}", stderr_of(&out));
    assert!(!out.status.success(), "enumeration failure must fail: {}", stderr_of(&out));
    assert!(h.state_dir().join("lockdown").is_file(), "the authorized panic wrote the lock first");
    Ok(())
}

/// spec §12.3 "Lockdown": "if the wait times out the outcome is reported as
/// 'delivered but not stopped', an independent failure not listed among
/// refused jobs, and the command exits non-zero"; "Panic never exits 0 while
/// a job is still running: 0 requires that active processes of the job are
/// confirmed zero". The debug hook `YCH_TEST_SIGNAL_NOT_STOPPED` makes the
/// delivery count as successful without terminating the job: the real job
/// still has `ActiveProcesses > 0` and the confirmation times out.
#[test]
fn panic_delivered_not_stopped_nonzero() -> R {
    let h = start()?;
    let env = with_env(&service_env(&h)?, &[("YCH_TEST_SIGNAL_NOT_STOPPED", "1")]);
    let job = start_job(&h)?;
    let started = Instant::now();
    let out = local(&h, "panic", &env)?;
    let elapsed = started.elapsed();
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let err = stderr_of(&out);
    assert!(err.contains(&format!("delivered but not stopped: {job}")), "{err}");
    assert!(!err.contains("could not stop"), "delivered but not stopped is not refused: {err}");
    assert!(elapsed >= Duration::from_secs(10), "confirmation must wait for the 10 s bound: {elapsed:?}");
    assert!(h.state_dir().join("lockdown").is_file(), "the lock stays");

    // The job really is still running: no exit record and ActiveProcesses > 0.
    assert!(exit_of(&h, &job).is_none(), "the hooked delivery did not terminate the job");
    let pid = read_pid(&h, &job)?;
    let handle = job::open_verified(&pid).map_err(|e| format!("job must still verify: {e:?}"))?;
    assert!(job::active_processes(&handle)? > 0, "ActiveProcesses must really still be > 0");
    drop(handle);

    // Clean up: the job is still running, so stop it through the daemon.
    local_ok(&h, "unlock", &env)?;
    let v = signal(&h, &job, "KILL")?;
    assert_eq!(v["delivered"], true, "{v}");
    assert_eq!(h.ych(&["wait", "t", &job], None)?.status.code(), Some(137));
    Ok(())
}

/// spec §12.3 "Lockdown": "rerunning `ych panic` while the same job still
/// has `ActiveProcesses > 0` delivers again and polls to zero, returning 0
/// once it reaches zero." After a hooked panic left the job running, the
/// rerun without the hook delivers `TerminateJobObject(KILL_CODE)` again and
/// confirms `ActiveProcesses == 0`.
#[test]
fn panic_rerun_after_not_stopped_succeeds() -> R {
    let h = start()?;
    let base_env = service_env(&h)?;
    let hook_env = with_env(&base_env, &[("YCH_TEST_SIGNAL_NOT_STOPPED", "1")]);
    let job = start_job(&h)?;
    let out = local(&h, "panic", &hook_env)?;
    assert_eq!(out.status.code(), Some(1), "first panic with hook: {}", stderr_of(&out));
    assert!(stderr_of(&out).contains("delivered but not stopped"), "{}", stderr_of(&out));
    assert!(exit_of(&h, &job).is_none(), "the hooked delivery did not terminate the job");
    let pid = read_pid(&h, &job)?;
    let handle = job::open_verified(&pid).map_err(|e| format!("job must still verify: {e:?}"))?;
    assert!(job::active_processes(&handle)? > 0, "the job must still be running before the rerun");
    drop(handle);

    // Rerun without the hook: the same job is delivered again and confirmed zero.
    let out = local(&h, "panic", &base_env)?;
    assert_eq!(out.status.code(), Some(0), "rerun must succeed: {}", stderr_of(&out));
    assert_eq!(stderr_of(&out).trim(), "", "a confirmed rerun prints nothing: {}", stderr_of(&out));
    let exit = wait_exit(&h, &job, Duration::from_secs(5))?;
    assert_eq!(exit.signal.as_deref(), Some("KILL"), "{exit:?}");
    wait_confirmed_zero(&h, &job, Duration::from_secs(5))?;
    local_ok(&h, "unlock", &base_env)?;
    let v = h.call("job.get", &json!({ "job": job }))?;
    assert_eq!(v["state"], "killed", "{v}");
    Ok(())
}

/// spec §12.3 "Lockdown": "Panic never exits 0 while a job is still running
/// ... An unresolved refused job keeps the exit status non-zero; otherwise
/// the command returns 0 once the remaining jobs are confirmed zero." A real
/// running job and a forged refused job: panic exits 1, kills and confirms
/// the real job, lists the refused one; the unresolved refused job keeps
/// reruns non-zero; once it is removed, the remaining jobs are zero and a
/// rerun (also with a new running job, which it delivers to and confirms)
/// returns 0.
#[test]
fn panic_reports_while_job_still_running() -> R {
    let h = start()?;
    let env = service_env(&h)?;
    let real = start_job(&h)?;
    let denied = forge_denied_job(&h, "j99")?;
    let out = local(&h, "panic", &env)?;
    assert_eq!(out.status.code(), Some(1), "a refused job must fail panic: {}", stderr_of(&out));
    let err = stderr_of(&out);
    assert!(err.contains("could not stop j99"), "{err}");
    assert!(err.contains("the host stays locked"), "{err}");
    // The real job was terminated and confirmed zero.
    let exit = wait_exit(&h, &real, Duration::from_secs(5))?;
    assert_eq!(exit.signal.as_deref(), Some("KILL"), "{exit:?}");
    wait_confirmed_zero(&h, &real, Duration::from_secs(5))?;
    assert!(h.state_dir().join("lockdown").is_file(), "the lock stays");

    // Rerun with the refused job still unresolved: still non-zero.
    let out = local(&h, "panic", &env)?;
    assert_eq!(out.status.code(), Some(1), "an unresolved refused job keeps panic non-zero: {}", stderr_of(&out));
    assert!(stderr_of(&out).contains("j99"), "{}", stderr_of(&out));

    // Remove the refused job: the remaining (finished) jobs are zero, so a
    // rerun returns 0.
    fs::remove_dir_all(job_dir(&h, "j99"))?;
    drop(denied);
    local_ok(&h, "unlock", &env)?;
    let out = local(&h, "panic", &env)?;
    assert_eq!(out.status.code(), Some(0), "no refused jobs left: {}", stderr_of(&out));
    assert_eq!(stderr_of(&out).trim(), "", "a clean panic prints nothing: {}", stderr_of(&out));

    // With a new running job the rerun delivers, confirms zero and returns 0.
    local_ok(&h, "unlock", &env)?;
    let next = start_job(&h)?;
    let out = local(&h, "panic", &env)?;
    assert_eq!(out.status.code(), Some(0), "with a running job: {}", stderr_of(&out));
    let exit = wait_exit(&h, &next, Duration::from_secs(5))?;
    assert_eq!(exit.signal.as_deref(), Some("KILL"), "{exit:?}");
    wait_confirmed_zero(&h, &next, Duration::from_secs(5))?;
    local_ok(&h, "unlock", &env)?;
    let v = h.call("job.get", &json!({ "job": next }))?;
    assert_eq!(v["state"], "killed", "{v}");
    Ok(())
}

/// spec §12.3 "Accounts": "reads the service's actual config from the
/// `--daemon-config` argument in that service's ImagePath ... and compares
/// that state path with the one recorded in `service.json` ... a missing,
/// malformed or inconsistent `service.json`, a SID mismatch or a state-path
/// mismatch ... is refused (`Refused`) and leaves the lock file unchanged";
/// "Lockdown": "a mismatch or missing or inconsistent identity data is
/// refused (`Refused`) before any write and the lock file is unchanged."
/// The service config is parsed by the daemon's full rules, not just its
/// `state_dir` line: a malformed table header after a correct `state_dir`,
/// an unknown field, a missing file and a copy of the harness config in
/// another directory (relative `state_dir` resolving elsewhere) are all
/// refused with exit 1, the fixed refused line, no lock file and an
/// unchanged journal; a complete valid config with an absolute `state_dir`
/// passes and writes the lock.
#[test]
fn lockdown_refuses_bad_service_config() -> R {
    let h = start()?;
    let host = h.host_dir();
    let state = normalize_path(&h.state_dir())?;
    let head =
        "name = \"t\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\nauthorized_clients = \"authorized_clients\"\n";

    // Correct state_dir followed by a malformed table header.
    let bad_header = host.join("bad-header.toml");
    fs::write(&bad_header, format!("{head}state_dir = \"state\"\n[listen\naddr = \"127.0.0.1:1\"\n"))?;
    assert_lockdown_refused(&h, &bad_header)?;

    // Correct state_dir with an unknown top-level field.
    let unknown = host.join("unknown-field.toml");
    fs::write(
        &unknown,
        format!("{head}state_dir = \"state\"\nunknown_field = true\n[[listen]]\naddr = \"127.0.0.1:1\"\n"),
    )?;
    assert_lockdown_refused(&h, &unknown)?;

    // Service config file does not exist.
    assert_lockdown_refused(&h, &host.join("missing-service.toml"))?;

    // A copy of the harness config in another directory: its relative
    // state_dir resolves against that directory, not the recorded state.
    let copy_dir = h.dir.path().join("copy");
    fs::create_dir_all(&copy_dir)?;
    let copied = copy_dir.join("daemon.toml");
    fs::copy(h.daemon_toml(), &copied)?;
    assert_lockdown_refused(&h, &copied)?;

    // A complete valid config with an absolute state_dir passes.
    let valid_abs = host.join("valid-abs.toml");
    fs::write(
        &valid_abs,
        format!("{head}state_dir = {}\n[[listen]]\naddr = \"127.0.0.1:1\"\n", toml_string(&state.to_string_lossy())),
    )?;
    let env = service_env_for_config(&h, &valid_abs)?;
    let out = local(&h, "lockdown", &env)?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    assert!(h.state_dir().join("lockdown").is_file(), "an authorized lockdown writes the lock file");
    Ok(())
}
