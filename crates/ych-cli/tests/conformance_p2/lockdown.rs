#[allow(unused_imports)]
use super::p2_harness::*;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Windows identity fixture for host-local `ych lockdown`/`unlock`/`panic`
/// (PR #83 ruling): write the test-only `<state>\service.json` (`sid` =
/// current token SID, `state_dir` = resolved absolute state path) and return
/// `YCH_TEST_SERVICE_CONFIG=<account name>|<ImagePath>` whose
/// `--daemon-config` names the harness's `daemon.toml`. Other platforms keep
/// the existing command line and write nothing.
#[cfg(windows)]
fn service_env(h: &Harness) -> Res<Vec<(String, String)>> {
    use ych_platform::windows::account::{account_name_for_sid, daemon_config_arg, normalize_path};
    use ych_platform::windows::security::current_user_sid;

    let sid = current_user_sid()?;
    let start_name = account_name_for_sid(&sid)?;
    let state = normalize_path(&h.state_dir())?;
    let record = serde_json::json!({ "sid": sid, "state_dir": state.to_string_lossy() });
    std::fs::write(state.join("service.json"), serde_json::to_vec(&record)?)?;
    let binary_path =
        format!("\"C:\\Program Files\\ych\\ych.exe\" daemon --service {}", daemon_config_arg(&h.daemon_toml()));
    Ok(vec![("YCH_TEST_SERVICE_CONFIG".to_owned(), format!("{start_name}|{binary_path}"))])
}

#[cfg(not(windows))]
fn service_env(_h: &Harness) -> Res<Vec<(String, String)>> {
    Ok(Vec::new())
}

fn local_ok(h: &Harness, cmd: &str) -> R {
    let out = Command::new(YCH)
        .arg(cmd)
        .arg("--daemon-config")
        .arg(h.daemon_toml())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .envs(service_env(h)?)
        .output()?;
    assert!(
        out.status.success(),
        "ych {cmd} failed ({:?}): stdout {} stderr {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn lock_file(h: &Harness) -> std::path::PathBuf {
    h.state_dir().join("lockdown")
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

fn job_dir(h: &Harness, job: &str) -> std::path::PathBuf {
    h.state_dir().join("jobs").join(job)
}

fn wait_pid_file(h: &Harness, job: &str) -> Res<ych_platform::PidInfo> {
    let path = job_dir(h, job).join(ych_platform::PID_FILE);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(info) = ych_platform::read_json::<ych_platform::PidInfo>(&path) {
            return Ok(info);
        }
        if Instant::now() > deadline {
            return Err(format!("{job}: pid.json not written").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// B6: after `ych lockdown`, exec/fs/job ops get 423 locked; whoami and hello
/// still 200 with `locked: true`; no op unlocks remotely.
#[cfg_attr(windows, ignore = "unix-only: uses POSIX true for exec")]
#[test]
fn lockdown_423_except_whoami_hello() -> R {
    // Spec §17.4: `ych lockdown` writes `<state_dir>/lockdown` ({t, by, panic}).
    let h = Harness::start()?;
    assert_eq!(h.call("hello", &serde_json::json!({}))?["locked"], false);
    assert_eq!(h.call("exec", &serde_json::json!({"argv": ["true"], "wait_ms": 5000}))?["state"], "exited");

    local_ok(&h, "lockdown")?;
    let lock = lock_file(&h);
    let info: serde_json::Value = serde_json::from_slice(&std::fs::read(&lock)?)?;
    let mut keys: Vec<_> = info.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default();
    keys.sort();
    assert_eq!(keys.iter().map(String::as_str).collect::<Vec<_>>(), ["by", "panic", "t"], "{info}");
    assert!(info["t"].as_u64().is_some_and(|t| t > 0), "{info}");
    assert_eq!(info["by"], "local", "{info}");
    assert_eq!(info["panic"], false, "{info}");

    // Spec §17.4 + §8: whoami and hello still answer 200; hello.locked is true.
    let who = h.call("whoami", &serde_json::json!({}))?;
    assert!(err_code(&who).is_none(), "{who}");
    assert_eq!(who["host"], "t", "{who}");
    let hello = h.call("hello", &serde_json::json!({}))?;
    assert!(err_code(&hello).is_none(), "{hello}");
    assert_eq!(hello["locked"], true, "{hello}");

    // Spec §17.4: every other request gets `423 locked`; §5.5 maps it.
    assert_eq!(ych_proto::ErrorCode::Locked.http_status(), 423);
    let work = h.work("x");
    for (op, args) in [
        ("exec", serde_json::json!({"argv": ["true"], "wait_ms": 1000})),
        ("job.list", serde_json::json!({})),
        ("job.output", serde_json::json!({"job": "j1"})),
        ("session.list", serde_json::json!({})),
        ("fs.stat", serde_json::json!({"path": work.to_string_lossy()})),
        ("put.chunk", serde_json::json!({})),
    ] {
        let v = h.call(op, &args)?;
        assert_eq!(err_code(&v), Some("locked"), "{op}: {v}");
        assert_eq!(v["error"]["retry"], false, "{op}: {v}");
    }

    // Spec §17.4: no remote op changes the lock.
    for spec in ych_proto::ops::OP_SPECS {
        assert!(!["lockdown", "unlock", "panic"].contains(&spec.name), "remote op {}", spec.name);
    }
    for op in ["unlock", "lockdown", "panic"] {
        let v = h.call(op, &serde_json::json!({}))?;
        assert_eq!(err_code(&v), Some("locked"), "{op}: {v}");
        assert!(lock.exists(), "remote op {op} must not change the lock");
    }

    // Spec §17.4: host-local `ych unlock` removes the file and ops work again.
    local_ok(&h, "unlock")?;
    assert!(!lock.exists());
    assert_eq!(h.call("hello", &serde_json::json!({}))?["locked"], false);
    assert_eq!(h.call("exec", &serde_json::json!({"argv": ["true"], "wait_ms": 5000}))?["state"], "exited");
    Ok(())
}

/// The lock survives a daemon restart; `ych unlock` (host-local) clears it.
#[cfg_attr(windows, ignore = "unix-only: uses POSIX true for exec")]
#[test]
fn lockdown_survives_restart() -> R {
    let mut h = Harness::start()?;
    local_ok(&h, "lockdown")?;
    assert!(lock_file(&h).is_file());
    assert_eq!(h.call("hello", &serde_json::json!({}))?["locked"], true);
    assert_eq!(err_code(&h.call("exec", &serde_json::json!({"argv": ["true"], "wait_ms": 1000}))?), Some("locked"));

    // Spec §17.4: the lock is a file in state_dir, so it survives restarts.
    h.restart_daemon()?;
    assert!(lock_file(&h).is_file(), "lock file must survive restart");
    assert_eq!(h.call("hello", &serde_json::json!({}))?["locked"], true, "still locked after restart");
    assert_eq!(err_code(&h.call("job.list", &serde_json::json!({}))?), Some("locked"));
    assert_eq!(err_code(&h.call("exec", &serde_json::json!({"argv": ["true"], "wait_ms": 1000}))?), Some("locked"));

    // Spec §17.4: `ych unlock` removes the file, also across a restart.
    local_ok(&h, "unlock")?;
    assert!(!lock_file(&h).exists());
    h.restart_daemon()?;
    assert_eq!(h.call("hello", &serde_json::json!({}))?["locked"], false);
    assert_eq!(h.call("exec", &serde_json::json!({"argv": ["true"], "wait_ms": 5000}))?["state"], "exited");
    Ok(())
}

/// `ych panic` locks and kills every running job's process group.
#[cfg_attr(windows, ignore = "unix-only: runs sleep and POSIX sh background jobs")]
#[test]
fn panic_kills_jobs() -> R {
    let h = Harness::start()?;
    // Two non-final jobs; the second has extra members in its process group.
    let one = h.call("exec", &serde_json::json!({"argv": ["sleep", "60"], "wait_ms": 0}))?;
    let two = h.call("exec", &serde_json::json!({"sh": "sleep 60 & sleep 60 & wait", "wait_ms": 0}))?;
    let one_id = one["job"].as_str().ok_or("job id")?.to_owned();
    let two_id = two["job"].as_str().ok_or("job id")?.to_owned();
    let one_pid = wait_pid_file(&h, &one_id)?;
    let two_pid = wait_pid_file(&h, &two_id)?;

    // Spec §17.4: panic locks first, then sends KILL to every non-final
    // job's process group, and repeats once after 1 s.
    local_ok(&h, "panic")?;
    let lock = lock_file(&h);
    let info: serde_json::Value = serde_json::from_slice(&std::fs::read(&lock)?)?;
    assert_eq!(info["panic"], true, "{info}");
    assert_eq!(info["by"], "local", "{info}");
    assert!(info["t"].as_u64().is_some_and(|t| t > 0), "{info}");
    assert_eq!(err_code(&h.call("exec", &serde_json::json!({"argv": ["true"], "wait_ms": 1000}))?), Some("locked"));

    for (job, pid) in [(&one_id, &one_pid), (&two_id, &two_pid)] {
        let exit_path = job_dir(&h, job).join(ych_platform::EXIT_FILE);
        let deadline = Instant::now() + Duration::from_secs(10);
        let exit = loop {
            if let Some(exit) = ych_platform::read_json::<ych_platform::ExitInfo>(&exit_path) {
                break exit;
            }
            if Instant::now() > deadline {
                return Err(format!("{job} still non-final after panic").into());
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(exit.signal.as_deref(), Some("KILL"), "{job}: {exit:?}");
        assert!(!exit.timed_out, "{job}: panic is not a timeout: {exit:?}");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if Instant::now() > deadline {
                return Err(format!("{job}: process group {} still alive", pid.pgid).into());
            }
            let leader_gone = ych_platform::proc::leader_start(pid.pgid).is_none();
            let group_gone = ych_platform::proc::group_alive(pid.pgid, deadline) == Some(false);
            if leader_gone && group_gone {
                // A scan past the deadline has no result (None); do not read it as gone.
                if Instant::now() > deadline {
                    return Err(format!("{job}: process group {} still alive", pid.pgid).into());
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Ok(())
}

/// Spec §5.10 order on a locked host: bad credentials + wrong expected
/// host → 401; good credentials + wrong host → 409 host_mismatch; good
/// credentials + right host → 423 (§5.9, §5.10, §17.4).
#[test]
fn check_order_priority() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let auth = bearer_auth(&h, "locked-order")?;
    let host_id = h.call("whoami", &serde_json::json!({}))?["host_id"].as_str().ok_or("missing host_id")?.to_owned();
    let wrong_id = if host_id == "0".repeat(32) { "1".repeat(32) } else { "0".repeat(32) };
    local_ok(&h, "lockdown")?;
    assert!(lock_file(&h).is_file(), "host must be locked");

    let body = b"{}";
    // §5.10: "Authenticate (401), expected host (409), lockdown (423, §17.4)".
    // Bad credentials plus a wrong expected host must answer 401.
    let bad_auth = format!("Bearer ych_{}", "a".repeat(52));
    let unauth = http_plain(
        bp,
        "POST",
        "/v1/job.list",
        &[
            ("Authorization", &bad_auth),
            ("Content-Type", "application/json"),
            (ych_proto::headers::EXPECTED_HOST, &wrong_id),
        ],
        body,
    )?;
    assert_eq!(unauth.status, 401, "{}", String::from_utf8_lossy(&unauth.body));
    let unauth_json = unauth.json()?;
    assert_eq!(err_code(&unauth_json), Some("unauthorized"), "{unauth_json}");

    // §5.9, §5.10: good credentials plus a wrong Ych-Expected-Host must
    // answer 409 host_mismatch with detail {host, host_id}, before lockdown.
    let mismatch = http_plain(
        bp,
        "POST",
        "/v1/job.list",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            (ych_proto::headers::EXPECTED_HOST, &wrong_id),
        ],
        body,
    )?;
    assert_eq!(mismatch.status, 409, "{}", String::from_utf8_lossy(&mismatch.body));
    let mismatch_json = mismatch.json()?;
    assert_eq!(err_code(&mismatch_json), Some("host_mismatch"), "{mismatch_json}");
    assert_eq!(mismatch_json["error"]["detail"]["host"], "t", "{mismatch_json}");
    assert_eq!(mismatch_json["error"]["detail"]["host_id"], host_id.as_str(), "{mismatch_json}");

    // §17.4: good credentials and the right expected host reach lockdown,
    // which answers 423 locked for every request except whoami and hello.
    let locked = http_plain(
        bp,
        "POST",
        "/v1/job.list",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            (ych_proto::headers::EXPECTED_HOST, &host_id),
        ],
        body,
    )?;
    assert_eq!(locked.status, 423, "{}", String::from_utf8_lossy(&locked.body));
    let locked_json = locked.json()?;
    assert_eq!(err_code(&locked_json), Some("locked"), "{locked_json}");
    assert!(lock_file(&h).is_file(), "rejected requests must not change the lock");
    Ok(())
}

/// P2-19 round 2: lockdown/panic/unlock take their own `--daemon-config`,
/// independent of the client `YCH_CONFIG`; an explicit `--config` is an error
/// and must not silently touch another host.
#[test]
fn lockdown_uses_daemon_config_and_rejects_config() -> R {
    let h = Harness::start()?;
    let daemon_arg = h.daemon_toml().to_string_lossy().into_owned();
    let lock = lock_file(&h);

    // YCH_CONFIG points at the client config; --daemon-config must lock this host.
    let locked = Command::new(YCH)
        .env("YCH_CONFIG", h.client_config())
        .args(["lockdown", "--daemon-config", &daemon_arg])
        .stdin(Stdio::null())
        .envs(service_env(&h)?)
        .output()?;
    assert!(
        locked.status.success(),
        "lockdown --daemon-config with YCH_CONFIG set failed: {}",
        String::from_utf8_lossy(&locked.stderr)
    );
    assert!(lock.is_file(), "lockdown --daemon-config must write the lock file");
    assert_eq!(h.call("hello", &serde_json::json!({}))?["locked"], true);

    // The old spelling must fail loudly and leave the host locked.
    let unlock = Command::new(YCH)
        .env("YCH_CONFIG", h.client_config())
        .args(["unlock", "--config", &daemon_arg])
        .stdin(Stdio::null())
        .envs(service_env(&h)?)
        .output()?;
    assert!(!unlock.status.success(), "unlock --config must fail");
    let stderr = String::from_utf8_lossy(&unlock.stderr);
    assert!(
        stderr.contains("ych unlock uses --daemon-config; --config is the client config"),
        "unexpected unlock --config error: {stderr}"
    );
    assert!(lock.is_file(), "unlock --config must not remove the lock");
    assert_eq!(h.call("hello", &serde_json::json!({}))?["locked"], true);
    Ok(())
}
