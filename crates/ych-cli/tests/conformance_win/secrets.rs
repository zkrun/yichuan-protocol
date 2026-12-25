//! W-05: Private state dir and Windows secret store (spec §12.3 "Private
//! files and secrets", §14, §15.6).
//!
//! Each test names the sentence of the spec it checks.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ych_client::{CallError, Client, ClientConfig};
use ych_platform::windows::acl::{is_private, is_private_root};
use ych_platform::{EXIT_FILE, ExitInfo, PID_FILE, SPEC_FILE, ShimSpec, ShimStdin};

use super::harness::{Harness, R, Res, YCH, err_code, keygen};

fn work_view() -> Value {
    json!({"mode": "all", "budget": 200_000})
}

fn write_secret(h: &Harness, name: &str, value: &str) -> Res<PathBuf> {
    let dir = h.state_dir().join("secrets");
    fs::create_dir_all(&dir)?;
    let path = dir.join(name);
    let _ = fs::remove_file(&path);
    fs::write(&path, value.as_bytes())?;
    Ok(path)
}

fn client_for(h: &Harness) -> Res<Client> {
    let cfg = ClientConfig::load(&h.client_config())?;
    Ok(Client::new(&cfg, "t", tokio::time::Instant::now() + Duration::from_secs(30))?)
}

fn icacls(path: &Path, args: &[&str]) -> Res<std::process::Output> {
    Ok(Command::new("icacls").arg(path).args(args).output()?)
}

fn grant_users_read(path: &Path) -> R {
    let out = icacls(path, &["/grant", "*S-1-5-32-545:R"])?;
    assert!(out.status.success(), "icacls /grant failed: {}", String::from_utf8_lossy(&out.stderr));
    Ok(())
}

fn remove_users_grant(path: &Path) -> R {
    let out = icacls(path, &["/remove:g", "*S-1-5-32-545"])?;
    assert!(out.status.success(), "icacls /remove:g failed: {}", String::from_utf8_lossy(&out.stderr));
    Ok(())
}

fn acl_text(path: &Path) -> Res<String> {
    let out = icacls(path, &[])?;
    assert!(out.status.success(), "icacls failed: {}", String::from_utf8_lossy(&out.stderr));
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn free_port() -> Res<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

struct Fixture {
    dir: tempfile::TempDir,
    state: PathBuf,
    config: PathBuf,
}

fn daemon_fixture() -> Res<Fixture> {
    let dir = tempfile::tempdir()?;
    let host = dir.path().join("host");
    let client = dir.path().join("client");
    fs::create_dir_all(&host)?;
    fs::create_dir_all(&client)?;
    fs::create_dir_all(dir.path().join("work"))?;
    let _ = keygen(&host, "host")?;
    let client_fp = keygen(&client, "client")?;
    fs::write(host.join("authorized_clients"), format!("{client_fp} name=test role=admin\n"))?;
    let port = free_port()?;
    let config = host.join("daemon.toml");
    fs::write(
        &config,
        format!(
            "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
             authorized_clients = \"authorized_clients\"\n[[listen]]\naddr = \"127.0.0.1:{port}\"\n"
        ),
    )?;
    let state = host.join("state");
    Ok(Fixture { dir, state, config })
}

/// Run the daemon and wait for it to exit; used for startup failure cases.
fn spawn_daemon_to_exit(fx: &Fixture, timeout: Duration) -> Res<(ExitStatus, String)> {
    let out_path = fx.dir.path().join("daemon.stdout");
    let err_path = fx.dir.path().join("daemon.stderr");
    let stdout = fs::File::create(&out_path)?;
    let stderr = fs::File::create(&err_path)?;
    let mut child =
        Command::new(YCH).arg("daemon").arg(&fx.config).stdin(Stdio::null()).stdout(stdout).stderr(stderr).spawn()?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("daemon did not exit within {timeout:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let text = fs::read_to_string(&err_path)?;
    let _ = fs::remove_file(out_path);
    let _ = fs::remove_file(err_path);
    Ok((status, text))
}

/// W-07c, spec §6.6: `token new --out` creates a private file even where the
/// directory lets Users read new files, and never overwrites an existing one.
#[test]
fn token_out_file_is_private() -> R {
    let fx = daemon_fixture()?;
    let dir = fx.dir.path().join("shared");
    fs::create_dir_all(&dir)?;
    let grant = icacls(&dir, &["/grant", "*S-1-5-32-545:(OI)(CI)R"])?;
    assert!(grant.status.success(), "icacls /grant failed: {}", String::from_utf8_lossy(&grant.stderr));
    let plain = dir.join("plain");
    fs::write(&plain, "x")?;
    assert!(!is_private(&plain)?, "a normal file here must inherit the Users ACE, or this test proves nothing");

    let out_file = dir.join("t.token");
    let token_new = |name: &str| {
        Command::new(YCH)
            .args(["token", "new", name, "--daemon-config"])
            .arg(&fx.config)
            .arg("--out")
            .arg(&out_file)
            .stdin(Stdio::null())
            .output()
    };
    let first = token_new("first")?;
    assert!(first.status.success(), "token new failed: {}", String::from_utf8_lossy(&first.stderr));
    let token = fs::read_to_string(&out_file)?;
    assert!(!token.trim().is_empty(), "the token file must hold the token");
    // `is_private_root` also requires the protected bit: nothing is inherited.
    assert!(is_private_root(&out_file)?, "token file must be private:\n{}", acl_text(&out_file)?);

    let second = token_new("second")?;
    assert!(!second.status.success(), "an existing file must be refused");
    assert_eq!(fs::read_to_string(&out_file)?, token, "the existing file must stay unchanged");
    let tokens = fs::read_to_string(fx.config.with_file_name("tokens"))?;
    assert!(tokens.contains("name=first") && !tokens.contains("name=second"), "unexpected tokens file: {tokens}");
    Ok(())
}

/// An existing state root with an extra Users allow ACE makes daemon startup
/// fail, lists the extra SID, creates/modifies nothing under the root
/// (including `host_id`, `jobs/`, `secrets/` and logs) and leaves the ACL
/// unchanged. With `with_host_id`, an existing `host_id` keeps its bytes.
fn assert_existing_root_refused(with_host_id: bool) -> R {
    let fx = daemon_fixture()?;
    fs::create_dir_all(&fx.state)?;
    let host_id = fx.state.join("host_id");
    let before_id = if with_host_id {
        let value = b"0123456789abcdef0123456789abcdef\n";
        fs::write(&host_id, value)?;
        Some(value.to_vec())
    } else {
        None
    };
    grant_users_read(&fx.state)?;
    assert!(!is_private_root(&fx.state)?, "Users allow ACE must make the root non-private");
    let before_acl = acl_text(&fx.state)?;

    let (status, stderr) = spawn_daemon_to_exit(&fx, Duration::from_secs(15))?;
    assert!(!status.success(), "daemon must fail to start on an existing root with Users:R: {status:?}");
    assert!(stderr.contains("S-1-5-32-545"), "startup error must list the extra ACE/SID: {stderr}");
    assert_eq!(acl_text(&fx.state)?, before_acl, "daemon must not change the existing root ACL");
    assert!(!is_private_root(&fx.state)?, "the extra Users ACE must still be present");
    match before_id {
        Some(expected) => assert_eq!(fs::read(&host_id)?, expected, "existing host_id must not be modified"),
        None => assert!(!host_id.exists(), "host_id must not be created before the root is accepted"),
    }
    assert!(!fx.state.join("jobs").exists(), "jobs/ must not be created before the root is accepted");
    assert!(!fx.state.join("secrets").exists(), "secrets/ must not be created before the root is accepted");
    assert!(!fx.state.join("audit.log").exists(), "logs must not be created before the root is accepted");
    let entries = fs::read_dir(&fx.state)?.count();
    assert_eq!(entries, usize::from(with_host_id), "no other entry may be created before the root is accepted");
    Ok(())
}

/// Spec §12.3 "Private files and secrets": "A new root gets the fixed
/// protected DACL ...; children are created normally and inherit it, without
/// needing the protected bit themselves." Also the existing-root refusal:
/// "an extra allow ACE rejects startup and is listed, without changing any
/// ACL."
#[test]
fn state_dir_is_private() -> R {
    let h = Harness::start()?;
    let state = h.state_dir();
    assert!(is_private_root(&state)?, "a new state root must have the protected private DACL");
    assert!(is_private(&state)?);

    let v = h.call("exec", &json!({"argv": ["cmd", "/c", "exit", "0"], "wait_ms": 10000}))?;
    assert_eq!(err_code(&v), None, "{v}");
    assert_eq!(v["state"], "exited", "{v}");
    let job = v["job"].as_str().ok_or("job id")?;
    let spec = state.join("jobs").join(job).join(SPEC_FILE);
    assert!(spec.is_file(), "spec.json missing at {}", spec.display());
    assert!(is_private(&spec)?, "job artifacts must inherit the private DACL");
    assert!(!is_private_root(&spec)?, "children must not carry the protected bit");

    let secret = write_secret(&h, "tok", "private-value")?;
    assert!(is_private(&secret)?, "an inherited secret file must be private");
    assert!(!is_private_root(&secret)?, "children must not carry the protected bit");

    assert_existing_root_refused(false)?;
    Ok(())
}

/// Spec §12.3 "Private files and secrets": "The root is prepared as the first
/// startup step before anything else under the state directory is touched:
/// first `prepare_private_root(state_dir)` ..., and only then `hostid::init`
/// ..., subdirectories (`jobs`, `secrets`, ...), the log ...". Also "A failure
/// stops startup before any of them is created".
#[test]
fn startup_prepares_private_root_first() -> R {
    let h = Harness::start()?;
    let state = h.state_dir();
    assert!(is_private_root(&state)?, "a newly created root must be private and protected");
    let host_id = state.join("host_id");
    assert!(host_id.is_file(), "host_id must exist after a successful startup");
    assert!(is_private(&host_id)?, "host_id must be private (created after the root was prepared)");
    assert!(!is_private_root(&host_id)?, "children must not carry the protected bit");
    for dir in ["jobs", "secrets", "sessions", "journal"] {
        let path = state.join(dir);
        assert!(path.is_dir(), "{dir}/ must exist after startup");
        assert!(is_private(&path)?, "{dir}/ must inherit the private DACL: {}", path.display());
        assert!(!is_private_root(&path)?, "{dir}/ must not carry the protected bit");
    }

    let v =
        h.call("exec", &json!({"argv": ["cmd", "/c", "echo", "hello-w05"], "wait_ms": 10000, "view": work_view()}))?;
    assert_eq!(err_code(&v), None, "{v}");
    let job = v["job"].as_str().ok_or("job id")?;
    let job_dir = state.join("jobs").join(job);
    for name in [SPEC_FILE, "meta.json", "out.log", "idx.log", EXIT_FILE] {
        let path = job_dir.join(name);
        assert!(path.exists(), "job file {name} missing at {}", path.display());
        assert!(is_private(&path)?, "job file {} must inherit the private DACL", path.display());
        assert!(!is_private_root(&path)?);
    }

    assert_existing_root_refused(false)?;
    assert_existing_root_refused(true)?;
    Ok(())
}

/// Spec §14 item 1 ("mask registered nonempty secret values ... everywhere,
/// including errors, journal and raw reads"), §14 item 3 (placeholder
/// `[REDACTED:id]`) and §14 item 6 ("`fs.read` ... masked with policy Full
/// ..."; "`fs.read_bytes` ... MUST refuse (`403 forbidden`,
/// `detail.reason: \"registered_secret\"`) a range that intersects an
/// occurrence of a registered candidate").
#[test]
fn registered_secret_masked() -> R {
    let h = Harness::start()?;
    let value = "s3cr3t-value-123456";
    let secret = write_secret(&h, "tok", value)?;
    assert!(is_private(&secret)?, "the secret file must be private by inheritance");

    let out = h.call("exec", &json!({"argv": ["cmd", "/c", "echo", value], "wait_ms": 10000, "view": work_view()}))?;
    assert_eq!(err_code(&out), None, "{out}");
    assert_eq!(out["state"], "exited", "{out}");
    let view = out["out"]["view"].as_str().unwrap_or_default();
    assert!(view.contains("[REDACTED:"), "out.view must mask the registered secret: {view:?}");
    assert!(!view.contains(value), "out.view leaked the registered secret: {view:?}");

    let file = h.work("with-secret.txt");
    let original = format!("TOKEN={value}\nVISIBLE=ok\n");
    fs::write(&file, &original)?;
    let file_s = file.to_string_lossy().into_owned();
    let read = h.call("fs.read", &json!({"path": file_s}))?;
    assert_eq!(err_code(&read), None, "{read}");
    let text = read["text"].as_str().unwrap_or_default();
    assert!(text.contains("[REDACTED:"), "fs.read must mask the registered secret: {text}");
    assert!(!text.contains(value), "fs.read leaked the registered secret: {text}");
    assert!(text.contains("VISIBLE=ok"), "{text}");

    let rt = tokio::runtime::Runtime::new()?;
    let client = client_for(&h)?;
    let bytes = fs::read(&file)?;
    let start = bytes.windows(value.len()).position(|w| w == value.as_bytes()).ok_or("secret offset")? as u64;
    let args = ych_proto::fs::FsReadBytesArgs {
        path: file_s.clone(),
        session: None,
        offset: Some(start),
        len: Some(value.len() as u64),
    };
    match rt.block_on(client.read_bytes(&args)) {
        Err(CallError::Api { status, body }) => {
            assert_eq!(status, 403, "{body:?}");
            assert_eq!(body.error.code, ych_proto::ErrorCode::Forbidden, "{body:?}");
            let reason = body.error.detail.as_ref().and_then(|d| d.get("reason")).and_then(Value::as_str);
            assert_eq!(reason, Some("registered_secret"), "{body:?}");
        }
        Ok(resp) => return Err(format!("fs.read_bytes must refuse the range, got {} bytes", resp.data.len()).into()),
        Err(other) => return Err(format!("fs.read_bytes: {other}").into()),
    }
    Ok(())
}

/// Spec §15.6: "`[SECRET:<name>]`, name `[A-Za-z0-9_-]+`, in `new` and `text`
/// resolves to the host secret store ... Values never travel in requests or
/// responses. Stored secrets are registered (§14.1), so later reads mask
/// them."
#[test]
fn placeholder_resolves_secret() -> R {
    let h = Harness::start()?;
    let value = "ph-secret-9Xq2-7788";
    let secret = write_secret(&h, "tok", value)?;
    assert!(is_private(&secret)?);

    let path = h.work("written-secret.txt");
    let path_s = path.to_string_lossy().into_owned();
    let args = json!({"path": path_s, "text": "TOKEN=[SECRET:tok]\nNEXT=ok\n"});
    assert!(!args.to_string().contains(value), "request must not carry the value");
    let written = h.call("fs.write", &args)?;
    assert_eq!(err_code(&written), None, "{written}");
    assert!(!written.to_string().contains(value), "response leaked the secret: {written}");
    assert_eq!(fs::read_to_string(&path)?, format!("TOKEN={value}\nNEXT=ok\n"));

    let read = h.call("fs.read", &json!({"path": path_s}))?;
    assert_eq!(err_code(&read), None, "{read}");
    let text = read["text"].as_str().unwrap_or_default();
    assert!(text.contains("[REDACTED:"), "a later read must mask the stored secret: {text}");
    assert!(!text.contains(value), "a later read leaked the registered secret: {text}");

    let unknown = h.call("fs.write", &json!({"path": path_s, "text": "X=[SECRET:nope]\n"}))?;
    assert_eq!(err_code(&unknown), Some("unknown_placeholder"), "{unknown}");
    assert_eq!(unknown["error"]["detail"], json!({"token": "[SECRET:nope]"}), "{unknown}");
    Ok(())
}

/// Spec §12.3 "Private files and secrets": "Validation inspects the effective
/// DACL per ACE: any allow ACE, explicit or inherited, for another SID rejects
/// the file with an error telling the user to fix it as documented; the daemon
/// never silently clears ACEs." Combined with §14/§5.10: a failed secret
/// reload answers `500` `"cannot load private secrets"`.
#[test]
fn public_secret_file_refused() -> R {
    let h = Harness::start()?;
    let value = "public-secret-123";
    let secret = write_secret(&h, "tok", value)?;
    assert!(is_private(&secret)?);
    let before = h.call("whoami", &json!({}))?;
    assert_eq!(err_code(&before), None, "secrets must load before the grant: {before}");

    grant_users_read(&secret)?;
    assert!(!is_private(&secret)?, "the explicit Users ACE makes the secret file non-private");
    let before_acl = acl_text(&secret)?;

    let rt = tokio::runtime::Runtime::new()?;
    let client = client_for(&h)?;
    let result: Result<Value, CallError> = rt.block_on(client.call("whoami", &json!({})));
    match result {
        Err(CallError::Api { status, body }) => {
            assert_eq!(status, 500, "{body:?}");
            assert_eq!(body.error.code, ych_proto::ErrorCode::Internal, "{body:?}");
            assert_eq!(body.error.msg, "cannot load private secrets", "{body:?}");
        }
        Ok(value) => return Err(format!("expected 500 cannot load private secrets, got {value}").into()),
        Err(other) => return Err(format!("expected 500 cannot load private secrets, got {other}").into()),
    }
    assert_eq!(acl_text(&secret)?, before_acl, "the daemon must not clear the extra ACE");
    assert!(!is_private(&secret)?, "the extra Users ACE must still be present");

    remove_users_grant(&secret)?;
    assert!(is_private(&secret)?, "removing the extra ACE must restore the private DACL");
    let after: Value = rt.block_on(client.call("whoami", &json!({})))?;
    assert_eq!(after["host"], "t", "{after}");
    let work = h.work("after-fix.txt");
    fs::write(&work, format!("V={value}\n"))?;
    let read = h.call("fs.read", &json!({"path": work.to_string_lossy()}))?;
    assert_eq!(err_code(&read), None, "{read}");
    let text = read["text"].as_str().unwrap_or_default();
    assert!(text.contains("[REDACTED:"), "{text}");
    assert!(!text.contains(value), "{text}");
    Ok(())
}

/// Spec §12.3 "Private files and secrets" (§14): the shim loads the
/// registered secrets under the shared secrets lock before it starts the
/// child and holds it until the shim ends; `ych secret set` takes the
/// exclusive lock on the same file.
#[test]
fn shim_holds_shared_lock() -> R {
    let h = Harness::start()?;
    write_secret(&h, "tok", "lock-secret-123")?;
    let lock_path = h.state_dir().join("secrets").join(".lock");
    assert!(lock_path.is_file(), ".lock must exist at {}", lock_path.display());

    let v = h.call(
        "exec",
        &json!({
            "argv": ["cmd", "/c", "ping", "-n", "30", "127.0.0.1"],
            "timeout_ms": 4000,
            "wait_ms": 200
        }),
    )?;
    assert_eq!(err_code(&v), None, "{v}");
    assert_eq!(v["state"], "running", "the job must still be running: {v}");
    let id = v["job"].as_str().ok_or("job id")?.to_owned();

    let lock = fs::OpenOptions::new().read(true).write(true).open(&lock_path)?;
    let held_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match lock.try_lock() {
            Err(fs::TryLockError::WouldBlock) => break,
            Ok(()) => {
                lock.unlock()?;
                if Instant::now() >= held_deadline {
                    return Err("the shim never took the shared secrets lock while the job ran".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("try_lock on secrets/.lock: {e}").into()),
        }
    }

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let wait = h.call("job.wait", &json!({"job": id, "wait_ms": 1000}))?;
        if err_code(&wait).is_none() && wait["state"].as_str() != Some("running") {
            break;
        }
        assert!(Instant::now() < deadline, "job did not finish: {wait}");
    }
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("the lock was not released after the job ended: {e}").into()),
        }
    }
    lock.unlock()?;
    Ok(())
}

/// Spec §12.3 "Private files and secrets" (§12.7): the shim loads secrets
/// before starting the child; a failed load publishes `exit.json` with code
/// `126` and `error: "cannot load private secrets"`.
#[test]
fn shim_rejects_public_secret() -> R {
    let h = Harness::start()?;
    let secret = write_secret(&h, "tok", "shim-secret-123")?;
    grant_users_read(&secret)?;

    let dir = h.state_dir().join("jobs").join("direct-public");
    fs::create_dir_all(&dir)?;
    let mut env: Vec<(String, String)> = std::env::vars()
        .filter(|(k, v)| !k.is_empty() && !k.contains('=') && !k.contains('\0') && !v.contains('\0'))
        .collect();
    env.sort_by(|a, b| a.0.cmp(&b.0));
    let spec = ShimSpec {
        program: vec!["cmd".into(), "/c".into(), "exit".into(), "0".into()],
        cwd: h.work(""),
        env,
        timeout_ms: None,
        keep_background: false,
        stdin: ShimStdin::Null,
        pty: None,
    };
    ych_platform::write_json_atomic(&dir.join(SPEC_FILE), &spec)?;

    let mut child = Command::new(YCH)
        .arg("shim")
        .arg(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env("YCH_TEST_SHIM_IN_JOB", "1")
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&[0u8; 32])?;
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("shim did not exit within 15s".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "the shim records the load failure and exits 0: {status:?}");
    let exit: ExitInfo = serde_json::from_slice(&fs::read(dir.join(EXIT_FILE))?)?;
    assert_eq!(exit.code, Some(126), "exit record {exit:?}");
    assert_eq!(exit.error.as_deref(), Some("cannot load private secrets"), "exit record {exit:?}");
    assert!(!dir.join(PID_FILE).exists(), "no child may be started when secrets cannot be loaded");
    Ok(())
}

/// Spec §12.7 (§12.3): `ych secret set` needs a local terminal; with stdin or
/// stderr redirected it fails with `secret set requires a local terminal`
/// before touching the secret store.
#[test]
fn secret_set_needs_local_terminal() -> R {
    let dir = tempfile::tempdir()?;
    let mut child = Command::new(YCH)
        .args(["secret", "set", "tok", "--state-dir"])
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(b"value\n")?;
    }
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_string(&mut stderr)?;
    }
    let status = child.wait()?;
    assert!(!status.success(), "secret set must fail without a terminal: {status:?}");
    assert!(
        stderr.contains("secret set requires a local terminal"),
        "stderr must name the local terminal requirement: {stderr:?}"
    );
    assert!(!dir.path().join("secrets").exists(), "the secret store must not be touched");
    Ok(())
}
