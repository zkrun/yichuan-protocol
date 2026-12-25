//! W-05b: Windows file writes: DACL preservation, `mode` → 501, undo
//! (spec §12.3 "Files", §15.4, §15.9, §16.1, §17.3).
//!
//! Each test names the sentence of the spec it checks.

use std::fs;
use std::io;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ych_client::{CallError, Client, ClientConfig};
use ych_platform::windows::acl::{is_private, is_private_root};
use ych_platform::windows::fsx::same_dacl;
use ych_proto::ErrorCode;
use ych_proto::xfer::PUT_CHUNK;

use super::harness::{YCH, err_code, keygen, sha256_hex};

type R = Result<(), Box<dyn std::error::Error>>;
type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn free_port() -> Res<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// A daemon whose stderr is captured to a file, so tests can assert log lines
/// (spec §12.3 "Files" requires the log to name kept backup/target paths).
struct Fixture {
    dir: tempfile::TempDir,
    state: PathBuf,
    client_config: PathBuf,
    daemon_toml: PathBuf,
    port: u16,
    stderr_path: PathBuf,
    child: Option<Child>,
}

impl Fixture {
    fn start(env: &[(&str, &str)]) -> Res<Self> {
        let dir = tempfile::tempdir()?;
        let host = dir.path().join("host");
        let client = dir.path().join("client");
        fs::create_dir_all(&host)?;
        fs::create_dir_all(&client)?;
        fs::create_dir_all(dir.path().join("work"))?;
        let host_fp = keygen(&host, "host")?;
        let client_fp = keygen(&client, "client")?;
        fs::write(host.join("authorized_clients"), format!("{client_fp} name=test role=admin\n"))?;
        let port = free_port()?;
        let daemon_toml = host.join("daemon.toml");
        fs::write(
            &daemon_toml,
            format!(
                "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
                 authorized_clients = \"authorized_clients\"\n[[listen]]\naddr = \"127.0.0.1:{port}\"\n"
            ),
        )?;
        fs::write(
            client.join("config.toml"),
            format!(
                "budget_s = 30\ncert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n\
                 [hosts.t]\nurl = \"https://127.0.0.1:{port}\"\nfp = \"{host_fp}\"\n"
            ),
        )?;
        let stderr_path = dir.path().join("daemon.stderr");
        let state = host.join("state");
        let client_config = client.join("config.toml");
        let mut fx = Self { dir, state, client_config, daemon_toml, port, stderr_path, child: None };
        fx.spawn(env)?;
        Ok(fx)
    }

    /// Stop the daemon (if running) and start it again on the same state
    /// directory and port with the given environment.
    fn spawn(&mut self, env: &[(&str, &str)]) -> R {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let stderr = fs::File::create(&self.stderr_path)?;
        let child = Command::new(YCH)
            .arg("daemon")
            .arg(&self.daemon_toml)
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr))
            .spawn()?;
        self.child = Some(child);
        let deadline = Instant::now() + Duration::from_secs(15);
        while std::net::TcpStream::connect(("127.0.0.1", self.port)).is_err() {
            if Instant::now() > deadline {
                let err = self.stderr();
                return Err(format!("daemon did not start: {err}").into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    fn work(&self, rel: &str) -> PathBuf {
        self.dir.path().join("work").join(rel)
    }

    fn work_dir(&self) -> PathBuf {
        self.dir.path().join("work")
    }

    fn ych(&self, args: &[&str], stdin: Option<&[u8]>) -> io::Result<Output> {
        let mut cmd = Command::new(YCH);
        cmd.env("YCH_CONFIG", &self.client_config)
            .current_dir(self.dir.path().join("client"))
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        use std::io::Write as _;
        cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = cmd.spawn()?;
        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(input)?;
        }
        child.wait_with_output()
    }

    fn call(&self, op: &str, args: &Value) -> Res<Value> {
        let out = self.ych(&["--json", "call", "t", op], Some(&serde_json::to_vec(args)?))?;
        Ok(serde_json::from_slice(&out.stdout).map_err(|e| {
            format!("{e}: {} / {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
        })?)
    }

    fn client(&self) -> Res<Client> {
        let cfg = ClientConfig::load(&self.client_config)?;
        Ok(Client::new(&cfg, "t", tokio::time::Instant::now() + Duration::from_secs(30))?)
    }

    fn stderr(&self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn icacls(path: &Path, args: &[&str]) -> Res<Output> {
    Ok(Command::new("icacls").arg(path).args(args).output()?)
}

fn grant(path: &Path, sid_rights: &str) -> R {
    let out = icacls(path, &["/grant", sid_rights])?;
    assert!(out.status.success(), "icacls /grant failed: {}", String::from_utf8_lossy(&out.stderr));
    Ok(())
}

fn grant_users_read(path: &Path) -> R {
    grant(path, "*S-1-5-32-545:R")
}

/// The ACE lines of `icacls path`, with the path itself replaced by `<P>` so
/// two files' DACLs can be compared exactly.
fn acl_lines(path: &Path) -> Res<Vec<String>> {
    let out = icacls(path, &[])?;
    assert!(out.status.success(), "icacls failed: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    let full = path.display().to_string();
    let stripped = full.strip_prefix(r"\\?\").unwrap_or(&full).to_owned();
    let mut lines = Vec::new();
    for line in text.lines() {
        let mut line = line.trim().to_owned();
        if line.is_empty() || !line.contains('(') {
            continue;
        }
        line = line.replace(&full, "<P>").replace(&stripped, "<P>").replace(r"\\?\", "");
        lines.push(line);
    }
    Ok(lines)
}

fn has_users_ace(path: &Path) -> Res<bool> {
    let text = acl_lines(path)?.join("\n");
    Ok(text.contains("Users") || text.contains("S-1-5-32-545"))
}

fn ych_entries(dir: &Path) -> Res<Vec<String>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    Ok(fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".ych-"))
        .collect())
}

fn pattern(size: usize, seed: u8) -> Vec<u8> {
    (0..size).map(|i| seed.wrapping_add((i % 251) as u8)).collect()
}

fn begin_args(target: &Path, data: &[u8]) -> Value {
    json!({
        "path": target.to_string_lossy(),
        "size": data.len(),
        "sha256": sha256_hex(data),
    })
}

fn read_meta(fx: &Fixture, xfer: &str) -> Res<Value> {
    Ok(serde_json::from_slice(&fs::read(fx.state.join("xfer").join(format!("{xfer}.json")))?)?)
}

fn send_chunks(rt: &tokio::runtime::Runtime, client: &Client, xfer: &str, data: &[u8], chunks: u64) -> R {
    let chunk = PUT_CHUNK as usize;
    for index in 0..chunks {
        let start = index as usize * chunk;
        let end = (start + chunk).min(data.len());
        rt.block_on(client.put_chunk(xfer, index, data[start..end].to_vec()))
            .map_err(|e| format!("put.chunk {index}: {e}"))?;
    }
    Ok(())
}

fn begin_and_send(
    fx: &Fixture,
    rt: &tokio::runtime::Runtime,
    client: &Client,
    target: &Path,
    data: &[u8],
) -> Res<String> {
    let begin = fx.call("put.begin", &begin_args(target, data))?;
    assert!(err_code(&begin).is_none(), "{begin}");
    let xfer = begin["xfer"].as_str().ok_or("missing xfer")?.to_owned();
    let chunks = begin["chunks"].as_u64().ok_or("missing chunks")?;
    send_chunks(rt, client, &xfer, data, chunks)?;
    Ok(xfer)
}

/// Spec §12.3 "Files": "Existing target: replacing a file keeps the replaced
/// file's DACL and attributes." `fs.write` and `fs.edit` both replace an
/// existing file through the private staging file; the Users read ACE added
/// with `icacls` must still be there afterwards.
#[test]
fn write_keeps_dacl() -> R {
    let fx = Fixture::start(&[])?;
    let path = fx.work("keep-dacl.txt");
    fs::write(&path, b"alpha\nbeta\n")?;
    grant_users_read(&path)?;
    let path_s = path.to_string_lossy().into_owned();
    let written = fx.call("fs.write", &json!({"path": path_s, "text": "alpha\nbeta2\n"}))?;
    assert_eq!(err_code(&written), None, "{written}");
    assert_eq!(fs::read(&path)?, b"alpha\nbeta2\n");
    assert!(has_users_ace(&path)?, "fs.write must keep the Users ACE: {:?}", acl_lines(&path)?);

    let edited = fx.call("fs.edit", &json!({"path": path_s, "edits": [{"old": "beta2", "new": "gamma"}]}))?;
    assert_eq!(err_code(&edited), None, "{edited}");
    assert_eq!(fs::read(&path)?, b"alpha\ngamma\n");
    assert!(has_users_ace(&path)?, "fs.edit must keep the Users ACE: {:?}", acl_lines(&path)?);
    assert!(ych_entries(&fx.work_dir())?.is_empty(), "no staging directory may remain");
    Ok(())
}

/// Spec §12.3 "Files": "There is no POSIX owner or mode: `mode` in
/// `fs.write`, `fs.mkdir` and `put.begin` is `501 unsupported_feature`
/// (`detail.feature: \"mode\"`)". Nothing is created for any of them.
#[test]
fn mode_is_501() -> R {
    let fx = Fixture::start(&[])?;
    let rt = tokio::runtime::Runtime::new()?;
    let client = fx.client()?;
    let write_path = fx.work("mode-write.txt");
    let mkdir_path = fx.work("mode-dir");
    let put_path = fx.work("mode-put.bin");
    let cases = [
        ("fs.write", json!({"path": write_path.to_string_lossy(), "text": "x\n", "mode": 0o600}), write_path.clone()),
        ("fs.mkdir", json!({"path": mkdir_path.to_string_lossy(), "mode": 0o700}), mkdir_path.clone()),
        (
            "put.begin",
            json!({
                "path": put_path.to_string_lossy(),
                "size": 3,
                "sha256": sha256_hex(b"abc"),
                "mode": 0o600,
            }),
            put_path.clone(),
        ),
    ];
    for (op, args, path) in &cases {
        let err =
            rt.block_on(client.call::<_, Value>(op, args)).err().ok_or_else(|| format!("{op} with mode must fail"))?;
        match err {
            CallError::Api { status, body } => {
                assert_eq!(status, 501, "{op}: {body:?}");
                assert_eq!(body.error.code, ErrorCode::UnsupportedFeature, "{op}: {body:?}");
                let detail = body.error.detail.as_ref().ok_or_else(|| format!("{op}: missing detail"))?;
                assert_eq!(detail["feature"], json!("mode"), "{op}: {detail}");
            }
            other => return Err(format!("{op}: expected 501, got {other}").into()),
        }
        assert!(!path.exists(), "{op} must not create {}", path.display());
    }
    let xfer_dir = fx.state.join("xfer");
    if xfer_dir.is_dir() {
        let entries: Vec<_> = fs::read_dir(&xfer_dir)?.collect();
        assert!(entries.is_empty(), "put.begin with mode must not create transfer metadata: {entries:?}");
    }
    Ok(())
}

/// Spec §12.3 "Files": "`New`: the target is moved into place and its DACL is
/// then reset to inherit from its directory" and "Existing target: replacing a
/// file keeps the replaced file's DACL". An uploaded new file gets the same
/// inherited DACL as a file created in that directory with `std::fs::write`;
/// an uploaded replacement keeps the old file's DACL.
#[test]
fn put_commit_new_file_inherits() -> R {
    let fx = Fixture::start(&[])?;
    let rt = tokio::runtime::Runtime::new()?;
    let client = fx.client()?;
    let target = fx.work("uploaded-new.bin");
    let control = fx.work("control-new.bin");
    fs::write(&control, b"x")?;
    let data = pattern(PUT_CHUNK as usize + 123, 0x11);
    let xfer = begin_and_send(&fx, &rt, &client, &target, &data)?;
    let committed = fx.call("put.commit", &json!({"xfer": xfer}))?;
    assert_eq!(err_code(&committed), None, "{committed}");
    assert_eq!(fs::read(&target)?, data);
    assert!(same_dacl(&target, &control)?, "new upload must inherit the directory DACL");
    assert!(ych_entries(&fx.work_dir())?.is_empty(), "no staging directory may remain");

    let existing = fx.work("uploaded-existing.bin");
    fs::write(&existing, b"old-content")?;
    grant_users_read(&existing)?;
    let before = acl_lines(&existing)?;
    let data2 = pattern(2048, 0x22);
    let xfer2 = begin_and_send(&fx, &rt, &client, &existing, &data2)?;
    let committed2 = fx.call("put.commit", &json!({"xfer": xfer2}))?;
    assert_eq!(err_code(&committed2), None, "{committed2}");
    assert_eq!(fs::read(&existing)?, data2);
    assert_eq!(acl_lines(&existing)?, before, "replacement upload must keep the old DACL");
    assert!(ych_entries(&fx.work_dir())?.is_empty());
    Ok(())
}

/// Spec §12.3 "Files": "A file recreated by `undo` (§17.3) is private." A
/// file created by `fs.write`, removed, and restored by `undo` of the removal
/// must have a private DACL (no Users ACE; only the daemon account and
/// SYSTEM).
#[test]
fn undo_recreate_is_private() -> R {
    let fx = Fixture::start(&[])?;
    let path = fx.work("undo-private.txt");
    let path_s = path.to_string_lossy().into_owned();
    let written = fx.call("fs.write", &json!({"path": path_s, "text": "hello\n"}))?;
    assert_eq!(err_code(&written), None, "{written}");
    let removed = fx.call("fs.remove", &json!({"path": path_s}))?;
    assert_eq!(err_code(&removed), None, "{removed}");
    let seq = removed["seq"].as_u64().ok_or("fs.remove seq")?;
    assert!(!path.exists());
    let undone = fx.call("undo", &json!({"seq": seq}))?;
    assert_eq!(err_code(&undone), None, "{undone}");
    assert_eq!(fs::read(&path)?, b"hello\n");
    assert!(is_private(&path)?, "a file recreated by undo must be private: {:?}", acl_lines(&path)?);
    assert!(!has_users_ace(&path)?, "the recreated file must not inherit the directory ACL");
    Ok(())
}

/// Spec §15.9: "`fs.move`: One rename(2): a different filesystem is `400
/// bad_request` (reason `cross_device`)." On Windows `ERROR_NOT_SAME_DEVICE`
/// maps to `cross_device`; skipped and printed when there is no second volume.
#[test]
fn move_across_volumes() -> R {
    let Some(other) = ["D:\\", "E:\\", "F:\\"].into_iter().map(PathBuf::from).find(|p| p.exists()) else {
        eprintln!("skipping move_across_volumes: no second volume");
        return Ok(());
    };
    let fx = Fixture::start(&[])?;
    let base = other.join(format!(
        "ych-w05b-move-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir(&base)?;
    let src = base.join("src.txt");
    fs::write(&src, b"move me\n")?;
    let dst = fx.work("dst.txt");
    let moved = fx.call("fs.move", &json!({"from": src.to_string_lossy(), "to": dst.to_string_lossy()}))?;
    assert_eq!(err_code(&moved), Some("bad_request"), "{moved}");
    assert_eq!(moved["error"]["detail"]["reason"], json!("cross_device"), "{moved}");
    assert!(src.is_file(), "source must stay on a cross-volume failure");
    assert!(!dst.exists(), "destination must not be created");
    let _ = fs::remove_dir_all(&base);
    Ok(())
}

/// Spec §12.3 "Files": "A `put.commit` that fails before the new content is
/// published (the cases listed below) can be resumed with the same transfer
/// and `have` list: chunks already written are kept and not uploaded again."
/// Covers `commit_fail`, 1175, 1176 and 1177 (moved back): the target's bytes
/// and DACL stay unchanged, no staging directory or backup remains, and the
/// same transfer finishes without resending chunk 0.
#[test]
fn put_commit_pre_publish_failures_resume_with_same_have() -> R {
    for key in ["commit_fail", "replace_1175", "replace_1176", "replace_1177"] {
        let fx = Fixture::start(&[("YCH_TEST_FSX_FAIL", key)])?;
        let rt = tokio::runtime::Runtime::new()?;
        let client = fx.client()?;
        let target = fx.work("pre-publish.bin");
        fs::write(&target, b"old-target")?;
        grant_users_read(&target)?;
        let before = acl_lines(&target)?;
        let data = pattern(PUT_CHUNK as usize + 512, 0x33);
        let args = begin_args(&target, &data);
        let begin = fx.call("put.begin", &args)?;
        assert!(err_code(&begin).is_none(), "{key}: {begin}");
        let xfer = begin["xfer"].as_str().ok_or("missing xfer")?.to_owned();
        assert_eq!(begin["chunks"], 2, "{key}: test data must span two chunks");
        send_chunks(&rt, &client, &xfer, &data, 2)?;
        let meta_before = read_meta(&fx, &xfer)?;
        assert_eq!(meta_before["have"], json!([[0, 2]]), "{key}: written chunks recorded");
        let spool = PathBuf::from(meta_before["spool_path"].as_str().ok_or("spool_path")?);
        assert!(spool.is_file(), "{key}: spool must exist before commit");

        let failed = fx.call("put.commit", &json!({"xfer": xfer}))?;
        assert!(err_code(&failed).is_some(), "{key}: injected failure must fail put.commit: {failed}");
        assert_eq!(fs::read(&target)?, b"old-target", "{key}: target bytes must be unchanged");
        assert_eq!(acl_lines(&target)?, before, "{key}: target DACL must be unchanged");
        assert!(ych_entries(&fx.work_dir())?.is_empty(), "{key}: no staging directory or backup may remain");
        assert!(spool.is_file(), "{key}: spool must be kept for resume");
        assert!(fx.state.join("xfer").join(format!("{xfer}.json")).is_file(), "{key}: metadata kept");

        // Same xfer resumes with every written chunk kept: nothing is resent.
        let resumed = fx.call("put.begin", &args)?;
        assert_eq!(err_code(&resumed), None, "{key}: {resumed}");
        assert_eq!(resumed["xfer"], xfer.as_str(), "{key}: same xfer");
        assert_eq!(resumed["have"], json!([[0, 2]]), "{key}: written chunks kept");
        let committed = fx.call("put.commit", &json!({"xfer": xfer}))?;
        assert_eq!(err_code(&committed), None, "{key}: retry must commit: {committed}");
        assert_eq!(fs::read(&target)?, data, "{key}: final bytes");
        assert_eq!(acl_lines(&target)?, before, "{key}: replacement keeps the old DACL");
        assert!(!spool.exists(), "{key}: spool removed after commit");
        assert!(ych_entries(&fx.work_dir())?.is_empty(), "{key}: no staging directory after commit");
        assert!(ych_entries(&fx.state)?.is_empty(), "{key}: spool staging directory removed");
    }
    Ok(())
}

/// Spec §12.3 "Files": after the new content is published the transfer is
/// over and cannot be resumed. Checks `replace_dacl_mismatch` (DACL written
/// back, backup deleted, success), `dacl_fix_fail` (new bytes stay, target
/// private protected, backup kept with old bytes/DACL, detail and log name the
/// backup), `move_back_fail` (target missing, backup kept, detail and log name
/// the backup) and `inherit_fail` (target in place with private DACL, detail
/// and log name the target).
#[test]
fn put_commit_post_publish_failures_detail_log_and_not_resumable() -> R {
    // replace_dacl_mismatch: success after SetSecurityInfo repairs old_dacl.
    {
        let fx = Fixture::start(&[("YCH_TEST_FSX_FAIL", "replace_dacl_mismatch")])?;
        let rt = tokio::runtime::Runtime::new()?;
        let client = fx.client()?;
        let target = fx.work("mismatch.bin");
        fs::write(&target, b"old-mismatch")?;
        grant_users_read(&target)?;
        let before = acl_lines(&target)?;
        let data = pattern(4096, 0x41);
        let xfer = begin_and_send(&fx, &rt, &client, &target, &data)?;
        let ok = fx.call("put.commit", &json!({"xfer": xfer}))?;
        assert_eq!(err_code(&ok), None, "{ok}");
        assert_eq!(fs::read(&target)?, data);
        assert_eq!(acl_lines(&target)?, before, "DACL must be repaired to old_dacl");
        assert!(ych_entries(&fx.work_dir())?.is_empty(), "backup must be deleted after repair");
        assert_eq!(read_meta(&fx, &xfer)?["committed"], json!(true));
        let replay = fx.call("put.commit", &json!({"xfer": xfer}))?;
        assert_eq!(err_code(&replay), None, "committed replay: {replay}");
        let late = rt.block_on(client.put_chunk(&xfer, 0, vec![0u8; PUT_CHUNK as usize]));
        assert!(
            matches!(late, Err(CallError::Api { status: 404, .. })),
            "chunk after commit must be 404, got {late:?}"
        );
    }

    // dacl_fix_fail: error, new bytes stay, target private protected, backup kept.
    {
        let fx = Fixture::start(&[("YCH_TEST_FSX_FAIL", "dacl_fix_fail")])?;
        let rt = tokio::runtime::Runtime::new()?;
        let client = fx.client()?;
        let target = fx.work("dacl-fix.bin");
        fs::write(&target, b"old-dacl")?;
        grant_users_read(&target)?;
        let before = acl_lines(&target)?;
        let data = pattern(3000, 0x42);
        let xfer = begin_and_send(&fx, &rt, &client, &target, &data)?;
        let failed = fx.call("put.commit", &json!({"xfer": xfer.clone()}))?;
        assert_eq!(err_code(&failed), Some("internal"), "{failed}");
        let backup = failed["error"]["detail"]["backup"].as_str().ok_or("detail.backup missing")?.to_owned();
        let backup_path = PathBuf::from(&backup);
        assert!(backup_path.is_file(), "backup must be kept at {backup}");
        assert_eq!(fs::read(&backup_path)?, b"old-dacl", "backup keeps the old bytes");
        assert_eq!(acl_lines(&backup_path)?, before, "backup keeps the old DACL");
        assert_eq!(fs::read(&target)?, data, "new bytes stay in place; old bytes are not restored");
        assert!(is_private(&target)? && is_private_root(&target)?, "target must be private protected");
        assert!(!has_users_ace(&target)?, "target's private DACL replaces the old ACL");
        assert!(!ych_entries(&fx.work_dir())?.is_empty(), "the stage directory with the backup is kept");
        assert!(fx.stderr().contains(&backup), "log must name the backup: {}", fx.stderr());
        let again = fx.call("put.commit", &json!({"xfer": xfer.clone()}))?;
        assert_eq!(err_code(&again), Some("not_found"), "transfer must be over: {again}");
        assert!(!fx.state.join("xfer").join(format!("{xfer}.json")).exists());
    }

    // move_back_fail: error, target missing, backup kept with old bytes/DACL.
    {
        let fx = Fixture::start(&[("YCH_TEST_FSX_FAIL", "move_back_fail")])?;
        let rt = tokio::runtime::Runtime::new()?;
        let client = fx.client()?;
        let target = fx.work("move-back.bin");
        fs::write(&target, b"old-move-back")?;
        grant_users_read(&target)?;
        let before = acl_lines(&target)?;
        let data = pattern(3000, 0x43);
        let xfer = begin_and_send(&fx, &rt, &client, &target, &data)?;
        let failed = fx.call("put.commit", &json!({"xfer": xfer.clone()}))?;
        assert_eq!(err_code(&failed), Some("internal"), "{failed}");
        let backup = failed["error"]["detail"]["backup"].as_str().ok_or("detail.backup missing")?.to_owned();
        let backup_path = PathBuf::from(&backup);
        assert!(!target.exists(), "target must be missing when the 1177 move-back fails");
        assert!(backup_path.is_file(), "backup must be kept at {backup}");
        assert_eq!(fs::read(&backup_path)?, b"old-move-back", "backup keeps the old bytes");
        assert_eq!(acl_lines(&backup_path)?, before, "backup keeps the old DACL");
        assert!(fx.stderr().contains(&backup), "log must name the backup: {}", fx.stderr());
        let again = fx.call("put.commit", &json!({"xfer": xfer.clone()}))?;
        assert_eq!(err_code(&again), Some("not_found"), "transfer must be over: {again}");
        assert!(!fx.state.join("xfer").join(format!("{xfer}.json")).exists());
    }

    // inherit_fail (New): error, target in place with new bytes and private
    // protected DACL, no backup, detail and log name the target.
    {
        let fx = Fixture::start(&[("YCH_TEST_FSX_FAIL", "inherit_fail")])?;
        let rt = tokio::runtime::Runtime::new()?;
        let client = fx.client()?;
        let target = fx.work("inherit-fail.bin");
        let data = pattern(3000, 0x44);
        let xfer = begin_and_send(&fx, &rt, &client, &target, &data)?;
        let failed = fx.call("put.commit", &json!({"xfer": xfer.clone()}))?;
        assert_eq!(err_code(&failed), Some("internal"), "{failed}");
        let named = failed["error"]["detail"]["path"].as_str().ok_or("detail.path missing")?.to_owned();
        let canon = fs::canonicalize(fx.work_dir())?.join("inherit-fail.bin");
        assert_eq!(Path::new(&named), canon.as_path(), "detail must name the target path");
        assert_eq!(fs::read(&target)?, data, "target stays in place with the new bytes");
        assert!(is_private(&target)? && is_private_root(&target)?, "target keeps the private protected DACL");
        assert!(ych_entries(&fx.work_dir())?.is_empty(), "no backup and no staging directory remain");
        assert!(fx.stderr().contains(&named), "log must name the target: {}", fx.stderr());
        let again = fx.call("put.commit", &json!({"xfer": xfer.clone()}))?;
        assert_eq!(err_code(&again), Some("not_found"), "transfer must be over: {again}");
        assert!(!fx.state.join("xfer").join(format!("{xfer}.json")).exists());
    }
    Ok(())
}

/// Spec §12.3 "Files": "A transfer spool (`put.begin` and a resumed upload)
/// is created with such an explicit protected DACL and lives in a private
/// staging directory under the state root, not in the target directory".
/// The spool and its private directory are protected; resuming keeps them
/// private; tampered spools (Administrators, extra Users, unprotected) are
/// refused with `expected private spool` without changing any ACL.
#[test]
fn spool_is_private_in_state_dir_and_tampering_is_refused() -> R {
    let fx = Fixture::start(&[])?;
    let rt = tokio::runtime::Runtime::new()?;
    let client = fx.client()?;
    let target = fx.work("spooled.bin");
    let data = pattern(PUT_CHUNK as usize + 100, 0x55);
    let args = begin_args(&target, &data);
    let begin = fx.call("put.begin", &args)?;
    assert_eq!(err_code(&begin), None, "{begin}");
    let xfer = begin["xfer"].as_str().ok_or("missing xfer")?.to_owned();
    let meta = read_meta(&fx, &xfer)?;
    let spool = PathBuf::from(meta["spool_path"].as_str().ok_or("spool_path")?);
    let spool_dir = spool.parent().ok_or("spool parent")?.to_path_buf();
    let state_canon = fs::canonicalize(&fx.state)?;
    assert_eq!(
        fs::canonicalize(spool_dir.parent().ok_or("spool dir parent")?)?,
        state_canon,
        "same volume: spool staging directory lives under the state root"
    );
    assert!(
        spool_dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(".ych-spool-")),
        "spool directory name: {spool_dir:?}"
    );
    assert!(is_private(&spool_dir)? && is_private_root(&spool_dir)?, "spool directory must be private protected");
    assert!(is_private(&spool)? && is_private_root(&spool)?, "spool must be private protected");
    rt.block_on(client.put_chunk(&xfer, 0, data[..PUT_CHUNK as usize].to_vec()))
        .map_err(|e| format!("put.chunk 0: {e}"))?;
    assert!(is_private_root(&spool)?, "spool must stay private after put.chunk");
    let resumed = fx.call("put.begin", &args)?;
    assert_eq!(resumed["have"], json!([[0, 1]]), "{resumed}");
    assert!(is_private_root(&spool)?, "resumed spool must stay private");
    assert!(spool.is_file());

    for (case, tamper) in [
        ("admin", vec!["/grant", "*S-1-5-32-544:F"]),
        ("users", vec!["/grant", "*S-1-5-32-545:R"]),
        ("unprotected", vec!["/inheritance:e"]),
    ] {
        let fx = Fixture::start(&[])?;
        let rt = tokio::runtime::Runtime::new()?;
        let client = fx.client()?;
        let target = fx.work("tampered.bin");
        let data = pattern(PUT_CHUNK as usize + 100, 0x56);
        let args = begin_args(&target, &data);
        let begin = fx.call("put.begin", &args)?;
        let xfer = begin["xfer"].as_str().ok_or("missing xfer")?.to_owned();
        rt.block_on(client.put_chunk(&xfer, 0, data[..PUT_CHUNK as usize].to_vec()))
            .map_err(|e| format!("{case}: put.chunk 0: {e}"))?;
        let meta = read_meta(&fx, &xfer)?;
        let spool = PathBuf::from(meta["spool_path"].as_str().ok_or("spool_path")?);
        let out = icacls(&spool, &tamper)?;
        assert!(out.status.success(), "{case}: icacls failed: {}", String::from_utf8_lossy(&out.stderr));
        let tampered_acl = acl_lines(&spool)?;
        let rejected = fx.call("put.begin", &args)?;
        assert!(err_code(&rejected).is_some(), "{case}: tampered spool must refuse resume: {rejected}");
        assert!(
            rejected.to_string().contains("expected private spool"),
            "{case}: error must say expected private spool: {rejected}"
        );
        assert_eq!(acl_lines(&spool)?, tampered_acl, "{case}: rejection must not change the ACL");
    }
    Ok(())
}

/// Spec §12.3 "Files": "The private staging directory of `put.commit` must be
/// on the target's volume: when the target and the state root are on
/// different volumes, the spool is created in a sibling private staging
/// directory on the target's volume (same protected DACL); if that directory
/// cannot be created, `put.begin` fails and does not fall back to a weaker
/// ACL." Also checks cross-volume resume after `commit_fail` keeps chunks and
/// the cross-volume commit inherits/keeps the target DACL. Skipped and printed
/// without a second volume.
#[test]
fn spool_cross_volume_location_failure_and_resume() -> R {
    let Some(other) = ["D:\\", "E:\\", "F:\\"].into_iter().map(PathBuf::from).find(|p| p.exists()) else {
        eprintln!("skipping spool_cross_volume_location_failure_and_resume: no second volume");
        return Ok(());
    };
    let stamp = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    );
    let base = other.join(format!("ych-w05b-xvol-{stamp}"));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir(&base)?;

    // Location, privacy, New inheritance and cleanup on the target volume.
    {
        let fx = Fixture::start(&[])?;
        let rt = tokio::runtime::Runtime::new()?;
        let client = fx.client()?;
        let target = base.join("new.bin");
        let data = pattern(PUT_CHUNK as usize + 77, 0x61);
        let args = begin_args(&target, &data);
        let begin = fx.call("put.begin", &args)?;
        assert_eq!(err_code(&begin), None, "{begin}");
        let xfer = begin["xfer"].as_str().ok_or("missing xfer")?.to_owned();
        let meta = read_meta(&fx, &xfer)?;
        let spool = PathBuf::from(meta["spool_path"].as_str().ok_or("spool_path")?);
        let spool_dir = spool.parent().ok_or("spool parent")?.to_path_buf();
        let base_canon = fs::canonicalize(&base)?;
        assert_eq!(
            fs::canonicalize(&spool_dir)?.parent(),
            Some(base_canon.as_path()),
            "cross-volume spool staging directory must be in the target directory on the target's volume"
        );
        assert!(spool_dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(".ych-spool-")));
        assert!(is_private(&spool_dir)? && is_private_root(&spool_dir)?);
        assert!(is_private(&spool)? && is_private_root(&spool)?);
        rt.block_on(client.put_chunk(&xfer, 0, data[..PUT_CHUNK as usize].to_vec()))
            .map_err(|e| format!("cross-volume put.chunk 0: {e}"))?;
        assert!(is_private_root(&spool)?, "cross-volume spool must stay private after put.chunk");
        let resumed = fx.call("put.begin", &args)?;
        assert_eq!(resumed["have"], json!([[0, 1]]));
        rt.block_on(client.put_chunk(&xfer, 1, data[PUT_CHUNK as usize..].to_vec()))
            .map_err(|e| format!("cross-volume put.chunk 1: {e}"))?;
        let committed = fx.call("put.commit", &json!({"xfer": xfer}))?;
        assert_eq!(err_code(&committed), None, "{committed}");
        assert_eq!(fs::read(&target)?, data);
        let control = base.join("control.bin");
        fs::write(&control, b"x")?;
        assert!(same_dacl(&target, &control)?, "cross-volume New upload must inherit the target directory DACL");
        assert!(!spool_dir.exists(), "spool staging directory must be removed after commit");
        assert!(ych_entries(&base)?.is_empty(), "no staging directory may remain in the target directory");
        let _ = fs::remove_file(&target);
        let _ = fs::remove_file(&control);
    }

    // commit_fail cross-volume with an existing target: resumable, chunks kept.
    {
        let fx = Fixture::start(&[("YCH_TEST_FSX_FAIL", "commit_fail")])?;
        let rt = tokio::runtime::Runtime::new()?;
        let client = fx.client()?;
        let target = base.join("existing.bin");
        fs::write(&target, b"old-cross")?;
        grant_users_read(&target)?;
        let before = acl_lines(&target)?;
        let data = pattern(PUT_CHUNK as usize + 77, 0x62);
        let args = begin_args(&target, &data);
        let begin = fx.call("put.begin", &args)?;
        let xfer = begin["xfer"].as_str().ok_or("missing xfer")?.to_owned();
        send_chunks(&rt, &client, &xfer, &data, 2)?;
        let meta = read_meta(&fx, &xfer)?;
        let spool = PathBuf::from(meta["spool_path"].as_str().ok_or("spool_path")?);
        let failed = fx.call("put.commit", &json!({"xfer": xfer}))?;
        assert!(err_code(&failed).is_some(), "{failed}");
        assert_eq!(fs::read(&target)?, b"old-cross");
        assert_eq!(acl_lines(&target)?, before);
        assert!(spool.is_file(), "cross-volume spool with the chunks must be kept");
        let stages: Vec<_> = ych_entries(&base)?.into_iter().filter(|n| n.starts_with(".ych-stage-")).collect();
        assert!(stages.is_empty(), "no staging directory or backup may remain: {stages:?}");
        assert!(
            ych_entries(&base)?.iter().any(|n| n.starts_with(".ych-spool-")),
            "the cross-volume spool staging directory stays with the kept spool"
        );
        let resumed = fx.call("put.begin", &args)?;
        assert_eq!(resumed["have"], json!([[0, 2]]), "chunks kept across commit_fail");
        let committed = fx.call("put.commit", &json!({"xfer": xfer}))?;
        assert_eq!(err_code(&committed), None, "{committed}");
        assert_eq!(fs::read(&target)?, data);
        assert_eq!(acl_lines(&target)?, before);
        let _ = fs::remove_file(&target);
    }

    // spool_dir_fail on the target's volume: put.begin fails, no fallback.
    {
        let fx = Fixture::start(&[("YCH_TEST_FSX_FAIL", "spool_dir_fail")])?;
        let target = base.join("blocked.bin");
        let data = pattern(100, 0x63);
        let begin = fx.call("put.begin", &begin_args(&target, &data))?;
        assert!(err_code(&begin).is_some(), "put.begin must fail when the spool directory cannot be created: {begin}");
        assert!(ych_entries(&base)?.is_empty(), "no spool or spool directory may be created on the target volume");
        assert!(ych_entries(&fx.state)?.is_empty(), "put.begin must not fall back to the state root");
        let xfer_dir = fx.state.join("xfer");
        if xfer_dir.is_dir() {
            let metas: Vec<_> = fs::read_dir(&xfer_dir)?
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
                .collect();
            assert!(metas.is_empty(), "no transfer metadata may be left behind: {metas:?}");
        }
        assert!(!target.exists());
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

/// Spec §12.3 "Files": when the target's DACL cannot be repaired after a
/// replace, the backup is kept, the error detail names the backup path with
/// reason `backup_kept` and the log names that path. Applies to `fs.write`,
/// `fs.edit` and `undo`, not only `put.commit`.
#[test]
fn write_edit_undo_name_the_backup() -> R {
    // fs.write
    {
        let fx = Fixture::start(&[("YCH_TEST_FSX_FAIL", "dacl_fix_fail")])?;
        let path = fx.work("write-backup.txt");
        fs::write(&path, b"old-write")?;
        grant_users_read(&path)?;
        let written = fx.call("fs.write", &json!({"path": path.to_string_lossy(), "text": "new-write\n"}))?;
        assert_eq!(err_code(&written), Some("internal"), "{written}");
        assert_eq!(written["error"]["detail"]["reason"], json!("backup_kept"), "{written}");
        let backup = written["error"]["detail"]["backup"].as_str().ok_or("detail.backup missing")?;
        let backup_path = PathBuf::from(backup);
        assert!(backup_path.is_file(), "backup must be kept at {backup}");
        assert_eq!(fs::read(&backup_path)?, b"old-write", "backup keeps the bytes before fs.write");
        assert!(fx.stderr().contains(backup), "log must name the backup: {}", fx.stderr());
    }

    // fs.edit
    {
        let fx = Fixture::start(&[("YCH_TEST_FSX_FAIL", "dacl_fix_fail")])?;
        let path = fx.work("edit-backup.txt");
        fs::write(&path, b"alpha\nbeta\n")?;
        grant_users_read(&path)?;
        let edited =
            fx.call("fs.edit", &json!({"path": path.to_string_lossy(), "edits": [{"old": "beta", "new": "gamma"}]}))?;
        assert_eq!(err_code(&edited), Some("internal"), "{edited}");
        assert_eq!(edited["error"]["detail"]["reason"], json!("backup_kept"), "{edited}");
        let backup = edited["error"]["detail"]["backup"].as_str().ok_or("detail.backup missing")?;
        let backup_path = PathBuf::from(backup);
        assert!(backup_path.is_file(), "backup must be kept at {backup}");
        assert_eq!(fs::read(&backup_path)?, b"alpha\nbeta\n", "backup keeps the bytes before fs.edit");
        assert!(fx.stderr().contains(backup), "log must name the backup: {}", fx.stderr());
    }

    // undo of a rewrite of an existing file: rewrite without the injection,
    // then restart the same daemon on the same state directory with it.
    {
        let mut fx = Fixture::start(&[])?;
        let path = fx.work("undo-backup.txt");
        fs::write(&path, b"undo-old\n")?;
        grant_users_read(&path)?;
        let written = fx.call("fs.write", &json!({"path": path.to_string_lossy(), "text": "undo-new\n"}))?;
        assert_eq!(err_code(&written), None, "{written}");
        let seq = written["seq"].as_u64().ok_or("fs.write seq")?;
        fx.spawn(&[("YCH_TEST_FSX_FAIL", "dacl_fix_fail")])?;
        let undone = fx.call("undo", &json!({"seq": seq}))?;
        assert_eq!(err_code(&undone), Some("internal"), "{undone}");
        assert_eq!(undone["error"]["detail"]["reason"], json!("backup_kept"), "{undone}");
        let backup = undone["error"]["detail"]["backup"].as_str().ok_or("detail.backup missing")?;
        let backup_path = PathBuf::from(backup);
        assert!(backup_path.is_file(), "backup must be kept at {backup}");
        assert_eq!(fs::read(&backup_path)?, b"undo-new\n", "backup keeps the bytes before undo");
        assert!(fx.stderr().contains(backup), "log must name the backup: {}", fx.stderr());
    }
    Ok(())
}

/// Spec §12.3 "Files": a fresh spool whose transfer metadata cannot be
/// written is removed on Windows (its staging directory name is unique, so a
/// retry would never clean it up). `put.begin` fails, no `.ych-spool-*`
/// directory remains, and after the blocking directory is gone a retry
/// succeeds.
#[test]
fn put_begin_meta_failure_leaves_no_spool() -> R {
    let fx = Fixture::start(&[])?;
    let target = fx.work("meta-fail.bin");
    let data = pattern(200, 0x77);
    let args = begin_args(&target, &data);
    let begin = fx.call("put.begin", &args)?;
    assert_eq!(err_code(&begin), None, "{begin}");
    let xfer = begin["xfer"].as_str().ok_or("missing xfer")?.to_owned();
    let aborted = fx.call("put.abort", &json!({"xfer": xfer}))?;
    assert_eq!(aborted["aborted"], true, "{aborted}");
    assert!(ych_entries(&fx.state)?.is_empty(), "abort removes the spool and its directory");
    let meta_path = fx.state.join("xfer").join(format!("{xfer}.json"));
    fs::create_dir(&meta_path)?;
    let failed = fx.call("put.begin", &args)?;
    assert!(err_code(&failed).is_some(), "put.begin must fail when metadata cannot be written: {failed}");
    assert!(
        ych_entries(&fx.state)?.is_empty(),
        "a failed put.begin must leave no spool directory: {:?}",
        ych_entries(&fx.state)?
    );
    fs::remove_dir(&meta_path)?;
    let retried = fx.call("put.begin", &args)?;
    assert_eq!(err_code(&retried), None, "{retried}");
    assert_eq!(retried["xfer"], xfer.as_str(), "same transfer id");
    Ok(())
}
