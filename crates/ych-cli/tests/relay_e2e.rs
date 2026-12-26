//! End-to-end integration tests for the P6 WSS pairing relay.
//!
//! Spawns a real `ych_relay::RelayServer`, a relay-only `ych_server` daemon
//! (no `[[listen]]` TCP ports), and a real `ych_client::Client` talking
//! end-to-end Ed25519 mTLS through the relay.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use tempfile::TempDir;
use tokio::sync::oneshot;
use tokio::time::Instant;
use ych_auth::Identity;
use ych_client::{CallError, Client, ClientConfig, HostEntry};
use ych_proto::fs::{FsReadArgs, FsReadBytesArgs, FsReadResult, FsWriteArgs, FsWriteResult};
use ych_proto::{ExecArgs, JobState, WhoamiResult};
use ych_relay::{RelayServer, RelayServerConfig, RoomConfig};

struct RelayHarness {
    _dir: TempDir,
    relay_url: String,
    relay_addr: SocketAddr,
    host_token: String,
    client_token: String,
    host_fp: String,
    client_cert: PathBuf,
    client_key: PathBuf,
    work_dir: PathBuf,
    relay_stop: Option<oneshot::Sender<()>>,
    daemon_task: tokio::task::JoinHandle<()>,
}

impl Drop for RelayHarness {
    fn drop(&mut self) {
        self.daemon_task.abort();
        if let Some(tx) = self.relay_stop.take() {
            let _ = tx.send(());
        }
    }
}

fn relay_server_cfg(addr: SocketAddr, host_tok: &str, client_tok: &str) -> RelayServerConfig {
    RelayServerConfig {
        listen: addr,
        cert: None,
        key: None,
        rooms: vec![RoomConfig {
            name: "e2e".to_owned(),
            host_token: Some(host_tok.to_owned()),
            host_token_sha256: None,
            client_token: Some(client_tok.to_owned()),
            client_token_sha256: None,
        }],
        max_connections: 64,
        max_waiting_hosts_per_room: 8,
        max_waiting_clients_per_room: 16,
        ping_interval_s: 5,
        host_wait_timeout_s: 60,
        client_wait_timeout_s: 5,
        idle_timeout_s: 60,
    }
}

fn write_identity(dir: &Path, prefix: &str, id: &Identity) -> Result<(PathBuf, PathBuf)> {
    let cert = dir.join(format!("{prefix}.cert.pem"));
    let key = dir.join(format!("{prefix}.key.pem"));
    std::fs::write(&cert, &id.cert_pem)?;
    std::fs::write(&key, &id.key_pem)?;
    Ok((cert, key))
}

impl RelayHarness {
    async fn start() -> Result<Self> {
        let dir = TempDir::new()?;
        let root = dir.path();
        let host_token = ych_auth::bearer::generate()?;
        let client_token = ych_auth::bearer::generate()?;

        let server = RelayServer::bind(relay_server_cfg("127.0.0.1:0".parse()?, &host_token, &client_token)).await?;
        let relay_addr = server.local_addr();
        let relay_url = format!("ws://{relay_addr}/v1/relay");
        let (relay_stop_tx, relay_stop_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = server
                .run_until(async {
                    let _ = relay_stop_rx.await;
                })
                .await;
        });

        let host_id = Identity::generate()?;
        let client_id = Identity::generate()?;
        let host_fp = host_id.fingerprint()?;
        let client_fp = client_id.fingerprint()?;

        let (host_cert, host_key) = write_identity(root, "host", &host_id)?;
        let (client_cert, client_key) = write_identity(root, "client", &client_id)?;
        let authorized = root.join("authorized_clients");
        std::fs::write(&authorized, format!("{client_fp} name=e2e-client role=admin\n"))?;

        // Leave `state_dir` uncreated so `ychd` creates it with the private DACL on Windows (W-05).
        let state_dir = root.join("state");
        let work_dir = root.join("work");
        std::fs::create_dir_all(&work_dir)?;

        let shim_exe = PathBuf::from(env!("CARGO_BIN_EXE_ych"));
        let daemon_toml = root.join("daemon.toml");
        let toml_body = format!(
            "name = 'relay-host'\n             state_dir = '{}'\n             cert = '{}'\n             key = '{}'\n             authorized_clients = '{}'\n             shim_exe = '{}'\n             [[relay]]\n             url = '{}'\n             token = '{}'\n             room = 'e2e'\n             standby = 2\n",
            state_dir.display(),
            host_cert.display(),
            host_key.display(),
            authorized.display(),
            shim_exe.display(),
            relay_url,
            host_token,
        );
        std::fs::write(&daemon_toml, toml_body)?;

        let (ready_tx, ready_rx) = oneshot::channel::<Result<()>>();
        let daemon_task = tokio::spawn(async move {
            let ready_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(ready_tx)));
            let ready_tx_cb = std::sync::Arc::clone(&ready_tx);
            let res = ych_server::run_with_ready(
                &daemon_toml,
                move || {
                    if let Some(tx) = ready_tx_cb.lock().expect("ready_tx lock").take() {
                        let _ = tx.send(Ok(()));
                    }
                },
                |_| {},
            )
            .await;
            if let Err(err) = res
                && let Some(tx) = ready_tx.lock().expect("ready_tx lock").take()
            {
                let _ = tx.send(Err(err));
            }
        });

        tokio::time::timeout(Duration::from_secs(10), ready_rx)
            .await
            .map_err(|_| anyhow::anyhow!("daemon did not become ready"))???;
        // Brief pause so standby outbound connections register on the relay.
        tokio::time::sleep(Duration::from_millis(150)).await;

        Ok(Self {
            _dir: dir,
            relay_url,
            relay_addr,
            host_token,
            client_token,
            host_fp,
            client_cert,
            client_key,
            work_dir,
            relay_stop: Some(relay_stop_tx),
            daemon_task,
        })
    }

    fn client_with(
        &self,
        cert: PathBuf,
        key: PathBuf,
        fp: String,
        relay_token: String,
        room: Option<String>,
    ) -> Result<Client> {
        let mut hosts = BTreeMap::new();
        hosts.insert(
            "r".to_owned(),
            HostEntry {
                fp,
                relay: Some(self.relay_url.clone()),
                relay_token: Some(relay_token),
                relay_room: room,
                ..HostEntry::default()
            },
        );
        let cfg = ClientConfig { budget_s: Some(30), preconnect: None, cert, key, hosts };
        Client::new(&cfg, "r", Instant::now() + Duration::from_secs(30))
    }

    fn client(&self) -> Result<Client> {
        self.client_with(
            self.client_cert.clone(),
            self.client_key.clone(),
            self.host_fp.clone(),
            self.client_token.clone(),
            Some("e2e".to_owned()),
        )
    }
}

#[tokio::test]
async fn relay_end_to_end_whoami_exec_wait_and_files() -> Result<()> {
    let h = RelayHarness::start().await?;
    let client = h.client()?;

    // 1. whoami
    let who: WhoamiResult = client.call("whoami", &serde_json::json!({})).await?;
    assert_eq!(who.host, "relay-host");

    // 2. Short exec
    let short = client
        .exec(ExecArgs {
            sh: Some("echo hello-via-relay".to_owned()),
            cwd: Some(h.work_dir.display().to_string()),
            ..ExecArgs::default()
        })
        .await?;
    assert_eq!(short.state, JobState::Exited);
    assert_eq!(short.exit.as_ref().and_then(|e| e.code), Some(0));
    let out_text = short.out.view.as_str();
    assert!(out_text.contains("hello-via-relay"), "unexpected output: {out_text:?}");

    // 3. Multi-second exec + explicit job.wait
    let started = client
        .exec_no_wait(ExecArgs {
            sh: Some("sleep 1; echo waited-ok".to_owned()),
            cwd: Some(h.work_dir.display().to_string()),
            ..ExecArgs::default()
        })
        .await?;
    let waited = client.wait(&started.job, None).await?;
    assert_eq!(waited.state, JobState::Exited);
    assert_eq!(waited.exit.as_ref().and_then(|e| e.code), Some(0));
    let waited_text = waited.out.view.as_str();
    assert!(waited_text.contains("waited-ok"), "unexpected waited output: {waited_text:?}");

    // 4. File write, text read, and raw byte read
    let file_path = h.work_dir.join("note.txt").display().to_string();
    let written: FsWriteResult = client
        .call(
            "fs.write",
            &FsWriteArgs { path: file_path.clone(), text: "line1\nline2\n".to_owned(), ..FsWriteArgs::default() },
        )
        .await?;
    assert!(written.size > 0);

    let read_back: FsReadResult =
        client.call("fs.read", &FsReadArgs { path: file_path.clone(), ..FsReadArgs::default() }).await?;
    assert!(read_back.text.contains("line1"));
    assert!(read_back.text.contains("line2"));

    let raw = client.read_bytes(&FsReadBytesArgs { path: file_path, ..FsReadBytesArgs::default() }).await?;
    assert_eq!(raw.data, b"line1\nline2\n");
    Ok(())
}

#[tokio::test]
async fn relay_rejects_unauthorized_token_and_wrong_role() -> Result<()> {
    let h = RelayHarness::start().await?;

    // Wrong token -> 401
    let bad_tok = h.client_with(
        h.client_cert.clone(),
        h.client_key.clone(),
        h.host_fp.clone(),
        "not-a-valid-token".to_owned(),
        Some("e2e".to_owned()),
    )?;
    let err =
        bad_tok.call::<_, WhoamiResult>("whoami", &serde_json::json!({})).await.expect_err("must reject bad token");
    let msg = err.to_string();
    assert!(msg.contains("401"), "expected 401 in error, got: {msg}");

    // Host token used by client -> 403
    let wrong_role = h.client_with(
        h.client_cert.clone(),
        h.client_key.clone(),
        h.host_fp.clone(),
        h.host_token.clone(),
        Some("e2e".to_owned()),
    )?;
    let err = wrong_role
        .call::<_, WhoamiResult>("whoami", &serde_json::json!({}))
        .await
        .expect_err("must reject host token as client");
    let msg = err.to_string();
    assert!(msg.contains("403"), "expected 403 in error, got: {msg}");
    Ok(())
}

#[tokio::test]
async fn relay_enforces_end_to_end_mtls_independent_of_relay() -> Result<()> {
    let h = RelayHarness::start().await?;

    // 1. Valid relay token, but unauthorized client Ed25519 certificate -> rejected by ychd (401)
    let rogue_dir = TempDir::new()?;
    let rogue_id = Identity::generate()?;
    let (rogue_cert, rogue_key) = write_identity(rogue_dir.path(), "rogue", &rogue_id)?;
    let rogue_client =
        h.client_with(rogue_cert, rogue_key, h.host_fp.clone(), h.client_token.clone(), Some("e2e".to_owned()))?;
    let err = rogue_client
        .call::<_, WhoamiResult>("whoami", &serde_json::json!({}))
        .await
        .expect_err("unauthorized client cert must be rejected by ychd");
    assert!(matches!(err, CallError::Api { status: 401, .. }), "expected API 401 from ychd, got: {err:?}");

    // 2. Valid relay token and authorized client cert, but wrong pinned server fp -> rejected by TLS pin
    let fake_fp = Identity::generate()?.fingerprint()?;
    let bad_pin = h.client_with(
        h.client_cert.clone(),
        h.client_key.clone(),
        fake_fp,
        h.client_token.clone(),
        Some("e2e".to_owned()),
    )?;
    let err = bad_pin
        .call::<_, WhoamiResult>("whoami", &serde_json::json!({}))
        .await
        .expect_err("wrong server fingerprint must fail TLS pinning");
    assert!(matches!(err, CallError::Transport(_)), "expected TLS transport failure for wrong server fp, got: {err:?}");
    Ok(())
}

#[tokio::test]
async fn relay_reconnects_after_relay_restart() -> Result<()> {
    let mut h = RelayHarness::start().await?;

    // Initial request succeeds
    let who1: WhoamiResult = h.client()?.call("whoami", &serde_json::json!({})).await?;
    assert_eq!(who1.host, "relay-host");

    // Stop the relay completely
    if let Some(tx) = h.relay_stop.take() {
        let _ = tx.send(());
    }
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Restart a fresh relay on the exact same address
    let server2 = RelayServer::bind(relay_server_cfg(h.relay_addr, &h.host_token, &h.client_token)).await?;
    let (stop2_tx, stop2_rx) = oneshot::channel::<()>();
    h.relay_stop = Some(stop2_tx);
    tokio::spawn(async move {
        let _ = server2
            .run_until(async {
                let _ = stop2_rx.await;
            })
            .await;
    });

    // Wait for ychd's backoff reconnect loop to establish a new standby connection
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let c = h.client()?;
        if let Ok(who2) = c.call::<_, WhoamiResult>("whoami", &serde_json::json!({})).await {
            assert_eq!(who2.host, "relay-host");
            break;
        }
        anyhow::ensure!(Instant::now() < deadline, "daemon did not reconnect to restarted relay in time");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(())
}

fn free_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn run_ych(args: &[&str]) -> Result<std::process::Output> {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ych")).args(args).output()?;
    Ok(out)
}

fn stdout_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_ych(args: &[&str]) -> Result<ChildGuard> {
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_ych"))
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    Ok(ChildGuard(child))
}

#[test]
fn relay_setup_init_refuses_overwrite_and_duplicate_room() -> Result<()> {
    let dir = TempDir::new()?;
    let cfg = dir.path().join("relay.toml");
    let cfg_s = cfg.to_string_lossy().into_owned();
    let first = run_ych(&["relay", "init", "--url", "wss://relay.example.com/v1/relay", "--config", &cfg_s])?;
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let text = stdout_of(&first);
    assert!(text.contains("ych relay"), "{text}");
    assert!(text.contains("ych up --relay ych-relay-v1,"), "{text}");
    let again = run_ych(&["relay", "init", "--url", "wss://relay.example.com/v1/relay", "--config", &cfg_s])?;
    assert!(!again.status.success());
    let added = run_ych(&[
        "relay",
        "add-room",
        "--config",
        &cfg_s,
        "--url",
        "wss://relay.example.com/v1/relay",
        "--room",
        "other",
    ])?;
    assert!(added.status.success(), "{}", String::from_utf8_lossy(&added.stderr));
    let dup = run_ych(&[
        "relay",
        "add-room",
        "--config",
        &cfg_s,
        "--url",
        "wss://relay.example.com/v1/relay",
        "--room",
        "other",
    ])?;
    assert!(!dup.status.success());
    let public = run_ych(&[
        "relay",
        "init",
        "--url",
        "ws://relay.example.com/v1/relay",
        "--config",
        &dir.path().join("bad.toml").to_string_lossy(),
    ])?;
    assert!(!public.status.success());
    Ok(())
}

#[test]
fn relay_setup_three_steps_without_handwritten_toml() -> Result<()> {
    let dir = TempDir::new()?;
    let root = dir.path();
    let port = free_port()?;
    let relay_cfg = root.join("relay.toml");
    let relay_cfg_s = relay_cfg.to_string_lossy().into_owned();
    let url = format!("ws://127.0.0.1:{port}");
    let listen = format!("127.0.0.1:{port}");
    let init = run_ych(&["relay", "init", "--url", &url, "--listen", &listen, "--config", &relay_cfg_s])?;
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let init_text = stdout_of(&init);
    let invite = init_text
        .lines()
        .find_map(|l| l.trim().strip_prefix("ych up --relay "))
        .ok_or_else(|| anyhow::anyhow!("no invite in: {init_text}"))?
        .to_owned();
    let host_token = invite.split(',').nth(3).unwrap_or("").to_owned();
    assert!(!host_token.is_empty());

    let _relay = spawn_ych(&["relay", &relay_cfg_s])?;
    std::thread::sleep(Duration::from_millis(300));

    let daemon_toml = root.join("host").join("daemon.toml");
    if let Some(parent) = daemon_toml.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let daemon_s = daemon_toml.to_string_lossy().into_owned();
    let prepared = run_ych(&["pair", "--relay", &invite, "--daemon-config", &daemon_s])?;
    assert!(prepared.status.success(), "{}", String::from_utf8_lossy(&prepared.stderr));

    let _daemon = spawn_ych(&["daemon", "--daemon-config", &daemon_s])?;
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    let code = loop {
        let issued = run_ych(&["pair", "--relay", "--daemon-config", &daemon_s])?;
        let text = stdout_of(&issued);
        if let Some(code) = text.lines().find_map(|l| l.trim().strip_prefix("ych join ")) {
            break code.to_owned();
        }
        if std::time::Instant::now() > deadline {
            return Err(anyhow::anyhow!("no pairing code: {} {}", text, String::from_utf8_lossy(&issued.stderr)));
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(code.starts_with("ychr1,"), "{code}");
    assert!(!code.contains(&host_token), "client pairing code leaked the host token");

    let client_cfg = root.join("client").join("config.toml");
    let client_s = client_cfg.to_string_lossy().into_owned();
    let joined = run_ych(&["--config", &client_s, "join", &code])?;
    assert!(joined.status.success(), "{} {}", stdout_of(&joined), String::from_utf8_lossy(&joined.stderr));
    let saved = std::fs::read_to_string(&client_cfg)?;
    assert!(saved.contains("relay = "), "{saved}");
    assert!(saved.contains("relay_token = "), "{saved}");
    assert!(!saved.contains(&host_token), "client config leaked the host token");

    let ran = run_ych(&["--config", &client_s, "x", "ych", "--", "echo", "setup-ok"])?;
    let out = stdout_of(&ran);
    assert!(ran.status.success(), "{out} {}", String::from_utf8_lossy(&ran.stderr));
    assert!(out.contains("setup-ok"), "{out}");
    Ok(())
}
