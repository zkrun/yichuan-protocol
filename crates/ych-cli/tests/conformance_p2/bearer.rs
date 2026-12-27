use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::p2_harness::*;

/// Review of #29 (rounds 2-3): a host URL with user info, including forms
/// the URL parser normalises (`https:///u:p@h`), is refused before any
/// request, and no command prints the password: `hosts`, `doctor`,
/// `whoami` (spec §6: neither mode sends Authorization: Basic).
#[test]
fn host_url_user_info_is_never_printed() -> Res<()> {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("config.toml");
    std::fs::write(
        &cfg,
        "budget_s = 5\n[hosts.plain]\nurl = \"https://u:synthpwA@127.0.0.1:1\"\n\
         [hosts.tri]\nurl = \"https:///u:synthpwB@127.0.0.1:1\"\n\
         [hosts.bslash]\nurl = 'https:\\\\u:synthpwC@127.0.0.1:1'\n\
         [hosts.noslash]\nurl = 'https:u:synthpwD@127.0.0.1:1'\n\
         [hosts.proxbs]\nurl = \"https://127.0.0.1:1\"\nproxy = 'http:\\\\u:synthpwE@127.0.0.1:1'\n\
         [hosts.proxbare]\nurl = \"https://127.0.0.1:1\"\nproxy = 'u:synthpwF@127.0.0.1:1'\n",
    )?;
    let cfg_arg = cfg.to_str().ok_or("non-utf8 path")?;
    let runs: [&[&str]; 12] = [
        &["hosts"],
        &["--json", "hosts"],
        &["doctor", "plain"],
        &["doctor", "tri"],
        &["doctor", "bslash"],
        &["doctor", "noslash"],
        &["doctor", "proxbs"],
        &["doctor", "proxbare"],
        &["whoami", "plain"],
        &["whoami", "tri"],
        &["whoami", "bslash"],
        &["whoami", "noslash"],
    ];
    for args in runs {
        let out = Command::new(YCH).arg("--config").arg(cfg_arg).args(args).env_remove("YCH_TOKEN").output()?;
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!text.contains("synthpw"), "{args:?} printed the URL password: {text}");
        if args[0] == "doctor" && args[1].starts_with("prox") {
            assert!(text.contains("***@127.0.0.1:1"), "{args:?} must show the redacted proxy: {text}");
        }
        if args[0] == "whoami" {
            assert!(!out.status.success(), "{args:?} must refuse the URL");
            assert!(text.contains("user info"), "{args:?}: {text}");
        }
    }
    Ok(())
}

/// Review of #39 split (medium 2): a proxy URL that parses but has no
/// host makes reqwest's error chain embed the raw URL, password included.
/// `whoami` must print only the redacted proxy and a fixed category, for
/// an explicit proxy in both modes and a proxy environment variable
/// (spec §4 item 4, §14.2).
#[test]
fn invalid_proxy_password_is_not_printed() -> Res<()> {
    let dir = tempfile::tempdir()?;
    let client_dir = dir.path().join("client");
    std::fs::create_dir_all(&client_dir)?;
    let fp = keygen(&client_dir, "client")?;
    let marker = "{{SECRET_jm4m7k2p}}";
    let cfg = client_dir.join("config.toml");
    std::fs::write(
        &cfg,
        format!(
            "budget_s = 5\ncert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n\
             [hosts.bearer_bad]\nurl = \"https://127.0.0.1:1\"\nproxy = \"http://u:{marker}@\"\n\
             [hosts.key_bad]\nurl = \"https://127.0.0.1:1\"\nfp = \"{fp}\"\nproxy = \"u:{marker}@\"\n\
             [hosts.env_bad]\nurl = \"https://bad-proxy-host.example.invalid\"\n"
        ),
    )?;
    let cfg_arg = cfg.to_str().ok_or("non-utf8 path")?;
    for host in ["bearer_bad", "key_bad"] {
        let out =
            Command::new(YCH).arg("--config").arg(cfg_arg).args(["whoami", host]).env_remove("YCH_TOKEN").output()?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "whoami {host} must fail");
        assert!(stderr.contains("bad proxy"), "whoami {host}: {stderr}");
        assert!(stderr.contains("invalid or unsupported proxy URL"), "whoami {host}: {stderr}");
        assert!(
            stderr.contains("***@") || stderr.contains("<url not shown>"),
            "whoami {host} must show the redacted proxy: {stderr}"
        );
        assert!(!stderr.contains(marker) && !stdout.contains(marker), "whoami {host} echoed password: {stderr}");
    }
    let out = Command::new(YCH)
        .arg("--config")
        .arg(cfg_arg)
        .args(["whoami", "env_bad"])
        .env_remove("YCH_TOKEN")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("all_proxy")
        .env("ALL_PROXY", format!("u:{marker}@"))
        .output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "whoami env_bad must fail");
    assert!(stderr.contains("bad ALL_PROXY"), "whoami env_bad: {stderr}");
    assert!(stderr.contains("invalid or unsupported proxy URL"), "whoami env_bad: {stderr}");
    assert!(
        !stderr.contains(marker) && !String::from_utf8_lossy(&out.stdout).contains(marker),
        "env proxy echoed password: {stderr}"
    );
    Ok(())
}

fn is_valid_token(tok: &str) -> bool {
    tok.strip_prefix("ych_").is_some_and(|b| b.len() == 52 && b.bytes().all(|c| matches!(c, b'a'..=b'z' | b'2'..=b'7')))
}

fn issue_token(h: &Harness, name: &str, extra: &[&str]) -> Res<String> {
    let out_path = h.work(&format!("tok-{name}.txt"));
    let out_str = out_path.to_str().ok_or("non-utf8 path")?.to_owned();
    let mut args = vec!["token", "new", name, "--out", &out_str];
    args.extend_from_slice(extra);
    let out = h.ych_local(&args)?;
    assert!(
        out.status.success(),
        "token new failed: {} / {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let token = std::fs::read_to_string(&out_path)?.trim().to_owned();
    assert!(is_valid_token(&token), "bad token format: {token:?}");
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&token), "token leaked to stdout");
    assert!(!String::from_utf8_lossy(&out.stderr).contains(&token), "token leaked to stderr");
    Ok(token)
}

/// Minimal HTTP/1.1 forwarding proxy that verifies the client sent no
/// `Authorization` header, injects `Authorization: Bearer <token>`, and
/// relays one request to `127.0.0.1:<target_port>` (acceptance B0).
fn spawn_injecting_proxy(
    target_port: u16,
    injected_token: String,
) -> Res<(u16, Arc<AtomicBool>, std::thread::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let client_sent_auth = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&client_sent_auth);
    let handle = std::thread::spawn(move || {
        let Ok((mut client, _)) = listener.accept() else { return };
        let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let head_end = loop {
            let Ok(n) = client.read(&mut tmp) else { return };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let mut lines = head.split("\r\n");
        let Some(req_line) = lines.next() else { return };
        let mut parts = req_line.splitn(3, ' ');
        let (Some(method), Some(target), Some(ver)) = (parts.next(), parts.next(), parts.next()) else { return };
        let path = if let Some(rest) = target.strip_prefix("http://") {
            rest.find('/').map_or("/", |i| &rest[i..])
        } else {
            target
        };
        let mut content_len: usize = 0;
        let mut fwd_headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("authorization") {
                    flag.store(true, Ordering::SeqCst);
                    continue;
                }
                if k.eq_ignore_ascii_case("proxy-connection") || k.eq_ignore_ascii_case("connection") {
                    continue;
                }
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
                fwd_headers.push(format!("{k}: {}", v.trim()));
            }
        }
        let mut body = buf[head_end + 4..].to_vec();
        while body.len() < content_len {
            let Ok(n) = client.read(&mut tmp) else { return };
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", target_port)) else { return };
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut out = format!("{method} {path} {ver}\r\n");
        for h in &fwd_headers {
            out.push_str(h);
            out.push_str("\r\n");
        }
        out.push_str(&format!("Authorization: Bearer {injected_token}\r\nConnection: close\r\n\r\n"));
        if upstream.write_all(out.as_bytes()).is_err() || upstream.write_all(&body).is_err() {
            return;
        }
        let mut resp = Vec::new();
        let _ = upstream.read_to_end(&mut resp);
        let _ = client.write_all(&resp);
    });
    Ok((port, client_sent_auth, handle))
}

/// Minimal HTTP CONNECT proxy that records whether `CONNECT` arrived and
/// forwards the tunnel to `127.0.0.1:<target_port>`.
fn spawn_connect_proxy(target_port: u16) -> Res<(u16, Arc<AtomicBool>, std::thread::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let saw_connect = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&saw_connect);
    let handle = std::thread::spawn(move || {
        let Ok((mut client, _)) = listener.accept() else { return };
        let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let head_end = loop {
            let Ok(n) = client.read(&mut tmp) else { return };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]);
        if !head.starts_with("CONNECT ") {
            return;
        }
        flag.store(true, Ordering::SeqCst);
        let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", target_port)) else { return };
        if client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() {
            return;
        }
        let extra = &buf[head_end + 4..];
        if !extra.is_empty() && upstream.write_all(extra).is_err() {
            return;
        }
        let (Ok(mut c_in), Ok(mut u_out)) = (client.try_clone(), upstream.try_clone()) else { return };
        let t = std::thread::spawn(move || {
            let _ = std::io::copy(&mut c_in, &mut u_out);
            let _ = u_out.shutdown(std::net::Shutdown::Write);
        });
        let _ = std::io::copy(&mut upstream, &mut client);
        let _ = client.shutdown(std::net::Shutdown::Write);
        let _ = t.join();
    });
    Ok((port, saw_connect, handle))
}

fn write_bearer_config(path: &Path, name: &str, url: &str, host_id: Option<&str>, proxy: Option<&str>) -> R {
    let mut cfg = format!("budget_s = 15\n[hosts.{name}]\nurl = \"{url}\"\n");
    if let Some(id) = host_id {
        cfg.push_str(&format!("host_id = \"{id}\"\n"));
    }
    if let Some(p) = proxy {
        cfg.push_str(&format!("proxy = \"{p}\"\n"));
    }
    std::fs::write(path, cfg)?;
    Ok(())
}

/// B0 locally: a valid token works over the plain loopback listener;
/// a wrong token, a token from another host's file, an expired token and
/// a revoked token (line removed while the daemon runs) all get 401.
#[test]
fn bearer_tokens_401() -> R {
    let h_a = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let h_b = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let bp = h_a.bearer_port.ok_or("missing bearer port")?;

    let tok_a = issue_token(&h_a, "alice", &[])?;
    let tok_ro = issue_token(&h_a, "viewer", &["--role", "ro"])?;
    let tok_b = issue_token(&h_b, "other", &[])?;

    // Valid token succeeds over plain loopback HTTP (spec §5.2, §5.3, §6.6, §8).
    let auth_a = format!("Bearer {tok_a}");
    let ok = http_plain(bp, "GET", "/v1/whoami", &[("Authorization", &auth_a)], b"")?;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.header("cache-control"), Some("no-store"));
    let body = ok.json()?;
    assert_eq!(body["host"], "t");
    assert_eq!(body["proto"], "ych/1");
    assert_eq!(body["rev"], ych_proto::REV);
    let host_id = body["host_id"].as_str().ok_or("missing host_id")?.to_owned();
    assert!(ych_proto::is_host_id(&host_id), "bad host_id: {host_id}");

    // Missing, malformed, wrong, other-host, and expired tokens all get 401
    // with the exact same error message (spec §6.6).
    let missing = http_plain(bp, "GET", "/v1/whoami", &[], b"")?;
    assert_eq!(missing.status, 401);
    let missing_json = missing.json()?;
    assert_eq!(err_code(&missing_json), Some("unauthorized"));
    let unauth_msg = missing_json["error"]["msg"].as_str().ok_or("missing msg")?.to_owned();

    let wrong_tok = format!("Bearer ych_{}", "a".repeat(52));
    let other_tok = format!("Bearer {tok_b}");
    for (label, headers) in [
        ("basic_scheme", vec![("Authorization", "Basic dGVzdDp0ZXN0")]),
        ("empty_bearer", vec![("Authorization", "Bearer ")]),
        ("spaces_in_token", vec![("Authorization", "Bearer tok extra")]),
        ("duplicate_header", vec![("Authorization", auth_a.as_str()), ("Authorization", auth_a.as_str())]),
        ("wrong_token", vec![("Authorization", wrong_tok.as_str())]),
        ("other_host_token", vec![("Authorization", other_tok.as_str())]),
    ] {
        let r = http_plain(bp, "GET", "/v1/whoami", &headers, b"")?;
        let j = r.json()?;
        assert_eq!(r.status, 401, "{label}: {j}");
        assert_eq!(err_code(&j), Some("unauthorized"), "{label}: {j}");
        assert_eq!(j["error"]["msg"].as_str(), Some(unauth_msg.as_str()), "{label}: message differed: {j}");
    }

    // Expired token (expires=1 in Unix seconds) gets the same 401 (spec §6.6).
    let tok_exp = ych_auth::bearer::generate()?;
    let mut tokens_txt = std::fs::read_to_string(h_a.host_dir().join("tokens"))?;
    tokens_txt.push_str(&format!("sha256:{} name=expired expires=1\n", sha256_hex(tok_exp.as_bytes())));
    std::fs::write(h_a.host_dir().join("tokens"), tokens_txt)?;
    let exp_hdr = format!("Bearer {tok_exp}");
    let r_exp = http_plain(bp, "GET", "/v1/whoami", &[("Authorization", &exp_hdr)], b"")?;
    let j_exp = r_exp.json()?;
    assert_eq!(r_exp.status, 401, "{j_exp}");
    assert_eq!(err_code(&j_exp), Some("unauthorized"));
    assert_eq!(j_exp["error"]["msg"].as_str(), Some(unauth_msg.as_str()));

    // Role `ro` allows read ops and rejects non-read ops with 403 (spec §6.5, §6.6, §5.10).
    let auth_ro = format!("Bearer {tok_ro}");
    let ro_ok = http_plain(bp, "GET", "/v1/whoami", &[("Authorization", &auth_ro)], b"")?;
    assert_eq!(ro_ok.status, 200);
    let ro_forbid = http_plain(
        bp,
        "POST",
        "/v1/session.open",
        &[("Authorization", &auth_ro), ("Content-Type", "application/json")],
        br#"{"name":"s1"}"#,
    )?;
    assert_eq!(ro_forbid.status, 403);
    assert_eq!(err_code(&ro_forbid.json()?), Some("forbidden"));

    // Live revocation via `ych token revoke` applies from the next request
    // without restarting the daemon (spec §6.6).
    let rev = h_a.ych_local(&["token", "revoke", "alice"])?;
    assert!(rev.status.success(), "revoke failed: {}", String::from_utf8_lossy(&rev.stderr));
    let after_rev = http_plain(bp, "GET", "/v1/whoami", &[("Authorization", &auth_a)], b"")?;
    let j_rev = after_rev.json()?;
    assert_eq!(after_rev.status, 401, "{j_rev}");
    assert_eq!(err_code(&j_rev), Some("unauthorized"));
    assert_eq!(j_rev["error"]["msg"].as_str(), Some(unauth_msg.as_str()));

    let list = h_a.ych_local(&["token", "list"])?;
    assert!(list.status.success());
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(list_out.contains("viewer"), "{list_out}");
    assert!(!list_out.contains("alice"), "{list_out}");

    // Acceptance B0: local header-injecting proxy simulates the platform.
    // Client holds no keys and sends no Authorization; proxy injects token.
    let tok_proxy = issue_token(&h_a, "platform", &[])?;
    let (proxy_port, sent_auth, proxy_thread) = spawn_injecting_proxy(bp, tok_proxy.clone())?;
    let bearer_cfg = h_a.work("bearer-client.toml");
    write_bearer_config(
        &bearer_cfg,
        "cf",
        &format!("http://127.0.0.1:{bp}"),
        None,
        Some(&format!("http://127.0.0.1:{proxy_port}")),
    )?;
    let via_proxy = Command::new(YCH)
        .env("YCH_CONFIG", &bearer_cfg)
        .env_remove("YCH_TOKEN")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args(["--json", "whoami", "cf"])
        .output()?;
    let _ = proxy_thread.join();
    assert!(
        via_proxy.status.success(),
        "B0 proxy call failed: {} / {}",
        String::from_utf8_lossy(&via_proxy.stdout),
        String::from_utf8_lossy(&via_proxy.stderr)
    );
    assert!(!sent_auth.load(Ordering::SeqCst), "bearer client must not send Authorization by default");
    let proxy_json: serde_json::Value = serde_json::from_slice(&via_proxy.stdout)?;
    assert_eq!(proxy_json["host"], "t");
    assert_eq!(proxy_json["host_id"], host_id);

    // Proxy injecting a wrong token causes 401.
    let (bad_proxy_port, _, bad_thread) = spawn_injecting_proxy(bp, format!("ych_{}", "b".repeat(52)))?;
    let bad_bearer_cfg = h_a.work("bearer-client-bad-proxy.toml");
    write_bearer_config(
        &bad_bearer_cfg,
        "cf",
        &format!("http://127.0.0.1:{bp}"),
        None,
        Some(&format!("http://127.0.0.1:{bad_proxy_port}")),
    )?;
    let via_bad = Command::new(YCH)
        .env("YCH_CONFIG", &bad_bearer_cfg)
        .env_remove("YCH_TOKEN")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args(["--json", "whoami", "cf"])
        .output()?;
    let _ = bad_thread.join();
    assert!(!via_bad.status.success());
    assert!(
        String::from_utf8_lossy(&via_bad.stderr).contains("401"),
        "expected 401 error: {}",
        String::from_utf8_lossy(&via_bad.stderr)
    );

    // Loopback http:// without an explicit host proxy bypasses ambient
    // HTTP_PROXY even when NO_PROXY is unset (a proxy cannot reach local loopback).
    let dead_proxy_port = free_port()?;
    let direct_cfg = h_a.work("bearer-client-direct.toml");
    write_bearer_config(&direct_cfg, "local", &format!("http://127.0.0.1:{bp}"), None, None)?;
    let via_direct = Command::new(YCH)
        .env("YCH_CONFIG", &direct_cfg)
        .env("YCH_TOKEN", &tok_proxy)
        .env("HTTP_PROXY", format!("http://127.0.0.1:{dead_proxy_port}"))
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args(["--json", "whoami", "local"])
        .output()?;
    assert!(
        via_direct.status.success(),
        "loopback bearer call should bypass HTTP_PROXY: {} / {}",
        String::from_utf8_lossy(&via_direct.stdout),
        String::from_utf8_lossy(&via_direct.stderr)
    );

    // Key listener MUST NOT accept bearer tokens (spec §6.6): an unauthorized
    // client key presenting YCH_TOKEN still gets 401 from the key listener.
    let rogue_dir = h_a.work("rogue-client");
    std::fs::create_dir_all(&rogue_dir)?;
    let _ = keygen(&rogue_dir, "rogue")?;
    let host_fp = Command::new(YCH).args(["fp"]).arg(h_a.host_dir().join("host.cert.pem")).output()?;
    let host_fp = String::from_utf8(host_fp.stdout)?.trim().to_owned();
    let rogue_cfg = rogue_dir.join("config.toml");
    std::fs::write(
        &rogue_cfg,
        format!(
            "budget_s = 10\ncert = \"rogue.cert.pem\"\nkey = \"rogue.key.pem\"\n\
             [hosts.k]\nurl = \"https://127.0.0.1:{}\"\nfp = \"{host_fp}\"\n",
            h_a.port
        ),
    )?;
    let tok_for_key = issue_token(&h_a, "for-key", &[])?;
    let rogue_out = Command::new(YCH)
        .env("YCH_CONFIG", &rogue_cfg)
        .env("YCH_TOKEN", &tok_for_key)
        .args(["--json", "whoami", "k"])
        .output()?;
    assert!(!rogue_out.status.success());
    assert!(
        String::from_utf8_lossy(&rogue_out.stderr).contains("401"),
        "expected 401 from key listener: {}",
        String::from_utf8_lossy(&rogue_out.stderr)
    );

    // TLS bearer listener (default `tls = true`, no client cert) via
    // HTTPS_PROXY + SSL_CERT_FILE (spec §5.2, §6.6, design §2.3).
    let tls_dir = tempfile::tempdir()?;
    let tls_host = tls_dir.path().join("host");
    std::fs::create_dir_all(&tls_host)?;
    let _ = keygen(&tls_host, "host")?;
    let tls_port = free_port()?;
    let tok_tls = ych_auth::bearer::generate()?;
    std::fs::write(tls_host.join("authorized_clients"), "")?;
    std::fs::write(tls_host.join("tokens"), format!("sha256:{} name=tls\n", sha256_hex(tok_tls.as_bytes())))?;
    let tls_daemon_cfg = tls_host.join("daemon.toml");
    std::fs::write(
        &tls_daemon_cfg,
        format!(
            "name = \"tls-host\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
             authorized_clients = \"authorized_clients\"\ntokens = \"tokens\"\n\
             [[listen]]\naddr = \"127.0.0.1:{tls_port}\"\nauth = \"bearer\"\n"
        ),
    )?;
    let mut tls_daemon =
        Command::new(YCH).arg("daemon").arg(&tls_daemon_cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", tls_port)).is_err() {
        if Instant::now() > deadline {
            let _ = tls_daemon.kill();
            let _ = tls_daemon.wait();
            return Err("TLS bearer daemon did not start".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let tls_client_cfg = tls_dir.path().join("client.toml");
    std::fs::write(&tls_client_cfg, format!("budget_s = 6\n[hosts.tls-cf]\nurl = \"https://ych:{tls_port}\"\n"))?;

    // Bad SSL_CERT_FILE fails loudly before connecting (client honors SSL_CERT_FILE).
    let bad_ca = Command::new(YCH)
        .env("YCH_CONFIG", &tls_client_cfg)
        .env("SSL_CERT_FILE", tls_dir.path().join("nonexistent-ca.pem"))
        .args(["--json", "whoami", "tls-cf"])
        .output()?;
    assert!(!bad_ca.status.success());
    assert!(
        String::from_utf8_lossy(&bad_ca.stderr).contains("SSL_CERT_FILE"),
        "expected SSL_CERT_FILE error: {}",
        String::from_utf8_lossy(&bad_ca.stderr)
    );

    // HTTPS_PROXY is honored: client sends CONNECT through the proxy to the
    // TLS bearer listener (untrusted self-signed leaf cert is still rejected).
    let (connect_port, saw_connect, connect_thread) = spawn_connect_proxy(tls_port)?;
    let tls_untrusted = Command::new(YCH)
        .env("YCH_CONFIG", &tls_client_cfg)
        .env("HTTPS_PROXY", format!("http://127.0.0.1:{connect_port}"))
        .env_remove("SSL_CERT_FILE")
        .env("YCH_TOKEN", &tok_tls)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args(["--json", "whoami", "tls-cf"])
        .output()?;
    let _ = connect_thread.join();
    let _ = tls_daemon.kill();
    let _ = tls_daemon.wait();

    assert!(saw_connect.load(Ordering::SeqCst), "bearer HTTPS client must route through HTTPS_PROXY");
    assert!(!tls_untrusted.status.success(), "TLS bearer with untrusted cert must fail verification");
    Ok(())
}

/// whoami/hello return the same host_id; a request with a different
/// `Ych-Expected-Host` gets 409 host_mismatch and has no effect (exec does
/// not run); a matching header succeeds; no header succeeds.
#[test]
fn host_id_mismatch_409() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let tok = issue_token(&h, "hostid", &[])?;
    let auth = format!("Bearer {tok}");

    // whoami and hello return the same valid host_id (spec §8).
    let w_key = h.call("whoami", &serde_json::json!({}))?;
    let hi_key = h.call("hello", &serde_json::json!({}))?;
    let host_id = w_key["host_id"].as_str().ok_or("missing whoami host_id")?.to_owned();
    assert!(ych_proto::is_host_id(&host_id), "bad host_id: {host_id}");
    assert_eq!(hi_key["host_id"].as_str(), Some(host_id.as_str()));

    let w_bearer = http_plain(bp, "GET", "/v1/whoami", &[("Authorization", &auth)], b"")?.json()?;
    let hi_bearer = http_plain(bp, "GET", "/v1/hello", &[("Authorization", &auth)], b"")?.json()?;
    assert_eq!(w_bearer["host_id"].as_str(), Some(host_id.as_str()));
    assert_eq!(hi_bearer["host_id"].as_str(), Some(host_id.as_str()));

    // Matching header succeeds; absent header succeeds (spec §5.9).
    let ok_match = http_plain(
        bp,
        "GET",
        "/v1/whoami",
        &[("Authorization", &auth), (ych_proto::headers::EXPECTED_HOST, &host_id)],
        b"",
    )?;
    assert_eq!(ok_match.status, 200);

    // Multiple Ych-Expected-Host headers → 400 bad_request (spec §5.9).
    let dup = http_plain(
        bp,
        "GET",
        "/v1/whoami",
        &[
            ("Authorization", &auth),
            (ych_proto::headers::EXPECTED_HOST, &host_id),
            (ych_proto::headers::EXPECTED_HOST, &host_id),
        ],
        b"",
    )?;
    assert_eq!(dup.status, 400);
    assert_eq!(err_code(&dup.json()?), Some("bad_request"));

    // Mismatched Ych-Expected-Host on exec → 409 host_mismatch with
    // detail {host, host_id}, and exec MUST NOT run (spec §5.9, §5.10).
    let wrong_id = if host_id == "0".repeat(32) { "1".repeat(32) } else { "0".repeat(32) };
    let marker = h.work("must-not-exist");
    let exec_body = serde_json::to_vec(&serde_json::json!({
        "sh": format!("touch '{}'", marker.display()),
        "wait_ms": 5000,
    }))?;
    let ulid = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let mismatch = http_plain(
        bp,
        "POST",
        "/v1/exec",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            (ych_proto::headers::IDEMPOTENCY_KEY, ulid),
            (ych_proto::headers::EXPECTED_HOST, &wrong_id),
        ],
        &exec_body,
    )?;
    let mj = mismatch.json()?;
    assert_eq!(mismatch.status, 409, "{mj}");
    assert_eq!(err_code(&mj), Some("host_mismatch"));
    assert_eq!(mj["error"]["detail"]["host"], "t");
    assert_eq!(mj["error"]["detail"]["host_id"], host_id);
    assert!(!marker.exists(), "exec must not run on host_mismatch");
    let jobs = h.call("job.list", &serde_json::json!({}))?;
    assert_eq!(jobs["jobs"].as_array().map(Vec::len), Some(0), "no job should be created: {jobs}");

    // Order of checks (spec §5.10): auth (401) runs before expected host (409).
    let unauth_mismatch = http_plain(
        bp,
        "GET",
        "/v1/whoami",
        &[("Authorization", "Bearer wrong"), (ych_proto::headers::EXPECTED_HOST, &wrong_id)],
        b"",
    )?;
    assert_eq!(unauth_mismatch.status, 401);
    assert_eq!(err_code(&unauth_mismatch.json()?), Some("unauthorized"));

    // Client sends Ych-Expected-Host from config; `ych hosts --relearn HOST`
    // updates it from whoami (ADR-0010).
    let bearer_cfg = h.work("relearn-client.toml");
    write_bearer_config(&bearer_cfg, "b", &format!("http://127.0.0.1:{bp}"), Some(&wrong_id), None)?;
    let fail = Command::new(YCH)
        .env("YCH_CONFIG", &bearer_cfg)
        .env("YCH_TOKEN", &tok)
        .args(["--json", "whoami", "b"])
        .output()?;
    assert!(!fail.status.success());
    assert!(
        String::from_utf8_lossy(&fail.stderr).contains("409"),
        "expected 409 mismatch: {}",
        String::from_utf8_lossy(&fail.stderr)
    );
    let relearn = Command::new(YCH)
        .env("YCH_CONFIG", &bearer_cfg)
        .env("YCH_TOKEN", &tok)
        .args(["hosts", "--relearn", "b"])
        .output()?;
    assert!(
        relearn.status.success(),
        "relearn failed: {} / {}",
        String::from_utf8_lossy(&relearn.stdout),
        String::from_utf8_lossy(&relearn.stderr)
    );
    let saved_cfg = std::fs::read_to_string(&bearer_cfg)?;
    assert!(saved_cfg.contains(&host_id), "relearn did not write host_id: {saved_cfg}");
    let ok_after = Command::new(YCH)
        .env("YCH_CONFIG", &bearer_cfg)
        .env("YCH_TOKEN", &tok)
        .args(["--json", "whoami", "b"])
        .output()?;
    assert!(ok_after.status.success(), "whoami after relearn failed: {}", String::from_utf8_lossy(&ok_after.stderr));
    Ok(())
}

/// host_id survives a daemon restart and changes when the state dir is reset.
#[test]
fn host_id_persists() -> R {
    let mut h = Harness::start()?;
    let id1 = h.call("whoami", &serde_json::json!({}))?["host_id"].as_str().ok_or("missing host_id")?.to_owned();
    assert!(ych_proto::is_host_id(&id1), "bad host_id: {id1}");
    assert_eq!(h.call("hello", &serde_json::json!({}))?["host_id"].as_str(), Some(id1.as_str()));
    assert_eq!(std::fs::read_to_string(h.state_dir().join("host_id"))?.trim(), id1);

    // Survives daemon restart (spec §8).
    h.restart_daemon()?;
    let id2 = h.call("whoami", &serde_json::json!({}))?["host_id"].as_str().ok_or("missing host_id")?.to_owned();
    assert_eq!(id2, id1);
    assert_eq!(h.call("hello", &serde_json::json!({}))?["host_id"].as_str(), Some(id1.as_str()));

    // Deleting state_dir creates a new host_id (spec §8, ADR-0010).
    h.stop_daemon();
    std::fs::remove_dir_all(h.state_dir())?;
    h.start_daemon()?;
    let id3 = h.call("whoami", &serde_json::json!({}))?["host_id"].as_str().ok_or("missing host_id")?.to_owned();
    assert!(ych_proto::is_host_id(&id3), "bad host_id: {id3}");
    assert_ne!(id3, id1, "resetting state_dir must generate a new host_id");
    assert_eq!(h.call("hello", &serde_json::json!({}))?["host_id"].as_str(), Some(id3.as_str()));
    Ok(())
}

/// The daemon refuses to start with `tls = false` on a non-loopback
/// address, and with `tls = false` on a key listener.
#[test]
fn plain_http_bearer_only_on_loopback() -> R {
    let dir = tempfile::tempdir()?;
    let host = dir.path().join("host");
    std::fs::create_dir_all(&host)?;
    let _ = keygen(&host, "host")?;
    std::fs::write(host.join("authorized_clients"), "")?;
    std::fs::write(host.join("tokens"), "")?;
    let port = free_port()?;

    let bad_cases = [
        ("bearer_wildcard_v4", format!("[[listen]]\naddr = \"0.0.0.0:{port}\"\nauth = \"bearer\"\ntls = false\n")),
        ("bearer_non_loopback", format!("[[listen]]\naddr = \"192.0.2.1:{port}\"\nauth = \"bearer\"\ntls = false\n")),
        ("key_loopback_v4", format!("[[listen]]\naddr = \"127.0.0.1:{port}\"\nauth = \"key\"\ntls = false\n")),
        ("key_loopback_v6", format!("[[listen]]\naddr = \"[::1]:{port}\"\ntls = false\n")),
    ];
    for (label, listen) in bad_cases {
        let cfg_path = host.join(format!("daemon-{label}.toml"));
        std::fs::write(
            &cfg_path,
            format!(
                "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
                 authorized_clients = \"authorized_clients\"\ntokens = \"tokens\"\n{listen}"
            ),
        )?;
        let mut child =
            Command::new(YCH).arg("daemon").arg(&cfg_path).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break s;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{label}: daemon did not refuse to start").into());
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert!(!status.success(), "{label}: daemon should have failed to start");
    }

    // Plain loopback bearer starts and serves requests (spec §5.2, §6.6).
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let resp = http_plain(bp, "GET", "/v1/whoami", &[], b"")?;
    assert_eq!(resp.status, 401);
    Ok(())
}

/// P2-19: `ych token` takes its own `--daemon-config` and ignores the client
/// `YCH_CONFIG`; without the flag it reads `$HOME/.config/ych/daemon.toml`.
#[test]
fn token_ignores_client_config_and_uses_daemon_config() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let tokens_path = h.host_dir().join("tokens");
    let before = std::fs::read_to_string(&tokens_path)?.lines().filter(|l| !l.trim().is_empty()).count();

    // YCH_CONFIG points at a client config; --daemon-config must be used instead.
    let out_path = h.work("p2-19-token.txt");
    let out_str = out_path.to_str().ok_or("non-utf8 path")?;
    let daemon_arg = h.daemon_toml().to_string_lossy().into_owned();
    let out = Command::new(YCH)
        .env("YCH_CONFIG", h.client_config())
        .args(["token", "new", "x", "--out", out_str, "--daemon-config", &daemon_arg])
        .stdin(Stdio::null())
        .output()?;
    assert!(out.status.success(), "token new with YCH_CONFIG set failed: {}", String::from_utf8_lossy(&out.stderr));
    let token = std::fs::read_to_string(&out_path)?.trim().to_owned();
    assert!(is_valid_token(&token), "bad token format: {token:?}");
    let tokens_txt = std::fs::read_to_string(&tokens_path)?;
    let after = tokens_txt.lines().filter(|l| !l.trim().is_empty()).count();
    assert_eq!(after, before + 1, "tokens file must gain one line: {tokens_txt}");
    assert!(
        tokens_txt.contains(&format!("sha256:{} name=x", sha256_hex(token.as_bytes()))),
        "new token hash missing from tokens file: {tokens_txt}"
    );

    // Without --daemon-config, token reads $HOME/.config/ych/daemon.toml.
    let home = tempfile::tempdir()?;
    let cfg_dir = home.path().join(".config/ych");
    std::fs::create_dir_all(&cfg_dir)?;
    std::fs::write(
        cfg_dir.join("daemon.toml"),
        "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
         authorized_clients = \"authorized_clients\"\ntokens = \"tokens\"\n\
         [[listen]]\naddr = \"127.0.0.1:1\"\n",
    )?;
    std::fs::write(cfg_dir.join("tokens"), format!("sha256:{} name=home-token\n", sha256_hex(b"home-token")))?;
    let listed = Command::new(YCH)
        .env("HOME", home.path())
        .env_remove("YCH_CONFIG")
        .env_remove("USERPROFILE")
        .args(["token", "list"])
        .stdin(Stdio::null())
        .output()?;
    assert!(
        listed.status.success(),
        "token list with default HOME config failed: {}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let listed_out = String::from_utf8_lossy(&listed.stdout);
    assert!(listed_out.contains("home-token"), "did not read $HOME/.config/ych/daemon.toml: {listed_out}");

    // A missing daemon.toml tells the user to pass --daemon-config.
    let empty_home = tempfile::tempdir()?;
    let missing = Command::new(YCH)
        .env("HOME", empty_home.path())
        .env_remove("YCH_CONFIG")
        .env_remove("USERPROFILE")
        .args(["token", "list"])
        .stdin(Stdio::null())
        .output()?;
    assert!(!missing.status.success(), "token list must fail without daemon.toml");
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("pass --daemon-config"), "missing daemon.toml hint missing: {stderr}");
    Ok(())
}

/// P2-19 round 2: an empty `YCH_CONFIG` counts as unset for both client
/// and host-local commands (explicit paths and the HOME default).
#[test]
fn empty_ych_config_is_ignored() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let tokens_path = h.host_dir().join("tokens");
    std::fs::write(&tokens_path, format!("sha256:{} name=empty-env\n", sha256_hex(b"empty-env")))?;

    // YCH_CONFIG="" with explicit --daemon-config: token list succeeds.
    let daemon_arg = h.daemon_toml().to_string_lossy().into_owned();
    let listed = Command::new(YCH)
        .env("YCH_CONFIG", "")
        .args(["token", "list", "--daemon-config", &daemon_arg])
        .stdin(Stdio::null())
        .output()?;
    assert!(
        listed.status.success(),
        "token list with YCH_CONFIG='' failed: {}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let listed_out = String::from_utf8_lossy(&listed.stdout);
    assert!(listed_out.contains("empty-env"), "token list did not read daemon config: {listed_out}");

    // YCH_CONFIG="" with explicit --config: client command succeeds.
    let client_arg = h.client_config().to_string_lossy().into_owned();
    let hosts = Command::new(YCH)
        .env("YCH_CONFIG", "")
        .args(["hosts", "--config", &client_arg])
        .stdin(Stdio::null())
        .output()?;
    assert!(
        hosts.status.success(),
        "hosts --config with YCH_CONFIG='' failed: {}",
        String::from_utf8_lossy(&hosts.stderr)
    );
    let hosts_out = String::from_utf8_lossy(&hosts.stdout);
    assert!(
        hosts_out.lines().any(|l| l.split_whitespace().next() == Some("t")),
        "hosts output missing host t: {hosts_out}"
    );

    // YCH_CONFIG="" with no flag: token list reads $HOME/.config/ych/daemon.toml.
    let home = tempfile::tempdir()?;
    let cfg_dir = home.path().join(".config/ych");
    std::fs::create_dir_all(&cfg_dir)?;
    std::fs::write(
        cfg_dir.join("daemon.toml"),
        "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
         authorized_clients = \"authorized_clients\"\ntokens = \"tokens\"\n\
         [[listen]]\naddr = \"127.0.0.1:1\"\n",
    )?;
    std::fs::write(cfg_dir.join("tokens"), format!("sha256:{} name=empty-home\n", sha256_hex(b"empty-home")))?;
    let home_listed = Command::new(YCH)
        .env("HOME", home.path())
        .env("YCH_CONFIG", "")
        .env_remove("USERPROFILE")
        .args(["token", "list"])
        .stdin(Stdio::null())
        .output()?;
    assert!(
        home_listed.status.success(),
        "token list with HOME default and YCH_CONFIG='' failed: {}",
        String::from_utf8_lossy(&home_listed.stderr)
    );
    let home_out = String::from_utf8_lossy(&home_listed.stdout);
    assert!(home_out.contains("empty-home"), "did not read $HOME/.config/ych/daemon.toml: {home_out}");
    Ok(())
}

/// The tokens file holds only `sha256:` hashes; `ych token new` never
/// prints the token unless stdout is a terminal (`--out` file is 0600).
#[test]
fn token_file_has_no_plaintext() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let tokens_path = h.host_dir().join("tokens");

    // Non-terminal stdout without `--out` MUST fail and write nothing (spec §6.6).
    let fail = h.ych_local(&["token", "new", "ci"])?;
    assert!(!fail.status.success(), "expected failure when stdout is not a terminal and --out is omitted");
    assert!(!String::from_utf8_lossy(&fail.stdout).contains("ych_"));
    assert!(!String::from_utf8_lossy(&fail.stderr).contains("ych_"));
    assert!(std::fs::read_to_string(&tokens_path)?.trim().is_empty(), "tokens file must remain empty on failure");

    // With `--out`, creates file (0600 on Unix), never prints plaintext,
    // and stores only `sha256:<64 hex>` in the tokens file (spec §6.6).
    let out_path = h.work("ci-token.txt");
    let out_str = out_path.to_str().ok_or("non-utf8 path")?;
    let ok = h.ych_local(&["token", "new", "ci", "--out", out_str])?;
    assert!(ok.status.success(), "token new --out failed: {}", String::from_utf8_lossy(&ok.stderr));
    let token = std::fs::read_to_string(&out_path)?.trim().to_owned();
    assert!(is_valid_token(&token), "bad token format: {token:?}");
    assert!(!String::from_utf8_lossy(&ok.stdout).contains(&token));
    assert!(!String::from_utf8_lossy(&ok.stdout).contains("ych_"));
    assert!(!String::from_utf8_lossy(&ok.stderr).contains(&token));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "token --out file must be 0600, got {mode:o}");
    }

    // Also check `--role ro --expires-days 7`.
    let out2 = h.work("ro-token.txt");
    let out2_str = out2.to_str().ok_or("non-utf8 path")?;
    let ok2 = h.ych_local(&["token", "new", "reader", "--role", "ro", "--expires-days", "7", "--out", out2_str])?;
    assert!(ok2.status.success(), "token new ro failed: {}", String::from_utf8_lossy(&ok2.stderr));
    let token2 = std::fs::read_to_string(&out2)?.trim().to_owned();
    assert!(is_valid_token(&token2));

    let tokens_txt = std::fs::read_to_string(&tokens_path)?;
    assert!(!tokens_txt.contains(&token), "plaintext token found in tokens file");
    assert!(!tokens_txt.contains(&token2), "plaintext token2 found in tokens file");
    assert!(!tokens_txt.contains("ych_"), "ych_ prefix found in tokens file");
    let expected_h1 = format!("sha256:{}", sha256_hex(token.as_bytes()));
    let expected_h2 = format!("sha256:{}", sha256_hex(token2.as_bytes()));
    assert!(tokens_txt.contains(&expected_h1), "missing hash1 in {tokens_txt}");
    assert!(tokens_txt.contains(&expected_h2), "missing hash2 in {tokens_txt}");
    assert!(tokens_txt.contains("role=ro"), "missing role=ro in {tokens_txt}");
    assert!(tokens_txt.contains("expires="), "missing expires= in {tokens_txt}");
    for line in tokens_txt.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let first = line.split_whitespace().next().unwrap_or("");
        let hex = first.strip_prefix("sha256:").ok_or("line missing sha256: prefix")?;
        assert!(
            hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "invalid hash field: {first:?}"
        );
    }
    Ok(())
}

struct Http1Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_http1_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Res<Http1Resp> {
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err("unexpected EOF while reading HTTP response headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("missing status line")?;
    let status: u16 = status_line.split_whitespace().nth(1).ok_or("missing status code")?.parse()?;
    let mut headers = Vec::new();
    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_len = val.parse()?;
            }
            headers.push((key, val));
        }
    }
    let body_start = head_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err("unexpected EOF while reading HTTP response body".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[body_start..body_start + content_len].to_vec();
    buf.drain(..body_start + content_len);
    Ok(Http1Resp { status, headers, body })
}

fn h2_frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&len.to_be_bytes()[1..4]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Strangers who take every place of the bearer listener, which may be open
/// to the internet, do not lock out key mode.
#[test]
fn a_full_bearer_listener_leaves_key_mode_free() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let held = (0..64).map(|_| TcpStream::connect(("127.0.0.1", bp))).collect::<std::io::Result<Vec<_>>>()?;
    let mut extra = TcpStream::connect(("127.0.0.1", bp))?;
    extra.set_read_timeout(Some(Duration::from_secs(5)))?;
    match extra.read(&mut [0]) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => return Err(format!("the bearer listener still has room: {other:?}").into()),
    }
    let me = h.call("whoami", &serde_json::json!({}))?;
    assert!(err_code(&me).is_none() && me["host"].is_string(), "{me}");
    drop(held);
    Ok(())
}

/// A bearer listener closes the connection right after flushing a 401 so
/// unauthenticated peers cannot hold connection permits open indefinitely
/// (matches key-mode R-01 hardening on both HTTP/1.1 and HTTP/2).
#[test]
fn bearer_closes_connection_on_401() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let tok = issue_token(&h, "close-test", &[])?;

    // 1. HTTP/1.1 bad token on a keep-alive connection: 401 + Connection: close + EOF.
    for (label, auth_line) in [("wrong_token", "Authorization: Bearer ych_wrong\r\n"), ("missing_token", "")] {
        let mut s = TcpStream::connect(("127.0.0.1", bp))?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
        let req = format!("GET /v1/whoami HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_line}\r\n");
        s.write_all(req.as_bytes())?;
        let mut buf = Vec::new();
        let resp = read_http1_response(&mut s, &mut buf)?;
        assert_eq!(resp.status, 401, "{label}");
        let conn = resp.headers.iter().find(|(k, _)| k == "connection").map(|(_, v)| v.to_ascii_lowercase());
        assert_eq!(conn.as_deref(), Some("close"), "{label}: expected Connection: close, got {:?}", resp.headers);
        let j: serde_json::Value = serde_json::from_slice(&resp.body)?;
        assert_eq!(err_code(&j), Some("unauthorized"), "{label}: {j}");
        assert!(buf.is_empty(), "{label}: unexpected trailing bytes");
        let mut eof = [0u8; 1];
        let n = s.read(&mut eof)?;
        assert_eq!(n, 0, "{label}: server must close connection after 401");
    }

    // 2. HTTP/1.1 keep-alive stays open after a valid 200, then closes after a 401.
    {
        let mut s = TcpStream::connect(("127.0.0.1", bp))?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
        let ok_req = format!("GET /v1/whoami HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\n\r\n");
        s.write_all(ok_req.as_bytes())?;
        let mut buf = Vec::new();
        let resp1 = read_http1_response(&mut s, &mut buf)?;
        assert_eq!(resp1.status, 200);

        let bad_req = "GET /v1/whoami HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ych_wrong\r\n\r\n";
        s.write_all(bad_req.as_bytes())?;
        let resp2 = read_http1_response(&mut s, &mut buf)?;
        assert_eq!(resp2.status, 401);
        let conn2 = resp2.headers.iter().find(|(k, _)| k == "connection").map(|(_, v)| v.to_ascii_lowercase());
        assert_eq!(conn2.as_deref(), Some("close"));
        let j2: serde_json::Value = serde_json::from_slice(&resp2.body)?;
        assert_eq!(err_code(&j2), Some("unauthorized"));
        let mut eof = [0u8; 1];
        let n = s.read(&mut eof)?;
        assert_eq!(n, 0, "server must close keep-alive connection after 401");
    }

    // 3. HTTP/2 (h2c) bad token: sends 401 + GOAWAY and closes even if peer ignores shutdown PING.
    {
        let mut s = TcpStream::connect(("127.0.0.1", bp))?;
        s.set_read_timeout(Some(Duration::from_secs(6)))?;
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
        // HPACK: :method GET, :scheme http, :authority localhost, :path /v1/whoami,
        // authorization: Bearer ych_wrong.
        let mut hpack = Vec::new();
        hpack.extend_from_slice(b"\x82\x86\x01\x09localhost\x04\x0a/v1/whoami");
        hpack.push(0x00);
        hpack.push(13);
        hpack.extend_from_slice(b"authorization");
        hpack.push(16);
        hpack.extend_from_slice(b"Bearer ych_wrong");

        let mut wire = Vec::new();
        wire.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        wire.extend_from_slice(&h2_frame(4, 0, 0, &[]));
        wire.extend_from_slice(&h2_frame(1, 5, 1, &hpack));
        s.write_all(&wire)?;

        let mut body = Vec::new();
        let mut unauthorized = false;
        let mut goaway = false;
        let mut ended = false;
        loop {
            let mut head = [0u8; 9];
            match s.read_exact(&mut head) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            let size = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | (head[2] as usize);
            let kind = head[3];
            let flags = head[4];
            let stream_id = u32::from_be_bytes([head[5] & 0x7f, head[6], head[7], head[8]]);
            let mut data = vec![0u8; size];
            s.read_exact(&mut data)?;
            if kind == 1 && stream_id == 1 {
                unauthorized = matches!(data.first(), Some(8 | 24 | 72))
                    && (data[1..].starts_with(b"\x03401")
                        || data[1..].starts_with(b"\x82\x68\x03")
                        || data[1..].starts_with(b"\x82\x68\x01"));
            } else if kind == 7 {
                goaway = true;
            } else if kind == 0 && stream_id == 1 {
                body.extend_from_slice(&data);
                ended = (flags & 1) != 0;
            }
        }
        assert!(unauthorized && goaway && ended, "h2 401 close: unauth={unauthorized} goaway={goaway} ended={ended}");
        let j: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(err_code(&j), Some("unauthorized"), "h2 body: {j}");
    }
    Ok(())
}
