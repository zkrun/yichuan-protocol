#[allow(unused_imports)]
use super::p2_harness::*;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
fn register_secret(h: &Harness, name: &str, value: &str) -> R {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = h.state_dir().join("secrets");
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let path = dir.join(name);
    let _ = std::fs::remove_file(&path);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
    file.write_all(value.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// True when a secret plaintext appears anywhere in a response: first in the
/// raw body bytes, then in any string value of the decoded JSON (spec §14).
#[cfg(target_os = "linux")]
fn assert_no_secret(raw: &[u8], secret: &str) -> R {
    fn visit(value: &serde_json::Value, secret: &str) -> bool {
        match value {
            serde_json::Value::String(text) => text.contains(secret),
            serde_json::Value::Array(items) => items.iter().any(|item| visit(item, secret)),
            serde_json::Value::Object(map) => map.values().any(|item| visit(item, secret)),
            _ => false,
        }
    }
    let text = String::from_utf8_lossy(raw);
    assert!(!text.contains(secret), "raw response leaks the secret: {text}");
    let value: serde_json::Value = serde_json::from_slice(raw)?;
    assert!(!visit(&value, secret), "decoded response leaks the secret: {value}");
    Ok(())
}

/// Append a fresh bearer token to the harness's `tokens` file (spec §6.6).
#[cfg(target_os = "linux")]
fn bearer_auth(h: &Harness, name: &str) -> Res<String> {
    let token = ych_auth::bearer::generate()?;
    let path = h.host_dir().join("tokens");
    let mut text = std::fs::read_to_string(&path)?;
    text.push_str(&format!("sha256:{} name={name}\n", sha256_hex(token.as_bytes())));
    std::fs::write(&path, text)?;
    Ok(format!("Bearer {token}"))
}

fn assert_list_strings_bounded(result: &serde_json::Value) {
    let mut strings: Vec<String> = Vec::new();
    for item in result["disks"]["items"].as_array().into_iter().flatten() {
        strings.push(item["mount"].as_str().unwrap_or("").to_owned());
        strings.push(item["fs"].as_str().unwrap_or("").to_owned());
    }
    for item in result["listeners"]["items"].as_array().into_iter().flatten() {
        strings.push(item["addr"].as_str().unwrap_or("").to_owned());
        if let Some(process) = item["process"].as_str() {
            strings.push(process.to_owned());
        }
    }
    for value in ["failed_units", "notes"] {
        for item in result[value]["items"].as_array().into_iter().flatten() {
            strings.push(item.as_str().unwrap_or("").to_owned());
        }
    }
    for item in result["errors"]["items"].as_array().into_iter().flatten() {
        let text = item["text"].as_str().unwrap_or("");
        assert!(text.chars().count() <= 200, "log line over 200 chars: {}", text.chars().count());
    }
    for s in strings {
        assert!(s.chars().count() <= 200, "list string over 200 chars: {}", s.chars().count());
    }
    for field in [&result["host"], &result["os"]["name"], &result["os"]["kernel"], &result["os"]["arch"]] {
        let escaped = serde_json::to_string(field.as_str().unwrap_or("")).expect("escape");
        assert!(escaped.len() <= 64, "escaped header {} > 64", escaped.len());
    }
}

/// With 500 extra listening sockets, the compact JSON result is ≤ budget
/// (default 4000 and a small one), `listeners.omitted` > 0, log lines ≤ 200 chars.
/// Spec §18.3: lists are capped by `max_items`/budget with `omitted`, every
/// list string ≤ 200 characters, `host`/`os.*` escaped ≤ 64 bytes.
#[cfg_attr(windows, ignore = "unix-only: host.info listeners come from Linux /proc/net")]
#[test]
fn host_info_bounded() -> R {
    let h = Harness::start()?;
    let mut sockets = Vec::new();
    for _ in 0..500 {
        sockets.push(std::net::TcpListener::bind("127.0.0.1:0")?);
    }

    let res = h.call("host.info", &serde_json::json!({}))?;
    assert!(err_code(&res).is_none(), "unexpected error: {res}");
    let compact = serde_json::to_vec(&res)?.len();
    assert!(compact <= 4000, "default budget exceeded: {compact} > 4000");
    let listeners = res["listeners"]["items"].as_array().ok_or("listeners.items")?;
    assert!(listeners.len() <= 20, "default max_items exceeded: {}", listeners.len());
    let omitted = res["listeners"]["omitted"].as_u64().ok_or("listeners.omitted")?;
    assert!(omitted >= 480, "500 sockets minus 20 kept must be omitted: {res}");
    assert_eq!(
        res["untrusted"],
        serde_json::json!(ych_proto::machine::INFO_UNTRUSTED),
        "untrusted must equal INFO_UNTRUSTED (spec §14.5, §18.3)"
    );
    assert_list_strings_bounded(&res);

    let res = h.call("host.info", &serde_json::json!({"budget": 1024}))?;
    assert!(err_code(&res).is_none(), "unexpected error: {res}");
    let compact = serde_json::to_vec(&res)?.len();
    assert!(compact <= 1024, "small budget exceeded: {compact} > 1024");
    assert!(
        res["listeners"]["omitted"].as_u64().ok_or("listeners.omitted")? >= 480,
        "omitted must stay counted after budget trimming"
    );
    assert_list_strings_bounded(&res);

    let res = h.call("host.info", &serde_json::json!({"max_items": 5, "budget": 65536}))?;
    assert!(err_code(&res).is_none(), "unexpected error: {res}");
    let listeners = res["listeners"]["items"].as_array().ok_or("listeners.items")?;
    assert!(listeners.len() <= 5, "max_items=5 exceeded: {}", listeners.len());
    let omitted = res["listeners"]["omitted"].as_u64().ok_or("listeners.omitted")?;
    assert!(omitted >= 495, "500 sockets minus 5 kept must be omitted");
    drop(sockets);
    Ok(())
}

/// Without systemd/journalctl (PATH emptied for the daemon) the call still
/// succeeds with notes for the missing parts.
/// Spec §18.3: a part that cannot be read adds one line to `notes` and is
/// not an error; the result still fits the default budget.
#[test]
#[cfg_attr(
    windows,
    ignore = "linux-only: systemd/journalctl notes; Windows notes in conformance_win::machine::host_info_on_windows"
)]
fn host_info_partial_ok() -> R {
    struct Guard(std::process::Child);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let mut h = Harness::start()?;
    h.stop_daemon();
    let child = Command::new(YCH)
        .arg("daemon")
        .arg(h.daemon_toml())
        .env("PATH", "")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _guard = Guard(child);
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(("127.0.0.1", h.port)).is_err() {
        if Instant::now() > deadline {
            return Err("daemon without PATH did not start".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let res = h.call("host.info", &serde_json::json!({}))?;
    assert!(err_code(&res).is_none(), "partial host.info failed: {res}");
    assert!(serde_json::to_vec(&res)?.len() <= 4000);
    let notes = res["notes"]["items"].as_array().ok_or("notes.items")?;
    assert!(!notes.is_empty(), "missing systemd/journalctl must add notes: {res}");
    let notes: Vec<&str> = notes.iter().filter_map(serde_json::Value::as_str).collect();
    assert!(notes.iter().any(|note| note.contains("failed_units")), "no note for failed_units: {res}");
    let missing = if cfg!(target_os = "macos") { "errors" } else { "journal" };
    assert!(notes.iter().any(|note| note.contains(missing)), "no note for log errors: {res}");
    assert!(res["host"].is_string());
    assert!(res["os"].is_object());
    assert_eq!(
        res["untrusted"],
        serde_json::json!(ych_proto::machine::INFO_UNTRUSTED),
        "untrusted must equal INFO_UNTRUSTED"
    );
    Ok(())
}

/// ADR-0025: the fields that macOS does have hold real values, and the
/// daemon finds itself among the listeners.
#[cfg(target_os = "macos")]
#[test]
fn host_info_on_macos() -> R {
    let h = Harness::start()?;
    let res = h.call("host.info", &serde_json::json!({ "max_items": 500, "budget": 65536 }))?;
    assert!(err_code(&res).is_none(), "{res}");
    assert!(res["os"]["name"].as_str().is_some_and(|n| n.starts_with("macOS 1")), "{res}");
    for value in [&res["uptime_s"], &res["cpus"], &res["mem"]["total"], &res["mem"]["available"]] {
        assert!(value.as_u64().is_some_and(|v| v > 0), "{res}");
    }
    let root = res["disks"]["items"].as_array().into_iter().flatten().find(|d| d["mount"] == "/").ok_or("no /")?;
    assert!(root["size"].as_u64() > root["avail"].as_u64() && root["avail"].as_u64() > Some(0), "{res}");
    let own = res["listeners"]["items"].as_array().into_iter().flatten().find(|l| l["port"] == h.port);
    let own = own.ok_or_else(|| format!("the daemon's port is not listed: {res}"))?;
    assert!(own["process"].as_str().is_some_and(|p| p.starts_with("ych")) && own["pid"].is_u64(), "{own}");
    Ok(())
}

/// P2-21 (spec §18.3, §14): the pre-routing secret refresh is bounded at 1 s
/// and counts toward host.info's whole-call 5 s deadline, which starts when
/// `handle_authorized` receives the request. With an 800 ms refresh and
/// 1100 ms stalls in each of the four deadline-bounded segments, the 5 s
/// budget runs out inside the last segment (errors), which must record a
/// budget-exhausted note; the call still returns within 5 s and masks the
/// refreshed registered secret. If the deadline started at `collect` instead
/// of request receipt, 4 x 1100 = 4400 ms would fit and the note would be
/// absent, failing this test.
#[cfg(target_os = "linux")]
#[test]
fn slow_refresh_counts_toward_host_info_budget() -> R {
    let h = Harness::start_with(Opts {
        bearer: true,
        daemon_env: vec![
            ("YCH_TEST_SLOW_REFRESH_MS".to_owned(), "800".to_owned()),
            ("YCH_TEST_HOST_INFO_SEGMENT_MS".to_owned(), "1100".to_owned()),
        ],
        ..Default::default()
    })?;
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname")?.trim().to_owned();
    assert!(!host.is_empty(), "hostname must not be empty");
    register_secret(&h, "hostname", &host)?;

    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let auth = bearer_auth(&h, "slow-refresh-budget")?;
    let headers = [("Authorization", auth.as_str()), ("Content-Type", "application/json")];
    let started = Instant::now();
    let resp = http_plain(bp, "POST", "/v1/host.info", &headers, b"{}")?;
    let elapsed = started.elapsed();
    assert!(elapsed <= Duration::from_secs(5), "host.info took {elapsed:?} with an 800 ms refresh");
    let text = String::from_utf8_lossy(&resp.body).into_owned();
    assert_eq!(resp.status, 200, "{text}");
    assert_no_secret(&resp.body, &host)?;
    let res = resp.json()?;
    assert!(err_code(&res).is_none(), "slow refresh must not fail host.info: {res}");
    let notes: Vec<&str> =
        res["notes"]["items"].as_array().into_iter().flatten().filter_map(serde_json::Value::as_str).collect();
    assert!(
        notes.iter().any(|note| note.contains("errors") && note.contains("time budget exhausted")),
        "the last segment (errors) must hit the request deadline: {res}"
    );
    let masked_host = res["host"].as_str().ok_or("host field")?;
    assert!(
        masked_host.starts_with("[REDACTED:") && masked_host.ends_with(']'),
        "registered hostname must be masked: {masked_host:?}"
    );
    assert_ne!(masked_host, host);
    Ok(())
}

/// P2-21 (spec §14, §18.3): a refresh exceeding the 1 s limit is answered with
/// HTTP 503 unavailable ("secret refresh timed out") within 2 s for any read
/// op. The request is never routed with the old or no redactor, and the
/// response carries no registered secret.
#[cfg(target_os = "linux")]
#[test]
fn refresh_timeout_is_unavailable_not_unmasked() -> R {
    let h = Harness::start_with(Opts {
        bearer: true,
        daemon_env: vec![("YCH_TEST_SLOW_REFRESH_MS".to_owned(), "3000".to_owned())],
        ..Default::default()
    })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let auth = bearer_auth(&h, "refresh-timeout")?;
    let secret = "RefreshTimeoutSecret_0123456789";
    register_secret(&h, "timeout", secret)?;
    let path = h.work("secret.txt");
    std::fs::write(&path, format!("value={secret}\n"))?;
    let path_s = path.to_str().ok_or("path is not UTF-8")?;

    for (op, args) in [("host.info", serde_json::json!({})), ("fs.read", serde_json::json!({"path": path_s}))] {
        let body = serde_json::to_vec(&args)?;
        let headers = [("Authorization", auth.as_str()), ("Content-Type", "application/json")];
        let started = Instant::now();
        let resp = http_plain(bp, "POST", &format!("/v1/{op}"), &headers, &body)?;
        let elapsed = started.elapsed();
        assert!(elapsed <= Duration::from_secs(2), "{op} took {elapsed:?} after a refresh timeout");
        let text = String::from_utf8_lossy(&resp.body).into_owned();
        assert_no_secret(&resp.body, secret)?;
        assert_eq!(resp.status, 503, "{op}: {text}");
        let res = resp.json()?;
        assert_eq!(err_code(&res), Some("unavailable"), "{op}: {res}");
        assert_eq!(res["error"]["msg"], "secret refresh timed out", "{op}: {res}");
    }
    Ok(())
}

/// P2-23, spec §5.10: the secret reload runs right after authentication,
/// before the other checks, and is bounded by 1 s. With a 3 s slow refresh
/// and the host locked, a read op answers HTTP 503 unavailable ("secret
/// refresh timed out") within 2 s; nothing else runs.
#[cfg(target_os = "linux")]
#[test]
fn refresh_timeout_beats_lockdown() -> R {
    let h = Harness::start_with(Opts {
        bearer: true,
        daemon_env: vec![("YCH_TEST_SLOW_REFRESH_MS".to_owned(), "3000".to_owned())],
        ..Default::default()
    })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let auth = bearer_auth(&h, "slow-refresh-locked")?;
    let lock = h.ych_local(&["lockdown"])?;
    assert!(
        lock.status.success(),
        "ych lockdown failed: stdout {} stderr {}",
        String::from_utf8_lossy(&lock.stdout),
        String::from_utf8_lossy(&lock.stderr)
    );

    let headers = [("Authorization", auth.as_str()), ("Content-Type", "application/json")];
    let started = Instant::now();
    let resp = http_plain(bp, "POST", "/v1/host.info", &headers, b"{}")?;
    let elapsed = started.elapsed();
    let text = String::from_utf8_lossy(&resp.body).into_owned();
    assert!(elapsed <= Duration::from_secs(2), "slow refresh was not bounded to 1 s: {elapsed:?}");
    assert_eq!(resp.status, 503, "{text}");
    let res = resp.json()?;
    assert_eq!(err_code(&res), Some("unavailable"), "{res}");
    assert_eq!(res["error"]["msg"], "secret refresh timed out", "{res}");
    Ok(())
}

/// P2-23, spec §5.9, §5.10: the secret reload runs right after authentication,
/// before the expected-host check. With a 3 s slow refresh and a wrong
/// `Ych-Expected-Host`, the answer is HTTP 503 unavailable ("secret refresh
/// timed out") within 2 s, not 409.
#[cfg(target_os = "linux")]
#[test]
fn refresh_timeout_beats_host_mismatch() -> R {
    let h = Harness::start_with(Opts {
        bearer: true,
        daemon_env: vec![("YCH_TEST_SLOW_REFRESH_MS".to_owned(), "3000".to_owned())],
        ..Default::default()
    })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let auth = bearer_auth(&h, "slow-refresh-mismatch")?;
    let host_id = std::fs::read_to_string(h.state_dir().join("host_id"))?.trim().to_owned();
    assert!(ych_proto::is_host_id(&host_id), "bad host_id: {host_id}");
    let wrong_id = if host_id == "0".repeat(32) { "1".repeat(32) } else { "0".repeat(32) };

    let headers = [
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/json"),
        (ych_proto::headers::EXPECTED_HOST, wrong_id.as_str()),
    ];
    let started = Instant::now();
    let resp = http_plain(bp, "POST", "/v1/host.info", &headers, b"{}")?;
    let elapsed = started.elapsed();
    let text = String::from_utf8_lossy(&resp.body).into_owned();
    assert!(elapsed <= Duration::from_secs(2), "slow refresh was not bounded to 1 s: {elapsed:?}");
    assert_eq!(resp.status, 503, "{text}");
    let res = resp.json()?;
    assert_eq!(err_code(&res), Some("unavailable"), "{res}");
    assert_eq!(res["error"]["msg"], "secret refresh timed out", "{res}");
    Ok(())
}

/// P2-23, spec §5.9, §5.10, §14: check failures are masked too. With the
/// daemon name registered as a secret and a wrong `Ych-Expected-Host`, a
/// `409 host_mismatch` answer carries `detail.host` as a masked placeholder,
/// not the daemon name; no registered secret appears in the response.
#[cfg(target_os = "linux")]
#[test]
fn host_mismatch_detail_is_masked() -> R {
    let mut h = Harness::start_with(Opts { bearer: true, ..Default::default() })?;
    let daemon_name = "masked-daemon-name";
    let config = h.daemon_toml();
    let toml = std::fs::read_to_string(&config)?;
    let updated = toml.replacen("name = \"t\"", &format!("name = \"{daemon_name}\""), 1);
    assert_ne!(updated, toml, "daemon.toml does not name the daemon");
    std::fs::write(&config, updated)?;
    h.restart_daemon()?;
    register_secret(&h, "hostname", daemon_name)?;

    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let auth = bearer_auth(&h, "host-mismatch-masked")?;
    let host_id = std::fs::read_to_string(h.state_dir().join("host_id"))?.trim().to_owned();
    assert!(ych_proto::is_host_id(&host_id), "bad host_id: {host_id}");
    let wrong_id = if host_id == "0".repeat(32) { "1".repeat(32) } else { "0".repeat(32) };

    let headers = [
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/json"),
        (ych_proto::headers::EXPECTED_HOST, wrong_id.as_str()),
    ];
    let resp = http_plain(bp, "POST", "/v1/host.info", &headers, b"{}")?;
    assert_no_secret(&resp.body, daemon_name)?;
    let text = String::from_utf8_lossy(&resp.body).into_owned();
    assert_eq!(resp.status, 409, "{text}");
    let res = resp.json()?;
    assert_eq!(err_code(&res), Some("host_mismatch"), "{res}");
    let detail_host = res["error"]["detail"]["host"].as_str().ok_or("detail.host")?;
    assert_ne!(detail_host, daemon_name, "daemon name leaked in detail.host: {res}");
    assert!(
        detail_host.starts_with("[REDACTED:") && detail_host.ends_with(']'),
        "detail.host must be masked: {detail_host:?} ({res})"
    );
    assert_eq!(res["error"]["detail"]["host_id"], host_id.as_str(), "{res}");
    Ok(())
}

/// P2-21 M2, spec §18.3: the absolute deadline (request receipt + 5 s)
/// bounds the whole host.info blocking task, including a stall before
/// collect. A 6 s stall is answered with HTTP 503 unavailable ("host.info
/// timed out") within 5.3 s.
#[cfg(target_os = "linux")]
#[test]
fn host_info_stall_is_unavailable_by_deadline() -> R {
    let h = Harness::start_with(Opts {
        bearer: true,
        daemon_env: vec![("YCH_TEST_HOST_INFO_STALL_MS".to_owned(), "6000".to_owned())],
        ..Default::default()
    })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let auth = bearer_auth(&h, "host-info-stall")?;
    let headers = [("Authorization", auth.as_str()), ("Content-Type", "application/json")];
    let started = Instant::now();
    let resp = http_plain(bp, "POST", "/v1/host.info", &headers, b"{}")?;
    let elapsed = started.elapsed();
    let text = String::from_utf8_lossy(&resp.body).into_owned();
    assert!(elapsed <= Duration::from_millis(5300), "stalled host.info took {elapsed:?}");
    assert_eq!(resp.status, 503, "{text}");
    let res = resp.json()?;
    assert_eq!(err_code(&res), Some("unavailable"), "{res}");
    assert_eq!(res["error"]["msg"], "host.info timed out", "{res}");
    Ok(())
}
