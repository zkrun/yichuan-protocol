//! Pairing (spec §6.7, ADR-0020): `ych pair` on the host, `ych join` on a
//! client the host has never seen, and the `pair` op itself.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::json;

use super::p2_harness::*;

/// `ych pair` on the harness host; returns the code.
fn code(h: &Harness, extra: &[&str]) -> Res<String> {
    let mut args = vec!["--json", "pair"];
    args.extend_from_slice(extra);
    let out = h.ych_local(&args)?;
    assert!(out.status.success(), "pair: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    Ok(v["code"].as_str().ok_or("no code")?.to_owned())
}

fn secret(code: &str) -> Res<String> {
    Ok(code.rsplit(',').next().ok_or("no secret")?.to_owned())
}

/// A client machine: an empty directory.
fn client(dir: &Path, args: &[&str]) -> Res<Output> {
    Ok(Command::new(YCH).env("YCH_CONFIG", dir.join("config.toml")).env_remove("YCH_TOKEN").args(args).output()?)
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

fn new_dir(h: &Harness, name: &str) -> Res<PathBuf> {
    let dir = h.work(name);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn codes_on_disk(h: &Harness) -> Res<String> {
    Ok(std::fs::read_to_string(h.state_dir().join("pairings"))?)
}

#[test]
fn join_with_a_key_works_once() -> R {
    let mut h = Harness::start()?;
    let code = code(&h, &["--name", "sandbox"])?;
    assert!(!codes_on_disk(&h)?.contains(&secret(&code)?), "only the hash is stored");

    let one = new_dir(&h, "one")?;
    let out = client(&one, &["join", &code])?;
    assert!(out.status.success(), "{}", text(&out));
    assert!(!text(&out).contains(&secret(&code)?), "{}", text(&out));
    let out = client(&one, &["whoami", "t"])?;
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(codes_on_disk(&h)?, "", "the code is used up");

    // A second client with the same code stays outside and keeps no entry.
    let two = new_dir(&h, "two")?;
    let out = client(&two, &["join", &code])?;
    assert!(!out.status.success() && text(&out).contains("used or expired"), "{}", text(&out));
    assert!(!two.join("config.toml").exists());

    // The entry is in the file, not only in the daemon's memory.
    let clients = std::fs::read_to_string(h.host_dir().join("authorized_clients"))?;
    assert_eq!(clients.lines().count(), 2, "{clients}");
    assert!(clients.lines().any(|l| l.ends_with(" name=sandbox role=admin")), "{clients}");
    h.restart_daemon()?;
    let out = client(&one, &["whoami", "t"])?;
    assert!(out.status.success(), "{}", text(&out));
    // The client that was there before still works.
    assert_eq!(h.call("whoami", &json!({}))?["host"], "t");
    Ok(())
}

#[test]
fn join_with_a_token_keeps_the_role() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let url = format!("http://127.0.0.1:{}", h.bearer_port.ok_or("no bearer port")?);
    let code = code(&h, &["--url", &url, "--role", "ro", "--name", "reader"])?;
    let dir = new_dir(&h, "bearer")?;
    let out = client(&dir, &["join", &code, "--as", "box"])?;
    assert!(out.status.success(), "{}", text(&out));

    let token_file = dir.join("box.token");
    let token = std::fs::read_to_string(&token_file)?.trim().to_owned();
    assert_ne!(token, secret(&code)?, "the client makes its own token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&token_file)?.permissions().mode() & 0o777, 0o600);
    }
    let tokens = std::fs::read_to_string(h.host_dir().join("tokens"))?;
    assert_eq!(tokens.trim(), format!("sha256:{} name=reader role=ro", sha256_hex(token.as_bytes())));

    let out = client(&dir, &["whoami", "box"])?;
    assert!(out.status.success(), "{}", text(&out));
    let out = client(&dir, &["x", "box", "--", "hostname"])?;
    assert!(!out.status.success() && text(&out).to_lowercase().contains("forbidden"), "{}", text(&out));
    Ok(())
}

fn token(c: char) -> String {
    format!("ych_{}", c.to_string().repeat(52))
}

fn pair(port: u16, token: &str, more: &[(&str, &str)], body: &[u8]) -> Res<Http> {
    let auth = format!("Bearer {token}");
    let mut headers = vec![("Authorization", auth.as_str()), ("Content-Type", "application/json")];
    headers.extend_from_slice(more);
    http_plain(port, "POST", "/v1/pair", &headers, body)
}

fn refused(r: &Http, status: u16, error: &str) -> R {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(err_code(&r.json()?), Some(error));
    Ok(())
}

/// Refusals before the code counts as used, then one success.
#[test]
fn a_refused_pair_does_not_use_up_the_code() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let port = h.bearer_port.ok_or("no bearer port")?;
    let code = code(&h, &["--url", &format!("http://127.0.0.1:{port}")])?;
    let good = serde_json::to_vec(&json!({ "code": secret(&code)? }))?;
    let mine = token('a');

    refused(&pair(port, &mine, &[], &serde_json::to_vec(&json!({ "code": token('b') }))?)?, 401, "unauthorized")?;
    refused(&pair(port, &mine, &[], b"{}")?, 400, "bad_request")?;
    refused(&pair(port, &mine, &[], &vec![b' '; 5000])?, 413, "too_large")?;
    refused(&pair(port, "short", &[], &good)?, 400, "bad_request")?;
    refused(&pair(port, &mine, &[("Ych-Expected-Host", &"0".repeat(32))], &good)?, 409, "host_mismatch")?;
    // An unknown token opens nothing but `pair`.
    let auth = format!("Bearer {mine}");
    let r = http_plain(port, "POST", "/v1/whoami", &[("Authorization", auth.as_str())], &good)?;
    refused(&r, 401, "unauthorized")?;

    let out = h.ych_local(&["lockdown"])?;
    assert!(out.status.success(), "{}", text(&out));
    refused(&pair(port, &mine, &[], &good)?, 423, "locked")?;
    let out = h.ych_local(&["unlock"])?;
    assert!(out.status.success(), "{}", text(&out));

    let r = pair(port, &mine, &[], &good)?;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json()?;
    assert_eq!((&v["host"], v["host_id"].as_str().map(str::len)), (&json!("t"), Some(32)));
    refused(&pair(port, &token('c'), &[], &good)?, 401, "unauthorized")?;
    refused(&pair(port, &mine, &[], &good)?, 409, "exists")?;
    Ok(())
}

#[test]
fn an_expired_code_is_refused() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let port = h.bearer_port.ok_or("no bearer port")?;
    let lines: String = [(token('x'), " expires=1"), (token('y'), "")]
        .iter()
        .map(|(secret, expires)| format!("sha256:{} name=old{expires}\n", sha256_hex(secret.as_bytes())))
        .collect();
    std::fs::write(h.state_dir().join("pairings"), lines)?;
    // Past its time, and an entry without any time limit.
    for secret in [token('x'), token('y')] {
        let body = serde_json::to_vec(&json!({ "code": secret }))?;
        refused(&pair(port, &token('a'), &[], &body)?, 401, "unauthorized")?;
    }
    Ok(())
}

/// Many clients, one code: exactly one gets in.
#[test]
fn a_code_pairs_one_client_under_a_race() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let port = h.bearer_port.ok_or("no bearer port")?;
    let code = code(&h, &["--url", &format!("http://127.0.0.1:{port}")])?;
    let body = serde_json::to_vec(&json!({ "code": secret(&code)? }))?;
    let statuses: Vec<u16> = std::thread::scope(|s| {
        let calls: Vec<_> = ('a'..='h')
            .map(|c| {
                let body = &body;
                s.spawn(move || pair(port, &token(c), &[], body).map(|r| r.status).unwrap_or(0))
            })
            .collect();
        calls.into_iter().map(|c| c.join().unwrap_or(0)).collect()
    });
    assert_eq!(statuses.iter().filter(|s| **s == 200).count(), 1, "{statuses:?}");
    assert!(statuses.iter().all(|s| matches!(s, 200 | 401 | 503)), "{statuses:?}");
    let tokens = std::fs::read_to_string(h.host_dir().join("tokens"))?;
    assert_eq!(tokens.lines().count(), 1, "{tokens}");
    Ok(())
}
