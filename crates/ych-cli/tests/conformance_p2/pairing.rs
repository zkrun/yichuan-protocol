//! Pairing (spec §6.7, ADR-0020): `ych pair` on the host, `ych join` on a
//! client the host has never seen, and the `pair` op itself.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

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

/// `ych` as a user runs it: no `--config`, only a home and a directory.
fn at(home: &Path, cwd: &Path, args: &[&str]) -> Res<Output> {
    let mut cmd = Command::new(YCH);
    cmd.env("HOME", home).env_remove("YCH_CONFIG").env_remove("YCH_TOKEN").current_dir(cwd).args(args);
    Ok(cmd.output()?)
}

/// A host joined in one directory works in all of them, and leaves nothing
/// in any; `--here` keeps it in one directory, whose config then wins.
#[test]
fn join_works_from_every_directory() -> R {
    let h = Harness::start()?;
    let home = new_dir(&h, "home")?;
    let (a, b, c) = (new_dir(&h, "a")?, new_dir(&h, "b")?, new_dir(&h, "c")?);
    let out = at(&home, &a, &["whoami", "t"])?;
    assert!(!out.status.success() && text(&out).contains("no host is connected yet"), "{}", text(&out));

    let out = at(&home, &a, &["join", &code(&h, &[])?])?;
    assert!(out.status.success(), "{}", text(&out));
    let dir = home.join(".config/ych/client");
    for name in ["config.toml", "client.key.pem", "client.cert.pem"] {
        assert!(dir.join(name).is_file(), "{name}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&dir)?.permissions().mode() & 0o777, 0o700);
    }
    let out = at(&home, &b, &["x", "t", "--", "hostname"])?;
    assert!(out.status.success(), "{}", text(&out));
    assert!(dir.join("pending").is_dir(), "pending records are kept next to the config");
    assert!(!a.join(".ych").exists() && !b.join(".ych").exists());

    let out = at(&home, &c, &["join", &code(&h, &[])?, "--here", "--as", "near"])?;
    assert!(out.status.success(), "{}", text(&out));
    assert!(c.join(".ych/config.toml").is_file());
    let out = at(&home, &c, &["hosts"])?;
    assert!(out.status.success() && text(&out).starts_with("near "), "{}", text(&out));
    let out = at(&home, &c, &["whoami", "t"])?;
    assert!(!out.status.success() && text(&out).contains("has: near"), "{}", text(&out));
    let out = at(&home, &b, &["whoami", "t"])?;
    assert!(out.status.success(), "{}", text(&out));
    Ok(())
}

/// What the owner forwards has the command with the code, how to get ych, and
/// where the rules are.
#[test]
fn pair_prints_a_letter_for_the_agent() -> R {
    let h = Harness::start()?;
    let out = h.ych_local(&["pair", "--addr", "127.0.0.1"])?;
    assert!(out.status.success(), "{}", text(&out));
    let letter = String::from_utf8(out.stdout)?;
    for want in [
        "\"t\"",
        "deploy/install.sh | sh",
        "On Windows",
        "#connect-a-host",
        "ych x t -- ",
        "`ych guide`",
        "same network as 127.0.0.1",
    ] {
        assert!(letter.contains(want), "{want:?} missing in: {letter}");
    }
    let line = letter.lines().find_map(|l| l.trim().strip_prefix("ych join ")).ok_or("no ych join line")?;
    let dir = new_dir(&h, "reader")?;
    let out = client(&dir, &["join", line])?;
    assert!(out.status.success(), "{}", text(&out));
    for (args, file) in [
        (&["guide"][..], include_str!("../../../../docs/AGENT.md")),
        (&["guide", "--zh"][..], include_str!("../../../../docs/AGENT.zh-CN.md")),
    ] {
        assert_eq!(String::from_utf8(client(&dir, args)?.stdout)?, file);
    }
    let help = String::from_utf8(client(&dir, &["--help"])?.stdout)?;
    assert!(help.contains("Everyday commands:\n  x  "), "{help}");
    Ok(())
}

/// `ych clients` and `ych revoke` on the host, for both kinds of clients; the
/// daemon follows without a restart.
#[test]
fn revoked_clients_are_refused_at_once() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let url = format!("http://127.0.0.1:{}", h.bearer_port.ok_or("no bearer port")?);
    let mut dirs = Vec::new();
    for name in ["by-token", "by-code"] {
        let code = code(&h, &["--url", &url, "--name", name])?;
        let dir = new_dir(&h, name)?;
        if name == "by-token" {
            let out = client(&dir, &["join", &code])?;
            assert!(out.status.success(), "{}", text(&out));
        }
        dirs.push((dir, code));
    }
    let listed = |h: &Harness| -> Res<Vec<(String, String)>> {
        let out = h.ych_local(&["--json", "clients"])?;
        assert!(out.status.success(), "{}", text(&out));
        let all: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout)?;
        let field = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_default().to_owned();
        Ok(all.iter().map(|v| (field(v, "name"), field(v, "kind"))).collect())
    };
    let all = listed(&h)?;
    for want in [("by-token", "token"), ("by-code", "code")] {
        assert!(all.contains(&(want.0.into(), want.1.into())), "{want:?} missing in {all:?}");
    }

    let out = h.ych_local(&["revoke", "nobody"])?;
    assert!(!out.status.success() && text(&out).contains("no client"), "{}", text(&out));
    let out = client(&dirs[0].0, &["whoami", "t"])?;
    assert!(out.status.success(), "{}", text(&out));
    for name in ["by-token", "by-code"] {
        let out = h.ych_local(&["revoke", name])?;
        assert!(out.status.success(), "{}", text(&out));
    }
    let out = client(&dirs[0].0, &["whoami", "t"])?;
    assert!(!out.status.success() && text(&out).to_lowercase().contains("unauthorized"), "{}", text(&out));
    let out = client(&dirs[1].0, &["join", &dirs[1].1])?;
    assert!(!out.status.success() && text(&out).contains("used or expired"), "{}", text(&out));
    assert!(!listed(&h)?.iter().any(|(name, _)| name.starts_with("by-")));
    Ok(())
}

#[test]
fn a_revoked_key_is_refused_at_once() -> R {
    let h = Harness::start()?;
    let dir = new_dir(&h, "leaver")?;
    let out = client(&dir, &["join", &code(&h, &["--name", "leaver"])?])?;
    assert!(out.status.success(), "{}", text(&out));
    let file = h.host_dir().join("authorized_clients");
    std::fs::write(&file, format!("# kept\n{}", std::fs::read_to_string(&file)?))?;
    let id = std::fs::read_to_string(&file)?
        .lines()
        .find(|l| l.contains("name=leaver"))
        .and_then(|l| l.split(' ').next().map(str::to_owned))
        .ok_or("no entry")?;
    // The start of the id, as `ych clients` prints it, works like the name.
    let out = h.ych_local(&["revoke", &id[..19]])?;
    assert!(out.status.success(), "{}", text(&out));
    let left = std::fs::read_to_string(&file)?;
    assert!(left.starts_with("# kept\n") && !left.contains("leaver"), "{left}");
    let out = client(&dir, &["whoami", "t"])?;
    assert!(!out.status.success() && text(&out).to_lowercase().contains("unauthorized"), "{}", text(&out));
    // The client that was there before is not affected.
    assert_eq!(h.call("whoami", &json!({}))?["host"], "t");
    Ok(())
}

/// Trial T-01: a client without a route to the host learns that at once, what
/// it needs, and that the code is still good. Nothing is left behind.
#[test]
fn join_without_a_route_says_what_is_missing() -> R {
    let h = Harness::start()?;
    let good = code(&h, &[])?;
    // Nothing listens on port 1.
    let mut fields: Vec<_> = good.split(',').collect();
    fields[2] = "https://127.0.0.1:1";
    let dir = new_dir(&h, "outside")?;
    let out = client(&dir, &["join", &fields.join(",")])?;
    let said = text(&out);
    assert!(!out.status.success(), "{said}");
    for want in ["cannot connect to 127.0.0.1:1", "did not use up the code", "same network", "ych up --url", "--proxy"]
    {
        assert!(said.contains(want), "{want:?} missing in: {said}");
    }
    assert!(!said.contains(&secret(&good)?), "{said}");
    assert!(!dir.join("client.key.pem").exists() && !dir.join("config.toml").exists());
    let out = client(&dir, &["join", &good])?;
    assert!(out.status.success(), "{}", text(&out));
    Ok(())
}

/// An HTTP proxy that knows one host, `host.invalid:7022`, and leads to
/// `daemon`. With `auth` it wants that Basic value.
fn connect_proxy(daemon: String, auth: Option<&'static str>) -> Res<u16> {
    fn tunnel(mut client: TcpStream, daemon: &str, auth: Option<&str>) -> std::io::Result<()> {
        let (mut head, mut byte) = (Vec::new(), [0u8]);
        while !head.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte)?;
            head.push(byte[0]);
        }
        if !head.starts_with(b"CONNECT host.invalid:7022 ") {
            return client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        }
        let sent = String::from_utf8_lossy(&head).to_lowercase();
        if auth.is_some_and(|a| !sent.contains(&format!("proxy-authorization: basic {a}\r\n").to_lowercase())) {
            return client.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
        }
        let mut host = TcpStream::connect(daemon)?;
        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
        let (mut from_client, mut to_host) = (client.try_clone()?, host.try_clone()?);
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut from_client, &mut to_host);
            let _ = to_host.shutdown(std::net::Shutdown::Write);
        });
        std::io::copy(&mut host, &mut client)?;
        client.shutdown(std::net::Shutdown::Both)
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let daemon = daemon.clone();
            std::thread::spawn(move || tunnel(client, &daemon, auth));
        }
    });
    Ok(port)
}

/// A sandbox that reaches the tailnet only through a proxy: `--proxy` is used
/// for pairing and kept for later calls.
#[test]
fn join_through_a_proxy_keeps_the_proxy() -> R {
    let h = Harness::start()?;
    let good = code(&h, &[])?;
    let mut fields: Vec<_> = good.split(',').collect();
    let daemon = fields[2].trim_start_matches("https://").to_owned();
    fields[2] = "https://host.invalid:7022";
    let far = fields.join(",");
    let proxy = format!("http://127.0.0.1:{}", connect_proxy(daemon, None)?);
    let dir = new_dir(&h, "sandboxed")?;

    let out = client(&dir, &["join", &far, "--proxy", "http://a\"b"])?;
    assert!(!out.status.success() && !dir.join("config.toml").exists(), "{}", text(&out));
    let out = client(&dir, &["join", &far, "--proxy", &proxy])?;
    assert!(out.status.success(), "{}", text(&out));
    let config = std::fs::read_to_string(dir.join("config.toml"))?;
    assert!(config.contains(&format!("proxy = \"{proxy}\"")) && config.contains("\n[hosts.t]\n"), "{config}");
    let out = client(&dir, &["whoami", "t"])?;
    assert!(out.status.success(), "{}", text(&out));
    Ok(())
}

/// A sandbox whose proxy credentials change in every session: the config
/// names the variable, never the value, and a refusal is reported at once.
#[test]
fn proxy_credentials_are_read_at_every_run() -> R {
    let h = Harness::start()?;
    let good = code(&h, &[])?;
    let mut fields: Vec<_> = good.split(',').collect();
    let daemon = fields[2].trim_start_matches("https://").to_owned();
    fields[2] = "https://host.invalid:7022";
    let far = fields.join(",");
    // The proxies want u2:p2 and u2:p@/2%40.
    let odd = format!("http://127.0.0.1:{}", connect_proxy(daemon.clone(), Some("dTI6cEAvMiU0MA=="))?);
    let proxy = format!("http://127.0.0.1:{}", connect_proxy(daemon, Some("dTI6cDI="))?);
    let dir = new_dir(&h, "rotating")?;
    let run = |credentials: Option<&str>, args: &[&str]| -> Res<Output> {
        let mut cmd = Command::new(YCH);
        cmd.env("YCH_CONFIG", dir.join("config.toml")).env_remove("YCH_TOKEN").env_remove("T_PROXY").args(args);
        if let Some(c) = credentials {
            cmd.env("T_PROXY", c);
        }
        Ok(cmd.output()?)
    };
    let new = Some("http://u2:p2@other.invalid:8080");
    let out = run(new, &["join", &far, "--proxy", &proxy, "--proxy-auth-env", "T_PROXY"])?;
    assert!(out.status.success(), "{}", text(&out));
    let config = std::fs::read_to_string(dir.join("config.toml"))?;
    assert!(config.contains("proxy_auth_env = \"T_PROXY\"") && !config.contains("u2:p2"), "{config}");
    let out = run(new, &["whoami", "t"])?;
    assert!(out.status.success(), "{}", text(&out));

    let asked = Instant::now();
    let out = run(Some("u1:synthpw"), &["whoami", "t"])?;
    let said = text(&out);
    assert!(!out.status.success() && said.contains("the proxy refused the user name and password"), "{said}");
    assert!(!said.contains("synthpw"), "{said}");
    assert!(asked.elapsed() < Duration::from_secs(20), "{:?}", asked.elapsed());
    let out = run(Some("u1:synthpw"), &["doctor", "t"])?;
    let said = text(&out);
    assert!(!out.status.success() && said.contains("the proxy refused the user name and password"), "{said}");
    assert!(!said.contains("synthpw"), "{said}");
    let out = run(None, &["whoami", "t"])?;
    assert!(!out.status.success() && text(&out).contains("T_PROXY is not set"), "{}", text(&out));

    // A pair is taken literally, also through a dotted name that needs quotes.
    let join = ["join", &far, "--as", "a.b", "--proxy", &odd, "--proxy-auth-env", "T_PROXY"];
    let out = run(Some("u2:p@/2%40"), &join)?;
    assert!(out.status.success(), "{}", text(&out));
    let config = std::fs::read_to_string(dir.join("config.toml"))?;
    assert!(config.contains("\n[hosts.\"a.b\"]\n"), "{config}");
    Ok(())
}

/// The host warns about a private address that it chose, not about one that
/// the owner gave.
#[test]
fn pair_warns_about_a_private_address() -> R {
    let h = Harness::start()?;
    for (args, warned) in [(&["pair"][..], true), (&["pair", "--addr", "127.0.0.1"][..], false)] {
        let out = h.ych_local(args)?;
        assert!(out.status.success(), "{}", text(&out));
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(err.contains("is a private address"), warned, "{err}");
    }
    Ok(())
}

/// Trial T-03: behind Tailscale Funnel the host cannot reach its own public
/// address. The letter is printed all the same, with a way to check it.
#[test]
fn pair_says_when_it_cannot_confirm_the_url() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let good = format!("http://127.0.0.1:{}", h.bearer_port.ok_or("no bearer port")?);
    for (url, noted) in [("http://127.0.0.1:1", true), (good.as_str(), false)] {
        let out = h.ych_local(&["pair", "--url", url])?;
        assert!(out.status.success() && text(&out).contains("ych join ychp1,"), "{}", text(&out));
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(err.contains("could not confirm"), noted, "{err}");
        assert_eq!(err.contains(&format!("{url}/v1/whoami")), noted, "{err}");
    }
    Ok(())
}

/// Without a name `ych doctor` takes the only host, and never guesses.
#[test]
fn doctor_finds_the_only_host() -> R {
    let h = Harness::start()?;
    let dir = new_dir(&h, "doctor")?;
    let out = client(&dir, &["join", &code(&h, &[])?])?;
    assert!(out.status.success(), "{}", text(&out));
    let out = client(&dir, &["doctor"])?;
    assert!(out.status.success() && text(&out).contains("whoami"), "{}", text(&out));
    let out = client(&dir, &["join", &code(&h, &[])?, "--as", "second"])?;
    assert!(out.status.success(), "{}", text(&out));
    let out = client(&dir, &["doctor"])?;
    assert!(!out.status.success() && text(&out).contains("ych doctor HOST"), "{}", text(&out));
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

    let token_file = std::fs::read_dir(&dir)?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "token"))
        .ok_or("no token file")?;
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

    // `ych lockdown` makes this file; on Windows only an installed service's
    // account may run it (spec §17.4, §12.3).
    let lock = h.state_dir().join("lockdown");
    std::fs::write(&lock, "")?;
    refused(&pair(port, &mine, &[], &good)?, 423, "locked")?;
    std::fs::remove_file(&lock)?;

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

/// The host registered the token, but no reply came back. The same command
/// finishes the job later: the client has kept the token it sent.
#[test]
fn join_again_after_lost_replies() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let target = h.bearer_port.ok_or("no bearer port")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    let silent = Arc::new(AtomicBool::new(true));
    let quiet = Arc::clone(&silent);
    // Ends with the test process.
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            if let Ok((_, reply)) = super::core_client::relay(&conn, target)
                && !quiet.load(Ordering::Acquire)
            {
                let _ = (&conn).write_all(&reply);
            }
        }
    });
    let code = code(&h, &["--url", &url])?;
    let dir = new_dir(&h, "patient")?;
    let out = client(&dir, &["join", &code])?;
    assert!(!out.status.success() && text(&out).contains("same command again"), "{}", text(&out));
    assert_eq!(codes_on_disk(&h)?, "", "the host has accepted the token");
    silent.store(false, Ordering::Release);
    let out = client(&dir, &["join", &code])?;
    assert!(out.status.success(), "{}", text(&out));
    let out = client(&dir, &["whoami", "t"])?;
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(std::fs::read_to_string(h.host_dir().join("tokens"))?.lines().count(), 1);
    Ok(())
}

/// A key that the owner added by hand while the daemon runs joins without
/// using up the code (`409 exists`).
#[test]
fn a_key_listed_by_hand_keeps_the_code() -> R {
    let h = Harness::start()?;
    let dir = new_dir(&h, "known")?;
    let fp = keygen(&dir, "client")?;
    let file = h.host_dir().join("authorized_clients");
    let before = format!("{}{fp} name=byhand role=ro\n", std::fs::read_to_string(&file)?);
    std::fs::write(&file, &before)?;
    let out = client(&dir, &["join", &code(&h, &[])?])?;
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(std::fs::read_to_string(&file)?, before);
    assert_eq!(codes_on_disk(&h)?.lines().count(), 1, "the code is still unused");
    // The role is the one in the file, not the code's.
    let out = client(&dir, &["x", "t", "--", "hostname"])?;
    assert!(!out.status.success() && text(&out).to_lowercase().contains("forbidden"), "{}", text(&out));
    Ok(())
}

/// An unknown client that resets its `pair` request must not keep the
/// connection (and one of the daemon's 64 places) for the idle minute.
#[test]
fn a_reset_pair_request_ends_the_connection() -> R {
    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut f = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        f.extend_from_slice(&[kind, flags]);
        f.extend_from_slice(&stream.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let mut s = TcpStream::connect(("127.0.0.1", h.bearer_port.ok_or("no bearer port")?))?;
    // HPACK: POST, http, then :path, :authority and authorization as literals.
    let mut head = vec![0x83, 0x86];
    for (name, value) in [(&[0x04][..], "/v1/pair"), (&[0x01], "host"), (&[0x0f, 0x08], "Bearer nobody")] {
        head.extend_from_slice(name);
        head.push(value.len() as u8);
        head.extend_from_slice(value.as_bytes());
    }
    let mut start = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    start.extend(frame(4, 0, 0, &[])); // SETTINGS
    start.extend(frame(1, 4, 1, &head)); // HEADERS, END_HEADERS; the body never comes
    s.write_all(&start)?;
    std::thread::sleep(Duration::from_millis(500));
    s.write_all(&frame(3, 0, 1, &8u32.to_be_bytes()))?; // RST_STREAM, CANCEL
    let asked = Instant::now();
    s.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut rest = Vec::new();
    match s.read_to_end(&mut rest) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => return Err(format!("the connection is still open: {e}").into()),
    }
    // Sooner than any idle timeout (10 s before a request, 60 s after).
    assert!(asked.elapsed() < Duration::from_secs(8), "{:?}", asked.elapsed());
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
