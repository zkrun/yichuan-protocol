//! The core profile (spec §1.1, §1.2) as a third party would use it: the
//! commands of `docs/client.md` and the Python example, run against a daemon.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};
use std::time::Duration;

use super::p2_harness::*;

const GUIDE: &str = include_str!("../../../../docs/client.md");
const CLIENT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/python/ych_core.py");

fn bearer_host() -> Res<(Harness, String)> {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let file = h.work("token");
    let out = h.ych_local(&["token", "new", "core", "--out", file.to_str().ok_or("path")?])?;
    assert!(out.status.success(), "token new: {}", String::from_utf8_lossy(&out.stderr));
    let token = std::fs::read_to_string(&file)?.trim().to_owned();
    Ok((h, token))
}

fn python(port: u16, token: &str, env: &[(&str, &str)], args: &[&str]) -> Res<Output> {
    Ok(Command::new("python3")
        .arg("-B")
        .arg(CLIENT)
        .args(args)
        .env("YCH_URL", format!("http://127.0.0.1:{port}"))
        .env("YCH_TOKEN", token)
        .env("NO_PROXY", "127.0.0.1")
        .envs(env.iter().copied())
        .output()?)
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// Every op is in exactly one profile of the table in spec §1.1.
#[test]
fn every_op_has_one_profile() -> R {
    let spec = include_str!("../../../../spec/spec.md");
    let section = spec.split("### 1.1 Profiles").nth(1).and_then(|s| s.split("### 1.2").next()).ok_or("no §1.1")?;
    let mut listed = Vec::new();
    for row in section.lines().filter(|l| l.starts_with("| `")) {
        let ops = row.split('|').nth(2).ok_or("no ops column")?;
        listed.extend(ops.split_whitespace().map(|op| op.trim_matches('`')));
    }
    let mut known: Vec<_> = ych_proto::ops::OP_SPECS.iter().map(|op| op.name).collect();
    listed.sort_unstable();
    known.sort_unstable();
    assert_eq!(listed, known);
    Ok(())
}

/// The shell blocks of the guide, joined, run as one script.
#[test]
#[cfg_attr(windows, ignore = "unix-only: the guide's bash, curl and jq commands")]
fn guide_commands_work() -> R {
    let (h, token) = bearer_host()?;
    let mut script = String::from("set -eu\n");
    for block in GUIDE.split("```sh\n").skip(1) {
        script.push_str(block.split("```").next().ok_or("open block")?);
    }
    let out = Command::new("bash")
        .args(["-c", &script])
        .env("YCH_URL", format!("http://127.0.0.1:{}", h.bearer_port.ok_or("no bearer port")?))
        .env("YCH_TOKEN", &token)
        .env("NO_PROXY", "127.0.0.1")
        .output()?;
    assert!(out.status.success(), "{}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<_> = stdout.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines, ["exited", "0", "started", "done", "started", "done"], "{}", text(&out));
    Ok(())
}

#[test]
#[cfg_attr(windows, ignore = "unix-only: POSIX sh scripts")]
fn python_client_runs_waits_and_reads() -> R {
    let (h, token) = bearer_host()?;
    let port = h.bearer_port.ok_or("no bearer port")?;

    let out = python(port, &token, &[], &["run", "echo hello; exit 3"])?;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("\nhello\n"), "{}", text(&out));

    // Out of budget: 75 and a job id that a later call picks up.
    let out = python(port, &token, &[("YCH_BUDGET", "0")], &["run", "sleep 3; seq 1 20000; echo late"])?;
    assert_eq!(out.status.code(), Some(75), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let job = err.rsplit("wait ").next().ok_or("no job id")?.trim().to_owned();
    let out = python(port, &token, &[], &["wait", &job])?;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("\nlate\n"), "{}", text(&out));

    // More than one page of output, nothing missing.
    let out = python(port, &token, &[], &["output", &job])?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let numbers: Vec<u32> = stdout.lines().filter_map(|l| l.parse().ok()).collect();
    assert!(numbers.iter().copied().eq(1..=20000), "{} numbers, {}", numbers.len(), out.status);

    // Refusals end at once and do not print the token.
    let wrong = format!("ych_{}", "a".repeat(52));
    let out = python(port, &wrong, &[], &["run", "true"])?;
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("unauthorized") && !text(&out).contains(&wrong), "{}", text(&out));
    Ok(())
}

/// Spec §1.2 item 3: the reply to `exec` is lost, the client repeats the
/// request, and the script has run once.
#[test]
#[cfg_attr(windows, ignore = "unix-only: POSIX sh script")]
fn python_client_survives_a_lost_reply() -> R {
    let (h, token) = bearer_host()?;
    let target = h.bearer_port.ok_or("no bearer port")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let (sent, execs) = std::sync::mpsc::channel();
    // Ends with the test process.
    std::thread::spawn(move || {
        let mut lost = false;
        for conn in listener.incoming().flatten() {
            let (path, reply) = match relay(&conn, target) {
                Ok(done) => done,
                Err(e) => panic!("relay: {e}"),
            };
            if path == "/v1/exec" {
                let _ = sent.send(());
                if !lost {
                    lost = true;
                    continue; // the daemon has answered; the client never hears it
                }
            }
            let _ = (&conn).write_all(&reply);
        }
    });

    let mark = h.work("mark");
    let script = format!("echo ran >> '{}'; echo ok", mark.display());
    let out = python(port, &token, &[], &["run", &script])?;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(execs.try_iter().count(), 2, "one lost, one repeated");
    assert_eq!(std::fs::read_to_string(&mark)?, "ran\n");
    Ok(())
}

/// Read one request, send it to the daemon, return its path and the reply.
pub(super) fn relay(mut conn: &TcpStream, target: u16) -> Res<(String, Vec<u8>)> {
    conn.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let (head, body_at) = loop {
        let n = conn.read(&mut buf)?;
        if n == 0 {
            return Err("closed inside the headers".into());
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break (String::from_utf8(raw[..i].to_vec())?, i + 4);
        }
    };
    let mut lines = head.split("\r\n");
    let path = lines.next().and_then(|l| l.split(' ').nth(1)).ok_or("no path")?.to_owned();
    let headers: Vec<_> = lines.filter_map(|l| l.split_once(": ")).collect();
    let length: usize =
        headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).ok_or("no length")?.1.parse()?;
    while raw.len() < body_at + length {
        let n = conn.read(&mut buf)?;
        if n == 0 {
            return Err("closed inside the body".into());
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let hop = ["host", "connection", "content-length"];
    let forward: Vec<_> =
        headers.iter().filter(|(k, _)| !hop.contains(&k.to_ascii_lowercase().as_str())).copied().collect();
    let http = http_plain(target, "POST", &path, &forward, &raw[body_at..])?;
    let mut reply = format!(
        "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        http.status,
        http.body.len()
    )
    .into_bytes();
    reply.extend_from_slice(&http.body);
    Ok((path, reply))
}
