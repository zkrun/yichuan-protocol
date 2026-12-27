//! `ych doctor HOST`: checks in order proxy/SOCKS, DNS, TLS pinning,
//! `whoami`, clock skew and the hello cache; one line per check (design §3.11).

use std::fmt::Display;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use tokio::net::TcpStream;
use tokio::time::Instant;
use ych_client::{CallError, Client, ClientConfig, without_userinfo};
use ych_proto::{HelloResult, WhoamiResult};

use crate::out::outln;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Upper bound for waiting for the preconnect hook's port to come up.
const PRECONNECT_WAIT: Duration = Duration::from_secs(15);
const MAX_CLOCK_SKEW_MS: i128 = 60_000;
const STEPS: [&str; 6] = ["proxy", "dns", "tls", "whoami", "clock", "hello-cache"];

#[derive(Debug, Default)]
struct Report {
    failed: bool,
}

impl Report {
    fn ok(&self, step: &str, detail: impl Display) {
        outln!("ok   {step:<12} {detail}");
    }

    fn fail(&mut self, step: &str, detail: impl Display) {
        self.failed = true;
        outln!("FAIL {step:<12} {detail}");
    }

    fn skip(&mut self, steps: &[&str], reason: &str) {
        for step in steps {
            self.fail(step, format!("skipped ({reason})"));
        }
    }

    fn exit_code(&self) -> u8 {
        u8::from(self.failed)
    }
}

#[derive(Debug)]
struct Target {
    host: String,
    port: u16,
}

fn parse_authority(url: &str, default_port: u16) -> Result<Target> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split('/').next().unwrap_or(rest);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| anyhow!("bad IPv6 host"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| anyhow!("bad port"))?,
            None => default_port,
        };
        (host.to_owned(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        (host.to_owned(), port.parse::<u16>().map_err(|_| anyhow!("bad port"))?)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() {
        bail!("no host in URL");
    }
    Ok(Target { host, port })
}

fn proxy_target(url: &str) -> Result<Target> {
    let scheme = url.split_once("://").map_or(String::new(), |(s, _)| s.to_ascii_lowercase());
    let default_port = match scheme.as_str() {
        "socks5h" | "socks5" => 1080,
        "https" => 443,
        _ => 8080,
    };
    parse_authority(url, default_port)
}

async fn connect(host: &str, port: u16, timeout: Duration) -> std::io::Result<TcpStream> {
    match tokio::time::timeout(timeout, TcpStream::connect((host, port))).await {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "connection timed out")),
    }
}

async fn run_preconnect(cmd: &str, budget: Duration) -> Option<std::process::ExitStatus> {
    let limit = PRECONNECT_WAIT.min(budget);
    if limit.is_zero() {
        return None;
    }
    let child = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .status();
    match tokio::time::timeout(limit, child).await {
        Ok(Ok(status)) => Some(status),
        _ => None,
    }
}

/// Poll until the proxy port accepts TCP connections or `deadline` passes.
async fn wait_reachable(host: &str, port: u16, deadline: Instant) -> bool {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        if connect(host, port, left.min(CONNECT_TIMEOUT)).await.is_ok() {
            return true;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100).min(left)).await;
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// True if the proxy resolves host names itself (everything except socks5://).
fn proxy_resolves(url: &str) -> bool {
    let scheme = url.split_once("://").map_or("", |(s, _)| s);
    !scheme.eq_ignore_ascii_case("socks5") && !scheme.eq_ignore_ascii_case("socks4")
}

async fn local_dns(report: &mut Report, server: &Target, deadline: Instant) -> bool {
    let dns_timeout = CONNECT_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()));
    let lookup = tokio::time::timeout(dns_timeout, tokio::net::lookup_host((server.host.as_str(), server.port))).await;
    match lookup {
        Ok(Ok(addrs)) => {
            let addrs: Vec<_> = addrs.collect();
            match addrs.first() {
                Some(first) => {
                    report.ok(STEPS[1], format!("{} -> {} ({} address(es))", server.host, first, addrs.len()));
                    true
                }
                None => {
                    report.fail(STEPS[1], format!("{} resolved to no addresses", server.host));
                    false
                }
            }
        }
        Ok(Err(e)) => {
            report.fail(STEPS[1], format!("{}: {e}", server.host));
            false
        }
        Err(_) => {
            report.fail(STEPS[1], format!("{}: resolution timed out", server.host));
            false
        }
    }
}

pub async fn run(cfg: &ClientConfig, host: &str) -> Result<u8> {
    let entry = cfg.hosts.get(host).ok_or_else(|| anyhow!("unknown host {host:?} (not in config)"))?;
    let deadline = Instant::now() + cfg.budget();
    let mut report = Report::default();
    // Not a check, so not on stdout: one line per check there.
    eprintln!("ych {}", env!("CARGO_PKG_VERSION"));

    // 1. Proxy / SOCKS.
    let mut proxy_ok = true;
    let proxy = match entry.proxy_url() {
        Ok(proxy) => proxy,
        Err(e) => {
            report.fail(STEPS[0], format!("{e:#}"));
            report.skip(&STEPS[1..], "no usable proxy");
            return Ok(report.exit_code());
        }
    };
    match &proxy {
        None => report.ok(STEPS[0], "none (direct)"),
        Some(url) => {
            let shown = without_userinfo(url);
            let target = match proxy_target(url) {
                Ok(target) => Some(target),
                Err(e) => {
                    report.fail(STEPS[0], format!("{shown}: {e}"));
                    proxy_ok = false;
                    None
                }
            };
            if let Some(target) = target {
                let timeout = CONNECT_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()));
                match connect(&target.host, target.port, timeout).await {
                    Ok(_) => report.ok(STEPS[0], format!("{shown} reachable")),
                    Err(first) => {
                        let reason = format!("{shown}: {first} ({:?})", first.kind());
                        match &cfg.preconnect {
                            Some(cmd) => {
                                let left = deadline.saturating_duration_since(Instant::now());
                                let _ = run_preconnect(cmd, left).await;
                                let wait = PRECONNECT_WAIT.min(deadline.saturating_duration_since(Instant::now()));
                                if wait_reachable(&target.host, target.port, Instant::now() + wait).await {
                                    report.ok(STEPS[0], format!("{reason}; preconnect hook restored it"));
                                } else {
                                    report.fail(STEPS[0], format!("{reason}; preconnect hook did not restore it"));
                                    proxy_ok = false;
                                }
                            }
                            None => {
                                report.fail(STEPS[0], format!("{reason} (no preconnect hook)"));
                                proxy_ok = false;
                            }
                        }
                    }
                }
            }
        }
    }
    if !proxy_ok {
        report.skip(&STEPS[1..], "proxy unreachable");
        return Ok(report.exit_code());
    }

    // 2. DNS.
    // Check the URL as requests will parse it (user info refused) and use
    // the normalised form from here on; never print the raw string.
    let server = match ych_client::parse_host_url(&entry.url) {
        Ok(url) => match parse_authority(url.as_str(), 443) {
            Ok(server) => Some(server),
            Err(e) => {
                report.fail(STEPS[1], format!("{}: {e}", without_userinfo(url.as_str())));
                None
            }
        },
        Err(e) => {
            report.fail(STEPS[1], format!("host {host:?}: {e}"));
            None
        }
    };
    let server = match server {
        Some(server) => server,
        None => {
            report.skip(&STEPS[2..], "bad server URL");
            return Ok(report.exit_code());
        }
    };
    // socks5h and HTTP(S) proxies resolve the target themselves; the local
    // resolver may not even work there (e.g. the sandbox), so do not test it.
    if let Some(proxy) = proxy.as_deref().filter(|p| proxy_resolves(p)) {
        report.ok(STEPS[1], format!("{} resolved by proxy {}", server.host, without_userinfo(proxy)));
    } else if !local_dns(&mut report, &server, deadline).await {
        report.skip(&STEPS[2..], "DNS failed");
        return Ok(report.exit_code());
    }

    // 3. TLS pinning + 4. whoami. The pinned handshake is exercised by the
    // authenticated call; a pin mismatch is reported separately from HTTP
    // errors (which prove the TLS handshake itself succeeded).
    let remaining = deadline.saturating_duration_since(Instant::now());
    let client = match Client::new(cfg, host, Instant::now() + remaining) {
        Ok(client) => client,
        Err(e) => {
            report.fail(STEPS[2], format!("client setup failed: {e:#}"));
            report.skip(&STEPS[3..], "TLS check failed");
            return Ok(report.exit_code());
        }
    };
    let cache_age_before = client.cached_hello_age();
    let whoami =
        tokio::time::timeout(remaining, client.call::<_, WhoamiResult>("whoami", &serde_json::json!({}))).await;

    let mut tls_ok = false;
    let mut whoami_ok = false;
    match whoami {
        Ok(Ok(result)) => {
            report.ok(STEPS[2], format!("pinned {}", entry.fp));
            tls_ok = true;
            if result.proto == ych_proto::PROTO {
                report.ok(STEPS[3], format!("host={} proto={} rev={}", result.host, result.proto, result.rev));
                whoami_ok = true;
            } else {
                report.fail(STEPS[3], format!("unexpected proto {:?} (want {:?})", result.proto, ych_proto::PROTO));
            }
        }
        Ok(Err(CallError::Api { status, body })) => {
            report.ok(STEPS[2], format!("pinned {}", entry.fp));
            tls_ok = true;
            report.fail(STEPS[3], format!("{status} {:?}: {}", body.error.code, body.error.msg));
        }
        Ok(Err(CallError::Transport(e))) => {
            let msg = format!("{e:#}");
            if msg.contains("fingerprint mismatch") {
                report.fail(STEPS[2], format!("pin mismatch: {msg}"));
            } else {
                report.fail(STEPS[2], format!("no answer: {msg}"));
            }
        }
        Err(_) => report.fail(STEPS[2], "timed out"),
    }
    if !tls_ok {
        report.skip(&STEPS[3..], "TLS check failed");
        return Ok(report.exit_code());
    }
    if !whoami_ok {
        report.skip(&STEPS[4..], "whoami failed");
        return Ok(report.exit_code());
    }

    // 5. Clock skew, using a fresh `hello` (not the cache).
    let remaining = deadline.saturating_duration_since(Instant::now());
    let hello_call =
        tokio::time::timeout(remaining, client.call::<_, HelloResult>("hello", &serde_json::json!({}))).await;
    let mut hello = None;
    match hello_call {
        Ok(Ok(result)) => {
            let skew = result.host.now as i128 - now_ms() as i128;
            if skew.abs() <= MAX_CLOCK_SKEW_MS {
                report.ok(STEPS[4], format!("skew {skew:+} ms"));
            } else {
                report.fail(STEPS[4], format!("skew {skew:+} ms exceeds {MAX_CLOCK_SKEW_MS} ms"));
            }
            hello = Some(result);
        }
        Ok(Err(e)) => report.fail(STEPS[4], format!("hello failed: {e}")),
        Err(_) => report.fail(STEPS[4], "hello timed out"),
    }

    // 6. Hello cache.
    if let Some(age) = cache_age_before {
        report.ok(STEPS[5], format!("fresh cache (age {}s): {}", age.as_secs(), client.hello_cache_path().display()));
    } else if let Some(hello) = &hello {
        match client.save_hello(hello) {
            Ok(path) => report.ok(STEPS[5], format!("refreshed: wrote {}", path.display())),
            Err(e) => report.fail(STEPS[5], format!("cannot write {}: {e}", client.hello_cache_path().display())),
        }
    } else {
        report.fail(STEPS[5], "no fresh hello available");
    }

    Ok(report.exit_code())
}

#[cfg(test)]
mod tests {
    use super::{proxy_resolves, without_userinfo};

    #[test]
    fn proxy_credentials_are_never_printed() {
        assert_eq!(without_userinfo("socks5h://u:p%40ss@127.0.0.1:1080"), "socks5h://***@127.0.0.1:1080");
        assert_eq!(without_userinfo("http://user@proxy:8080/x?a@b"), "http://***@proxy:8080/x?a@b");
        assert_eq!(without_userinfo("socks5h://127.0.0.1:1080"), "socks5h://127.0.0.1:1080");
        assert_eq!(without_userinfo("u:p@host:1"), "***@host:1");
    }

    #[test]
    fn remote_resolving_proxies_skip_local_dns() {
        for p in ["socks5h://127.0.0.1:1080", "SOCKS5H://h:1", "http://proxy:8080", "https://proxy"] {
            assert!(proxy_resolves(p), "{p}");
        }
        for p in ["socks5://127.0.0.1:1080", "socks4://h:1"] {
            assert!(!proxy_resolves(p), "{p}");
        }
    }
}
