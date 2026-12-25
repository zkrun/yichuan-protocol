//! Shared daemon harness for conformance_p2 (W0-02) and conformance_p3
//! (W0-04, via `#[path]`). Cards add helpers in their own module file, not
//! here, so card PRs do not conflict. Only the integrator changes this file.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

pub type R = Result<(), Box<dyn std::error::Error>>;
pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

pub const YCH: &str = env!("CARGO_BIN_EXE_ych");

#[derive(Debug, Clone, Default)]
pub struct Opts {
    /// CLI budget in seconds (default 30).
    pub budget_s: Option<u64>,
    /// Also listen in bearer mode on plain HTTP loopback (spec §6.6, P2-01).
    pub bearer: bool,
    /// Extra environment for the daemon (W0-04: e.g. a `PATH` without tmux).
    pub daemon_env: Vec<(String, String)>,
}

pub struct Harness {
    pub dir: tempfile::TempDir,
    pub port: u16,
    /// Plain-HTTP bearer listener, when `Opts::bearer`.
    pub bearer_port: Option<u16>,
    daemon: Option<Child>,
    daemon_env: Vec<(String, String)>,
}

#[path = "../util/port.rs"]
mod port;
pub use port::free_port;

impl Harness {
    pub fn start() -> Res<Self> {
        Self::start_with(Opts::default())
    }

    pub fn start_with(opts: Opts) -> Res<Self> {
        let dir = tempfile::tempdir()?;
        let port = free_port()?;
        let bearer_port = if opts.bearer { Some(free_port()?) } else { None };
        let host = dir.path().join("host");
        let client = dir.path().join("client");
        std::fs::create_dir_all(dir.path().join("work"))?;
        let host_fp = keygen(&host, "host")?;
        let client_fp = keygen(&client, "client")?;
        std::fs::write(host.join("authorized_clients"), format!("{client_fp} name=test role=admin\n"))?;
        let mut daemon = String::from(
            "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
             authorized_clients = \"authorized_clients\"\n",
        );
        if bearer_port.is_some() {
            std::fs::write(host.join("tokens"), "")?;
            daemon.push_str("tokens = \"tokens\"\n");
        }
        daemon.push_str(&format!("[[listen]]\naddr = \"127.0.0.1:{port}\"\n"));
        if let Some(bp) = bearer_port {
            daemon.push_str(&format!("[[listen]]\naddr = \"127.0.0.1:{bp}\"\nauth = \"bearer\"\ntls = false\n"));
        }
        std::fs::write(host.join("daemon.toml"), daemon)?;
        std::fs::write(
            client.join("config.toml"),
            format!(
                "budget_s = {}\ncert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n\
                 [hosts.t]\nurl = \"https://127.0.0.1:{port}\"\nfp = \"{host_fp}\"\n",
                opts.budget_s.unwrap_or(30)
            ),
        )?;
        let mut h = Harness { dir, port, bearer_port, daemon: None, daemon_env: opts.daemon_env };
        h.start_daemon()?;
        Ok(h)
    }

    pub fn start_daemon(&mut self) -> R {
        let log = self.dir.path().join("daemon.stderr");
        let child = Command::new(YCH)
            .arg("daemon")
            .arg(self.daemon_toml())
            .envs(self.daemon_env.iter().map(|(k, v)| (k, v)))
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log)?)
            .spawn()?;
        self.daemon = Some(child);
        let deadline = Instant::now() + Duration::from_secs(10);
        for port in std::iter::once(self.port).chain(self.bearer_port) {
            while TcpStream::connect(("127.0.0.1", port)).is_err() {
                let exited = self.daemon.as_mut().and_then(|d| d.try_wait().ok().flatten());
                if exited.is_some() || Instant::now() > deadline {
                    let stderr = std::fs::read_to_string(&log).unwrap_or_default();
                    return Err(format!("daemon did not start on port {port} (exit: {exited:?}): {stderr}").into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        Ok(())
    }

    pub fn stop_daemon(&mut self) {
        if let Some(mut d) = self.daemon.take() {
            let _ = d.kill();
            let _ = d.wait();
        }
    }

    /// Replace the environment added to the daemon from the next
    /// `start_daemon` / `restart_daemon` on, keeping the state directory
    /// (P3: start with `YCH_TEST_CRASH`, restart without it).
    #[allow(dead_code)] // used by conformance_p3 only
    pub fn set_daemon_env(&mut self, env: Vec<(String, String)>) {
        self.daemon_env = env;
    }

    pub fn restart_daemon(&mut self) -> R {
        self.stop_daemon();
        self.start_daemon()
    }

    pub fn daemon_toml(&self) -> PathBuf {
        self.dir.path().join("host/daemon.toml")
    }

    pub fn host_dir(&self) -> PathBuf {
        self.dir.path().join("host")
    }

    pub fn state_dir(&self) -> PathBuf {
        self.dir.path().join("host/state")
    }

    /// Scratch directory for remote files (same machine). Absolute paths.
    pub fn work(&self, rel: &str) -> PathBuf {
        self.dir.path().join("work").join(rel)
    }

    pub fn client_config(&self) -> PathBuf {
        self.dir.path().join("client/config.toml")
    }

    /// Run `ych` with the client config; working directory is the client dir.
    pub fn ych(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<Output, std::io::Error> {
        let mut cmd = Command::new(YCH);
        cmd.env("YCH_CONFIG", self.client_config())
            .current_dir(self.dir.path().join("client"))
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = cmd.spawn()?;
        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(input)?;
        }
        child.wait_with_output()
    }

    /// Host-local command (`ych token`, `ych lockdown`, …) against this daemon's config.
    /// All of them take `--daemon-config`, independent of the client `--config`/`YCH_CONFIG`.
    pub fn ych_local(&self, args: &[&str]) -> Result<Output, std::io::Error> {
        let mut cmd = Command::new(YCH);
        cmd.args(args);
        cmd.arg("--daemon-config").arg(self.daemon_toml());
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).output()
    }

    /// `ych --json call t OP` with JSON args on stdin.
    pub fn call_raw(&self, op: &str, args: &serde_json::Value) -> Result<Output, std::io::Error> {
        let input = serde_json::to_vec(args).unwrap_or_default();
        self.ych(&["--json", "call", "t", op], Some(&input))
    }

    /// Parsed response body (a result or `{"error":…}`).
    pub fn call(&self, op: &str, args: &serde_json::Value) -> Res<serde_json::Value> {
        let out = self.call_raw(op, args)?;
        Ok(serde_json::from_slice(&out.stdout).map_err(|e| {
            format!("{e}: {} / {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
        })?)
    }

    pub fn spawn_call(&self, op: &str, args: &serde_json::Value) -> Result<Child, std::io::Error> {
        let mut cmd = Command::new(YCH);
        cmd.env("YCH_CONFIG", self.client_config())
            .args(["--json", "call", "t", op])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(&serde_json::to_vec(args).unwrap_or_default())?;
        }
        Ok(child)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

pub fn keygen(dir: &Path, name: &str) -> Res<String> {
    let out = Command::new(YCH).args(["keygen", "--name", name, "--out"]).arg(dir).output()?;
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

/// Error code of a parsed response, if it is an error.
pub fn err_code(v: &serde_json::Value) -> Option<&str> {
    v["error"]["code"].as_str()
}

/// Minimal HTTP/1.1 response from the plain bearer listener.
#[derive(Debug)]
pub struct Http {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Http {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> Res<serde_json::Value> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}

/// One request over plain HTTP/1.1 (`Connection: close`). Only for the
/// loopback bearer listener; key mode needs TLS and goes through `ych`.
pub fn http_plain(port: u16, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Res<Http> {
    let mut s = TcpStream::connect(("127.0.0.1", port))?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    s.write_all(req.as_bytes())?;
    s.write_all(body)?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw)?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no header end")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|c| c.parse().ok()).ok_or("bad status")?;
    let headers = lines
        .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned())))
        .collect::<Vec<_>>();
    let mut body = raw[split + 4..].to_vec();
    if headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked")) {
        body = dechunk(&body)?;
    }
    Ok(Http { status, headers, body })
}

fn dechunk(mut b: &[u8]) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n").ok_or("bad chunk")?;
        let size = usize::from_str_radix(std::str::from_utf8(&b[..eol])?.split(';').next().unwrap_or("").trim(), 16)?;
        b = &b[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        out.extend_from_slice(b.get(..size).ok_or("short chunk")?);
        b = b.get(size + 2..).ok_or("short chunk")?;
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}
