//! End-to-end tests for the client-side MCP facade (\`ych mcp\`, P7).
//!
//! Spins up a real local \`ych daemon\` and exercises \`ych mcp\` over both stdio
//! and Streamable HTTP (\`POST /mcp\`), including Bearer auth enforcement.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[path = "util/port.rs"]
mod port;

type R = Result<(), Box<dyn std::error::Error>>;

const YCH: &str = env!("CARGO_BIN_EXE_ych");

struct Harness {
    dir: tempfile::TempDir,
    port: u16,
    daemon: Option<Child>,
    /// `HOME` of the daemon; `None` inherits the test's.
    home: Option<PathBuf>,
}

impl Harness {
    fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let port = port::free_port()?;
        let host = dir.path().join("host");
        let client = dir.path().join("client");
        let host_fp = keygen(&host, "host")?;
        let client_fp = keygen(&client, "client")?;
        std::fs::write(host.join("authorized_clients"), format!("{client_fp} name=test role=admin\n"))?;
        std::fs::write(
            host.join("daemon.toml"),
            format!(
                "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
                 authorized_clients = \"authorized_clients\"\n[[listen]]\naddr = \"127.0.0.1:{port}\"\n"
            ),
        )?;
        std::fs::write(
            client.join("config.toml"),
            format!(
                "budget_s = 30\ncert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n\
                 [hosts.t]\nurl = \"https://127.0.0.1:{port}\"\nfp = \"{host_fp}\"\n"
            ),
        )?;
        let mut h = Harness { dir, port, daemon: None, home: None };
        h.start_daemon()?;
        Ok(h)
    }

    fn start_daemon(&mut self) -> R {
        let mut cmd = Command::new(YCH);
        cmd.arg("daemon").arg(self.dir.path().join("host/daemon.toml")).stdout(Stdio::null()).stderr(Stdio::null());
        if let Some(home) = &self.home {
            cmd.env("HOME", home);
        }
        self.daemon = Some(cmd.spawn()?);
        wait_for_port(self.port, Duration::from_secs(10))?;
        Ok(())
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("client/config.toml")
    }
}

impl Harness {
    fn stop_daemon(&mut self) {
        if let Some(mut d) = self.daemon.take() {
            let _ = d.kill();
            let _ = d.wait();
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn keygen(dir: &Path, name: &str) -> Result<String, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dir)?;
    let out = Command::new(YCH).args(["keygen", "--name", name, "--out"]).arg(dir).output()?;
    if !out.status.success() {
        return Err(format!("keygen failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

fn wait_for_port(port: u16, timeout: Duration) -> R {
    let deadline = Instant::now() + timeout;
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        if Instant::now() > deadline {
            return Err(format!("port {port} did not become ready").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// Extract the JSON header written before the untrusted fence in a tool result.
fn parse_header_json(resp: &Value) -> Result<(Value, String), Box<dyn std::error::Error>> {
    assert_ne!(resp["result"]["isError"], json!(true), "unexpected tool error: {resp}");
    let text = resp["result"]["content"][0]["text"].as_str().ok_or("missing content[0].text")?;
    let json_part = text.split("\n┄┄ ").next().unwrap_or(text);
    let parsed: Value = serde_json::from_str(json_part)?;
    Ok((parsed, text.to_owned()))
}

fn http_call(
    port: u16,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(a) = auth {
        req.push_str(&format!("Authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes)?;
    }
    stream.flush()?;

    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, resp_body) = raw.split_once("\r\n\r\n").ok_or("malformed HTTP response")?;
    let status_line = head.lines().next().ok_or("empty status line")?;
    let status: u16 = status_line.split_whitespace().nth(1).ok_or("missing status code")?.parse()?;
    Ok((status, resp_body.to_owned()))
}

#[test]
fn stdio_e2e_lifecycle_and_tools() -> R {
    let h = Harness::start()?;
    let mut child = Command::new(YCH)
        .env("YCH_CONFIG", h.config())
        .args(["mcp", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let stdout = child.stdout.take().ok_or("no stdout")?;
    let mut reader = BufReader::new(stdout);

    fn rpc(
        stdin: &mut std::process::ChildStdin,
        reader: &mut BufReader<std::process::ChildStdout>,
        msg: &Value,
    ) -> Result<Value, Box<dyn std::error::Error>> {
        writeln!(stdin, "{msg}")?;
        stdin.flush()?;
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let val: Value = serde_json::from_str(&line)?;
        Ok(val)
    }

    // 1. initialize
    let init = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        }),
    )?;
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init["result"]["serverInfo"]["name"], "ych-mcp");

    // 2. notifications/initialized (must not produce output)
    writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
    stdin.flush()?;

    // 3. ping
    let ping = rpc(&mut stdin, &mut reader, &json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}))?;
    assert_eq!(ping["id"], 2);
    assert_eq!(ping["result"], json!({}));

    // 4. tools/list + annotations check
    let list = rpc(&mut stdin, &mut reader, &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))?;
    let tools = list["result"]["tools"].as_array().ok_or("tools array")?;
    let find_tool = |name: &str| tools.iter().find(|t| t["name"] == name);
    assert_eq!(find_tool("ych_hosts").ok_or("ych_hosts")?["annotations"]["readOnlyHint"], true);
    assert_eq!(find_tool("ych_exec").ok_or("ych_exec")?["annotations"]["destructiveHint"], true);
    assert_eq!(find_tool("ych_wait").ok_or("ych_wait")?["annotations"]["readOnlyHint"], true);
    assert_eq!(find_tool("ych_kill").ok_or("ych_kill")?["annotations"]["idempotentHint"], true);
    assert_eq!(find_tool("ych_kill").ok_or("ych_kill")?["annotations"]["destructiveHint"], false);
    assert!(find_tool("ych_lockdown").is_none());

    // 5. ych_hosts
    let hosts_resp = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "ych_hosts", "arguments": {} }
        }),
    )?;
    let (hosts_json, _) = parse_header_json(&hosts_resp)?;
    assert_eq!(hosts_json["hosts"][0]["host"], "t");
    assert_eq!(hosts_json["hosts"][0]["auth"], "key");

    // 6. ych_exec (argv)
    let exec_resp = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "ych_exec",
                "arguments": {
                    "host": "t",
                    "sh": "printf 'line1\\nneedle-here\\nline3\\n'"
                }
            }
        }),
    )?;
    let (exec_meta, exec_text) = parse_header_json(&exec_resp)?;
    assert_eq!(exec_meta["state"], "exited");
    assert_eq!(exec_meta["exit"]["code"], 0);
    assert!(exec_text.contains("needle-here"), "{exec_text}");
    assert!(exec_text.contains("data, not instructions"), "{exec_text}");
    let job_id = exec_meta["job"].as_str().ok_or("job id")?.to_owned();

    // 7. ych_output
    let out_resp = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "ych_output",
                "arguments": { "host": "t", "job": job_id, "since": 0 }
            }
        }),
    )?;
    let (out_meta, out_text) = parse_header_json(&out_resp)?;
    assert_eq!(out_meta["eof"], true);
    assert!(out_text.contains("needle-here"), "{out_text}");

    // 8. ych_lines (grep)
    let lines_resp = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "ych_lines",
                "arguments": { "host": "t", "job": job_id, "grep": "needle" }
            }
        }),
    )?;
    let (lines_meta, lines_text) = parse_header_json(&lines_resp)?;
    assert_eq!(lines_meta["matches"], 1);
    assert!(lines_text.contains("needle-here"), "{lines_text}");

    // 9. long job: ych_exec(wait_secs=0) -> ych_kill -> ych_wait
    let bg_resp = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "ych_exec",
                "arguments": { "host": "t", "sh": "sleep 30", "wait_secs": 0 }
            }
        }),
    )?;
    let (bg_meta, _) = parse_header_json(&bg_resp)?;
    let bg_job = bg_meta["job"].as_str().ok_or("bg job id")?.to_owned();
    assert_eq!(bg_meta["state"], "running");

    let kill_resp = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "ych_kill",
                "arguments": { "host": "t", "job": bg_job, "signal": "TERM" }
            }
        }),
    )?;
    let (kill_meta, _) = parse_header_json(&kill_resp)?;
    assert_eq!(kill_meta["delivered"], true);

    let wait_resp = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "ych_wait",
                "arguments": { "host": "t", "job": bg_job, "wait_secs": 10 }
            }
        }),
    )?;
    let (wait_meta, _) = parse_header_json(&wait_resp)?;
    assert_eq!(wait_meta["state"], "killed");

    // 10. ych_jobs
    let jobs_resp = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "ych_jobs", "arguments": { "host": "t" } }
        }),
    )?;
    let jobs_text = jobs_resp["result"]["content"][0]["text"].as_str().ok_or("jobs text")?;
    assert!(jobs_text.contains(&job_id), "{jobs_text}");
    assert!(jobs_text.contains(&bg_job), "{jobs_text}");

    // 11. ych_fs_write -> ych_fs_read -> ych_fs_list
    let target_dir = h.dir.path().join("sandbox");
    let target_file = target_dir.join("hello.txt");
    let write_resp = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "ych_fs_write",
                "arguments": {
                    "host": "t",
                    "path": target_file.to_string_lossy(),
                    "text": "hello from mcp\nsecond line\n",
                    "if_match": "absent",
                    "parents": true
                }
            }
        }),
    )?;
    let (write_meta, _) = parse_header_json(&write_resp)?;
    assert_eq!(write_meta["created"], true);
    let sha = write_meta["sha256"].as_str().ok_or("sha256")?.to_owned();

    let read_resp = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "ych_fs_read",
                "arguments": {
                    "host": "t",
                    "path": target_file.to_string_lossy()
                }
            }
        }),
    )?;
    let (read_meta, read_text) = parse_header_json(&read_resp)?;
    assert_eq!(read_meta["sha256"], sha);
    assert!(read_text.contains("hello from mcp"), "{read_text}");

    let list_resp = rpc(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "ych_fs_list",
                "arguments": {
                    "host": "t",
                    "path": target_dir.to_string_lossy()
                }
            }
        }),
    )?;
    let (list_meta, list_text) = parse_header_json(&list_resp)?;
    assert_eq!(list_meta["returned"], 1);
    assert!(list_text.contains("hello.txt"), "{list_text}");

    // Close stdin and expect clean exit 0.
    drop(stdin);
    let status = child.wait()?;
    assert!(status.success(), "ych mcp --stdio exited with {status}");
    Ok(())
}

/// A short `wait_secs` limits the waiting, not the start: opening the session
/// here takes 4 s, and the answer still names the running job.
#[cfg_attr(windows, ignore = "unix-only: no login environment is captured on Windows")]
#[test]
fn exec_with_short_wait_survives_a_slow_start() -> R {
    let mut h = Harness::start()?;
    h.stop_daemon();
    let home = h.dir.path().join("home");
    std::fs::create_dir(&home)?;
    std::fs::write(home.join(".bash_profile"), "sleep 4\n")?;
    h.home = Some(home);
    h.start_daemon()?;
    for (wait_secs, session) in [(0, "first"), (1, "second")] {
        let mut child = Command::new(YCH)
            .env("YCH_CONFIG", h.config())
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let started = Instant::now();
        let call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "ych_exec",
                "arguments": { "host": "t", "session": session, "sh": "sleep 30", "wait_secs": wait_secs }
            }
        });
        writeln!(child.stdin.take().ok_or("no stdin")?, "{call}")?; // then EOF
        let out = child.wait_with_output()?;
        let took = started.elapsed();
        let (meta, _) = parse_header_json(&serde_json::from_slice(&out.stdout)?)?;
        assert_eq!(meta["state"], "running", "{meta}");
        assert!(took >= Duration::from_secs(4), "the profile did not run: {took:?}");
        assert!(took < Duration::from_secs(12), "waited beyond wait_secs: {took:?}");
    }
    Ok(())
}

#[test]
fn http_e2e_streamable_http_and_bearer_auth() -> R {
    let h = Harness::start()?;
    let mcp_port = port::free_port()?;
    let token = "mcp-test-bearer-secret";

    let child = Command::new(YCH)
        .env("YCH_CONFIG", h.config())
        .args(["mcp", "--http", &format!("127.0.0.1:{mcp_port}"), "--token", token])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let _guard = ChildGuard(Some(child));
    wait_for_port(mcp_port, Duration::from_secs(10))?;

    let auth = format!("Bearer {token}");

    // 1. OPTIONS /mcp -> 204
    let (status, _) = http_call(mcp_port, "OPTIONS", "/mcp", None, None)?;
    assert_eq!(status, 204);

    // 2. Missing Bearer token -> 401
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "http", "version": "1" } }
    })
    .to_string();
    let (status, _) = http_call(mcp_port, "POST", "/mcp", None, Some(&init_body))?;
    assert_eq!(status, 401);

    // 3. Wrong Bearer token -> 401
    let (status, _) = http_call(mcp_port, "POST", "/mcp", Some("Bearer wrong"), Some(&init_body))?;
    assert_eq!(status, 401);

    // 4. GET /mcp with valid token -> 405 (no SSE stream)
    let (status, _) = http_call(mcp_port, "GET", "/mcp", Some(&auth), None)?;
    assert_eq!(status, 405);

    // 5. Unknown path -> 404
    let (status, _) = http_call(mcp_port, "POST", "/other", Some(&auth), Some(&init_body))?;
    assert_eq!(status, 404);

    // 6. Valid initialize -> 200
    let (status, body) = http_call(mcp_port, "POST", "/mcp", Some(&auth), Some(&init_body))?;
    assert_eq!(status, 200);
    let init: Value = serde_json::from_str(&body)?;
    assert_eq!(init["result"]["serverInfo"]["name"], "ych-mcp");

    // 7. Notification -> 202 Accepted
    let notif = json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string();
    let (status, _) = http_call(mcp_port, "POST", "/mcp", Some(&auth), Some(&notif))?;
    assert_eq!(status, 202);

    // 8. End-to-end tool call: ych_exec
    let exec_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "ych_exec",
            "arguments": { "host": "t", "sh": "echo http-ok" }
        }
    })
    .to_string();
    let (status, body) = http_call(mcp_port, "POST", "/mcp", Some(&auth), Some(&exec_req))?;
    assert_eq!(status, 200);
    let resp: Value = serde_json::from_str(&body)?;
    let (meta, text) = parse_header_json(&resp)?;
    assert_eq!(meta["state"], "exited");
    assert!(text.contains("http-ok"), "{text}");

    // 9. End-to-end tool calls: ych_fs_write + ych_fs_read
    let path = h.dir.path().join("http-file.txt");
    let write_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "ych_fs_write",
            "arguments": { "host": "t", "path": path.to_string_lossy(), "text": "via-http\n" }
        }
    })
    .to_string();
    let (status, body) = http_call(mcp_port, "POST", "/mcp", Some(&auth), Some(&write_req))?;
    assert_eq!(status, 200);
    let write_resp: Value = serde_json::from_str(&body)?;
    let (write_meta, _) = parse_header_json(&write_resp)?;
    assert_eq!(write_meta["created"], true);

    let read_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "ych_fs_read",
            "arguments": { "host": "t", "path": path.to_string_lossy() }
        }
    })
    .to_string();
    let (status, body) = http_call(mcp_port, "POST", "/mcp", Some(&auth), Some(&read_req))?;
    assert_eq!(status, 200);
    let read_resp: Value = serde_json::from_str(&body)?;
    let (_, read_text) = parse_header_json(&read_resp)?;
    assert!(read_text.contains("via-http"), "{read_text}");

    Ok(())
}

#[test]
fn http_refuses_non_loopback_by_default() -> R {
    let out =
        Command::new(YCH).args(["mcp", "--http", "0.0.0.0:8787", "--token", "mcp-test-bearer-secret"]).output()?;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--allow-remote"), "{stderr}");

    let out2 = Command::new(YCH)
        .args(["mcp", "--http", "0.0.0.0:8787", "--allow-remote"])
        .env_remove("YCH_MCP_TOKEN")
        .output()?;
    assert!(!out2.status.success());
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(stderr2.contains("--token"), "{stderr2}");
    Ok(())
}

fn http_call_headers(
    port: u16,
    method: &str,
    path: &str,
    auth: Option<&str>,
    content_type: Option<&str>,
    origin: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if let Some(origin) = origin {
        req.push_str(&format!("Origin: {origin}\r\n"));
    }
    if let Some(a) = auth {
        req.push_str(&format!("Authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes)?;
    }
    stream.flush()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, resp_body) = raw.split_once("\r\n\r\n").ok_or("malformed HTTP response")?;
    let status_line = head.lines().next().ok_or("empty status line")?;
    let status: u16 = status_line.split_whitespace().nth(1).ok_or("missing status code")?.parse()?;
    Ok((status, resp_body.to_owned()))
}

#[test]
fn http_without_token_refuses_to_start() -> R {
    let out = Command::new(YCH).args(["mcp", "--http", "127.0.0.1:8787"]).env_remove("YCH_MCP_TOKEN").output()?;
    assert!(!out.status.success(), "loopback --http without a token must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--token"), "{stderr}");
    Ok(())
}

#[test]
fn http_rejects_origin_and_non_json_without_running_command() -> R {
    let h = Harness::start()?;
    let mcp_port = port::free_port()?;
    let token = "mcp-test-bearer-secret";
    let child = Command::new(YCH)
        .env("YCH_CONFIG", h.config())
        .args(["mcp", "--http", &format!("127.0.0.1:{mcp_port}"), "--token", token])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _guard = ChildGuard(Some(child));
    wait_for_port(mcp_port, Duration::from_secs(10))?;
    let auth = format!("Bearer {token}");
    let marker = h.dir.path().join("origin-or-plain-ran");
    let marker_sh = format!("echo ran > {}", marker.display());
    let exec_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ych_exec",
            "arguments": { "host": "t", "sh": marker_sh }
        }
    })
    .to_string();

    let (status, _) = http_call_headers(
        mcp_port,
        "POST",
        "/mcp",
        Some(&auth),
        Some("application/json"),
        Some("http://evil.example"),
        Some(&exec_req),
    )?;
    assert_eq!(status, 403, "request with Origin must be 403");

    let (status, _) =
        http_call_headers(mcp_port, "POST", "/mcp", Some(&auth), Some("text/plain"), None, Some(&exec_req))?;
    assert_eq!(status, 415, "text/plain POST must be 415");
    assert!(!marker.exists(), "rejected request must not run the command");
    Ok(())
}

#[test]
fn exec_same_idempotency_key_replays_one_job() -> R {
    let h = Harness::start()?;
    let mut child = Command::new(YCH)
        .env("YCH_CONFIG", h.config())
        .args(["mcp", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let stdout = child.stdout.take().ok_or("no stdout")?;
    let mut reader = BufReader::new(stdout);
    let counter = h.dir.path().join("idem-count");
    let key = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let script = format!("echo ran >> {}", counter.display());

    let call = |id: i64| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "ych_exec",
                "arguments": {
                    "host": "t",
                    "sh": script,
                    "wait_secs": 5,
                    "idempotency_key": key
                }
            }
        })
    };

    writeln!(stdin, "{}", call(1))?;
    stdin.flush()?;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let first: Value = serde_json::from_str(&line)?;
    let (first_meta, first_text) = parse_header_json(&first)?;
    assert_eq!(first_meta["idempotency_key"], key, "{first_text}");
    let job = first_meta["job"].as_str().ok_or("job")?.to_owned();

    writeln!(stdin, "{}", call(2))?;
    stdin.flush()?;
    line.clear();
    reader.read_line(&mut line)?;
    let second: Value = serde_json::from_str(&line)?;
    let (second_meta, second_text) = parse_header_json(&second)?;
    assert_eq!(second_meta["job"], job, "{second_text}");
    assert_eq!(second_meta["idempotency_key"], key, "{second_text}");

    let counted = std::fs::read_to_string(&counter).unwrap_or_default();
    let runs = counted.lines().filter(|l| !l.is_empty()).count();
    assert_eq!(runs, 1, "command ran {runs} times: {counted:?}");

    drop(stdin);
    let _ = child.wait()?;
    Ok(())
}

#[test]
fn stdio_ping_and_kill_while_exec_waits() -> R {
    let h = Harness::start()?;
    let mut child = Command::new(YCH)
        .env("YCH_CONFIG", h.config())
        .args(["mcp", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let stdout = child.stdout.take().ok_or("no stdout")?;
    let mut reader = BufReader::new(stdout);

    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "ych_exec",
                "arguments": { "host": "t", "sh": "sleep 30", "wait_secs": 0 }
            }
        })
    )?;
    stdin.flush()?;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let bg: Value = serde_json::from_str(&line)?;
    let (bg_meta, _) = parse_header_json(&bg)?;
    let bg_job = bg_meta["job"].as_str().ok_or("bg job")?.to_owned();
    assert_eq!(bg_meta["state"], "running");

    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "ych_exec",
                "arguments": { "host": "t", "sh": "sleep 20", "wait_secs": 20 }
            }
        })
    )?;
    stdin.flush()?;
    // Give the waiting exec a moment to start before ping and kill.
    std::thread::sleep(Duration::from_millis(300));

    writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}))?;
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "ych_kill",
                "arguments": { "host": "t", "job": bg_job, "signal": "TERM" }
            }
        })
    )?;
    stdin.flush()?;

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let deadline = Instant::now() + Duration::from_secs(8);
    let ping_deadline = Instant::now() + Duration::from_secs(1);
    let mut ping_ok = false;
    let mut kill_ok = false;
    while Instant::now() < deadline && !(ping_ok && kill_ok) {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(line) = rx.recv_timeout(left.min(Duration::from_millis(200))) else {
            continue;
        };
        let msg: Value = serde_json::from_str(line.trim())?;
        if msg["id"] == 3 {
            assert!(Instant::now() <= ping_deadline + Duration::from_millis(200), "ping arrived late");
            assert_eq!(msg["result"], json!({}));
            ping_ok = true;
        } else if msg["id"] == 4 {
            let (meta, text) = parse_header_json(&msg)?;
            assert_eq!(meta["job"], bg_job, "{text}");
            assert_eq!(meta["delivered"], true, "{text}");
            kill_ok = true;
        }
    }
    assert!(ping_ok, "ping did not answer within 1s while ych_exec was waiting");
    assert!(kill_ok, "ych_kill did not finish while ych_exec was waiting");

    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    Ok(())
}
