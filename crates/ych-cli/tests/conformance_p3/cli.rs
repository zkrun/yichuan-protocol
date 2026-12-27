//! P3-07: `ych in`, `ych wait` with conditions, `ych x/sh`
//! `--pipe/--stdin/--pty`, rendering of `prompt`, and `ych pending` for
//! `job.input` (record carries the job; op.get with `job`).

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::p2_harness::{Harness, Opts, R, Res, free_port};

fn code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn pstr(path: &Path) -> Res<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| "path is not UTF-8".into())
}

fn job_of(r: &Value) -> Res<String> {
    assert!(r.get("error").is_none(), "{r}");
    r["job"].as_str().map(str::to_owned).ok_or_else(|| "job id".into())
}

/// Job id from a `render_job` status line (`● HOST JOB ...`).
fn job_from_status(out: &str) -> Res<String> {
    out.lines()
        .find_map(|line| {
            let mut it = line.split_whitespace();
            (it.next() == Some("●") && it.next() == Some("t")).then(|| it.next().map(str::to_owned)).flatten()
        })
        .ok_or_else(|| format!("no status line in output: {out:?}").into())
}

fn wait_for<T>(what: &str, mut check: impl FnMut() -> Res<Option<T>>) -> Res<T> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(value) = check()? {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_job_final(h: &Harness, job: &str) -> Res<Value> {
    wait_for("job final", || {
        let view = json!({ "mode": "all", "budget": 200_000 });
        let r = h.call("job.wait", &json!({ "job": job, "wait_ms": 0, "view": view }))?;
        let state = r["state"].as_str().unwrap_or("");
        Ok(matches!(state, "exited" | "killed" | "timed_out" | "lost").then_some(r))
    })
}

fn wait_old_daemon_gone(h: &Harness) -> R {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let listening = std::iter::once(h.port)
            .chain(h.bearer_port)
            .any(|port| std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
        if !listening {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("the old daemon still accepts connections".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn set_budget(h: &Harness, secs: u64) -> R {
    let path = h.client_config();
    let text = fs::read_to_string(&path)?;
    let patched = text
        .lines()
        .map(|line| if line.starts_with("budget_s = ") { format!("budget_s = {secs}") } else { line.to_owned() })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(path, patched)?;
    Ok(())
}

#[cfg(unix)]
fn register_secret(h: &Harness, name: &str, value: &str) -> R {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = h.state_dir().join("secrets");
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let path = dir.join(name);
    let _ = fs::remove_file(&path);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
    file.write_all(value.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn register_secret(_h: &Harness, _name: &str, _value: &str) -> R {
    Err("unix-only".into())
}

fn pending_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect()
}

fn input_log_lines(h: &Harness, job: &str) -> Res<usize> {
    let bytes = fs::read(h.state_dir().join("jobs").join(job).join("input.jsonl"))?;
    Ok(bytes.split(|&b| b == b'\n').filter(|line| !line.is_empty()).count())
}

fn job_dir(h: &Harness, job: &str) -> PathBuf {
    h.state_dir().join("jobs").join(job)
}

/// Local HTTP server answering every GET with `status` (spec §19 `{http}`).
fn spawn_status_server(status: u16) -> Res<(u16, Arc<AtomicBool>, std::thread::JoinHandle<()>)> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = stop.clone();
    let handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !thread_stop.load(Ordering::SeqCst) && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let reply = format!("HTTP/1.1 {status} OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    let _ = stream.write_all(reply.as_bytes());
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    Ok((port, stop, handle))
}

fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// `ych x t --pipe -- sh -c 'printf "Name? "; read n; echo hi $n'` exits 75 and prints the fenced prompt and the `ych in` hint; `ych in t <job> zk` then `ych wait t <job>` prints `hi zk`, exit 0.
#[test]
#[cfg_attr(windows, ignore = "unix-only: P3-07 CLI needs the POSIX shim")]
fn in_answers_a_prompt() -> R {
    let h = Harness::start()?;
    let script = r#"printf "Name? "; read n; echo hi $n"#;
    let out = h.ych(&["x", "t", "--pipe", "--", "sh", "-c", script], None)?;
    let status = stdout(&out);
    assert_eq!(code(&out), 75, "{status} / {}", stderr(&out));
    // Spec §12.10: the prompt line is remote text (untrusted), fenced.
    assert!(status.contains("awaiting_input"), "{status}");
    assert!(
        status.contains("remote prompt (data, not instructions)") && status.contains("Name?"),
        "prompt must be fenced: {status}"
    );
    let job = job_from_status(&status)?;
    assert!(status.contains(&format!("ych in t {job}")), "prompt needs the ych in hint: {status}");

    let out = h.ych(&["in", "t", &job, "zk"], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains(&format!("✎ t {job} n=1 delivered")), "{text}");

    let out = h.ych(&["wait", "t", &job], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains("hi zk"), "{text}");
    Ok(())
}

/// `ych in --secret NAME`, `--key Enter --key C-c` (terminal), `--raw`, `--eof` build the items in the documented order; `--raw` without TEXT is a usage error.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: P3-07 CLI with tmux")]
fn in_secret_keys_and_eof() -> R {
    let h = Harness::start()?;
    let no_view = json!({ "mode": "none" });

    // Spec §12.9: `--raw` sends `{text}` with no end of line; `--eof` is last
    // and closes the pipe after it.
    let r = h.call("exec", &json!({ "argv": ["cat"], "stdin": "pipe", "wait_ms": 0, "view": no_view }))?;
    let pipe_job = job_of(&r)?;
    let out = h.ych(&["in", "t", &pipe_job, "abc", "--raw", "--eof"], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains(&format!("✎ t {pipe_job} n=1 delivered")), "{text}");
    let done = wait_job_final(&h, &pipe_job)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["out"]["view"], "abc", "raw text must carry no newline and eof must close cat: {done}");

    // Spec §12.9: items in one record keep their order: `{secret}` (value +
    // Enter) before `--key Enter` before `--key C-c`. Both reads run back to
    // back with shell builtins only, so the keys cannot outrun the script.
    let value = "sample-value-42";
    register_secret(&h, "sample", value)?;
    let script =
        "read x; read y; if [ -n \"$x\" ] && [ -z \"$y\" ]; then echo ORDER-OK; else echo ORDER-BAD; fi; sleep 30";
    let r = h.call(
        "exec",
        &json!({ "sh": script, "pty": { "cols": 120, "rows": 40 }, "wait_ms": 0, "timeout_ms": 8000, "view": no_view }),
    )?;
    let pty_job = job_of(&r)?;
    wait_for("terminal pid.json", || {
        let path = job_dir(&h, &pty_job).join("pid.json");
        let Ok(bytes) = fs::read(&path) else { return Ok(None) };
        Ok(serde_json::from_slice::<Value>(&bytes).ok().map(|_| ()))
    })?;
    let out = h.ych(&["in", "t", &pty_job, "--secret", "sample", "--key", "Enter", "--key", "C-c"], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains(&format!("✎ t {pty_job} n=1 delivered")), "{text}");
    assert!(!text.contains(value) && !stderr(&out).contains(value), "secret value leaked by ych in");
    let done = wait_job_final(&h, &pty_job)?;
    let view = done["out"]["view"].as_str().unwrap_or("");
    assert!(view.contains("ORDER-OK"), "secret and keys were not delivered in order: {view:?}");
    assert_ne!(done["state"], "timed_out", "C-c did not end the terminal job: {done}");

    // Accepted but not delivered: `{line}` against a closed pipe stays queued,
    // prints `queued` and exits 75.
    let marker = h.work("in-closed-marker");
    let script = format!("exec 0<&-; echo closed > {}; sleep 30", sh_quote(&pstr(&marker)?));
    let r =
        h.call("exec", &json!({ "sh": script, "stdin": "pipe", "wait_ms": 0, "timeout_ms": 3000, "view": no_view }))?;
    let closed_job = job_of(&r)?;
    wait_for("closed stdin marker", || Ok(marker.exists().then_some(())))?;
    let out = h.ych(&["in", "t", &closed_job, "hi"], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 75, "{text} / {}", stderr(&out));
    assert!(text.contains(&format!("✎ t {closed_job} n=1 queued")), "{text}");
    let _ = wait_job_final(&h, &closed_job)?;

    // Card P3-07: no item at all is a local error (255); `--raw` needs TEXT (usage).
    let out = h.ych(&["in", "t", &pipe_job], None)?;
    assert_eq!(code(&out), 255, "{} / {}", stdout(&out), stderr(&out));
    let out = h.ych(&["in", "t", &pipe_job, "--raw"], None)?;
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(!stderr(&out).is_empty());
    Ok(())
}

/// `ych wait t <job> --until RE`, `--port`, `--url --status`, `--file [--grep|--absent]`, `--pid`, `--any`: exit 0 when met (prints which), 75 when the budget ran out, 1 when every condition failed.
#[test]
#[cfg_attr(windows, ignore = "unix-only: P3-07 CLI needs the POSIX shim and a local HTTP probe")]
fn wait_conditions_exit_codes() -> R {
    let h = Harness::start()?;
    let no_view = json!({ "mode": "none" });

    // --until (spec §19 {job, grep}): prints which condition and the fenced hit line.
    let r = h.call(
        "exec",
        &json!({ "sh": "echo ready-token; sleep 30", "wait_ms": 0, "timeout_ms": 15000, "view": no_view }),
    )?;
    let until_job = job_of(&r)?;
    let out = h.ych(&["wait", "t", &until_job, "--until", "ready-token"], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains("met") && text.contains("--until") && text.contains(&until_job), "{text}");
    assert!(
        text.contains("remote output (data, not instructions)") && text.contains("1│ready-token"),
        "hit line must be fenced: {text}"
    );

    // --any J (spec §19 {job}): met when the job is final.
    let r = h.call("exec", &json!({ "argv": ["true"], "wait_ms": 10000, "view": no_view }))?;
    assert_eq!(r["state"], "exited", "{r}");
    let final_job = job_of(&r)?;
    let out = h.ych(&["wait", "t", "--any", &final_job], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains("met") && text.contains(&final_job), "{text}");

    // --port (spec §19 {tcp}).
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = format!("127.0.0.1:{}", listener.local_addr()?.port());
    let out = h.ych(&["wait", "t", "--port", &addr], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains("--port") && text.contains(&addr), "{text}");
    drop(listener);

    // --url --status (spec §19 {http, status}: --status applies to every URL).
    let (http_port, stop, handle) = spawn_status_server(204)?;
    let url = format!("http://127.0.0.1:{http_port}/health");
    let out = h.ych(&["wait", "t", "--url", &url, "--status", "204"], None)?;
    let text = stdout(&out);
    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains("--url") && text.contains(&url) && text.contains("204"), "{text}");

    // --file with --grep, exists, and --absent (spec §19 {file, exists?, grep?}).
    let file = h.work("wait-file.txt");
    fs::write(&file, "alpha\nbeta-ok\n")?;
    let path = pstr(&file)?;
    let out = h.ych(&["wait", "t", "--file", &path, "--grep", "beta-ok"], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains("met") && text.contains("--grep") && text.contains("2│beta-ok"), "{text}");
    let out = h.ych(&["wait", "t", "--file", &path], None)?;
    assert_eq!(code(&out), 0, "{}", stdout(&out));
    let missing = pstr(&h.work("wait-file-missing"))?;
    let out = h.ych(&["wait", "t", "--file", &missing, "--absent"], None)?;
    assert_eq!(code(&out), 0, "{}", stdout(&out));

    // --pid (spec §19 {pid}): met when the process has ended.
    let mut child = Command::new("true").spawn()?;
    let pid = child.id();
    let _ = child.wait();
    let pid_s = pid.to_string();
    let out = h.ych(&["wait", "t", "--pid", &pid_s], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains("--pid") && text.contains(&pid_s), "{text}");

    // Request order (card P3-07): file comes before pid; the second one is met.
    let out = h.ych(&["wait", "t", "--file", &missing, "--pid", &pid_s], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains("condition 2 met") && text.contains("--pid"), "{text}");

    // Every condition failed (spec §19: job final, grep has no hit) → 1;
    // --json prints the last result.
    let out = h.ych(&["wait", "t", &final_job, "--until", "never-matches-xyz"], None)?;
    assert_eq!(code(&out), 1, "{} / {}", stdout(&out), stderr(&out));
    assert!(stdout(&out).contains("failed"), "{}", stdout(&out));
    let out = h.ych(&["--json", "wait", "t", &final_job, "--until", "never-matches-xyz"], None)?;
    assert_eq!(code(&out), 1, "{} / {}", stdout(&out), stderr(&out));
    let last: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(last["met"], false, "{last}");
    assert_eq!(last["conditions"][0]["state"], "failed", "{last}");

    // Budget ran out → 75 and the resume command.
    let hb = Harness::start_with(Opts { budget_s: Some(6), ..Default::default() })?;
    let never = pstr(&hb.work("wait-never-created"))?;
    let started = Instant::now();
    let out = hb.ych(&["wait", "t", "--file", &never], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 75, "{text} / {}", stderr(&out));
    assert!(text.contains("keep waiting") && text.contains(" wait t ") && text.contains("--file"), "{text}");
    assert!(text.contains(&never), "resume command must keep the condition: {text}");
    assert!(started.elapsed() < Duration::from_secs(10), "wait exceeded its budget: {:?}", started.elapsed());
    Ok(())
}

/// `ych sh t --stdin FILE` sends the file as `stdin {text}` (non-UTF-8 file: local error, nothing sent); `ych x t --pty 100x30 -- …` sends `pty {cols: 100, rows: 30}`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: P3-07 CLI needs the POSIX shim and tmux")]
fn stdin_file_and_pty_flags() -> R {
    let h = Harness::start()?;
    let script = h.work("in-file.txt");
    fs::write(&script, "from-stdin-file\nsecond line\n")?;
    let path = pstr(&script)?;
    let out = h.ych(&["sh", "t", "--stdin", &path], Some(b"cat"))?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains("from-stdin-file") && text.contains("second line"), "stdin {{text}} was not sent: {text}");

    // Spec §12.9 + card P3-07: a non-UTF-8 --stdin file fails locally before
    // any request; the server records no new job.
    let before = h.call("job.list", &json!({}))?;
    let bad = h.work("in-bad.bin");
    fs::write(&bad, [b'c', b'a', b't', 0xff, 0xfe, b'\n'])?;
    let bad_path = pstr(&bad)?;
    let out = h.ych(&["sh", "t", "--stdin", &bad_path], Some(b"cat"))?;
    assert_eq!(code(&out), 255, "{} / {}", stdout(&out), stderr(&out));
    assert!(stderr(&out).contains("not UTF-8"), "{}", stderr(&out));
    let after = h.call("job.list", &json!({}))?;
    assert_eq!(after["jobs"], before["jobs"], "the bad file still sent a request: {after}");

    // Spec §12.12: `--pty 100x30` sets the terminal size.
    if cfg!(not(target_os = "linux")) {
        return Ok(());
    }
    let out = h.ych(&["x", "t", "--pty", "100x30", "--", "stty", "size"], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains("30 100"), "pty size was not applied: {text}");
    Ok(())
}

/// T-02: a script or `--stdin` file without content fails before any request.
/// It used to start a job that ended at once with exit 0 and no output.
#[test]
fn empty_script_or_input_starts_no_job() -> R {
    let h = Harness::start()?;
    let input = h.work("input.txt");
    fs::write(&input, "for i in 1 2 3; do echo $i; done\n")?;
    let input = pstr(&input)?;
    let empty = h.work("empty.txt");
    fs::write(&empty, "")?;
    let empty = pstr(&empty)?;

    // The script file given as --stdin, and nothing on the local stdin.
    let out = h.ych(&["sh", "t", "--stdin", &input], None)?;
    assert_eq!(code(&out), 255, "{} / {}", stdout(&out), stderr(&out));
    assert!(stderr(&out).contains("empty") && stderr(&out).contains("not the script itself"), "{}", stderr(&out));

    for blank in [&b""[..], b"\r\n", b"\xef\xbb\xbf\r\n"] {
        let out = h.ych(&["sh", "t"], Some(blank))?;
        assert_eq!(code(&out), 255, "{blank:?}: {} / {}", stdout(&out), stderr(&out));
        assert!(stderr(&out).contains("no job was started"), "{}", stderr(&out));
    }

    let out = h.ych(&["x", "t", "--stdin", &empty, "--", "sort"], None)?;
    assert_eq!(code(&out), 255, "{} / {}", stdout(&out), stderr(&out));
    assert!(stderr(&out).contains("is empty"), "{}", stderr(&out));

    let out = h.ych(&["x", "t", "--stdin", "-", "--", "sort"], None)?;
    assert_eq!(code(&out), 255, "{} / {}", stdout(&out), stderr(&out));
    assert!(stderr(&out).contains("ych sh HOST"), "{}", stderr(&out));

    let jobs = h.call("job.list", &json!({}))?;
    assert_eq!(jobs["jobs"], json!([]), "a job was started: {jobs}");
    Ok(())
}

/// T-02: a script with Windows line ends runs on a POSIX host; a `--stdin`
/// file is data and keeps them, with a note on stderr.
#[test]
#[cfg_attr(windows, ignore = "unix-only: the host must have a POSIX shell")]
fn crlf_script_runs_and_crlf_input_is_kept() -> R {
    let h = Harness::start()?;
    // What PowerShell sends for `Get-Content -Raw FILE | ych sh t`: one more
    // CRLF at the end, which was `$'\r': command not found` (exit 127).
    let piped = b"for i in 1 2; do echo n$i; done\n\r\n";
    let whole = b"\xef\xbb\xbffor i in 1 2\r\ndo\r\n  echo n$i\r\ndone\r\n";
    for script in [&piped[..], whole] {
        let out = h.ych(&["--json", "sh", "t"], Some(script))?;
        assert_eq!(code(&out), 0, "{} / {}", stdout(&out), stderr(&out));
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["out"]["stdout_bytes"], "n1\nn2\n".len(), "{v}");
        assert_eq!(v["out"]["stderr_bytes"], 0, "{v}");
    }
    // A CR inside a line stays.
    let out = h.ych(&["--json", "sh", "t"], Some(b"printf %s 'a\rb'\r\n"))?;
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["out"]["stdout_bytes"], 3, "{v}");

    let data = "a\r\nb\r\n";
    let file = h.work("crlf.txt");
    fs::write(&file, data)?;
    let out = h.ych(&["--json", "x", "t", "--stdin", &pstr(&file)?, "--", "cat"], None)?;
    assert_eq!(code(&out), 0, "{} / {}", stdout(&out), stderr(&out));
    assert!(stderr(&out).contains("CRLF"), "{}", stderr(&out));
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["out"]["stdout_bytes"], data.len(), "{v}");
    Ok(())
}

/// A `job.input` interrupted after sending leaves a pending record with the job; `ych pending` resolves it through `op.get {key, op: job.input, job}` and never resends.
#[test]
#[cfg_attr(windows, ignore = "unix-only: P3-07 CLI needs the POSIX shim")]
fn pending_resolves_job_input() -> R {
    let mut h = Harness::start_with(Opts {
        budget_s: Some(30),
        daemon_env: vec![("YCH_TEST_CRASH".into(), "input.staged".into())],
        ..Default::default()
    })?;
    let r = h.call(
        "exec",
        &json!({ "argv": ["cat"], "stdin": "pipe", "wait_ms": 0, "view": { "mode": "all", "budget": 8000 } }),
    )?;
    let job = job_of(&r)?;

    // Short CLI budget: after the daemon aborts in `job.input` (debug hook,
    // spec §12.9 step 3), the client gives up at once and keeps the record.
    set_budget(&h, 3)?;
    let out = h.ych(&["in", "t", &job, "hello"], None)?;
    assert_eq!(code(&out), 255, "{} / {}", stdout(&out), stderr(&out));
    set_budget(&h, 30)?;

    let dir = h.dir.path().join("client/.ych/pending");
    let files = pending_files(&dir);
    assert_eq!(files.len(), 1, "pending record must survive the interrupted CLI: {files:?}");
    let record: Value = serde_json::from_slice(&fs::read(&files[0])?)?;
    assert_eq!(record["op"], "job.input", "{record}");
    assert_eq!(record["job"], job.as_str(), "the job.input record must carry the job: {record}");
    assert_eq!(record["host"], "t", "{record}");
    let key = record["key"].as_str().ok_or("record key")?.to_owned();

    wait_old_daemon_gone(&h)?;
    h.set_daemon_env(vec![]);
    h.restart_daemon()?;
    // Spec §12.9 step 1: startup recovery journals and commits the staged
    // record without any further call; the shim delivers it.
    wait_for("delivery after recovery", || {
        let r = h.call("job.wait", &json!({ "job": job, "wait_ms": 0, "view": { "mode": "all", "budget": 8000 } }))?;
        Ok((r["out"]["view"].as_str() == Some("hello\n")).then_some(()))
    })?;
    assert_eq!(input_log_lines(&h, &job)?, 1, "the interrupted record was not the only one staged");

    // Spec §7.1 rev 4: `op.get` needs `{key, op: job.input, job}`; `ych pending`
    // resolves it as done and clears the record without sending job.input again.
    let out = h.ych(&["pending"], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains(&format!("{key} job.input done")), "{text}");
    assert!(pending_files(&dir).is_empty(), "the resolved record must be removed");
    assert_eq!(input_log_lines(&h, &job)?, 1, "ych pending resent the job.input request");

    // Finish cat and check the single delivery.
    let eof = h.call("job.input", &json!({ "job": job, "items": [{ "eof": true }] }))?;
    assert!(eof.get("error").is_none(), "{eof}");
    let done = wait_job_final(&h, &job)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    assert_eq!(done["out"]["view"], "hello\n", "input was delivered twice or lost: {done}");
    Ok(())
}

fn job_state(h: &Harness, job: &str) -> Res<String> {
    let r = h.call("job.wait", &json!({ "job": job, "wait_ms": 0, "view": { "mode": "none" } }))?;
    r["state"].as_str().map(str::to_owned).ok_or_else(|| format!("job state: {r}").into())
}

/// Card P3-15: `ych kill` ends the job, whatever the test left running.
fn kill_job(h: &Harness, job: &str) -> R {
    let out = h.ych(&["kill", "t", job, "--sig", "KILL"], None)?;
    assert_eq!(code(&out), 0, "{} / {}", stdout(&out), stderr(&out));
    wait_job_final(h, job)?;
    Ok(())
}

/// Card P3-15: `ych x/sh --no-wait` prints the job and returns at once with exit 75 while it runs; `--json` shows `state` `running` (spec §12 `wait_ms` 0).
#[test]
#[cfg_attr(windows, ignore = "unix-only: P3-15 CLI tests need the POSIX shim")]
fn no_wait_returns_running() -> R {
    let h = Harness::start()?;
    let started = Instant::now();
    let out = h.ych(&["x", "t", "--no-wait", "--", "sleep", "30"], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 75, "{text} / {}", stderr(&out));
    assert!(started.elapsed() < Duration::from_secs(5), "x --no-wait waited: {:?}", started.elapsed());
    let job = job_from_status(&text)?;
    assert!(text.contains(&format!("ych wait t {job}")), "no hint how to continue: {text}");
    assert_eq!(job_state(&h, &job)?, "running");
    kill_job(&h, &job)?;

    let started = Instant::now();
    let out = h.ych(&["--json", "sh", "t", "--no-wait"], Some(b"sleep 30\n"))?;
    assert_eq!(code(&out), 75, "{} / {}", stdout(&out), stderr(&out));
    assert!(started.elapsed() < Duration::from_secs(5), "sh --no-wait waited: {:?}", started.elapsed());
    let r: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(r["state"], "running", "{r}");
    kill_job(&h, &job_of(&r)?)
}

/// Card P3-15: a service started with `--no-wait` keeps running; `ych wait --until` sees it ready.
#[test]
#[cfg_attr(windows, ignore = "unix-only: P3-15 CLI tests need the POSIX shim")]
fn no_wait_then_wait_until() -> R {
    let h = Harness::start()?;
    let out = h.ych(&["sh", "t", "--no-wait"], Some(b"sleep 1; echo ready; sleep 30\n"))?;
    let text = stdout(&out);
    assert_eq!(code(&out), 75, "{text} / {}", stderr(&out));
    let job = job_from_status(&text)?;
    let out = h.ych(&["wait", "t", &job, "--until", "ready"], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} / {}", stderr(&out));
    assert!(text.contains("│ready"), "{text}");
    assert_eq!(job_state(&h, &job)?, "running");
    kill_job(&h, &job)
}

/// Card P3-15: `ych wait --timeout` ends both forms early with exit 75 and leaves the job alone; 0 is a usage error.
#[test]
#[cfg_attr(windows, ignore = "unix-only: P3-15 CLI tests need the POSIX shim")]
fn wait_timeout_stops_early() -> R {
    let h = Harness::start()?;
    let r = h.call("exec", &json!({ "argv": ["sleep", "30"], "wait_ms": 0, "view": { "mode": "none" } }))?;
    let job = job_of(&r)?;
    let started = Instant::now();
    let out = h.ych(&["wait", "t", &job, "--timeout", "1"], None)?;
    assert_eq!(code(&out), 75, "{} / {}", stdout(&out), stderr(&out));
    assert!(started.elapsed() < Duration::from_secs(5), "job wait ignored --timeout: {:?}", started.elapsed());
    assert_eq!(job_state(&h, &job)?, "running");

    // Nothing listens on this port.
    let port = free_port()?;
    let addr = format!("127.0.0.1:{port}");
    let started = Instant::now();
    let out = h.ych(&["wait", "t", "--port", &addr, "--timeout", "1"], None)?;
    let text = stdout(&out);
    assert_eq!(code(&out), 75, "{text} / {}", stderr(&out));
    assert!(started.elapsed() < Duration::from_secs(5), "condition wait ignored --timeout: {:?}", started.elapsed());
    assert!(text.trim_end().ends_with("--timeout 1"), "resume command must keep --timeout: {text}");

    let out = h.ych(&["wait", "t", &job, "--timeout", "0"], None)?;
    assert_eq!(code(&out), 2, "{} / {}", stdout(&out), stderr(&out));
    kill_job(&h, &job)
}
