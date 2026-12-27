//! P3-05: `job.screen` (spec §12.11) and `awaiting_input` from the cursor
//! row of terminal jobs (§12.10 3(a)).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ych_text::screen::fit;

use crate::p2_harness::{Harness, Opts, R, Res, err_code};

fn view_all() -> Value {
    json!({ "mode": "all", "budget": 200_000 })
}

fn no_view() -> Value {
    json!({ "mode": "none" })
}

fn job_of(r: &Value) -> Res<String> {
    assert_eq!(err_code(r), None, "{r}");
    r["job"].as_str().map(str::to_owned).ok_or_else(|| "job id".into())
}

fn job_dir(h: &Harness, job: &str) -> PathBuf {
    h.state_dir().join("jobs").join(job)
}

fn sq(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn sq_path(path: &Path) -> String {
    sq(&path.to_string_lossy())
}

fn wait_for<T>(what: &str, mut check: impl FnMut() -> Res<Option<T>>) -> Res<T> {
    let deadline = Instant::now() + Duration::from_secs(20);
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

fn wait_pid_file(h: &Harness, job: &str) -> Res<Value> {
    let path = job_dir(h, job).join("pid.json");
    wait_for("pid.json", || {
        if !path.exists() {
            return Ok(None);
        }
        let Ok(bytes) = fs::read(&path) else { return Ok(None) };
        Ok(serde_json::from_slice::<Value>(&bytes).ok())
    })
}

fn start_pty(h: &Harness, script: &str, cols: u32, rows: u32) -> Res<String> {
    let r = h.call(
        "exec",
        &json!({ "sh": script, "pty": { "cols": cols, "rows": rows }, "wait_ms": 0, "view": no_view() }),
    )?;
    job_of(&r)
}

fn job_input(h: &Harness, job: &str, items: Value) -> Res<Value> {
    let r = h.call("job.input", &json!({ "job": job, "items": items }))?;
    assert_eq!(err_code(&r), None, "{r}");
    Ok(r)
}

fn wait_job(h: &Harness, job: &str, wait_ms: u64, view: Value) -> Res<Value> {
    h.call("job.wait", &json!({ "job": job, "wait_ms": wait_ms, "view": view }))
}

fn kill_job(h: &Harness, job: &str) {
    let _ = h.call("job.signal", &json!({ "job": job, "signal": "KILL" }));
    let _ = wait_job(h, job, 5000, no_view());
}

fn screen_call(h: &Harness, job: &str, mut args: Value) -> Res<Value> {
    if let Value::Object(map) = &mut args {
        map.insert("job".into(), json!(job));
    }
    h.call("job.screen", &args)
}

/// Poll `job.screen` until it succeeds and `check` accepts the result.
fn wait_screen(h: &Harness, job: &str, history: Option<u32>, what: &str, check: impl Fn(&Value) -> bool) -> Res<Value> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let mut args = json!({});
        if let Some(history) = history {
            args["history"] = json!(history);
        }
        let r = screen_call(h, job, args)?;
        if err_code(&r).is_none() && check(&r) {
            return Ok(r);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}: {r}").into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn contains_any_piece(haystack: &str, value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    chars.windows(6).any(|window| {
        let piece: String = window.iter().collect();
        haystack.contains(&piece)
    })
}

#[cfg(unix)]
fn write_script(path: &Path, body: &str) -> R {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_script(_path: &Path, _body: &str) -> R {
    Err("unix-only".into())
}

#[cfg(unix)]
fn register_secret(h: &Harness, name: &str, value: &str) -> R {
    use std::io::Write as _;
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

fn find_in_path(name: &str) -> Res<PathBuf> {
    let path = std::env::var_os("PATH").ok_or("PATH is not set")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(format!("{name} not found in PATH").into())
}

/// §12.11: `printf 'hello\\nworld'; read x` in a 40x10 terminal → `text` `hello\nworld`, `cursor {x: 5, y: 1}`, `cols` 40, `rows` 10, `alt_screen` false, `final` false, `untrusted: [text]`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn screen_text_and_cursor() -> R {
    let h = Harness::start()?;
    let job = start_pty(&h, "printf 'hello\\nworld'; read x", 40, 10)?;
    wait_pid_file(&h, &job)?;
    // §12.11: the visible screen is plain text, one line per row, trailing
    // spaces removed, joined with `\n`, trailing empty rows dropped.
    let r = wait_screen(&h, &job, None, "hello and world on screen", |r| {
        r["text"] == "hello\nworld" && r["cursor"] == json!({ "x": 5, "y": 1 })
    })?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["job"], job, "{r}");
    assert_eq!(r["state"], "running", "{r}");
    assert_eq!(r["text"], "hello\nworld", "{r}");
    assert_eq!(r["cursor"], json!({ "x": 5, "y": 1 }), "{r}");
    assert_eq!(r["cols"], 40, "{r}");
    assert_eq!(r["rows"], 10, "{r}");
    assert_eq!(r["alt_screen"], false, "{r}");
    assert_eq!(r["truncated"], false, "{r}");
    assert_eq!(r["final"], false, "{r}");
    assert_eq!(r["untrusted"], json!(["text"]), "{r}");
    kill_job(&h, &job);
    Ok(())
}

/// §12.11: 100 numbered lines in a 10-row terminal with `history: 50` → the 50 lines above the screen, then the visible rows; `history` above 2000 is `400`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn history_lines() -> R {
    let h = Harness::start()?;
    let script = "i=1; while [ $i -le 100 ]; do printf 'line %d\\n' $i; i=$((i+1)); done; read x";
    let job = start_pty(&h, script, 80, 10)?;
    wait_pid_file(&h, &job)?;
    let live = wait_screen(&h, &job, Some(0), "line 100", |r| {
        r["text"].as_str().and_then(|t| t.lines().last()) == Some("line 100")
    })?;
    let visible: Vec<String> = (92..=100).map(|n| format!("line {n}")).collect();
    assert_eq!(live["text"], visible.join("\n"), "{live}");
    // §12.11: up to `history` lines that scrolled off above the visible rows.
    let r = screen_call(&h, &job, json!({ "history": 50 }))?;
    assert_eq!(err_code(&r), None, "{r}");
    let expected: Vec<String> = (42..=100).map(|n| format!("line {n}")).collect();
    assert_eq!(r["text"], expected.join("\n"), "{r}");
    // 2000 is the largest accepted history.
    let max = screen_call(&h, &job, json!({ "history": 2000 }))?;
    assert_eq!(err_code(&max), None, "{max}");
    assert!(
        max["text"].as_str().is_some_and(|t| t
            .ends_with("line 91\nline 92\nline 93\nline 94\nline 95\nline 96\nline 97\nline 98\nline 99\nline 100")),
        "{max}"
    );
    let over = screen_call(&h, &job, json!({ "history": 2001 }))?;
    assert_eq!(err_code(&over), Some("bad_request"), "{over}");
    kill_job(&h, &job);
    Ok(())
}

/// §12.11: with a small `budget` whole lines are dropped from the top, `truncated` true, `text` ≤ budget bytes; a single long line is cut at the end with `…` and still ≤ budget (rule = `ych_text::screen::fit`); `budget` 63 and 65537 are `400`, 64 is accepted.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn budget_drops_top_lines() -> R {
    let h = Harness::start()?;
    let script = "i=1; while [ $i -le 6 ]; do printf 'row-%d-xxxx\\n' $i; i=$((i+1)); done; read x";
    let job = start_pty(&h, script, 40, 10)?;
    wait_pid_file(&h, &job)?;
    let full =
        wait_screen(&h, &job, None, "six rows", |r| r["text"].as_str().is_some_and(|t| t.ends_with("row-6-xxxx")))?;
    let full_text = full["text"].as_str().ok_or("text")?.to_owned();
    let expected: Vec<String> = (1..=6).map(|i| format!("row-{i}-xxxx")).collect();
    assert_eq!(full_text, expected.join("\n"), "{full}");
    let small = screen_call(&h, &job, json!({ "budget": 64 }))?;
    assert_eq!(err_code(&small), None, "{small}");
    let (want, want_truncated) = fit(&full_text, 64);
    assert!(want_truncated, "the six rows must not fit in 64 bytes");
    assert_eq!(small["text"], want, "{small}");
    assert_eq!(small["truncated"], true, "{small}");
    let text = small["text"].as_str().ok_or("text")?;
    assert!(text.len() <= 64, "text exceeds the budget: {text:?}");
    assert!(text.starts_with("row-2-xxxx"), "whole lines must be dropped from the top: {text:?}");
    assert!(!text.contains("row-1-xxxx"), "the first line must be dropped whole: {text:?}");
    for budget in [63u32, 65_537] {
        let bad = screen_call(&h, &job, json!({ "budget": budget }))?;
        assert_eq!(err_code(&bad), Some("bad_request"), "budget {budget}: {bad}");
    }
    kill_job(&h, &job);

    // One line longer than the minimum budget, in a terminal wide enough that
    // it does not wrap.
    let zs = "z".repeat(150);
    let script = format!("printf '%s' '{zs}'; read x");
    let job = start_pty(&h, &script, 200, 10)?;
    wait_pid_file(&h, &job)?;
    let full = wait_screen(&h, &job, None, "150-character line", |r| r["text"] == zs)?;
    assert_eq!(full["text"], zs, "{full}");
    let cut = screen_call(&h, &job, json!({ "budget": 64 }))?;
    assert_eq!(err_code(&cut), None, "{cut}");
    assert_eq!(cut["truncated"], true, "{cut}");
    assert_eq!(cut["text"], fit(&zs, 64).0, "{cut}");
    assert_eq!(cut["text"], format!("{}…", "z".repeat(61)), "{cut}");
    assert!(cut["text"].as_str().is_some_and(|t| t.len() <= 64), "{cut}");
    kill_job(&h, &job);
    Ok(())
}

/// §12.11: a `ghp_…` token and a registered secret on the screen are masked before the budget applies (rows masked by `ych_text::screen::mask_rows`).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn screen_is_masked() -> R {
    let h = Harness::start()?;
    let token = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6";
    let value = "T3stS3cretV4lue-8xk2m9";
    register_secret(&h, "sample", value)?;
    let script = format!("printf '%s\\n%s\\n' '{token}' '{value}'; read x");
    let job = start_pty(&h, &script, 80, 10)?;
    wait_pid_file(&h, &job)?;
    let r = wait_screen(&h, &job, None, "two masked rows", |r| {
        r["text"].as_str().is_some_and(|t| t.lines().count() == 2 && t.contains("[REDACTED:"))
    })?;
    let text = r["text"].as_str().ok_or("text")?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{r}");
    assert!(lines[0].contains("[REDACTED:"), "credential pattern not masked: {lines:?}");
    assert!(lines[1].contains("[REDACTED:"), "registered secret not masked: {lines:?}");
    assert!(!text.contains("ghp_"), "token prefix leaked: {text:?}");
    assert!(!contains_any_piece(text, token), "token fragment leaked: {text:?}");
    assert!(!text.contains(value), "registered secret leaked: {text:?}");
    assert!(!contains_any_piece(text, value), "registered secret fragment leaked: {text:?}");
    // Masking happens before the budget: both masked lines fit in 64 bytes
    // unchanged, so nothing is cut mid-placeholder or unmasked.
    let small = screen_call(&h, &job, json!({ "budget": 64 }))?;
    assert_eq!(err_code(&small), None, "{small}");
    assert_eq!(small["truncated"], false, "{small}");
    assert_eq!(small["text"], text, "{small}");
    kill_job(&h, &job);
    Ok(())
}

/// §12.11: after `printf '\\033[?1049h'` the result has `alt_screen` true.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn alternate_screen() -> R {
    let h = Harness::start()?;
    let job = start_pty(&h, "printf '\\033[?1049h'; read x", 80, 10)?;
    wait_pid_file(&h, &job)?;
    let r = wait_screen(&h, &job, None, "alternate screen", |r| r["alt_screen"] == true)?;
    assert_eq!(r["alt_screen"], true, "{r}");
    assert_eq!(r["final"], false, "{r}");
    assert_eq!(r["state"], "running", "{r}");
    kill_job(&h, &job);
    Ok(())
}

/// §12.11: after the job ends `job.screen` answers from the saved copy with `final: true` and the last screen; a final job without a copy is `404 not_found` reason `screen`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn final_copy_after_exit() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({ "sh": "printf 'bye-screen\\n'; exit 0", "pty": { "cols": 80, "rows": 10 }, "wait_ms": 10000, "view": view_all() }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "exited", "{r}");
    let job = job_of(&r)?;
    // §12.11: a final job answers from the copy saved at the end.
    let s = screen_call(&h, &job, json!({}))?;
    assert_eq!(err_code(&s), None, "{s}");
    assert_eq!(s["final"], true, "{s}");
    assert_eq!(s["state"], "exited", "{s}");
    assert_eq!(s["job"], job, "{s}");
    assert!(s["text"].as_str().is_some_and(|t| t.contains("bye-screen")), "{s}");
    assert_eq!(s["untrusted"], json!(["text"]), "{s}");

    // §12.11: a final job with no saved copy is 404 not_found, reason screen.
    let r = h.call(
        "exec",
        &json!({ "sh": "exit 0", "pty": { "cols": 80, "rows": 10 }, "wait_ms": 10000, "view": view_all() }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "exited", "{r}");
    let job = job_of(&r)?;
    fs::remove_file(job_dir(&h, &job).join("screen.json"))?;
    let s = screen_call(&h, &job, json!({}))?;
    assert_eq!(err_code(&s), Some("not_found"), "{s}");
    assert_eq!(s["error"]["detail"]["reason"], "screen", "{s}");
    Ok(())
}

/// Card P3-05, PR #71 ruling M1/T2: a finished job returning from its saved
/// copy honours `history`: `history: 0` is only the visible screen, and
/// `history: 5` adds exactly the 5 rows directly above it, in order.
/// The lines carry a ` row` suffix so they are not key-line shapes; plain
/// `L1`..`L40` would be masked as `[REDACTED:partial]` by the conservative
/// `top_cut` rule of PR #70 (ruled won't-fix in PR #71).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn final_copy_honours_history() -> R {
    let h = Harness::start()?;
    let script = "i=1; while [ $i -le 40 ]; do printf 'L%d row\\n' $i; i=$((i+1)); done; exit 0";
    let r = h.call(
        "exec",
        &json!({ "sh": script, "pty": { "cols": 80, "rows": 10 }, "wait_ms": 10000, "view": view_all() }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "exited", "{r}");
    let job = job_of(&r)?;

    // Visible screen of a 10-row terminal after 40 newline-terminated lines:
    // L32..L40 (the blank bottom row is dropped as a trailing empty row).
    let visible: Vec<String> = (32..=40).map(|n| format!("L{n} row")).collect();
    let s0 = screen_call(&h, &job, json!({ "history": 0 }))?;
    assert_eq!(err_code(&s0), None, "{s0}");
    assert_eq!(s0["final"], true, "{s0}");
    assert_eq!(s0["state"], "exited", "{s0}");
    assert_eq!(s0["text"], visible.join("\n"), "{s0}");
    let text0 = s0["text"].as_str().ok_or("text")?;
    assert_eq!(text0.lines().next(), Some("L32 row"), "visible first row: {text0:?}");
    assert!(!text0.lines().any(|line| line == "L31 row"), "history above the screen leaked: {text0:?}");

    let above: Vec<String> = (27..=31).map(|n| format!("L{n} row")).collect();
    let s5 = screen_call(&h, &job, json!({ "history": 5 }))?;
    assert_eq!(err_code(&s5), None, "{s5}");
    assert_eq!(s5["final"], true, "{s5}");
    assert_eq!(s5["state"], "exited", "{s5}");
    let mut expected = above;
    expected.extend(visible);
    assert_eq!(s5["text"], expected.join("\n"), "{s5}");
    Ok(())
}

/// §12.11: a pipe or null-stdin job is `400 bad_request` reason `not_pty`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn not_pty_refused() -> R {
    let h = Harness::start()?;
    for (label, args) in [
        ("null", json!({ "sh": "sleep 30", "wait_ms": 0, "view": no_view() })),
        ("pipe", json!({ "sh": "sleep 30", "stdin": "pipe", "wait_ms": 0, "view": no_view() })),
    ] {
        let r = h.call("exec", &args)?;
        let job = job_of(&r)?;
        let s = screen_call(&h, &job, json!({}))?;
        assert_eq!(err_code(&s), Some("bad_request"), "{label}: {s}");
        assert_eq!(s["error"]["detail"]["reason"], "not_pty", "{label}: {s}");
        kill_job(&h, &job);
    }
    Ok(())
}

/// C2 part: `job.screen` works for a running terminal job after a daemon restart.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn screen_after_daemon_restart() -> R {
    let mut h = Harness::start()?;
    let job = start_pty(&h, "printf 'before-restart\\n'; read x", 80, 10)?;
    wait_pid_file(&h, &job)?;
    wait_screen(&h, &job, None, "before-restart", |r| {
        r["text"].as_str().is_some_and(|t| t.contains("before-restart"))
    })?;
    h.restart_daemon()?;
    let s = screen_call(&h, &job, json!({}))?;
    assert_eq!(err_code(&s), None, "{s}");
    assert_eq!(s["final"], false, "{s}");
    assert_eq!(s["job"], job, "{s}");
    assert_eq!(s["cols"], 80, "{s}");
    assert_eq!(s["rows"], 10, "{s}");
    assert!(s["text"].as_str().is_some_and(|t| t.contains("before-restart")), "{s}");
    kill_job(&h, &job);
    Ok(())
}

/// §12.10 3(a) for terminals: `printf 'Name? '; read x` in a terminal becomes `awaiting_input` within 2 s with `kind: line`, `text: 'Name?'`; `{line: zk}` finishes it.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn terminal_prompt_from_cursor_row() -> R {
    let h = Harness::start()?;
    let marker = h.work("name-prompt-ready");
    let script = format!("touch {}; printf 'Name? '; read x; echo got:$x", sq_path(&marker));
    let job = start_pty(&h, &script, 80, 10)?;
    wait_pid_file(&h, &job)?;
    wait_for("prompt marker", || Ok(marker.exists().then_some(())))?;
    let prompt_about = Instant::now();
    let mut reported = None;
    let until = Instant::now() + Duration::from_secs(5);
    while Instant::now() < until {
        let res = wait_job(&h, &job, 200, no_view())?;
        assert_eq!(err_code(&res), None, "{res}");
        // State and prompt come from one snapshot: awaiting_input ⇔ prompt present.
        assert_eq!(res["state"] == "awaiting_input", res.get("prompt").is_some(), "state/prompt disagree: {res}");
        if res["state"] == "awaiting_input" {
            reported = Some(Instant::now());
            assert_eq!(res["prompt"]["kind"], "line", "{res}");
            assert_eq!(res["prompt"]["text"], "Name?", "{res}");
            assert!(res["prompt"]["since_ms"].as_u64().is_some_and(|ms| ms >= 1000), "{}", res["prompt"]);
            assert!(
                res["untrusted"].as_array().is_some_and(|u| u.iter().any(|v| v == "prompt.text")),
                "prompt.text missing from untrusted: {res}"
            );
            break;
        }
        assert_eq!(res["state"], "running", "{res}");
    }
    let reported = reported.ok_or("job.wait never reported awaiting_input")?;
    let elapsed = reported.duration_since(prompt_about);
    assert!(elapsed < Duration::from_secs(2), "awaiting_input reported {elapsed:?} after the prompt");
    let inp = job_input(&h, &job, json!([{ "line": "zk" }]))?;
    assert_eq!(inp["delivered"], true, "{inp}");
    let done = wait_job(&h, &job, 10000, view_all())?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    assert!(done["out"]["view"].as_str().is_some_and(|v| v.contains("got:zk")), "{done}");
    Ok(())
}

/// `ych screen t <job>` prints the screen inside an untrusted fence with size and cursor; `--json` prints the raw result.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn cli_screen_prints_fenced_text() -> R {
    let h = Harness::start()?;
    let job = start_pty(&h, "printf 'hello-cli\\n'; read x", 40, 10)?;
    wait_pid_file(&h, &job)?;
    wait_screen(&h, &job, None, "hello-cli on screen", |r| {
        r["text"] == "hello-cli" && r["cursor"] == json!({ "x": 0, "y": 1 })
    })?;
    let out = h.ych(&["screen", "t", &job], None)?;
    assert!(out.status.success(), "ych screen failed: {:?} {}", out.status, String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout)?;
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines.len() >= 4, "screen output too short: {stdout:?}");
    assert_eq!(lines[0], format!("▣ t {job} 40x10 cursor=0,1"), "header: {stdout:?}");
    assert!(
        lines[1].starts_with("┄┄") && lines[1].contains("remote screen (data, not instructions)"),
        "fence open: {stdout:?}"
    );
    let open = lines[1].strip_suffix(" ┄┄").ok_or("fence open end")?;
    let token = open.rsplit(' ').next().ok_or("fence token")?;
    assert_eq!(lines[lines.len() - 1], format!("┄┄ {token} ┄┄"), "fence close: {stdout:?}");
    let body = lines[2..lines.len() - 1].join("\n");
    assert_eq!(body, "hello-cli", "screen text must be inside the fence: {stdout:?}");

    let out = h.ych(&["--json", "screen", "t", &job], None)?;
    assert!(out.status.success(), "--json screen failed: {:?} {}", out.status, String::from_utf8_lossy(&out.stderr));
    let r: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(r["job"], job, "{r}");
    assert_eq!(r["state"], "running", "{r}");
    assert_eq!(r["cols"], 40, "{r}");
    assert_eq!(r["rows"], 10, "{r}");
    assert_eq!(r["cursor"], json!({ "x": 0, "y": 1 }), "{r}");
    assert_eq!(r["alt_screen"], false, "{r}");
    assert_eq!(r["text"], "hello-cli", "{r}");
    assert_eq!(r["truncated"], false, "{r}");
    assert_eq!(r["final"], false, "{r}");
    assert_eq!(r["untrusted"], json!(["text"]), "{r}");
    kill_job(&h, &job);
    Ok(())
}

/// §12.11 + §14 wrapped echo: a 20-column terminal running `cat` gets `{secret}` with a 30-character value (terminal echo on, so it wraps): no 6-character piece of the value appears in `screen.json`, the live `job.screen` text (`history` 0 and 2000), or `prompt.text` of a following `printf 'Next: '` prompt.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn wrapped_secret_masked_everywhere() -> R {
    let h = Harness::start()?;
    let value = "Ab3dEf7hIj9kLm2nOp5Qr8St1UvWx6";
    assert_eq!(value.chars().count(), 30);
    register_secret(&h, "sample", value)?;
    let job = start_pty(&h, "cat; printf 'Next: '; read x", 20, 10)?;
    wait_pid_file(&h, &job)?;
    let inp = job_input(&h, &job, json!([{ "secret": "sample" }]))?;
    assert_eq!(inp["delivered"], true, "{inp}");
    wait_screen(&h, &job, None, "masked wrapped echo", |r| {
        r["text"].as_str().is_some_and(|t| t.contains("[REDACTED:"))
    })?;
    for history in [0u32, 2000] {
        let s = screen_call(&h, &job, json!({ "history": history }))?;
        assert_eq!(err_code(&s), None, "history {history}: {s}");
        let text = s["text"].as_str().ok_or("text")?;
        assert!(text.contains("[REDACTED:"), "history {history}: wrapped echo not masked: {text:?}");
        assert!(!contains_any_piece(text, value), "history {history}: screen leaked a 6-character piece: {text:?}");
    }
    let ctrl_d = job_input(&h, &job, json!([{ "key": "C-d" }]))?;
    assert_eq!(ctrl_d["delivered"], true, "{ctrl_d}");
    let prompt = wait_for("Next: prompt", || {
        let res = wait_job(&h, &job, 500, no_view())?;
        assert_eq!(err_code(&res), None, "{res}");
        Ok((res["state"] == "awaiting_input" && res["prompt"]["text"] == "Next:").then_some(res))
    })?;
    assert_eq!(prompt["prompt"]["kind"], "line", "{prompt}");
    assert_eq!(prompt["prompt"]["text"], "Next:", "{prompt}");
    let ptext = prompt["prompt"]["text"].as_str().ok_or("prompt.text")?;
    assert!(!contains_any_piece(ptext, value), "prompt.text leaked a 6-character piece: {ptext:?}");
    let ans = job_input(&h, &job, json!([{ "line": "done" }]))?;
    assert_eq!(ans["delivered"], true, "{ans}");
    let done = wait_job(&h, &job, 10000, view_all())?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    let saved = fs::read_to_string(job_dir(&h, &job).join("screen.json"))?;
    assert!(saved.contains("[REDACTED:"), "screen.json did not mask the wrapped value: {saved}");
    assert!(!contains_any_piece(&saved, value), "screen.json leaked a 6-character piece: {saved}");
    Ok(())
}

/// §12.10 + §12.11 bound: with a daemon `PATH` whose `tmux` wrapper sleeps 1 s before `capture-pane`, `job.wait {wait_ms: 500}` on a terminal job returns within 1.2 s (the capture is abandoned), and `job.screen` answers within 2.5 s or fails with `500`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn slow_capture_is_bounded() -> R {
    let real_tmux = find_in_path("tmux")?;
    let extra = tempfile::tempdir()?;
    let wrap_dir = extra.path().join("bin");
    fs::create_dir_all(&wrap_dir)?;
    let wrapper = format!(
        "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"capture-pane\" ]; then sleep 1; break; fi\ndone\nexec {} \"$@\"\n",
        sq_path(&real_tmux)
    );
    write_script(&wrap_dir.join("tmux"), &wrapper)?;
    let orig_path = std::env::var_os("PATH").ok_or("PATH is not set")?;
    let mut dirs = vec![wrap_dir.clone()];
    dirs.extend(std::env::split_paths(&orig_path));
    let daemon_path = std::env::join_paths(dirs)?.to_string_lossy().into_owned();
    let h = Harness::start_with(Opts { daemon_env: vec![("PATH".into(), daemon_path)], ..Default::default() })?;
    let job = start_pty(&h, "printf 'ready\\n'; read x", 80, 10)?;
    wait_pid_file(&h, &job)?;
    wait_screen(&h, &job, None, "ready", |r| r["text"].as_str().is_some_and(|t| t.contains("ready")))?;
    // §12.10 item 2: let the quiet period pass so each evaluation reaches the capture.
    std::thread::sleep(Duration::from_millis(1100));
    let started = Instant::now();
    let waited = wait_job(&h, &job, 500, no_view())?;
    let elapsed = started.elapsed();
    assert_eq!(err_code(&waited), None, "{waited}");
    assert!(elapsed < Duration::from_millis(1200), "job.wait {{wait_ms: 500}} took {elapsed:?}: {waited}");
    let started = Instant::now();
    let s = screen_call(&h, &job, json!({}))?;
    let elapsed = started.elapsed();
    assert!(elapsed <= Duration::from_millis(2500), "job.screen took {elapsed:?}: {s}");
    assert!(
        err_code(&s) == Some("internal")
            || (err_code(&s).is_none() && s["text"].as_str().is_some_and(|t| t.contains("ready"))),
        "job.screen must answer or fail with 500: {s}"
    );
    kill_job(&h, &job);
    Ok(())
}

/// §12.11 "Context" (scroll boundary, PR #48 review 3): in a 20x5 terminal a job prints a registered 30-character value (two rows), then enough lines that its first row has scrolled into history while its second row is the top visible row (check with `history: 1` that both rows are there, masked); then `job.screen {history: 0}` contains no 6-character piece of the value, and neither does `prompt.text` of a following `printf 'Next: '` prompt (which looks only at the visible rows).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: tmux terminal jobs")]
fn value_split_by_scrolling_is_masked() -> R {
    let h = Harness::start()?;
    let value = "Ab3dEf7hIj9kLm2nOp5Qr8St-UvWx6";
    assert_eq!(value.chars().count(), 30);
    register_secret(&h, "sample", value)?;
    let value_file = h.work("scroll-value");
    fs::write(&value_file, value)?;
    let ready = h.work("scroll-ready");
    let go = h.work("scroll-go");
    let script = format!(
        "v=$(cat {file})\nprintf '%s\\n' \"$v\"\nprintf 'fill one\\nfill two\\nfill three\\n'\ntouch {ready}\nwhile [ ! -e {go} ]; do sleep 0.05; done\nprintf 'Next: '\nread x\n",
        file = sq_path(&value_file),
        ready = sq_path(&ready),
        go = sq_path(&go),
    );
    let job = start_pty(&h, &script, 20, 5)?;
    wait_pid_file(&h, &job)?;
    wait_for("scroll ready", || Ok(ready.exists().then_some(())))?;
    // First value row in history, second at the top visible row: the window
    // with `history: 1` holds both value rows (masked) plus the three filler
    // lines; the cut context masks the two value rows as partial.
    wait_screen(&h, &job, Some(1), "scrolled value window", |r| {
        r["text"].as_str().is_some_and(|t| {
            let lines: Vec<&str> = t.lines().collect();
            lines.len() == 5 && lines[2..] == ["fill one", "fill two", "fill three"]
        })
    })?;
    let hist1 = screen_call(&h, &job, json!({ "history": 1 }))?;
    assert_eq!(err_code(&hist1), None, "{hist1}");
    let t1 = hist1["text"].as_str().ok_or("text")?;
    assert_eq!(
        t1.lines().collect::<Vec<&str>>(),
        vec!["[REDACTED:partial]", "[REDACTED:partial]", "fill one", "fill two", "fill three"],
        "{hist1}"
    );
    assert!(!contains_any_piece(t1, value), "history 1 leaked a 6-character piece: {t1:?}");
    let live = screen_call(&h, &job, json!({ "history": 0 }))?;
    assert_eq!(err_code(&live), None, "{live}");
    let t0 = live["text"].as_str().ok_or("text")?;
    assert_eq!(
        t0.lines().collect::<Vec<&str>>(),
        vec!["[REDACTED:partial]", "fill one", "fill two", "fill three"],
        "{live}"
    );
    assert!(!contains_any_piece(t0, value), "history 0 leaked a 6-character piece: {t0:?}");
    fs::write(&go, "go")?;
    let prompt = wait_for("Next: prompt", || {
        let res = wait_job(&h, &job, 500, no_view())?;
        assert_eq!(err_code(&res), None, "{res}");
        Ok((res["state"] == "awaiting_input" && res["prompt"]["text"] == "Next:").then_some(res))
    })?;
    assert_eq!(prompt["prompt"]["kind"], "line", "{prompt}");
    assert_eq!(prompt["prompt"]["text"], "Next:", "{prompt}");
    let ptext = prompt["prompt"]["text"].as_str().ok_or("prompt.text")?;
    assert!(!contains_any_piece(ptext, value), "prompt.text leaked a 6-character piece: {ptext:?}");
    let ans = job_input(&h, &job, json!([{ "line": "ok" }]))?;
    assert_eq!(ans["delivered"], true, "{ans}");
    let done = wait_job(&h, &job, 10000, view_all())?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    Ok(())
}
