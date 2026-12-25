//! P3-03: `awaiting_input` for pipe jobs (spec §12.10, §11; acceptance C1,
//! C3). Time bounds: assert generous upper bounds (C1: 2 s) and never a
//! lower bound tighter than the spec's 1000 ms quiet.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::p2_harness::{Harness, R, Res, err_code};

fn no_view() -> Value {
    json!({ "mode": "none" })
}

fn job_of(r: &Value) -> Res<String> {
    assert_eq!(err_code(r), None, "{r}");
    r["job"].as_str().map(str::to_owned).ok_or_else(|| "job id".into())
}

fn job_input(h: &Harness, job: &str, items: Value) -> Res<Value> {
    let r = h.call("job.input", &json!({ "job": job, "items": items }))?;
    assert_eq!(err_code(&r), None, "{r}");
    Ok(r)
}

fn wait_job(h: &Harness, job: &str, wait_ms: u64) -> Res<Value> {
    h.call("job.wait", &json!({ "job": job, "wait_ms": wait_ms, "view": no_view() }))
}

/// C1, §12.10: `printf 'Continue? [y/N] '; read a; echo answer=$a` with `stdin: pipe`: exec (wait_ms 10000) returns `awaiting_input` within 2 s with `prompt {kind: confirm, text: 'Continue? [y/N]'}` and `prompt.text` in `untrusted`; `job.input [{line: y}]` then the job exits 0 with `answer=y`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn confirm_prompt_reported_within_2s() -> R {
    let h = Harness::start()?;
    let started = Instant::now();
    let r = h.call(
        "exec",
        &json!({
            "sh": "printf 'Continue? [y/N] '; read a; echo answer=$a",
            "stdin": "pipe",
            "wait_ms": 10000,
            "view": no_view()
        }),
    )?;
    let elapsed = started.elapsed();
    assert_eq!(err_code(&r), None, "{r}");
    // §12.10: quiet 1000 ms, then reported within 400 ms; the test bound is 2 s.
    assert_eq!(r["state"], "awaiting_input", "{r}");
    assert!(elapsed < Duration::from_secs(2), "exec took {elapsed:?} to report awaiting_input");
    assert_eq!(r["prompt"]["kind"], "confirm", "{r}");
    assert_eq!(r["prompt"]["text"], "Continue? [y/N]", "{r}");
    assert!(r["prompt"]["since_ms"].as_u64().is_some_and(|ms| ms >= 1000), "{}", r["prompt"]);
    assert!(
        r["untrusted"].as_array().is_some_and(|u| u.iter().any(|v| v == "prompt.text")),
        "prompt.text missing from untrusted: {r}"
    );
    let job = job_of(&r)?;
    let inp = job_input(&h, &job, json!([{ "line": "y" }]))?;
    assert_eq!(inp["n"], 1, "{inp}");
    assert_eq!(inp["delivered"], true, "{inp}");
    let done =
        h.call("job.wait", &json!({ "job": job, "wait_ms": 10000, "view": { "mode": "all", "budget": 8000 } }))?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    assert!(done["out"]["view"].as_str().is_some_and(|v| v.contains("answer=y")), "{done}");
    Ok(())
}

/// C3, §12.10: `sleep 3` with stdin `null` stays `running` without `prompt` through a 2.5 s `job.wait`; also for a printed prompt with stdin `null`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: needs the POSIX shim")]
fn null_stdin_never_awaits() -> R {
    let h = Harness::start()?;
    // §12.9: stdin null never accepts input, so it is never awaiting_input.
    for script in ["sleep 3", "printf 'Continue? [y/N] '; sleep 3"] {
        let r = h.call("exec", &json!({ "sh": script, "stdin": "null", "wait_ms": 0, "view": no_view() }))?;
        assert_eq!(err_code(&r), None, "{script}: {r}");
        assert_eq!(r["state"], "running", "{script}: {r}");
        assert!(r.get("input").is_none(), "{script}: a null-stdin job has no input: {r}");
        assert!(r.get("prompt").is_none(), "{script}: {r}");
        let job = job_of(&r)?;
        let waited = wait_job(&h, &job, 2500)?;
        assert_eq!(waited["state"], "running", "{script}: {waited}");
        assert!(waited.get("prompt").is_none(), "{script}: {waited}");
        let done = wait_job(&h, &job, 10000)?;
        assert_eq!(done["state"], "exited", "{script}: {done}");
        assert_eq!(done["exit"]["code"], 0, "{script}: {done}");
        assert!(done.get("prompt").is_none(), "{script}: {done}");
    }
    Ok(())
}

/// §12.10 3(b): `sleep 3` with `stdin: pipe` and no output is `running` (probe false, no prompt line).
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn silent_pipe_job_not_reading_is_running() -> R {
    let h = Harness::start()?;
    let r = h.call("exec", &json!({ "sh": "sleep 3", "stdin": "pipe", "wait_ms": 0, "view": no_view() }))?;
    let job = job_of(&r)?;
    assert_eq!(r["state"], "running", "{r}");
    assert!(r.get("prompt").is_none(), "{r}");
    // Quiet holds after 1 s, but no prompt line ends the output and the probe
    // (read syscalls on the input pipe) does not match a sleeping process.
    let waited = wait_job(&h, &job, 2000)?;
    assert_eq!(waited["state"], "running", "{waited}");
    assert!(waited.get("prompt").is_none(), "{waited}");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    Ok(())
}

/// §12.10 3(b) (Linux): `cat` with `stdin: pipe` and no output becomes `awaiting_input` with `kind: unknown` and empty `text` after the quiet period.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "linux-only: /proc probe")]
#[cfg_attr(not(any(target_arch = "x86_64", target_arch = "aarch64")), ignore = "probe: x86_64/aarch64 only")]
fn probe_detects_silent_read() -> R {
    let h = Harness::start()?;
    let started = Instant::now();
    let r = h.call("exec", &json!({ "argv": ["cat"], "stdin": "pipe", "wait_ms": 0, "view": no_view() }))?;
    let job = job_of(&r)?;
    assert_eq!(r["state"], "running", "{r}");
    assert!(r.get("prompt").is_none(), "{r}");
    let waited = wait_job(&h, &job, 5000)?;
    let elapsed = started.elapsed();
    assert_eq!(waited["state"], "awaiting_input", "{waited}");
    assert!(elapsed < Duration::from_secs(2), "awaiting_input reported after {elapsed:?}");
    // No output line: only the probe matched, so kind is unknown and text empty.
    assert_eq!(waited["prompt"]["kind"], "unknown", "{waited}");
    assert_eq!(waited["prompt"]["text"], "", "{waited}");
    assert!(waited["prompt"]["since_ms"].as_u64().is_some_and(|ms| ms >= 1000), "{}", waited["prompt"]);
    job_input(&h, &job, json!([{ "eof": true }]))?;
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    Ok(())
}

/// §12.10 3(a): `echo 'Name?'; sleep 3` (line feed at the end, not reading) stays `running`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn terminated_line_is_not_a_prompt() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({
            "sh": "echo 'Name?'; sleep 3",
            "stdin": "pipe",
            "wait_ms": 0,
            "view": no_view()
        }),
    )?;
    let job = job_of(&r)?;
    assert_eq!(r["state"], "running", "{r}");
    // The log ends with LF, so (a) does not apply even though the line looks
    // like a prompt; the sleep process is not reading the pipe either.
    let waited = wait_job(&h, &job, 2000)?;
    assert_eq!(waited["state"], "running", "{waited}");
    assert!(waited.get("prompt").is_none(), "{waited}");
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    assert_eq!(done["exit"]["code"], 0, "{done}");
    Ok(())
}

/// §12.10 item 2: right after a `job.input` is delivered the job is not `awaiting_input` until 1000 ms of quiet have passed again (assert `running` immediately after, `awaiting_input` again later for a second prompt).
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn quiet_restarts_after_delivery() -> R {
    let h = Harness::start()?;
    let script = "printf 'First? '; read a; printf '\\nSecond? '; read b; echo \"$a-$b\"";
    let r = h.call("exec", &json!({ "sh": script, "stdin": "pipe", "wait_ms": 10000, "view": no_view() }))?;
    assert_eq!(r["state"], "awaiting_input", "{r}");
    assert_eq!(r["prompt"]["text"], "First?", "{r}");
    assert_eq!(r["prompt"]["kind"], "line", "{r}");
    let job = job_of(&r)?;
    let inp = job_input(&h, &job, json!([{ "line": "one" }]))?;
    assert_eq!(inp["delivered"], true, "{inp}");
    // Quiet counts from the last delivery (input.ack.t): right after the
    // delivery the second prompt has not been quiet for 1000 ms.
    let immediate = wait_job(&h, &job, 0)?;
    assert_eq!(immediate["state"], "running", "{immediate}");
    assert!(immediate.get("prompt").is_none(), "{immediate}");
    let started = Instant::now();
    let again = wait_job(&h, &job, 5000)?;
    let elapsed = started.elapsed();
    assert_eq!(again["state"], "awaiting_input", "{again}");
    assert!(elapsed < Duration::from_secs(2), "second prompt reported after {elapsed:?}");
    assert_eq!(again["prompt"]["text"], "Second?", "{again}");
    assert_eq!(again["prompt"]["kind"], "line", "{again}");
    let inp = job_input(&h, &job, json!([{ "line": "two" }]))?;
    assert_eq!(inp["delivered"], true, "{inp}");
    let done =
        h.call("job.wait", &json!({ "job": job, "wait_ms": 10000, "view": { "mode": "all", "budget": 8000 } }))?;
    assert_eq!(done["state"], "exited", "{done}");
    assert!(done["out"]["view"].as_str().is_some_and(|v| v.contains("one-two")), "{done}");
    Ok(())
}

/// §11, `job.wait`: a 20 s `job.wait` returns as soon as the job is `awaiting_input`, and at once when it already is.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn job_wait_returns_on_awaiting() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({
            "sh": "printf 'Continue? [y/N] '; read a",
            "stdin": "pipe",
            "wait_ms": 0,
            "view": no_view()
        }),
    )?;
    let job = job_of(&r)?;
    let started = Instant::now();
    let waited = wait_job(&h, &job, 20000)?;
    let elapsed = started.elapsed();
    assert_eq!(waited["state"], "awaiting_input", "{waited}");
    // Must not sit out the 20 s wait_ms; the prompt appears about 1 s in.
    assert!(elapsed < Duration::from_secs(2), "20 s job.wait took {elapsed:?} to return at awaiting_input");
    assert_eq!(waited["prompt"]["text"], "Continue? [y/N]", "{waited}");
    let started = Instant::now();
    let again = wait_job(&h, &job, 20000)?;
    let elapsed = started.elapsed();
    assert_eq!(again["state"], "awaiting_input", "{again}");
    assert_eq!(again["prompt"]["text"], "Continue? [y/N]", "{again}");
    assert!(elapsed < Duration::from_secs(1), "job.wait on an already awaiting job took {elapsed:?}");
    job_input(&h, &job, json!([{ "eof": true }]))?;
    Ok(())
}

/// §12.10: a prompt line containing `token=ghp_…` is masked in `prompt.text`; a 250-character prompt is shortened to 200 characters with `…`; `since_ms` ≥ 1000.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn prompt_text_masked_and_shortened() -> R {
    let h = Harness::start()?;
    let token = "ghp_abcdef0123456789";
    let r = h.call(
        "exec",
        &json!({
            "sh": format!("printf 'token={token} [y/N] '; read a"),
            "stdin": "pipe",
            "wait_ms": 10000,
            "view": no_view()
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "awaiting_input", "{r}");
    // §12.10 3(a) + §14: the last line is masked (policy Full, scope = job id) before it is returned.
    let text = r["prompt"]["text"].as_str().ok_or("prompt.text")?;
    assert!(text.contains("token="), "prompt text lost its label: {text:?}");
    assert!(text.contains("[REDACTED:"), "credential pattern was not masked: {text:?}");
    assert!(!text.contains(token), "prompt.text leaked the token: {text:?}");
    assert!(!text.contains("ghp_"), "prompt.text leaked a token prefix: {text:?}");
    assert!(r["prompt"]["since_ms"].as_u64().is_some_and(|ms| ms >= 1000), "{}", r["prompt"]);
    job_input(&h, &job_of(&r)?, json!([{ "eof": true }]))?;

    // A 250-character line prompt: prompt.text is the first 200 characters plus `…`.
    let long = format!("{}?", "a".repeat(249));
    assert_eq!(long.chars().count(), 250);
    let r = h.call(
        "exec",
        &json!({
            "sh": format!("printf '{long}'; read a"),
            "stdin": "pipe",
            "wait_ms": 10000,
            "view": no_view()
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "awaiting_input", "{r}");
    assert_eq!(r["prompt"]["kind"], "line", "{r}");
    assert_eq!(
        r["prompt"]["text"],
        json!(format!("{}…", "a".repeat(200))),
        "prompt.text must be 200 characters plus `…`: {}",
        r["prompt"]
    );
    assert!(r["prompt"]["since_ms"].as_u64().is_some_and(|ms| ms >= 1000), "{}", r["prompt"]);
    job_input(&h, &job_of(&r)?, json!([{ "eof": true }]))?;
    Ok(())
}

/// §12.10 rule 1: `printf 'Password: '; read -r p` → `kind: password`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn password_prompt_kind() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({
            "sh": "printf 'Password: '; read -r p",
            "stdin": "pipe",
            "wait_ms": 10000,
            "view": no_view()
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "awaiting_input", "{r}");
    assert_eq!(r["prompt"]["kind"], "password", "{r}");
    assert_eq!(r["prompt"]["text"], "Password:", "{r}");
    job_input(&h, &job_of(&r)?, json!([{ "eof": true }]))?;
    Ok(())
}

/// §11, §12.10 timing: polling with `job.wait {wait_ms: 200}` reports `awaiting_input` within 2 s of the prompt; each call returns within `wait_ms` + 400 ms; a `job.get` answered `awaiting_input` carries `prompt` and the same state as its own snapshot (never `running` with `prompt`).
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn short_waits_report_prompt_in_time() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({
            "sh": "printf 'Continue? [y/N] '; read a",
            "stdin": "pipe",
            "wait_ms": 0,
            "view": no_view()
        }),
    )?;
    let job = job_of(&r)?;
    let prompt_about = Instant::now();
    let mut reported = None;
    while prompt_about.elapsed() < Duration::from_secs(5) {
        let started = Instant::now();
        let res = wait_job(&h, &job, 200)?;
        let took = started.elapsed();
        assert_eq!(err_code(&res), None, "{res}");
        // §11: each evaluation is bounded (300 ms), so a 200 ms wait returns within 600 ms.
        assert!(took <= Duration::from_millis(200 + 400), "job.wait {{wait_ms: 200}} took {took:?}: {res}");
        let state = res["state"].as_str().ok_or("state")?;
        // State and prompt come from one snapshot: awaiting_input ⇔ prompt present.
        assert_eq!(state == "awaiting_input", res.get("prompt").is_some(), "state/prompt disagree: {res}");
        if state == "awaiting_input" {
            reported = Some(Instant::now());
            assert_eq!(res["prompt"]["text"], "Continue? [y/N]", "{res}");
            assert_eq!(res["prompt"]["kind"], "confirm", "{res}");
            break;
        }
        assert_eq!(state, "running", "{res}");
    }
    let reported = reported.ok_or("job.wait never reported awaiting_input")?;
    let elapsed = reported.duration_since(prompt_about);
    assert!(elapsed < Duration::from_secs(2), "awaiting_input reported {elapsed:?} after the prompt");
    // §12.10: job.get evaluates once from its own snapshot; the state it
    // answers is awaiting_input and it carries prompt.
    let got = h.call("job.get", &json!({ "job": job, "view": no_view() }))?;
    assert_eq!(err_code(&got), None, "{got}");
    assert_eq!(got["state"], "awaiting_input", "{got}");
    assert_eq!(got["prompt"]["text"], "Continue? [y/N]", "{got}");
    assert_eq!(got["prompt"]["kind"], "confirm", "{got}");
    assert_eq!(got["state"] == "awaiting_input", got.get("prompt").is_some(), "{got}");
    job_input(&h, &job, json!([{ "eof": true }]))?;
    Ok(())
}

/// §12.10 bounded read: a pipe job that wrote 40 MiB and then `printf 'Continue? [y/N] '; read a` is reported within 2 s of the prompt; each `job.wait {wait_ms: 200, view: {mode: none}}` returns within 600 ms while waiting.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn long_log_prompt_is_bounded() -> R {
    let h = Harness::start()?;
    let marker = h.work("long-log-prompt");
    // 40 MiB on one line, a newline, then the prompt; the marker records
    // when the prompt is about to be printed.
    let script = format!(
        "head -c 41943040 /dev/zero | tr '\\0' 'x'; printf '\\n'; touch '{}'; printf 'Continue? [y/N] '; read a",
        marker.display()
    );
    let watched = marker.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let watcher = std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(25);
        while Instant::now() < until {
            if watched.exists() {
                let _ = tx.send(Instant::now());
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let r = h.call(
        "exec",
        &json!({
            "sh": script,
            "stdin": "pipe",
            "wait_ms": 0,
            "timeout_ms": 30000,
            "view": no_view()
        }),
    )?;
    let job = job_of(&r)?;
    let mut reported = None;
    let until = Instant::now() + Duration::from_secs(25);
    while Instant::now() < until {
        let started = Instant::now();
        let res = wait_job(&h, &job, 200)?;
        let took = started.elapsed();
        assert_eq!(err_code(&res), None, "{res}");
        assert!(took <= Duration::from_millis(200 + 400), "job.wait {{wait_ms: 200}} took {took:?}: {res}");
        if res["state"] == "awaiting_input" {
            reported = Some((Instant::now(), res));
            break;
        }
        assert_eq!(res["state"], "running", "{res}");
    }
    let prompt_seen = rx.recv_timeout(Duration::from_secs(25)).ok();
    let _ = watcher.join();
    let prompt_seen = prompt_seen.ok_or("the prompt marker was never observed")?;
    let (reported_at, res) = reported.ok_or("job.wait never reported awaiting_input")?;
    let elapsed = reported_at.duration_since(prompt_seen);
    assert!(elapsed < Duration::from_secs(2), "awaiting_input reported {elapsed:?} after the prompt");
    assert_eq!(res["prompt"]["text"], "Continue? [y/N]", "{res}");
    assert_eq!(res["prompt"]["kind"], "confirm", "{res}");
    job_input(&h, &job, json!([{ "eof": true }]))?;
    let done = wait_job(&h, &job, 10000)?;
    assert_eq!(done["state"], "exited", "{done}");
    Ok(())
}

/// §11, §12.10: for a job already `awaiting_input`, `job.get` and `job.wait {wait_ms: 0}` both answer `awaiting_input` with `prompt` (the first evaluation always has its full 300 ms).
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn zero_wait_reports_awaiting() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({
            "sh": "printf 'Continue? [y/N] '; read a",
            "stdin": "pipe",
            "wait_ms": 10000,
            "view": no_view()
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "awaiting_input", "{r}");
    let job = job_of(&r)?;
    let prompt_kind = r["prompt"]["kind"].clone();
    let prompt_text = r["prompt"]["text"].clone();
    let started = Instant::now();
    let got = h.call("job.get", &json!({ "job": job, "view": no_view() }))?;
    let elapsed = started.elapsed();
    assert_eq!(err_code(&got), None, "{got}");
    assert_eq!(got["state"], "awaiting_input", "{got}");
    assert_eq!(got["prompt"]["kind"], prompt_kind, "{got}");
    assert_eq!(got["prompt"]["text"], prompt_text, "{got}");
    assert!(got["prompt"]["since_ms"].as_u64().is_some_and(|ms| ms >= 1000), "{got}");
    assert!(elapsed < Duration::from_secs(1), "job.get took {elapsed:?}");
    let started = Instant::now();
    let waited = wait_job(&h, &job, 0)?;
    let elapsed = started.elapsed();
    assert_eq!(err_code(&waited), None, "{waited}");
    assert_eq!(waited["state"], "awaiting_input", "{waited}");
    assert_eq!(waited["prompt"]["kind"], prompt_kind, "{waited}");
    assert_eq!(waited["prompt"]["text"], prompt_text, "{waited}");
    assert!(waited["prompt"]["since_ms"].as_u64().is_some_and(|ms| ms >= 1000), "{waited}");
    assert!(elapsed < Duration::from_secs(1), "job.wait {{wait_ms: 0}} took {elapsed:?}");
    job_input(&h, &job, json!([{ "eof": true }]))?;
    Ok(())
}

/// §12.10 item 2: a delivered `job.input` resets the quiet period (counted
/// from `input.ack.t`). With `printf 'Name? '; read a; read b` the prompt line
/// stays the last output and the job reads again; right after delivery a
/// zero-wait query must answer `running` (the prompt is not quiet yet), then
/// `awaiting_input` within 2 s, with `prompt.text` still `Name?`.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn delivery_resets_quiet() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({
            "sh": "printf 'Name? '; read a; read b",
            "stdin": "pipe",
            "wait_ms": 10000,
            "view": no_view()
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "awaiting_input", "{r}");
    assert_eq!(r["prompt"]["text"], "Name?", "{r}");
    let job = job_of(&r)?;
    let inp = job_input(&h, &job, json!([{ "line": "x" }]))?;
    assert_eq!(inp["delivered"], true, "{inp}");
    // Quiet restarts at delivery: the unchanged last line is not a prompt yet.
    let immediate = wait_job(&h, &job, 0)?;
    assert_eq!(err_code(&immediate), None, "{immediate}");
    assert_eq!(immediate["state"], "running", "{immediate}");
    assert!(immediate.get("prompt").is_none(), "{immediate}");
    let started = Instant::now();
    let again = wait_job(&h, &job, 5000)?;
    let elapsed = started.elapsed();
    assert_eq!(err_code(&again), None, "{again}");
    assert_eq!(again["state"], "awaiting_input", "{again}");
    assert!(elapsed < Duration::from_secs(2), "awaiting_input after delivery took {elapsed:?}");
    assert_eq!(again["prompt"]["text"], "Name?", "{again}");
    assert_eq!(again["prompt"]["kind"], "line", "{again}");
    job_input(&h, &job, json!([{ "eof": true }]))?;
    Ok(())
}

/// §12.10 item 1: after `{eof: true}` the input is closed (`input.open ==
/// false`), so even a quiet job whose last output looks like a prompt is
/// never `awaiting_input` and has no `prompt` for at least 2 s.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn closed_input_is_not_awaiting() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({
            "sh": "printf 'Name? '; sleep 30",
            "stdin": "pipe",
            "wait_ms": 0,
            "view": no_view()
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "running", "{r}");
    let job = job_of(&r)?;
    let inp = job_input(&h, &job, json!([{ "eof": true }]))?;
    assert_eq!(inp["delivered"], true, "{inp}");
    assert_eq!(inp["input"]["open"], false, "{inp}");
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        let res = wait_job(&h, &job, 0)?;
        assert_eq!(err_code(&res), None, "{res}");
        assert_eq!(res["state"], "running", "{res}");
        assert!(res.get("prompt").is_none(), "{res}");
        assert_eq!(res["input"]["open"], false, "{res}");
        if Instant::now() >= until {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    h.call("job.signal", &json!({ "job": job, "signal": "KILL" }))?;
    Ok(())
}

/// §12.10 item 1: while an accepted `job.input` record is still undelivered
/// (`input.queued >= 1`) the job is never `awaiting_input` and has no
/// `prompt`, even though its last output looks like a prompt and it stays
/// quiet. The record is over one pipe buffer (64 KiB), split into `text`
/// items within the 1-64 item and 1 MiB body bounds; the job does not read
/// stdin, so delivery blocks.
#[test]
#[cfg_attr(windows, ignore = "unix-only: stdin_pipe needs the Linux shim")]
fn queued_input_is_not_awaiting() -> R {
    let h = Harness::start()?;
    let r = h.call(
        "exec",
        &json!({
            "sh": "printf 'Name? '; sleep 30",
            "stdin": "pipe",
            "wait_ms": 0,
            "view": no_view()
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["state"], "running", "{r}");
    let job = job_of(&r)?;
    let block = "x".repeat(2048);
    let items: Vec<Value> = (0..64).map(|_| json!({ "text": block.clone() })).collect();
    let inp = job_input(&h, &job, json!(items))?;
    assert_eq!(inp["delivered"], false, "{inp}");
    assert!(inp["input"]["queued"].as_u64().is_some_and(|q| q >= 1), "{inp}");
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        let res = wait_job(&h, &job, 0)?;
        assert_eq!(err_code(&res), None, "{res}");
        assert_eq!(res["state"], "running", "{res}");
        assert!(res.get("prompt").is_none(), "{res}");
        assert!(res["input"]["queued"].as_u64().is_some_and(|q| q >= 1), "{res}");
        if Instant::now() >= until {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    h.call("job.signal", &json!({ "job": job, "signal": "KILL" }))?;
    Ok(())
}
