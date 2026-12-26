//! W-03: PowerShell dialect, sticky capture, upper-case env names.
//!
//! Each test names the sentence of spec §10 / §12.3 that it checks.

use std::fs;

use serde_json::{Value, json};

use super::harness::{Harness, R};

fn work_view() -> Value {
    json!({ "mode": "all", "budget": 200_000 })
}

fn env_names(v: &Value) -> Vec<String> {
    v["env"].as_array().map(|a| a.iter().filter_map(|n| n.as_str().map(str::to_owned)).collect()).unwrap_or_default()
}

/// spec §12.3 "Programs and shell": "The exit status is the script's `exit
/// N` ..., else 0." (and §12.3 "Exit records": "Any other value is `code`").
/// The CLI exits with that code and the output is in the view.
#[test]
fn sh_exit_code_and_output() -> R {
    let h = Harness::start()?;
    let out = h.ych(&["--json", "sh", "t"], Some(b"Write-Output hi; exit 3\n"))?;
    assert_eq!(out.status.code(), Some(3), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["state"], "exited", "{v}");
    assert_eq!(v["exit"]["code"], 3, "{v}");
    let view = v["out"]["view"].as_str().unwrap_or_default();
    assert!(view.contains("hi"), "expected hi in output view, got {view:?}");
    Ok(())
}

/// spec §10: "For `sh`, an EXIT trap records cwd and exported environment
/// (NUL-delimited). Only when the job finishes within the original exec wait
/// and capture succeeds, atomically merge changes relative to launch into the
/// session." Acceptance A2: `cd` and environment persist across calls.
#[test]
fn sticky_cwd_and_env() -> R {
    let h = Harness::start()?;
    let sub = h.work("sticky-sub");
    fs::create_dir_all(&sub)?;
    let plain = sub.display().to_string();
    let script = format!("Set-Location '{}'; $env:YCH_STICKY = 'v'\n", plain.replace('\'', "''"));

    let out = h.ych(&["--json", "sh", "t"], Some(script.as_bytes()))?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let first: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(first["state"], "exited", "{first}");
    assert_eq!(first["exit"]["code"], 0, "{first}");
    assert!(first.get("sticky").is_some(), "sticky missing after cd/env: {first}");

    let out = h.ych(&["--json", "sh", "t"], Some(b"(Get-Location).Path\n$env:YCH_STICKY\n"))?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let second: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(second["state"], "exited", "{second}");
    let view = second["out"]["view"].as_str().unwrap_or_default();
    let mut lines = view.lines().map(str::trim).filter(|l| !l.is_empty());
    let cwd_line = lines.next().unwrap_or_default();
    // Compare canonical paths: PowerShell reports the long name while the
    // test's temp dir may be under an 8.3 short name (RUNNER~1) on CI.
    let canonical = |p: &str| std::fs::canonicalize(p).unwrap_or_else(|_| p.into());
    assert_eq!(canonical(cwd_line), canonical(&plain), "second call must run in {plain:?}, got {view:?}");
    assert_eq!(lines.next().unwrap_or_default(), "v", "YCH_STICKY must persist: {view:?}");

    let snap = h.call("session.get", &json!({"name": "main"}))?;
    assert!(env_names(&snap).iter().any(|n| n == "YCH_STICKY"), "session snapshot must list YCH_STICKY: {snap}");
    Ok(())
}

/// spec §12.3 "Environment and paths": "Variable names are case-insensitive:
/// the daemon folds ASCII letters in names to upper case wherever it stores,
/// merges or reports them, so a later entry in the order of §10 replaces an
/// earlier one that differs only in case."
#[test]
fn env_names_fold_to_upper() -> R {
    let h = Harness::start()?;
    h.call("session.open", &json!({"name": "main"}))?;
    let snap = h.call("session.set", &json!({"name": "main", "env": {"ych_lower": "a"}}))?;
    let names = env_names(&snap);
    assert!(names.iter().any(|n| n == "YCH_LOWER"), "session.set must store folded names: {snap}");
    assert!(!names.iter().any(|n| n == "ych_lower"), "unfolded name in snapshot: {snap}");

    let v = h.call(
        "exec",
        &json!({
            "argv": ["cmd", "/c", "echo", "%YCH_LOWER%"],
            "env": {"Ych_Lower": "b"},
            "wait_ms": 10000,
            "view": work_view()
        }),
    )?;
    assert_eq!(v["state"], "exited", "{v}");
    assert_eq!(v["exit"]["code"], 0, "{v}");
    let view = v["out"]["view"].as_str().unwrap_or_default();
    assert_eq!(view.trim(), "b", "per-call env must replace the session value: {view:?}");
    Ok(())
}

/// spec §12.3 "Environment and paths": names are folded "wherever it stores,
/// merges or reports them" — PowerShell's own changes to its module path and
/// execution policy preference are not session overrides.
#[test]
fn powershell_vars_not_sticky() -> R {
    let h = Harness::start()?;
    let out = h.ych(&["--json", "sh", "t"], Some(b"Write-Output x\n"))?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let snap = h.call("session.get", &json!({"name": "main"}))?;
    let names = env_names(&snap);
    for var in ["PSMODULEPATH", "PSEXECUTIONPOLICYPREFERENCE"] {
        assert!(!names.iter().any(|n| n.eq_ignore_ascii_case(var)), "{var} must not become a session override: {snap}");
    }
    Ok(())
}

/// spec §12.3 "Programs and shell": "The wrapper sets the console and pipeline
/// encodings to UTF-8" — non-ASCII output reaches the view intact.
#[test]
fn utf8_view() -> R {
    let h = Harness::start()?;
    let out = h.ych(&["--json", "sh", "t"], Some("Write-Output '中文'\n".as_bytes()))?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["state"], "exited", "{v}");
    let view = v["out"]["view"].as_str().unwrap_or_default();
    assert!(view.contains("中文"), "expected 中文 in the view, got {view:?}");
    Ok(())
}

/// T-02: `--stdin FILE` from a Windows client arrives whole, also when the
/// client's own stdin is empty, as under an agent's tool call.
#[test]
fn stdin_file_reaches_the_job() -> R {
    let h = Harness::start()?;
    let file = h.work("input.txt");
    let text: String = (1..=90).map(|n| format!("line {n}\n")).collect();
    fs::write(&file, &text)?;
    let file = file.to_str().ok_or("path is not UTF-8")?;
    let out = h.ych(&["--json", "x", "t", "--stdin", file, "--", "findstr.exe", "line"], None)?;
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(v["out"]["lines"], 90, "{v}");
    Ok(())
}

/// T-02: a script for a Windows host keeps its CRLF line ends; they are part
/// of a here-string.
#[test]
fn crlf_script_is_kept() -> R {
    let h = Harness::start()?;
    let out = h.ych(&["--json", "sh", "t"], Some(b"$s = @'\r\na\r\nb\r\n'@\r\nexit $s.Length\r\n"))?;
    assert_eq!(out.status.code(), Some(4), "{}", String::from_utf8_lossy(&out.stdout));
    Ok(())
}
