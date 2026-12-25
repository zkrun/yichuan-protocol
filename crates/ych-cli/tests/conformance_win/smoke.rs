//! W0-06: Windows CI smoke tests (daemon whoami and hello).

use super::harness::{Harness, R};

/// The daemon starts on Windows and answers `whoami` (spec §8).
#[test]
fn daemon_answers_whoami() -> R {
    let h = Harness::start()?;
    let v = h.call("whoami", &serde_json::json!({}))?;
    assert_eq!(v["host"], "t");
    assert_eq!(v["proto"], "ych/1");
    Ok(())
}

/// `hello` reports the Windows profile (spec §12.3).
#[test]
fn hello_reports_windows() -> R {
    let h = Harness::start()?;
    let v = h.call("hello", &serde_json::json!({}))?;
    assert_eq!(v["host"]["os"], "windows");
    assert_eq!(v["limits"]["max_wait_ms"], 55000);
    Ok(())
}
