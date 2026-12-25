use serde_json::json;

use ych_platform::joblog::{self, Writer};
use ych_platform::{EXIT_FILE, ExitInfo};

use super::p2_harness::*;

/// Spec §13.2 "JSON field state": a sensitive JSON composite whose field
/// name lies before the 64 KiB prefix context is still masked in a
/// `job.output` page and `job.lines` through the real daemon.
#[test]
fn nested_json_value_beyond_64k_context_is_masked() -> R {
    let h = Harness::start()?;
    let dir = h.state_dir().join("jobs").join("j1");
    std::fs::create_dir_all(&dir)?;
    let now = ych_platform::now_ms();
    let meta = json!({
        "id": "j1",
        "cmd": "seeded-p2-12-test",
        "cwd": "/",
        "session": "main",
        "client": "test",
        "start_ms": now.saturating_sub(100),
        "shim_pid": 0,
        "shim_start": 0
    });
    ych_platform::write_json_atomic(&dir.join("meta.json"), &meta)?;
    ych_platform::write_json_atomic(
        &dir.join(EXIT_FILE),
        &ExitInfo {
            code: Some(0),
            signal: None,
            timed_out: false,
            end_ms: now,
            error: None,
            stopped: None,
            output_incomplete: false,
        },
    )?;
    let mut log = b"{\"token\":[".to_vec();
    log.extend(std::iter::repeat_n(b' ', 66_000));
    log.extend_from_slice(b"\n{\"x\":\"MARK\"}");
    log.extend(std::iter::repeat_n(b' ', 66_000));
    log.extend_from_slice(b"]}\nend\n");
    let marker = log.windows(4).position(|w| w == b"MARK").ok_or("marker missing")? as u64;
    let mut w = Writer::create(&dir)?;
    w.append(joblog::STDOUT, &log)?;
    drop(w);

    let page = h.call("job.output", &json!({"job": "j1", "since": marker, "max_bytes": 4}))?;
    let data = page["data"].as_str().ok_or("missing data")?;
    assert!(!data.contains("MARK"), "job.output leaked value beyond 64 KiB context: {page}");
    assert_eq!(data, ych_text::redact::PARTIAL_PLACEHOLDER, "nested root page must be one partial placeholder: {page}");
    assert_eq!(page["next"], marker + 4);

    let probe = h.call("job.lines", &json!({"job": "j1", "grep": "MARK"}))?;
    assert_eq!(probe["matches"], 0, "job.lines probed masked JSON value: {probe}");
    let after = h.call("job.lines", &json!({"job": "j1", "grep": "^end$"}))?;
    assert_eq!(after["matches"], 1, "line after masked value must remain visible: {after}");
    Ok(())
}
