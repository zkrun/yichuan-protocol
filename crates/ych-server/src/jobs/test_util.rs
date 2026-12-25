use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ych_platform::joblog;
use ych_proto::{JobOutputArgs, JobOutputResult};
use ych_text::redact::{PARTIAL_PLACEHOLDER, Policy, Redactor};

use super::mask::{MaskedRegion, prepare_window, render_prepared};
use super::store::{HostKey, JobStore};

pub(super) const STDOUT_STREAM: u8 = joblog::STDOUT;

#[allow(clippy::too_many_arguments)]
pub(super) fn mask(
    redactor: &Redactor,
    policy: Policy,
    first_line: u64,
    start: u64,
    p: &[u8],
    p_cut: bool,
    r: &[u8],
    a: &[u8],
    ends_at_gap: bool,
) -> MaskedRegion {
    let prepared = prepare_window(
        redactor,
        policy,
        first_line,
        start,
        p,
        p_cut,
        r.to_vec(),
        vec![r.len()],
        vec![STDOUT_STREAM],
        a,
        false,
        ends_at_gap,
        None,
    );
    render_prepared(redactor, "j1", vec![prepared]).into_iter().next().expect("one rendered region")
}

/// Pure helper: JobStore root dir plus a minimal j1 meta/exit pair.
pub(super) fn test_store(label: &str, secrets: &[String]) -> std::io::Result<(JobStore, PathBuf)> {
    test_store_with_host_key(label, secrets, [9u8; 32])
}

pub(super) fn test_store_with_host_key(
    label: &str,
    secrets: &[String],
    host_key: [u8; 32],
) -> std::io::Result<(JobStore, PathBuf)> {
    let state_dir =
        std::env::temp_dir().join(format!("ych-store-test-{label}-{}-{}", std::process::id(), ych_platform::now_ms()));
    let _ = std::fs::remove_dir_all(&state_dir);
    let root = state_dir.join("jobs");
    let dir = root.join("j1");
    std::fs::create_dir_all(&dir)?;
    let now = ych_platform::now_ms();
    let meta = serde_json::json!({
        "id": "j1",
        "cmd": "test",
        "cwd": "/",
        "session": "main",
        "client": "test",
        "start_ms": now,
        "shim_pid": 0,
        "shim_start": 0
    });
    ych_platform::write_json_atomic(&dir.join("meta.json"), &meta)?;
    ych_platform::write_json_atomic(
        &dir.join(ych_platform::EXIT_FILE),
        &ych_platform::ExitInfo { code: Some(0), ..Default::default() },
    )?;
    let store = JobStore {
        root,
        state_dir: state_dir.clone(),
        shim_exe: PathBuf::new(),
        shell: "sh".into(),
        host_key: HostKey(host_key),
        redactor: Mutex::new(Arc::new(Redactor::new(secrets, &host_key))),
        admission: Mutex::new(()),
    };
    Ok((store, dir))
}

pub(super) fn append_pad(w: &mut joblog::Writer, mut len: usize) -> std::io::Result<()> {
    let line = b"pad log line 0123456789abcdef0123456789abcdef0123456789abcdef\n";
    let block = line.repeat(4096);
    while len >= block.len() {
        w.append(joblog::STDOUT, &block)?;
        len -= block.len();
    }
    while len >= line.len() {
        w.append(joblog::STDOUT, line)?;
        len -= line.len();
    }
    if len > 0 {
        let mut rest = vec![b'p'; len];
        if let Some(last) = rest.last_mut() {
            *last = b'\n';
        }
        w.append(joblog::STDOUT, &rest)?;
    }
    Ok(())
}

pub(super) fn output_page(store: &JobStore, since: u64, max_bytes: u64) -> std::io::Result<JobOutputResult> {
    store
        .output(
            &JobOutputArgs { job: "j1".into(), since: Some(since), max_bytes: Some(max_bytes), redact: None },
            "test",
            false,
        )
        .map_err(|e| std::io::Error::other(format!("{e:?}")))
}

pub(super) fn is_single_placeholder(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("[REDACTED:") else {
        return false;
    };
    let Some(id) = rest.strip_suffix(']') else {
        return false;
    };
    !id.is_empty() && id.len() % 4 == 0 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn is_partial_placeholder(text: &str) -> bool {
    text == PARTIAL_PLACEHOLDER
}

pub(super) fn placeholders_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("[REDACTED:") {
        let Some(rel) = rest[start..].find(']') else {
            break;
        };
        out.push(rest[start..=start + rel].to_owned());
        rest = &rest[start + rel + 1..];
    }
    out
}

pub(super) fn find_bytes(haystack: &[u8], needle: &[u8]) -> u64 {
    haystack.windows(needle.len()).position(|window| window == needle).expect("needle must occur in test log") as u64
}
