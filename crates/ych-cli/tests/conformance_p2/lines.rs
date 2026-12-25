use std::path::PathBuf;

use serde_json::json;
use std::io::Write as _;

use ych_platform::joblog::{self, DEFAULT_SEGMENT_BYTES, RotationLimits, STDOUT, VIEW_EDGE_BYTES, Writer};
use ych_platform::{EXIT_FILE, ExitInfo};

use super::p2_harness::*;

fn seed_finished_job(h: &Harness, id: &str) -> Res<PathBuf> {
    let dir = h.state_dir().join("jobs").join(id);
    std::fs::create_dir_all(&dir)?;
    let now = ych_platform::now_ms();
    let meta = json!({
        "id": id,
        "cmd": "seeded-p2-11-test",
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
    Ok(dir)
}

fn write_pad_bytes(w: &mut Writer, mut remaining: u64) -> Res<()> {
    // 64-byte plain log lines (never base64-only because of spaces).
    const LINE: &[u8] = b"pad log line with spaces 01234567890123456789012345678901234567\n";
    let block = LINE.repeat(16 * 1024); // 1 MiB
    while remaining >= block.len() as u64 {
        w.append(STDOUT, &block)?;
        remaining -= block.len() as u64;
    }
    while remaining >= LINE.len() as u64 {
        w.append(STDOUT, LINE)?;
        remaining -= LINE.len() as u64;
    }
    if remaining > 0 {
        let mut tail = vec![b' '; remaining as usize];
        if remaining >= 2 {
            tail[0] = b'p';
        }
        tail[remaining as usize - 1] = b'\n';
        w.append(STDOUT, &tail)?;
    }
    Ok(())
}

/// A4 follow-up: 200k lines with one `ERROR` in the middle; `job.lines
/// {grep: "ERROR", context: 2}` returns that line with its original
/// number and two neighbours each side; `ych out --grep ERROR -C 2` prints them.
#[test]
fn lines_grep_200k() -> R {
    use std::fmt::Write;
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let mut w = Writer::create(&dir)?;
    let mut buf = String::with_capacity(64 * 1024);
    for i in 1..=200_000u64 {
        if i == 100_000 {
            buf.push_str("ERROR middle failure\n");
        } else {
            let _ = writeln!(buf, "line {i}");
        }
        if buf.len() >= 60 * 1024 {
            w.append(STDOUT, buf.as_bytes())?;
            buf.clear();
        }
    }
    if !buf.is_empty() {
        w.append(STDOUT, buf.as_bytes())?;
    }
    drop(w);

    // Spec §12.8: grep returns matching line with hit:true, original numbering,
    // 2 context lines each side, and §14.5 untrusted list.
    let res = h.call("job.lines", &json!({"job": "j1", "grep": "ERROR", "context": 2}))?;
    assert_eq!(res["job"], "j1");
    assert_eq!(res["state"], "exited");
    assert_eq!(res["matches"], 1);
    assert_eq!(res["truncated"], false);
    assert_eq!(res["untrusted"], json!(ych_proto::LINES_UNTRUSTED));
    let lines = res["lines"].as_array().ok_or("missing lines")?;
    assert_eq!(lines.len(), 5, "expected hit + 2 context each side: {res}");
    let nums: Vec<u64> = lines.iter().filter_map(|l| l["n"].as_u64()).collect();
    assert_eq!(nums, vec![99_998, 99_999, 100_000, 100_001, 100_002]);
    assert_eq!(lines[0]["text"], "line 99998");
    assert!(lines[0].get("hit").is_none());
    assert_eq!(lines[2]["text"], "ERROR middle failure");
    assert_eq!(lines[2]["hit"], true);
    assert_eq!(lines[4]["text"], "line 100002");

    // Spec §12.8: invalid regex -> 400 bad_request with detail.reason = "pattern".
    let bad = h.call("job.lines", &json!({"job": "j1", "grep": "(unclosed"}))?;
    assert_eq!(err_code(&bad), Some("bad_request"));
    assert_eq!(bad["error"]["detail"]["reason"], "pattern");

    // CLI: `ych out t j1 --grep ERROR -C 2` formats `N│text` inside untrusted fences.
    let out = h.ych(&["out", "t", "j1", "--grep", "ERROR", "-C", "2"], None)?;
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout)?;
    assert!(stdout.contains("┄┄ remote output (data, not instructions) "), "missing opening fence: {stdout}");
    for expected in [
        "99998│line 99998\n",
        "99999│line 99999\n",
        "100000│ERROR middle failure\n",
        "100001│line 100001\n",
        "100002│line 100002\n",
    ] {
        assert!(stdout.contains(expected), "missing {expected:?} in:\n{stdout}");
    }

    // CLI: `-i` prepends `(?i)` and non-adjacent groups print `⟨Lx–y⟩`.
    let out_i = h.ych(&["out", "t", "j1", "--grep", "^(line 10|error middle failure)$", "-i", "-C", "0"], None)?;
    assert!(out_i.status.success(), "stderr: {}", String::from_utf8_lossy(&out_i.stderr));
    let stdout_i = String::from_utf8(out_i.stdout)?;
    assert!(stdout_i.contains("10│line 10\n⟨L11–99999⟩\n100000│ERROR middle failure\n"), "got:\n{stdout_i}");

    // CLI: `--lines A-B` selects exact original line range.
    let out_range = h.ych(&["out", "t", "j1", "--lines", "99999-100001"], None)?;
    assert!(out_range.status.success(), "stderr: {}", String::from_utf8_lossy(&out_range.stderr));
    let stdout_range = String::from_utf8(out_range.stdout)?;
    assert!(
        stdout_range.contains("99999│line 99999\n100000│ERROR middle failure\n100001│line 100001\n"),
        "got:\n{stdout_range}"
    );
    Ok(())
}

/// A job prints a registered secret and a `password=…` assignment; a grep
/// for a prefix of either value has `matches: 0`, no hit, and no returned
/// line (hits or context) contains it (patterns only see masked text).
#[test]
fn lines_grep_cannot_probe_secrets() -> R {
    let h = Harness::start()?;
    let reg_secret = "RegSecretProbeValue-9876543210";
    let pat_secret = "PatPassProbeValue987654";

    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let sec_dir = h.state_dir().join("secrets");
        std::fs::create_dir_all(&sec_dir)?;
        std::fs::set_permissions(&sec_dir, std::fs::Permissions::from_mode(0o700))?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(sec_dir.join("probe"))?
            .write_all(reg_secret.as_bytes())?;
    }

    let dir = seed_finished_job(&h, "j1")?;
    let mut w = Writer::create(&dir)?;
    w.append(
        STDOUT,
        format!("ctx_before\nreg_val={reg_secret}\nctx_middle\npassword={pat_secret}\nctx_after\n").as_bytes(),
    )?;
    drop(w);

    // Spec §12.8 & §14.2: grep for prefix of password= value must find 0 matches.
    let pat_probe = h.call("job.lines", &json!({"job": "j1", "grep": "PatPass", "context": 2}))?;
    assert_eq!(pat_probe["matches"], 0, "grep probed password= value: {pat_probe}");
    assert_eq!(pat_probe["lines"].as_array().map(Vec::len), Some(0));

    #[cfg(target_os = "linux")]
    {
        // Spec §12.8 & §14.1: grep for prefix of registered secret must find 0 matches.
        let reg_probe = h.call("job.lines", &json!({"job": "j1", "grep": "RegSecret", "context": 2}))?;
        assert_eq!(reg_probe["matches"], 0, "grep probed registered secret: {reg_probe}");
        assert_eq!(reg_probe["lines"].as_array().map(Vec::len), Some(0));
    }

    // Grep for surrounding context (returns secret-bearing lines as context):
    // no returned line (hit or context) may contain either secret value.
    let ctx_res = h.call("job.lines", &json!({"job": "j1", "grep": "ctx_", "context": 2}))?;
    assert_eq!(ctx_res["matches"], 3);
    let ctx_lines = ctx_res["lines"].as_array().ok_or("missing lines")?;
    assert_eq!(ctx_lines.len(), 5);
    for line in ctx_lines {
        let text = line["text"].as_str().unwrap_or_default();
        assert!(!text.contains("PatPass"), "password= secret leaked in context: {text:?}");
        #[cfg(target_os = "linux")]
        assert!(!text.contains("RegSecret"), "registered secret leaked in context: {text:?}");
    }
    assert!(ctx_lines[3]["text"].as_str().unwrap_or_default().contains("[REDACTED:"));
    #[cfg(target_os = "linux")]
    assert!(ctx_lines[1]["text"].as_str().unwrap_or_default().contains("[REDACTED:"));
    Ok(())
}

/// Spec §13.2 region starts, without rotation: > 32 MiB of output so
/// views read a separate last window, with a `password=` whose value
/// starts that window and a private key block straddling it (its BEGIN
/// more than 64 KiB earlier); also `job.output` pages whose `since` falls
/// inside the block, and a block whose END is not written yet. Page
/// starts 1–15 bytes before a line end, exactly at a newline, and
/// `max_bytes: 4` pages are all covered. Views, job.lines (hits, context,
/// `matches`) and job.output (`data`, with `next` still advancing) never
/// show either value.
#[test]
fn window_start_keeps_masking_context() -> R {
    let h = Harness::start()?;
    let edge = VIEW_EDGE_BYTES; // 16 MiB
    let tail_start = edge + 1024 * 1024; // 17 MiB -> total = 33 MiB (> 32 MiB, unrotated)

    // j1: `password=` immediately before `tail_start`, value starts the tail window.
    let pass_secret = "WINEDGEPASSSECRET987654321";
    let dir1 = seed_finished_job(&h, "j1")?;
    let mut w1 = Writer::create(&dir1)?;
    let prefix = b"password=";
    write_pad_bytes(&mut w1, tail_start - prefix.len() as u64)?;
    w1.append(STDOUT, prefix)?;
    let tail_head = format!("{pass_secret}\nafter_pass_marker\n");
    w1.append(STDOUT, tail_head.as_bytes())?;
    write_pad_bytes(&mut w1, edge - tail_head.len() as u64)?;
    drop(w1);

    let g1 = h.call("job.get", &json!({"job": "j1", "view": {"mode": "tail", "budget": 8000}}))?;
    assert!(!g1["out"]["view"].as_str().unwrap_or_default().contains(pass_secret));
    let g1_auto = h.call("job.get", &json!({"job": "j1", "view": {"mode": "auto", "budget": 8000}}))?;
    assert!(!g1_auto["out"]["view"].as_str().unwrap_or_default().contains(pass_secret));

    let l1_probe = h.call("job.lines", &json!({"job": "j1", "grep": "WINEDGEPASS"}))?;
    assert_eq!(l1_probe["matches"], 0, "job.lines probed password= at window start: {l1_probe}");
    let l1_ctx = h.call("job.lines", &json!({"job": "j1", "grep": "after_pass_marker", "context": 2}))?;
    assert_eq!(l1_ctx["matches"], 1);
    for line in l1_ctx["lines"].as_array().ok_or("lines")? {
        assert!(!line["text"].as_str().unwrap_or_default().contains("WINEDGEPASS"), "leaked in {line}");
    }
    let o1 = h.call("job.output", &json!({"job": "j1", "since": tail_start, "max_bytes": 128}))?;
    assert!(!o1["data"].as_str().unwrap_or_default().contains("WINEDGEPASS"), "leaked in job.output: {o1}");
    assert_eq!(o1["next"], tail_start + 128);

    // j2: private key block straddling `tail_start` with BEGIN > 64 KiB earlier.
    let key_line = "K3YBODYSECRET9876543210ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklm01\n";
    assert_eq!(key_line.len(), 65);
    let begin = "-----BEGIN PRIVATE KEY-----\n";
    let end = "-----END PRIVATE KEY-----\nafter_key_marker\n";
    let lines_before: u64 = 1100; // 71,500 B > 64 KiB
    let lines_after: u64 = 40;
    let before_block_bytes = begin.len() as u64 + lines_before * key_line.len() as u64;
    let dir2 = seed_finished_job(&h, "j2")?;
    let mut w2 = Writer::create(&dir2)?;
    write_pad_bytes(&mut w2, tail_start - before_block_bytes)?;
    w2.append(STDOUT, begin.as_bytes())?;
    let chunk_body = key_line.repeat(100);
    for _ in 0..(lines_before / 100) {
        w2.append(STDOUT, chunk_body.as_bytes())?;
    }
    // Now at exact `tail_start` inside the key block (71.5 KiB past BEGIN).
    let after_body = key_line.repeat(lines_after as usize);
    w2.append(STDOUT, after_body.as_bytes())?;
    w2.append(STDOUT, end.as_bytes())?;
    write_pad_bytes(&mut w2, edge - after_body.len() as u64 - end.len() as u64)?;
    drop(w2);

    for mode in ["auto", "tail"] {
        let g2 = h.call("job.get", &json!({"job": "j2", "view": {"mode": mode, "budget": 8000}}))?;
        assert!(
            !g2["out"]["view"].as_str().unwrap_or_default().contains("K3YBODYSECRET"),
            "view({mode}) leaked key body"
        );
    }
    let l2_probe = h.call("job.lines", &json!({"job": "j2", "grep": "K3YBODYSECRET"}))?;
    assert_eq!(l2_probe["matches"], 0, "job.lines probed key body at window start: {l2_probe}");
    let l2_ctx = h.call("job.lines", &json!({"job": "j2", "grep": "after_key_marker", "context": 2}))?;
    assert_eq!(l2_ctx["matches"], 1);
    for line in l2_ctx["lines"].as_array().ok_or("lines")? {
        assert!(!line["text"].as_str().unwrap_or_default().contains("K3YBODYSECRET"), "leaked in {line}");
    }

    // job.output pages inside the block: at tail_start, every offset 1..=15
    // bytes before `\n`, exactly at `\n`, and `max_bytes: 4` (plus larger
    // pages on key boundaries) — none may leak key bytes, `next` advances.
    let nl_offset = tail_start + (key_line.len() as u64 - 1);
    for delta in 1..=15u64 {
        let since = nl_offset - delta;
        let page = h.call("job.output", &json!({"job": "j2", "since": since, "max_bytes": 4}))?;
        let data = page["data"].as_str().ok_or("data")?;
        assert!(
            !data.contains("K3Y") && !data.contains("BODY") && !data.contains("SECRET"),
            "job.output leaked key at since={since}, max_bytes=4: {data:?}"
        );
        assert!(
            data.is_empty() || placeholder_only(data),
            "body-only page must contain no plaintext at since={since}, max_bytes=4: {data:?}"
        );
        assert_eq!(page["next"], since + 4, "next must advance: {page}");
    }
    for since in [tail_start, nl_offset - 15, nl_offset - 1, nl_offset] {
        for max_bytes in [4u64, 32, 256] {
            let page = h.call("job.output", &json!({"job": "j2", "since": since, "max_bytes": max_bytes}))?;
            let data = page["data"].as_str().ok_or("data")?;
            assert!(
                !data.contains("K3Y") && !data.contains("BODY") && !data.contains("SECRET"),
                "job.output leaked key at since={since}, max_bytes={max_bytes}: {data:?}"
            );
            assert!(
                data.is_empty() || placeholder_only(data),
                "body page must contain no plaintext at since={since}, max_bytes={max_bytes}: {data:?}"
            );
            assert_eq!(page["next"], since + max_bytes, "next must advance: {page}");
        }
    }

    // j3: block whose END is not written yet (BEGIN > 64 KiB earlier).
    let no_end_line = "N0ENDKEYSECRET0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijkl01\n";
    assert_eq!(no_end_line.len(), 65);
    let dir3 = seed_finished_job(&h, "j3")?;
    let mut w3 = Writer::create(&dir3)?;
    w3.append(STDOUT, begin.as_bytes())?;
    for _ in 0..12 {
        w3.append(STDOUT, no_end_line.repeat(100).as_bytes())?;
    }
    drop(w3);

    let g3 = h.call("job.get", &json!({"job": "j3", "view": {"mode": "tail", "budget": 8000}}))?;
    assert!(!g3["out"]["view"].as_str().unwrap_or_default().contains("N0END"));
    let l3 = h.call("job.lines", &json!({"job": "j3", "grep": "N0END"}))?;
    assert_eq!(l3["matches"], 0);

    let no_end_nl = begin.len() as u64 + 1100 * 65 - 1;
    for since in [no_end_nl - 15, no_end_nl - 1, no_end_nl, no_end_nl + 1] {
        for max_bytes in [4u64, 128] {
            let page = h.call("job.output", &json!({"job": "j3", "since": since, "max_bytes": max_bytes}))?;
            let data = page["data"].as_str().ok_or("data")?;
            assert!(
                !data.contains("N0END") && !data.contains("KEYSECRET") && !data.contains("0123456789"),
                "unterminated block leaked at since={since}, max_bytes={max_bytes}: {data:?}"
            );
            assert!(
                data.is_empty() || placeholder_only(data),
                "unterminated block page must be masked at since={since}, max_bytes={max_bytes}: {data:?}"
            );
            assert_eq!(page["next"], since + max_bytes);
        }
    }
    Ok(())
}

/// Same, with real rotation (more than 16 MiB + 2 × 128 MiB, so
/// `oldest_cursor` is non-zero) and the block straddling the rotation
/// gap: no context is stored, so the base64-line rule must hide the rest
/// of the block.
#[test]
fn rotated_start_keeps_masking_context() -> R {
    let h = Harness::start()?;

    // j1: real default rotation (> 16 MiB + 2 * 128 MiB = 272 MiB).
    // Segment 0 [0..128 MiB) is evicted (first 16 MiB pinned to head.log),
    // so `oldest_cursor` = 128 MiB. Place a private key block straddling 128 MiB.
    let seg = DEFAULT_SEGMENT_BYTES; // 128 MiB
    let key_line = "R0TATEDKEYSECRET0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij01\n";
    assert_eq!(key_line.len(), 65);
    let begin = "-----BEGIN PRIVATE KEY-----\n";
    let end = "-----END PRIVATE KEY-----\nafter_rotated_key\n";
    let before_gap_lines: u64 = 50;
    let after_gap_lines: u64 = 60;
    // Cross `oldest_cursor` (128 MiB) mid-line inside the key block, continue for 60 lines, then END.
    let mid_line_split = 20usize;
    let pre_key = begin.len() as u64 + before_gap_lines * key_line.len() as u64 + mid_line_split as u64;

    let dir1 = seed_finished_job(&h, "j1")?;
    let mut w1 = Writer::create(&dir1)?;
    write_pad_bytes(&mut w1, seg - pre_key)?;
    w1.append(STDOUT, begin.as_bytes())?;
    w1.append(STDOUT, key_line.repeat(before_gap_lines as usize).as_bytes())?;
    w1.append(STDOUT, &key_line.as_bytes()[..mid_line_split])?;
    // Now at exact `oldest_cursor` (128 MiB), mid-line inside the key block.
    let split_rest = &key_line.as_bytes()[mid_line_split..];
    w1.append(STDOUT, split_rest)?;
    w1.append(STDOUT, key_line.repeat(after_gap_lines as usize).as_bytes())?;
    w1.append(STDOUT, end.as_bytes())?;
    // Write past 16 MiB + 2 * 128 MiB (= 272 MiB) so segment 0 is evicted.
    let written_in_seg1 = split_rest.len() as u64 + after_gap_lines * key_line.len() as u64 + end.len() as u64;
    write_pad_bytes(&mut w1, (seg + 17 * 1024 * 1024) - written_in_seg1)?;
    drop(w1);

    // `job.output` at since=0 clamps to oldest_cursor=128 MiB with NO stored context.
    let full_post_gap = h.call("job.output", &json!({"job": "j1", "since": 0, "max_bytes": 16384}))?;
    assert_eq!(full_post_gap["cursor"], seg);
    assert_eq!(full_post_gap["oldest_cursor"], seg);
    let data = full_post_gap["data"].as_str().ok_or("data")?;
    assert!(!data.contains("R0TATEDKEYSECRET"), "rotated job.output leaked key body: {data:?}");
    assert!(data.contains("after_rotated_key"), "text after END must survive: {data:?}");

    // 4-byte pages and mid-line starts right at and after oldest_cursor never leak.
    for offset in [0u64, 1, 50, 64, 65, 130] {
        for max_bytes in [4u64, 32] {
            let page = h.call("job.output", &json!({"job": "j1", "since": seg + offset, "max_bytes": max_bytes}))?;
            let d = page["data"].as_str().ok_or("data")?;
            assert!(
                !d.contains("R0TA") && !d.contains("KEYSECRET") && !d.contains("0123456789"),
                "rotated page leaked at +{offset}, max={max_bytes}: {d:?}"
            );
            assert!(
                d.is_empty() || placeholder_only(d),
                "rotated page must contain only placeholders at +{offset}, max={max_bytes}: {d:?}"
            );
            assert_eq!(page["next"], seg + offset + max_bytes);
        }
    }

    // j2: rotated log where the view/job.lines tail window itself starts at oldest_cursor
    // (no stored context for redact_region), with a key block straddling the rotation gap.
    let dir2 = seed_finished_job(&h, "j2")?;
    let small_seg = 128 * 1024u64;
    let mut w2 = Writer::create_with_limits(&dir2, RotationLimits { head_bytes: 64 * 1024, segment_bytes: small_seg })?;
    write_pad_bytes(&mut w2, small_seg - pre_key)?;
    w2.append(STDOUT, begin.as_bytes())?;
    w2.append(STDOUT, key_line.repeat(before_gap_lines as usize).as_bytes())?;
    w2.append(STDOUT, &key_line.as_bytes()[..mid_line_split])?;
    w2.append(STDOUT, split_rest)?;
    w2.append(STDOUT, key_line.repeat(after_gap_lines as usize).as_bytes())?;
    w2.append(STDOUT, end.as_bytes())?;
    write_pad_bytes(&mut w2, small_seg + 4096 - written_in_seg1)?;
    drop(w2);

    for mode in ["auto", "tail"] {
        let g2 = h.call("job.get", &json!({"job": "j2", "view": {"mode": mode, "budget": 8000}}))?;
        assert!(g2["out"]["oldest_cursor"].as_u64().unwrap_or(0) > 0);
        assert!(
            !g2["out"]["view"].as_str().unwrap_or_default().contains("R0TATEDKEYSECRET"),
            "rotated view({mode}) leaked key body"
        );
    }
    let l2_probe = h.call("job.lines", &json!({"job": "j2", "grep": "R0TATEDKEYSECRET"}))?;
    assert_eq!(l2_probe["matches"], 0, "rotated job.lines probed key body: {l2_probe}");
    let l2_ctx = h.call("job.lines", &json!({"job": "j2", "grep": "after_rotated_key", "context": 2}))?;
    assert_eq!(l2_ctx["matches"], 1);
    for line in l2_ctx["lines"].as_array().ok_or("lines")? {
        assert!(!line["text"].as_str().unwrap_or_default().contains("R0TATEDKEYSECRET"), "leaked in {line}");
    }

    Ok(())
}

fn placeholder_only(data: &str) -> bool {
    let mut rest = data.trim_end_matches('\n');
    let mut saw = false;
    while let Some(after) = rest.strip_prefix("[REDACTED:") {
        let Some(close) = after.find(']') else { return false };
        rest = &after[close + 1..];
        saw = true;
    }
    saw && rest.is_empty()
}

const KEY_BODY_PREFIX: &str = "QUJDREVGR0hJ";

fn key_body_line() -> String {
    format!("{KEY_BODY_PREFIX}{}\n", "A".repeat(64 - KEY_BODY_PREFIX.len()))
}

const BEGIN_RSA: &str = concat!("-----BEGIN ", "RSA PRIVATE KEY-----", "\n");
const END_RSA: &str = concat!("-----END ", "RSA PRIVATE KEY-----", "\n");

/// #28 review item 1: pages starting inside a PEM header after a rotation
/// gap must not expose the key body (spec §13.2 rules 1 and 3, gap context,
/// rule 3(c) key lines).
#[test]
fn gap_pem_header_midline_pages_do_not_leak() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 128 };
    let mut w = Writer::create_with_limits(&dir, limits)?;
    let mut seg0 = BEGIN_RSA.to_owned();
    let rem = 128 - seg0.len();
    seg0.push_str(&"A".repeat(rem - 1));
    seg0.push('\n');
    assert!(seg0.len() == 128 && seg0.ends_with('\n'));
    let body = key_body_line();
    let seg1 = format!(
        "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011223344556677\n\n{}{}{}after_pem_end\n",
        body, body, END_RSA
    );
    assert!(seg1.len() > 128 && seg1.len() < 255, "seg1 len {}", seg1.len());
    w.append(STDOUT, seg0.as_bytes())?;
    w.append(STDOUT, seg1.as_bytes())?;
    drop(w);
    let total = 128 + seg1.len() as u64;
    let oldest = 128u64;
    let block_end = 128 + seg1.find("after_pem_end").and_then(|i| seg1[..i].rfind('\n')).unwrap_or(0) as u64;

    let block_offsets = [0u64, 1, 5, 8, 9, 10, 11, 15, 20, 25, 30, 35, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140];
    for off in block_offsets {
        for max_bytes in [4u64, 16, 64] {
            let since = oldest + off;
            if since >= total {
                continue;
            }
            let page = h.call("job.output", &json!({"job": "j1", "since": since, "max_bytes": max_bytes}))?;
            assert_eq!(page["cursor"], since);
            let data = page["data"].as_str().ok_or("data")?;
            assert!(
                !data.contains(KEY_BODY_PREFIX) && !data.contains("Proc-Type") && !data.contains("DEK-Info"),
                "job.output leaked key at since={since}, max_bytes={max_bytes}: {data:?}"
            );
            let raw_end = since + max_bytes.min(total - since);
            if raw_end <= block_end {
                assert!(
                    data.is_empty() || placeholder_only(data),
                    "page inside key block must be masked at since={since}, max={max_bytes}: {data:?}"
                );
            }
            let next = page["next"].as_u64().ok_or("next")?;
            assert!(next > since, "next must advance: {page}");
        }
    }
    let probe = h.call("job.lines", &json!({"job": "j1", "grep": KEY_BODY_PREFIX}))?;
    assert_eq!(probe["matches"], 0, "job.lines probed key body after gap: {probe}");
    for mode in ["auto", "tail"] {
        let g = h.call("job.get", &json!({"job": "j1", "view": {"mode": mode, "budget": 8000}}))?;
        let view = g["out"]["view"].as_str().unwrap_or_default();
        assert!(!view.contains(KEY_BODY_PREFIX), "view({mode}) leaked key body: {view:?}");
    }
    Ok(())
}

/// #28 review item 1 (indented PEM): rule 3(c) key lines allow leading
/// spaces or tabs (spec §13.2 rule 3(c), §14.2).
#[test]
fn indented_key_lines_after_gap_are_masked() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 128 };
    let mut w = Writer::create_with_limits(&dir, limits)?;
    let line = format!("{}\n", "A".repeat(63));
    assert_eq!(line.len(), 64);
    let seg0 = format!("{line}{line}");
    assert_eq!(seg0.len(), 128);
    let indented = format!("  {}{}\n", KEY_BODY_PREFIX, "A".repeat(64 - KEY_BODY_PREFIX.len()));
    let mut seg1 = indented;
    while seg1.len() < 140 {
        seg1.push_str("tail line\n");
    }
    assert!(seg1.len() > 128 && seg1.len() < 255);
    w.append(STDOUT, seg0.as_bytes())?;
    w.append(STDOUT, seg1.as_bytes())?;
    drop(w);

    let probe = h.call("job.lines", &json!({"job": "j1", "grep": KEY_BODY_PREFIX}))?;
    assert_eq!(probe["matches"], 0, "indented key body after gap was probed: {probe}");
    let page = h.call("job.output", &json!({"job": "j1", "since": 128, "max_bytes": 64}))?;
    let data = page["data"].as_str().ok_or("data")?;
    assert!(!data.contains(KEY_BODY_PREFIX), "indented key body leaked: {data:?}");
    assert!(data.is_empty() || placeholder_only(data), "indented block page not masked: {data:?}");
    Ok(())
}

/// #28 review item 2: a JSON field split across a rotation gap by a
/// newline is still masked; gap context is the masking prefix (spec §13.2
/// rules 1 and 3, §14.2 JSON fields).
#[test]
fn json_across_rotation_gap_is_masked() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 64 };
    let mut w = Writer::create_with_limits(&dir, limits)?;
    let head = b"{\"token\":\n";
    let mut seg0 = vec![b' '; 64 - head.len()];
    seg0.extend_from_slice(head);
    assert_eq!(seg0.len(), 64);
    w.append(STDOUT, &seg0)?;
    drop(w);

    let mut w = Writer::create_with_limits(&dir, limits)?;
    let mut seg1 = b"\"DEMO_VALUE\"}\n".to_vec();
    seg1.resize(64, b'\n');
    w.append(STDOUT, &seg1)?;
    w.append(STDOUT, b"x")?;
    drop(w);
    let total = 129u64;
    let oldest = 64u64;

    let page = h.call("job.output", &json!({"job": "j1", "since": 0, "max_bytes": 128}))?;
    assert_eq!(page["cursor"], oldest);
    let data = page["data"].as_str().ok_or("data")?;
    assert!(!data.contains("DEMO_VALUE"), "job.output leaked JSON token across gap: {data:?}");

    let needles = ["DEMO", "EMO_", "MO_V", "O_VA", "_VAL", "VALU", "ALUE"];
    let mut since = oldest;
    while since < total {
        let page = h.call("job.output", &json!({"job": "j1", "since": since, "max_bytes": 4}))?;
        let d = page["data"].as_str().ok_or("data")?;
        for needle in needles {
            assert!(!d.contains(needle), "page since={since} leaked {needle:?}: {d:?}");
        }
        let next = page["next"].as_u64().ok_or("next")?;
        assert_eq!(next, since + 4.min(total - since));
        since = next;
    }
    for mode in ["auto", "tail"] {
        let g = h.call("job.get", &json!({"job": "j1", "view": {"mode": mode, "budget": 8000}}))?;
        let view = g["out"]["view"].as_str().unwrap_or_default();
        assert!(!view.contains("DEMO_VALUE"), "view({mode}) leaked JSON token: {view:?}");
    }
    for pat in ["DEMO_VALUE", "DEMO"] {
        let l = h.call("job.lines", &json!({"job": "j1", "grep": pat}))?;
        assert_eq!(l["matches"], 0, "job.lines grep {pat} hit masked JSON value: {l}");
    }
    Ok(())
}

/// Spec §13.2 consistency: if P/R/A cannot be read consistently, retry and
/// then return nothing for the region rather than masking R alone.
#[test]
fn missing_gap_context_returns_empty_output() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 64 };
    let mut w = Writer::create_with_limits(&dir, limits)?;
    let head = b"{\"token\":\n";
    let mut seg0 = vec![b' '; 64 - head.len()];
    seg0.extend_from_slice(head);
    w.append(STDOUT, &seg0)?;
    drop(w);
    let mut w = Writer::create_with_limits(&dir, limits)?;
    let mut seg1 = b"\"DEMO_VALUE\"}\n".to_vec();
    seg1.resize(64, b'\n');
    w.append(STDOUT, &seg1)?;
    w.append(STDOUT, b"x")?;
    drop(w);
    let gap_file = dir.join("gap-1.log");
    assert!(gap_file.is_file(), "rotation must keep gap context");
    std::fs::remove_file(&gap_file)?;

    let page = h.call("job.output", &json!({"job": "j1", "since": 0, "max_bytes": 128}))?;
    assert_eq!(page["data"], "", "unavailable context must return nothing, got {page}");
    assert_eq!(page["next"], 129);
    let probe = h.call("job.lines", &json!({"job": "j1", "grep": "DEMO_VALUE"}))?;
    assert_eq!(probe["matches"], 0, "job.lines masked R alone: {probe}");
    let view = h.call("job.get", &json!({"job": "j1", "view": {"mode": "tail", "budget": 8000}}))?;
    assert!(!view["out"]["view"].as_str().unwrap_or_default().contains("DEMO_VALUE"));
    Ok(())
}

/// #28 review item 3: a page inside a line longer than the lookback omits
/// its bytes up to and including the first newline; next still advances
/// (spec §13.2 rule 2).
#[test]
fn long_line_after_rotation_gap_is_omitted_until_newline() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let seg = 128 * 1024u64;
    let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 0, segment_bytes: seg })?;
    let mut seg0 = vec![b'\n'; seg as usize];
    seg0[(seg as usize - 9)..].copy_from_slice(b"password=");
    w.append(STDOUT, &seg0)?;
    let mut rest = vec![b'x'; 65_537];
    rest.extend_from_slice(b"demo-tail!\nafter-long-line\n");
    while rest.len() < seg as usize + 1024 {
        rest.extend_from_slice(b"pad line\n");
    }
    w.append(STDOUT, &rest)?;
    drop(w);
    let total = (seg * 2) + (rest.len() as u64 - seg);
    let oldest = seg;
    assert!(total > seg * 2 && total < seg * 3);

    for off in [0u64, 1, 65_535, 65_536] {
        let since = oldest + off;
        let page = h.call("job.output", &json!({"job": "j1", "since": since, "max_bytes": 11}))?;
        assert_eq!(page["next"], since + 11);
        let data = page["data"].as_str().ok_or("data")?;
        assert!(data.is_empty() || placeholder_only(data), "long-line page at +{off} leaked: {data:?}");
        assert!(!data.contains("demo-tail") && !data.contains("xxxx"), "long-line leak at +{off}: {data:?}");
    }
    // Offset 65537 has "demo-tail!\n": omitted through the newline, next advances.
    let since = oldest + 65_537;
    let page = h.call("job.output", &json!({"job": "j1", "since": since, "max_bytes": 11}))?;
    assert_eq!(page["data"], "", "long line must be omitted through its newline: {page}");
    assert_eq!(page["next"], since + 11);
    // After the newline normal output is returned.
    let after = oldest + 65_537 + 11;
    let page = h.call("job.output", &json!({"job": "j1", "since": after, "max_bytes": 16}))?;
    assert_eq!(page["data"], "after-long-line\n");
    assert_eq!(page["next"], after + 16);
    Ok(())
}

/// #28 review item 4: region starts use the real segment offset, not
/// total - tail_len, when the active log has unindexed bytes (spec §13.2
/// consistency, actual start offset of each region).
#[test]
fn region_start_uses_true_offset_with_unindexed_tail() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 128 };
    let mut w = Writer::create_with_limits(&dir, limits)?;
    let mut seg0 = vec![b'\n'; 128 - 9];
    seg0.extend_from_slice(b"password=");
    assert_eq!(seg0.len(), 128);
    w.append(STDOUT, &seg0)?;
    let mut seg1 = b"demo-frag!\n".to_vec();
    while seg1.len() < 128 {
        seg1.push(b'z');
    }
    w.append(STDOUT, &seg1)?;
    w.append(STDOUT, b"Q")?;
    drop(w);
    // Writer wrote the 13 new log bytes, not yet the index records.
    let active = dir.join("seg-2.log");
    let mut file = std::fs::OpenOptions::new().append(true).open(&active)?;
    std::io::Write::write_all(&mut file, b"0123456789abc")?;
    file.flush()?;
    drop(file);
    let st = joblog::stats(&dir);
    assert_eq!((st.total, st.oldest_cursor), (270, 128));

    let probe = h.call("job.lines", &json!({"job": "j1", "grep": "demo-frag"}))?;
    assert_eq!(probe["matches"], 0, "true tail start must keep gap context: {probe}");
    assert_eq!(probe["lines"].as_array().map(Vec::len), Some(0));
    for mode in ["auto", "tail"] {
        let g = h.call("job.get", &json!({"job": "j1", "view": {"mode": mode, "budget": 8000}}))?;
        let view = g["out"]["view"].as_str().unwrap_or_default();
        assert!(!view.contains("demo-frag"), "view({mode}) leaked across gap: {view:?}");
    }
    Ok(())
}

/// #28 review item 5: a read ending at the pinned head's rotation gap
/// omits its last partial line instead of exposing a truncated password
/// prefix (spec §13.2 region ends).
#[test]
fn head_end_at_rotation_gap_omits_partial_line() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 19, segment_bytes: 64 })?;
    let mut content = b"password=\"demo-part-one-two\"\nsecond-line\n".to_vec();
    while content.len() < 170 {
        content.extend_from_slice(b"more\n");
    }
    w.append(STDOUT, &content)?;
    drop(w);
    let st = joblog::stats(&dir);
    assert_eq!(st.oldest_cursor, 64);

    let probe = h.call("job.lines", &json!({"job": "j1", "grep": "demo-part"}))?;
    assert_eq!(probe["matches"], 0, "truncated head line was probed: {probe}");
    assert_eq!(probe["lines"].as_array().map(Vec::len), Some(0));
    let head = h.call("job.get", &json!({"job": "j1", "view": {"mode": "head", "budget": 4096}}))?;
    let view = head["out"]["view"].as_str().unwrap_or_default();
    assert!(!view.contains("demo-part"), "head view exposed partial line at gap: {view:?}");
    Ok(())
}

/// #28 review item 7: a masked multi-line span keeps its line breaks so
/// later lines keep their original numbers in job.lines (spec §13.2 line
/// breaks, §12.8).
#[test]
fn multiline_masked_span_keeps_line_numbers() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let mut w = Writer::create(&dir)?;
    let text = format!("before\n{}QUJD\n{}after\n", BEGIN_RSA, END_RSA);
    w.append(STDOUT, text.as_bytes())?;
    drop(w);

    let grep_after = h.call("job.lines", &json!({"job": "j1", "grep": "after", "context": 0}))?;
    assert_eq!(grep_after["matches"], 1);
    let lines = grep_after["lines"].as_array().ok_or("lines")?;
    assert_eq!(lines.len(), 1, "expected only the after line: {grep_after}");
    assert_eq!(lines[0]["n"], 5, "line numbers must count masked line breaks: {grep_after}");
    assert_eq!(lines[0]["text"], "after");

    let range = h.call("job.lines", &json!({"job": "j1", "from": 5, "to": 5}))?;
    let range_lines = range["lines"].as_array().ok_or("lines")?;
    assert_eq!(range_lines.len(), 1, "from=5,to=5 must return the after line: {range}");
    assert_eq!(range_lines[0]["n"], 5);
    assert_eq!(range_lines[0]["text"], "after");
    let probe = h.call("job.lines", &json!({"job": "j1", "grep": "QUJD"}))?;
    assert_eq!(probe["matches"], 0);
    Ok(())
}

/// #28 review item 8: paging assertions cover placeholder-only pages,
/// newline-aligned PEM headers, and a JSON field whose value crosses lines
/// (spec §13.2 region starts/ends, §14.2).
#[test]
fn paging_masks_pem_headers_and_cross_line_json() -> R {
    let h = Harness::start()?;
    let body = key_body_line();

    let dir1 = seed_finished_job(&h, "j1")?;
    let mut w1 = Writer::create(&dir1)?;
    let pem = format!(
        "{BEGIN_RSA}Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011223344556677\n\n{body}{body}{END_RSA}after_pem\n"
    );
    w1.append(STDOUT, pem.as_bytes())?;
    drop(w1);
    let block_start = 0u64;
    let block_end = pem.find("after_pem").and_then(|i| pem[..i].rfind('\n')).unwrap_or(0) as u64;
    let mut lines_offsets: Vec<u64> = Vec::new();
    for needle in ["-----BEGIN RSA PRIVATE KEY-----", "Proc-Type:", "DEK-Info:"] {
        if let Some(pos) = pem.find(needle) {
            for delta in [0u64, 1, 2] {
                lines_offsets.push(pos as u64 + delta);
            }
        }
    }
    lines_offsets.sort_unstable();
    lines_offsets.dedup();
    for start in lines_offsets {
        if start + 4 > block_end {
            continue;
        }
        let page = h.call("job.output", &json!({"job": "j1", "since": start, "max_bytes": 4}))?;
        let data = page["data"].as_str().ok_or("data")?;
        assert!(
            data.is_empty() || placeholder_only(data),
            "newline-aligned PEM header page at {start} leaked: {data:?}"
        );
        assert_eq!(page["next"], start + 4);
    }
    // A full trailing read has no body bytes.
    let page = h.call("job.output", &json!({"job": "j1", "since": 0, "max_bytes": 1024}))?;
    let data = page["data"].as_str().ok_or("data")?;
    assert!(!data.contains(KEY_BODY_PREFIX) && !data.contains("Proc-Type") && !data.contains("DEK-Info"));

    let dir2 = seed_finished_job(&h, "j2")?;
    let mut w2 = Writer::create(&dir2)?;
    let json = "{\"token\":\n\"DEMO_VALUE\"\n}\nafter_json\n";
    w2.append(STDOUT, json.as_bytes())?;
    drop(w2);
    let needles = ["DEMO", "EMO_", "MO_V", "O_VA", "_VAL", "VALU", "ALUE"];
    let mut since = 0u64;
    let total = json.len() as u64;
    while since < total {
        let page = h.call("job.output", &json!({"job": "j2", "since": since, "max_bytes": 4}))?;
        let d = page["data"].as_str().ok_or("data")?;
        for needle in needles {
            assert!(!d.contains(needle), "cross-line JSON page since={since} leaked {needle:?}: {d:?}");
        }
        let next = page["next"].as_u64().ok_or("next")?;
        assert_eq!(next, since + 4.min(total - since));
        since = next;
    }
    let _ = (block_start, block_end);
    Ok(())
}

/// #30 round 2 item 1 (JSON repro): `job.output` starts after a 66,000
/// byte line with no newline in its cut prefix; rule 2 masks the omitted
/// first line as context, then omits it from the output.
#[test]
fn long_line_json_repro_via_job_output() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let since = 66_000u64;
    let r = b"{\"token\":\n\"DEMO_SECRET\"}\n";
    let mut w = Writer::create(&dir)?;
    w.append(STDOUT, &vec![b'a'; since as usize])?;
    w.append(STDOUT, r)?;
    drop(w);

    let page = h.call("job.output", &json!({"job": "j1", "since": since, "max_bytes": 128}))?;
    assert_eq!(page["cursor"], since);
    let data = page["data"].as_str().ok_or("data")?;
    assert!(!data.contains("DEMO_SECRET"), "rule 2 job.output leaked JSON value: {data:?}");
    assert!(!data.contains("token"), "rule 2 job.output must omit the first line entirely: {data:?}");
    assert!(data.contains("[REDACTED:"), "JSON value must be masked before omitting: {data:?}");
    assert_eq!(page["next"], since + r.len() as u64);
    Ok(())
}

/// #30 round 2 item 1 (PEM repro) + item 7: an unrotated 33 MiB log whose
/// view tail window starts after a long line with no newline in its cut
/// prefix. The PEM block straddles the window start; the view must not
/// leak its body.
#[test]
fn long_line_pem_repro_via_view_window_start() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let edge = VIEW_EDGE_BYTES;
    let tail_start = edge + 1024 * 1024; // 17 MiB
    let total = tail_start + edge; // 33 MiB > 32 MiB, no rotation
    let long_len = 66_000u64;
    let begin = concat!("-----BEGIN ", "RSA PRIVATE KEY-----", "\n");
    let end = concat!("-----END ", "RSA PRIVATE KEY-----", "\n");
    let block = format!("{begin}not-key SECRETBODY\n{end}after_block\n");

    let mut w = Writer::create(&dir)?;
    write_pad_bytes(&mut w, tail_start - long_len)?;
    w.append(STDOUT, &vec![b'a'; long_len as usize])?;
    // Put the block on stderr so view Auto always includes its lines.
    w.append(joblog::STDERR, block.as_bytes())?;
    write_pad_bytes(&mut w, edge - block.len() as u64)?;
    assert_eq!(joblog::stats(&dir).total, total);
    drop(w);

    let g = h.call("job.get", &json!({"job": "j1", "view": {"mode": "auto", "budget": 8000}}))?;
    let view = g["out"]["view"].as_str().unwrap_or_default();
    assert!(!view.contains("SECRETBODY"), "view window start leaked PEM body: {view:?}");
    assert!(!view.contains("not-key"), "view window start leaked PEM body: {view:?}");
    assert!(view.contains("[REDACTED:"), "PEM block must be masked with a placeholder: {view:?}");
    assert!(view.contains("after_block"), "text after the masked block must stay visible: {view:?}");
    let probe = h.call("job.lines", &json!({"job": "j1", "grep": "SECRETBODY"}))?;
    assert_eq!(probe["matches"], 0, "job.lines probed leaked PEM body: {probe}");
    let after = h.call("job.lines", &json!({"job": "j1", "grep": "after_block"}))?;
    assert_eq!(after["matches"], 1, "job.lines must still find lines after the masked block: {after}");
    Ok(())
}

/// #30 round 2 item 1 (reverse false-mask repro) + item 7: `job.lines`
/// over an unrotated 33 MiB log whose tail window starts inside a long
/// line ending in `password=`. The next line must stay plain `normal_line`.
#[test]
fn long_line_password_reverse_repro_via_job_lines() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let edge = VIEW_EDGE_BYTES;
    let tail_start = edge + 1024 * 1024; // 17 MiB
    let long_len = 66_000u64 + "password=".len() as u64;
    let r = b"DEMO_PASSWORD_VALUE\nnormal_line\n";

    let mut w = Writer::create(&dir)?;
    write_pad_bytes(&mut w, tail_start - long_len)?;
    w.append(STDOUT, &vec![b'a'; 66_000])?;
    w.append(STDOUT, b"password=")?;
    w.append(STDOUT, r)?;
    write_pad_bytes(&mut w, edge - r.len() as u64)?;
    drop(w);

    let res = h.call("job.lines", &json!({"job": "j1", "grep": "normal_line"}))?;
    assert_eq!(res["matches"], 1, "normal line was falsely masked: {res}");
    let lines = res["lines"].as_array().ok_or("lines")?;
    assert_eq!(lines[0]["text"], "normal_line", "reverse false mask in job.lines: {res}");
    assert!(!res.to_string().contains("DEMO_PASSWORD_VALUE"));
    Ok(())
}

/// #30 round 2 item 2: a `job.output` `since` inside a multi-byte UTF-8
/// character emits one U+FFFD at the split edge and a non-empty page.
#[test]
fn split_utf8_since_mid_character_emits_replacement() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let text = "a中b\n";
    let mut w = Writer::create(&dir)?;
    w.append(STDOUT, text.as_bytes())?;
    drop(w);

    let since = 2u64; // inside 中
    let page = h.call("job.output", &json!({"job": "j1", "since": since, "max_bytes": 16}))?;
    assert_eq!(page["cursor"], since);
    assert_eq!(page["next"], text.len() as u64);
    let data = page["data"].as_str().ok_or("data")?;
    assert_eq!(data, "\u{FFFD}b\n", "split UTF-8 at since must become U+FFFD, not blank");
    Ok(())
}

/// #30 round 2 item 2: after rotation `oldest_cursor` lands inside a
/// multi-byte UTF-8 character; gap context starts the read with U+FFFD.
#[test]
fn split_utf8_rotated_oldest_cursor_mid_character_emits_replacement() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let text = "x\na中b\nz";
    let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 0, segment_bytes: 4 })?;
    w.append(STDOUT, text.as_bytes())?;
    drop(w);
    let st = joblog::stats(&dir);
    assert_eq!((st.oldest_cursor, st.total), (4, 9), "rotation must split 中");

    let page = h.call("job.output", &json!({"job": "j1", "since": 0, "max_bytes": 32}))?;
    assert_eq!(page["cursor"], 4);
    assert_eq!(page["oldest_cursor"], 4);
    assert_eq!(page["next"], 9);
    let data = page["data"].as_str().ok_or("data")?;
    assert_eq!(data, "\u{FFFD}b\nz", "split UTF-8 at oldest_cursor must become U+FFFD");
    let view = h.call("job.get", &json!({"job": "j1", "view": {"mode": "tail", "budget": 8000}}))?;
    assert!(
        !view["out"]["view"].as_str().unwrap_or_default().is_empty(),
        "rotated tail view must not be blank when oldest_cursor splits a character: {view}"
    );
    Ok(())
}

/// #30 round 2 item 7: a non-gap region end keeps 64 KiB of following
/// text as masking context, so a pattern cut by the page end is masked.
#[test]
fn page_end_uses_suffix_context_for_masked_value() -> R {
    let h = Harness::start()?;
    let dir = seed_finished_job(&h, "j1")?;
    let line = "password=\"demo-part-one-two\"\n";
    let mut w = Writer::create(&dir)?;
    w.append(STDOUT, line.as_bytes())?;
    drop(w);

    let page = h.call("job.output", &json!({"job": "j1", "since": 0, "max_bytes": 12}))?;
    let data = page["data"].as_str().ok_or("data")?;
    assert!(!data.contains("demo"), "page end leaked value using suffix context: {data:?}");
    assert!(data.starts_with("password=\"[REDACTED:"), "value must be masked across suffix: {data:?}");
    Ok(())
}

/// #30 round 2 item 4: admin `redact: false` still masks registered
/// secrets and must not blank a page when the registered secret sits
/// inside a longer pattern value.
#[cfg(target_os = "linux")]
#[test]
fn redact_false_page_nonempty_with_registered_secret() -> R {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let h = Harness::start()?;
    let secret = "registered-value-0123456789";
    let sec_dir = h.state_dir().join("secrets");
    std::fs::create_dir_all(&sec_dir)?;
    std::fs::set_permissions(&sec_dir, std::fs::Permissions::from_mode(0o700))?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(sec_dir.join("probe"))?
        .write_all(secret.as_bytes())?;

    let dir = seed_finished_job(&h, "j1")?;
    let mut w = Writer::create(&dir)?;
    w.append(STDOUT, format!("password=pre_{secret}_post\n").as_bytes())?;
    drop(w);

    let page = h.call("job.output", &json!({"job": "j1", "redact": false}))?;
    let data = page["data"].as_str().ok_or("data")?;
    assert!(!data.is_empty(), "redact:false page must not be blank: {page}");
    assert!(data.contains("[REDACTED:"), "registered secret must be masked: {data:?}");
    assert!(!data.contains(secret), "registered secret leaked: {data:?}");
    assert!(data.contains("password=pre_") && data.contains("_post"), "context lost: {data:?}");
    Ok(())
}
