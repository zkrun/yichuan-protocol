//! spec/vectors/region (spec §13.2 rule 2). Filled in by P2-11: for each
//! vector, `inside_key_block(context, context_cut, read) == expected.inside`.
//! Contexts never exceed `MAX_CONTEXT` (64 KiB), like real input.

use std::fs;
use std::path::Path;

use serde_json::Value;
use ych_text::redact::region::{MAX_CONTEXT, inside_key_block};

#[test]
fn region_vectors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/region");
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .expect("spec/vectors/region readable")
        .map(|entry| entry.expect("dir entry readable").path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    paths.sort();
    assert_eq!(paths.len(), 26, "expected 26 region vectors, found {}", paths.len());

    for path in paths {
        let raw = fs::read(&path).expect("vector readable");
        let v: Value = serde_json::from_slice(&raw).expect("valid vector json");
        let context = v["input"]["context"].as_str().expect("context");
        let context_cut = v["input"]["context_cut"].as_bool().expect("context_cut");
        let read = v["input"]["read"].as_str().expect("read");
        let expected = v["expected"]["inside"].as_bool().expect("inside");
        assert!(
            context.len() <= MAX_CONTEXT,
            "{}: context length {} exceeds MAX_CONTEXT",
            path.display(),
            context.len()
        );
        let got = inside_key_block(context.as_bytes(), context_cut, read.as_bytes());
        assert_eq!(got, expected, "{} (spec §13.2 rule 2)", path.display());
    }
}

/// Two logs, no END yet. Plain: the BEGIN PRIVATE KEY line, then 1100
/// lines of 64 `A`. Encrypted: the BEGIN RSA PRIVATE KEY line, the headers
/// `Proc-Type: 4,ENCRYPTED` and `DEK-Info: TEST,0000`, an empty line, then
/// the same body. For every `since` inside each block (explicitly every
/// start whose 64 KiB window begins in the BEGIN line, a header line, the
/// empty line or the body, e.g. 65537..=65562) and every read length
/// 1..=64, with context = the up-to-64 KiB before `since` and
/// `context_cut = since > 65536`: `true`.
#[test]
fn region_independent_of_page_split() {
    let mut body = String::with_capacity(1100 * 65);
    for _ in 0..1100 {
        body.push_str(&"A".repeat(64));
        body.push('\n');
    }

    let plain = format!("-----BEGIN PRIVATE KEY-----\n{body}");
    let encrypted = format!("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: TEST,0000\n\n{body}");

    for (label, log) in [("plain", plain.as_bytes()), ("encrypted", encrypted.as_bytes())] {
        let first_nl = log.iter().position(|&b| b == b'\n').expect("BEGIN line newline");
        // Starts right after BEGIN line (uncut context), every byte across the
        // critical 64 KiB cut boundary (window starting in BEGIN, headers,
        // blank line, and first two body lines), strided body samples, and the
        // final full line of the block.
        let mut starts: Vec<usize> = Vec::new();
        starts.extend((first_nl + 1)..=(first_nl + 130).min(log.len() - 1));
        let critical_start = MAX_CONTEXT.saturating_sub(2);
        let critical_end = (MAX_CONTEXT + 220).min(log.len() - 1);
        starts.extend(critical_start..=critical_end);
        let mut pos = critical_end + 1;
        while pos < log.len() {
            starts.push(pos);
            pos += 2003;
        }
        starts.extend((log.len().saturating_sub(66))..log.len());
        starts.sort_unstable();
        starts.dedup();

        for since in starts {
            let ctx_start = since.saturating_sub(MAX_CONTEXT);
            let ctx = &log[ctx_start..since];
            let cut = since > MAX_CONTEXT;
            for len in 1..=64 {
                let end = (since + len).min(log.len());
                if since >= end {
                    break;
                }
                assert!(
                    inside_key_block(ctx, cut, &log[since..end]),
                    "{label}: inside_key_block failed at since={since}, len={len}, cut={cut} (spec §13.2 rule 2)"
                );
            }
        }
    }
}

/// Spec §13.2 rule 2(c) / §14.2: key lines may be indented with spaces or tabs.
#[test]
fn indented_key_lines_are_key_lines() {
    // Cut context with no marker; after dropping its first line it is a key line.
    let ctx = b"x\n  QUJD\n";
    assert!(inside_key_block(ctx, true, b"  REJD\n"));
    assert!(inside_key_block(b"x\n\tQUJD\n", true, b"\tREJD\n"));
    // A header line continues across the cut boundary even when indented.
    assert!(inside_key_block(b"x\nQUJD\n  Proc-Type", true, b": 4,ENCRYPTED\nQUJD\n"));
    // Indentation alone does not turn plain text into a key line.
    assert!(!inside_key_block(b"x\nQUJD\n", true, b"  hello world\n"));
}
