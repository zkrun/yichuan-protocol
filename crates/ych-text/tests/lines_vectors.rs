//! spec/vectors/lines (spec §12.8). Filled in by P2-11.
//!
//! Each vector: build one head `Region` (first_line 1) from `input.chunks`
//! (`stream`, `text`), run `ych_text::lines::select` with `input.query` and
//! `input.budget`, and compare `lines` (n, stream, text, hit), `matches`,
//! `truncated` and `gaps`; or expect `PatternError` when `expected.error`
//! is `pattern`.

use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use ych_text::lines::{LineQuery, MAX_LINE_BYTES, PatternError, select};
use ych_text::view::{Chunk, LogSlice, Region, Stream};

#[test]
fn lines_vectors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/lines");
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .expect("spec/vectors/lines readable")
        .map(|entry| entry.expect("dir entry readable").path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    paths.sort();
    assert!(paths.len() >= 15, "expected 10 starter + >=5 new vectors, found {}", paths.len());

    for path in paths {
        let raw = fs::read(&path).expect("vector readable");
        let v: Value = serde_json::from_slice(&raw).expect("valid vector json");
        let input = &v["input"];
        let data: Vec<(Stream, Vec<u8>)> = input["chunks"]
            .as_array()
            .expect("chunks")
            .iter()
            .map(|c| {
                let stream = match c["stream"].as_str() {
                    Some("stdout") => Stream::Stdout,
                    Some("stderr") => Stream::Stderr,
                    other => panic!("{}: invalid stream {other:?}", path.display()),
                };
                let text = c["text"].as_str().expect("chunk text");
                (stream, text.as_bytes().to_vec())
            })
            .collect();
        let chunks: Vec<Chunk<'_>> = data.iter().map(|(s, b)| Chunk { stream: *s, bytes: b }).collect();
        let slice = LogSlice { head: Region { first_line: 1, chunks: &chunks }, tail: None };

        let q = &input["query"];
        let query = LineQuery {
            from: q["from"].as_u64(),
            to: q["to"].as_u64(),
            grep: q["grep"].as_str(),
            context: q["context"].as_u64().unwrap_or(0) as u32,
            max_matches: q["max_matches"].as_u64().unwrap_or(20) as u32,
        };
        let budget = input["budget"].as_u64().expect("budget") as u32;

        let expected = &v["expected"];
        if expected["error"].as_str() == Some("pattern") {
            let err = select(&slice, &query, budget).expect_err(&format!("{}: expected PatternError", path.display()));
            assert!(matches!(err, PatternError::Invalid(_)), "{}: unexpected error {err:?}", path.display());
            continue;
        }

        let got =
            select(&slice, &query, budget).unwrap_or_else(|e| panic!("{}: unexpected error {e:?}", path.display()));
        let lines: Vec<Value> = got
            .lines
            .iter()
            .map(|l| {
                let stream = match l.stream {
                    Stream::Stdout => "stdout",
                    Stream::Stderr => "stderr",
                };
                if l.hit {
                    json!({"n": l.n, "stream": stream, "text": l.text, "hit": true})
                } else {
                    json!({"n": l.n, "stream": stream, "text": l.text})
                }
            })
            .collect();
        let gaps: Vec<Value> = got.gaps.iter().map(|(first, last)| json!({"first": first, "last": last})).collect();
        assert_eq!(
            json!({"lines": lines, "matches": got.matches, "truncated": got.truncated, "gaps": gaps}),
            *expected,
            "{} (spec §12.8)",
            path.display()
        );
    }
}

/// Rotated input (head + tail with a gap): requested ranges inside the gap
/// appear in `gaps`, numbering on both sides stays original.
#[test]
fn lines_gap_reported() {
    let head_chunks = [Chunk { stream: Stream::Stdout, bytes: b"h1\nh2\nh3\n" }];
    let tail_chunks = [Chunk { stream: Stream::Stderr, bytes: b"t100\nERROR t101\nt102\n" }];
    let slice = LogSlice {
        head: Region { first_line: 1, chunks: &head_chunks },
        tail: Some(Region { first_line: 100, chunks: &tail_chunks }),
    };

    // Full range spans the gap 4..=99.
    let full =
        select(&slice, &LineQuery { context: 2, max_matches: 20, ..Default::default() }, 8000).expect("select full");
    assert_eq!(full.gaps, vec![(4, 99)]);
    let nums: Vec<u64> = full.lines.iter().map(|l| l.n).collect();
    assert_eq!(nums, vec![1, 2, 3, 100, 101, 102]);
    assert_eq!(full.lines[3].stream, Stream::Stderr);
    assert!(!full.truncated);

    // Requesting strictly inside the gap reports only the requested sub-range.
    let mid = select(
        &slice,
        &LineQuery { from: Some(20), to: Some(50), context: 2, max_matches: 20, ..Default::default() },
        8000,
    )
    .expect("select mid");
    assert!(mid.lines.is_empty());
    assert_eq!(mid.gaps, vec![(20, 50)]);

    // Requesting only within head reports no gap.
    let head_only = select(
        &slice,
        &LineQuery { from: Some(1), to: Some(3), context: 2, max_matches: 20, ..Default::default() },
        8000,
    )
    .expect("select head");
    assert!(head_only.gaps.is_empty());
    assert_eq!(head_only.lines.len(), 3);

    // Grep across rotated log preserves original tail numbering, context does not cross gap.
    let grepped =
        select(&slice, &LineQuery { grep: Some("ERROR"), context: 2, max_matches: 20, ..Default::default() }, 8000)
            .expect("select grep");
    assert_eq!(grepped.matches, 1);
    assert_eq!(grepped.gaps, vec![(4, 99)]);
    let grep_nums: Vec<(u64, bool)> = grepped.lines.iter().map(|l| (l.n, l.hit)).collect();
    assert_eq!(grep_nums, vec![(100, false), (101, true), (102, false)]);

    // Pattern over MAX_GREP_LEN is rejected as PatternError (spec §12.8).
    let long_pat = "a".repeat(ych_proto::MAX_GREP_LEN + 1);
    assert!(matches!(
        select(&slice, &LineQuery { grep: Some(&long_pat), ..Default::default() }, 8000),
        Err(PatternError::Invalid(_))
    ));

    // Line over MAX_LINE_BYTES is shortened to <= MAX_LINE_BYTES with `…` and sets truncated.
    let long_line = format!("{}MIDDLE{}\n", "x".repeat(600), "y".repeat(600));
    let long_chunks = [Chunk { stream: Stream::Stdout, bytes: long_line.as_bytes() }];
    let long_slice = LogSlice { head: Region { first_line: 1, chunks: &long_chunks }, tail: None };
    let res = select(&long_slice, &LineQuery { grep: Some("MIDDLE"), max_matches: 20, ..Default::default() }, 8000)
        .expect("select long");
    assert_eq!(res.matches, 1);
    assert!(res.truncated);
    assert_eq!(res.lines.len(), 1);
    assert!(res.lines[0].text.len() <= MAX_LINE_BYTES);
    assert!(res.lines[0].text.contains('…'));
}

/// Spec §12.8: each returned line costs its text bytes plus one, so a budget
/// of N bytes holds at most N bytes of line records.
#[test]
fn line_budget_counts_text_bytes_plus_one() {
    let chunks = [Chunk { stream: Stream::Stdout, bytes: b"aaaa\nbbbb\n" }];
    let slice = LogSlice { head: Region { first_line: 1, chunks: &chunks }, tail: None };
    let q = LineQuery { context: 2, max_matches: 20, ..Default::default() };

    // "aaaa" costs 5 and fits budget 5 exactly; "bbbb" would make 10 > 5.
    let at5 = select(&slice, &q, 5).expect("select budget 5");
    assert_eq!(at5.lines.len(), 1, "budget 5 fits only one 4-byte + 1 line");
    assert_eq!((at5.lines[0].n, at5.lines[0].text.as_str()), (1, "aaaa"));
    assert!(at5.truncated);

    // Budget 9 cannot hold two lines costing 5 each (spec §12.8).
    let at9 = select(&slice, &q, 9).expect("select budget 9");
    assert_eq!(at9.lines.len(), 1, "budget 9 cannot hold 5 + 5");
    assert!(at9.truncated);

    // A single line fits exactly its text + 1 without truncation.
    let one = [Chunk { stream: Stream::Stdout, bytes: b"aaaa\n" }];
    let one_slice = LogSlice { head: Region { first_line: 1, chunks: &one }, tail: None };
    let exact = select(&one_slice, &q, 5).expect("select exact budget");
    assert_eq!(exact.lines.len(), 1);
    assert!(!exact.truncated);
}

/// #30 review item 6: the grep two-pass path uses the same `text + 1`
/// budget accounting and stays bounded on budget 0.
#[test]
fn grep_two_pass_budget_counts_text_bytes_plus_one() {
    let chunks = [Chunk { stream: Stream::Stdout, bytes: b"aaaa\nbbbb\n" }];
    let slice = LogSlice { head: Region { first_line: 1, chunks: &chunks }, tail: None };
    let grep = LineQuery { grep: Some("^"), context: 0, max_matches: 20, ..Default::default() };

    let exact = select(&slice, &grep, 10).expect("grep exact budget");
    assert_eq!(exact.matches, 2);
    assert_eq!(exact.lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>(), vec!["aaaa", "bbbb"]);
    assert!(exact.lines.iter().all(|l| l.hit), "all grep hits must be marked: {:?}", exact.lines);
    assert!(!exact.truncated, "two lines costing 5 + 5 fit budget 10 exactly: {:?}", exact);

    let at9 = select(&slice, &grep, 9).expect("grep budget 9");
    assert_eq!(at9.lines.len(), 1, "budget 9 cannot fit two text+1 lines");
    assert!(at9.truncated);

    // Budget 0 with a grep still selects nothing and stays bounded.
    let newlines = vec![b'\n'; 65_536];
    let empty_chunks = [Chunk { stream: Stream::Stdout, bytes: newlines.as_slice() }];
    let empty_slice = LogSlice { head: Region { first_line: 1, chunks: &empty_chunks }, tail: None };
    let empty_grep = LineQuery { grep: Some("^$"), context: 0, max_matches: 20, ..Default::default() };
    let zero = select(&empty_slice, &empty_grep, 0).expect("grep budget 0");
    assert!(zero.lines.is_empty(), "grep budget 0 must select no line records");
    assert!(zero.truncated);
    assert_eq!(zero.matches, 65_536, "grep counts matches without collecting lines");
}

/// #28 review item 6 / spec §12.8: empty lines still cost one each, so budget
/// 0 selects nothing and memory stays bounded by the budget.
#[test]
fn empty_lines_budget_zero_is_bounded() {
    let q = LineQuery { context: 2, max_matches: 20, ..Default::default() };
    let newlines = vec![b'\n'; 65_536];
    let empty_chunks = [Chunk { stream: Stream::Stdout, bytes: newlines.as_slice() }];
    let empty_slice = LogSlice { head: Region { first_line: 1, chunks: &empty_chunks }, tail: None };
    let zero = select(&empty_slice, &q, 0).expect("select budget 0");
    assert!(zero.lines.is_empty(), "budget 0 must select no line records, got {}", zero.lines.len());
    assert!(zero.truncated, "omitted requested lines must set truncated");
    assert_eq!(zero.matches, 0);

    let many = vec![b'\n'; 100_000];
    let many_chunks = [Chunk { stream: Stream::Stdout, bytes: many.as_slice() }];
    let many_slice = LogSlice { head: Region { first_line: 1, chunks: &many_chunks }, tail: None };
    let bounded = select(&many_slice, &q, 100).expect("select bounded");
    assert_eq!(bounded.lines.len(), 100, "budget 100 fits 100 empty lines of cost 1");
    assert!(bounded.truncated);
}
