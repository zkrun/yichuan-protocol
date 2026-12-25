use serde_json::{Value, json};
use ych_text::view::{Chunk, LogSlice, Region, Stream, ViewMode, render};

fn log<'a>(chunks: &'a [Chunk<'a>]) -> LogSlice<'a> {
    LogSlice { head: Region { first_line: 1, chunks }, tail: None }
}

#[test]
fn view_vectors() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/view");
    let mut count = 0;
    for entry in std::fs::read_dir(dir).expect("vectors") {
        let path = entry.expect("entry").path();
        if !path.extension().is_some_and(|x| x == "json") {
            continue;
        }
        let v: Value = serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
        let input = &v["input"];
        let data: Vec<_> = input["chunks"]
            .as_array()
            .expect("chunks")
            .iter()
            .map(|c| {
                let bytes: Vec<u8> = match c["text"].as_str() {
                    Some(s) => s.as_bytes().to_vec(),
                    None => serde_json::from_value(c["bytes"].clone()).expect("raw bytes"),
                };
                let stream = match c["stream"].as_str() {
                    Some("stdout") => Stream::Stdout,
                    Some("stderr") => Stream::Stderr,
                    _ => panic!("invalid stream"),
                };
                (stream, bytes.repeat(c["repeat"].as_u64().unwrap_or(1) as usize))
            })
            .collect();
        let chunks: Vec<_> = data.iter().map(|(stream, bytes)| Chunk { stream: *stream, bytes }).collect();
        let budget = serde_json::from_value(input["budget"].clone()).expect("budget");
        let mode = serde_json::from_value(input["mode"].clone()).expect("mode");
        let r = render(&log(&chunks), budget, mode);
        let ranges: Vec<_> =
            r.omitted_ranges.iter().map(|o| json!({"first":o.first,"last":o.last,"signals":o.signals})).collect();
        assert_eq!(
            json!({"text":r.text,"truncated":r.truncated,"omitted_ranges":ranges,"signal_lines":r.signal_lines}),
            v["expected"],
            "{}",
            path.display()
        );
        count += 1;
    }
    assert!(count >= 13);
}

fn stdout(bytes: &[u8]) -> Chunk<'_> {
    Chunk { stream: Stream::Stdout, bytes }
}

#[test]
fn middle_signal_and_context() {
    use std::fmt::Write;
    let mut s = String::new();
    for i in 1..=200_000 {
        if i == 100_000 {
            s.push_str("TypeError: broken\n")
        } else {
            writeln!(s, "line {i}").expect("write");
        }
    }
    let r = render(&log(&[stdout(s.as_bytes())]), 800, ViewMode::Auto);
    assert!(r.text.starts_with("line 1\n") && r.text.ends_with("line 200000\n"));
    assert!(r.text.contains("line 99998\nline 99999\nTypeError: broken\nline 100001\nline 100002\n"));
    assert_eq!(r.signal_lines, [100000]);
    assert!(r.truncated && r.text.len() <= 800);
    assert_eq!(r.omitted_ranges.len(), 2);
}

#[test]
fn rotation_and_modes() {
    let chunks = [stdout(b"first\n")];
    let mut l = log(&chunks);
    let tail = [stdout(b"end")];
    l.tail = Some(Region { first_line: 9, chunks: &tail });
    let r = render(&l, 100, ViewMode::Auto);
    assert_eq!(r.text, "first\n⟨L2–8; errors=?⟩\nend");
    assert!(r.truncated);
    assert_eq!(r.omitted_ranges[0].signals, None);
    let data = [stdout(b"first\nERROR\nERROR\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\nlast")];
    let l = log(&data);
    assert_eq!(render(&l, 36, ViewMode::Head).text, "first\n⟨L2–4; errors=2⟩\nlast");
    let tail = render(&l, 36, ViewMode::Tail);
    assert_eq!(tail.text, "⟨L1–4; errors=2⟩\nlast");
    assert_eq!(tail, render(&l, 36, ViewMode::All));
    assert_eq!(render(&l, 100, ViewMode::None).text, "");
}

#[test]
fn mandatory_and_tiny_budgets() {
    let chunks = [
        stdout(b"ok\n"),
        Chunk { stream: Stream::Stderr, bytes: "old old old old old old old old old old old\n1\n2\n三".as_bytes() },
    ];
    let l = log(&chunks);
    for b in 0..70 {
        let r = render(&l, b, ViewMode::Auto);
        assert!(r.text.len() <= b as usize);
        if b >= 40 {
            assert!(r.text.starts_with("ok\n") && r.text.ends_with("1\n2\n三"));
        }
    }
    assert_eq!(render(&l, 3, ViewMode::Auto).text, "三");
}

#[test]
fn split_invariance() {
    let bytes = "红\x08好\r\n\x1b]0;title\x07\x1b[32mfail\x1b[0m\nfail\nlast".as_bytes();
    for i in 0..=bytes.len() {
        let r = render(&log(&[stdout(&bytes[..i]), stdout(&bytes[i..])]), 100, ViewMode::Auto);
        assert_eq!(r.text, "好\nfail ⟨×2⟩\nlast");
        assert_eq!(r.signal_lines, [2, 3]);
        assert!(!r.truncated);
    }
}

#[test]
fn long_diagnostic() {
    let input = format!("{}\nERROR: {} failed\n{}\nend\n", "a".repeat(500), "b".repeat(500), "c".repeat(500));
    let r = render(&log(&[stdout(input.as_bytes())]), 128, ViewMode::Auto);
    assert!(r.text.contains("ERROR: ") && r.text.contains('…') && r.text.contains(" failed\n"));
    assert!(r.text.len() <= 128 && r.truncated);
    assert_eq!(r.omitted_ranges.len(), 2);
}

#[test]
#[ignore = "manual release benchmark"]
fn gigabyte_view() {
    let mut bytes = vec![b'x'; 1_000_000_000];
    for (i, row) in bytes.as_chunks_mut::<1000>().0.iter_mut().enumerate() {
        row[..8].copy_from_slice(format!("{i:08}").as_bytes());
        row[999] = b'\n';
    }
    bytes[500_000_000..500_000_006].copy_from_slice(b"ERROR ");
    let start = std::time::Instant::now();
    let r = render(&log(&[stdout(&bytes)]), 8000, ViewMode::Auto);
    let elapsed = start.elapsed();
    eprintln!("1 GB in {elapsed:?}");
    assert!(r.text.contains("ERROR") && r.text.len() <= 8000);
    assert_eq!(r.signal_lines, [500001]);
    assert!(elapsed.as_secs_f64() < 1.);
}
