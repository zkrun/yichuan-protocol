use super::*;

fn temp_dir(label: &str) -> io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("ych-joblog-{}-{}-{}", label, std::process::id(), crate::now_ms()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn utf8_boundary() {
    let s = "a中".as_bytes(); // 1 + 3 bytes
    assert_eq!((utf8_safe_len(&s[..2]), utf8_safe_len(&s[..3]), utf8_safe_len(s)), (1, 1, 4));
    let emoji = "🚀".as_bytes(); // 4 bytes
    assert_eq!((utf8_safe_len(&emoji[..1]), utf8_safe_len(&emoji[..3]), utf8_safe_len(emoji)), (0, 0, 4));
    assert_eq!((utf8_safe_len(&[0xFF]), utf8_safe_len(&[0xC0])), (1, 1));
}

#[test]
fn write_then_read() -> io::Result<()> {
    let dir = temp_dir("basic")?;
    let mut w = Writer::create(&dir)?;
    w.append(STDOUT, b"one\n")?;
    w.append(STDERR, b"two\n")?;
    let s = stats(&dir);
    assert_eq!((s.total, s.stdout, s.stderr, s.lines, s.oldest_cursor, s.dropped), (8, 4, 4, 2, 0, 0));
    assert_eq!(read_from(&dir, 4, 100)?, (b"two\n".to_vec(), 8));
    assert_eq!(tail_view(&dir, 5), ("two\n".to_owned(), true));
    std::fs::remove_dir_all(&dir)
}

#[test]
fn rotation_exact_boundary_no_drop_until_third_segment() -> io::Result<()> {
    let dir = temp_dir("rot-boundary")?;
    let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 16, segment_bytes: 32 })?;

    // Exactly 2 * segment_bytes = 64 bytes: two rolling segments, zero dropped.
    for i in 0..8u8 {
        w.append(if i % 2 == 0 { STDOUT } else { STDERR }, format!("L{i:02}----\n").as_bytes())?;
    }
    let s = stats(&dir);
    assert_eq!((s.total, s.stdout, s.stderr, s.lines, s.oldest_cursor, s.dropped), (64, 32, 32, 8, 0, 0));
    assert!(!dir.join(HEAD_FILE).exists());
    let page = read_output(&dir, 0, 1024)?;
    assert_eq!((page.cursor, page.next, page.oldest_cursor, page.dropped, page.bytes.len()), (0, 64, 0, None, 64));

    // Byte 65 evicts seg 0 [0..32), pins head [0..16), drops [16..32).
    w.append(STDOUT, b"X")?;
    let s2 = stats(&dir);
    assert_eq!((s2.total, s2.stdout, s2.stderr, s2.lines, s2.oldest_cursor, s2.dropped), (65, 33, 32, 8, 32, 16));
    assert!(dir.join(HEAD_FILE).exists() && !dir.join(OUT_FILE).exists() && !dir.join(IDX_FILE).exists());
    assert_eq!(head_view(&dir, 1024)?, ("L00----\nL01----\n".to_owned(), true));

    let behind = read_output(&dir, 0, 1024)?;
    assert_eq!((behind.cursor, behind.oldest_cursor, behind.dropped, behind.next), (32, 32, Some(32), 65));
    assert_eq!(behind.bytes, b"L04----\nL05----\nL06----\nL07----\nX");

    let partial = read_output(&dir, 10, 8)?;
    assert_eq!(
        (partial.cursor, partial.dropped, partial.next, partial.bytes.as_slice()),
        (32, Some(22), 40, &b"L04----\n"[..])
    );
    let at_oldest = read_output(&dir, 32, 8)?;
    assert_eq!((at_oldest.cursor, at_oldest.dropped, at_oldest.bytes.as_slice()), (32, None, &b"L04----\n"[..]));
    let past_end = read_output(&dir, 999, 100)?;
    assert_eq!((past_end.cursor, past_end.next, past_end.dropped, past_end.bytes.is_empty()), (65, 65, None, true));
    std::fs::remove_dir_all(&dir)
}

#[test]
fn multiple_rotations_and_view_regions_non_overlapping() -> io::Result<()> {
    let dir = temp_dir("rot-multi")?;
    let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 20, segment_bytes: 40 })?;
    for i in 1..=20u32 {
        w.append(if i % 3 == 0 { STDERR } else { STDOUT }, format!("line-{i:04}\n").as_bytes())?;
    }
    let s = stats(&dir);
    assert_eq!((s.total, s.stdout, s.stderr, s.lines, s.oldest_cursor, s.dropped), (200, 140, 60, 20, 120, 100));

    let regions = read_view_regions(&dir)?;
    let head_bytes: Vec<u8> = regions.head.chunks.iter().flat_map(|c| c.bytes.iter().copied()).collect();
    assert_eq!((regions.head.first_line, head_bytes.as_slice()), (1, &b"line-0001\nline-0002\n"[..]));
    let tail = regions.tail.expect("rotated log must have separate tail region");
    let tail_bytes: Vec<u8> = tail.chunks.iter().flat_map(|c| c.bytes.iter().copied()).collect();
    assert_eq!((tail.first_line, tail_bytes.len()), (13, 80));
    assert!(tail_bytes.starts_with(b"line-0013\n") && tail_bytes.ends_with(b"line-0020\n"));
    assert_eq!((tail.chunks[2].stream, tail.chunks[5].stream), (STDERR, STDERR));
    assert!(
        !dir.join(seg_log_name(0)).exists()
            && !dir.join(seg_log_name(2)).exists()
            && dir.join(seg_log_name(3)).exists()
    );
    std::fs::remove_dir_all(&dir)
}

#[test]
fn utf8_across_segment_and_page_boundaries() -> io::Result<()> {
    let dir = temp_dir("rot-utf8")?;
    let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 5, segment_bytes: 10 })?;
    w.append(STDOUT, "a中b中c中d中e中".as_bytes())?; // 20 bytes across seg 0 [0..10) + seg 1 [10..20)

    let p1 = read_output(&dir, 0, 11)?;
    assert_eq!((std::str::from_utf8(&p1.bytes).ok(), p1.next), (Some("a中b中c"), 9));
    let p2 = read_output(&dir, p1.next, 4)?;
    assert_eq!((std::str::from_utf8(&p2.bytes).ok(), p2.next), (Some("中d"), 13));
    let p3 = read_output(&dir, p2.next, 100)?;
    assert_eq!((std::str::from_utf8(&p3.bytes).ok(), p3.next), (Some("中e中"), 20));

    // Evict seg 0 [0..10): head pins [0..5); tail starts at byte 10 (mid-'中' continuation bytes).
    w.append(STDOUT, "f中".as_bytes())?;
    assert_eq!(head_view(&dir, 3)?, ("a".to_owned(), true));
    let p4 = read_output(&dir, 0, 2)?;
    assert_eq!((p4.cursor, p4.dropped, p4.next), (10, Some(10), 12));
    let p5 = read_output(&dir, p4.next, 100)?;
    assert_eq!((std::str::from_utf8(&p5.bytes).ok(), p5.next), (Some("d中e中f中"), 24));

    // head_bytes itself landing mid-UTF-8 char trims safely in head_view.
    let dir2 = temp_dir("rot-utf8-headcut")?;
    let mut w2 = Writer::create_with_limits(&dir2, RotationLimits { head_bytes: 3, segment_bytes: 8 })?;
    w2.append(STDOUT, "a中b中c中d中e中".as_bytes())?;
    assert_eq!(head_view(&dir2, 100)?, ("a".to_owned(), true));
    std::fs::remove_dir_all(&dir2)?;
    std::fs::remove_dir_all(&dir)
}

/// Spec §13.2 gap context: rotation keeps up to 64 KiB immediately before
/// the oldest available byte, and reads at a gap use it as cut prefix.
#[test]
fn rotation_keeps_gap_context_before_oldest() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 4, segment_bytes: 8 };
    let dir = temp_dir("gap-ctx")?;
    let mut w = Writer::create_with_limits(&dir, limits)?;
    w.append(STDOUT, b"aaaaaaa\nbbbbbbb\nccccccc\n")?;
    drop(w);
    let s = stats(&dir);
    assert_eq!((s.oldest_cursor, s.dropped, s.total), (8, 4, 24));
    let page = read_output(&dir, 0, 1024)?;
    assert_eq!(page.bytes, b"bbbbbbb\nccccccc\n");
    let meta = LogMeta::load(&dir);
    assert_eq!(read_gap_context(&dir, &meta)?, b"aaaaaaa\n".to_vec());

    let (p, ctx) = read_output_with_context(&dir, 0, 4, MASK_CONTEXT_BYTES)?;
    let ctx = ctx.expect("context from a stable snapshot");
    assert_eq!((p.cursor, p.next), (8, 12));
    assert_eq!(p.bytes, b"bbbb");
    assert!(ctx.prefix_cut);
    assert_eq!(ctx.prefix, b"aaaaaaa\n");
    assert_eq!(ctx.suffix, b"bbb\nccccccc\n");

    let regions = read_view_bounded(&dir)?;
    let head = regions.head;
    assert!(head.context.as_ref().is_some_and(|c| c.ends_at_gap));
    let tail = regions.tail.expect("gap produces a tail region");
    assert_eq!(tail.start, 8);
    let tctx = tail.context.expect("tail context");
    assert!(tctx.prefix_cut);
    assert_eq!(tctx.prefix, b"aaaaaaa\n");
    std::fs::remove_dir_all(&dir)
}

#[test]
fn gap_context_keeps_last_64_kib_across_rotations() -> io::Result<()> {
    let seg = 32 * 1024u64;
    let dir = temp_dir("gap-64k")?;
    let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 0, segment_bytes: seg })?;
    let mut all = Vec::new();
    for i in 0..5u8 {
        let chunk = vec![b'a' + i; seg as usize];
        all.extend_from_slice(&chunk);
        w.append(STDOUT, &chunk)?;
    }
    drop(w);
    let s = stats(&dir);
    assert_eq!((s.oldest_cursor, s.total, s.dropped), (3 * seg, 5 * seg, 3 * seg));
    let meta = LogMeta::load(&dir);
    let gap = read_gap_context(&dir, &meta)?;
    assert_eq!(gap.len() as u64, GAP_CONTEXT_BYTES);
    let expect_start = (3 * seg - GAP_CONTEXT_BYTES) as usize;
    assert_eq!(gap, &all[expect_start..(3 * seg) as usize]);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn head_larger_than_segment_and_writer_resume() -> io::Result<()> {
    let dir = temp_dir("rot-big-head")?;
    let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 25, segment_bytes: 10 })?;
    w.append(STDOUT, b"0123456789abcdefghijABCDEFGHIJ")?;
    let s1 = stats(&dir);
    assert_eq!((s1.total, s1.oldest_cursor, s1.dropped), (30, 0, 0));
    assert!(read_view_regions(&dir)?.tail.is_none());

    w.append(STDOUT, b"klmnopqrstKLMNOPQRST")?;
    let s2 = stats(&dir);
    assert_eq!((s2.total, s2.oldest_cursor, s2.dropped), (50, 30, 5));
    assert_eq!(head_view(&dir, 100)?, ("0123456789abcdefghijABCDE".to_owned(), true));
    drop(w);

    // Resuming Writer on an already-rotated dir preserves absolute offsets and stream totals.
    // Active segment [40..50) was full, so appending 5 bytes rotates prev=[40..50), active=[50..55).
    let mut w2 = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 25, segment_bytes: 10 })?;
    w2.append(STDERR, b"12345")?;
    let s3 = stats(&dir);
    assert_eq!((s3.total, s3.stdout, s3.stderr, s3.oldest_cursor, s3.dropped), (55, 50, 5, 40, 15));
    assert_eq!(read_output(&dir, 50, 100)?.bytes, b"12345");
    std::fs::remove_dir_all(&dir)
}

#[test]
fn bounded_view_caps_edges_and_numbers_lines() -> io::Result<()> {
    let dir = temp_dir("bounded")?;
    let mut w = Writer::create(&dir)?;
    // 16-byte lines, 16 lines = 256 bytes.
    let mut all = String::new();
    for i in 1..=16u32 {
        let line = format!("L{i:02}------------\n");
        assert_eq!(line.len(), 16);
        all.push_str(&line);
        w.append(STDOUT, line.as_bytes())?;
    }
    drop(w);
    let regions = read_view_bounded_with_edge(&dir, 32)?;
    let head: Vec<u8> = regions.head.chunks.iter().flat_map(|c| c.bytes.iter().copied()).collect();
    assert_eq!(head, &all.as_bytes()[..32]);
    assert_eq!(regions.head.first_line, 1);
    let tail = regions.tail.expect("middle of a 256-byte log must be a gap");
    let tail_bytes: Vec<u8> = tail.chunks.iter().flat_map(|c| c.bytes.iter().copied()).collect();
    assert_eq!(tail_bytes, &all.as_bytes()[224..]);
    // 224 bytes = 14 newline-terminated lines, so the tail starts on line 15.
    assert_eq!(tail.first_line, 15);
    assert_eq!(regions.stats.lines, 16);
    std::fs::remove_dir_all(&dir)
}

/// Spec §13.2 Consistency: the last retry attempt must still verify the
/// metadata snapshot; otherwise paging has no context and view reads fail
/// (leading callers to return nothing for the region).
#[test]
fn consistency_retry_rejects_meta_change_on_last_attempt() -> io::Result<()> {
    let dir = temp_dir("meta-retry")?;
    let mut w = Writer::create(&dir)?;
    w.append(STDOUT, b"hello\n")?;
    drop(w);
    let meta0 = LogMeta::load(&dir);
    let mut meta1 = meta0.clone();
    meta1.gap_seq = meta1.gap_seq.wrapping_add(1);
    assert_ne!(meta0, meta1);

    let mut toggle = 0u32;
    let mut loader = || {
        let m = if toggle.is_multiple_of(2) { meta0.clone() } else { meta1.clone() };
        toggle += 1;
        m
    };
    let (page, ctx) = read_output_with_context_using(&dir, 0, 100, MASK_CONTEXT_BYTES, &mut loader)?;
    assert_eq!(page.bytes, b"hello\n");
    assert!(ctx.is_none(), "meta mismatch on the last attempt must return no context");

    let mut toggle = 0u32;
    let mut loader = || {
        let m = if toggle.is_multiple_of(2) { meta0.clone() } else { meta1.clone() };
        toggle += 1;
        m
    };
    assert!(
        with_meta_retry_using(&mut loader, |_| Ok(7u32)).is_err(),
        "with_meta_retry must not accept a result whose meta changed on the last attempt"
    );

    let mut toggle = 0u32;
    let mut loader = || {
        let m = if toggle.is_multiple_of(2) { meta0.clone() } else { meta1.clone() };
        toggle += 1;
        m
    };
    assert!(
        read_view_bounded_using(&dir, 1024, &mut loader).is_err(),
        "view regions must fail when the metadata snapshot never stays put"
    );
    std::fs::remove_dir_all(&dir)
}

/// Spec §13.2 Consistency: a context read failure blanks only that region;
/// the other region of the same bounded view is still returned.
#[test]
fn missing_gap_context_blanks_only_tail_region() -> io::Result<()> {
    let dir = temp_dir("gap-context-only-tail")?;
    let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 4, segment_bytes: 8 })?;
    w.append(STDOUT, b"aaaaaaa\nbbbbbbb\nccccccc\n")?;
    drop(w);
    let meta = LogMeta::load(&dir);
    assert!(meta.gap_len > 0);
    std::fs::remove_file(dir.join(gap_log_name(meta.gap_seq)))?;

    let regions = read_view_bounded(&dir)?;
    assert!(regions.head.context.is_some(), "head region context should still be read");
    let tail = regions.tail.expect("rotated log has a tail region");
    assert!(tail.context.is_none(), "tail region without gap context must have no context");
    assert!(regions.head.context.as_ref().is_some_and(|c| c.ends_at_gap));
    std::fs::remove_dir_all(&dir)
}

#[test]
fn bounded_view_rotated_head_tail_and_line_numbers() -> io::Result<()> {
    let dir = temp_dir("bounded-rot")?;
    let mut w = Writer::create_with_limits(&dir, RotationLimits { head_bytes: 20, segment_bytes: 40 })?;
    let mut all = String::new();
    for i in 1..=20u32 {
        let line = format!("R{i:02}------------\n");
        assert_eq!(line.len(), 16);
        all.push_str(&line);
        w.append(if i % 2 == 0 { STDERR } else { STDOUT }, line.as_bytes())?;
    }
    drop(w);
    // 320 bytes: pinned head [0..20), rolling tail [120..320). Edge 12 bytes.
    let regions = read_view_bounded_with_edge(&dir, 12)?;
    let head: Vec<u8> = regions.head.chunks.iter().flat_map(|c| c.bytes.iter().copied()).collect();
    assert_eq!(head, &all.as_bytes()[..12]);
    let tail = regions.tail.expect("rotated log has a tail region");
    let tail_bytes: Vec<u8> = tail.chunks.iter().flat_map(|c| c.bytes.iter().copied()).collect();
    assert_eq!(tail_bytes, &all.as_bytes()[308..]);
    // 308 bytes: 19 lines * 16 bytes = 304 bytes plus 4 bytes of line 20;
    // newlines before byte 308 = 19, so tail starts on line 20.
    assert_eq!(tail.first_line, 20);
    assert_eq!(tail.start, 308);
    assert_eq!(regions.stats.lines, 20);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn cumulative_stats_match_full_scan_and_fallback_compat() -> io::Result<()> {
    let dir = temp_dir("cumulative-stats")?;
    let limits = RotationLimits { head_bytes: 20, segment_bytes: 40 };
    let mut w = Writer::create_with_limits(&dir, limits)?;
    for i in 0..15 {
        let line = format!("row-{i:02}-payload\n");
        w.append(if i % 3 == 0 { STDERR } else { STDOUT }, line.as_bytes())?;
    }
    w.flush_stats();
    assert!(dir.join(STATS_FILE).is_file(), "flush_stats must persist stats.json");

    // 1. Exact cached fast-path stats.
    let cached = stats(&dir);

    // 2. Append more bytes without flushing stats.json (delta catch-up path).
    w.append(STDOUT, b"tail-out\n")?;
    w.append(STDERR, b"tail-err")?;
    let delta_stats = stats(&dir);
    assert_eq!(delta_stats.total, cached.total + 17);
    assert_eq!(delta_stats.stdout, cached.stdout + 9);
    assert_eq!(delta_stats.stderr, cached.stderr + 8);
    assert_eq!(delta_stats.lines, cached.lines + 1);
    drop(w);

    // After Drop, stats.json is flushed and matches delta_stats.
    let after_drop = stats(&dir);
    assert_eq!(after_drop, delta_stats);

    // 3. Legacy / backward-compatibility fallback when stats.json is absent.
    std::fs::remove_file(dir.join(STATS_FILE))?;
    let full_scan = stats(&dir);
    assert_eq!(after_drop, full_scan, "cached stats must match full scan exactly");

    // 4. Corrupt stats.json safely falls back to full scan.
    std::fs::write(dir.join(STATS_FILE), b"{not valid json")?;
    assert_eq!(stats(&dir), full_scan);

    // 5. Stale active_id or oversized active_len safely falls back to full scan.
    let stale = LogStats {
        active_id: 999,
        active_len: 1,
        active_idx_len: RECORD as u64,
        active_stdout: 1,
        active_stderr: 0,
        active_newlines: 0,
    };
    write_stats_atomic(&dir, &stale)?;
    assert_eq!(stats(&dir), full_scan);

    let oversized = LogStats {
        active_id: LogMeta::load(&dir).active.id,
        active_len: u64::MAX,
        active_idx_len: RECORD as u64,
        active_stdout: 0,
        active_stderr: 0,
        active_newlines: 0,
    };
    write_stats_atomic(&dir, &oversized)?;
    assert_eq!(stats(&dir), full_scan);

    std::fs::remove_dir_all(&dir)
}
