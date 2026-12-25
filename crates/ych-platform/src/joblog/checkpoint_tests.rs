use std::io;
use std::path::{Path, PathBuf};

use ych_text::redact::{Cut, JSON_STATE_BYTES, MaskSpan, Policy, Redactor};

use super::*;

fn temp_dir(label: &str) -> io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("ych-joblog-ck-{}-{}-{}", label, std::process::id(), crate::now_ms()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn json_pattern(len: usize) -> Vec<u8> {
    let pat = b"{\"token\":[1,\n";
    pat.iter().copied().cycle().take(len).collect()
}

fn ref_state_at(log: &[u8], offset: u64) -> JsonScanState {
    let mut state = JsonScanState::new();
    state.feed(&log[..offset as usize]);
    state
}

fn jsck_records(data: &[u8]) -> Vec<JsonScanState> {
    data.as_chunks::<JSON_STATE_BYTES>()
        .0
        .iter()
        .map(|chunk| JsonScanState::decode(chunk).expect("checkpoint record must decode"))
        .collect()
}

fn write_idx_record(dir: &Path, name: &str, offset: u64, len: u32) -> io::Result<()> {
    let mut rec = [0u8; RECORD];
    rec[0..8].copy_from_slice(&offset.to_le_bytes());
    rec[8..12].copy_from_slice(&len.to_le_bytes());
    rec[12] = STDOUT;
    std::fs::write(dir.join(name), rec)
}

fn dir_sizes(dir: &Path) -> io::Result<Vec<(String, u64)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        out.push((entry.file_name().to_string_lossy().into_owned(), entry.metadata()?.len()));
    }
    out.sort();
    Ok(out)
}

fn copy_dir_files(from: &Path, to: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            std::fs::copy(entry.path(), to.join(entry.file_name()))?;
        }
    }
    Ok(())
}

fn dir_contents(dir: &Path) -> io::Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        out.push((entry.file_name().to_string_lossy().into_owned(), std::fs::read(entry.path())?));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn assert_mask_read_matches_scan(
    dir: &Path,
    full: &[u8],
    start: u64,
    len: u64,
    limit: u64,
    label: &str,
) -> io::Result<MaskContext> {
    let redactor = Redactor::new(&[], b"host-key");
    let full_spans = redactor.mask_spans_from(full, Policy::Full, Cut::default(), &JsonScanState::new());
    assert!(!full_spans.is_empty(), "{label}: test log must contain a maskable value");
    let meta = LogMeta::load(dir);
    let active_len = active_len_for(&meta, dir)?;
    let segs = segments_for_read(dir, &meta, active_len);
    let total = meta.active.start_offset + active_len;
    let end = start + len;
    let ctx = compute_mask_context(dir, &meta, &segs, total, start, end, limit)?;
    assert!(ctx.prefix.len() as u64 <= start, "{label}: prefix must stay in the log");
    let window_start = start - ctx.prefix.len() as u64;
    let mut window = ctx.prefix.clone();
    window.extend_from_slice(&full[start as usize..end as usize]);
    window.extend_from_slice(&ctx.suffix);
    let cut = Cut { start: ctx.prefix_cut, end: ctx.suffix_cut || ctx.ends_at_gap };
    let json = ctx.json.unwrap_or_else(JsonScanState::new);
    let spans = redactor.mask_spans_from(&window, Policy::Full, cut, &json);
    let ws = window_start as usize;
    let we = ws + window.len();
    let expected: Vec<MaskSpan> = full_spans
        .iter()
        .filter_map(|s| {
            let a = s.start.max(ws);
            let b = s.end.min(we);
            (a < b).then(|| MaskSpan {
                start: a - ws,
                end: b - ws,
                partial: s.partial || s.start < ws || (cut.start && a == ws) || (cut.end && b == we),
            })
        })
        .collect();
    assert!(!expected.is_empty(), "{label}: expected clipped whole-log spans");
    assert_eq!(spans, expected, "{label}: masked read must match whole-log scan clipped");
    Ok(ctx)
}

fn pin_head_with_checkpoint(
    dir: &Path,
    existing_head_len: u64,
    evicted: &Segment,
    need: u64,
    disabled: bool,
) -> io::Result<()> {
    pin_head_from_segment(dir, existing_head_len, evicted, need)?;
    let update = checkpoint::prepare_head_checkpoint(
        dir,
        existing_head_len,
        &seg_log_name(evicted.id),
        evicted.start_offset,
        evicted.byte_len,
        need,
        disabled,
    )?;
    checkpoint::publish_head_checkpoint(dir, update)
}

#[test]
fn checkpoints_match_full_feed_after_multiple_rotations() -> io::Result<()> {
    let dir = temp_dir("ckpt-rot-states")?;
    let limits = RotationLimits { head_bytes: 100 * 1024, segment_bytes: 40 * 1024 };
    let log = json_pattern(220 * 1024);
    let mut w = Writer::create_with_limits(&dir, limits)?;
    w.append(STDOUT, &log)?;
    drop(w);
    let meta = LogMeta::load(&dir);
    let prev = meta.prev.as_ref().expect("prev after rotations");
    let mut names = vec![seg_log_name(prev.id), seg_log_name(meta.active.id)];
    if meta.head_len > 0 {
        names.push(HEAD_FILE.to_owned());
    }
    let mut total_records = 0usize;
    for log_name in names {
        let path = dir.join(checkpoint::checkpoint_name(&log_name));
        let data = std::fs::read(&path).unwrap_or_else(|e| panic!("missing checkpoint {}: {e}", path.display()));
        let region_start = if log_name == HEAD_FILE {
            0
        } else if log_name == seg_log_name(meta.active.id) {
            meta.active.start_offset
        } else {
            prev.start_offset
        };
        let records = jsck_records(&data);
        assert!(!records.is_empty(), "checkpoint file for {log_name} missing records");
        let count = checkpoint::valid_prefix_len(&data, region_start, |_| true);
        assert_eq!(count, records.len(), "{log_name} must be a continuous valid prefix");
        for state in records {
            let offset = state.offset();
            assert_eq!(state, ref_state_at(&log, offset), "{log_name} state at {offset}");
            total_records += 1;
        }
    }
    assert!(total_records >= 5, "expected checkpoints across segments and head");
    std::fs::remove_dir_all(&dir)
}

#[test]
fn gap_json_none_until_actual_gap_then_matches_context_start() -> io::Result<()> {
    let dir = temp_dir("ckpt-gap-json")?;
    let limits = RotationLimits { head_bytes: 128 * 1024, segment_bytes: 32 * 1024 };
    let mut w = Writer::create_with_limits(&dir, limits)?;
    let mut log = Vec::new();
    for round in 0..9u8 {
        let chunk = vec![b'a' + round % 26; 32 * 1024];
        log.extend_from_slice(&chunk);
        w.append(STDOUT, &chunk)?;
        log.push(b'\n');
        w.append(STDOUT, b"\n")?;
        let meta = LogMeta::load(&dir);
        if round <= 4 {
            assert_eq!(meta.dropped(), 0, "round {round}: no actual gap yet");
            assert_eq!(meta.gap_json, None, "round {round}: gap_json must be None before a gap");
        } else {
            assert!(meta.dropped() > 0, "round {round}: actual gap expected");
            let hex = meta.gap_json.as_deref().expect("gap_json Some with actual gap");
            assert_eq!(hex.len(), 128, "gap_json must be 128 hex chars");
            assert!(hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')), "lowercase hex: {hex}");
            let start = meta.tail_start() - meta.gap_len;
            let state = checkpoint::decode_hex_state(hex).expect("gap_json decodes");
            assert_eq!(state.offset(), start);
            assert_eq!(state, ref_state_at(&log, start), "round {round} gap start {start}");
        }
    }
    drop(w);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn head_pin_is_repeatable_and_truncates_stale_records() -> io::Result<()> {
    let full = json_pattern(270_000);
    let dir = temp_dir("ckpt-pin-repeat")?;
    std::fs::write(dir.join(HEAD_FILE), &full[..70_000])?;
    write_idx_record(&dir, HEAD_IDX_FILE, 0, 70_000)?;
    let mut head_jsck = Vec::new();
    for off in [0u64, 65_536] {
        head_jsck.extend_from_slice(&ref_state_at(&full, off).encode());
    }
    head_jsck.extend_from_slice(b"stale-tail");
    std::fs::write(dir.join("head.jsck"), &head_jsck)?;

    let evicted = Segment { id: 5, start_offset: 70_000, byte_len: 200_000, ..Default::default() };
    std::fs::write(dir.join(seg_log_name(5)), &full[70_000..270_000])?;
    write_idx_record(&dir, &seg_idx_name(5), 70_000, 200_000)?;
    let mut ev_jsck = Vec::new();
    for off in [70_000u64, 131_072, 196_608] {
        ev_jsck.extend_from_slice(&ref_state_at(&full, off).encode());
    }
    std::fs::write(dir.join("seg-5.jsck"), ev_jsck)?;

    pin_head_with_checkpoint(&dir, 70_000, &evicted, 70_000, false)?;
    let first = std::fs::read(dir.join("head.jsck"))?;
    let records = jsck_records(&first);
    assert_eq!(records.iter().map(JsonScanState::offset).collect::<Vec<_>>(), vec![0, 65_536, 131_072]);
    for state in records {
        assert_eq!(state, ref_state_at(&full, state.offset()));
    }
    assert_eq!(std::fs::read(dir.join(HEAD_FILE))?, full[..140_000]);
    assert_eq!(first.len(), 3 * JSON_STATE_BYTES);

    pin_head_with_checkpoint(&dir, 70_000, &evicted, 70_000, false)?;
    assert_eq!(std::fs::read(dir.join("head.jsck"))?, first, "repeated pin must be byte-identical");
    std::fs::remove_dir_all(&dir)
}

#[test]
fn head_pin_stops_new_part_at_missing_evicted_record() -> io::Result<()> {
    let full = json_pattern(270_000);
    let dir = temp_dir("ckpt-pin-gap")?;
    let evicted = Segment { id: 7, start_offset: 0, byte_len: 270_000, ..Default::default() };
    std::fs::write(dir.join(seg_log_name(7)), &full)?;
    write_idx_record(&dir, &seg_idx_name(7), 0, 270_000)?;
    let mut ev_jsck = Vec::new();
    for off in [0u64, 131_072, 196_608] {
        ev_jsck.extend_from_slice(&ref_state_at(&full, off).encode());
    }
    std::fs::write(dir.join("seg-7.jsck"), ev_jsck)?;

    pin_head_with_checkpoint(&dir, 0, &evicted, 140_000, false)?;
    let first = std::fs::read(dir.join("head.jsck"))?;
    let records = jsck_records(&first);
    assert_eq!(records.iter().map(JsonScanState::offset).collect::<Vec<_>>(), vec![0]);
    pin_head_with_checkpoint(&dir, 0, &evicted, 140_000, false)?;
    assert_eq!(std::fs::read(dir.join("head.jsck"))?, first, "later pin must not append past the gap");

    let evicted2 = Segment { id: 8, start_offset: 140_000, byte_len: 130_000, ..Default::default() };
    std::fs::write(dir.join(seg_log_name(8)), &full[140_000..270_000])?;
    write_idx_record(&dir, &seg_idx_name(8), 140_000, 130_000)?;
    let mut ev2_jsck = Vec::new();
    for off in [140_000u64, 196_608, 262_144] {
        ev2_jsck.extend_from_slice(&ref_state_at(&full, off).encode());
    }
    std::fs::write(dir.join("seg-8.jsck"), ev2_jsck)?;
    pin_head_with_checkpoint(&dir, 140_000, &evicted2, 50_000, false)?;
    assert_eq!(std::fs::read(dir.join("head.jsck"))?, first, "growth must not fill missing old records");
    std::fs::remove_dir_all(&dir)
}

#[test]
fn head_checkpoints_cover_growth_and_read_positions() -> io::Result<()> {
    let dir = temp_dir("ckpt-head-grow")?;
    let limits = RotationLimits { head_bytes: 140 * 1024, segment_bytes: 32 * 1024 };
    let log = json_pattern(210_000);
    let mut w = Writer::create_with_limits(&dir, limits)?;
    w.append(STDOUT, &log)?;
    drop(w);
    let meta = LogMeta::load(&dir);
    assert!(meta.head_len >= 4 * 32 * 1024, "head must span multiple evictions: {}", meta.head_len);
    let data = std::fs::read(dir.join("head.jsck"))?;
    let records = jsck_records(&data);
    assert!(!records.is_empty());
    for state in &records {
        assert_eq!(state.offset() % checkpoint::GRID, 0, "head record must be on the 64 KiB grid");
        assert_eq!(state, &ref_state_at(&log, state.offset()));
    }
    let offsets: Vec<u64> = records.iter().map(JsonScanState::offset).collect();
    assert_eq!(offsets, vec![0, 65_536, 131_072]);

    let active_len = active_len_for(&meta, &dir)?;
    let segs = segments_for_read(&dir, &meta, active_len);
    let total = meta.active.start_offset + active_len;
    for x in [1u64, 32_768, 65_535, 65_536, 65_537, 100_000, 131_072, meta.head_len - 1] {
        let source = source_at(&meta, &segs, x).expect("region holding x");
        let state = json_state_at(&dir, &meta, source, x)?.expect("head checkpoint covers offset");
        assert_eq!(state, ref_state_at(&log, x), "state from head at {x}");
    }
    for prefix_start in [0u64, 32_768, 65_536, 100_000] {
        let start = prefix_start + 16_384;
        let ctx = compute_mask_context(&dir, &meta, &segs, total, start, start, 16_384)?;
        assert_eq!(ctx.prefix, &log[prefix_start as usize..start as usize]);
        let state = ctx.json.expect("context json from head");
        assert_eq!(state, ref_state_at(&log, prefix_start), "context state at {prefix_start}");
    }
    std::fs::remove_dir_all(&dir)
}

#[test]
fn evicted_checkpoint_is_deleted_and_grid_start_is_not_duplicated() -> io::Result<()> {
    let dir = temp_dir("ckpt-evict-delete")?;
    let limits = RotationLimits { head_bytes: 130 * 1024, segment_bytes: 64 * 1024 };
    let mut w = Writer::create_with_limits(&dir, limits)?;
    w.append(STDOUT, &[b'x'; 65_536])?;
    let out_jsck = std::fs::read(dir.join("out.jsck"))?;
    assert_eq!(jsck_records(&out_jsck).iter().map(JsonScanState::offset).collect::<Vec<_>>(), vec![0, 65_536]);
    w.append(STDOUT, b"\n")?;
    let meta = LogMeta::load(&dir);
    assert_eq!((meta.active.id, meta.active.start_offset), (1, 65_536));
    let seg1_jsck = std::fs::read(dir.join("seg-1.jsck"))?;
    assert_eq!(seg1_jsck.len(), JSON_STATE_BYTES);
    assert_eq!(jsck_records(&seg1_jsck)[0].offset(), 65_536);

    w.append(STDOUT, &[b'y'; 65_535])?;
    let seg1_jsck = std::fs::read(dir.join("seg-1.jsck"))?;
    assert_eq!(jsck_records(&seg1_jsck).iter().map(JsonScanState::offset).collect::<Vec<_>>(), vec![65_536, 131_072]);
    w.append(STDOUT, b"z")?;
    let meta = LogMeta::load(&dir);
    assert_eq!(meta.prev.as_ref().map(|s| s.id), Some(1));
    assert_eq!(meta.active.id, 2);
    assert!(!dir.join(OUT_FILE).exists() && !dir.join(IDX_FILE).exists() && !dir.join("out.jsck").exists());
    assert!(dir.join("seg-1.log").exists() && dir.join("seg-1.jsck").exists());
    let seg2_jsck = std::fs::read(dir.join("seg-2.jsck"))?;
    assert_eq!(seg2_jsck.len(), JSON_STATE_BYTES);
    assert_eq!(jsck_records(&seg2_jsck)[0].offset(), 131_072);
    drop(w);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn empty_log_reopen_keeps_one_initial_record() -> io::Result<()> {
    let dir = temp_dir("ckpt-empty")?;
    let expected = JsonScanState::new().encode();
    for _ in 0..4 {
        let w = Writer::create(&dir)?;
        drop(w);
        let data = std::fs::read(dir.join("out.jsck"))?;
        assert_eq!(data.len(), JSON_STATE_BYTES);
        assert_eq!(JsonScanState::decode(&data), Some(JsonScanState::new()));
    }
    std::fs::write(dir.join("out.jsck"), b"\x01\x02\x03")?;
    drop(Writer::create(&dir)?);
    assert_eq!(std::fs::read(dir.join("out.jsck"))?, expected);
    std::fs::write(dir.join("out.jsck"), [0u8; JSON_STATE_BYTES])?;
    drop(Writer::create(&dir)?);
    assert_eq!(std::fs::read(dir.join("out.jsck"))?, expected);
    let mut dup = expected.to_vec();
    dup.extend_from_slice(&expected);
    std::fs::write(dir.join("out.jsck"), dup)?;
    drop(Writer::create(&dir)?);
    assert_eq!(std::fs::read(dir.join("out.jsck"))?, expected);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn reading_beyond_64k_from_only_initial_checkpoint_falls_back() -> io::Result<()> {
    let dir = temp_dir("ckpt-far")?;
    let log = vec![b'a'; 1024 * 1024 + 500];
    let mut w = Writer::create(&dir)?;
    w.append(STDOUT, &log)?;
    drop(w);
    let jsck = dir.join("out.jsck");
    let original = std::fs::read(&jsck)?;
    std::fs::write(&jsck, &original[..JSON_STATE_BYTES])?;
    let since = log.len() as u64 - 100;
    let (page, ctx) = read_output_with_context(&dir, since, 50, MASK_CONTEXT_BYTES)?;
    assert_eq!(page.bytes.len(), 50);
    let ctx = ctx.expect("page context from a stable snapshot");
    assert!(ctx.json.is_none(), "must not replay more than 64 KiB from the initial checkpoint");
    std::fs::remove_dir_all(&dir)
}

#[test]
fn resume_mid_segment_matches_single_writer() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 4 * 1024 * 1024 };
    let log = json_pattern(200_000);
    let control = temp_dir("ckpt-resume-ctl")?;
    {
        let mut w = Writer::create_with_limits(&control, limits)?;
        w.append(STDOUT, &log)?;
    }
    let dir = temp_dir("ckpt-resume-split")?;
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &log[..70_000])?;
    }
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &log[70_000..])?;
    }
    assert_eq!(std::fs::read(dir.join("out.jsck"))?, std::fs::read(control.join("out.jsck"))?);
    assert_eq!(std::fs::read(dir.join(OUT_FILE))?, std::fs::read(control.join(OUT_FILE))?);
    std::fs::remove_dir_all(&control)?;
    std::fs::remove_dir_all(&dir)
}

#[test]
fn resume_restores_truncated_records() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 4 * 1024 * 1024 };
    let dir = temp_dir("ckpt-resume-trunc")?;
    let log = json_pattern(200_000);
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &log)?;
    }
    let jsck = dir.join("out.jsck");
    let original = std::fs::read(&jsck)?;
    assert_eq!(original.len(), 4 * JSON_STATE_BYTES);
    std::fs::write(&jsck, &original[..original.len() - 2 * JSON_STATE_BYTES])?;
    drop(Writer::create_with_limits(&dir, limits)?);
    assert_eq!(std::fs::read(&jsck)?, original);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn old_log_without_active_checkpoint_stays_disabled() -> io::Result<()> {
    let dir = temp_dir("ckpt-old-log")?;
    let limits = RotationLimits { head_bytes: 128 * 1024, segment_bytes: 64 * 1024 };
    let mut w = Writer::create_with_limits(&dir, limits)?;
    w.append(STDOUT, &[b'a'; 65_536])?;
    w.append(STDOUT, b"b")?;
    drop(w);
    let meta = LogMeta::load(&dir);
    assert_eq!((meta.active.id, meta.active.start_offset), (1, 65_536));
    std::fs::write(dir.join(seg_log_name(1)), b"")?;
    std::fs::write(dir.join(seg_idx_name(1)), b"")?;
    let _ = std::fs::remove_file(dir.join("seg-1.jsck"));

    let mut w = Writer::create_with_limits(&dir, limits)?;
    w.append(STDOUT, &[b'c'; 100])?;
    assert!(!dir.join("seg-1.jsck").exists(), "disabled writer must not write active checkpoints");
    w.append(STDOUT, &[b'd'; 65_536 - 100])?;
    w.append(STDOUT, b"e")?;
    let meta = LogMeta::load(&dir);
    assert_eq!((meta.active.id, meta.active.start_offset), (2, 131_072));
    assert_eq!(meta.gap_json, None);
    assert!(!dir.join("seg-2.jsck").exists() && !dir.join("seg-1.jsck").exists());
    assert!(!dir.join("head.jsck").exists());

    // Keep rotating until the pinned head is full and an actual gap exists.
    w.append(STDOUT, &[b'f'; 65_535])?;
    w.append(STDOUT, b"g")?;
    w.append(STDOUT, &[b'h'; 65_535])?;
    w.append(STDOUT, b"i")?;
    let meta3 = LogMeta::load(&dir);
    assert!(meta3.dropped() > 0, "disabled test must reach an actual gap");
    assert_eq!(meta3.gap_json, None);
    assert!(
        std::fs::read_dir(&dir)?.filter_map(|e| e.ok()).all(|e| !e.file_name().to_string_lossy().ends_with(".jsck"))
    );
    assert!(!read_output(&dir, 0, 1024)?.bytes.is_empty());
    drop(w);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn resume_repairs_damaged_checkpoints() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 4 * 1024 * 1024 };
    let base = json_pattern(200_000);
    let extra = json_pattern(50_000);
    let full: Vec<u8> = [base.as_slice(), extra.as_slice()].concat();
    let control = temp_dir("ckpt-repair-ctl")?;
    {
        let mut w = Writer::create_with_limits(&control, limits)?;
        w.append(STDOUT, &full)?;
    }
    let expected_jsck = std::fs::read(control.join("out.jsck"))?;
    let expected_log = std::fs::read(control.join(OUT_FILE))?;
    for case in ["last_digest", "middle_corrupt", "middle_deleted", "forward_record", "trailing_partial"] {
        let dir = temp_dir(&format!("ckpt-repair-{case}"))?;
        {
            let mut w = Writer::create_with_limits(&dir, limits)?;
            w.append(STDOUT, &base)?;
        }
        let mut data = std::fs::read(dir.join("out.jsck"))?;
        assert_eq!(data.len(), 4 * JSON_STATE_BYTES);
        match case {
            "last_digest" => {
                let last = data.len() - 1;
                data[last] ^= 0xff;
            }
            "middle_corrupt" => data[2 * JSON_STATE_BYTES - 1] ^= 0xff,
            "middle_deleted" => {
                data.drain(JSON_STATE_BYTES..2 * JSON_STATE_BYTES);
            }
            "forward_record" => {
                let mut future = ref_state_at(&base, 200_000);
                future.feed(&[b'z'; 62_144]);
                assert_eq!(future.offset(), 262_144);
                data.extend_from_slice(&future.encode());
            }
            "trailing_partial" => data.extend_from_slice(&[0xaa, 0xbb, 0x01, 0x02, 0x03]),
            _ => unreachable!(),
        }
        std::fs::write(dir.join("out.jsck"), &data)?;
        {
            let mut w = Writer::create_with_limits(&dir, limits)?;
            w.append(STDOUT, &extra)?;
        }
        assert_eq!(std::fs::read(dir.join("out.jsck"))?, expected_jsck, "{case}");
        assert_eq!(std::fs::read(dir.join(OUT_FILE))?, expected_log, "{case}");
        std::fs::remove_dir_all(&dir)?;
    }
    std::fs::remove_dir_all(&control)
}

fn active_start_case(label: &str, delete_record: bool) -> io::Result<()> {
    let dir = temp_dir(label)?;
    let limits = RotationLimits { head_bytes: 100 * 1024, segment_bytes: 32 * 1024 };
    let log = json_pattern(131_072);
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &log)?;
    }
    let meta = LogMeta::load(&dir);
    assert_eq!(meta.prev.as_ref().map(|s| s.id), Some(2));
    assert_eq!((meta.active.id, meta.head_len), (3, 65_536));
    assert!(meta.head_len < limits.head_bytes, "head must not be full in this layout");
    let head_before = std::fs::read(dir.join("head.jsck"))?;
    let prev_before = std::fs::read(dir.join("seg-2.jsck"))?;
    let active_jsck = dir.join("seg-3.jsck");
    assert!(active_jsck.exists());
    if delete_record {
        std::fs::remove_file(&active_jsck)?;
    } else {
        let mut data = std::fs::read(&active_jsck)?;
        let last = JSON_STATE_BYTES - 1;
        data[last] ^= 0xff;
        std::fs::write(&active_jsck, data)?;
    }
    let mut w = Writer::create_with_limits(&dir, limits)?;
    assert!(!active_jsck.exists(), "active checkpoint must be deleted when disabled");
    assert_eq!(std::fs::read(dir.join("seg-2.jsck"))?, prev_before);
    assert_eq!(std::fs::read(dir.join("head.jsck"))?, head_before);

    let meta = LogMeta::load(&dir);
    let active_len = active_len_for(&meta, &dir)?;
    let segs = segments_for_read(&dir, &meta, active_len);
    let total = meta.active.start_offset + active_len;
    let ctx = compute_mask_context(&dir, &meta, &segs, total, 81_920, 82_000, 16_384)?;
    assert_eq!(ctx.json, Some(ref_state_at(&log, 65_536)), "existing prev checkpoint still used");

    w.append(STDOUT, b"x")?;
    let meta2 = LogMeta::load(&dir);
    assert_eq!(meta2.prev.as_ref().map(|s| s.id), Some(3));
    assert_eq!(meta2.active.id, 4);
    assert_eq!(meta2.gap_json, None);
    assert!(meta2.head_len > 65_536 && meta2.head_len < limits.head_bytes);
    assert_eq!(std::fs::read(dir.join("head.jsck"))?, head_before, "head.jsck keeps only the old part");
    assert!(!dir.join("seg-4.jsck").exists(), "no new segment checkpoint when disabled");
    assert!(!dir.join("seg-2.jsck").exists() && !dir.join("seg-2.log").exists());
    assert!(!dir.join("seg-3.jsck").exists());

    let (page, ctx) = read_output_with_context(&dir, 100_000, 1024, MASK_CONTEXT_BYTES)?;
    assert!(!page.bytes.is_empty());
    let ctx = ctx.expect("reading still works with old checkpoints or fallback");
    assert!(ctx.json.is_some());
    drop(w);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn missing_active_start_checkpoint_disables_new_checkpoints() -> io::Result<()> {
    active_start_case("ckpt-missing-start-deleted", true)?;
    active_start_case("ckpt-missing-start-corrupt", false)
}

fn retry_log() -> Vec<u8> {
    const TOTAL: usize = 122_880;
    const FIELD_AT: usize = 20_480;
    const CLOSE_AT: usize = 115_000;
    let mut log = vec![b'a'; FIELD_AT];
    log.extend_from_slice(b"{\"token\":[\n");
    while log.len() + 3 <= CLOSE_AT {
        log.extend_from_slice(b"1,\n");
    }
    log.extend_from_slice(b"1]}\n");
    log.resize(TOTAL, b'b');
    log
}

#[test]
fn rotation_retry_first_gap_matches_normal_rotation_and_reading() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 60 * 1024, segment_bytes: 40 * 1024 };
    let prefix = retry_log();
    assert_eq!(prefix.len(), 122_880);
    let mut full = prefix.clone();
    full.push(b'\n');
    let seed = temp_dir("ckpt-retry-seed")?;
    {
        let mut w = Writer::create_with_limits(&seed, limits)?;
        w.append(STDOUT, &prefix)?;
    }
    let control = temp_dir("ckpt-retry-ctl")?;
    let retry = temp_dir("ckpt-retry-fail")?;
    copy_dir_files(&seed, &control)?;
    copy_dir_files(&seed, &retry)?;
    {
        let mut w = Writer::create_with_limits(&control, limits)?;
        w.append(STDOUT, b"\n")?;
    }
    {
        let mut w = Writer::create_with_limits(&retry, limits)?;
        super::fail_next_rotate_before_meta();
        assert!(w.append(STDOUT, b"\n").is_err(), "injected failure must stop before log.json");
    }
    assert!(retry.join("seg-3.jsck").exists(), "failed rotation wrote the new segment checkpoint");
    {
        let mut w = Writer::create_with_limits(&retry, limits)?;
        w.append(STDOUT, b"\n")?;
    }
    let cm = LogMeta::load(&control);
    let rm = LogMeta::load(&retry);
    assert_eq!(rm, cm, "retry metadata must equal a normal rotation");
    assert_eq!(cm.gap_len, 65_536);
    assert_eq!(cm.dropped(), 20_480);
    let gap_file = gap_log_name(cm.gap_seq);
    let cg = std::fs::read(control.join(&gap_file))?;
    let rg = std::fs::read(retry.join(&gap_file))?;
    assert_eq!(cg, rg, "gap file bytes must be identical after retry");
    assert_eq!(rg, full[16_384..81_920], "gap bytes must match bounded old head plus evicted tail");
    let g = cm.tail_start() - cm.gap_len;
    assert_eq!(g, 16_384);
    let gap_state =
        checkpoint::decode_hex_state(cm.gap_json.as_deref().expect("gap_json Some")).expect("gap_json decodes");
    assert_eq!(gap_state.offset(), g);
    assert_eq!(gap_state, ref_state_at(&full, g));
    assert_eq!(cm.gap_json, rm.gap_json);

    let new_jsck = std::fs::read(retry.join("seg-3.jsck"))?;
    assert_eq!(new_jsck.len(), JSON_STATE_BYTES, "new segment has one start record");
    let start_state = JsonScanState::decode(&new_jsck).expect("start record decodes");
    assert_eq!(start_state.offset(), rm.active.start_offset);
    assert_eq!(start_state, ref_state_at(&full, rm.active.start_offset));
    assert_eq!(rm.active.start_offset, 122_880);
    assert_eq!(std::fs::read(retry.join("head.idx"))?, std::fs::read(control.join("head.idx"))?);
    assert_eq!(std::fs::read(retry.join(HEAD_FILE))?, std::fs::read(control.join(HEAD_FILE))?);

    let redactor = Redactor::new(&[], b"host-key");
    let full_spans = redactor.mask_spans_from(&full, Policy::Full, Cut::default(), &JsonScanState::new());
    assert!(!full_spans.is_empty());
    for (label, dir) in [("control", &control), ("retry", &retry)] {
        let (page, ctx) = read_output_with_context(dir, 88 * 1024, 1024, MASK_CONTEXT_BYTES)?;
        assert_eq!(page.cursor, 88 * 1024);
        let ctx = ctx.expect("stable context");
        let window_start = page.cursor - ctx.prefix.len() as u64;
        assert_eq!(window_start, 24 * 1024);
        assert_eq!(ctx.prefix, full[24 * 1024..88 * 1024]);
        let json = ctx.json.expect("checkpoint state at P start");
        assert_eq!(json.offset(), 24 * 1024);
        assert_eq!(json, ref_state_at(&full, 24 * 1024), "{label}: state at P start");
        let mut window = ctx.prefix.clone();
        window.extend_from_slice(&page.bytes);
        window.extend_from_slice(&ctx.suffix);
        let cut = Cut { start: ctx.prefix_cut, end: ctx.suffix_cut || ctx.ends_at_gap };
        let spans = redactor.mask_spans_from(&window, Policy::Full, cut, &json);
        let ws = window_start as usize;
        let we = ws + window.len();
        let expected: Vec<MaskSpan> = full_spans
            .iter()
            .filter_map(|s| {
                let a = s.start.max(ws);
                let b = s.end.min(we);
                (a < b).then(|| MaskSpan {
                    start: a - ws,
                    end: b - ws,
                    partial: s.partial || s.start < ws || (cut.start && a == ws) || (cut.end && b == we),
                })
            })
            .collect();
        assert!(!expected.is_empty(), "{label}: expected clipped whole-log spans");
        assert_eq!(spans, expected, "{label}: spans must equal whole-log scan clipped");
        let fresh = redactor.mask_spans(&window, Policy::Full, cut);
        assert_ne!(fresh, spans, "{label}: test must depend on the checkpoint state");
    }
    std::fs::remove_dir_all(&seed)?;
    std::fs::remove_dir_all(&control)?;
    std::fs::remove_dir_all(&retry)
}

#[test]
fn commit_boundary_retry_reuses_evicted_checkpoint_for_head_and_gap() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 160 * 1024, segment_bytes: 96 * 1024 };
    let log = json_pattern(288 * 1024);
    let seed = temp_dir("ckpt-commit-seed")?;
    {
        let mut w = Writer::create_with_limits(&seed, limits)?;
        w.append(STDOUT, &log)?;
    }
    let seed_meta = LogMeta::load(&seed);
    assert_eq!(seed_meta.prev.as_ref().map(|s| s.id), Some(1));
    assert_eq!((seed_meta.active.id, seed_meta.active.start_offset), (2, 192 * 1024));
    assert_eq!(seed_meta.head_len, 96 * 1024);
    assert!(seed.join("seg-1.jsck").exists(), "setup must have an evicted checkpoint");

    let control = temp_dir("ckpt-commit-ctl")?;
    let retry = temp_dir("ckpt-commit-fail")?;
    copy_dir_files(&seed, &control)?;
    copy_dir_files(&seed, &retry)?;
    let mut full = log.clone();
    full.push(b'\n');
    {
        let mut w = Writer::create_with_limits(&control, limits)?;
        w.append(STDOUT, b"\n")?;
    }
    {
        let mut w = Writer::create_with_limits(&retry, limits)?;
        fail_next_rotate_before_meta();
        assert!(w.append(STDOUT, b"\n").is_err(), "injected failure must stop before log.json");
    }
    assert_eq!(LogMeta::load(&retry), seed_meta, "failed rotation must not publish metadata");
    let evicted_checkpoint_survived = retry.join("seg-1.jsck").exists();
    let evicted_log_survived = retry.join("seg-1.log").exists();
    {
        let mut w = Writer::create_with_limits(&retry, limits)?;
        w.append(STDOUT, b"\n")?;
    }
    let cm = LogMeta::load(&control);
    let rm = LogMeta::load(&retry);
    let head_records = jsck_records(&std::fs::read(retry.join("head.jsck"))?);
    let head_offsets: Vec<u64> = head_records.iter().map(JsonScanState::offset).collect();
    assert_eq!(
        rm.gap_json, cm.gap_json,
        "retry gap_json must equal a normal rotation (head.jsck offsets: {head_offsets:?})"
    );
    assert!(rm.gap_json.is_some(), "normal rotation must have gap_json");
    assert_eq!(head_offsets, vec![0, 65_536, 131_072], "head.jsck must include the pinned 128 KiB record");
    assert_eq!(rm.active.id, 3);
    assert_eq!(rm.head_len, 160 * 1024);
    assert_eq!(rm.prev.as_ref().map(|s| (s.id, s.start_offset)), Some((2, 192 * 1024)));
    assert!(rm.dropped() > 0, "third rotation must create an actual gap");
    let gap_start = rm.tail_start() - rm.gap_len;
    assert_eq!(gap_start, 128 * 1024);
    let gap_state =
        checkpoint::decode_hex_state(rm.gap_json.as_deref().expect("gap_json Some")).expect("gap_json decodes");
    assert_eq!(gap_state.offset(), gap_start);
    assert_eq!(gap_state, ref_state_at(&full, gap_start));
    let gap_name = gap_log_name(rm.gap_seq);
    for name in [HEAD_FILE, HEAD_IDX_FILE, "head.jsck", gap_name.as_str()] {
        assert_eq!(
            std::fs::read(retry.join(name))?,
            std::fs::read(control.join(name))?,
            "{name} must be byte-identical after retry"
        );
    }
    for dir in [&control, &retry] {
        assert!(!dir.join("seg-1.log").exists());
        assert!(!dir.join("seg-1.idx").exists());
        assert!(!dir.join("seg-1.jsck").exists());
    }
    assert!(evicted_checkpoint_survived, "evicted checkpoint must survive a failed commit");
    assert!(evicted_log_survived, "evicted log must survive a failed commit");
    assert_eq!(rm, cm, "retry metadata must equal a normal rotation");
    std::fs::remove_dir_all(&seed)?;
    std::fs::remove_dir_all(&control)?;
    std::fs::remove_dir_all(&retry)
}

fn failed_pin_keeps_old_head_snapshot(label: &str, corrupt_index: usize) -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 200 * 1024, segment_bytes: 96 * 1024 };
    let log = json_pattern(384 * 1024);
    let dir = temp_dir(label)?;
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &log)?;
    }
    let meta = LogMeta::load(&dir);
    assert_eq!(meta.prev.as_ref().map(|s| (s.id, s.start_offset)), Some((2, 192 * 1024)));
    assert_eq!((meta.active.id, meta.head_len), (3, 192 * 1024));
    let head_jsck = dir.join("head.jsck");
    let mut data = std::fs::read(&head_jsck)?;
    let offsets: Vec<u64> = jsck_records(&data).iter().map(JsonScanState::offset).collect();
    assert_eq!(offsets, vec![0, 65_536, 131_072]);
    data[(corrupt_index + 1) * JSON_STATE_BYTES - 1] ^= 0xff;
    assert_eq!(checkpoint::valid_prefix_len(&data, 0, |_| true), corrupt_index);
    std::fs::write(&head_jsck, &data)?;

    // Reading from 192 KiB starts P at 128 KiB: the later record is still usable by the reader.
    let expected = ref_state_at(&log, 128 * 1024);
    let (_, ctx) = read_output_with_context(&dir, 192 * 1024, 1024, MASK_CONTEXT_BYTES)?;
    assert_eq!(ctx.expect("before failed pin").json, Some(expected), "{label}: old snapshot before pin");

    let mut w = Writer::create_with_limits(&dir, limits)?;
    fail_next_rotate_before_meta();
    assert!(w.append(STDOUT, b"x").is_err(), "{label}: injected failure must stop before log.json");
    assert_eq!(LogMeta::load(&dir), meta, "{label}: failed pin must not publish metadata");
    assert_eq!(std::fs::read(&head_jsck)?, data, "{label}: head.jsck must stay unchanged before commit");
    let (_, ctx) = read_output_with_context(&dir, 192 * 1024, 1024, MASK_CONTEXT_BYTES)?;
    assert_eq!(ctx.expect("after failed pin").json, Some(expected), "{label}: failed pin must keep old snapshot state");
    drop(w);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn failed_head_pin_commit_keeps_old_snapshot_readable() -> io::Result<()> {
    // corrupt_index 1 hits replacement with a shorter valid prefix; 0 hits the empty-prefix delete branch.
    failed_pin_keeps_old_head_snapshot("ckpt-pin-fail-mid", 1)?;
    failed_pin_keeps_old_head_snapshot("ckpt-pin-fail-first", 0)
}

#[test]
fn reading_falls_back_without_usable_checkpoint() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 4 * 1024 * 1024 };
    let log = json_pattern(200_000);
    let make = |label: &str| -> io::Result<PathBuf> {
        let dir = temp_dir(label)?;
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &log)?;
        Ok(dir)
    };
    let context = |dir: &Path, since: u64| -> io::Result<MaskContext> {
        let (_, ctx) = read_output_with_context(dir, since, 16, 65_536)?;
        Ok(ctx.expect("page context"))
    };

    let dir = make("ckpt-fb-missing")?;
    std::fs::remove_file(dir.join("out.jsck"))?;
    assert!(context(&dir, 131_072)?.json.is_none());
    std::fs::remove_dir_all(&dir)?;

    let dir = make("ckpt-fb-corrupt")?;
    let mut data = std::fs::read(dir.join("out.jsck"))?;
    data[2 * JSON_STATE_BYTES - 1] ^= 0xff;
    std::fs::write(dir.join("out.jsck"), &data)?;
    let ctx = context(&dir, 100_000 + 65_536)?;
    assert_eq!(ctx.prefix.len(), 65_536);
    assert!(ctx.json.is_none());
    std::fs::remove_dir_all(&dir)?;

    let dir = make("ckpt-fb-partial")?;
    let data = std::fs::read(dir.join("out.jsck"))?;
    std::fs::write(dir.join("out.jsck"), &data[JSON_STATE_BYTES..JSON_STATE_BYTES + 30])?;
    assert!(context(&dir, 100_000 + 65_536)?.json.is_none());
    std::fs::remove_dir_all(&dir)?;

    let dir = make("ckpt-fb-far")?;
    let data = std::fs::read(dir.join("out.jsck"))?;
    std::fs::write(dir.join("out.jsck"), &data[..JSON_STATE_BYTES])?;
    assert!(context(&dir, 100_000 + 65_536)?.json.is_none());
    std::fs::remove_dir_all(&dir)
}

#[test]
fn reading_uses_previous_record_when_nearest_corrupt_or_partial() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 4 * 1024 * 1024 };
    let log = json_pattern(200_000);
    let expected = ref_state_at(&log, 65_536);
    for (label, partial) in [("ckpt-prev-corrupt", false), ("ckpt-prev-partial", true)] {
        let dir = temp_dir(label)?;
        {
            let mut w = Writer::create_with_limits(&dir, limits)?;
            w.append(STDOUT, &log)?;
        }
        let data = std::fs::read(dir.join("out.jsck"))?;
        if partial {
            std::fs::write(dir.join("out.jsck"), &data[..JSON_STATE_BYTES + 30])?;
        } else {
            let mut data = data;
            data[2 * JSON_STATE_BYTES - 1] ^= 0xff;
            std::fs::write(dir.join("out.jsck"), &data)?;
        }
        let (_, ctx) = read_output_with_context(&dir, 131_072, 16, 65_536)?;
        let ctx = ctx.expect("context");
        assert_eq!(ctx.prefix.len(), 65_536);
        assert_eq!(ctx.json, Some(expected), "{label}: previous record must still cover x");
        std::fs::remove_dir_all(&dir)?;
    }
    Ok(())
}

#[test]
fn append_failure_stops_writer_and_leaves_consistent_checkpoints() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 128 * 1024, segment_bytes: 256 * 1024 };
    for (label, arm) in [("log-partial", fail_next_log_partial as fn()), ("idx-write", fail_next_idx_write as fn())] {
        let dir = temp_dir(&format!("ckpt-stop-{label}"))?;
        let mut w = Writer::create_with_limits(&dir, limits)?;
        let head = json_pattern(65_536);
        w.append(STDOUT, &head)?;
        arm();
        assert!(w.append(STDOUT, &json_pattern(10_000)).is_err(), "{label}: fault must fail append");
        let log_len = std::fs::metadata(dir.join(OUT_FILE))?.len();
        let expected_log_len = if label == "log-partial" { 65_536 + 5_000 } else { 65_536 + 10_000 };
        assert_eq!(log_len, expected_log_len, "{label}: partial log write");
        assert_eq!(std::fs::metadata(dir.join(IDX_FILE))?.len(), RECORD as u64, "{label}: index unchanged");
        let jsck = std::fs::read(dir.join("out.jsck"))?;
        let records = jsck_records(&jsck);
        assert_eq!(records.iter().map(JsonScanState::offset).collect::<Vec<_>>(), vec![0, 65_536]);
        for state in &records {
            assert_eq!(state, &ref_state_at(&head, state.offset()), "{label}: checkpoint state");
        }

        let before = dir_sizes(&dir)?;
        let contents_before = dir_contents(&dir)?;
        for data in [&b"more"[..], &vec![b'z'; 100_000][..], &vec![b'q'; 300_000][..]] {
            assert!(w.append(STDOUT, data).is_err(), "{label}: stopped writer must keep failing");
        }
        assert_eq!(dir_sizes(&dir)?, before, "{label}: no file changes after stop");
        assert_eq!(dir_contents(&dir)?, contents_before, "{label}: file contents unchanged after stop");
        drop(w);
        std::fs::remove_dir_all(&dir)?;
    }
    Ok(())
}

fn filler_and_json_log() -> Vec<u8> {
    let mut log = vec![b'a'; 140_000];
    log.extend_from_slice(b"{\"token\":[\n");
    while log.len() < 200_000 {
        log.extend_from_slice(b"1,\n");
    }
    log.extend_from_slice(b"1]}\n");
    log.resize(log.len() + 5_000, b'b');
    log
}

#[test]
fn checkpoint_write_failure_disables_checkpoints_and_keeps_reads_consistent() -> io::Result<()> {
    let dir = temp_dir("ckpt-write-fail")?;
    let log = filler_and_json_log();
    let limits = RotationLimits { head_bytes: 100_000, segment_bytes: 64 * 1024 };
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        fail_next_checkpoint_write();
        w.append(STDOUT, &log)?;
    }
    assert!(!dir.join("out.jsck").exists(), "active segment checkpoint must be deleted");
    let meta = LogMeta::load(&dir);
    assert!(meta.dropped() > 0, "test must rotate past the pinned head");
    assert_eq!(meta.gap_json, None);
    assert!(!dir.join("head.jsck").exists());
    assert!(
        std::fs::read_dir(&dir)?.filter_map(|e| e.ok()).all(|e| !e.file_name().to_string_lossy().ends_with(".jsck")),
        "a failed checkpoint write must not leave any .jsck"
    );
    assert_eq!(stats(&dir).total, log.len() as u64);

    let redactor = Redactor::new(&[], b"host-key");
    let full_spans = redactor.mask_spans_from(&log, Policy::Full, Cut::default(), &JsonScanState::new());
    assert!(!full_spans.is_empty());
    let since = 150_000u64;
    let (page, ctx) = read_output_with_context(&dir, since, log.len() as u64 - since, MASK_CONTEXT_BYTES)?;
    let ctx = ctx.expect("stable context");
    assert!(ctx.json.is_none(), "disabled checkpoints fall back to rescanning from P");
    assert_eq!(ctx.prefix.len(), 65_536);
    let window_start = page.cursor - ctx.prefix.len() as u64;
    assert_eq!(window_start, 84_464);
    let mut window = ctx.prefix.clone();
    window.extend_from_slice(&page.bytes);
    window.extend_from_slice(&ctx.suffix);
    let cut = Cut { start: ctx.prefix_cut, end: ctx.suffix_cut || ctx.ends_at_gap };
    let json = ctx.json.unwrap_or_else(JsonScanState::new);
    let spans = redactor.mask_spans_from(&window, Policy::Full, cut, &json);
    let ws = window_start as usize;
    let we = ws + window.len();
    let expected: Vec<MaskSpan> = full_spans
        .iter()
        .filter_map(|s| {
            let a = s.start.max(ws);
            let b = s.end.min(we);
            (a < b).then(|| MaskSpan {
                start: a - ws,
                end: b - ws,
                partial: s.partial || s.start < ws || (cut.start && a == ws) || (cut.end && b == we),
            })
        })
        .collect();
    assert!(!expected.is_empty());
    assert_eq!(spans, expected, "fallback scan must match whole-log scan clipped");
    std::fs::remove_dir_all(&dir)
}

#[test]
fn truncated_evicted_segment_skips_gap_json_and_keeps_head_snapshot() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 60 * 1024, segment_bytes: 40 * 1024 };
    let mut full = retry_log();
    full.push(b'\n');
    let dir = temp_dir("ckpt-short-evicted")?;
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &full[..122_880])?;
    }
    let meta = LogMeta::load(&dir);
    let evicted = meta.prev.clone().expect("prev segment");
    assert_eq!(evicted.id, 1);
    assert!(dir.join("head.jsck").exists(), "setup must have a head checkpoint");
    let head_before = std::fs::read(dir.join(HEAD_FILE))?;
    let idx_before = std::fs::read(dir.join(HEAD_IDX_FILE))?;
    let jsck_before = std::fs::read(dir.join("head.jsck"))?;

    let evicted_log = dir.join(seg_log_name(evicted.id));
    std::fs::OpenOptions::new().write(true).open(&evicted_log)?.set_len(1_000)?;
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, b"\n")?;
    }
    let meta = LogMeta::load(&dir);
    assert!(meta.dropped() > 0, "rotation must still create an actual gap");
    assert_eq!(meta.gap_json, None, "short evicted source must not produce gap_json");
    assert_eq!(meta.head_len, evicted.start_offset, "short source must skip pin");
    assert_eq!(std::fs::read(dir.join(HEAD_FILE))?, head_before, "old head.log must stay unchanged");
    assert_eq!(std::fs::read(dir.join(HEAD_IDX_FILE))?, idx_before, "old head.idx must stay unchanged");
    assert_eq!(std::fs::read(dir.join("head.jsck"))?, jsck_before, "old head.jsck must stay unchanged");
    let (page, ctx) = read_output_with_context(&dir, 90_000, 1024, MASK_CONTEXT_BYTES)?;
    assert!(!page.bytes.is_empty());
    let ctx = ctx.expect("reading must not fail after a short source rotation");
    assert!(ctx.json.is_none(), "missing checkpoints fall back to rescanning");
    std::fs::remove_dir_all(&dir)
}

#[test]
fn overlapping_gap_and_head_use_region_of_prefix_start() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 60 * 1024, segment_bytes: 40 * 1024 };
    let mut full = retry_log();
    full.push(b'\n');
    let dir = temp_dir("ckpt-overlap-region")?;
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &full)?;
    }
    let meta = LogMeta::load(&dir);
    let gap_start = meta.tail_start() - meta.gap_len;
    assert_eq!((meta.dropped(), meta.gap_len, gap_start, meta.head_len), (20_480, 65_536, 16_384, 61_440));
    assert!(meta.dropped() < meta.gap_len, "gap context must overlap head");
    let x = 20_000u64;
    assert!(x >= gap_start && x < meta.head_len);
    let active_len = active_len_for(&meta, &dir)?;
    let segs = segments_for_read(&dir, &meta, active_len);
    let total = meta.active.start_offset + active_len;
    let expected = ref_state_at(&full, x);

    // P starts in head: start < oldest, prefix is read from the head segment.
    let mut head_meta = meta.clone();
    head_meta.gap_json = Some("ff".repeat(128));
    let head_ctx = compute_mask_context(&dir, &head_meta, &segs, total, x + 1_000, x + 1_000, 1_000)?;
    assert_eq!(head_ctx.prefix, full[x as usize..(x + 1_000) as usize]);
    assert_eq!(head_ctx.json, Some(expected), "head path must use head.jsck");

    // P starts in the gap context: start >= oldest, prefix is read from the gap file.
    let oldest = meta.tail_start();
    std::fs::remove_file(dir.join("head.jsck"))?;
    let gap_ctx = compute_mask_context(&dir, &meta, &segs, total, oldest, oldest, oldest - x)?;
    let take = (oldest - x) as usize;
    assert_eq!(gap_ctx.prefix, full[x as usize..x as usize + take]);
    assert_eq!(gap_ctx.json, Some(expected), "gap path must use gap_json");
    std::fs::remove_dir_all(&dir)
}

#[test]
fn bounded_view_tail_uses_checkpoint_beyond_64k_from_field() -> io::Result<()> {
    let dir = temp_dir("ckpt-view-edge")?;
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 4 * 1024 * 1024 };
    let log = json_pattern(200_000);
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &log)?;
    }
    let edge = 16 * 1024;
    let regions = read_view_bounded_with_edge(&dir, edge)?;
    let tail = regions.tail.expect("small edge leaves a gap between head and tail");
    assert_eq!(tail.start, log.len() as u64 - edge);
    let ctx = tail.context.expect("tail context");
    assert_eq!(ctx.prefix.len(), 65_536);
    let prefix_start = log.len() as u64 - edge - 65_536;
    assert!(prefix_start - 20_480 > 65_536, "field name must lie beyond 64 KiB from P");
    let state = ctx.json.expect("tail view must carry checkpoint state");
    assert_eq!(state.offset(), prefix_start);
    assert_eq!(state, ref_state_at(&log, prefix_start));
    std::fs::remove_dir_all(&dir)
}

#[test]
fn head_pin_does_not_append_when_old_prefix_incomplete_after_growth() -> io::Result<()> {
    let full = json_pattern(400_000);
    let dir = temp_dir("ckpt-pin-old-incomplete")?;
    std::fs::write(dir.join(HEAD_FILE), &full[..140_000])?;
    write_idx_record(&dir, HEAD_IDX_FILE, 0, 140_000)?;
    let mut head_jsck = Vec::new();
    for off in [0u64, 65_536] {
        head_jsck.extend_from_slice(&ref_state_at(&full, off).encode());
    }
    std::fs::write(dir.join("head.jsck"), &head_jsck)?;

    let evicted = Segment { id: 6, start_offset: 140_000, byte_len: 80_000, ..Default::default() };
    std::fs::write(dir.join(seg_log_name(6)), &full[140_000..220_000])?;
    write_idx_record(&dir, &seg_idx_name(6), 140_000, 80_000)?;
    let mut ev_jsck = Vec::new();
    for off in [140_000u64, 196_608] {
        ev_jsck.extend_from_slice(&ref_state_at(&full, off).encode());
    }
    std::fs::write(dir.join("seg-6.jsck"), ev_jsck)?;
    pin_head_with_checkpoint(&dir, 140_000, &evicted, 80_000, false)?;
    let after_first = std::fs::read(dir.join("head.jsck"))?;
    assert_eq!(jsck_records(&after_first).iter().map(JsonScanState::offset).collect::<Vec<_>>(), vec![0, 65_536]);

    let evicted2 = Segment { id: 9, start_offset: 220_000, byte_len: 80_000, ..Default::default() };
    std::fs::write(dir.join(seg_log_name(9)), &full[220_000..300_000])?;
    write_idx_record(&dir, &seg_idx_name(9), 220_000, 80_000)?;
    let mut ev2_jsck = Vec::new();
    for off in [220_000u64, 262_144] {
        ev2_jsck.extend_from_slice(&ref_state_at(&full, off).encode());
    }
    std::fs::write(dir.join("seg-9.jsck"), ev2_jsck)?;
    pin_head_with_checkpoint(&dir, 220_000, &evicted2, 50_000, false)?;
    assert_eq!(std::fs::read(dir.join("head.jsck"))?, after_first, "growth must not fill missing old records");
    std::fs::remove_dir_all(&dir)
}

#[test]
fn truncated_head_skips_pin_and_keeps_head_snapshot() -> io::Result<()> {
    let dir = temp_dir("ckpt-short-head")?;
    let limits = RotationLimits { head_bytes: 120 * 1024, segment_bytes: 32 * 1024 };
    let log = vec![b'x'; 160 * 1024];
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &log)?;
    }
    let meta = LogMeta::load(&dir);
    assert_eq!(meta.head_len, 96 * 1024, "setup head length");
    let head_before = std::fs::read(dir.join(HEAD_FILE))?;
    let idx_before = std::fs::read(dir.join(HEAD_IDX_FILE))?;
    let jsck_before = std::fs::read(dir.join("head.jsck"))?;

    let truncated = 50 * 1024usize;
    std::fs::OpenOptions::new().write(true).open(dir.join(HEAD_FILE))?.set_len(truncated as u64)?;
    let head_truncated = std::fs::read(dir.join(HEAD_FILE))?;
    assert_eq!(head_truncated, head_before[..truncated]);
    let mut w = Writer::create_with_limits(&dir, limits)?;
    w.append(STDOUT, b"z")?;
    let meta1 = LogMeta::load(&dir);
    assert_eq!(meta1.active.id, meta.active.id + 1, "rotation must still commit");
    assert_eq!(meta1.head_len, meta.head_len, "short head source must not grow head");
    assert_eq!(std::fs::read(dir.join(HEAD_FILE))?, head_truncated, "head.log must stay unchanged");
    assert_eq!(std::fs::read(dir.join(HEAD_IDX_FILE))?, idx_before, "head.idx must stay unchanged");
    assert_eq!(std::fs::read(dir.join("head.jsck"))?, jsck_before, "head.jsck must stay unchanged");
    assert_eq!(meta1.gap_json, None, "short head source must not produce gap_json");

    // Restore the full head so only the continuity condition can skip the pin:
    // the evicted segment starts at 128 KiB while head_len is 96 KiB.
    std::fs::write(dir.join(HEAD_FILE), &head_before)?;
    let fill = vec![b'y'; (limits.segment_bytes - active_len_for(&meta1, &dir)?) as usize];
    w.append(STDOUT, &fill)?;
    w.append(STDOUT, b"q")?;
    let meta2 = LogMeta::load(&dir);
    assert_eq!(meta2.active.id, meta1.active.id + 1, "second rotation must commit");
    assert_eq!(meta2.head_len, meta.head_len, "non-contiguous evicted segment must not extend head");
    assert_eq!(std::fs::read(dir.join(HEAD_FILE))?, head_before, "head.log must stay unchanged");
    assert_eq!(std::fs::read(dir.join(HEAD_IDX_FILE))?, idx_before, "head.idx must stay unchanged");
    assert_eq!(std::fs::read(dir.join("head.jsck"))?, jsck_before, "head.jsck must stay unchanged");
    assert_eq!(meta2.gap_json, None);
    assert_eq!(stats(&dir).total, (log.len() + 2 + fill.len()) as u64);
    drop(w);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn missing_old_gap_and_evicted_clear_gap_reference() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 60 * 1024, segment_bytes: 40 * 1024 };
    let mut full = retry_log();
    full.push(b'\n');
    let dir = temp_dir("ckpt-empty-gap-sources")?;
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &full)?;
    }
    let meta = LogMeta::load(&dir);
    assert!(meta.dropped() > 0 && meta.gap_len > 0, "setup needs an actual gap");
    let old_gap_file = dir.join(gap_log_name(meta.gap_seq));
    assert!(old_gap_file.exists());
    std::fs::write(&old_gap_file, b"")?;
    assert!(old_gap_file.exists(), "old gap file must exist (zero length) before rotation");
    let evicted = meta.prev.clone().expect("prev segment");
    std::fs::remove_file(dir.join(seg_log_name(evicted.id)))?;

    let active_len = std::fs::metadata(dir.join(seg_log_name(meta.active.id)))?.len();
    let fill = limits.segment_bytes - active_len + 1;
    let mut w = Writer::create_with_limits(&dir, limits)?;
    w.append(STDOUT, &vec![b'q'; fill as usize])?;
    let meta2 = LogMeta::load(&dir);
    assert_eq!(meta2.active.id, meta.active.id + 1, "rotation must still commit");
    assert_eq!(meta2.gap_seq, meta.gap_seq + 1, "empty gap must advance gap_seq by one");
    assert_eq!(meta2.gap_len, 0, "empty gap must clear gap_len");
    assert_eq!(meta2.gap_json, None, "empty gap must clear gap_json");
    assert!(!old_gap_file.exists(), "old gap file must be deleted");
    assert!(!dir.join(gap_log_name(meta2.gap_seq)).exists(), "no new gap file for empty gap");
    assert_eq!(stats(&dir).total, (full.len() + fill as usize) as u64);
    drop(w);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn head_checkpoint_write_failure_disables_and_keeps_rotating() -> io::Result<()> {
    let dir = temp_dir("ckpt-head-write-fail")?;
    let log = filler_and_json_log();
    let limits = RotationLimits { head_bytes: 100 * 1024, segment_bytes: 64 * 1024 };
    let mut w = Writer::create_with_limits(&dir, limits)?;
    w.append(STDOUT, &log[..192 * 1024])?;
    assert!(dir.join("head.jsck").exists(), "setup must have a head checkpoint");
    fail_next_head_checkpoint_write();
    w.append(STDOUT, &log[192 * 1024..])?;
    let meta = LogMeta::load(&dir);
    assert!(meta.dropped() > 0, "rotation must create an actual gap");
    assert_eq!(meta.active.id, 3, "rotation must commit despite head checkpoint failure");
    assert_eq!(meta.head_len, limits.head_bytes, "head pin still happened");
    assert_eq!(meta.gap_json, None, "disabled checkpoints must clear gap_json");
    assert!(meta.gap_len > 0, "gap bytes were still written");
    assert_eq!(stats(&dir).total, log.len() as u64, "logging continues after the failure");
    assert!(!dir.join("seg-3.jsck").exists(), "disabled writer must not create a new segment checkpoint");
    assert!(!dir.join("seg-2.jsck").exists(), "active checkpoint is removed when disabling");

    let redactor = Redactor::new(&[], b"host-key");
    let full_spans = redactor.mask_spans_from(&log, Policy::Full, Cut::default(), &JsonScanState::new());
    assert!(!full_spans.is_empty());
    let since = 150_000u64;
    let (page, ctx) = read_output_with_context(&dir, since, log.len() as u64 - since, MASK_CONTEXT_BYTES)?;
    let ctx = ctx.expect("stable context");
    assert!(ctx.json.is_none(), "disabled checkpoints fall back to rescanning from P");
    let window_start = page.cursor - ctx.prefix.len() as u64;
    let mut window = ctx.prefix.clone();
    window.extend_from_slice(&page.bytes);
    window.extend_from_slice(&ctx.suffix);
    let cut = Cut { start: ctx.prefix_cut, end: ctx.suffix_cut || ctx.ends_at_gap };
    let json = ctx.json.unwrap_or_else(JsonScanState::new);
    let spans = redactor.mask_spans_from(&window, Policy::Full, cut, &json);
    let ws = window_start as usize;
    let we = ws + window.len();
    let expected: Vec<MaskSpan> = full_spans
        .iter()
        .filter_map(|s| {
            let a = s.start.max(ws);
            let b = s.end.min(we);
            (a < b).then(|| MaskSpan {
                start: a - ws,
                end: b - ws,
                partial: s.partial || s.start < ws || (cut.start && a == ws) || (cut.end && b == we),
            })
        })
        .collect();
    assert!(!expected.is_empty());
    assert_eq!(spans, expected, "fallback scan must match whole-log scan clipped");

    let active_len = active_len_for(&meta, &dir)?;
    w.append(STDOUT, &vec![b'w'; (limits.segment_bytes - active_len + 1) as usize])?;
    let meta2 = LogMeta::load(&dir);
    assert_eq!(meta2.active.id, meta.active.id + 1, "writer keeps rotating after disabling");
    assert_eq!(meta2.gap_json, None, "disabled writer keeps gap_json cleared");
    assert!(!dir.join("seg-4.jsck").exists(), "disabled writer still writes no new checkpoints");
    assert!(!dir.join("seg-3.jsck").exists(), "no active checkpoint appears after disabling");
    drop(w);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn evicted_checkpoint_delete_failure_is_ignored_and_keeps_rotating() -> io::Result<()> {
    let dir = temp_dir("ckpt-evict-delete-fail")?;
    let log = filler_and_json_log();
    let limits = RotationLimits { head_bytes: 100 * 1024, segment_bytes: 64 * 1024 };
    let mut w = Writer::create_with_limits(&dir, limits)?;
    w.append(STDOUT, &log[..192 * 1024])?;
    let before = LogMeta::load(&dir);
    let evicted = before.prev.clone().expect("prev segment to evict");
    let evicted_jsck = dir.join(checkpoint::checkpoint_name(&seg_log_name(evicted.id)));
    assert!(evicted_jsck.exists(), "setup must have an evicted checkpoint to delete");

    fail_next_evicted_checkpoint_delete();
    w.append(STDOUT, &log[192 * 1024..])?;
    let meta = LogMeta::load(&dir);
    assert_eq!(meta.active.id, before.active.id + 1, "rotation must commit despite delete failure");
    assert!(meta.dropped() > 0, "rotation must create an actual gap");
    assert!(meta.gap_len > 0, "gap bytes were still written");
    let gap_start = meta.tail_start() - meta.gap_len;
    assert_eq!(gap_start, 64 * 1024);
    let expected_gap = checkpoint::encode_hex_state(&ref_state_at(&log, gap_start));
    assert_eq!(meta.gap_json.as_deref(), Some(expected_gap.as_str()), "gap_json must equal a normal rotation");
    assert_eq!(stats(&dir).total, log.len() as u64, "logging continues after the failure");
    assert!(evicted_jsck.exists(), "injected delete failure leaves the residual checkpoint");
    let active_jsck = dir.join(checkpoint::checkpoint_name(&seg_log_name(meta.active.id)));
    assert!(active_jsck.exists(), "ignored delete failure must not disable checkpoints");
    let active_records = jsck_records(&std::fs::read(&active_jsck)?);
    assert_eq!(active_records.iter().map(JsonScanState::offset).collect::<Vec<_>>(), vec![meta.active.start_offset]);

    let redactor = Redactor::new(&[], b"host-key");
    let full_spans = redactor.mask_spans_from(&log, Policy::Full, Cut::default(), &JsonScanState::new());
    assert!(!full_spans.is_empty());
    let since = 150_000u64;
    let (page, ctx) = read_output_with_context(&dir, since, log.len() as u64 - since, MASK_CONTEXT_BYTES)?;
    let ctx = ctx.expect("stable context");
    assert!(ctx.json.is_some(), "reading must still use the checkpoint state");
    let window_start = page.cursor - ctx.prefix.len() as u64;
    let mut window = ctx.prefix.clone();
    window.extend_from_slice(&page.bytes);
    window.extend_from_slice(&ctx.suffix);
    let cut = Cut { start: ctx.prefix_cut, end: ctx.suffix_cut || ctx.ends_at_gap };
    let json = ctx.json.unwrap_or_else(JsonScanState::new);
    let spans = redactor.mask_spans_from(&window, Policy::Full, cut, &json);
    let ws = window_start as usize;
    let we = ws + window.len();
    let expected: Vec<MaskSpan> = full_spans
        .iter()
        .filter_map(|s| {
            let a = s.start.max(ws);
            let b = s.end.min(we);
            (a < b).then(|| MaskSpan {
                start: a - ws,
                end: b - ws,
                partial: s.partial || s.start < ws || (cut.start && a == ws) || (cut.end && b == we),
            })
        })
        .collect();
    assert!(!expected.is_empty());
    assert_eq!(spans, expected, "reading must match whole-log scan clipped despite residual checkpoint");

    let mut full = log.clone();
    let total_before = stats(&dir).total;
    let active_len = active_len_for(&meta, &dir)?;
    let fill = vec![b'w'; (limits.segment_bytes - active_len + 1) as usize];
    full.extend_from_slice(&fill);
    w.append(STDOUT, &fill)?;
    let meta2 = LogMeta::load(&dir);
    assert_eq!(meta2.active.id, meta.active.id + 1, "writer keeps rotating after the ignored failure");
    assert_eq!(stats(&dir).total, total_before + fill.len() as u64);
    let seg_records = jsck_records(&std::fs::read(&active_jsck)?);
    assert_eq!(
        seg_records.iter().map(JsonScanState::offset).collect::<Vec<_>>(),
        vec![meta.active.start_offset, 256 * 1024],
        "writer must append a checkpoint after crossing the next 64 KiB boundary"
    );
    for state in &seg_records {
        assert_eq!(state, &ref_state_at(&full, state.offset()));
    }
    let next_jsck = dir.join(checkpoint::checkpoint_name(&seg_log_name(meta2.active.id)));
    assert!(next_jsck.exists(), "rotation after the ignored failure must create a new segment checkpoint");
    let next_records = jsck_records(&std::fs::read(&next_jsck)?);
    assert_eq!(next_records.iter().map(JsonScanState::offset).collect::<Vec<_>>(), vec![meta2.active.start_offset]);
    drop(w);
    std::fs::remove_dir_all(&dir)
}

#[test]
fn head_checkpoint_publish_failure_replace_is_ignored() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 320 * 1024, segment_bytes: 96 * 1024 };
    let log = json_pattern(384 * 1024);
    let seed = temp_dir("ckpt-head-pub-replace-seed")?;
    {
        let mut w = Writer::create_with_limits(&seed, limits)?;
        w.append(STDOUT, &log)?;
    }
    let seed_meta = LogMeta::load(&seed);
    assert_eq!((seed_meta.head_len, seed_meta.active.id), (192 * 1024, 3));
    assert_eq!(seed_meta.prev.as_ref().map(|s| (s.id, s.start_offset)), Some((2, 192 * 1024)));
    let head_jsck_before = std::fs::read(seed.join("head.jsck"))?;
    let offsets_before: Vec<u64> = jsck_records(&head_jsck_before).iter().map(JsonScanState::offset).collect();
    assert_eq!(offsets_before, vec![0, 65_536, 131_072]);

    let control = temp_dir("ckpt-head-pub-replace-ctl")?;
    copy_dir_files(&seed, &control)?;
    {
        let mut cw = Writer::create_with_limits(&control, limits)?;
        cw.append(STDOUT, b"\n")?;
    }
    let cm = LogMeta::load(&control);
    assert_eq!(cm.head_len, 288 * 1024, "control rotation must grow head");
    assert!(cm.gap_json.is_none(), "full head pin leaves no gap state");

    let mut w = Writer::create_with_limits(&seed, limits)?;
    fail_next_head_checkpoint_publish();
    w.append(STDOUT, b"\n")?;
    let meta = LogMeta::load(&seed);
    assert_eq!(meta, cm, "rotation must commit despite the publish failure");
    assert_eq!(meta.gap_json, cm.gap_json, "persisted gap_json must match a normal rotation");
    assert_eq!(std::fs::read(seed.join("head.jsck"))?, head_jsck_before, "head.jsck must stay unchanged");
    assert_eq!(
        jsck_records(&std::fs::read(seed.join("head.jsck"))?).iter().map(JsonScanState::offset).collect::<Vec<_>>(),
        offsets_before
    );
    assert_eq!(std::fs::read(seed.join("head.jsck.tmp"))?.len(), 5 * JSON_STATE_BYTES, "prepared replacement remains");
    assert_eq!(
        std::fs::read(seed.join(gap_log_name(meta.gap_seq)))?,
        std::fs::read(control.join(gap_log_name(cm.gap_seq)))?,
        "new gap file must be byte-identical"
    );
    assert!(!seed.join("seg-2.log").exists() && !seed.join("seg-2.idx").exists() && !seed.join("seg-2.jsck").exists());

    let mut full = log.clone();
    full.push(b'\n');
    let old_ctx = assert_mask_read_matches_scan(&seed, &full, 80_000, 4096, 16_384, "old head part")?;
    let old_p = 80_000 - old_ctx.prefix.len() as u64;
    assert_eq!(old_ctx.json, Some(ref_state_at(&full, old_p)), "old head part must use the old checkpoint prefix");
    let new_ctx = assert_mask_read_matches_scan(&seed, &full, 196_608, 4096, 65_536, "new head part")?;
    let new_p = 196_608 - new_ctx.prefix.len() as u64;
    assert_eq!(new_ctx.json, Some(ref_state_at(&full, new_p)), "new head part must replay to the boundary record");

    let boundary_fill = vec![b'w'; 65_535];
    w.append(STDOUT, &boundary_fill)?;
    full.extend_from_slice(&boundary_fill);
    let seg4_jsck = seed.join(checkpoint::checkpoint_name(&seg_log_name(meta.active.id)));
    let offsets: Vec<u64> = jsck_records(&std::fs::read(&seg4_jsck)?).iter().map(JsonScanState::offset).collect();
    assert_eq!(
        offsets,
        vec![meta.active.start_offset, 458_752],
        "writer must not be disabled and must append the next boundary record"
    );

    let segment_fill = vec![b'z'; 32_768];
    w.append(STDOUT, &segment_fill)?;
    full.extend_from_slice(&segment_fill);
    w.append(STDOUT, b"q")?;
    full.push(b'q');
    let meta2 = LogMeta::load(&seed);
    assert_eq!(meta2.active.id, meta.active.id + 1, "next rotation must commit");
    assert_eq!(meta2.head_len, limits.head_bytes, "head must keep growing on the next rotation");
    assert_eq!(
        std::fs::read(seed.join("head.jsck"))?,
        head_jsck_before,
        "missing new-part records must keep later pins from appending"
    );
    let after_ctx = assert_mask_read_matches_scan(&seed, &full, 196_608, 4096, 65_536, "head after growth")?;
    let after_p = 196_608 - after_ctx.prefix.len() as u64;
    assert_eq!(after_ctx.json, Some(ref_state_at(&full, after_p)), "reads must stay consistent after further growth");
    drop(w);
    std::fs::remove_dir_all(&seed)?;
    std::fs::remove_dir_all(&control)
}

fn head_publish_remove_log() -> Vec<u8> {
    let mut log = vec![b'a'; 20_000];
    log.extend_from_slice(b"{\"token\":\"oldsecret\"}\n");
    log.resize(68_000, b'a');
    log.extend_from_slice(b"{\"token\":\"newsecret\"}\n");
    log.resize(205_005, b'b');
    log
}

#[test]
fn head_checkpoint_publish_failure_keeps_committed_gap_json() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 160 * 1024, segment_bytes: 96 * 1024 };
    let log = json_pattern(288 * 1024);
    let seed = temp_dir("ckpt-head-pub-gap-seed")?;
    {
        let mut w = Writer::create_with_limits(&seed, limits)?;
        w.append(STDOUT, &log)?;
    }
    let seed_meta = LogMeta::load(&seed);
    assert_eq!((seed_meta.head_len, seed_meta.gap_seq), (96 * 1024, 1));
    let head_jsck_before = std::fs::read(seed.join("head.jsck"))?;
    let offsets_before: Vec<u64> = jsck_records(&head_jsck_before).iter().map(JsonScanState::offset).collect();
    assert_eq!(offsets_before, vec![0, 65_536]);

    let control = temp_dir("ckpt-head-pub-gap-ctl")?;
    copy_dir_files(&seed, &control)?;
    {
        let mut cw = Writer::create_with_limits(&control, limits)?;
        cw.append(STDOUT, b"\n")?;
    }
    let cm = LogMeta::load(&control);
    assert!(cm.gap_json.is_some(), "control rotation must persist gap_json");
    assert!(cm.dropped() > 0, "control rotation must create an actual gap");
    assert_eq!(cm.head_len, limits.head_bytes, "partial head pin reaches the cap");

    let mut w = Writer::create_with_limits(&seed, limits)?;
    fail_next_head_checkpoint_publish();
    w.append(STDOUT, b"\n")?;
    let meta = LogMeta::load(&seed);
    assert_eq!(meta, cm, "rotation must commit despite the publish failure");
    assert_eq!(meta.gap_json, cm.gap_json, "persisted gap_json must match a normal rotation");
    let gap_start = meta.tail_start() - meta.gap_len;
    let gap_state =
        checkpoint::decode_hex_state(meta.gap_json.as_deref().expect("gap_json Some")).expect("gap_json decodes");
    let mut full = log.clone();
    full.push(b'\n');
    assert_eq!(gap_state, ref_state_at(&full, gap_start));
    assert_eq!(std::fs::read(seed.join("head.jsck"))?, head_jsck_before, "head.jsck must stay unchanged");

    let old_ctx = assert_mask_read_matches_scan(&seed, &full, 80_000, 4096, 16_384, "old head part")?;
    let old_p = 80_000 - old_ctx.prefix.len() as u64;
    assert_eq!(old_ctx.json, Some(ref_state_at(&full, old_p)));
    let new_ctx = assert_mask_read_matches_scan(&seed, &full, 131_072, 4096, 65_536, "new head part")?;
    let new_p = 131_072 - new_ctx.prefix.len() as u64;
    assert_eq!(new_ctx.json, Some(ref_state_at(&full, new_p)), "new head part must replay from the old record");

    let boundary_fill = vec![b'w'; 32_767];
    w.append(STDOUT, &boundary_fill)?;
    let active_jsck = seed.join(checkpoint::checkpoint_name(&seg_log_name(meta.active.id)));
    let offsets: Vec<u64> = jsck_records(&std::fs::read(&active_jsck)?).iter().map(JsonScanState::offset).collect();
    assert_eq!(offsets, vec![meta.active.start_offset, 327_680], "writer must keep appending checkpoint records");
    drop(w);
    std::fs::remove_dir_all(&seed)?;
    std::fs::remove_dir_all(&control)
}

#[test]
fn head_checkpoint_publish_failure_remove_is_ignored() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 150_000, segment_bytes: 64 * 1024 };
    let log = head_publish_remove_log();
    let seed = temp_dir("ckpt-head-pub-remove-seed")?;
    {
        let mut w = Writer::create_with_limits(&seed, limits)?;
        w.append(STDOUT, &log[..192 * 1024])?;
    }
    let garbage = b"stale head checkpoint".to_vec();
    std::fs::write(seed.join("head.jsck"), &garbage)?;

    let control = temp_dir("ckpt-head-pub-remove-ctl")?;
    copy_dir_files(&seed, &control)?;
    {
        let mut cw = Writer::create_with_limits(&control, limits)?;
        cw.append(STDOUT, &log[192 * 1024..])?;
    }
    let cm = LogMeta::load(&control);
    assert!(!control.join("head.jsck").exists(), "normal remove branch deletes the unusable head.jsck");

    let mut w = Writer::create_with_limits(&seed, limits)?;
    fail_next_head_checkpoint_publish();
    w.append(STDOUT, &log[192 * 1024..])?;
    let meta = LogMeta::load(&seed);
    assert_eq!(meta, cm, "rotation must commit despite the publish failure");
    assert_eq!(meta.gap_json, cm.gap_json, "persisted gap_json must match a normal rotation");
    assert_eq!(std::fs::read(seed.join("head.jsck"))?, garbage, "head.jsck must stay unchanged");

    let mut full = log.clone();
    let old_ctx = assert_mask_read_matches_scan(&seed, &full, 30_000, 1024, 20_000, "old head part")?;
    assert!(old_ctx.json.is_none(), "unusable head.jsck must fall back to rescanning");
    let new_ctx = assert_mask_read_matches_scan(&seed, &full, 80_000, 1024, 16_384, "new head part")?;
    assert!(new_ctx.json.is_none(), "unusable head.jsck must fall back to rescanning");

    let boundary_fill = vec![b'w'; 57_139];
    w.append(STDOUT, &boundary_fill)?;
    full.extend_from_slice(&boundary_fill);
    let active_jsck = seed.join(checkpoint::checkpoint_name(&seg_log_name(meta.active.id)));
    let offsets: Vec<u64> = jsck_records(&std::fs::read(&active_jsck)?).iter().map(JsonScanState::offset).collect();
    assert_eq!(
        offsets,
        vec![meta.active.start_offset, 262_144],
        "writer must not be disabled and must append the next boundary record"
    );

    w.append(STDOUT, b"q")?;
    full.push(b'q');
    let meta2 = LogMeta::load(&seed);
    assert_eq!(meta2.active.id, meta.active.id + 1, "next rotation must commit");
    assert_eq!(meta2.head_len, limits.head_bytes, "head must keep growing on the next rotation");
    assert!(!seed.join("head.jsck").exists(), "next successful remove leaves no head records");
    let after_ctx = assert_mask_read_matches_scan(&seed, &full, 80_000, 1024, 16_384, "head after next rotation")?;
    assert!(after_ctx.json.is_none(), "removed head.jsck must keep reads on fallback");
    drop(w);
    std::fs::remove_dir_all(&seed)?;
    std::fs::remove_dir_all(&control)
}

#[test]
fn post_rename_meta_error_redoes_rotation_byte_identically() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 160 * 1024, segment_bytes: 96 * 1024 };
    let log = json_pattern(288 * 1024);
    let seed = temp_dir("ckpt-after-meta-seed")?;
    let mut w = Writer::create_with_limits(&seed, limits)?;
    w.append(STDOUT, &log)?;
    let seed_meta = LogMeta::load(&seed);
    assert_eq!(seed_meta.prev.as_ref().map(|s| (s.id, s.start_offset)), Some((1, 96 * 1024)));
    assert_eq!((seed_meta.active.id, seed_meta.active.start_offset), (2, 192 * 1024));
    assert_eq!(seed_meta.head_len, 96 * 1024);
    assert!(seed_meta.gap_seq == 1 && seed.join("gap-1.log").exists(), "setup must have an old gap file");
    assert!(seed.join("seg-1.jsck").exists(), "setup must have an evicted checkpoint");

    let control = temp_dir("ckpt-after-meta-ctl")?;
    copy_dir_files(&seed, &control)?;
    {
        let mut cw = Writer::create_with_limits(&control, limits)?;
        cw.append(STDOUT, b"\n")?;
    }
    let cm = LogMeta::load(&control);
    assert!(cm.gap_json.is_some(), "normal rotation must compute gap_json");

    fail_next_rotate_after_meta();
    assert!(w.append(STDOUT, b"\n").is_err(), "injected post-rename failure must return an error");
    // The failure must sit after the rename: disk already has the new meta,
    // the Writer still holds the old one, and no post-commit cleanup ran.
    assert_eq!(LogMeta::load(&seed), cm, "log.json must already be renamed when the error is returned");
    assert_eq!(w.meta, seed_meta, "writer must keep the old meta after the error");
    for name in ["gap-1.log", "seg-1.log", "seg-1.idx", "seg-1.jsck"] {
        assert!(seed.join(name).exists(), "{name} must survive until the redo commits");
    }
    w.append(STDOUT, b"\n")?;
    let rm = LogMeta::load(&seed);
    assert_eq!(rm, cm, "retried rotation metadata must equal a normal rotation");
    let gap_name = gap_log_name(rm.gap_seq);
    for name in [LOG_META_FILE, gap_name.as_str(), HEAD_FILE, HEAD_IDX_FILE, "head.jsck"] {
        assert_eq!(
            std::fs::read(seed.join(name))?,
            std::fs::read(control.join(name))?,
            "{name} must be byte-identical after the redo"
        );
    }
    let new_jsck = std::fs::read(seed.join("seg-3.jsck"))?;
    assert_eq!(new_jsck.len(), JSON_STATE_BYTES, "new segment checkpoint must hold one start record");
    let start_state = JsonScanState::decode(&new_jsck).expect("start record decodes");
    let mut full = log.clone();
    full.push(b'\n');
    assert_eq!(start_state.offset(), rm.active.start_offset);
    assert_eq!(start_state, ref_state_at(&full, rm.active.start_offset));
    for dir in [&seed, &control] {
        for name in ["seg-1.log", "seg-1.idx", "seg-1.jsck", "gap-1.log"] {
            assert!(!dir.join(name).exists(), "{name} must be cleaned up after the committed rotation");
        }
        let ctx = assert_mask_read_matches_scan(dir, &full, 200_000, 4096, 65_536, "tail after redo")?;
        let prefix_start = 200_000 - ctx.prefix.len() as u64;
        assert_eq!(ctx.json, Some(ref_state_at(&full, prefix_start)), "gap context state must survive the redo");
    }
    drop(w);
    std::fs::remove_dir_all(&seed)?;
    std::fs::remove_dir_all(&control)
}

#[test]
fn pin_head_short_copy_does_not_replace_head() -> io::Result<()> {
    let full = json_pattern(200_000);
    let dir = temp_dir("ckpt-pin-short-copy")?;
    std::fs::write(dir.join(HEAD_FILE), &full[..70_000])?;
    let head_before = std::fs::read(dir.join(HEAD_FILE))?;
    let evicted = Segment { id: 3, start_offset: 70_000, byte_len: 130_000, ..Default::default() };
    std::fs::write(dir.join(seg_log_name(3)), &full[70_000..200_000])?;
    assert!(pin_head_from_segment(&dir, 70_000, &evicted, 150_000).is_err(), "short new copy must fail");
    assert_eq!(std::fs::read(dir.join(HEAD_FILE))?, head_before, "short new copy must not publish");
    assert!(pin_head_from_segment(&dir, 80_000, &evicted, 10_000).is_err(), "short old copy must fail");
    assert_eq!(std::fs::read(dir.join(HEAD_FILE))?, head_before, "short old copy must not publish");
    assert!(!dir.join(HEAD_IDX_FILE).exists());
    std::fs::remove_dir_all(&dir)
}

#[test]
fn reading_rejects_decodable_record_at_illegal_offset() -> io::Result<()> {
    let limits = RotationLimits { head_bytes: 0, segment_bytes: 4 * 1024 * 1024 };
    let log = json_pattern(200_000);
    let dir = temp_dir("ckpt-illegal-offset")?;
    {
        let mut w = Writer::create_with_limits(&dir, limits)?;
        w.append(STDOUT, &log)?;
    }
    let illegal = ref_state_at(&log, 1_024);
    assert_eq!(illegal.offset(), 1_024);
    let encoded = illegal.encode();
    assert!(JsonScanState::decode(&encoded).is_some(), "record must decode");
    let mut data = std::fs::read(dir.join("out.jsck"))?;
    data.truncate(JSON_STATE_BYTES);
    data.extend_from_slice(&encoded);
    std::fs::write(dir.join("out.jsck"), &data)?;

    let (_, ctx) = read_output_with_context(&dir, 66_000 + 65_536, 16, 65_536)?;
    let ctx = ctx.expect("context");
    assert_eq!(ctx.prefix, &log[66_000..131_536]);
    assert!(ctx.json.is_none(), "record at 1 KiB offset must not be selected for P at 66 KiB");
    std::fs::remove_dir_all(&dir)
}
