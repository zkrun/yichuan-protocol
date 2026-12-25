//! JSON scan state checkpoints stored next to job log files (spec §13.2 "JSON field state").
//! Each file is a sequence of 64-byte encoded states, one per legal offset.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use ych_text::redact::{JSON_STATE_BYTES, JsonScanState};

pub(super) const GRID: u64 = 64 * 1024;

/// `out.log` -> `out.jsck`, `seg-2.log` -> `seg-2.jsck`, `head.log` -> `head.jsck`.
pub(super) fn checkpoint_name(log_name: &str) -> String {
    match log_name.strip_suffix(".log") {
        Some(stem) => format!("{stem}.jsck"),
        None => format!("{log_name}.jsck"),
    }
}

pub(super) fn remove_if_exists(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn expected_offset(region_start: u64, index: usize) -> Option<u64> {
    if index == 0 {
        return Some(region_start);
    }
    (region_start / GRID).checked_add(index as u64)?.checked_mul(GRID)
}

/// Number of leading records that decode, match the region's expected offsets and satisfy `bound`.
pub(super) fn valid_prefix_len(data: &[u8], region_start: u64, mut bound: impl FnMut(u64) -> bool) -> usize {
    let mut count = 0usize;
    for chunk in data.as_chunks::<JSON_STATE_BYTES>().0 {
        let Some(state) = JsonScanState::decode(chunk) else { break };
        if expected_offset(region_start, count) != Some(state.offset()) || !bound(state.offset()) {
            break;
        }
        count += 1;
    }
    count
}

fn record_state(data: &[u8], index: usize) -> Option<JsonScanState> {
    let start = index.checked_mul(JSON_STATE_BYTES)?;
    JsonScanState::decode(data.get(start..start.checked_add(JSON_STATE_BYTES)?)?)
}

/// Record with the largest offset meeting the reading conditions for `x`.
fn best_covering_state(data: &[u8], region_start: u64, region_end: u64, x: u64) -> Option<JsonScanState> {
    let mut best: Option<(u64, JsonScanState)> = None;
    for chunk in data.as_chunks::<JSON_STATE_BYTES>().0 {
        let Some(state) = JsonScanState::decode(chunk) else { continue };
        let off = state.offset();
        if off < region_start || off > x || off > region_end || (off != region_start && off % GRID != 0) {
            continue;
        }
        if x - off <= GRID && best.is_none_or(|(best_off, _)| off > best_off) {
            best = Some((off, state));
        }
    }
    best.map(|(_, state)| state)
}

fn read_exact_at(path: &Path, start: u64, len: u64) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(start))?;
    let len = usize::try_from(len).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "range too large"))?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

/// State at `x` from the `.jsck` next to `log_name` and the region's bytes. Missing or unusable
/// checkpoints return `None`; a missing log file on replay propagates the error so callers retry.
pub(super) fn covering_state(
    dir: &Path,
    log_name: &str,
    region_start: u64,
    region_len: u64,
    x: u64,
) -> io::Result<Option<JsonScanState>> {
    let region_end = region_start.saturating_add(region_len);
    if x < region_start || x >= region_end {
        return Ok(None);
    }
    let Ok(data) = std::fs::read(dir.join(checkpoint_name(log_name))) else { return Ok(None) };
    let Some(mut state) = best_covering_state(&data, region_start, region_end, x) else { return Ok(None) };
    if state.offset() != x {
        state.feed(&read_exact_at(&dir.join(log_name), state.offset() - region_start, x - state.offset())?);
    }
    Ok((state.offset() == x).then_some(state))
}

/// State at `x` inside a gap context from `gap_json` (state at the region start) replaying the gap file.
pub(super) fn gap_state_at(
    dir: &Path,
    gap_seq: u64,
    gap_len: u64,
    region_start: u64,
    x: u64,
    gap_json: Option<&str>,
) -> io::Result<Option<JsonScanState>> {
    if gap_len == 0 || x < region_start || x >= region_start.saturating_add(gap_len) {
        return Ok(None);
    }
    let Some(mut state) = gap_json.and_then(decode_hex_state) else { return Ok(None) };
    if state.offset() != region_start || x - region_start > GRID {
        return Ok(None);
    }
    if state.offset() != x {
        state.feed(&read_exact_at(&dir.join(format!("gap-{gap_seq}.log")), 0, x - region_start)?);
    }
    Ok((state.offset() == x).then_some(state))
}

pub(super) fn encode_hex_state(state: &JsonScanState) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(JSON_STATE_BYTES * 2);
    for b in state.encode() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(super) fn decode_hex_state(text: &str) -> Option<JsonScanState> {
    let bytes = text.as_bytes();
    if bytes.len() != JSON_STATE_BYTES * 2 {
        return None;
    }
    let mut out = [0u8; JSON_STATE_BYTES];
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    JsonScanState::decode(&out)
}

fn read_optional(path: &Path) -> io::Result<Vec<u8>> {
    match std::fs::read(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        other => other,
    }
}

pub(super) struct ResumedJson {
    pub state: JsonScanState,
    pub disabled: bool,
    pub file: Option<File>,
}

/// Keep the active segment's valid prefix, truncate the rest, replay to `offset` and append missing records.
pub(super) fn resume_active(dir: &Path, log_name: &str, region_start: u64, offset: u64) -> io::Result<ResumedJson> {
    let jsck_path = dir.join(checkpoint_name(log_name));
    let data = read_optional(&jsck_path)?;
    let count = valid_prefix_len(&data, region_start, |off| off <= offset);
    if count == 0 {
        if offset == 0 {
            let state = JsonScanState::new();
            let mut file = crate::private_file().truncate(true).open(&jsck_path)?;
            file.write_all(&state.encode())?;
            return Ok(ResumedJson { state, disabled: false, file: Some(file) });
        }
        remove_if_exists(&jsck_path)?;
        return Ok(ResumedJson { state: JsonScanState::new(), disabled: true, file: None });
    }
    let mut state = record_state(&data, count - 1).expect("valid prefix record decodes");
    let mut appended = Vec::new();
    if state.offset() < offset {
        let mut log = File::open(dir.join(log_name))?;
        log.seek(SeekFrom::Start(state.offset() - region_start))?;
        let mut buf = vec![0u8; GRID as usize];
        let mut next_index = count;
        while state.offset() < offset {
            let cur = state.offset();
            let next_cp = expected_offset(region_start, next_index).filter(|&off| off <= offset);
            let target = next_cp.unwrap_or(offset);
            let step = (target - cur) as usize;
            log.read_exact(&mut buf[..step])?;
            state.feed(&buf[..step]);
            if next_cp == Some(target) {
                appended.extend_from_slice(&state.encode());
                next_index += 1;
            }
        }
    }
    let prefix_bytes = count * JSON_STATE_BYTES;
    let mut file = crate::private_file().open(&jsck_path)?;
    file.set_len(prefix_bytes as u64)?;
    file.seek(SeekFrom::Start(prefix_bytes as u64))?;
    file.write_all(&appended)?;
    Ok(ResumedJson { state, disabled: false, file: Some(file) })
}

/// Action prepared in `head.jsck.tmp`; the old `head.jsck` stays untouched until rotation commits.
pub(super) enum HeadCheckpointUpdate {
    Replace,
    Remove,
}

/// Compute the new `head.jsck` from the bounded old head prefix plus records copied from the
/// evicted segment, writing it to a temporary file so `log.json` can commit before replacement.
pub(super) fn prepare_head_checkpoint(
    dir: &Path,
    existing_head_len: u64,
    evicted_log: &str,
    evicted_start: u64,
    evicted_len: u64,
    need: u64,
    disabled: bool,
) -> io::Result<HeadCheckpointUpdate> {
    let head_jsck = dir.join(checkpoint_name("head.log"));
    let old_data = read_optional(&head_jsck)?;
    let old_count = valid_prefix_len(&old_data, 0, |off| off < existing_head_len);
    let expected_old = if existing_head_len == 0 { 0 } else { (existing_head_len - 1) / GRID + 1 };
    let mut out = old_data[..old_count * JSON_STATE_BYTES].to_vec();
    if old_count as u64 == expected_old && !disabled {
        let ev_data = read_optional(&dir.join(checkpoint_name(evicted_log)))?;
        let ev_end = evicted_start.saturating_add(evicted_len);
        let count = valid_prefix_len(&ev_data, evicted_start, |off| off <= ev_end);
        let hi = existing_head_len.saturating_add(need);
        for rec in ev_data[..count * JSON_STATE_BYTES].as_chunks::<JSON_STATE_BYTES>().0 {
            let Some(state) = JsonScanState::decode(rec) else { break };
            let off = state.offset();
            if off >= existing_head_len && off < hi && off % GRID == 0 {
                out.extend_from_slice(rec);
            }
        }
    }
    if out.is_empty() {
        return Ok(HeadCheckpointUpdate::Remove);
    }
    #[cfg(test)]
    if super::take_fail_head_checkpoint_write() {
        return Err(io::Error::other("test: head checkpoint write failed"));
    }
    let tmp = dir.join("head.jsck.tmp");
    {
        let mut file = crate::private_file().truncate(true).open(&tmp)?;
        file.write_all(&out)?;
        file.flush()?;
    }
    Ok(HeadCheckpointUpdate::Replace)
}

/// Apply a prepared update to `head.jsck` after `log.json` has been committed.
pub(super) fn publish_head_checkpoint(dir: &Path, update: HeadCheckpointUpdate) -> io::Result<()> {
    #[cfg(test)]
    if super::take_fail_head_checkpoint_publish() {
        return Err(io::Error::other("test: head checkpoint publish failed"));
    }
    let head_jsck = dir.join(checkpoint_name("head.log"));
    match update {
        HeadCheckpointUpdate::Remove => remove_if_exists(&head_jsck),
        HeadCheckpointUpdate::Replace => std::fs::rename(dir.join("head.jsck.tmp"), &head_jsck),
    }
}

/// Truncate-create a new segment's `.jsck` with one record at its start.
pub(super) fn create_segment_checkpoint(dir: &Path, log_name: &str, state: &JsonScanState) -> io::Result<File> {
    let mut file = crate::private_file().truncate(true).open(dir.join(checkpoint_name(log_name)))?;
    file.write_all(&state.encode())?;
    Ok(file)
}
