//! Reading and writing the job log with bounded head+tail rotation (spec §13.1–13.2).
//!
//! Cursor = absolute byte offset since launch, monotonic for the life of the job.
//! Layout inside a job directory:
//! - Segment 0 uses `out.log` + `idx.log` (preserving P1a layout for small jobs).
//! - Subsequent rolling segments use `seg-<id>.log` + `seg-<id>.idx` (at most two live).
//! - Once an older segment is evicted, the first `head_bytes` (default 16 MiB) are
//!   pinned in `head.log` + `head.idx` for views only.
//! - `log.json` atomically records the live segment pointers and cumulative base counters.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use ych_text::redact::JsonScanState;

use crate::{IDX_FILE, OUT_FILE};

mod checkpoint;
mod tail;
pub use tail::{Tail, end_cursor, tail};
#[cfg(test)]
mod checkpoint_tests;

pub const STDOUT: u8 = 1;
pub const STDERR: u8 = 2;
const RECORD: usize = 21;

const LOG_META_FILE: &str = "log.json";
const STATS_FILE: &str = "stats.json";
const STATS_TMP_FILE: &str = "stats.json.tmp";
const STATS_FLUSH_BYTES: u64 = 256 * 1024;
const STATS_FLUSH_INTERVAL: Duration = Duration::from_millis(250);
const HEAD_FILE: &str = "head.log";
const HEAD_IDX_FILE: &str = "head.idx";
const HEAD_TMP_FILE: &str = "head.log.tmp";
const HEAD_IDX_TMP_FILE: &str = "head.idx.tmp";

/// Gap context keeps this many bytes immediately before the oldest available
/// byte (spec §13.2 "Gap context"). Masking only; never returned.
pub const GAP_CONTEXT_BYTES: u64 = 64 * 1024;
/// Prefix/suffix context limit for masked reads (spec §13.2).
pub const MASK_CONTEXT_BYTES: u64 = 64 * 1024;

fn gap_log_name(seq: u64) -> String {
    format!("gap-{seq}.log")
}

/// Default pinned head size for views: 16 MiB (spec §13.2).
pub const DEFAULT_HEAD_BYTES: u64 = 16 * 1024 * 1024;
/// Default rolling tail segment size: two 128 MiB segments (spec §13.2).
pub const DEFAULT_SEGMENT_BYTES: u64 = 128 * 1024 * 1024;

/// Size limits controlling head pinning and tail segment rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationLimits {
    pub head_bytes: u64,
    pub segment_bytes: u64,
}

impl Default for RotationLimits {
    fn default() -> Self {
        Self { head_bytes: DEFAULT_HEAD_BYTES, segment_bytes: DEFAULT_SEGMENT_BYTES }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Segment {
    id: u64,
    start_offset: u64,
    #[serde(default)]
    byte_len: u64,
    base_stdout: u64,
    base_stderr: u64,
    base_newlines: u64,
}

/// Advisory cumulative counters for the active segment so readers can answer
/// `stats()` without rescanning up to 128 MiB on every query. Missing, stale
/// or mismatched snapshots fall back to scanning.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
struct LogStats {
    active_id: u64,
    active_len: u64,
    active_idx_len: u64,
    active_stdout: u64,
    active_stderr: u64,
    active_newlines: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct LogMeta {
    head_len: u64,
    /// Version and length of the gap context file (spec §13.2).
    #[serde(default)]
    gap_seq: u64,
    #[serde(default)]
    gap_len: u64,
    /// Encoded JSON scan state at the gap context's start, 128 lowercase hex chars.
    #[serde(default)]
    gap_json: Option<String>,
    prev: Option<Segment>,
    active: Segment,
}

impl LogMeta {
    fn load(dir: &Path) -> Self {
        crate::read_json(&dir.join(LOG_META_FILE)).unwrap_or_default()
    }

    fn tail_start(&self) -> u64 {
        self.prev.as_ref().map_or(self.active.start_offset, |p| p.start_offset)
    }

    fn tail_base_newlines(&self) -> u64 {
        self.prev.as_ref().map_or(self.active.base_newlines, |p| p.base_newlines)
    }

    fn dropped(&self) -> u64 {
        self.tail_start().saturating_sub(self.head_len)
    }

    fn oldest_cursor(&self) -> u64 {
        if self.dropped() > 0 { self.tail_start() } else { 0 }
    }
}

fn seg_log_name(id: u64) -> String {
    if id == 0 { OUT_FILE.to_owned() } else { format!("seg-{id}.log") }
}

fn seg_idx_name(id: u64) -> String {
    if id == 0 { IDX_FILE.to_owned() } else { format!("seg-{id}.idx") }
}

/// Appends chunks to the log, rotating when segments fill. Single writer (the shim).
#[derive(Debug)]
pub struct Writer {
    dir: PathBuf,
    limits: RotationLimits,
    meta: LogMeta,
    out: File,
    idx: File,
    offset: u64,
    active_len: u64,
    active_idx_len: u64,
    active_stdout: u64,
    active_stderr: u64,
    active_newlines: u64,
    stats_dirty: bool,
    stats_dirty_bytes: u64,
    last_stats_flush: Instant,
    json_state: JsonScanState,
    json_disabled: bool,
    json_file: Option<File>,
    stopped: bool,
}

impl Writer {
    pub fn create(dir: &Path) -> io::Result<Self> {
        Self::create_with_limits(dir, RotationLimits::default())
    }

    pub fn create_with_limits(dir: &Path, mut limits: RotationLimits) -> io::Result<Self> {
        limits.segment_bytes = limits.segment_bytes.max(1);
        let meta = LogMeta::load(dir);
        let (log_name, idx_name) = (seg_log_name(meta.active.id), seg_idx_name(meta.active.id));
        let open = |name: &str| crate::private_file().append(true).open(dir.join(name));
        let (out, idx) = (open(&log_name)?, open(&idx_name)?);
        let (active_len, active_newlines) = scan_log_file(&dir.join(&log_name));
        let (active_stdout, active_stderr) = scan_idx_file(&dir.join(&idx_name));
        let active_idx_len = file_len(&dir.join(&idx_name)).unwrap_or(0);
        let offset = meta.active.start_offset + active_len;
        let resumed = checkpoint::resume_active(dir, &log_name, meta.active.start_offset, offset)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            limits,
            meta,
            out,
            idx,
            offset,
            active_len,
            active_idx_len,
            active_stdout,
            active_stderr,
            active_newlines,
            stats_dirty: false,
            stats_dirty_bytes: 0,
            last_stats_flush: Instant::now(),
            json_state: resumed.state,
            json_disabled: resumed.disabled,
            json_file: resumed.file,
            stopped: false,
        })
    }

    pub fn append(&mut self, stream: u8, data: &[u8]) -> io::Result<()> {
        if self.stopped {
            return Err(io::Error::other("job log writer stopped after an earlier write failure"));
        }
        let mut rest = data;
        while !rest.is_empty() {
            if self.active_len >= self.limits.segment_bytes {
                self.rotate()?;
            }
            let room = self.limits.segment_bytes - self.active_len;
            let to_grid = checkpoint::GRID - self.offset % checkpoint::GRID;
            let take = room.min(rest.len() as u64).min(to_grid).min(u64::from(u32::MAX)) as usize;
            let chunk = &rest[..take];

            if let Err(e) = self.write_chunk(stream, chunk) {
                self.stopped = true;
                return Err(e);
            }
            self.offset += take as u64;
            self.active_len += take as u64;
            self.active_idx_len += RECORD as u64;
            match stream {
                STDOUT => self.active_stdout += take as u64,
                STDERR => self.active_stderr += take as u64,
                _ => {}
            }
            self.active_newlines += chunk.iter().filter(|&&b| b == b'\n').count() as u64;
            self.stats_dirty = true;
            self.stats_dirty_bytes += take as u64;
            if !self.json_disabled {
                self.json_state.feed(chunk);
                if self.offset.is_multiple_of(checkpoint::GRID) && self.write_boundary_checkpoint().is_err() {
                    self.disable_json();
                }
            }
            rest = &rest[take..];
        }
        if self.stats_dirty
            && (self.stats_dirty_bytes >= STATS_FLUSH_BYTES
                || self.last_stats_flush.elapsed() >= STATS_FLUSH_INTERVAL)
        {
            self.flush_stats();
        }
        Ok(())
    }

    /// Persist the advisory cumulative counters for the active segment.
    /// Errors are ignored: `stats.json` is only an acceleration cache and
    /// readers fall back to scanning if it is missing or stale.
    pub fn flush_stats(&mut self) {
        if self.stopped {
            return;
        }
        let snapshot = LogStats {
            active_id: self.meta.active.id,
            active_len: self.active_len,
            active_idx_len: self.active_idx_len,
            active_stdout: self.active_stdout,
            active_stderr: self.active_stderr,
            active_newlines: self.active_newlines,
        };
        if write_stats_atomic(&self.dir, &snapshot).is_ok() {
            self.stats_dirty = false;
            self.stats_dirty_bytes = 0;
            self.last_stats_flush = Instant::now();
        }
    }

    fn write_chunk(&mut self, stream: u8, chunk: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if take_fail_log_partial() {
            let half = chunk.len() / 2;
            self.out.write_all(&chunk[..half])?;
            return Err(io::Error::other("test: log write failed partway"));
        }
        self.out.write_all(chunk)?;
        let mut rec = [0u8; RECORD];
        rec[0..8].copy_from_slice(&self.offset.to_le_bytes());
        rec[8..12].copy_from_slice(&(chunk.len() as u32).to_le_bytes());
        rec[12] = stream;
        rec[13..21].copy_from_slice(&crate::now_ms().to_le_bytes());
        #[cfg(test)]
        if take_fail_idx_write() {
            return Err(io::Error::other("test: index write failed"));
        }
        self.idx.write_all(&rec)?;
        Ok(())
    }

    fn write_boundary_checkpoint(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if take_fail_checkpoint_write() {
            return Err(io::Error::other("test: checkpoint write failed"));
        }
        let file = self.json_file.as_mut().ok_or_else(|| io::Error::other("json checkpoint writer missing"))?;
        file.write_all(&self.json_state.encode())
    }

    /// Checkpoint writes failed: keep logging, drop active checkpoints and never write new ones.
    fn disable_json(&mut self) {
        self.json_disabled = true;
        self.json_file = None;
        let log_name = seg_log_name(self.meta.active.id);
        let _ = checkpoint::remove_if_exists(&self.dir.join(checkpoint::checkpoint_name(&log_name)));
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.out.flush()?;
        self.idx.flush()?;

        let mut new_head_len = self.meta.head_len;
        let mut evicted_id = None;
        let mut new_gap_seq = self.meta.gap_seq;
        let mut new_gap_len = self.meta.gap_len;
        let mut new_gap_json = None;
        let mut pending_head_checkpoint = None;
        if let Some(evicted) = self.meta.prev.clone() {
            // Keep up to 64 KiB immediately before the new oldest byte
            // (spec §13.2 gap context) before the evicted segment is deleted.
            let mut sources_short = false;
            let mut gap = if self.meta.dropped() > 0 {
                let path = self.dir.join(gap_log_name(self.meta.gap_seq));
                read_source_range(&path, 0, self.meta.gap_len, &mut sources_short)?
            } else if self.meta.head_len > 0 {
                let start = self.meta.head_len.saturating_sub(GAP_CONTEXT_BYTES);
                read_source_range(&self.dir.join(HEAD_FILE), start, self.meta.head_len - start, &mut sources_short)?
            } else {
                Vec::new()
            };
            let evicted_path = self.dir.join(seg_log_name(evicted.id));
            let tail_start = evicted.byte_len.saturating_sub(GAP_CONTEXT_BYTES);
            let evicted_tail =
                read_source_range(&evicted_path, tail_start, evicted.byte_len - tail_start, &mut sources_short)?;
            gap.extend_from_slice(&evicted_tail);
            if gap.len() as u64 > GAP_CONTEXT_BYTES {
                let excess = gap.len() - GAP_CONTEXT_BYTES as usize;
                gap.drain(..excess);
            }
            new_gap_seq = self.meta.gap_seq.saturating_add(1);
            new_gap_len = gap.len() as u64;
            if !gap.is_empty() {
                write_gap_context(&self.dir, new_gap_seq, &gap)?;
            }
            let sources_ok = std::fs::metadata(self.dir.join(HEAD_FILE)).map(|m| m.len()).unwrap_or(0)
                >= self.meta.head_len
                && std::fs::metadata(&evicted_path).map(|m| m.len()).unwrap_or(0) >= evicted.byte_len;
            sources_short |= !sources_ok;
            let mut pin = 0;
            if sources_ok && new_head_len < self.limits.head_bytes && self.meta.head_len == evicted.start_offset {
                pin = (self.limits.head_bytes - new_head_len).min(evicted.byte_len);
                new_head_len += pin;
            }
            if pin > 0 {
                pin_head_from_segment(&self.dir, self.meta.head_len, &evicted, pin)?;
                match checkpoint::prepare_head_checkpoint(
                    &self.dir,
                    self.meta.head_len,
                    &seg_log_name(evicted.id),
                    evicted.start_offset,
                    evicted.byte_len,
                    pin,
                    self.json_disabled,
                ) {
                    Ok(update) => pending_head_checkpoint = Some(update),
                    Err(_) => self.disable_json(),
                }
            }
            let new_tail_start = self.meta.active.start_offset;
            if self.json_disabled || sources_short || new_gap_len == 0 || new_tail_start <= new_head_len {
                new_gap_json = None;
            } else {
                new_gap_json =
                    compute_gap_json(&self.dir, &self.meta, &evicted, new_tail_start.saturating_sub(new_gap_len))
                        .ok()
                        .flatten();
            }
            evicted_id = Some(evicted.id);
        }

        let mut new_prev = self.meta.active.clone();
        new_prev.byte_len = self.active_len;
        let next_id = self.meta.active.id + 1;
        let new_active = Segment {
            id: next_id,
            start_offset: self.offset,
            byte_len: 0,
            base_stdout: self.meta.active.base_stdout + self.active_stdout,
            base_stderr: self.meta.active.base_stderr + self.active_stderr,
            base_newlines: self.meta.active.base_newlines + self.active_newlines,
        };

        let open_new = |name: String| crate::private_file().append(true).open(self.dir.join(name));
        // Replace handles before removing any evicted files (required on Windows).
        self.out = open_new(seg_log_name(next_id))?;
        self.idx = open_new(seg_idx_name(next_id))?;

        let old_gap_seq = self.meta.gap_seq;
        let mut new_meta = LogMeta {
            head_len: new_head_len,
            gap_seq: new_gap_seq,
            gap_len: new_gap_len,
            gap_json: new_gap_json,
            prev: Some(new_prev),
            active: new_active,
        };
        let new_jsck = self.dir.join(checkpoint::checkpoint_name(&seg_log_name(next_id)));
        let new_json_file = if self.json_disabled {
            let _ = checkpoint::remove_if_exists(&new_jsck);
            None
        } else {
            debug_assert_eq!(self.json_state.offset(), new_meta.active.start_offset);
            match checkpoint::create_segment_checkpoint(&self.dir, &seg_log_name(next_id), &self.json_state) {
                Ok(file) => Some(file),
                Err(_) => {
                    self.json_disabled = true;
                    self.json_file = None;
                    new_meta.gap_json = None;
                    let _ = checkpoint::remove_if_exists(&new_jsck);
                    None
                }
            }
        };
        #[cfg(test)]
        if take_fail_rotate_before_meta() {
            return Err(io::Error::other("test: rotation failed before log.json commit"));
        }
        crate::write_json_atomic(&self.dir.join(LOG_META_FILE), &new_meta)?;
        #[cfg(test)]
        if take_fail_rotate_after_meta() {
            return Err(io::Error::other("test: rotation failed after log.json commit"));
        }
        self.meta = new_meta;
        self.json_file = new_json_file;
        self.active_len = 0;
        self.active_idx_len = 0;
        self.active_stdout = 0;
        self.active_stderr = 0;
        self.active_newlines = 0;
        self.flush_stats();

        if let Some(update) = pending_head_checkpoint {
            let _ = checkpoint::publish_head_checkpoint(&self.dir, update);
        }

        if let Some(old_id) = evicted_id {
            let log_name = seg_log_name(old_id);
            let _ = std::fs::remove_file(self.dir.join(&log_name));
            let _ = std::fs::remove_file(self.dir.join(seg_idx_name(old_id)));
            let _ = remove_evicted_checkpoint(&self.dir.join(checkpoint::checkpoint_name(&log_name)));
        }
        if old_gap_seq > 0 && old_gap_seq != new_gap_seq {
            let _ = std::fs::remove_file(self.dir.join(gap_log_name(old_gap_seq)));
        }
        Ok(())
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if self.stats_dirty && !self.stopped {
            self.flush_stats();
        }
    }
}

fn write_stats_atomic(dir: &Path, stats: &LogStats) -> io::Result<()> {
    let tmp = dir.join(STATS_TMP_FILE);
    let bytes = serde_json::to_vec(stats).map_err(io::Error::other)?;
    {
        let mut file = crate::private_file().truncate(true).open(&tmp)?;
        file.write_all(&bytes)?;
    }
    std::fs::rename(&tmp, dir.join(STATS_FILE))
}

fn file_len(path: &Path) -> Option<u64> {
    match std::fs::metadata(path) {
        Ok(m) => Some(m.len()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(0),
        Err(_) => None,
    }
}

fn remove_evicted_checkpoint(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    if take_fail_evicted_checkpoint_delete() {
        return Err(io::Error::other("test: evicted checkpoint delete failed"));
    }
    checkpoint::remove_if_exists(path)
}

// Tests arm this thread-local flag to fail `rotate` after writing files but before `log.json`.
#[cfg(test)]
thread_local! {
    static FAIL_ROTATE_BEFORE_META: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_ROTATE_AFTER_META: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_LOG_PARTIAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_IDX_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_CHECKPOINT_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_HEAD_CHECKPOINT_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_HEAD_CHECKPOINT_PUBLISH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_EVICTED_CHECKPOINT_DELETE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
macro_rules! fail_flag {
    ($set:ident, $take:ident, $flag:ident) => {
        fn $set() {
            $flag.with(|flag| flag.set(true));
        }

        fn $take() -> bool {
            $flag.with(|flag| flag.replace(false))
        }
    };
}

#[cfg(test)]
fail_flag!(fail_next_rotate_before_meta, take_fail_rotate_before_meta, FAIL_ROTATE_BEFORE_META);
#[cfg(test)]
fail_flag!(fail_next_rotate_after_meta, take_fail_rotate_after_meta, FAIL_ROTATE_AFTER_META);
#[cfg(test)]
fail_flag!(fail_next_log_partial, take_fail_log_partial, FAIL_LOG_PARTIAL);
#[cfg(test)]
fail_flag!(fail_next_idx_write, take_fail_idx_write, FAIL_IDX_WRITE);
#[cfg(test)]
fail_flag!(fail_next_checkpoint_write, take_fail_checkpoint_write, FAIL_CHECKPOINT_WRITE);
#[cfg(test)]
fail_flag!(fail_next_head_checkpoint_write, take_fail_head_checkpoint_write, FAIL_HEAD_CHECKPOINT_WRITE);
#[cfg(test)]
fail_flag!(fail_next_head_checkpoint_publish, take_fail_head_checkpoint_publish, FAIL_HEAD_CHECKPOINT_PUBLISH);
#[cfg(test)]
fail_flag!(fail_next_evicted_checkpoint_delete, take_fail_evicted_checkpoint_delete, FAIL_EVICTED_CHECKPOINT_DELETE);

fn compute_gap_json(dir: &Path, old_meta: &LogMeta, evicted: &Segment, gap_start: u64) -> io::Result<Option<String>> {
    let state = if gap_start >= evicted.start_offset {
        let end = evicted.start_offset.saturating_add(evicted.byte_len);
        if gap_start < end {
            checkpoint::covering_state(
                dir,
                &seg_log_name(evicted.id),
                evicted.start_offset,
                evicted.byte_len,
                gap_start,
            )?
        } else {
            None
        }
    } else if old_meta.dropped() == 0 {
        if gap_start < old_meta.head_len {
            checkpoint::covering_state(dir, HEAD_FILE, 0, old_meta.head_len, gap_start)?
        } else {
            None
        }
    } else if old_meta.gap_len > 0 {
        let old_start = old_meta.tail_start().saturating_sub(old_meta.gap_len);
        if (old_start..old_meta.tail_start()).contains(&gap_start) {
            checkpoint::gap_state_at(
                dir,
                old_meta.gap_seq,
                old_meta.gap_len,
                old_start,
                gap_start,
                old_meta.gap_json.as_deref(),
            )?
        } else {
            None
        }
    } else {
        None
    };
    Ok(state.map(|state| checkpoint::encode_hex_state(&state)))
}

/// Read up to `len` bytes of `path` at `start`; `None` when the file is missing.
fn read_range(path: &Path, start: u64, len: u64) -> io::Result<Option<Vec<u8>>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let len = usize::try_from(len).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "range too large"))?;
    read_file_range(&mut file, start, len).map(Some)
}

/// Read exactly `[start, start + len)` for rotation; mark `short` when missing or shorter.
fn read_source_range(path: &Path, start: u64, len: u64, short: &mut bool) -> io::Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let bytes = read_range(path, start, len)?.unwrap_or_default();
    if bytes.len() as u64 != len {
        *short = true;
    }
    Ok(bytes)
}

fn read_gap_context(dir: &Path, meta: &LogMeta) -> io::Result<Vec<u8>> {
    if meta.gap_len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; meta.gap_len as usize];
    let mut file = File::open(dir.join(gap_log_name(meta.gap_seq)))?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_gap_context(dir: &Path, seq: u64, bytes: &[u8]) -> io::Result<()> {
    let path = dir.join(gap_log_name(seq));
    let tmp = dir.join(format!("{}.tmp", gap_log_name(seq)));
    {
        let mut file = crate::private_file().truncate(true).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, &path)?;
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Atomically extends `head.log` and `head.idx` with the first `need` bytes of `evicted`.
fn pin_head_from_segment(dir: &Path, existing_head_len: u64, evicted: &Segment, need: u64) -> io::Result<()> {
    let tmp_log = dir.join(HEAD_TMP_FILE);
    let (copied_old, copied_new);
    {
        let mut dst = crate::private_file().truncate(true).open(&tmp_log)?;
        copied_old = if existing_head_len > 0 {
            match File::open(dir.join(HEAD_FILE)) {
                Ok(src) => io::copy(&mut src.take(existing_head_len), &mut dst)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
                Err(e) => return Err(e),
            }
        } else {
            0
        };
        copied_new = match File::open(dir.join(seg_log_name(evicted.id))) {
            Ok(src) => io::copy(&mut src.take(need), &mut dst)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        dst.flush()?;
    }
    if copied_old != existing_head_len || copied_new != need {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "head pin source shorter than expected"));
    }
    std::fs::rename(&tmp_log, dir.join(HEAD_FILE))?;

    let tmp_idx = dir.join(HEAD_IDX_TMP_FILE);
    {
        let mut dst = crate::private_file().truncate(true).open(&tmp_idx)?;
        if existing_head_len > 0 {
            for_each_idx_record(&dir.join(HEAD_IDX_FILE), |rec| {
                write_clipped_idx(&mut dst, rec, 0, existing_head_len)
            })?;
        }
        let (copy_start, copy_end) = (evicted.start_offset, evicted.start_offset + need);
        for_each_idx_record(&dir.join(seg_idx_name(evicted.id)), |rec| {
            write_clipped_idx(&mut dst, rec, copy_start, copy_end)
        })?;
        dst.flush()?;
    }
    std::fs::rename(&tmp_idx, dir.join(HEAD_IDX_FILE))?;
    Ok(())
}

/// Append `rec` clipped to `[lo_bound, hi_bound)`; records outside it are skipped.
fn write_clipped_idx(dst: &mut File, rec: &[u8; RECORD], lo_bound: u64, hi_bound: u64) -> io::Result<()> {
    let off = u64::from_le_bytes([rec[0], rec[1], rec[2], rec[3], rec[4], rec[5], rec[6], rec[7]]);
    let len = u64::from(u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]));
    let (lo, hi) = (off.max(lo_bound), off.saturating_add(len).min(hi_bound));
    if lo < hi {
        let mut out_rec = [0u8; RECORD];
        out_rec[0..8].copy_from_slice(&lo.to_le_bytes());
        out_rec[8..12].copy_from_slice(&((hi - lo) as u32).to_le_bytes());
        out_rec[12..21].copy_from_slice(&rec[12..21]);
        dst.write_all(&out_rec)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub total: u64,
    pub stdout: u64,
    pub stderr: u64,
    pub lines: u64,
    pub oldest_cursor: u64,
    /// Bytes discarded by rotation, excluding the pinned head (spec §13.1).
    pub dropped: u64,
}

fn stats_for_meta(dir: &Path, meta: &LogMeta) -> Stats {
    let log_path = dir.join(seg_log_name(meta.active.id));
    let idx_path = dir.join(seg_idx_name(meta.active.id));
    let (active_bytes, active_lines, active_stdout, active_stderr) =
        if let Some(cached) = crate::read_json::<LogStats>(&dir.join(STATS_FILE))
            && cached.active_id == meta.active.id
            && cached.active_idx_len.is_multiple_of(RECORD as u64)
            && let Some(actual_len) = file_len(&log_path)
            && let Some(actual_idx_len) = file_len(&idx_path)
            && cached.active_len <= actual_len
            && cached.active_idx_len <= actual_idx_len
        {
            if cached.active_len == actual_len && cached.active_idx_len == actual_idx_len {
                (cached.active_len, cached.active_newlines, cached.active_stdout, cached.active_stderr)
            } else {
                let (delta_bytes, delta_lines) = scan_log_file_from(&log_path, cached.active_len);
                let (delta_stdout, delta_stderr) = scan_idx_file_from(&idx_path, cached.active_idx_len);
                (
                    cached.active_len + delta_bytes,
                    cached.active_newlines + delta_lines,
                    cached.active_stdout + delta_stdout,
                    cached.active_stderr + delta_stderr,
                )
            }
        } else {
            let (active_bytes, active_lines) = scan_log_file(&log_path);
            let (active_stdout, active_stderr) = scan_idx_file(&idx_path);
            (active_bytes, active_lines, active_stdout, active_stderr)
        };
    Stats {
        total: meta.active.start_offset + active_bytes,
        stdout: meta.active.base_stdout + active_stdout,
        stderr: meta.active.base_stderr + active_stderr,
        lines: meta.active.base_newlines + active_lines,
        oldest_cursor: meta.oldest_cursor(),
        dropped: meta.dropped(),
    }
}

/// Cumulative byte counts per stream, line count, and rotation cursor state.
pub fn stats(dir: &Path) -> Stats {
    for attempt in 0..3 {
        let meta = LogMeta::load(dir);
        let s = stats_for_meta(dir, &meta);
        if attempt == 2 || LogMeta::load(dir) == meta {
            return s;
        }
    }
    Stats::default()
}

/// Result of a cursor-addressed `job.output` read (spec §13.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadPage {
    pub bytes: Vec<u8>,
    /// Start cursor of `bytes` (`since` clamped to `[oldest_cursor, total]`).
    pub cursor: u64,
    /// Cursor to continue from (`cursor + bytes.len() as u64`).
    pub next: u64,
    /// Start of the contiguous readable suffix.
    pub oldest_cursor: u64,
    /// Total bytes written since launch at read time.
    pub total: u64,
    /// Bytes skipped because `since < oldest_cursor` (`None` if zero).
    pub dropped: Option<u64>,
}

fn with_meta_retry<T>(dir: &Path, f: impl FnMut(&LogMeta) -> io::Result<T>) -> io::Result<T> {
    with_meta_retry_using(|| LogMeta::load(dir), f)
}

fn with_meta_retry_using<T>(
    mut load: impl FnMut() -> LogMeta,
    mut f: impl FnMut(&LogMeta) -> io::Result<T>,
) -> io::Result<T> {
    let mut last_err: Option<io::Error> = None;
    for _ in 0..3 {
        let meta = load();
        match f(&meta) {
            Ok(v) => {
                if load() == meta {
                    return Ok(v);
                }
                last_err = Some(io::Error::new(io::ErrorKind::InvalidData, "log metadata changed while reading"));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "log metadata changed while reading")))
}

fn active_len_for(meta: &LogMeta, dir: &Path) -> io::Result<u64> {
    match std::fs::metadata(dir.join(seg_log_name(meta.active.id))) {
        Ok(m) => Ok(m.len()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

fn read_output_for_meta(dir: &Path, meta: &LogMeta, active_len: u64, since: u64, max: u64) -> io::Result<ReadPage> {
    let total = meta.active.start_offset + active_len;
    let oldest = meta.oldest_cursor();
    let start = since.clamp(oldest, total);
    let dropped = (since < oldest).then(|| oldest - since);
    let want = max.min(total - start);
    if want == 0 {
        return Ok(ReadPage { bytes: Vec::new(), cursor: start, next: start, oldest_cursor: oldest, total, dropped });
    }
    let mut buf = read_segments(dir, &suffix_segments(meta, active_len), start, want)?;
    let keep = if start + (buf.len() as u64) < total { utf8_safe_len(&buf) } else { buf.len() };
    buf.truncate(keep);
    Ok(ReadPage { bytes: buf, cursor: start, next: start + keep as u64, oldest_cursor: oldest, total, dropped })
}

/// Read up to `max` source bytes for `job.output`, clamping `since` to `[oldest_cursor, end]`.
/// Never splits a UTF-8 sequence at the end unless at the end of the log.
pub fn read_output(dir: &Path, since: u64, max: u64) -> io::Result<ReadPage> {
    with_meta_retry(dir, |meta| {
        let active_len = active_len_for(meta, dir)?;
        read_output_for_meta(dir, meta, active_len, since, max)
    })
}

/// Read one `job.output` page and its spec §13.2 masking context from one
/// snapshot. `None` means the context could not be read consistently after
/// retries, so the caller must return nothing rather than masking R alone.
pub fn read_output_with_context(
    dir: &Path,
    since: u64,
    max: u64,
    context_limit: u64,
) -> io::Result<(ReadPage, Option<MaskContext>)> {
    read_output_with_context_using(dir, since, max, context_limit, || LogMeta::load(dir))
}

fn read_output_with_context_using(
    dir: &Path,
    since: u64,
    max: u64,
    context_limit: u64,
    mut load: impl FnMut() -> LogMeta,
) -> io::Result<(ReadPage, Option<MaskContext>)> {
    let mut last_err: Option<io::Error> = None;
    let mut last_page: Option<ReadPage> = None;
    for _ in 0..3 {
        let meta = load();
        let active_len = match active_len_for(&meta, dir) {
            Ok(v) => v,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let page = match read_output_for_meta(dir, &meta, active_len, since, max) {
            Ok(p) => p,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let segs = segments_for_read(dir, &meta, active_len);
        let ctx = compute_mask_context(dir, &meta, &segs, page.total, page.cursor, page.next, context_limit);
        let meta_same = load() == meta;
        if meta_same && let Ok(c) = ctx {
            return Ok((page, Some(c)));
        }
        last_page = Some(page);
    }
    if let Some(page) = last_page {
        return Ok((page, None));
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("read_output_with_context failed")))
}

/// Read up to `max` bytes starting at `since`. Returns `(bytes, next_cursor)`.
pub fn read_from(dir: &Path, since: u64, max: u64) -> io::Result<(Vec<u8>, u64)> {
    let page = read_output(dir, since, max)?;
    Ok((page.bytes, page.next))
}

/// First `budget` bytes for `ViewMode::Head`, using the pinned head when rotated
/// and never concatenating across a gap (spec §13.2). Returns `(text, truncated)`.
pub fn head_view(dir: &Path, budget: u64) -> io::Result<(String, bool)> {
    with_meta_retry(dir, |meta| {
        let active_len = std::fs::metadata(dir.join(seg_log_name(meta.active.id))).map(|m| m.len()).unwrap_or(0);
        let total = meta.active.start_offset + active_len;
        if budget == 0 || total == 0 {
            return Ok((String::new(), total > 0));
        }
        let has_gap = meta.dropped() > 0;
        let (segments, readable_end) = if has_gap {
            let segs = if meta.head_len > 0 { vec![(HEAD_FILE.to_owned(), 0, meta.head_len)] } else { Vec::new() };
            (segs, meta.head_len)
        } else {
            (suffix_segments(meta, active_len), total)
        };
        let want = budget.min(readable_end);
        if want == 0 {
            return Ok((String::new(), total > 0));
        }
        let mut buf = read_segments(dir, &segments, 0, want)?;
        let keep = if (buf.len() as u64) < total { utf8_safe_len(&buf) } else { buf.len() };
        buf.truncate(keep);
        Ok((String::from_utf8_lossy(&buf).into_owned(), has_gap || (keep as u64) < total))
    })
}

/// Last `budget` bytes, starting at a line boundary when slicing into the tail.
/// Returns `(text, truncated)`.
pub fn tail_view(dir: &Path, budget: u64) -> (String, bool) {
    let s = stats(dir);
    if budget == 0 || s.total == 0 {
        return (String::new(), s.total > 0);
    }
    if s.total <= budget && s.dropped == 0 {
        let bytes = read_output(dir, 0, s.total).map(|p| p.bytes).unwrap_or_default();
        return (String::from_utf8_lossy(&bytes).into_owned(), false);
    }
    let start = s.total.saturating_sub(budget).max(s.oldest_cursor);
    let Ok(page) = read_output(dir, start, s.total - start) else {
        return (String::new(), true);
    };
    let bytes = page.bytes;
    let from = if start > s.oldest_cursor {
        match bytes.iter().position(|&b| b == b'\n') {
            Some(nl) if nl + 1 < bytes.len() => nl + 1,
            _ => bytes.iter().position(|&b| b & 0xC0 != 0x80).unwrap_or(bytes.len()),
        }
    } else {
        0
    };
    (String::from_utf8_lossy(&bytes[from..]).into_owned(), true)
}

/// Owned tagged chunk read from a job log region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedChunk {
    pub stream: u8,
    pub bytes: Vec<u8>,
}

/// Masking context for one region read, from the same metadata snapshot
/// (spec §13.2 "Region starts", "Region ends", "Consistency").
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaskContext {
    /// Up to 64 KiB before the region (gap context first after a rotation gap).
    pub prefix: Vec<u8>,
    /// True unless the prefix starts at byte 0 of the log; gap context is always cut.
    pub prefix_cut: bool,
    /// Up to 64 KiB of stored text after the region, when it ends before available output.
    pub suffix: Vec<u8>,
    /// True when available output continues past `suffix` (the 64 KiB limit or
    /// a rotation gap cut it), so a value opened in the window may close later.
    pub suffix_cut: bool,
    /// The region ends at the rotation gap (the pinned head): omit its last partial line.
    pub ends_at_gap: bool,
    /// JSON field scan state at the start of `prefix` (spec §13.2 JSON field state).
    pub json: Option<JsonScanState>,
}

/// One contiguous region of tagged chunks, ready for view rendering (spec §13.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRegion {
    /// One-based original line number of the first byte in this region.
    pub first_line: u64,
    /// Actual absolute start offset of the first byte in this region.
    pub start: u64,
    pub chunks: Vec<OwnedChunk>,
    /// Masking context from the same snapshot; `None` when it could not be read.
    pub context: Option<MaskContext>,
}

impl LogRegion {
    pub fn len_bytes(&self) -> u64 {
        self.chunks.iter().map(|c| c.bytes.len() as u64).sum()
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len_bytes() as usize);
        for chunk in &self.chunks {
            out.extend_from_slice(&chunk.bytes);
        }
        out
    }
}

/// Non-overlapping head and optional post-gap tail regions for views (spec §13.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewRegions {
    pub head: LogRegion,
    /// Present only when rotation created a gap between `head` and the rolling tail.
    pub tail: Option<LogRegion>,
    pub stats: Stats,
}

/// Read non-overlapping tagged regions for view rendering (spec §13.2).
/// Never duplicates overlapping bytes or concatenates across a rotated gap.
pub fn read_view_regions(dir: &Path) -> io::Result<ViewRegions> {
    with_meta_retry(dir, |meta| {
        let st = stats_for_meta(dir, meta);
        let active_len = active_len_for(meta, dir)?;
        let segs = segments_for_read(dir, meta, active_len);
        let mut tail_chunks = Vec::new();
        if let Some(prev) = &meta.prev {
            read_segment_chunks(
                dir,
                &seg_log_name(prev.id),
                &seg_idx_name(prev.id),
                prev.start_offset,
                &mut tail_chunks,
            )?;
        }
        read_segment_chunks(
            dir,
            &seg_log_name(meta.active.id),
            &seg_idx_name(meta.active.id),
            meta.active.start_offset,
            &mut tail_chunks,
        )?;

        let mut head_chunks = Vec::new();
        if meta.head_len > 0 {
            read_segment_chunks(dir, HEAD_FILE, HEAD_IDX_FILE, 0, &mut head_chunks)?;
        }
        if st.dropped == 0 {
            head_chunks.extend(tail_chunks);
            let head = region_context(dir, meta, &segs, st.total, 1, 0, head_chunks)?;
            Ok(ViewRegions { head, tail: None, stats: st })
        } else {
            let head = region_context(dir, meta, &segs, st.total, 1, 0, head_chunks)?;
            let tail = region_context(
                dir,
                meta,
                &segs,
                st.total,
                meta.tail_base_newlines() + 1,
                meta.tail_start(),
                tail_chunks,
            )?;
            Ok(ViewRegions { head, tail: Some(tail), stats: st })
        }
    })
}

fn read_segment_chunks(
    dir: &Path,
    log_name: &str,
    idx_name: &str,
    seg_start: u64,
    out: &mut Vec<OwnedChunk>,
) -> io::Result<()> {
    let data = match std::fs::read(dir.join(log_name)) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if data.is_empty() {
        return Ok(());
    }
    let idx = match std::fs::read(dir.join(idx_name)) {
        Ok(i) => i,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            out.push(OwnedChunk { stream: STDOUT, bytes: data });
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    for rec in idx.as_chunks::<RECORD>().0 {
        let off = u64::from_le_bytes([rec[0], rec[1], rec[2], rec[3], rec[4], rec[5], rec[6], rec[7]]);
        let len = u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]) as usize;
        let Some(local) = off.checked_sub(seg_start).and_then(|v| usize::try_from(v).ok()) else {
            continue;
        };
        let end = local.saturating_add(len).min(data.len());
        if local < end {
            out.push(OwnedChunk { stream: rec[12], bytes: data[local..end].to_vec() });
        }
    }
    Ok(())
}

/// Maximum bytes a view reads from the beginning and from the end of the
/// available output (spec §13.2).
pub const VIEW_EDGE_BYTES: u64 = 16 * 1024 * 1024;

struct ReadSegment {
    log: String,
    idx: String,
    start: u64,
    len: u64,
    base_newlines: u64,
}

fn segments_for_read(dir: &Path, meta: &LogMeta, active_len: u64) -> Vec<ReadSegment> {
    let mut segs = Vec::with_capacity(3);
    if meta.head_len > 0 {
        segs.push(ReadSegment {
            log: HEAD_FILE.to_owned(),
            idx: HEAD_IDX_FILE.to_owned(),
            start: 0,
            len: meta.head_len,
            base_newlines: 0,
        });
    }
    if let Some(prev) = &meta.prev {
        let log = seg_log_name(prev.id);
        let len = std::fs::metadata(dir.join(&log)).map(|m| m.len()).unwrap_or(prev.byte_len);
        segs.push(ReadSegment {
            log,
            idx: seg_idx_name(prev.id),
            start: prev.start_offset,
            len,
            base_newlines: prev.base_newlines,
        });
    }
    segs.push(ReadSegment {
        log: seg_log_name(meta.active.id),
        idx: seg_idx_name(meta.active.id),
        start: meta.active.start_offset,
        len: active_len,
        base_newlines: meta.active.base_newlines,
    });
    segs.sort_by_key(|s| s.start);
    segs
}

/// Read raw stored bytes in `[start, end)` from one metadata snapshot. The
/// range must not cross a rotation gap.
fn read_stored_raw(dir: &Path, segs: &[ReadSegment], start: u64, end: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(end.saturating_sub(start) as usize);
    let mut cursor = start;
    while cursor < end {
        let seg = segs
            .iter()
            .find(|s| cursor >= s.start && cursor < s.start.saturating_add(s.len))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "log range crosses a gap"))?;
        let stop = end.min(seg.start.saturating_add(seg.len));
        let mut file = File::open(dir.join(&seg.log))?;
        file.seek(SeekFrom::Start(cursor - seg.start))?;
        let mut buf = vec![0u8; (stop - cursor) as usize];
        file.read_exact(&mut buf)?;
        out.extend_from_slice(&buf);
        cursor = stop;
    }
    Ok(out)
}

enum JsonSource<'a> {
    Gap,
    Segment(&'a ReadSegment),
}

fn source_at<'a>(meta: &LogMeta, segs: &'a [ReadSegment], x: u64) -> Option<JsonSource<'a>> {
    if let Some(seg) = segs.iter().find(|s| x >= s.start && x < s.start.saturating_add(s.len)) {
        return Some(JsonSource::Segment(seg));
    }
    let oldest = meta.tail_start();
    let gap_start = oldest.saturating_sub(meta.gap_len);
    (meta.dropped() > 0 && meta.gap_len > 0 && x >= gap_start && x < oldest).then_some(JsonSource::Gap)
}

/// JSON field scan state at absolute offset `x`, read from the region `source` that holds `x`.
fn json_state_at(dir: &Path, meta: &LogMeta, source: JsonSource<'_>, x: u64) -> io::Result<Option<JsonScanState>> {
    if x == 0 {
        return Ok(Some(JsonScanState::new()));
    }
    match source {
        JsonSource::Gap => {
            let oldest = meta.tail_start();
            let gap_start = oldest.saturating_sub(meta.gap_len);
            checkpoint::gap_state_at(dir, meta.gap_seq, meta.gap_len, gap_start, x, meta.gap_json.as_deref())
        }
        JsonSource::Segment(seg) => checkpoint::covering_state(dir, &seg.log, seg.start, seg.len, x),
    }
}

/// Compute spec §13.2 masking context for `[start, end)` from one metadata snapshot.
fn compute_mask_context(
    dir: &Path,
    meta: &LogMeta,
    segs: &[ReadSegment],
    total: u64,
    start: u64,
    end: u64,
    limit: u64,
) -> io::Result<MaskContext> {
    let mut ctx = MaskContext::default();
    let oldest = meta.oldest_cursor();
    let has_gap = meta.dropped() > 0;
    let mut prefix_start = start;
    let mut explicit_source = None;
    if start > 0 && limit > 0 {
        if has_gap && start >= oldest {
            // Gap context is always cut (spec §13.2 rule 1).
            ctx.prefix_cut = true;
            let stored_take = (start - oldest).min(limit);
            let stored =
                if stored_take > 0 { read_stored_raw(dir, segs, start - stored_take, start)? } else { Vec::new() };
            let gap_need = limit - stored_take;
            if gap_need > 0 && meta.gap_len > 0 {
                let gap = read_gap_context(dir, meta)?;
                let take = gap.len().min(gap_need as usize);
                let skip = gap.len() - take;
                let mut prefix = Vec::with_capacity(take + stored.len());
                prefix.extend_from_slice(&gap[skip..]);
                prefix.extend_from_slice(&stored);
                ctx.prefix = prefix;
                prefix_start = oldest.saturating_sub(take as u64);
                if take > 0 {
                    explicit_source = Some(JsonSource::Gap);
                }
            } else {
                ctx.prefix = stored;
                prefix_start = start - stored_take;
            }
        } else {
            let take = start.min(limit);
            let ctx_start = start - take;
            ctx.prefix = read_stored_raw(dir, segs, ctx_start, start)?;
            ctx.prefix_cut = ctx_start > 0;
            prefix_start = ctx_start;
        }
    }
    ctx.json = if prefix_start == 0 {
        Some(JsonScanState::new())
    } else {
        match explicit_source.or_else(|| source_at(meta, segs, prefix_start)) {
            Some(source) => json_state_at(dir, meta, source, prefix_start)?,
            None => None,
        }
    };
    if end < total {
        if has_gap && end <= meta.head_len {
            if end == meta.head_len {
                ctx.ends_at_gap = true;
            } else {
                let hi = end.saturating_add(limit).min(meta.head_len);
                if hi > end {
                    ctx.suffix = read_stored_raw(dir, segs, end, hi)?;
                }
            }
        } else {
            let hi = end.saturating_add(limit).min(total);
            if hi > end {
                ctx.suffix = read_stored_raw(dir, segs, end, hi)?;
            }
        }
        ctx.suffix_cut = end.saturating_add(ctx.suffix.len() as u64) < total;
    }
    Ok(ctx)
}

fn region_context(
    dir: &Path,
    meta: &LogMeta,
    segs: &[ReadSegment],
    total: u64,
    first_line: u64,
    start: u64,
    chunks: Vec<OwnedChunk>,
) -> io::Result<LogRegion> {
    let end = start + chunks.iter().map(|c| c.bytes.len() as u64).sum::<u64>();
    // A context read failure blanks only this region (spec §13.2
    // Consistency); the other region of the same snapshot is returned as is.
    let context = compute_mask_context(dir, meta, segs, total, start, end, MASK_CONTEXT_BYTES).ok();
    Ok(LogRegion { first_line, start, chunks, context })
}

/// Read tagged chunks overlapping `[range_start, range_end)` without loading the
/// whole log. Segments never overlap, so clipped index records stay ordered.
fn read_range_chunks(
    dir: &Path,
    segs: &[ReadSegment],
    range_start: u64,
    range_end: u64,
) -> io::Result<Vec<OwnedChunk>> {
    let mut out = Vec::new();
    for seg in segs {
        let seg_end = seg.start.saturating_add(seg.len);
        let lo = range_start.max(seg.start);
        let hi = range_end.min(seg_end);
        if lo >= hi || seg.len == 0 {
            continue;
        }
        let mut log_file = match File::open(dir.join(&seg.log)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let log_len = log_file.metadata().map(|m| m.len()).unwrap_or(seg.len);
        let seg_end = seg_end.min(seg.start.saturating_add(log_len));
        let hi = hi.min(seg_end);
        if lo >= hi {
            continue;
        }
        let idx_path = dir.join(&seg.idx);
        if !idx_path.exists() {
            let bytes = read_file_range(&mut log_file, lo - seg.start, (hi - lo) as usize)?;
            if !bytes.is_empty() {
                out.push(OwnedChunk { stream: STDOUT, bytes });
            }
            continue;
        }
        for_each_idx_record(&idx_path, |rec| {
            let off = u64::from_le_bytes([rec[0], rec[1], rec[2], rec[3], rec[4], rec[5], rec[6], rec[7]]);
            let len = u64::from(u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]));
            let rec_end = off.saturating_add(len);
            let a = lo.max(off);
            let b = hi.min(rec_end);
            if a < b {
                let bytes = read_file_range(&mut log_file, a - seg.start, (b - a) as usize)?;
                if !bytes.is_empty() {
                    out.push(OwnedChunk { stream: rec[12], bytes });
                }
            }
            Ok(())
        })?;
    }
    Ok(out)
}

fn read_file_range(file: &mut File, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

fn count_newlines_prefix(path: &Path, limit: u64) -> io::Result<u64> {
    let mut file = File::open(path)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = limit;
    let mut count = 0u64;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        count += buf[..n].iter().filter(|&&b| b == b'\n').count() as u64;
        remaining -= n as u64;
    }
    Ok(count)
}

/// Cumulative newline count before absolute byte `offset` (spec §13.2 line
/// numbers are cumulative newlines + 1). Uses segment base counters and scans
/// only the prefix of the containing segment, with bounded memory.
fn newlines_before(dir: &Path, segs: &[ReadSegment], offset: u64) -> io::Result<u64> {
    let Some(seg) =
        segs.iter().filter(|s| s.start <= offset && offset <= s.start.saturating_add(s.len)).max_by_key(|s| s.start)
    else {
        return Ok(0);
    };
    let local = offset - seg.start;
    if local == 0 {
        return Ok(seg.base_newlines);
    }
    let count = count_newlines_prefix(&dir.join(&seg.log), local)?;
    Ok(seg.base_newlines + count)
}

/// Bounded view regions: read at most the first and the last 16 MiB of the
/// available output; bytes in between form a gap with unknown signal count
/// (spec §13.2). Never loads full rolling segments into memory.
pub fn read_view_bounded(dir: &Path) -> io::Result<ViewRegions> {
    read_view_bounded_with_edge(dir, VIEW_EDGE_BYTES)
}

fn read_view_bounded_with_edge(dir: &Path, edge: u64) -> io::Result<ViewRegions> {
    read_view_bounded_using(dir, edge, || LogMeta::load(dir))
}

fn read_view_bounded_using(dir: &Path, edge: u64, mut load: impl FnMut() -> LogMeta) -> io::Result<ViewRegions> {
    with_meta_retry_using(&mut load, |meta| {
        let active_len = active_len_for(meta, dir)?;
        let st = stats_for_meta(dir, meta);
        let segs = segments_for_read(dir, meta, active_len);
        let total = meta.active.start_offset + active_len;
        if meta.dropped() == 0 {
            if total <= edge.saturating_mul(2) {
                let chunks = read_range_chunks(dir, &segs, 0, total)?;
                let head = region_context(dir, meta, &segs, total, 1, 0, chunks)?;
                return Ok(ViewRegions { head, tail: None, stats: st });
            }
            let head_chunks = read_range_chunks(dir, &segs, 0, edge)?;
            let tail_start = total - edge;
            let tail_chunks = read_range_chunks(dir, &segs, tail_start, total)?;
            let tail_line = newlines_before(dir, &segs, tail_start)?.saturating_add(1);
            let head = region_context(dir, meta, &segs, total, 1, 0, head_chunks)?;
            let tail = region_context(dir, meta, &segs, total, tail_line, tail_start, tail_chunks)?;
            return Ok(ViewRegions { head, tail: Some(tail), stats: st });
        }
        let head_end = meta.head_len.min(edge);
        let head_chunks = if head_end > 0 { read_range_chunks(dir, &segs, 0, head_end)? } else { Vec::new() };
        let available_tail_start = meta.tail_start();
        let tail_start =
            if total.saturating_sub(available_tail_start) > edge { total - edge } else { available_tail_start }
                .max(available_tail_start)
                .min(total);
        let tail_chunks =
            if tail_start < total { read_range_chunks(dir, &segs, tail_start, total)? } else { Vec::new() };
        let tail_line = newlines_before(dir, &segs, tail_start)?.saturating_add(1);
        let head = region_context(dir, meta, &segs, total, 1, 0, head_chunks)?;
        let tail = region_context(dir, meta, &segs, total, tail_line, tail_start, tail_chunks)?;
        Ok(ViewRegions { head, tail: Some(tail), stats: st })
    })
}

/// Ordered list of contiguous readable suffix segments `(filename, start_offset, byte_len)`.
fn suffix_segments(meta: &LogMeta, active_len: u64) -> Vec<(String, u64, u64)> {
    let mut segs = Vec::with_capacity(3);
    if meta.dropped() == 0 && meta.head_len > 0 {
        segs.push((HEAD_FILE.to_owned(), 0, meta.head_len));
    }
    if let Some(prev) = &meta.prev {
        segs.push((seg_log_name(prev.id), prev.start_offset, prev.byte_len));
    }
    if active_len > 0 {
        segs.push((seg_log_name(meta.active.id), meta.active.start_offset, active_len));
    }
    segs
}

fn read_segments(dir: &Path, segments: &[(String, u64, u64)], start: u64, want: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(want as usize);
    let (end, mut cursor) = (start + want, start);
    for (name, seg_start, seg_len) in segments {
        let seg_end = seg_start + seg_len;
        if cursor >= end {
            break;
        }
        if cursor >= seg_end || end <= *seg_start {
            continue;
        }
        let to_read = (end.min(seg_end) - cursor) as usize;
        let mut f = File::open(dir.join(name))?;
        f.seek(SeekFrom::Start(cursor - seg_start))?;
        let base = out.len();
        out.resize(base + to_read, 0);
        let mut filled = 0;
        while filled < to_read {
            let n = f.read(&mut out[base + filled..base + to_read])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        out.truncate(base + filled);
        cursor += filled as u64;
        if filled < to_read {
            break;
        }
    }
    Ok(out)
}

fn scan_log_file(path: &Path) -> (u64, u64) {
    scan_log_file_from(path, 0)
}

fn scan_log_file_from(path: &Path, start: u64) -> (u64, u64) {
    let Ok(mut f) = File::open(path) else { return (0, 0) };
    if start > 0 && f.seek(SeekFrom::Start(start)).is_err() {
        return (0, 0);
    }
    let mut buf = vec![0u8; 64 * 1024];
    let (mut bytes, mut lines) = (0u64, 0u64);
    while let Ok(n) = f.read(&mut buf) {
        if n == 0 {
            break;
        }
        bytes += n as u64;
        lines += buf[..n].iter().filter(|&&b| b == b'\n').count() as u64;
    }
    (bytes, lines)
}

fn for_each_idx_record(path: &Path, f: impl FnMut(&[u8; RECORD]) -> io::Result<()>) -> io::Result<()> {
    for_each_idx_record_from(path, 0, f)
}

fn for_each_idx_record_from(
    path: &Path,
    start: u64,
    mut f: impl FnMut(&[u8; RECORD]) -> io::Result<()>,
) -> io::Result<()> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if start > 0 {
        file.seek(SeekFrom::Start(start))?;
    }
    let mut buf = vec![0u8; RECORD * 1024];
    let mut carry = 0usize;
    loop {
        let n = file.read(&mut buf[carry..])?;
        let filled = carry + n;
        let full = (filled / RECORD) * RECORD;
        for rec in buf[..full].as_chunks::<RECORD>().0 {
            f(rec)?;
        }
        carry = filled - full;
        if carry > 0 {
            buf.copy_within(full..filled, 0);
        }
        if n == 0 {
            break;
        }
    }
    Ok(())
}

fn scan_idx_file(path: &Path) -> (u64, u64) {
    scan_idx_file_from(path, 0)
}

fn scan_idx_file_from(path: &Path, start: u64) -> (u64, u64) {
    let (mut stdout, mut stderr) = (0u64, 0u64);
    let _ = for_each_idx_record_from(path, start, |rec| {
        let len = u64::from(u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]));
        match rec[12] {
            STDOUT => stdout += len,
            STDERR => stderr += len,
            _ => {}
        }
        Ok(())
    });
    (stdout, stderr)
}

/// Length of the longest prefix that does not end inside a UTF-8 sequence.
fn utf8_safe_len(buf: &[u8]) -> usize {
    let n = buf.len();
    for back in 1..=3.min(n) {
        let b = buf[n - back];
        if b & 0xC0 == 0x80 {
            continue;
        }
        let need = match b {
            0x00..=0x7F => 1,
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => 1,
        };
        return if need > back { n - back } else { n };
    }
    n
}

#[cfg(test)]
mod tests;
