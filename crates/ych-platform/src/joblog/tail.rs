//! Bounded read of the end of a job log, for `awaiting_input` (spec §12.10,
//! W0-04). Finds the end from file sizes (no scan), then reads at most `max`
//! bytes of output and one index record, never the view windows, so its
//! cost does not grow with the log.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use super::{LogMeta, RECORD, read_output, seg_idx_name, seg_log_name};

/// Cursor of the end of the log from file sizes alone (no scan): cheap
/// enough to poll (spec §19 `job` conditions, W0-04).
pub fn end_cursor(dir: &Path) -> u64 {
    let meta = LogMeta::load(dir);
    let active = std::fs::metadata(dir.join(seg_log_name(meta.active.id))).map(|m| m.len()).unwrap_or(0);
    meta.active.start_offset + active
}

/// The end of a job's output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tail {
    /// The last `min(max, total)` bytes of output (raw, both streams).
    pub bytes: Vec<u8>,
    /// More output precedes `bytes`.
    pub cut: bool,
    /// The output is empty or its last byte is a line feed.
    pub ends_with_lf: bool,
    /// Unix ms of the last output record, if the active segment has one;
    /// else the modification time of its index file (written at rotation).
    pub last_ms: Option<u64>,
}

/// See [`Tail`]. Errors only for I/O other than missing files. The end is
/// [`end_cursor`] (file sizes only, never [`super::stats`], which reads the
/// whole active segment): spec §12.10 bounds every evaluation.
pub fn tail(dir: &Path, max: u64) -> io::Result<Tail> {
    let end = end_cursor(dir);
    if end == 0 {
        return Ok(Tail { ends_with_lf: true, ..Tail::default() });
    }
    // `read_output` clamps the start to the oldest available byte and reads
    // only the requested range. Output that arrived after `end` is not part
    // of this tail; the job was not quiet then anyway.
    let page = read_output(dir, end.saturating_sub(max), max)?;
    let ends_with_lf = page.bytes.last() == Some(&b'\n');
    Ok(Tail { cut: page.cursor > 0, ends_with_lf, last_ms: last_record_ms(dir)?, bytes: page.bytes })
}

fn last_record_ms(dir: &Path) -> io::Result<Option<u64>> {
    let path = dir.join(seg_idx_name(LogMeta::load(dir).active.id));
    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let len = file.metadata()?.len();
    let whole = len / RECORD as u64 * RECORD as u64;
    if whole == 0 {
        let mtime = file.metadata()?.modified()?;
        return Ok(mtime.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_millis() as u64));
    }
    let mut rec = [0u8; RECORD];
    file.seek(SeekFrom::Start(whole - RECORD as u64))?;
    file.read_exact(&mut rec)?;
    Ok(Some(u64::from_le_bytes(rec[13..21].try_into().map_err(io::Error::other)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::joblog::{STDERR, STDOUT, Writer, stats};

    fn temp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ych-tail-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    #[test]
    fn empty_log() -> io::Result<()> {
        let d = temp("empty");
        assert_eq!(end_cursor(&d), 0);
        let t = tail(&d, 4096)?;
        assert!(t.bytes.is_empty() && t.ends_with_lf && !t.cut && t.last_ms.is_none());
        Ok(())
    }

    #[test]
    fn bounded_tail_and_last_record_time() -> io::Result<()> {
        let d = temp("big");
        let mut w = Writer::create(&d)?;
        let line = vec![b'x'; 1000];
        for _ in 0..100 {
            w.append(STDOUT, &line)?;
            w.append(STDOUT, b"\n")?;
        }
        w.append(STDERR, b"Continue? [y/N] ")?;
        drop(w);
        assert_eq!(end_cursor(&d), stats(&d).total);
        let t = tail(&d, 4096)?;
        assert_eq!(t.bytes.len(), 4096);
        assert!(t.cut && !t.ends_with_lf);
        assert!(t.bytes.ends_with(b"Continue? [y/N] "));
        let now = crate::now_ms();
        assert!(t.last_ms.is_some_and(|ms| ms <= now && now - ms < 60_000), "{:?}", t.last_ms);
        Ok(())
    }

    /// The tail never scans the log: an active segment made 64 GiB long
    /// (sparse, all zeros) is answered from its last 4 KiB at once, where a
    /// scan would read all of it (PR #48 review 3).
    #[cfg(unix)]
    #[test]
    fn tail_cost_does_not_grow_with_the_log() -> io::Result<()> {
        let d = temp("sparse");
        let mut w = Writer::create(&d)?;
        w.append(STDOUT, b"first line\n")?;
        drop(w);
        let active = d.join(seg_log_name(LogMeta::load(&d).active.id));
        std::fs::OpenOptions::new().write(true).open(&active)?.set_len(64 << 30)?;
        let started = std::time::Instant::now();
        let t = tail(&d, 4096)?;
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(2), "tail took {took:?}");
        assert_eq!(t.bytes.len(), 4096);
        assert!(t.bytes.iter().all(|&b| b == 0) && t.cut && !t.ends_with_lf);
        assert_eq!(end_cursor(&d), 64 << 30);
        std::fs::remove_dir_all(&d)?;
        Ok(())
    }
}
