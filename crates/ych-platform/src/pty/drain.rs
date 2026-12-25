//! Draining the terminal output FIFO at the end of a job (spec §12.12).

use std::fs::File;
use std::io::{self, Read};
use std::time::{Duration, Instant};

/// Stop draining when no byte arrived for this long.
pub const DRAIN_IDLE: Duration = Duration::from_secs(2);
/// Stop draining at the latest after this long.
pub const DRAIN_TOTAL: Duration = Duration::from_secs(10);
const DRAIN_POLL: Duration = Duration::from_millis(5);

/// Close the shim's own FIFO write end (`writer`) and read `reader` (the
/// non-blocking read end) to EOF, passing all bytes read to `on_bytes` in
/// order. Returns `Ok(true)` when EOF was reached and `Ok(false)` when
/// draining stopped after [`DRAIN_IDLE`] without a byte or [`DRAIN_TOTAL`]
/// in all (spec §12.12: the output pipe is read to its end; stopping early
/// sets `out.incomplete`).
pub fn drain(
    reader: &mut File,
    writer: Option<File>,
    mut on_bytes: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<bool> {
    drop(writer);
    let started = Instant::now();
    let total_at = started + DRAIN_TOTAL;
    let mut last = started;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // The 10 s total bound is checked on every iteration, including
        // right after a successful read that keeps resetting the idle timer
        // (card P3-04, PR #70 ruling M9).
        let now = Instant::now();
        if now >= total_at {
            return Ok(false);
        }
        match reader.read(&mut buf) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                last = Instant::now();
                on_bytes(&buf[..n])?;
                if last >= total_at {
                    return Ok(false);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let now = Instant::now();
                let idle_at = last + DRAIN_IDLE;
                if now >= idle_at || now >= total_at {
                    return Ok(false);
                }
                let sleep = DRAIN_POLL.min(idle_at - now).min(total_at - now);
                std::thread::sleep(sleep.max(Duration::from_millis(1)));
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use super::drain;

    fn temp_fifo(tag: &str) -> (PathBuf, PathBuf) {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ych-pty-drain-{tag}-{}-{}-{}",
            std::process::id(),
            crate::now_ms(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let fifo = dir.join("pty.fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).expect("mkfifo");
        (dir, fifo)
    }

    fn open_reader(fifo: &PathBuf) -> File {
        OpenOptions::new().read(true).custom_flags(nix::libc::O_NONBLOCK).open(fifo).expect("open FIFO read end")
    }

    fn open_writer(fifo: &PathBuf) -> File {
        OpenOptions::new().write(true).custom_flags(nix::libc::O_NONBLOCK).open(fifo).expect("open FIFO write end")
    }

    /// Another thread keeps a write end open: draining closes the shim's own
    /// write end but sees no EOF and returns "not EOF" after 2 s with no
    /// byte.
    #[test]
    fn drain_without_eof_returns_not_eof_after_two_seconds() {
        let (dir, fifo) = temp_fifo("no-eof");
        let mut reader = open_reader(&fifo);
        let own_writer = open_writer(&fifo);
        let held_writer = open_writer(&fifo);
        let started = Instant::now();
        let mut bytes = Vec::new();
        let eof = drain(&mut reader, Some(own_writer), |chunk| {
            bytes.extend_from_slice(chunk);
            Ok(())
        })
        .expect("drain");
        let elapsed = started.elapsed();
        assert!(!eof, "another writer is still open: must not report EOF");
        assert!(bytes.is_empty(), "no byte was written");
        assert!(elapsed >= Duration::from_millis(1900), "returned too early: {elapsed:?}");
        assert!(elapsed < Duration::from_millis(3500), "returned too late: {elapsed:?}");
        drop(held_writer);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Card P3-04 (T8): a writer that keeps writing a byte every 100 ms and
    /// never closes keeps the idle timer reset; the 10 s total bound still
    /// stops the drain (between 9.5 s and 11 s) and reports "not EOF".
    #[test]
    fn drain_stops_at_total_deadline_while_bytes_keep_arriving() {
        let (dir, fifo) = temp_fifo("total");
        let mut reader = open_reader(&fifo);
        let own_writer = open_writer(&fifo);
        let sender = open_writer(&fifo);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let mut sender = sender;
            while !stop_thread.load(Ordering::SeqCst) {
                if sender.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let started = Instant::now();
        let mut count = 0usize;
        let eof = drain(&mut reader, Some(own_writer), |chunk| {
            count += chunk.len();
            Ok(())
        })
        .expect("drain");
        let elapsed = started.elapsed();
        stop.store(true, Ordering::SeqCst);
        handle.join().expect("writer thread");
        assert!(!eof, "the writer never closed: drain must report not EOF");
        assert!(count > 0, "bytes arrived during the drain");
        assert!(elapsed >= Duration::from_millis(9500), "returned too early: {elapsed:?}");
        assert!(elapsed <= Duration::from_secs(11), "returned too late: {elapsed:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A writer that writes its bytes and closes its end: draining reaches
    /// EOF and delivers every byte in order.
    #[test]
    fn drain_reaches_eof_with_all_bytes() {
        let (dir, fifo) = temp_fifo("eof");
        let mut reader = open_reader(&fifo);
        let own_writer = open_writer(&fifo);
        let sender = open_writer(&fifo);
        let handle = std::thread::spawn(move || {
            let mut sender = sender;
            sender.write_all(b"first line\n-second line\n").expect("write FIFO");
            drop(sender);
        });
        let started = Instant::now();
        let mut bytes = Vec::new();
        let eof = drain(&mut reader, Some(own_writer), |chunk| {
            bytes.extend_from_slice(chunk);
            Ok(())
        })
        .expect("drain");
        let elapsed = started.elapsed();
        handle.join().expect("writer thread");
        assert!(eof, "the only other writer closed: EOF must be reported");
        assert_eq!(bytes, b"first line\n-second line\n");
        assert!(elapsed < Duration::from_secs(1), "EOF drain took {elapsed:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
