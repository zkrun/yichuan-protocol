//! Delivery of `job.input` records by the shim (spec §12.9, ADR-0016).
//! Card P3-01 implements [`run`] and the pipe sink; P3-04 adds a terminal
//! sink. The daemon appends to `input.jsonl` and writes `input.commit`; the
//! shim only reads them and writes `input.ack`. A record above
//! `input.commit.n` is never delivered, even if its line is complete.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use ych_proto::interact::InputKind;

use crate::{INPUT_ACK, INPUT_COMMIT, INPUT_LOG, InputAck, InputCommit, InputRecord, now_ms};

/// How often the delivery loop looks at `input.commit` and `input.jsonl`
/// (the card requires at most 50 ms).
const POLL: Duration = Duration::from_millis(10);

/// How long [`lock_secrets_shared`] retries the shared lock of the private
/// secrets directory while `ych secret set` holds its short exclusive lock.
#[cfg(target_os = "linux")]
const SECRETS_LOCK_WAIT: Duration = Duration::from_secs(1);
#[cfg(target_os = "linux")]
const SECRETS_LOCK_POLL: Duration = Duration::from_millis(10);

/// Where delivered input goes: the stdin pipe (P3-01) or the terminal (P3-04).
pub trait Sink {
    /// Write bytes verbatim (`text` items, a secret's value). A terminal
    /// sink must not put `data` in any process's argv or environment
    /// (spec §12.9): `tmux load-buffer -` on stdin, then `paste-buffer -d -r`.
    fn bytes(&mut self, data: &[u8]) -> io::Result<()>;
    /// End of line (`line` and `secret` items): `\n` on a pipe, Enter on a terminal.
    fn end_of_line(&mut self) -> io::Result<()>;
    /// One key of spec §12.9 (terminals; the daemon never sends keys to pipes).
    fn key(&mut self, name: &str) -> io::Result<()>;
    /// Close the input (`eof`, pipes only).
    fn close(&mut self) -> io::Result<()>;
}

/// The stdin pipe sink of a `stdin: "pipe"` job: bytes go to the child's
/// pipe, `close` drops the write end (the child sees end of file).
#[derive(Debug)]
pub struct PipeSink {
    stdin: Option<std::process::ChildStdin>,
}

impl PipeSink {
    pub fn new(stdin: std::process::ChildStdin) -> Self {
        Self { stdin: Some(stdin) }
    }
}

impl Sink for PipeSink {
    fn bytes(&mut self, data: &[u8]) -> io::Result<()> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "input pipe is closed"));
        };
        stdin.write_all(data)
    }

    fn end_of_line(&mut self) -> io::Result<()> {
        self.bytes(b"\n")
    }

    fn key(&mut self, _name: &str) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "key items are for terminal jobs"))
    }

    fn close(&mut self) -> io::Result<()> {
        self.stdin.take();
        Ok(())
    }
}

/// Shared lock of the private secrets directory, retrying for up to 1 s
/// while `ych secret set` briefly holds its exclusive lock (M6).
pub fn lock_secrets_shared(state_dir: &Path) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        use crate::shim::sudo;
        let dir = sudo::private_dir(state_dir)?;
        let deadline = std::time::Instant::now() + SECRETS_LOCK_WAIT;
        loop {
            match dir.try_lock_shared() {
                Ok(()) => return Ok(dir),
                Err(fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(SECRETS_LOCK_POLL);
                }
                Err(fs::TryLockError::WouldBlock) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "secrets directory is locked"));
                }
                Err(fs::TryLockError::Error(e)) => return Err(e),
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = state_dir;
        Err(io::Error::new(io::ErrorKind::Unsupported, "secrets need Linux"))
    }
}

/// Deliver the records of `<dir>/input.jsonl` that follow `input.ack` and
/// are covered by `input.commit`, in order of `n`, to `sink`, publishing `input.ack` (atomic) after each
/// record; `secret` items are read from `<state_dir>/secrets/<name>` at
/// delivery. Returns when `stop()` is true or a closed ack (`eof`, `broken`
/// or `secret`) was written. Transient I/O errors are retried on the next
/// poll; a failed ack write is retried without delivering the record again.
pub fn run(dir: &Path, state_dir: &Path, sink: &mut dyn Sink, stop: &dyn Fn() -> bool) -> io::Result<()> {
    let ack_path = dir.join(INPUT_ACK);
    let commit_path = dir.join(INPUT_COMMIT);
    let log_path = dir.join(INPUT_LOG);

    let mut started = false;
    let mut delivered_n = 0u64;
    let mut cursor = 0u64;
    let mut pending_ack: Option<InputAck> = None;

    loop {
        if stop() {
            if let Some(ack) = pending_ack.take() {
                let _ = write_json_atomic_named(&ack_path, &ack);
            }
            return Ok(());
        }
        if let Some(ack) = pending_ack.take() {
            match write_json_atomic_named(&ack_path, &ack) {
                Ok(()) => {
                    if ack.closed.is_some() {
                        return Ok(());
                    }
                }
                Err(_) => {
                    pending_ack = Some(ack);
                    std::thread::sleep(POLL);
                    continue;
                }
            }
        }
        if !started {
            // Read input.ack once at startup (this process is its only writer
            // afterwards); never fall back to n=0 on a transient error.
            match read_state::<InputAck>(&ack_path) {
                Ok(Some(ack)) => {
                    if ack.closed.is_some() {
                        return Ok(());
                    }
                    delivered_n = ack.n;
                }
                Ok(None) => delivered_n = 0,
                Err(_) => {
                    std::thread::sleep(POLL);
                    continue;
                }
            }
            match cursor_after_record(&log_path, delivered_n) {
                Ok(after) => cursor = after.unwrap_or(0),
                Err(_) => {
                    std::thread::sleep(POLL);
                    continue;
                }
            }
            started = true;
        }
        let commit: InputCommit = match read_state(&commit_path) {
            Ok(Some(commit)) => commit,
            Ok(None) => InputCommit::default(),
            Err(_) => {
                std::thread::sleep(POLL);
                continue;
            }
        };
        let want_n = delivered_n + 1;
        match next_record(&log_path, cursor, want_n, commit.n) {
            Ok(Some((record, next_cursor))) => {
                let eof = record.items.iter().any(|item| matches!(item.kind(), Ok(InputKind::Eof)));
                match deliver(state_dir, sink, &record) {
                    None => {
                        cursor = next_cursor;
                        delivered_n = record.n;
                        pending_ack =
                            Some(InputAck { n: record.n, t: now_ms(), closed: eof.then(|| "eof".to_owned()) });
                    }
                    Some(closed) => {
                        let _ = sink.close();
                        pending_ack = Some(InputAck { n: delivered_n, t: now_ms(), closed: Some(closed.to_owned()) });
                    }
                }
                continue;
            }
            Ok(None) => {
                // A complete committed line at the cursor that is not `want_n`
                // should not happen; rescan from the start once as a fallback.
                if want_n <= commit.n
                    && let Ok(Some((record, _))) = record_at(&log_path, cursor)
                    && record.n <= commit.n
                    && record.n != want_n
                    && let Ok(Some((_, start, _))) = scan_record(&log_path, want_n)
                {
                    cursor = start;
                    continue;
                }
                std::thread::sleep(POLL);
            }
            Err(_) => std::thread::sleep(POLL),
        }
    }
}

/// Deliver one record's items in order; `Some("broken")` / `Some("secret")`
/// means delivery stopped for good (the record is not acknowledged).
fn deliver(state_dir: &Path, sink: &mut dyn Sink, record: &InputRecord) -> Option<&'static str> {
    for item in &record.items {
        let Ok(kind) = item.kind() else { return Some("broken") };
        let result = match kind {
            InputKind::Text(text) => sink.bytes(text.as_bytes()),
            InputKind::Line(line) => sink.bytes(line.as_bytes()).and_then(|()| sink.end_of_line()),
            InputKind::Secret(name) => match read_delivery_secret(state_dir, name) {
                Ok(value) => sink.bytes(value.as_bytes()).and_then(|()| sink.end_of_line()),
                Err(_) => return Some("secret"),
            },
            InputKind::Key(name) => sink.key(name),
            InputKind::Eof => sink.close(),
        };
        if result.is_err() {
            return Some("broken");
        }
    }
    None
}

/// Read a registered secret for delivery, under the shared lock of the
/// private secrets directory (spec §12.9, §14).
fn read_delivery_secret(state_dir: &Path, name: &str) -> io::Result<String> {
    #[cfg(target_os = "linux")]
    {
        use crate::shim::sudo;
        let _lock = lock_secrets_shared(state_dir)?;
        sudo::read_secret(&state_dir.join("secrets").join(name))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state_dir, name);
        Err(io::Error::new(io::ErrorKind::Unsupported, "secrets need Linux"))
    }
}

/// Read one of the small state files; `Ok(None)` means it does not exist
/// yet (the default), while a real I/O or parse error is returned so the
/// caller can retry on the next poll.
fn read_state<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    serde_json::from_slice(&bytes).map(Some).map_err(io::Error::other)
}

/// The next record covered by `input.commit` at `cursor` when it is exactly
/// `want_n`. An incomplete line, an uncommitted record (`n > commit_n`) or
/// another `n` leaves the cursor unchanged (`None`).
fn next_record(path: &Path, cursor: u64, want_n: u64, commit_n: u64) -> io::Result<Option<(InputRecord, u64)>> {
    if want_n > commit_n {
        return Ok(None);
    }
    let Some((record, next_cursor)) = record_at(path, cursor)? else { return Ok(None) };
    if record.n > commit_n || record.n != want_n {
        return Ok(None);
    }
    Ok(Some((record, next_cursor)))
}

/// The complete line at `cursor` (ignoring an incomplete trailing line) and
/// the cursor just after it.
fn record_at(path: &Path, cursor: u64) -> io::Result<Option<(InputRecord, u64)>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    file.seek(SeekFrom::Start(cursor))?;
    let mut line = Vec::new();
    BufReader::new(file).read_until(b'\n', &mut line)?;
    if !line.ends_with(b"\n") {
        return Ok(None);
    }
    let Ok(record) = serde_json::from_slice::<InputRecord>(&line[..line.len() - 1]) else { return Ok(None) };
    Ok(Some((record, cursor + line.len() as u64)))
}

/// Scan `input.jsonl` from the start for the complete line with record `n`;
/// returns the record, its start offset and the cursor after it.
fn scan_record(path: &Path, n: u64) -> io::Result<Option<(InputRecord, u64, u64)>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut start = 0usize;
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let end = start + line.len();
        if line.ends_with(b"\n")
            && let Ok(record) = serde_json::from_slice::<InputRecord>(&line[..line.len() - 1])
            && record.n == n
        {
            return Ok(Some((record, start as u64, end as u64)));
        }
        start = end;
    }
    Ok(None)
}

/// The cursor just after the complete line of record `delivered_n` (0 when
/// nothing was delivered yet).
fn cursor_after_record(path: &Path, delivered_n: u64) -> io::Result<Option<u64>> {
    if delivered_n == 0 {
        return Ok(Some(0));
    }
    Ok(scan_record(path, delivered_n)?.map(|(_, _, next)| next))
}

/// Atomic JSON write with a dedicated temporary name (`<file>.tmp`), so
/// `input.ack` and `input.commit` never share a temporary file (unlike
/// `with_extension("tmp")` on names that contain a dot).
fn write_json_atomic_named<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(&serde_json::to_vec(value).map_err(io::Error::other)?)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Instant;

    use ych_proto::interact::InputItem;

    use super::*;

    fn temp_dir(tag: &str) -> io::Result<PathBuf> {
        let dir = std::env::temp_dir().join(format!("ych-input-{tag}-{}-{}", std::process::id(), now_ms()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn record(n: u64, line: &str) -> InputRecord {
        InputRecord {
            n,
            key: format!("{n:026}"),
            by: "bearer:t".into(),
            client: "t".into(),
            body_sha256: "x".into(),
            items: vec![InputItem { line: Some(line.into()), ..Default::default() }],
            t: 1,
            after_seq: 0,
        }
    }

    fn write_log(path: &Path, records: &[InputRecord]) -> io::Result<()> {
        let mut file = OpenOptions::new().create(true).truncate(true).write(true).open(path)?;
        for record in records {
            serde_json::to_writer(&mut file, record).map_err(io::Error::other)?;
            file.write_all(b"\n")?;
        }
        file.sync_all()
    }

    #[derive(Clone, Default)]
    struct Recorded(Arc<Mutex<Vec<u8>>>);

    impl Sink for Recorded {
        fn bytes(&mut self, data: &[u8]) -> io::Result<()> {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(data);
            Ok(())
        }
        fn end_of_line(&mut self) -> io::Result<()> {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).push(b'\n');
            Ok(())
        }
        fn key(&mut self, _name: &str) -> io::Result<()> {
            Ok(())
        }
        fn close(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// M4: an incomplete line is not consumed, a record above `input.commit`
    /// is not consumed, and a deliverable record advances the cursor past
    /// its complete line.
    #[test]
    fn next_record_waits_for_complete_committed_line_and_advances_cursor() -> io::Result<()> {
        let dir = temp_dir("next")?;
        let path = dir.join(INPUT_LOG);
        let r1 = record(1, "a");
        let line1 = serde_json::to_vec(&r1).map_err(io::Error::other)?;
        fs::write(&path, &line1[..line1.len() / 2])?;
        assert!(next_record(&path, 0, 1, 5)?.is_none(), "an incomplete line must not be consumed");
        write_log(&path, &[record(1, "a"), record(2, "b")])?;
        assert!(next_record(&path, 0, 2, 1)?.is_none(), "a record above input.commit must not be consumed");
        let (got, next) = next_record(&path, 0, 1, 2)?.ok_or_else(|| io::Error::other("record 1"))?;
        assert_eq!(got.n, 1);
        assert_eq!(next, line1.len() as u64 + 1);
        let (got, end) = next_record(&path, next, 2, 2)?.ok_or_else(|| io::Error::other("record 2"))?;
        assert_eq!(got.n, 2);
        assert_eq!(end, fs::metadata(&path)?.len());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// M3: when the ack cannot be written the record is never delivered
    /// again; once the ack path works the ack reaches n=1 and the sink has
    /// exactly one copy of the bytes.
    #[test]
    fn ack_write_retry_never_redelivers() -> io::Result<()> {
        let dir = temp_dir("ack-retry")?;
        write_log(&dir.join(INPUT_LOG), &[record(1, "once")])?;
        crate::write_json_atomic(&dir.join(INPUT_COMMIT), &InputCommit { n: 1 })?;
        // A directory at input.ack.tmp makes every ack write fail.
        let tmp = dir.join("input.ack.tmp");
        fs::create_dir(&tmp)?;
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Recorded::default();
        let (dir2, stop2, sink) = (dir.clone(), Arc::clone(&stop), seen.clone());
        let (done_tx, done_rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut sink = sink;
            let result = run(&dir2, &dir2, &mut sink, &|| stop2.load(Ordering::SeqCst));
            let _ = done_tx.send(result);
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while seen.0.lock().unwrap_or_else(|e| e.into_inner()).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(*seen.0.lock().unwrap_or_else(|e| e.into_inner()), b"once\n", "record was not delivered");
        // Several retry rounds while the ack still cannot be written.
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(*seen.0.lock().unwrap_or_else(|e| e.into_inner()), b"once\n", "record was delivered again");
        assert!(!dir.join(INPUT_ACK).exists(), "ack was written while input.ack.tmp was a directory");
        fs::remove_dir(&tmp)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(ack) = read_state::<InputAck>(&dir.join(INPUT_ACK))
                && let Some(ack) = ack
                && ack.n == 1
            {
                break;
            }
            if Instant::now() >= deadline {
                stop.store(true, Ordering::SeqCst);
                let _ = handle.join();
                return Err(io::Error::other("ack was not written after input.ack.tmp was removed"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(100));
        stop.store(true, Ordering::SeqCst);
        done_rx.recv_timeout(Duration::from_secs(5)).map_err(|_| io::Error::other("run did not stop"))??;
        handle.join().map_err(|_| io::Error::other("delivery thread panicked"))?;
        assert_eq!(*seen.0.lock().unwrap_or_else(|e| e.into_inner()), b"once\n", "record was delivered again");
        let ack: InputAck = read_state(&dir.join(INPUT_ACK))?.ok_or_else(|| io::Error::other("missing ack"))?;
        assert_eq!(ack.n, 1);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// M4: 2000 committed records are all delivered exactly once, in order.
    #[test]
    fn delivers_two_thousand_records_in_order() -> io::Result<()> {
        let dir = temp_dir("many")?;
        let records: Vec<InputRecord> = (1..=2000u64).map(|n| record(n, &format!("{n:04}"))).collect();
        write_log(&dir.join(INPUT_LOG), &records)?;
        crate::write_json_atomic(&dir.join(INPUT_COMMIT), &InputCommit { n: 2000 })?;
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Recorded::default();
        let (dir2, stop2, sink) = (dir.clone(), Arc::clone(&stop), seen.clone());
        let (done_tx, done_rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut sink = sink;
            let result = run(&dir2, &dir2, &mut sink, &|| stop2.load(Ordering::SeqCst));
            let _ = done_tx.send(result);
        });
        // Each record syncs a file, so the total depends on the disk (15 s to
        // over 60 s on Windows runners): only a standstill is a failure.
        let (mut acked, mut progress) = (0, Instant::now());
        loop {
            if let Ok(Some(ack)) = read_state::<InputAck>(&dir.join(INPUT_ACK))
                && ack.n != acked
            {
                (acked, progress) = (ack.n, Instant::now());
            }
            if acked == 2000 {
                break;
            }
            if progress.elapsed() >= Duration::from_secs(30) {
                stop.store(true, Ordering::SeqCst);
                let _ = handle.join();
                return Err(io::Error::other(format!("no progress for 30 s after record {acked} of 2000")));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        stop.store(true, Ordering::SeqCst);
        done_rx.recv_timeout(Duration::from_secs(5)).map_err(|_| io::Error::other("run did not stop"))??;
        handle.join().map_err(|_| io::Error::other("delivery thread panicked"))?;
        let expected: String = (1..=2000u64).map(|n| format!("{n:04}\n")).collect();
        let got = String::from_utf8(seen.0.lock().unwrap_or_else(|e| e.into_inner()).clone())
            .map_err(|e| io::Error::other(e.to_string()))?;
        assert_eq!(got, expected);
        let ack: InputAck = read_state(&dir.join(INPUT_ACK))?.ok_or_else(|| io::Error::other("missing ack"))?;
        assert_eq!(ack.n, 2000);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// M6: the shared secrets lock waits for a short exclusive lock (200 ms)
    /// and then reads the secret.
    #[cfg(target_os = "linux")]
    #[test]
    fn shared_lock_waits_for_a_short_exclusive_lock() -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        use crate::shim::sudo;

        let state = temp_dir("lock-short")?;
        drop(sudo::private_dir(&state)?);
        let secret = state.join("secrets/name");
        fs::write(&secret, b"value")?;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600))?;
        let held = sudo::private_dir(&state)?;
        let (tx, rx) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            held.try_lock().expect("exclusive lock");
            let _ = tx.send(());
            std::thread::sleep(Duration::from_millis(200));
            drop(held);
        });
        rx.recv().map_err(|_| io::Error::other("holder did not lock"))?;
        let started = Instant::now();
        let _lock = lock_secrets_shared(&state)?;
        assert!(started.elapsed() >= Duration::from_millis(150), "acquired before the holder released");
        assert_eq!(sudo::read_secret(&secret)?, "value");
        holder.join().map_err(|_| io::Error::other("holder panicked"))?;
        let _ = fs::remove_dir_all(&state);
        Ok(())
    }

    /// M6: an exclusive lock held for more than 1 s makes the shared lock
    /// fail after about 1 s instead of waiting forever.
    #[cfg(target_os = "linux")]
    #[test]
    fn shared_lock_times_out_after_a_long_exclusive_lock() -> io::Result<()> {
        use crate::shim::sudo;

        let state = temp_dir("lock-long")?;
        let held = sudo::private_dir(&state)?;
        let (tx, rx) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            held.try_lock().expect("exclusive lock");
            let _ = tx.send(());
            std::thread::sleep(Duration::from_millis(2000));
            drop(held);
        });
        rx.recv().map_err(|_| io::Error::other("holder did not lock"))?;
        let started = Instant::now();
        let err = lock_secrets_shared(&state).expect_err("the lock must time out");
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(900), "returned too early: {elapsed:?}");
        assert!(elapsed < Duration::from_millis(1800), "returned too late: {elapsed:?}");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        holder.join().map_err(|_| io::Error::other("holder panicked"))?;
        let _ = fs::remove_dir_all(&state);
        Ok(())
    }
}
