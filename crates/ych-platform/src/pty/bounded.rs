//! One bounded external command, shared by the shim's tmux helpers and
//! [`super::capture`] (card P3-04, PR #70 ruling M8, card P3-13 M8).

use std::io::{self, Read};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Output and status of a bounded command run.
#[derive(Debug)]
pub(super) struct BoundedOutput {
    pub(super) success: bool,
    pub(super) timed_out: bool,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
}

/// The child-process operations bounded cleanup needs; `std::process::Child`
/// is the real implementation and tests inject a fake child (card P3-13 M8).
trait ChildProcess {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    fn kill(&mut self) -> io::Result<()>;
    fn wait(&mut self) -> io::Result<()>;
}

impl ChildProcess for Child {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        Child::try_wait(self)
    }

    fn kill(&mut self) -> io::Result<()> {
        Child::kill(self)
    }

    fn wait(&mut self) -> io::Result<()> {
        Child::wait(self).map(|_| ())
    }
}

/// Grace after `deadline` to reap a killed bounded command before handing the
/// child to a detached `wait` thread (card P3-13 M8).
const KILL_WAIT_GRACE: Duration = Duration::from_millis(100);

/// Kill `child`, then poll `try_wait` every 5 ms up to `deadline + 100 ms`.
/// A child reaped within that bound returns `true`. A child still not reaped
/// is handed to a detached thread that calls `wait` (so it does not stay a
/// zombie) and the call returns `false` immediately.
fn kill_and_wait_bounded<C: ChildProcess + Send + 'static>(mut child: C, deadline: Instant) -> bool {
    let _ = child.kill();
    let until = deadline + KILL_WAIT_GRACE;
    loop {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return true;
        }
        let now = Instant::now();
        if now >= until {
            break;
        }
        std::thread::sleep(Duration::from_millis(5).min(until - now));
    }
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    false
}

/// Run `cmd` with stdin closed and stdout/stderr piped, bounded by
/// `deadline` (computed by the caller before spawning). Each reader thread
/// sends its bytes on a channel; waiting is bounded by the deadline through
/// the channel, so a process still running at `deadline` is killed and
/// reported as `timed_out`, and the reader threads are not joined when a
/// child inherited the output descriptors and keeps them open.
pub(super) fn run_bounded(mut cmd: Command, deadline: Instant) -> io::Result<BoundedOutput> {
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let (tx, rx) = mpsc::channel::<(u8, Vec<u8>)>();
    let mut readers = 0usize;
    if let Some(mut out) = child.stdout.take() {
        readers += 1;
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            let _ = tx.send((0, buf));
        });
    }
    if let Some(mut err) = child.stderr.take() {
        readers += 1;
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            let _ = tx.send((1, buf));
        });
    }
    drop(tx);
    let mut status = None;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut received = 0usize;
    loop {
        if status.is_none() {
            status = child.try_wait()?;
        }
        let now = Instant::now();
        if now >= deadline {
            if status.is_none() {
                // The child did not exit within its bound: kill it, wait for
                // it to be reaped only up to `deadline + 100 ms`, then hand
                // it to a detached waiter and return the timeout at once
                // (card P3-13 M8).
                kill_and_wait_bounded(child, deadline);
            }
            return Ok(BoundedOutput { success: false, timed_out: true, stdout: Vec::new(), stderr: Vec::new() });
        }
        if let Some(st) = status
            && received == readers
        {
            return Ok(BoundedOutput { success: st.success(), timed_out: false, stdout, stderr });
        }
        // Wait for reader data, a short poll interval for child exit, or the
        // deadline, whichever comes first.
        let wait = (deadline - now).min(Duration::from_millis(5));
        match rx.recv_timeout(wait) {
            Ok((which, bytes)) => {
                if which == 0 {
                    stdout = bytes;
                } else {
                    stderr = bytes;
                }
                received += 1;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(wait);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::ExitStatus;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::{ChildProcess, kill_and_wait_bounded};

    /// A fake child that never exits on its own, records `kill`, and blocks in
    /// `wait` until the test releases it (card P3-13 M3).
    struct BlockedChild {
        kills: Arc<AtomicUsize>,
        waits: Arc<AtomicUsize>,
        wait_started: mpsc::Sender<()>,
        release_wait: mpsc::Receiver<()>,
        wait_returned: mpsc::Sender<()>,
    }

    impl ChildProcess for BlockedChild {
        fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            Ok(None)
        }

        fn kill(&mut self) -> std::io::Result<()> {
            self.kills.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn wait(&mut self) -> std::io::Result<()> {
            self.waits.fetch_add(1, Ordering::SeqCst);
            let _ = self.wait_started.send(());
            let _ = self.release_wait.recv();
            let _ = self.wait_returned.send(());
            Ok(())
        }
    }

    /// Card P3-13 M8: a child whose `try_wait` always returns `None` is killed
    /// once and the call returns within `deadline + 100 ms` (+50 ms scheduling).
    /// Its `wait()` blocks on a test-controlled channel: when the helper
    /// returns, `wait()` has been called on the detached thread but has not
    /// returned; releasing the channel lets it return exactly once.
    #[test]
    fn kill_wait_is_bounded() {
        let kills = Arc::new(AtomicUsize::new(0));
        let waits = Arc::new(AtomicUsize::new(0));
        let (wait_started_tx, wait_started_rx) = mpsc::channel();
        let (release_wait_tx, release_wait_rx) = mpsc::channel();
        let (wait_returned_tx, wait_returned_rx) = mpsc::channel();
        let child = BlockedChild {
            kills: Arc::clone(&kills),
            waits: Arc::clone(&waits),
            wait_started: wait_started_tx,
            release_wait: release_wait_rx,
            wait_returned: wait_returned_tx,
        };
        let deadline = Instant::now();
        let started = Instant::now();
        let reaped = kill_and_wait_bounded(child, deadline);
        let elapsed = started.elapsed();
        assert!(!reaped, "a child that never exits is not reaped within the bound");
        assert_eq!(kills.load(Ordering::SeqCst), 1, "kill is called once");
        assert!(
            elapsed <= Duration::from_millis(150),
            "returned within deadline + 100 ms (+50 ms scheduling): {elapsed:?}"
        );
        assert!(elapsed >= Duration::from_millis(90), "returned before the 100 ms grace was spent: {elapsed:?}");

        wait_started_rx.recv_timeout(Duration::from_secs(2)).expect("the detached thread called wait()");
        assert!(
            matches!(wait_returned_rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
            "wait() has not returned while the test keeps it blocked"
        );
        assert_eq!(waits.load(Ordering::SeqCst), 1, "wait() was called once");

        release_wait_tx.send(()).expect("release wait()");
        wait_returned_rx.recv_timeout(Duration::from_secs(2)).expect("wait() returned after release");
        assert_eq!(waits.load(Ordering::SeqCst), 1, "wait() ran exactly once");
    }
}
