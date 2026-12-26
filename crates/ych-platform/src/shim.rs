//! The per-job shim (`ych shim <dir>`), ADR-0005.
//!
//! Responsibilities: start the child in its own process group, copy its
//! stdout/stderr into the tagged log, enforce `timeout_ms`, record the real
//! exit status. It outlives daemon restarts.

#[cfg(target_os = "linux")]
#[path = "sudo.rs"]
pub mod sudo;

use std::path::Path;

use anyhow::Result;

#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::mpsc;
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use crate::proc::ych_signal::Sig;

#[cfg(unix)]
const CLEANUP_GRACE: Duration = Duration::from_secs(5);
#[cfg(unix)]
const KILL_GRACE: Duration = Duration::from_secs(2);
/// Shared by `reap_group_with_deps` and the `keep_background` group wait
/// (spec §12.2, PR #48 final ruling M1): how long scans with no result
/// (`None`) may run before cleanup proceeds or the wait ends with an
/// unknown count.
#[cfg(unix)]
const NO_RESULT_BUDGET: Duration = Duration::from_secs(10);
#[cfg(unix)]
const POLL: Duration = Duration::from_millis(20);
#[cfg(unix)]
const DRAIN: Duration = Duration::from_millis(500);

/// Wait until no live process remains in `pgid`, up to `limit`. Only a
/// complete scan with no members (`Some(false)`) counts as empty; a scan
/// with no result (`None`, e.g. past its deadline) is retried until the
/// deadline. Scan, clock and sleep are injected for tests.
#[cfg(unix)]
fn wait_group_empty_with(
    pgid: u32,
    limit: Duration,
    mut scan: impl FnMut(u32, Instant) -> Option<bool>,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> bool {
    let deadline = now() + limit;
    loop {
        let at = now();
        if at >= deadline {
            return false;
        }
        if scan(pgid, deadline) == Some(false) {
            return true;
        }
        let after = now();
        if after >= deadline {
            return false;
        }
        sleep(POLL.min(deadline - after));
    }
}

/// How the `keep_background` wait for the process group ended (spec §12.2).
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupWait {
    /// A scan confirmed the group empty (`Some(false)`).
    Empty,
    /// Consecutive scans had no result (`None`) for the whole no-result
    /// budget: the group state is unknown.
    Unknown,
}

/// Wait until the whole process group has exited (`keep_background`), bounded
/// by `budget` for consecutive no-result scans (spec §12.2):
/// - `Some(false)` (confirmed empty) ends the wait at once;
/// - `Some(true)` (confirmed live) keeps waiting without signalling and
///   resets the no-result budget;
/// - consecutive `None` scans starting at the first one end as
///   [`GroupWait::Unknown`] once `start + budget` is reached. No scan starts
///   at or past `start + budget`, and each scan's deadline is
///   `min(at + 1 s, start + budget)`.
///
/// Each check scans /proc, and such jobs may run for many minutes, so poll
/// slowly; completion is reported up to this much later.
#[cfg(unix)]
fn wait_group_gone_with(
    pgid: u32,
    budget: Duration,
    mut scan: impl FnMut(u32, Instant) -> Option<bool>,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> GroupWait {
    const SLOW_POLL: Duration = Duration::from_millis(250);
    let mut no_result_since: Option<Instant> = None;
    loop {
        let at = now();
        if let Some(start) = no_result_since
            && at >= start + budget
        {
            return GroupWait::Unknown;
        }
        // If this scan has no result, it starts the no-result run; capping
        // its deadline at `at + budget` keeps the first scan inside it too.
        let start = no_result_since.unwrap_or(at);
        let deadline = (at + Duration::from_secs(1)).min(start + budget);
        match scan(pgid, deadline) {
            Some(false) => return GroupWait::Empty,
            Some(true) => no_result_since = None,
            None => {
                no_result_since = Some(start);
                let after = now();
                if after >= start + budget {
                    return GroupWait::Unknown;
                }
                sleep(SLOW_POLL.min(start + budget - after));
                continue;
            }
        }
        sleep(SLOW_POLL);
    }
}

/// Timings for one [`reap_group_with_deps`] call (spec §12.2); production
/// uses [`NO_RESULT_BUDGET`], [`CLEANUP_GRACE`] and [`KILL_GRACE`].
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
struct ReapTimings {
    budget: Duration,
    cleanup_grace: Duration,
    kill_grace: Duration,
}

/// TERM the remaining group members after the main process exited, KILL
/// survivors after `cleanup_grace`, and return how many were targeted
/// (spec §12.2). Scans, signalling, waiting, clock and sleep are injected.
///
/// A scan with no result (`None`) is retried within the no-result budget;
/// when the budget is spent without a result the group is still signalled
/// (TERM, then KILL; harmless on an empty group), never skipped (PR #48
/// ruling 5-1). Only a confirmed empty group (`Some(0)`) skips cleanup. If
/// no count ever arrived, `stopped` stays unknown (`None`) and is omitted
/// from the exit record rather than guessed, while TERM/KILL have been sent
/// (PR #48 ruling 6-0).
#[cfg(unix)]
fn reap_group_with_deps(
    pgid: u32,
    timings: ReapTimings,
    mut count: impl FnMut(u32, Instant) -> Option<u32>,
    mut signal: impl FnMut(u32, Sig),
    mut wait_empty: impl FnMut(u32, Duration) -> bool,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> Option<u32> {
    let budget_deadline = now() + timings.budget;
    let targeted = loop {
        let at = now();
        if at >= budget_deadline {
            break None;
        }
        let deadline = (at + Duration::from_secs(2)).min(budget_deadline);
        match count(pgid, deadline) {
            Some(n) => break Some(n),
            None => {
                let after = now();
                if after >= budget_deadline {
                    break None;
                }
                sleep(POLL.min(budget_deadline - after));
            }
        }
    };
    if targeted == Some(0) {
        return None;
    }
    signal(pgid, Sig::Term);
    if !wait_empty(pgid, timings.cleanup_grace) {
        signal(pgid, Sig::Kill);
        let _ = wait_empty(pgid, timings.kill_grace);
    }
    targeted
}

/// [`reap_group_with_deps`] with production timings (kept for the unit tests
/// of the reap path).
#[cfg(all(test, unix))]
fn reap_group_with(
    pgid: u32,
    budget: Duration,
    count: impl FnMut(u32, Instant) -> Option<u32>,
    signal: impl FnMut(u32, Sig),
    wait_empty: impl FnMut(u32, Duration) -> bool,
) -> Option<u32> {
    reap_group_with_deps(
        pgid,
        ReapTimings { budget, cleanup_grace: CLEANUP_GRACE, kill_grace: KILL_GRACE },
        count,
        signal,
        wait_empty,
        Instant::now,
        std::thread::sleep,
    )
}

/// Body of the timeout timer once `timeout_ms` has passed (spec §12.2,
/// PR #48 ruling 5-1): decide whether the job is still running, mark
/// `timed_out`, TERM the group, and KILL when `wait_done` reports that the
/// job did not finish within [`CLEANUP_GRACE`]. For `keep_background` only
/// a confirmed empty group (`Some(false)`) is skipped; a scan with no result
/// (`None`) counts as still running and is signalled.
#[cfg(unix)]
fn timeout_cleanup(
    keep_background: bool,
    child_pid: u32,
    group_alive: impl FnOnce() -> Option<bool>,
    finished: &std::sync::Mutex<bool>,
    timed_out: &std::sync::atomic::AtomicBool,
    wait_done: impl FnOnce(Duration) -> bool,
    mut signal: impl FnMut(crate::proc::ych_signal::Sig),
) {
    {
        let done = finished.lock().unwrap_or_else(|e| e.into_inner());
        let running =
            if keep_background { group_alive() != Some(false) } else { !crate::proc::child_exited(child_pid) };
        if *done || !running {
            return;
        }
        timed_out.store(true, std::sync::atomic::Ordering::SeqCst);
        signal(crate::proc::ych_signal::Sig::Term);
    }
    if !wait_done(CLEANUP_GRACE) {
        let done = finished.lock().unwrap_or_else(|e| e.into_inner());
        if !*done {
            signal(crate::proc::ych_signal::Sig::Kill);
        }
    }
}

/// Reap `child` and set `finished` in one critical section, polling with
/// `try_wait` so the lock is never held across a blocking wait. The timer
/// takes the same lock before signalling, so it can never act between the
/// reap and `finished` (review of PR #9). Used where waitid(WNOWAIT) fails.
#[cfg(unix)]
fn reap_and_finish(
    child: &mut std::process::Child,
    finished: &std::sync::Mutex<bool>,
) -> std::io::Result<std::process::ExitStatus> {
    loop {
        {
            let mut done = finished.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(status) = child.try_wait()? {
                *done = true;
                return Ok(status);
            }
        }
        std::thread::sleep(POLL);
    }
}

/// Shared state between the main thread and the timeout thread for one job.
#[cfg(unix)]
struct FinishShared {
    finished: Arc<Mutex<bool>>,
    timed_out: Arc<AtomicBool>,
    done_tx: mpsc::Sender<()>,
    done_rx: mpsc::Receiver<()>,
}

#[cfg(unix)]
impl FinishShared {
    fn new() -> Self {
        let (done_tx, done_rx) = mpsc::channel();
        Self { finished: Arc::new(Mutex::new(false)), timed_out: Arc::new(AtomicBool::new(false)), done_tx, done_rx }
    }
}

/// Timings and job identity for [`finish_group`]; production uses the
/// constants above and `spec.timeout_ms`.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
struct FinishParams {
    keep_background: bool,
    pgid: u32,
    child_pid: u32,
    timeout: Option<Duration>,
    no_result_budget: Duration,
    cleanup_grace: Duration,
    kill_grace: Duration,
}

/// What the main thread reports in `exit.json` after the wrap-up (spec §12.2).
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FinishOutcome {
    stopped: Option<u32>,
    timed_out: bool,
}

/// Which thread sent a signal from [`finish_group`]: the timeout thread or
/// the main thread's wrap-up. Tests record it to prove cleanup ownership
/// (spec §12.2, ADR-0009).
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignalOrigin {
    TimeoutThread,
    MainThread,
}

/// Injectable dependencies of [`finish_group`]: group scan, the timeout
/// thread's liveness probe, signalling, clock and sleep.
#[cfg(unix)]
struct FinishDeps<Scan, Alive, Signal, Now, Sleep> {
    scan: Scan,
    timer_group_alive: Alive,
    signal: Signal,
    now: Now,
    sleep: Sleep,
}

/// Arm the timeout thread, wait for the main process to exit, then run the
/// wrap-up and return `(stopped, timed_out)` (spec §12.2, ADR-0009).
///
/// The timeout thread is a real thread running [`timeout_cleanup`]; its
/// `wait_done` and the main thread's `finished`/`done_tx` handshake keep
/// the two from interleaving:
/// - default jobs set `finished` and send `done_tx` before `reap_group`, so
///   the timer never sends a KILL and cleanup has one owner;
/// - `keep_background` jobs wait for the group bounded by the no-result
///   budget. A confirmed empty group finishes at once; an unknown group
///   finishes at once only if the timer has not sent TERM. If it has, the
///   main thread does not set `finished`/send `done_tx`, joins the timeout
///   thread (which then sends KILL after its grace), and reruns the bounded
///   wait once from the join before finishing with `stopped` omitted.
#[cfg(unix)]
fn finish_group<Scan, Alive, Signal, Now, Sleep>(
    params: FinishParams,
    shared: FinishShared,
    wait_main: impl FnOnce() -> std::io::Result<()>,
    deps: FinishDeps<Scan, Alive, Signal, Now, Sleep>,
) -> std::io::Result<FinishOutcome>
where
    Scan: FnMut(u32, Instant) -> Option<u32>,
    Alive: FnOnce() -> Option<bool> + Send + 'static,
    Signal: Fn(u32, Sig, SignalOrigin) + Send + Sync + 'static,
    Now: FnMut() -> Instant,
    Sleep: FnMut(Duration),
{
    let FinishShared { finished, timed_out, done_tx, done_rx } = shared;
    let FinishDeps { scan, timer_group_alive, signal, now, sleep } = deps;
    let signal = Arc::new(signal);
    let timeout_thread = params.timeout.map(|timeout| {
        let finished = Arc::clone(&finished);
        let timed_out = Arc::clone(&timed_out);
        let signal = Arc::clone(&signal);
        std::thread::spawn(move || {
            if done_rx.recv_timeout(timeout).is_ok() {
                return;
            }
            timeout_cleanup(
                params.keep_background,
                params.child_pid,
                timer_group_alive,
                finished.as_ref(),
                timed_out.as_ref(),
                |_| done_rx.recv_timeout(params.cleanup_grace).is_ok(),
                |sig| signal.as_ref()(params.pgid, sig, SignalOrigin::TimeoutThread),
            );
        })
    });

    wait_main()?;

    let scan = std::cell::RefCell::new(scan);
    let now = std::cell::RefCell::new(now);
    let sleep = std::cell::RefCell::new(sleep);
    if params.keep_background {
        let wait_once = || {
            wait_group_gone_with(
                params.pgid,
                params.no_result_budget,
                |pgid, deadline| scan.borrow_mut()(pgid, deadline).map(|n| n > 0),
                || now.borrow_mut()(),
                |limit| sleep.borrow_mut()(limit),
            )
        };
        match wait_once() {
            GroupWait::Empty => {
                {
                    let mut flag = finished.lock().unwrap_or_else(|e| e.into_inner());
                    *flag = true;
                    let _ = done_tx.send(());
                }
                if let Some(handle) = timeout_thread {
                    let _ = handle.join();
                }
                return Ok(FinishOutcome { stopped: None, timed_out: timed_out.load(Ordering::SeqCst) });
            }
            GroupWait::Unknown => {
                let timer_termed = {
                    let mut flag = finished.lock().unwrap_or_else(|e| e.into_inner());
                    if timed_out.load(Ordering::SeqCst) {
                        true
                    } else {
                        *flag = true;
                        let _ = done_tx.send(());
                        false
                    }
                };
                if timer_termed {
                    if let Some(handle) = timeout_thread {
                        let _ = handle.join();
                    }
                    // Rerun the bounded wait from the join; either outcome
                    // finishes with stopped omitted and sends no signal.
                    let _ = wait_once();
                    {
                        let mut flag = finished.lock().unwrap_or_else(|e| e.into_inner());
                        *flag = true;
                        let _ = done_tx.send(());
                    }
                    return Ok(FinishOutcome { stopped: None, timed_out: true });
                }
                if let Some(handle) = timeout_thread {
                    let _ = handle.join();
                }
                return Ok(FinishOutcome { stopped: None, timed_out: false });
            }
        }
    }

    // Default job: hand off before reaping so the timeout thread (if it
    // already sent TERM) never sends KILL and cleanup has one owner.
    {
        let mut flag = finished.lock().unwrap_or_else(|e| e.into_inner());
        *flag = true;
        let _ = done_tx.send(());
    }
    let timings = ReapTimings {
        budget: params.no_result_budget,
        cleanup_grace: params.cleanup_grace,
        kill_grace: params.kill_grace,
    };
    let stopped = reap_group_with_deps(
        params.pgid,
        timings,
        |pgid, deadline| scan.borrow_mut()(pgid, deadline),
        |pgid, sig| signal.as_ref()(pgid, sig, SignalOrigin::MainThread),
        |pgid, limit| {
            wait_group_empty_with(
                pgid,
                limit,
                |pgid, deadline| scan.borrow_mut()(pgid, deadline).map(|n| n > 0),
                || now.borrow_mut()(),
                |duration| sleep.borrow_mut()(duration),
            )
        },
        || now.borrow_mut()(),
        |duration| sleep.borrow_mut()(duration),
    );
    if let Some(handle) = timeout_thread {
        let _ = handle.join();
    }
    Ok(FinishOutcome { stopped, timed_out: timed_out.load(Ordering::SeqCst) })
}

#[cfg(unix)]
pub fn run(dir: &Path) -> Result<()> {
    use anyhow::Context;
    use std::io::Read;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Command, Stdio};

    use crate::joblog::{STDERR, STDOUT, Writer};
    use crate::proc;
    use crate::{EXIT_FILE, ExitInfo, InputRef, PID_FILE, PidInfo, SPEC_FILE, ShimSpec, ShimStdin};

    let spec: ShimSpec = crate::read_json(&dir.join(SPEC_FILE)).context("read spec.json")?;
    if spec.pty.is_some() {
        return crate::pty::shim_run(dir, spec);
    }
    let log = Arc::new(Mutex::new(Writer::create(dir)?));
    let finish = |info: ExitInfo| crate::write_json_atomic(&dir.join(EXIT_FILE), &info);

    use ych_text::redact::{Policy, Redactor};
    let scope = dir.file_name().and_then(|s| s.to_str()).context("job id")?.to_owned();
    let mut key = [0; 32];
    std::io::stdin().read_exact(&mut key)?;
    #[cfg(target_os = "linux")]
    let registration = (|| -> std::io::Result<_> {
        let state =
            dir.parent().and_then(Path::parent).context("missing state directory").map_err(std::io::Error::other)?;
        let lock = sudo::private_dir(state)?;
        lock.try_lock_shared().map_err(std::io::Error::other)?;
        Ok((lock, sudo::registered(state)?))
    })();
    #[cfg(target_os = "linux")]
    let Ok((_lock, values)) = registration else {
        finish(ExitInfo {
            code: Some(126),
            error: Some("cannot load private secrets".into()),
            end_ms: crate::now_ms(),
            ..Default::default()
        })?;
        return Ok(());
    };
    #[cfg(not(target_os = "linux"))]
    let values = Vec::new();
    let redactor = Arc::new(Redactor::new(&values, &key));
    let mask = |msg: &str| redactor.scrub_text(&scope, msg, Policy::RegisteredOnly);

    let Some((program, args)) = spec.program.split_first() else {
        finish(ExitInfo {
            code: Some(127),
            error: Some(mask("empty argv")),
            end_ms: crate::now_ms(),
            ..Default::default()
        })?;
        return Ok(());
    };
    let (stdin_stdio, pipe_stdin) = match spec.stdin {
        ShimStdin::Null => (Stdio::null(), false),
        ShimStdin::File => match std::fs::File::open(dir.join(crate::STDIN_FILE)) {
            Ok(file) => (Stdio::from(file), false),
            Err(e) => {
                let msg = mask(&format!("ych: cannot open stdin: {e}\n"));
                if let Ok(mut w) = log.lock() {
                    w.append(STDERR, msg.as_bytes())?;
                }
                finish(ExitInfo {
                    code: Some(126),
                    error: Some(msg.trim().to_owned()),
                    end_ms: crate::now_ms(),
                    ..Default::default()
                })?;
                return Ok(());
            }
        },
        ShimStdin::Pipe => (Stdio::piped(), true),
    };
    let spawned = Command::new(program)
        .args(args)
        .current_dir(&spec.cwd)
        .env_clear()
        .envs(spec.env.iter().map(|(k, v)| (k, v)))
        .stdin(stdin_stdio)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            let code = if e.kind() == std::io::ErrorKind::NotFound { 127 } else { 126 };
            let msg = mask(&format!("ych: cannot execute {program:?}: {e}\n"));
            if let Ok(mut w) = log.lock() {
                w.append(STDERR, msg.as_bytes())?;
            }
            finish(ExitInfo {
                code: Some(code),
                error: Some(msg.trim().to_owned()),
                end_ms: crate::now_ms(),
                ..Default::default()
            })?;
            return Ok(());
        }
    };

    // stdin: "pipe" keeps the write end here and records the pipe inode for
    // the Linux probe (spec §12.9, §12.10; the write end has the same inode
    // as the child's read end, `pipe:[ino]`).
    let pipe_in = if pipe_stdin {
        let stdin = child.stdin.take().context("piped stdin missing")?;
        #[cfg(unix)]
        let ino = {
            use std::os::fd::AsFd;
            nix::sys::stat::fstat(stdin.as_fd()).map_err(std::io::Error::from)?.st_ino as u64
        };
        #[cfg(not(unix))]
        let ino = 0u64;
        Some((stdin, ino))
    } else {
        None
    };
    let me = std::process::id();
    let pid = PidInfo {
        shim_pid: me,
        shim_start: proc::start_time(me).unwrap_or(0),
        child_pid: child.id(),
        child_start: proc::leader_start(child.id()),
        pgid: child.id(),
        input: pipe_in.as_ref().map(|(_, ino)| InputRef::Pipe { ino: *ino }),
        pty: false,
    };
    crate::write_json_atomic(&dir.join(PID_FILE), &pid)?;

    // One delivery thread for a pipe job; it stops when the job ends and
    // reports its exit so the shim can drain the ack before publishing exit.
    let input_stop = Arc::new(AtomicBool::new(false));
    let input_done = if let Some((stdin, _)) = pipe_in {
        let stop = Arc::clone(&input_stop);
        let input_dir = dir.to_path_buf();
        let state_dir = dir.parent().and_then(Path::parent).map(Path::to_path_buf).unwrap_or_default();
        let (done_tx, done_rx) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let mut sink = crate::input::PipeSink::new(stdin);
            let _ = crate::input::run(&input_dir, &state_dir, &mut sink, &|| stop.load(Ordering::SeqCst));
            let _ = done_tx.send(());
        });
        Some(done_rx)
    } else {
        None
    };

    // Readers: one thread per stream; each reports when it reaches EOF.
    let log_failed = Arc::new(AtomicBool::new(false));
    let (eof_tx, eof_rx) = mpsc::channel::<()>();
    let mut readers = Vec::new();
    let streams: [(Option<Box<dyn Read + Send>>, u8); 2] = [
        (child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>), STDOUT),
        (child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>), STDERR),
    ];
    for (pipe, stream) in streams {
        let Some(mut pipe) = pipe else { continue };
        let log = Arc::clone(&log);
        let log_failed = Arc::clone(&log_failed);
        let tx = eof_tx.clone();
        let redactor = Arc::clone(&redactor);
        let scope = scope.clone();
        readers.push(std::thread::spawn(move || {
            let chunks = std::iter::from_fn(move || {
                let mut buf = vec![0; 64 * 1024];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) => return None,
                        Ok(n) => {
                            buf.truncate(n);
                            return Some(buf);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return None,
                    }
                }
            });
            redactor.scrub_stream(&scope, chunks, Policy::RegisteredOnly, |safe| {
                append_log(&log, stream, safe, &log_failed);
            });
            let _ = tx.send(());
        }));
    }
    drop(eof_tx);

    // Timeout and wrap-up (spec §12.2): the timer stays armed for
    // `keep_background` until the group is gone; the post-exit handoff is
    // shared with the timeout thread through `finished`/`done_tx` so it never
    // signals a reaped group or flags a job that already ended (R-00 #2).
    let shared = FinishShared::new();
    let err_finished = Arc::clone(&shared.finished);
    let err_timed_out = Arc::clone(&shared.timed_out);
    let err_done_tx = shared.done_tx.clone();
    let pgid = pid.pgid;
    let params = FinishParams {
        keep_background: spec.keep_background,
        pgid,
        child_pid: pid.child_pid,
        timeout: spec.timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis),
        no_result_budget: NO_RESULT_BUDGET,
        cleanup_grace: CLEANUP_GRACE,
        kill_grace: KILL_GRACE,
    };
    let deps = FinishDeps {
        scan: proc::count_group_members,
        timer_group_alive: move || proc::group_alive(pgid, Instant::now() + Duration::from_millis(300)),
        signal: |pgid, sig, _origin| {
            let _ = proc::signal_group(pgid, sig);
        },
        now: Instant::now,
        sleep: std::thread::sleep,
    };
    let (stopped, timed_out, reaped) = match finish_group(params, shared, || proc::wait_exit_unreaped(child.id()), deps)
    {
        Ok(outcome) => (outcome.stopped, outcome.timed_out, None),
        Err(e) => {
            // Unsupported platform or a failing waitid: reaping frees the group
            // id, so reap under the timer's lock and never touch the group
            // afterwards (spec §12).
            let status = reap_and_finish(&mut child, &err_finished)?;
            let _ = err_done_tx.send(());
            let msg = mask(&format!("ych: background processes were not cleaned up ({e})\n"));
            append_log(&log, STDERR, msg.as_bytes(), &log_failed);
            (None, err_timed_out.load(Ordering::SeqCst), Some(status))
        }
    };
    let status = match reaped {
        Some(status) => status,
        None => child.wait()?,
    };
    input_stop.store(true, Ordering::SeqCst);

    // Do not let an output pipe inherited by a process outside the group
    // delay completion: wait a bounded moment for the readers and the
    // delivery thread, then publish the exit record. A delivery thread
    // still blocked on write_all (a background process inherited the read
    // end) is abandoned; that record has no ack and stays queued.
    let drain_deadline = Instant::now() + DRAIN;
    if let Some(done_rx) = input_done {
        let now = Instant::now();
        if now < drain_deadline {
            let _ = done_rx.recv_timeout(drain_deadline - now);
        }
    }
    let mut eof = 0usize;
    while eof < readers.len() {
        let now = Instant::now();
        if now >= drain_deadline {
            break;
        }
        match eof_rx.recv_timeout(drain_deadline - now) {
            Ok(()) => eof += 1,
            Err(_) => break,
        }
    }
    if let Ok(mut w) = log.lock() {
        w.flush_stats();
    }
    finish(ExitInfo {
        code: status.code(),
        signal: status.signal().map(proc::ych_signal::name),
        timed_out,
        end_ms: crate::now_ms(),
        error: None,
        stopped,
        output_incomplete: log_failed.load(Ordering::SeqCst),
    })?;
    if eof == readers.len() {
        for r in readers {
            let _ = r.join();
        }
    }
    Ok(())
}

#[cfg(unix)]
fn append_log(
    log: &std::sync::Mutex<crate::joblog::Writer>,
    stream: u8,
    data: &[u8],
    failed: &std::sync::atomic::AtomicBool,
) {
    match log.lock() {
        Ok(mut w) => {
            if w.append(stream, data).is_err() {
                failed.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        Err(_) => {
            failed.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

#[cfg(not(unix))]
pub fn run(_dir: &Path) -> Result<()> {
    anyhow::bail!("ych shim is not implemented on this platform yet (P4)")
}

#[cfg(all(test, unix))]
mod tests {
    use super::{
        CLEANUP_GRACE, FinishDeps, FinishOutcome, FinishParams, FinishShared, KILL_GRACE, SignalOrigin, finish_group,
        reap_and_finish, reap_group_with, timeout_cleanup,
    };
    use crate::proc::ych_signal::Sig;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    #[test]
    fn reap_sets_finished_with_the_status() -> std::io::Result<()> {
        let mut child = Command::new("sh").args(["-c", "sleep 0.1; exit 3"]).spawn()?;
        let finished = Mutex::new(false);
        let status = reap_and_finish(&mut child, &finished)?;
        assert_eq!(status.code(), Some(3));
        assert!(*finished.lock().unwrap_or_else(|e| e.into_inner()));
        Ok(())
    }

    /// PR #48 ruling 5-1: a scan with no result (e.g. past its deadline or a
    /// failed /proc read) is not an empty group; the timer treats the group
    /// as still running and signals TERM, then KILL after the grace period.
    #[test]
    fn timer_no_result_scan_keeps_running_and_signals_term_then_kill() {
        let finished = Mutex::new(false);
        let timed_out = AtomicBool::new(false);
        let mut sent = Vec::new();
        timeout_cleanup(true, 0, || None, &finished, &timed_out, |_| false, |sig| sent.push(sig));
        assert!(timed_out.load(Ordering::SeqCst));
        assert_eq!(sent, [Sig::Term, Sig::Kill]);
    }

    /// PR #48 ruling 5-1: a real scan past its deadline (`None`) is not an
    /// empty group; the timer treats it as running and still signals TERM,
    /// then KILL.
    #[test]
    #[cfg(target_os = "linux")]
    fn timer_expired_deadline_scan_counts_as_running() {
        let me = std::process::id();
        let expired = Instant::now() - Duration::from_millis(1);
        assert_eq!(crate::proc::group_alive(me, expired), None);
        let finished = Mutex::new(false);
        let timed_out = AtomicBool::new(false);
        let mut sent = Vec::new();
        timeout_cleanup(
            true,
            0,
            || crate::proc::group_alive(me, expired),
            &finished,
            &timed_out,
            |_| false,
            |sig| sent.push(sig),
        );
        assert!(timed_out.load(Ordering::SeqCst));
        assert_eq!(sent, [Sig::Term, Sig::Kill]);
    }

    /// Only a confirmed empty group is skipped; a live group is signalled,
    /// and no KILL is sent when the job finishes within the grace period.
    #[test]
    fn timer_confirmed_empty_group_is_skipped_and_live_group_gets_term() {
        let finished = Mutex::new(false);
        let timed_out = AtomicBool::new(false);
        let mut sent = Vec::new();
        timeout_cleanup(true, 0, || Some(false), &finished, &timed_out, |_| false, |sig| sent.push(sig));
        assert!(!timed_out.load(Ordering::SeqCst));
        assert!(sent.is_empty(), "confirmed empty group is skipped");

        let mut sent = Vec::new();
        timeout_cleanup(true, 0, || Some(true), &finished, &timed_out, |_| true, |sig| sent.push(sig));
        assert!(timed_out.load(Ordering::SeqCst));
        assert_eq!(sent, [Sig::Term]);
    }

    /// PR #48 ruling 6-0: when the scan budget is spent without any count,
    /// cleanup still runs and sends TERM, then KILL, and the exit record
    /// omits `stopped` (unknown) instead of inventing a number.
    #[test]
    fn reap_group_exhausted_budget_omits_stopped_but_signals_term_then_kill() {
        let mut sent = Vec::new();
        let targeted = reap_group_with(
            999_999,
            Duration::from_millis(60),
            |_, _| None,
            |_, sig| sent.push(sig),
            |_, limit| {
                assert!(limit == CLEANUP_GRACE || limit == KILL_GRACE, "unexpected wait {limit:?}");
                false
            },
        );
        assert_eq!(targeted, None, "no count was ever confirmed");
        let info = crate::ExitInfo { stopped: targeted, ..Default::default() };
        let json = serde_json::to_value(&info).expect("serialize ExitInfo");
        assert!(json.get("stopped").is_none(), "unknown count must omit stopped: {json}");
        assert_eq!(sent, [Sig::Term, Sig::Kill]);
    }

    /// PR #48 ruling 5-1: no-result scans are retried within the budget, and
    /// when the budget is spent without a result cleanup still sends TERM,
    /// then KILL; it never returns early and skips cleanup.
    #[test]
    fn reap_group_no_result_scans_still_signal_term_then_kill() {
        let mut scans = 0u32;
        let mut sent = Vec::new();
        let mut waits = Vec::new();
        let targeted = reap_group_with(
            999_999,
            Duration::from_millis(80),
            |_, _| {
                scans += 1;
                None
            },
            |_, sig| sent.push(sig),
            |_, limit| {
                waits.push(limit);
                false
            },
        );
        assert!(targeted.is_none(), "no count was ever confirmed");
        assert!(scans >= 2, "no-result scans must be retried within the budget: {scans}");
        assert_eq!(sent, [Sig::Term, Sig::Kill]);
        assert_eq!(waits, [CLEANUP_GRACE, KILL_GRACE]);
    }

    #[test]
    fn reap_group_confirmed_empty_group_skips_cleanup() {
        let mut sent = Vec::new();
        let mut waits = 0u32;
        let targeted = reap_group_with(
            999_999,
            Duration::from_secs(10),
            |_, _| Some(0),
            |_, sig| sent.push(sig),
            |_, _| {
                waits += 1;
                true
            },
        );
        assert!(targeted.is_none());
        assert!(sent.is_empty(), "an empty group gets no signals");
        assert_eq!(waits, 0);
    }

    /// One signal recorded by the finish tests, with its wall-clock time and
    /// the thread [`finish_group`] injected the signal call on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct SignalRecord {
        at: Instant,
        origin: SignalOrigin,
        sig: Sig,
    }

    /// Records signals, their origins and wall-clock times for the finish tests.
    #[derive(Clone, Default)]
    struct SignalLog {
        entries: Arc<Mutex<Vec<SignalRecord>>>,
    }

    impl SignalLog {
        fn new() -> Self {
            Self::default()
        }

        fn recorder(&self) -> impl Fn(u32, Sig, SignalOrigin) + Send + Sync + 'static {
            let entries = Arc::clone(&self.entries);
            move |_, sig, origin| {
                entries.lock().unwrap_or_else(|e| e.into_inner()).push(SignalRecord { at: Instant::now(), origin, sig })
            }
        }

        fn entries(&self) -> Vec<SignalRecord> {
            self.entries.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        fn signals(&self) -> Vec<Sig> {
            self.entries().into_iter().map(|entry| entry.sig).collect()
        }

        fn origins_and_signals(&self) -> Vec<(SignalOrigin, Sig)> {
            self.entries().into_iter().map(|entry| (entry.origin, entry.sig)).collect()
        }

        fn first_time(&self, wanted: Sig) -> Option<Instant> {
            self.entries().into_iter().find(|entry| entry.sig == wanted).map(|entry| entry.at)
        }

        fn wait_for(&self, wanted: Sig) -> Instant {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(at) = self.first_time(wanted) {
                    return at;
                }
                assert!(Instant::now() < deadline, "timed out waiting for {wanted:?}");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// Write an `ExitInfo` the way the shim's main thread does and return
    /// the parsed `exit.json`, then clean up the temporary directory.
    fn write_exit_and_read(name: &str, info: &crate::ExitInfo) -> serde_json::Value {
        use std::sync::atomic::AtomicU64;
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ych-shim-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join(crate::EXIT_FILE);
        crate::write_json_atomic(&path, info).expect("write exit.json");
        let body = std::fs::read_to_string(&path).expect("read exit.json");
        let _ = std::fs::remove_dir_all(&dir);
        serde_json::from_str(&body).expect("exit.json is JSON")
    }

    fn write_outcome(name: &str, outcome: FinishOutcome) -> (serde_json::Value, Instant) {
        let info = crate::ExitInfo {
            code: Some(0),
            stopped: outcome.stopped,
            timed_out: outcome.timed_out,
            ..Default::default()
        };
        let json = write_exit_and_read(name, &info);
        (json, Instant::now())
    }

    fn short_params(keep_background: bool) -> FinishParams {
        FinishParams {
            keep_background,
            pgid: 999_999,
            child_pid: 999_999,
            timeout: None,
            no_result_budget: Duration::from_millis(400),
            cleanup_grace: Duration::from_millis(200),
            kill_grace: Duration::from_millis(100),
        }
    }

    /// Spec §12.2: no timeout and scans that always have no result (`None`):
    /// the keep_background wait is bounded by the 10 s no-result budget (400
    /// ms here), sends no signal, and the exit record omits `stopped`.
    #[test]
    fn keep_no_result_ends_at_budget_without_signals() {
        let params = short_params(true);
        let budget = params.no_result_budget;
        let log = SignalLog::new();
        let mut scans = 0u32;
        let exited = Instant::now();
        let outcome = finish_group(
            params,
            FinishShared::new(),
            || Ok(()),
            FinishDeps {
                scan: |_, _| {
                    scans += 1;
                    None
                },
                timer_group_alive: || None,
                signal: log.recorder(),
                now: Instant::now,
                sleep: std::thread::sleep,
            },
        )
        .expect("finish ok");
        let ended = Instant::now();
        assert!(log.signals().is_empty(), "no-result wait must send no signal: {:?}", log.signals());
        assert_eq!(outcome, FinishOutcome { stopped: None, timed_out: false });
        let elapsed = ended.duration_since(exited);
        assert!(elapsed >= budget, "ended before the no-result budget: {elapsed:?}");
        assert!(
            elapsed < budget + Duration::from_millis(250) + Duration::from_millis(100),
            "ended too long after the budget: {elapsed:?}"
        );
        assert!(scans >= 2, "no-result scans must be retried within the budget: {scans}");
        let (json, _) = write_outcome("keep-no-result", outcome);
        assert!(json.get("stopped").is_none(), "unknown stopped must be omitted: {json}");
        assert_eq!(json["timed_out"], false);
    }

    /// Spec §12.2: timeout TERM during no-result scans. The scan blocks until
    /// the timeout thread signals TERM, so the first no-result budget runs
    /// out deterministically inside the TERM grace (`cleanup_grace` is longer
    /// than the budget; no scheduling window is assumed). Once the main
    /// thread knows the timer sent TERM it must not finish the wait: the
    /// timeout thread still reaches KILL after its grace, and only then does
    /// the shim wait another full no-result budget and publish `exit.json`.
    #[test]
    fn keep_timeout_term_during_no_result_still_kills() {
        use std::sync::mpsc;
        let mut params = short_params(true);
        params.timeout = Some(Duration::from_millis(20));
        params.no_result_budget = Duration::from_millis(200);
        params.cleanup_grace = Duration::from_secs(1);
        let budget = params.no_result_budget;
        let grace = params.cleanup_grace;
        let log = SignalLog::new();
        let record = log.recorder();
        let (term_tx, term_rx) = mpsc::channel::<()>();
        // Notification from the injected signal: the scan waits on it instead
        // of racing the timeout against the no-result budget.
        let term_tx = Mutex::new(term_tx);
        let signal = move |pgid, sig, origin| {
            record(pgid, sig, origin);
            if sig == Sig::Term {
                let _ = term_tx.lock().unwrap_or_else(|e| e.into_inner()).send(());
            }
        };
        let mut notified = false;
        let outcome = finish_group(
            params,
            FinishShared::new(),
            || Ok(()),
            FinishDeps {
                scan: |_, _| {
                    if !notified {
                        term_rx
                            .recv_timeout(Duration::from_secs(5))
                            .expect("timeout TERM must be signalled while the scan waits");
                        notified = true;
                    }
                    None
                },
                timer_group_alive: || None,
                signal,
                now: Instant::now,
                sleep: std::thread::sleep,
            },
        )
        .expect("finish ok");
        // Sample when finish_group returned, before writing/reading the file:
        // the shim publishes exit.json right after finish_group returns.
        let published_at = Instant::now();
        let entries = log.entries();
        let signals: Vec<Sig> = entries.iter().map(|entry| entry.sig).collect();
        assert_eq!(signals, [Sig::Term, Sig::Kill], "timeout must still reach KILL");
        let term_at = entries[0].at;
        let kill_at = entries[1].at;
        assert!(kill_at.duration_since(term_at) >= grace, "KILL before TERM grace: {:?}", kill_at - term_at);
        assert_eq!(outcome, FinishOutcome { stopped: None, timed_out: true });
        let (json, _) = write_outcome("keep-timeout-no-result", outcome);
        assert!(json.get("stopped").is_none(), "unknown stopped must be omitted: {json}");
        assert_eq!(json["timed_out"], true);
        assert!(
            published_at.duration_since(kill_at) >= budget,
            "exit.json must wait a full no-result budget after KILL: {:?}",
            published_at - kill_at
        );
    }

    /// Spec §12.2: a scan that confirms the group empty during the timeout
    /// TERM grace ends the wait at once, sends no KILL, and finishes before
    /// the grace ends.
    #[test]
    fn keep_empty_during_term_grace_finishes_at_once() {
        let mut params = short_params(true);
        params.timeout = Some(Duration::from_millis(150));
        params.cleanup_grace = Duration::from_secs(1);
        let grace = params.cleanup_grace;
        let log = SignalLog::new();
        let scan_log = log.clone();
        let outcome = finish_group(
            params,
            FinishShared::new(),
            || Ok(()),
            FinishDeps {
                scan: move |_, _| Some(u32::from(scan_log.first_time(Sig::Term).is_none())),
                timer_group_alive: || Some(true),
                signal: log.recorder(),
                now: Instant::now,
                sleep: std::thread::sleep,
            },
        )
        .expect("finish ok");
        let ended = Instant::now();
        let entries = log.entries();
        let signals: Vec<Sig> = entries.iter().map(|entry| entry.sig).collect();
        assert_eq!(signals, [Sig::Term], "empty group during TERM grace must skip KILL");
        let term_at = entries[0].at;
        assert!(ended.duration_since(term_at) < grace, "did not finish before TERM grace ended: {:?}", ended - term_at);
        assert_eq!(outcome, FinishOutcome { stopped: None, timed_out: true });
        let (json, _) = write_outcome("keep-empty-grace", outcome);
        assert!(json.get("stopped").is_none(), "empty group omits stopped: {json}");
        assert_eq!(json["timed_out"], true);
    }

    /// Spec §12.2: a confirmed-live scan (`Some(true)`) resets the no-result
    /// budget; two 70%-budget `None` runs separated by `Some(true)` do not
    /// add up to the budget, the wait ends via the confirming `Some(false)`
    /// scan (Empty) before the second `None` run fills a budget, and no
    /// signal is sent.
    #[test]
    fn keep_some_true_resets_budget() {
        use std::cell::Cell;
        use std::rc::Rc;
        let params = short_params(true);
        let budget = params.no_result_budget;
        let threshold = budget * 7 / 10;
        let base = Instant::now();
        let clock = Rc::new(Cell::new(base));
        let scan_clock = Rc::clone(&clock);
        let now_clock = Rc::clone(&clock);
        let sleep_clock = Rc::clone(&clock);
        let log = SignalLog::new();
        let mut phase_start = base;
        let mut saw_true = false;
        let mut second_none_start: Option<Instant> = None;
        let mut empty_scan: Option<(u32, Instant)> = None;
        let mut scans = 0u32;
        let outcome = finish_group(
            params,
            FinishShared::new(),
            || Ok(()),
            FinishDeps {
                scan: |_, _| {
                    scans += 1;
                    let at = scan_clock.get();
                    if at.duration_since(phase_start) < threshold {
                        if saw_true && second_none_start.is_none() {
                            second_none_start = Some(at);
                        }
                        None
                    } else if !saw_true {
                        saw_true = true;
                        phase_start = at;
                        Some(1)
                    } else {
                        if empty_scan.is_none() {
                            empty_scan = Some((scans, at));
                        }
                        Some(0)
                    }
                },
                timer_group_alive: || None,
                signal: log.recorder(),
                now: move || now_clock.get(),
                sleep: move |_| sleep_clock.set(sleep_clock.get() + Duration::from_millis(10)),
            },
        )
        .expect("finish ok");
        let finished_at = clock.get();
        assert!(saw_true, "the Some(true) scan must have happened");
        let (empty_scan_index, empty_at) =
            empty_scan.expect("the scan must return Some(false) once the second None run reaches 70%");
        let second_start = second_none_start.expect("the second None run must start after Some(true)");
        assert_eq!(scans, empty_scan_index, "no scan may run after the Some(false) confirmation");
        assert_eq!(finished_at, empty_at, "the wait must end at the Some(false) scan");
        assert!(
            finished_at.duration_since(second_start) < budget,
            "Empty must end the wait before the second None run fills the budget: {:?}",
            finished_at - second_start
        );
        assert!(
            finished_at.duration_since(base) > budget,
            "both no-result runs together exceed the budget; only the reset keeps this Empty"
        );
        assert!(scans >= 2);
        assert!(log.signals().is_empty(), "no signals on the keep_background wait");
        assert_eq!(outcome, FinishOutcome { stopped: None, timed_out: false });
        let (json, _) = write_outcome("keep-reset-budget", outcome);
        assert!(json.get("stopped").is_none(), "empty group omits stopped: {json}");
    }

    /// Spec §12.2: no scan starts at or after `start + budget`, and no scan
    /// deadline is later than `start + budget`. Covers two fake clocks:
    /// (1) each scan moves the clock to its deadline, so the post-scan check
    /// ends the wait; (2) each scan advances 1 ms and the poll sleep pushes
    /// the clock past the deadline, so the check at the top of the loop must
    /// stop another scan from starting.
    #[test]
    fn keep_no_scan_starts_past_budget() {
        use std::cell::Cell;
        use std::rc::Rc;
        let params = short_params(true);
        let budget = params.no_result_budget;
        let log = SignalLog::new();

        // (1) Every scan advances the fake clock to the deadline it received.
        {
            let base = Instant::now();
            let clock = Rc::new(Cell::new(base));
            let scan_clock = Rc::clone(&clock);
            let now_clock = Rc::clone(&clock);
            let mut starts: Vec<(Instant, Instant)> = Vec::new();
            let outcome = finish_group(
                params,
                FinishShared::new(),
                || Ok(()),
                FinishDeps {
                    scan: |_, deadline| {
                        starts.push((scan_clock.get(), deadline));
                        scan_clock.set(deadline);
                        None
                    },
                    timer_group_alive: || None,
                    signal: log.recorder(),
                    now: move || now_clock.get(),
                    sleep: |_| {},
                },
            )
            .expect("finish ok");
            let limit = base + budget;
            assert!(!starts.is_empty(), "at least one scan must run");
            for (at, deadline) in &starts {
                assert!(*at < limit, "scan started at or after start + budget: {:?}", at.duration_since(base));
                assert!(*deadline <= limit, "scan deadline past start + budget: {:?}", deadline.duration_since(base));
            }
            assert_eq!(outcome, FinishOutcome { stopped: None, timed_out: false });
            let (json, _) = write_outcome("keep-no-scan-past-budget-scan", outcome);
            assert!(json.get("stopped").is_none(), "unknown stopped omitted: {json}");
        }

        // (2) Each scan advances the clock by 1 ms; the poll sleeps push it
        // past `start + budget`. Without the deadline check at the top of the
        // wait loop, one more scan would start past the deadline.
        {
            let base = Instant::now();
            let clock = Rc::new(Cell::new(base));
            let scan_clock = Rc::clone(&clock);
            let now_clock = Rc::clone(&clock);
            let sleep_clock = Rc::clone(&clock);
            let mut starts: Vec<(Instant, Instant)> = Vec::new();
            let mut sleeps: Vec<(Instant, Instant)> = Vec::new();
            let outcome = finish_group(
                params,
                FinishShared::new(),
                || Ok(()),
                FinishDeps {
                    scan: |_, deadline| {
                        let at = scan_clock.get();
                        starts.push((at, deadline));
                        scan_clock.set(at + Duration::from_millis(1));
                        None
                    },
                    timer_group_alive: || None,
                    signal: log.recorder(),
                    now: move || now_clock.get(),
                    sleep: |limit| {
                        let before = sleep_clock.get();
                        let after = before + limit + Duration::from_millis(2);
                        sleeps.push((before, after));
                        sleep_clock.set(after);
                    },
                },
            )
            .expect("finish ok");
            let limit = base + budget;
            assert!(!starts.is_empty(), "at least one scan must run");
            for (at, deadline) in &starts {
                assert!(*at < limit, "scan started at or after start + budget: {:?}", at.duration_since(base));
                assert!(*deadline <= limit, "scan deadline past start + budget: {:?}", deadline.duration_since(base));
            }
            let crossed_at = sleeps
                .iter()
                .find(|(_, end)| *end >= limit)
                .map(|(_, end)| *end)
                .expect("a poll sleep must push the clock past start + budget");
            let last_scan_at = starts.last().expect("at least one scan").0;
            assert!(
                last_scan_at < crossed_at,
                "no scan may start after the poll sleep crosses the deadline: scan at {:?}, crossed at {:?}",
                last_scan_at.duration_since(base),
                crossed_at.duration_since(base)
            );
            assert_eq!(outcome, FinishOutcome { stopped: None, timed_out: false });
            let (json, _) = write_outcome("keep-no-scan-past-budget-sleep", outcome);
            assert!(json.get("stopped").is_none(), "unknown stopped omitted: {json}");
        }
        assert!(log.signals().is_empty(), "no-result wait must send no signal: {:?}", log.signals());
    }

    /// Spec §12.2 + ADR-0009, default job: the timeout thread sends TERM,
    /// then the main process exits. The main thread hands off (sets
    /// `finished`, sends `done_tx`) before `reap_group`, so the timeout
    /// thread never sends KILL; `reap_group` alone does TERM then KILL.
    #[test]
    fn default_timeout_then_exit_single_cleanup() {
        let mut params = short_params(false);
        params.timeout = Some(Duration::from_millis(100));
        let grace = params.cleanup_grace;
        let log = SignalLog::new();
        let wait_log = log.clone();
        let outcome = finish_group(
            params,
            FinishShared::new(),
            move || {
                wait_log.wait_for(Sig::Term);
                Ok(())
            },
            FinishDeps {
                scan: |_, _| Some(1),
                timer_group_alive: || Some(true),
                signal: log.recorder(),
                now: Instant::now,
                // Make reap_group's grace wait outlast the timeout thread's
                // own grace, so a missing handoff would let the timer KILL too.
                sleep: |limit| std::thread::sleep(limit + Duration::from_millis(150)),
            },
        )
        .expect("finish ok");
        let entries = log.entries();
        let origins_and_signals = log.origins_and_signals();
        assert_eq!(
            origins_and_signals,
            [
                (SignalOrigin::TimeoutThread, Sig::Term),
                (SignalOrigin::MainThread, Sig::Term),
                (SignalOrigin::MainThread, Sig::Kill),
            ],
            "only the timeout TERM, then reap_group TERM and KILL"
        );
        let reap_term = entries[1].at;
        let reap_kill = entries[2].at;
        assert!(
            reap_kill.duration_since(reap_term) >= grace,
            "reap_group KILL before TERM grace: {:?}",
            reap_kill - reap_term
        );
        assert_eq!(outcome, FinishOutcome { stopped: Some(1), timed_out: true });
        let (json, _) = write_outcome("default-timeout-single-cleanup", outcome);
        assert_eq!(json["stopped"], 1);
        assert_eq!(json["timed_out"], true);
    }

    /// The timer must still get the lock while the child runs, and whenever it
    /// holds the lock with `finished == false` the child must be unreaped.
    #[test]
    #[cfg(target_os = "linux")]
    fn lock_stays_available_and_never_shows_a_reaped_unfinished_child() -> std::io::Result<()> {
        let mut child = Command::new("sleep").arg("0.5").spawn()?;
        let pid = child.id();
        let finished = Arc::new(Mutex::new(false));
        let watcher = {
            let finished = Arc::clone(&finished);
            std::thread::spawn(move || {
                let (mut grabs, start) = (0u32, Instant::now());
                loop {
                    let done = finished.lock().unwrap_or_else(|e| e.into_inner());
                    if *done {
                        return grabs;
                    }
                    // Unreaped (running or zombie) children keep their /proc entry.
                    assert!(std::path::Path::new(&format!("/proc/{pid}")).exists(), "reaped before finished");
                    grabs += 1;
                    drop(done);
                    assert!(start.elapsed() < Duration::from_secs(5));
                    std::thread::sleep(Duration::from_millis(5));
                }
            })
        };
        reap_and_finish(&mut child, &finished)?;
        let grabs = watcher.join().map_err(|_| std::io::Error::other("watcher panicked"))?;
        assert!(grabs > 10, "timer side was starved: {grabs} lock acquisitions");
        Ok(())
    }

    #[test]
    fn append_log_marks_incomplete_on_write_failure() -> std::io::Result<()> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("ych-shim-incomplete-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let limits = crate::joblog::RotationLimits { head_bytes: 16, segment_bytes: 16 };
        let log = Mutex::new(crate::joblog::Writer::create_with_limits(&dir, limits)?);
        let failed = AtomicBool::new(false);

        // First segment fills cleanly; output_incomplete stays false.
        super::append_log(&log, crate::joblog::STDOUT, b"0123456789abcdef", &failed);
        assert!(!failed.load(Ordering::SeqCst));

        // Block rotation to seg-1.log by placing a directory at its path.
        std::fs::create_dir(dir.join("seg-1.log"))?;
        super::append_log(&log, crate::joblog::STDOUT, b"overflow", &failed);
        assert!(failed.load(Ordering::SeqCst), "log write failure must mark output_incomplete");

        // Subsequent writes stay marked incomplete without panicking.
        super::append_log(&log, crate::joblog::STDERR, b"more", &failed);
        assert!(failed.load(Ordering::SeqCst));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
