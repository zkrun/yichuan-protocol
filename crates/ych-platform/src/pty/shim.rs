//! The terminal job's shim supervisor (spec §12.12, ADR-0016): starts the
//! per-job tmux server and the pipe-pane FIFO output, feeds typed input
//! through `input::run`, supervises the gate and ends the job in the fixed
//! order of spec §12.12.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ych_proto::interact::tmux_history_limit;
use ych_text::redact::{Policy, Redactor};

use super::bounded::{BoundedOutput, run_bounded};
use super::{PIPED_FILE, capture, drain};
use crate::input::{self, Sink};
use crate::joblog::{STDOUT, Writer};
use crate::proc::ych_signal::Sig;
use crate::proc::{self, PidFd, Session};
use crate::shim::sudo;
use crate::{
    EXIT_FILE, ExitInfo, InputRef, PID_FILE, PTY_EXIT, PTY_GO, PTY_RELEASE, PidInfo, RawScreen, SCREEN_FILE, ShimPty,
    ShimSpec, write_json_atomic,
};

/// What `parse_pane` reads.
const PANE_FORMAT: &str = "#{pane_pid} #{pane_tty} #{pane_width} #{pane_height}";

/// The terminal shim entry point called by `shim::run` when `spec.pty` is
/// present.
pub(crate) fn shim_run(dir: &Path, spec: ShimSpec) -> Result<()> {
    match run_inner(dir, spec) {
        Ok(()) => Ok(()),
        Err(e) => {
            let info = ExitInfo {
                code: Some(126),
                error: Some(format!("{e:#}")),
                end_ms: crate::now_ms(),
                ..Default::default()
            };
            let _ = write_json_atomic(&dir.join(EXIT_FILE), &info);
            Ok(())
        }
    }
}

/// A tmux client command for this job's server with the job's environment
/// (never the daemon's or shim's own environment).
fn tmux_cmd(tmux: &Path, socket: &Path, env: &[(String, String)]) -> Command {
    let mut cmd = Command::new(tmux);
    cmd.arg("-S").arg(socket);
    cmd.env_clear();
    cmd.envs(env.iter().map(|(k, v)| (k, v)));
    cmd
}

/// One tmux client invocation, bounded by `timeout` computed before spawn
/// (spec §12.12). A command still running at the deadline is killed and
/// reported as timed out; its reader threads are not joined.
fn tmux_bounded(cmd: Command, timeout: Duration) -> io::Result<BoundedOutput> {
    let deadline = Instant::now() + timeout;
    run_bounded(cmd, deadline)
}

fn tmux_display(pty: &ShimPty, env: &[(String, String)], format: &str) -> io::Result<String> {
    let mut cmd = tmux_cmd(&pty.tmux, &pty.socket, env);
    cmd.arg("display").arg("-p").arg("-t").arg("ych").arg(format);
    let out = tmux_bounded(cmd, Duration::from_secs(2))?;
    if out.timed_out || !out.success {
        return Err(io::Error::other(format!(
            "tmux display failed{}: {}",
            if out.timed_out { " (timeout)" } else { "" },
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim_end_matches('\n').to_owned())
}

/// Gate pid and tty from the `PANE_FORMAT` answer. A pane of another size
/// than requested is an error: the program must not start in it (spec §12.12).
fn parse_pane(answer: &str, cols: u32, rows: u32) -> Result<(u32, String)> {
    let fields: Vec<&str> = answer.split_whitespace().collect();
    let &[pid, tty, width, height] = fields.as_slice() else {
        anyhow::bail!("tmux display returned unexpected pane fields: {answer:?}");
    };
    let pid: u32 = pid.parse().context("pane_pid")?;
    let width: u32 = width.parse().context("pane_width")?;
    let height: u32 = height.parse().context("pane_height")?;
    if (width, height) != (cols, rows) {
        anyhow::bail!("tmux started the terminal at {width}x{height}, not {cols}x{rows}");
    }
    Ok((pid, tty.to_owned()))
}

fn has_session(pty: &ShimPty, env: &[(String, String)]) -> bool {
    let mut cmd = tmux_cmd(&pty.tmux, &pty.socket, env);
    cmd.args(["has-session", "-t", "ych"]);
    matches!(tmux_bounded(cmd, Duration::from_secs(1)), Ok(out) if !out.timed_out && out.success)
}

fn kill_server(pty: &ShimPty, env: &[(String, String)]) {
    let mut cmd = tmux_cmd(&pty.tmux, &pty.socket, env);
    cmd.arg("kill-server");
    let _ = tmux_bounded(cmd, Duration::from_secs(2));
}

fn shell_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for c in value.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// The terminal sink: typed text and secret values go through
/// `tmux load-buffer -` on the client's stdin and `paste-buffer -d -r`;
/// `send-keys` gets only key names (spec §12.9).
#[derive(Debug)]
struct TtySink {
    tmux: PathBuf,
    socket: PathBuf,
    env: Vec<(String, String)>,
}

impl TtySink {
    fn send_keys(&self, key: &str) -> io::Result<()> {
        let mut cmd = tmux_cmd(&self.tmux, &self.socket, &self.env);
        cmd.args(["send-keys", "-t", "ych", key]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let status = cmd.status()?;
        if status.success() { Ok(()) } else { Err(io::Error::other(format!("tmux send-keys failed: {status}"))) }
    }

    fn load_buffer(&self, data: &[u8]) -> io::Result<()> {
        let mut cmd = tmux_cmd(&self.tmux, &self.socket, &self.env);
        cmd.args(["load-buffer", "-b", "ych-in", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cmd.spawn()?;
        let write_result = match child.stdin.take() {
            Some(mut stdin) => {
                let result = stdin.write_all(data);
                drop(stdin);
                result
            }
            None => Ok(()),
        };
        let status = child.wait()?;
        write_result?;
        if status.success() { Ok(()) } else { Err(io::Error::other(format!("tmux load-buffer failed: {status}"))) }
    }

    fn paste_buffer(&self) -> io::Result<()> {
        let mut cmd = tmux_cmd(&self.tmux, &self.socket, &self.env);
        cmd.args(["paste-buffer", "-d", "-r", "-b", "ych-in", "-t", "ych"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let status = cmd.status()?;
        if status.success() { Ok(()) } else { Err(io::Error::other(format!("tmux paste-buffer failed: {status}"))) }
    }
}

impl Sink for TtySink {
    fn bytes(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.load_buffer(data)?;
        self.paste_buffer()
    }

    fn end_of_line(&mut self) -> io::Result<()> {
        self.send_keys("Enter")
    }

    fn key(&mut self, name: &str) -> io::Result<()> {
        let key = match name {
            "PageUp" => "PPage",
            "PageDown" => "NPage",
            "Delete" => "DC",
            "Insert" => "IC",
            other => other,
        };
        self.send_keys(key)
    }

    fn close(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn read_pty_exit(dir: &Path) -> Option<ExitInfo> {
    crate::read_json::<ExitInfo>(&dir.join(PTY_EXIT))
}

fn wait_pidfd(fd: &PidFd, limit: Duration) -> bool {
    let until = Instant::now() + limit;
    loop {
        if fd.exited() {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Release a gate that is still present on the terminal-lost path: create
/// `pty.release`, wait up to 1 s for it to exit and kill it through its
/// pidfd if it has not (spec §12.12).
fn release_gate_last(dir: &Path, gate: &PidFd) {
    if gate.exited() {
        return;
    }
    let _ = File::create(dir.join(PTY_RELEASE));
    if !wait_pidfd(gate, Duration::from_secs(1)) {
        let _ = gate.signal(Sig::Kill);
        let _ = wait_pidfd(gate, Duration::from_secs(1));
    }
}

/// Maximum time to reap remaining session members, counted from before the
/// first TERM (spec §12.12, card P3-04, PR #70 ruling M6).
const REAP_BUDGET: Duration = Duration::from_secs(10);

/// Delay from the first TERM to KILL (spec §12.12: "TERM, KILL after 5 s").
const KILL_DELAY: Duration = Duration::from_secs(5);

/// The session operations the reap loop needs; [`Session`] is the real
/// implementation and tests inject a fake session (card P3-13 M6).
trait ReapTarget {
    fn signal(&mut self, sig: Sig, spare_gate: bool) -> Result<usize, proc::Unidentified>;
    fn members_left(&mut self, spare_gate: bool) -> Option<usize>;
    fn identified(&self) -> bool;
}

impl ReapTarget for Session {
    fn signal(&mut self, sig: Sig, spare_gate: bool) -> Result<usize, proc::Unidentified> {
        Session::signal(self, sig, spare_gate)
    }

    fn members_left(&mut self, spare_gate: bool) -> Option<usize> {
        Session::members_left(self, spare_gate)
    }

    fn identified(&self) -> bool {
        Session::identified(self)
    }
}

/// Reap the remaining session members (the gate spared): TERM, KILL after
/// 5 s, until `members_left(spare_gate)` is `Some(0)`, at most
/// `REAP_BUDGET` from before the first TERM. When the timeout path already
/// sent TERM at `term_sent_at`, no new TERM is sent and KILL follows 5 s
/// after that TERM (immediately if already due).
///
/// Each round is in the fixed order of card P3-13 M6: (1) `now >= deadline`
/// returns; (2) KILL is signalled at `kill_at`, before the scan; (3)
/// `members_left`: `Some(0)` returns, `Some(_)` continues, `None` returns
/// only when no anchor identifies the session any more (`!identified()`),
/// and otherwise continues whether or not the gate is present (a scan
/// without result is not an empty session); (4) sleep
/// `min(50 ms, deadline - now)`.
fn reap_loop<S: ReapTarget>(
    session: &mut S,
    spare_gate: bool,
    term_sent_at: Option<Instant>,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
) {
    let term_at = match term_sent_at {
        Some(at) => at,
        None => {
            let at = now();
            let _ = session.signal(Sig::Term, spare_gate);
            at
        }
    };
    let deadline = term_at + REAP_BUDGET;
    let kill_at = term_at + KILL_DELAY;
    let mut killed = false;
    loop {
        let at = now();
        if at >= deadline {
            return;
        }
        if !killed && at >= kill_at {
            let _ = session.signal(Sig::Kill, spare_gate);
            killed = true;
        }
        match session.members_left(spare_gate) {
            Some(0) => return,
            Some(_) => {}
            None => {
                // `None` with no anchor present means no member can be
                // identified any more (spec §12.12: "until none is left or
                // none can be identified"). `None` while an anchor still
                // identifies the session is a scan without result and stays
                // in the loop whether or not the gate is present (card P3-13
                // M6).
                if !session.identified() {
                    return;
                }
            }
        }
        let leftover = deadline.saturating_duration_since(now());
        if leftover.is_zero() {
            return;
        }
        sleep(Duration::from_millis(50).min(leftover));
    }
}

fn reap_session(session: &mut Session, spare_gate: bool, term_sent_at: Option<Instant>) {
    reap_loop(session, spare_gate, term_sent_at, Instant::now, std::thread::sleep);
}

/// Two-probe loss check for the normal end path (spec §12.12 "Terminal
/// lost"; card P3-13 M2): `probe` reports whether the server still answers
/// `has-session`. One failure is confirmed by a second probe 1 s later; only
/// when both fail is the server considered lost. The first success stops
/// probing at once.
fn server_lost_after_probes(probe: impl Fn() -> bool, sleep: impl Fn(Duration)) -> bool {
    if probe() {
        return false;
    }
    sleep(Duration::from_secs(1));
    !probe()
}

/// Feed every chunk to `append`, returning `true` when all appends succeeded.
/// After the first `append` error nothing more is written, but the chunks are
/// still consumed until the iterator ends (so the reader thread is never
/// blocked), and `false` is returned (card P3-13 log write errors).
fn log_chunks<B: AsRef<[u8]>>(
    chunks: impl IntoIterator<Item = B>,
    mut append: impl FnMut(&[u8]) -> io::Result<()>,
) -> bool {
    let mut ok = true;
    for chunk in chunks {
        if ok && append(chunk.as_ref()).is_err() {
            ok = false;
        }
    }
    ok
}

/// Run `scrub` on a separate thread, feeding the safe chunks it emits to
/// `append` through a bounded channel. The result is `true` only when every
/// append succeeded, the scrubbing thread joined without panicking, and it
/// signalled its normal end (card P3-13 M4): a panicking or prematurely ended
/// scrubbing thread also marks the log write as failed.
fn log_with_scrub(
    scrub: impl FnOnce(mpsc::SyncSender<Vec<u8>>) + Send + 'static,
    append: impl FnMut(&[u8]) -> io::Result<()>,
) -> bool {
    let (safe_tx, safe_rx) = mpsc::sync_channel::<Vec<u8>>(16);
    let (scrub_done_tx, scrub_done_rx) = mpsc::channel::<()>();
    let scrub_thread = std::thread::spawn(move || {
        scrub(safe_tx);
        let _ = scrub_done_tx.send(());
    });
    let written = log_chunks(safe_rx, append);
    let joined = scrub_thread.join().is_ok();
    let normal_end = matches!(scrub_done_rx.try_recv(), Ok(()));
    written && joined && normal_end
}

/// Save the last screen and up to 2000 history lines, masked as `job.screen`
/// masks them (spec §12.11), when the screen can still be captured. The
/// captured rows are passed to `mask_window` as they are, trailing spaces
/// included: tmux >= 3.4 captures each row to its last written cell with
/// `-T`, and trimming would drop content spaces at a wrapped row's end
/// (PR #70 ruling 4).
fn save_screen(dir: &Path, pty: &ShimPty, redactor: &Redactor, scope: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    let Ok(raw) = capture(pty, 2000, deadline) else { return };
    let lines = ych_text::screen::mask_window(
        redactor,
        scope,
        &raw.lines,
        raw.context as usize,
        raw.cols,
        raw.top_cut,
        Policy::Full,
    );
    let saved = RawScreen {
        cols: raw.cols,
        rows: raw.rows,
        cursor_x: raw.cursor_x,
        cursor_y: raw.cursor_y,
        alt_screen: raw.alt_screen,
        history: raw.history,
        context: 0,
        top_cut: false,
        lines,
    };
    let _ = write_json_atomic(&dir.join(SCREEN_FILE), &saved);
}

struct ServerCleanup<'a> {
    pty: &'a ShimPty,
    env: &'a [(String, String)],
    armed: bool,
}

impl Drop for ServerCleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            kill_server(self.pty, self.env);
        }
    }
}

fn run_inner(dir: &Path, spec: ShimSpec) -> Result<()> {
    let pty = spec.pty.clone().context("shim: spec.pty missing")?;
    let scope = dir.file_name().and_then(|s| s.to_str()).context("job id")?.to_owned();
    let mut key = [0u8; 32];
    std::io::stdin().read_exact(&mut key).context("read redaction key")?;
    let state = dir.parent().and_then(Path::parent).context("missing state directory")?.to_path_buf();
    let _lock = {
        let lock = sudo::private_dir(&state)?;
        lock.try_lock_shared().map_err(io::Error::other)?;
        lock
    };
    let values = sudo::registered(&state)?;
    let redactor = Arc::new(Redactor::new(&values, &key));
    let env = spec.env.clone();

    // tmux.conf: status off, remain-on-exit off (tmux flushes pipe-pane
    // before closing the pane and the server exits with its last session),
    // exit-empty on, history 2000 + context rows (PR #70 ruling M1).
    fs::write(
        dir.join("tmux.conf"),
        format!(
            "set -g status off\nset -g remain-on-exit off\nset -s exit-empty on\nset -g history-limit {}\n",
            tmux_history_limit(pty.cols)
        ),
    )?;
    // FIFO for pipe-pane output. The shim opens the non-blocking read end
    // first and then a write end of its own so the read end does not see EOF
    // before pipe-pane attaches.
    let fifo = dir.join("pty.fifo");
    let _ = fs::remove_file(&fifo);
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).map_err(io::Error::from)?;
    let fifo_reader = OpenOptions::new().read(true).custom_flags(nix::libc::O_NONBLOCK).open(&fifo)?;
    let fifo_writer = OpenOptions::new().write(true).custom_flags(nix::libc::O_NONBLOCK).open(&fifo)?;

    // Program arguments, cwd and environment do not pass through tmux: the
    // gate takes them from spec.json (spec §12.12, PR #70 ruling M3).
    let exe = std::env::current_exe().context("current executable")?;
    let mut new_session = tmux_cmd(&pty.tmux, &pty.socket, &env);
    new_session
        .arg("-f")
        .arg(dir.join("tmux.conf"))
        .arg("new-session")
        .arg("-d")
        .arg("-s")
        .arg("ych")
        .arg("-x")
        .arg(pty.cols.to_string())
        .arg("-y")
        .arg(pty.rows.to_string())
        .arg("--")
        .arg(&exe)
        .arg("pty-gate")
        .arg(dir);
    let out = tmux_bounded(new_session, Duration::from_secs(5))?;
    if out.timed_out || !out.success {
        return Err(anyhow::anyhow!(
            "tmux new-session failed{}: {}",
            if out.timed_out { " (timeout)" } else { "" },
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut server = ServerCleanup { pty: &pty, env: &env, armed: true };
    // With no client attached, tmux 3.2a ignores new-session -x/-y and
    // starts at 80x24 (card P3-15), so set the size on the window itself.
    // Not `window-size manual` in tmux.conf: every terminal job failed with
    // it on tmux 3.4. The gate still waits for pty.go, so the program only
    // sees the final size; parse_pane checks it below.
    let mut resize = tmux_cmd(&pty.tmux, &pty.socket, &env);
    resize.args(["resize-window", "-t", "ych", "-x"]).arg(pty.cols.to_string()).arg("-y").arg(pty.rows.to_string());
    let out = tmux_bounded(resize, Duration::from_secs(2))?;
    if out.timed_out || !out.success {
        return Err(anyhow::anyhow!(
            "tmux resize-window failed{}: {}",
            if out.timed_out { " (timeout)" } else { "" },
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut pipe_pane = tmux_cmd(&pty.tmux, &pty.socket, &env);
    let pipe_command =
        format!("exec {} pty-pipe {}", shell_quote(&exe.to_string_lossy()), shell_quote(&dir.to_string_lossy()));
    pipe_pane.args(["pipe-pane", "-O", "-t", "ych"]).arg(pipe_command);
    let out = tmux_bounded(pipe_pane, Duration::from_secs(2))?;
    if out.timed_out || !out.success {
        return Err(anyhow::anyhow!(
            "tmux pipe-pane failed{}: {}",
            if out.timed_out { " (timeout)" } else { "" },
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let log = Arc::new(Mutex::new(Writer::create(dir)?));
    let (chunk_tx, chunk_rx) = mpsc::channel::<Vec<u8>>();
    let (drain_tx, drain_rx) = mpsc::channel::<()>();
    let (reader_done_tx, reader_done_rx) = mpsc::channel::<io::Result<bool>>();
    let reader_thread = {
        let mut reader = fifo_reader;
        let mut writer = Some(fifo_writer);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 64 * 1024];
            let result: io::Result<bool> = loop {
                if drain_rx.try_recv().is_ok() {
                    let res = {
                        let mut send = |chunk: &[u8]| {
                            chunk_tx
                                .send(chunk.to_vec())
                                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "log stream closed"))
                        };
                        drain(&mut reader, writer.take(), &mut send)
                    };
                    break res;
                }
                match reader.read(&mut buf) {
                    Ok(0) => break Ok(true),
                    Ok(n) => {
                        if chunk_tx.send(buf[..n].to_vec()).is_err() {
                            break Ok(false);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => break Err(e),
                }
            };
            let _ = reader_done_tx.send(result);
        })
    };
    let (log_done_tx, log_done_rx) = mpsc::channel::<bool>();
    let log_thread = {
        let redactor = Arc::clone(&redactor);
        let log = Arc::clone(&log);
        let scope = scope.clone();
        std::thread::spawn(move || {
            // Scrub the raw stream in order and hand the safe chunks to
            // `log_chunks` through a small bounded channel, so a failed log
            // write never blocks the reader and memory stays bounded (card
            // P3-13 log write errors). The scrubbing thread's own result is
            // part of the log result (card P3-13 M4).
            let ok = log_with_scrub(
                move |safe_tx| {
                    redactor.scrub_stream(&scope, chunk_rx.iter(), Policy::RegisteredOnly, move |safe| {
                        let _ = safe_tx.send(safe.to_vec());
                    });
                },
                |safe| {
                    let mut w = log.lock().map_err(|_| io::Error::other("log lock poisoned"))?;
                    w.append(STDOUT, safe)
                },
            );
            let _ = log_done_tx.send(ok);
        })
    };

    // All fallible setup happens before pty.go exists: the gate is still
    // waiting, so a failure here kills the server and returns without the
    // program ever starting (PR #70 ruling M4).
    let (gate_pid, pane_tty) = parse_pane(&tmux_display(&pty, &env, PANE_FORMAT)?, pty.cols, pty.rows)?;
    let gate_start = proc::leader_start(gate_pid).context("gate start time")?;
    let mut session = Session::pin_gate(gate_pid, gate_start).context("pin gate")?;
    let gate_fd = PidFd::open(gate_pid, Some(gate_start)).context("open gate pidfd")?;
    let me = std::process::id();
    let pid = PidInfo {
        shim_pid: me,
        shim_start: proc::start_time(me).unwrap_or(0),
        child_pid: gate_pid,
        child_start: Some(gate_start),
        pgid: gate_pid,
        input: Some(InputRef::Tty { path: pane_tty }),
        pty: true,
    };
    write_json_atomic(&dir.join(PID_FILE), &pid)?;

    let input_stop = Arc::new(AtomicBool::new(false));
    let (input_done_tx, input_done_rx) = mpsc::channel::<()>();
    {
        let stop = Arc::clone(&input_stop);
        let input_dir = dir.to_path_buf();
        let input_state = state.clone();
        let mut sink = TtySink { tmux: pty.tmux.clone(), socket: pty.socket.clone(), env: env.clone() };
        std::thread::spawn(move || {
            let _ = input::run(&input_dir, &input_state, &mut sink, &|| stop.load(Ordering::SeqCst));
            let _ = input_done_tx.send(());
        });
    }

    // The program starts once pty.go exists; the timeout is measured from
    // here (spec §12.2, §12.12). After this point there are only the two
    // end paths below, no early-return error branch.
    let timer_start = Instant::now();
    if let Err(e) = File::create(dir.join(PTY_GO)) {
        return Err(anyhow::Error::new(e).context("create pty.go"));
    }

    let timeout_deadline = spec.timeout_ms.filter(|&ms| ms > 0).map(|ms| timer_start + Duration::from_millis(ms));
    let mut timed_out = false;
    let mut timeout_term_at: Option<Instant> = None;
    let mut timeout_killed = false;
    let mut server_failures = 0u32;
    let mut next_server_check = timer_start + Duration::from_secs(1);

    let (normal, gate_exit, server_lost) = loop {
        if let Some(info) = read_pty_exit(dir) {
            break (true, Some(info), false);
        }
        if gate_fd.exited() {
            if let Some(info) = read_pty_exit(dir) {
                break (true, Some(info), false);
            }
            break (false, None, false);
        }
        let now = Instant::now();
        if let Some(deadline) = timeout_deadline {
            if !timed_out && now >= deadline {
                timed_out = true;
                let t0 = Instant::now();
                let _ = session.signal(Sig::Term, true);
                timeout_term_at = Some(t0);
            }
            if timed_out
                && !timeout_killed
                && timeout_term_at.is_some_and(|term_at| now >= term_at + Duration::from_secs(5))
            {
                let _ = session.signal(Sig::Kill, true);
                timeout_killed = true;
            }
        }
        if now >= next_server_check {
            let started = Instant::now();
            if has_session(&pty, &env) {
                server_failures = 0;
            } else {
                server_failures += 1;
            }
            // Pin every member while the gate is still present, whether or
            // not has-session succeeded (PR #70 ruling M5).
            if session.gate_present() {
                session.pin_members();
            }
            if server_failures >= 2 {
                break (false, None, true);
            }
            next_server_check = started + Duration::from_secs(1);
        }
        std::thread::sleep(Duration::from_millis(100));
    };

    input_stop.store(true, Ordering::SeqCst);
    let mut status = gate_exit;
    let mut force_incomplete = server_lost;
    if normal {
        // Normal end (spec §12.12, PR #70 ruling M1): reap remaining members,
        // save the screen while the gate still holds the pane, release the
        // gate, read the FIFO to its end, stop the server (normally already
        // gone), write exit.json.
        reap_session(&mut session, true, timeout_term_at);
        save_screen(dir, &pty, &redactor, &scope);
        // The server must still be answering while the gate holds the pane;
        // if it stopped, output may have been lost (spec §12.12). One failed
        // probe is confirmed 1 s later before the job is marked incomplete
        // (card P3-13 M2).
        if server_lost_after_probes(|| has_session(&pty, &env), std::thread::sleep) {
            force_incomplete = true;
        }
        let _ = File::create(dir.join(PTY_RELEASE));
    } else {
        // Terminal lost: save the screen if still possible, read pty.exit
        // once (a status recorded before the first cleanup signal; one
        // caused by that cleanup does not count), reap the session, release
        // the gate last, read the FIFO to its end, stop the server.
        save_screen(dir, &pty, &redactor, &scope);
        status = status.or_else(|| read_pty_exit(dir));
        reap_session(&mut session, true, None);
        release_gate_last(dir, &gate_fd);
    }
    let drain_result = {
        let _ = drain_tx.send(());
        reader_done_rx.recv_timeout(Duration::from_secs(11))
    };
    let eof = matches!(&drain_result, Ok(Ok(true)));
    if drain_result.is_ok() {
        let _ = reader_thread.join();
    }
    kill_server(&pty, &env);
    server.armed = false;
    let _ = input_done_rx.recv_timeout(Duration::from_millis(500));
    let log_done = log_done_rx.recv_timeout(Duration::from_secs(2));
    let log_finished = log_done.is_ok();
    let log_written = matches!(log_done, Ok(true));
    if log_finished {
        let _ = log_thread.join();
    }
    let piped = dir.join(PIPED_FILE).is_file();
    let output_incomplete = !eof || !piped || !log_finished || force_incomplete || !log_written;
    // The gate has exited by the time the job is final (spec §12.12).
    if !gate_fd.exited() && !wait_pidfd(&gate_fd, Duration::from_secs(2)) {
        let _ = gate_fd.signal(Sig::Kill);
        let _ = wait_pidfd(&gate_fd, Duration::from_secs(1));
    }
    let exit = match status {
        Some(info) => ExitInfo {
            code: info.code,
            signal: info.signal,
            timed_out: timed_out || info.timed_out,
            end_ms: info.end_ms,
            error: info.error,
            stopped: info.stopped,
            output_incomplete,
        },
        None => ExitInfo {
            code: None,
            signal: Some("HUP".to_owned()),
            timed_out,
            end_ms: crate::now_ms(),
            error: None,
            stopped: None,
            output_incomplete,
        },
    };
    if let Ok(mut w) = log.lock() {
        w.flush_stats();
    }
    write_json_atomic(&dir.join(EXIT_FILE), &exit)?;
    // `session` stays alive until the exit record is written (spec §12.12).
    drop(session);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::fs;
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::{ReapTarget, has_session, parse_pane};
    use crate::ShimPty;
    use crate::proc::ych_signal::Sig;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ych-pty-shim-{tag}-{}-{}", std::process::id(), crate::now_ms()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// Spec §12.12: a terminal of another size is a start error.
    #[test]
    fn pane_size_mismatch_is_an_error() {
        let ok = parse_pane("123 /dev/pts/4 100 30", 100, 30).expect("matching size");
        assert_eq!(ok, (123, "/dev/pts/4".to_owned()));
        let err = parse_pane("123 /dev/pts/4 80 24", 100, 30).expect_err("wrong size").to_string();
        assert!(err.contains("80x24") && err.contains("100x30"), "{err}");
        for bad in ["", "123 /dev/pts/4", "123 /dev/pts/4 100", "123 /dev/pts/4 100 30 1", "x /dev/pts/4 100 30"] {
            assert!(parse_pane(bad, 100, 30).is_err(), "{bad:?}");
        }
    }

    /// Card P3-04 (T9c for has-session): a fake tmux whose background child
    /// inherited stdout keeps the pipe open; the bounded has-session helper
    /// returns false within its 1 s bound + 500 ms.
    #[test]
    fn has_session_times_out_when_a_child_keeps_stdout_open() {
        let dir = temp_dir("has-session-inherited");
        let pid_file = dir.join("bg.pid");
        let tmux = dir.join("tmux");
        let script = format!("#!/bin/sh\nsleep 30 &\necho $! > '{}'\nexec sleep 30\n", pid_file.to_string_lossy());
        fs::write(&tmux, script).expect("write fake tmux");
        fs::set_permissions(&tmux, fs::Permissions::from_mode(0o755)).expect("chmod");
        let pty = ShimPty { cols: 80, rows: 10, socket: dir.join("job.sock"), tmux, tmux_version: (3, 4) };
        let env: Vec<(String, String)> = Vec::new();
        let started = Instant::now();
        let alive = has_session(&pty, &env);
        let elapsed = started.elapsed();
        if let Ok(text) = fs::read_to_string(&pid_file)
            && let Ok(pid) = text.trim().parse::<i32>()
        {
            let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::Signal::SIGKILL);
        }
        assert!(!alive, "a timed-out has-session is false");
        assert!(elapsed <= Duration::from_millis(1500), "has-session took {elapsed:?}");
        assert!(elapsed >= Duration::from_millis(700), "returned before its 1 s bound: {elapsed:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(super::shell_quote("/a b/it's"), "'/a b/it'\\''s'");
    }

    /// Card P3-13 M2: one failed `has-session` probe is confirmed 1 s later;
    /// `[false, true]` is not lost, `[false, false]` is lost, `[true]` probes
    /// once and does not sleep. Probe and sleep calls are recorded in one
    /// event sequence.
    #[test]
    fn normal_end_single_probe_failure_is_not_lost() {
        #[derive(Debug, Clone, PartialEq, Eq)]
        enum Event {
            Probe(bool),
            Sleep(Duration),
        }
        use Event::{Probe, Sleep};

        let run = |answers: Vec<bool>| {
            let answers = RefCell::new(answers);
            let events = Rc::new(RefCell::new(Vec::<Event>::new()));
            let probe_events = Rc::clone(&events);
            let sleep_events = Rc::clone(&events);
            let lost = super::server_lost_after_probes(
                || {
                    let answer = answers.borrow_mut().remove(0);
                    probe_events.borrow_mut().push(Probe(answer));
                    answer
                },
                |d| sleep_events.borrow_mut().push(Sleep(d)),
            );
            (lost, events.borrow().clone())
        };

        let (lost, events) = run(vec![false, false]);
        assert!(lost, "[false, false]: two failed probes mean the server is lost");
        assert_eq!(
            events,
            vec![Probe(false), Sleep(Duration::from_secs(1)), Probe(false)],
            "[false, false]: the second probe is 1 s after the first"
        );

        let (lost, events) = run(vec![false, true]);
        assert!(!lost, "[false, true]: a single failed probe is not lost");
        assert_eq!(
            events,
            vec![Probe(false), Sleep(Duration::from_secs(1)), Probe(true)],
            "[false, true]: the failure is confirmed by a second probe 1 s later"
        );

        let (lost, events) = run(vec![true]);
        assert!(!lost, "[true]: a successful probe means the server is alive");
        assert_eq!(events, vec![Probe(true)], "[true]: only one probe, no sleep");
    }

    /// A scan (`members_left`) and a signal recorded in the same event
    /// sequence, both stamped with the fake clock.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ReapEvent {
        Signal(Instant, Sig),
        Scan(Instant, Option<usize>),
    }

    /// Fake session for `reap_loop` tests: a shared fake clock advanced by the
    /// test's sleep closure, a scripted `members_left` sequence (default
    /// `Some(1)` once drained), and one event list for scans and signals;
    /// `identified` stands in for an anchor still pinning the session even
    /// when the gate is gone.
    struct FakeReaper {
        clock: Rc<Cell<Instant>>,
        identified: bool,
        members: VecDeque<Option<usize>>,
        events: Vec<ReapEvent>,
    }

    impl ReapTarget for FakeReaper {
        fn signal(&mut self, sig: Sig, _spare_gate: bool) -> Result<usize, crate::proc::Unidentified> {
            if !self.identified {
                return Err(crate::proc::Unidentified { sent: 0 });
            }
            self.events.push(ReapEvent::Signal(self.clock.get(), sig));
            Ok(1)
        }

        fn members_left(&mut self, _spare_gate: bool) -> Option<usize> {
            let left = self.members.pop_front().unwrap_or(Some(1));
            self.events.push(ReapEvent::Scan(self.clock.get(), left));
            left
        }

        fn identified(&self) -> bool {
            self.identified
        }
    }

    /// Card P3-13 M6: with the gate gone but another pinned anchor still
    /// identifying the session, `None` (a scan without result) does not end
    /// the loop, and KILL is still sent at `kill_at`, before the scan of that
    /// round. Rounds before `kill_at` only scan. With no anchor at all, the
    /// first `None` returns and no further event follows.
    #[test]
    fn reap_none_with_anchor_keeps_killing() {
        let t0 = Instant::now();
        let kill_at = t0 + Duration::from_secs(5);
        let deadline = t0 + Duration::from_secs(10);
        // Gate gone, another pinned anchor present: `identified()` stays true
        // and `members_left` returns `None` first, then `Some(1)`.
        let clock = Rc::new(Cell::new(t0));
        let mut fake = FakeReaper {
            clock: Rc::clone(&clock),
            identified: true,
            members: VecDeque::from([None]),
            events: Vec::new(),
        };
        let now_clock = Rc::clone(&clock);
        let sleep_clock = Rc::clone(&clock);
        super::reap_loop(
            &mut fake,
            true,
            None,
            move || now_clock.get(),
            move |d| {
                let now = sleep_clock.get();
                sleep_clock.set(now + d);
            },
        );

        assert_eq!(clock.get(), deadline, "the test sleep closure advanced the fake clock to the deadline");
        assert_eq!(
            fake.events.first(),
            Some(&ReapEvent::Signal(t0, Sig::Term)),
            "TERM is sent once before the loop at t0"
        );
        assert_eq!(
            fake.events.get(1),
            Some(&ReapEvent::Scan(t0, None)),
            "the first round scans at t0 and gets None, and the loop continues"
        );
        let kill_index = fake
            .events
            .iter()
            .position(|event| matches!(event, ReapEvent::Signal(_, Sig::Kill)))
            .expect("KILL is sent at kill_at");
        assert!(
            fake.events[1..kill_index].iter().all(|event| matches!(event, ReapEvent::Scan(at, _) if *at < kill_at)),
            "rounds before kill_at only scan: {:?}",
            &fake.events[1..kill_index]
        );
        assert_eq!(
            fake.events.get(kill_index),
            Some(&ReapEvent::Signal(kill_at, Sig::Kill)),
            "KILL is sent at kill_at"
        );
        assert_eq!(
            fake.events.get(kill_index + 1),
            Some(&ReapEvent::Scan(kill_at, Some(1))),
            "in the kill_at round, Kill comes before Scan"
        );
        assert!(
            fake.events[kill_index + 1..].iter().all(|event| matches!(event, ReapEvent::Scan(..))),
            "no signal follows KILL"
        );
        assert_eq!(
            fake.events.iter().filter(|event| matches!(event, ReapEvent::Signal(..))).count(),
            2,
            "only the initial TERM and the KILL at kill_at are signalled"
        );

        // No anchor left: the first `None` returns at once and no further
        // event is recorded after that scan.
        let clock = Rc::new(Cell::new(t0));
        let mut fake = FakeReaper {
            clock: Rc::clone(&clock),
            identified: false,
            members: VecDeque::from([None]),
            events: Vec::new(),
        };
        let now_clock = Rc::clone(&clock);
        let sleep_clock = Rc::clone(&clock);
        super::reap_loop(
            &mut fake,
            true,
            None,
            move || now_clock.get(),
            move |d| {
                let now = sleep_clock.get();
                sleep_clock.set(now + d);
            },
        );
        assert_eq!(
            fake.events,
            vec![ReapEvent::Scan(t0, None)],
            "with no anchor the first None returns and no more events follow"
        );
        assert_eq!(clock.get(), t0, "the loop returned without sleeping or advancing time");
    }

    /// Card P3-13 log write errors: when the second `append` fails, `log_chunks`
    /// returns `false`, does not call `append` for the third chunk or later,
    /// and keeps consuming the channel until it is closed.
    #[test]
    fn log_write_error_marks_incomplete() {
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        for chunk in [b"one".as_slice(), b"two", b"three", b"four"] {
            tx.send(chunk.to_vec()).expect("send chunk");
        }
        drop(tx);
        let mut chunks = rx.into_iter();
        let mut appended: Vec<Vec<u8>> = Vec::new();
        let mut calls = 0usize;
        let all_written = super::log_chunks(&mut chunks, |chunk| {
            calls += 1;
            if calls == 2 {
                return Err(io::Error::other("disk full"));
            }
            appended.push(chunk.to_vec());
            Ok(())
        });
        assert!(!all_written, "an append error marks the log incomplete");
        assert_eq!(calls, 2, "append is not called again after the second call failed");
        assert_eq!(appended, vec![b"one".to_vec()], "only the chunk before the error was appended");
        assert!(chunks.next().is_none(), "every chunk in the channel was consumed");
    }

    /// Card P3-13 M4: a panic in the scrubbing thread is part of the log
    /// result; chunks emitted before the panic are appended, but the result
    /// is `false` (log write failed) because the thread did not end normally.
    #[test]
    fn scrub_panic_marks_incomplete() {
        let appended = Cell::new(0usize);
        let ok = super::log_with_scrub(
            |safe_tx| {
                safe_tx.send(b"before-panic".to_vec()).expect("send safe chunk");
                panic!("scrub thread panicked");
            },
            |_chunk| {
                appended.set(appended.get() + 1);
                Ok(())
            },
        );
        assert!(!ok, "a panicking scrubbing thread marks the log as failed");
        assert_eq!(appended.get(), 1, "the chunk emitted before the panic was appended");
    }
}
