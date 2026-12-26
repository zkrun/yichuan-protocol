//! Platform layer: job directory format, the per-job shim, process checks.
//!
//! A job lives in its own directory (ADR-0005):
//!
//! ```text
//! spec.json   written by the daemon before spawning the shim
//! pid.json    written by the shim once the child is running
//! out.log     raw combined stdout+stderr bytes, in arrival order
//! idx.log     21-byte records: offset u64 | len u32 | stream u8 | ts_ms u64 (LE)
//! exit.json   written atomically (tmp + rename) when the child exits
//! ```
//!
//! Interactive jobs (spec rev 4, ADR-0016) add:
//!
//! ```text
//! stdin        exec {stdin: {text}}: the bytes, written by the daemon before the shim starts
//! input.jsonl  staged job.input calls, one InputRecord per line (daemon, under input.lock, fsynced)
//! input.lock   flock taken by the daemon around key lookup, append, journal and commit
//! input.commit InputCommit: records 1..=n are journaled and may be delivered (daemon, atomic)
//! input.ack    InputAck: delivery progress (shim, atomic)
//! pty.go       created by the shim once pipe-pane is attached; the gate waits for it
//! pty.exit     ExitInfo of the program, written atomically by the gate
//! pty.release  created by the shim after the session cleanup; the gate exits only then
//! screen.json  RawScreen saved when a terminal job ends (shim, atomic)
//! ```
//!
//! The shim, not the daemon, is the child's parent. The daemon can restart
//! without affecting running jobs.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub mod fsx;
pub mod hostenv;
pub mod input;
pub mod joblog;
pub mod os;
#[cfg(target_os = "linux")]
pub mod probe;
pub mod proc;
pub mod pty;
#[cfg(any(target_os = "linux", windows))]
pub mod secret_store;
pub mod shellwrap;
pub mod shim;
#[cfg(windows)]
pub mod windows;

pub const SPEC_FILE: &str = "spec.json";
pub const PID_FILE: &str = "pid.json";
pub const OUT_FILE: &str = "out.log";
pub const IDX_FILE: &str = "idx.log";
pub const EXIT_FILE: &str = "exit.json";
pub const STDIN_FILE: &str = "stdin";
pub const INPUT_LOG: &str = "input.jsonl";
pub const INPUT_LOCK: &str = "input.lock";
pub const INPUT_ACK: &str = "input.ack";
pub const INPUT_COMMIT: &str = "input.commit";
pub const PTY_GO: &str = "pty.go";
pub const PTY_EXIT: &str = "pty.exit";
/// Created by the shim once the session cleanup is done; the gate exits only
/// then (or 30 s after the program ended), so it holds the session id meanwhile
/// (spec §12.12 "Session identity", P3-04).
pub const PTY_RELEASE: &str = "pty.release";
pub const SCREEN_FILE: &str = "screen.json";

/// Where the job's standard input comes from (spec §12.9).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShimStdin {
    #[default]
    Null,
    /// The job directory's `stdin` file.
    File,
    /// A pipe fed from `input.jsonl`.
    Pipe,
}

/// A terminal job (spec §12.12, ADR-0016).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShimPty {
    pub cols: u32,
    pub rows: u32,
    /// The job's own tmux server socket (`<state>/pty/<job>.sock`).
    pub socket: PathBuf,
    /// The tmux binary found by the daemon.
    pub tmux: PathBuf,
    /// Version of that tmux binary; `(0, 0)` when a spec written by an older
    /// daemon has no version.
    #[serde(default)]
    pub tmux_version: (u32, u32),
}

/// The object a probe compares a reader's descriptor with (spec §12.10).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InputRef {
    /// The child's end of the stdin pipe, as `pipe:[<ino>]` in /proc.
    Pipe { ino: u64 },
    /// The terminal's slave device, e.g. `/dev/pts/3`.
    Tty { path: String },
}

/// One line of `input.jsonl` (ADR-0016).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InputRecord {
    pub n: u64,
    /// Idempotency-Key and caller identity (`key:<fp>` / `bearer:<name>`;
    /// the journal's `auth`).
    pub key: String,
    pub by: String,
    /// Client name (the journal's `by`), so recovery can write the event.
    pub client: String,
    /// Lowercase hex SHA-256 of the exact request body (spec §7).
    pub body_sha256: String,
    /// The validated items; `secret` items hold the name only.
    pub items: Vec<ych_proto::interact::InputItem>,
    pub t: u64,
    /// Journal head `seq` when the record was staged: its `job.input` event,
    /// if written, has a larger `seq`. Recovery scans only after it (spec §12.9).
    pub after_seq: u64,
}

/// `input.commit`: records `1..=n` of `input.jsonl` have their journal event
/// and may be delivered. The shim never delivers a record above `n`, even if
/// its line is complete (spec §12.9, ADR-0016).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct InputCommit {
    pub n: u64,
}

/// `input.ack`: records `1..=n` are fully delivered (ADR-0016).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct InputAck {
    pub n: u64,
    /// Time of the last delivery, Unix ms (quiet of spec §12.10).
    pub t: u64,
    /// Set once delivery stopped for good: `eof`, `broken` or `secret`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed: Option<String>,
}

/// A terminal screen as tmux reports it (§12.11). `lines` holds, in order,
/// `context` rows that are masking context only (never returned), `history`
/// history rows, then the visible rows, one per physical row **with trailing
/// spaces kept** (`capture-pane -N`), so `ych_text::screen::mask_window` can
/// find values wrapped over rows and values that began above the window
/// (spec §12.11 "Context"). A saved copy (`screen.json`) is already masked as
/// `job.screen` masks (policy Full, with its context), keeps no context
/// (`context` 0, `top_cut` false) and is trimmed.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawScreen {
    pub cols: u32,
    pub rows: u32,
    pub cursor_x: u32,
    pub cursor_y: u32,
    pub alt_screen: bool,
    /// How many of `lines` are history above the visible screen (after the
    /// context rows).
    pub history: u32,
    /// How many leading `lines` are context rows (spec §12.11 "Context").
    #[serde(default)]
    pub context: u32,
    /// The first of `lines` may continue a row that was not captured: rows
    /// exist above it, or tmux dropped history (`history_size` reached
    /// `history_limit`) and it is the oldest row (spec §12.11 "Context").
    #[serde(default)]
    pub top_cut: bool,
    pub lines: Vec<String>,
}

/// What the shim should run. The environment is complete (the shim clears its own).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShimSpec {
    pub program: Vec<String>,
    pub cwd: PathBuf,
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Wait for the whole process group instead of reaping it (ADR-0009).
    #[serde(default)]
    pub keep_background: bool,
    /// Rev 4 (spec §12.9).
    #[serde(default)]
    pub stdin: ShimStdin,
    /// Rev 4 (spec §12.12); `stdin` is `Null` and `keep_background` false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pty: Option<ShimPty>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PidInfo {
    pub shim_pid: u32,
    pub shim_start: u64,
    pub child_pid: u32,
    /// Missing for jobs launched by older shims; never signal those blindly.
    #[serde(default)]
    pub child_start: Option<u64>,
    /// The child leads its own process group; signals go to the whole group.
    pub pgid: u32,
    /// Rev 4: the job's input object, for the probe of spec §12.10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<InputRef>,
    /// Rev 4: terminal job. `child_pid` is the gate (the pane's process),
    /// which leads the terminal's session; `pgid` equals it, and signals go
    /// to every process of that session (spec §12.12).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pty: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitInfo {
    pub code: Option<i32>,
    /// Signal name without the `SIG` prefix, e.g. `TERM`.
    pub signal: Option<String>,
    pub timed_out: bool,
    pub end_ms: u64,
    /// Set when the program could not be started.
    pub error: Option<String>,
    /// Number of remaining process-group members targeted by cleanup
    /// (spec §12.2); omitted when zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<u32>,
    /// Set when the job log may be missing output (terminal job pipe did not
    /// reach EOF in time per spec §12.12, or writing the job log failed);
    /// maps to `JobOut.incomplete`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub output_incomplete: bool,
}

/// Bytes available to the daemon's user on the filesystem holding `path`
/// (spec §16.1 `disk_space`, §18.3 disks).
#[cfg(unix)]
pub fn disk_free(path: &Path) -> std::io::Result<u64> {
    let st = nix::sys::statvfs::statvfs(path).map_err(std::io::Error::from)?;
    #[allow(clippy::unnecessary_cast)] // field widths differ between platforms
    Ok(st.blocks_available() as u64 * st.fragment_size() as u64)
}

#[cfg(windows)]
pub fn disk_free(path: &Path) -> std::io::Result<u64> {
    crate::windows::disk::disk_free(path)
}

#[cfg(not(any(unix, windows)))]
pub fn disk_free(_path: &Path) -> std::io::Result<u64> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "disk_free: P4"))
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn private_file() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Write JSON atomically: `<name>.tmp` then rename.
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    use std::io::Write;
    let mut file = private_file().truncate(true).open(&tmp)?;
    file.write_all(&serde_json::to_vec(value).map_err(std::io::Error::other)?)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}
