//! Terminal jobs on tmux (spec §12.12, ADR-0016).
//!
//! One tmux server per job, socket `<state>/pty/<job>.sock`, started by the
//! shim with `-f <job>/tmux.conf` (status off, remain-on-exit off, exit-empty
//! on, history limit 2000 + context rows) and the job's environment. The
//! pane's process is the gate (`ych pty-gate <dir>`): it waits for `pty.go`,
//! reads the program, environment and working directory from `spec.json`,
//! forks the program, ignores terminal signals itself, and writes the
//! program's status to `pty.exit`. [`shim_run`] is the terminal job's
//! supervisor, [`gate`] the pane's process, [`pipe`] the `pipe-pane`
//! forwarder and [`capture`] the screen snapshot used by the shim (and by
//! `job.screen` in P3-05).
//!
//! No user text (typed text, a line, a secret's value) is ever an argument
//! or environment variable of a tmux command: text goes through
//! `load-buffer -` on the tmux client's stdin and `paste-buffer -d -r`;
//! only key names from spec §12.9 are passed to `send-keys` (spec §12.9).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

mod bounded;
mod capture;
mod drain;
mod gate;
mod pipe;
#[cfg(target_os = "linux")]
mod shim;

pub use capture::capture;
pub use drain::drain;
pub use gate::gate;
pub use pipe::pipe;
#[cfg(target_os = "linux")]
pub(crate) use shim::shim_run;

#[cfg(not(target_os = "linux"))]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn shim_run(_dir: &Path, _spec: crate::ShimSpec) -> anyhow::Result<()> {
    anyhow::bail!("terminal jobs are not supported on this platform")
}

/// Directory of the per-job tmux sockets (0700, created by the daemon).
pub const SOCKET_DIR: &str = "pty";

/// Written by `ych pty-pipe` after its input reached EOF and everything was
/// passed on, before it closes the FIFO (spec §12.12).
pub const PIPED_FILE: &str = "pty.piped";

/// `<state>/pty/<job>.sock` (spec §12.12).
pub fn socket_path(state_dir: &Path, job: &str) -> PathBuf {
    state_dir.join(SOCKET_DIR).join(format!("{job}.sock"))
}

/// The socket path of the longest possible job id (`j` + `u64::MAX`). The
/// daemon checks this, not the path of the new job, against
/// `ych_proto::interact::PTY_SOCKET_MAX`, so it can refuse before a job id is
/// allocated and the answer does not change as ids grow (spec §12.12).
pub fn longest_socket_path(state_dir: &Path) -> PathBuf {
    socket_path(state_dir, &format!("j{}", u64::MAX))
}

/// Parse `tmux -V` output: `tmux 3.2a` → `(3, 2)`, `tmux next-3.4` → `(3, 4)`.
pub fn parse_tmux_version(out: &str) -> Option<(u32, u32)> {
    let word = out.split_whitespace().nth(1)?;
    let word = word.strip_prefix("next-").unwrap_or(word);
    let (major, rest) = word.split_once('.')?;
    let minor: String = rest.chars().take_while(char::is_ascii_digit).collect();
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// How long `tmux -V` may take before that tmux is treated as not found.
pub const FIND_TMUX_TIMEOUT: Duration = Duration::from_secs(2);

/// The first `tmux` on `PATH` whose version is at least
/// `ych_proto::interact::TMUX_MIN_VERSION`, checked by running `tmux -V`
/// (bounded by [`FIND_TMUX_TIMEOUT`]).
pub fn find_tmux() -> Option<(PathBuf, (u32, u32))> {
    let path = std::env::var_os("PATH")?;
    find_tmux_in(&path, FIND_TMUX_TIMEOUT)
}

/// Like [`find_tmux`], searching the `PATH`-formatted `path` with a `tmux -V`
/// bound of `timeout`; a hanging version probe counts as not found and is
/// killed at the deadline (card P3-04).
pub fn find_tmux_in(path: &std::ffi::OsStr, timeout: Duration) -> Option<(PathBuf, (u32, u32))> {
    let bin = std::env::split_paths(path).map(|d| d.join("tmux")).find(|p| p.is_file())?;
    let deadline = Instant::now() + timeout;
    let mut cmd = std::process::Command::new(&bin);
    cmd.arg("-V");
    let out = bounded::run_bounded(cmd, deadline).ok()?;
    if out.timed_out || !out.success {
        return None;
    }
    let version = parse_tmux_version(&String::from_utf8_lossy(&out.stdout))?;
    (version >= ych_proto::interact::TMUX_MIN_VERSION).then_some((bin, version))
}

#[cfg(test)]
mod tests {
    use super::{longest_socket_path, parse_tmux_version, socket_path};

    #[test]
    fn tmux_versions() {
        assert_eq!(parse_tmux_version("tmux 3.2a\n"), Some((3, 2)));
        assert_eq!(parse_tmux_version("tmux 3.3a"), Some((3, 3)));
        assert_eq!(parse_tmux_version("tmux 2.9"), Some((2, 9)));
        assert_eq!(parse_tmux_version("tmux next-3.4"), Some((3, 4)));
        assert_eq!(parse_tmux_version("tmux master"), None);
        assert_eq!(parse_tmux_version(""), None);
    }

    #[test]
    fn longest_socket_path_bounds_every_job() {
        let state = std::path::Path::new("/var/lib/ych");
        let longest = longest_socket_path(state).as_os_str().len();
        assert_eq!(longest, "/var/lib/ych/pty/j18446744073709551615.sock".len());
        assert!(socket_path(state, "j1").as_os_str().len() < longest);
    }

    /// Card P3-04 (T10): a fake `tmux -V` that hangs counts as not found
    /// within the 2 s bound (and the caller observes it within 2.5 s).
    #[cfg(unix)]
    #[test]
    fn find_tmux_in_hanging_version_returns_none() {
        use std::ffi::OsString;
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};

        let dir = std::env::temp_dir().join(format!("ych-find-tmux-{}-{}", std::process::id(), crate::now_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let bin = dir.join("tmux");
        std::fs::write(&bin, "#!/bin/sh\nexec sleep 30\n").expect("write fake tmux");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let path = OsString::from(dir.as_os_str());
        let started = Instant::now();
        let found = super::find_tmux_in(&path, Duration::from_secs(2));
        let elapsed = started.elapsed();
        assert!(found.is_none(), "a hanging tmux -V must count as not found");
        assert!(elapsed <= Duration::from_millis(2500), "find_tmux_in took {elapsed:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
