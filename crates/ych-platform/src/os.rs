//! The platform interface (W0-03, ADR-0015).
//!
//! Everything the daemon needs from the operating system to run jobs goes
//! through [`Os`]: the shell dialect, starting the per-job shim, process
//! identity, signalling a job and killing a helper's process group. The
//! daemon calls the free functions below, never `proc`, `shellwrap` or the
//! shim internals directly, so a new platform implements this trait (and its
//! shim) without touching `ych-server`.
//!
//! Job identity on disk stays [`PidInfo`] in `pid.json` (ADR-0005). What its
//! fields mean is up to the platform: on Unix `pgid` is the process group the
//! child leads; ADR-0015 describes the Windows mapping.
//!
//! Features outside this trait that are Linux-only today (sudo secrets,
//! `host.info` probes, `disk_free`, owner/mode in file writes) are listed in
//! ADR-0015 with the Windows task that covers each.

use std::io;
use std::path::Path;
use std::process::{Child, Command};

use crate::PidInfo;
pub use crate::proc::ych_signal::Sig;

/// Outcome of [`signal_job`] (spec §12, §12.3 "Signals and timeouts").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// The job was verified as the one recorded and the signal was
    /// delivered. On Windows only `TerminateJobObject` succeeding on the
    /// verified job handle counts.
    Delivered,
    /// The job's processes are gone; there is nothing to signal.
    Gone,
    /// The record is incomplete or altered, verification did not match, a
    /// query failed or access was denied; the job may still be running.
    Refused,
    /// This platform does not deliver this signal (Windows `INT` and `HUP`).
    Unsupported,
}

/// Outcome of [`kill_and_confirm`] (spec §12.3 "Lockdown", W-04).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// The job was terminated and its processes are confirmed gone
    /// (`ActiveProcesses == 0` on Windows when it is waited for).
    Stopped,
    /// The job no longer exists.
    Gone,
    /// The job record was not verified, access was denied or the
    /// termination call failed; the job may still be running.
    Refused,
    /// The termination was delivered but the job was not confirmed stopped
    /// within the bound (Windows `ActiveProcesses` never reached zero).
    NotStopped,
}

/// One implementation per platform; [`Host`] is the one compiled in.
pub trait Os {
    /// Shell for `sh` scripts, chosen once when the daemon starts (spec §10).
    fn default_shell() -> String;

    /// argv that runs `script` with `shell` for the job in `job_dir`.
    /// `script` reaches the shell as one argument, never re-quoted
    /// (AGENTS.md), or, where one argument cannot hold it, as a file the
    /// platform writes into `job_dir` (an error here fails the exec before
    /// its index is published). When the script exits, the shell writes the
    /// sticky capture to `shellwrap::sticky_path(job_dir)`: UTF-8
    /// `cwd\0NAME=VALUE\0…` written to a temporary file and renamed, with
    /// `cwd` in the form the daemon compares with the canonical launch cwd
    /// (spec §10, `shellwrap::parse_capture`, `session.rs`). The script's
    /// exit status is kept.
    fn shell_argv(shell: &str, script: &str, job_dir: &Path) -> io::Result<Vec<String>>;

    /// Start `cmd`, the per-job shim, so that it outlives the daemon: a
    /// daemon restart or stop must not stop running jobs (ADR-0005). The
    /// platform owns the spawn so it can retry with weaker flags, but only
    /// when the failed attempt created no process (the job index is already
    /// published; exec never starts a shim twice).
    fn spawn_detached(cmd: &mut Command) -> io::Result<Child>;

    /// Whether sessions capture the login environment (`bash -lc 'env -0'`)
    /// with [`Os::own_group`] and [`Os::kill_group`] (spec §10). Where this
    /// is false the daemon's own environment is the base, and the two group
    /// functions are never called.
    fn login_environment() -> bool;

    /// Prepare `cmd` so that it and everything it starts can be killed as one
    /// unit with [`Os::kill_group`].
    fn own_group(cmd: &mut Command);

    /// Kill a child started with [`Os::own_group`] together with everything
    /// it started. Callers call it only while the child has not been reaped,
    /// so its group cannot have been reused.
    fn kill_group(child_pid: u32) -> io::Result<()>;

    /// Identity token of process `pid` (its start time), or `None` if it no
    /// longer runs (a zombie does not run). A pid alone can be reused; the
    /// pair is an identity. Used for the shim's liveness (job state).
    fn process_start(pid: u32) -> Option<u64>;

    /// True if `pid` runs and is the process that had `start`.
    fn same_process_alive(pid: u32, start: u64) -> bool {
        Self::process_start(pid) == Some(start)
    }

    /// Deliver `sig` to the job recorded in `pid` (spec §12, §12.3) and
    /// report what happened:
    /// - [`Delivery::Delivered`]: the job is verifiably the one recorded and
    ///   the signal was delivered; never signals a reused id (review R-00
    ///   #4). On Windows only a verified `TerminateJobObject` that succeeded
    ///   counts.
    /// - [`Delivery::Gone`]: the job's processes are gone (nothing to
    ///   signal).
    /// - [`Delivery::Refused`]: the record is incomplete or altered,
    ///   verification does not match, a query failed or access was denied;
    ///   the job may still be running.
    /// - [`Delivery::Unsupported`]: this platform does not deliver this
    ///   signal (Windows `INT` and `HUP`).
    ///
    /// The check is on the job's identity, not on its main process running:
    /// it must succeed while any process of the job runs, including after
    /// the main process exited under `keep_background` (ADR-0009). Unix:
    /// `Kill`/`Term`/`Int`/`Hup` go to the whole process group, verified by
    /// the unreaped group leader; `Delivered` only when the child leads its
    /// group, `child_start` matches the leader's start time and the send
    /// succeeded, and every other case (unverified record, `ESRCH` included)
    /// is `Gone` — Unix never returns `Refused`. Other platforms document
    /// which signals they deliver and to which processes (ADR-0015, spec
    /// §12.3); `Kill` always reaches every process of the job.
    fn signal_job(pid: &PidInfo, sig: Sig) -> Delivery;

    /// Terminate the job recorded in `pid` with `KILL` and confirm it
    /// stopped (spec §12.3 "Lockdown", W-04). On Windows delivery is
    /// `TerminateJobObject` on the verified handle and confirmation polls
    /// `ActiveProcesses` on the same handle until it reaches zero within
    /// `timeout` (`Stopped`; zero at the deadline is `NotStopped`). A failed
    /// termination call is `Refused`; a failed verification is `Gone` or
    /// `Refused`; a failed query is `Err`. Unix sends `KILL` through
    /// [`Os::signal_job`] without waiting: `Delivered` is `Stopped`, every
    /// other outcome is `Gone`, and `Refused`/`NotStopped` never occur.
    fn kill_and_confirm(pid: &PidInfo, timeout: std::time::Duration) -> io::Result<Stop>;

    /// The probe of spec §12.10 3(b) (rev 4): `Some(true)` if a process of
    /// the job recorded in `pid` is blocked reading the job's input
    /// (`pid.input`), `Some(false)` if the system calls of all its processes
    /// could be read and none is, `None` when the platform cannot tell
    /// (unsupported, no `pid.input`, or no process readable). One pass over
    /// `/proc`, abandoned with `None` once `deadline` has passed.
    fn input_waiting(pid: &PidInfo, deadline: std::time::Instant) -> Option<bool> {
        let _ = (pid, deadline);
        None
    }

    /// The per-job shim (`ych shim <dir>`, ADR-0005):
    /// - read the 32-byte redaction key from stdin (never passed to the job)
    ///   and `spec.json`; run `program` with exactly `env` (nothing inherited)
    ///   in `cwd`, stdin empty;
    /// - make the child and everything it starts one unit, and publish
    ///   `pid.json` only once that holds;
    /// - copy stdout/stderr through the redactor into `out.log`/`idx.log`;
    /// - enforce `timeout_ms`, and after the main process exits clean up the
    ///   rest of the unit unless `keep_background` (ADR-0009, spec §12.2);
    /// - publish `exit.json` atomically (start failures included), without
    ///   waiting unboundedly for pipes held open by escaped processes.
    fn run_shim(dir: &Path) -> anyhow::Result<()>;
}

#[cfg(unix)]
pub type Host = Unix;
#[cfg(windows)]
pub type Host = crate::windows::Windows;
#[cfg(not(any(unix, windows)))]
pub type Host = Unsupported;

pub fn default_shell() -> String {
    Host::default_shell()
}

pub fn shell_argv(shell: &str, script: &str, job_dir: &Path) -> io::Result<Vec<String>> {
    Host::shell_argv(shell, script, job_dir)
}

pub fn spawn_detached(cmd: &mut Command) -> io::Result<Child> {
    Host::spawn_detached(cmd)
}

pub fn login_environment() -> bool {
    Host::login_environment()
}

pub fn own_group(cmd: &mut Command) {
    Host::own_group(cmd)
}

pub fn kill_group(child_pid: u32) -> io::Result<()> {
    Host::kill_group(child_pid)
}

pub fn process_start(pid: u32) -> Option<u64> {
    Host::process_start(pid)
}

pub fn same_process_alive(pid: u32, start: u64) -> bool {
    Host::same_process_alive(pid, start)
}

pub fn signal_job(pid: &PidInfo, sig: Sig) -> Delivery {
    Host::signal_job(pid, sig)
}

pub fn kill_and_confirm(pid: &PidInfo, timeout: std::time::Duration) -> io::Result<Stop> {
    Host::kill_and_confirm(pid, timeout)
}

pub fn input_waiting(pid: &PidInfo, deadline: std::time::Instant) -> Option<bool> {
    Host::input_waiting(pid, deadline)
}

pub fn run_shim(dir: &Path) -> anyhow::Result<()> {
    Host::run_shim(dir)
}

/// `bash` when it is on `PATH`, else `sh`.
#[cfg(not(windows))]
fn bash_or_sh() -> String {
    let found = std::env::var_os("PATH")
        .into_iter()
        .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .map(|d| d.join("bash"))
        .any(|p| p.is_file());
    if found { "bash" } else { "sh" }.to_owned()
}

/// Linux (and, where `/proc` is missing, best effort on other Unix systems):
/// process groups, `/proc` start times, POSIX `sh` (ADR-0005, ADR-0009).
#[cfg(unix)]
#[derive(Debug)]
pub enum Unix {}

#[cfg(unix)]
impl Os for Unix {
    fn default_shell() -> String {
        bash_or_sh()
    }

    fn shell_argv(shell: &str, script: &str, job_dir: &Path) -> io::Result<Vec<String>> {
        let capture = crate::shellwrap::sticky_path(job_dir);
        Ok(vec![shell.to_owned(), "-c".into(), crate::shellwrap::wrap(script, &capture)])
    }

    fn spawn_detached(cmd: &mut Command) -> io::Result<Child> {
        use std::os::unix::process::CommandExt;
        // Its own group survives daemon restarts (systemd KillMode=process).
        cmd.process_group(0).spawn()
    }

    fn login_environment() -> bool {
        true
    }

    fn own_group(cmd: &mut Command) {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    fn kill_group(child_pid: u32) -> io::Result<()> {
        crate::proc::signal_group(child_pid, Sig::Kill)
    }

    fn process_start(pid: u32) -> Option<u64> {
        crate::proc::start_time(pid)
    }

    #[cfg(target_os = "linux")]
    fn input_waiting(pid: &PidInfo, deadline: std::time::Instant) -> Option<bool> {
        crate::probe::input_waiting(pid, deadline)
    }

    // Terminal jobs (`pid.pty`, P3-04): the signal goes through
    // `proc::Session` anchored on the gate. `pin_gate` with the recorded
    // start fails when the gate is gone -> `Gone` (`delivered: false`).
    // Otherwise `signal(sig, spare_gate: true)` goes to every identified
    // live session member except the gate; `Delivered` only when a signal is
    // known to have been sent (`Ok(sent)` with `sent > 0`). `Err(Unidentified)`
    // part-way is `Gone` even if some members got the signal (spec §12.12,
    // PR #70 ruling 2). Unix never returns `Refused` or `Unsupported`.
    fn signal_job(pid: &PidInfo, sig: Sig) -> Delivery {
        if pid.pty {
            #[cfg(target_os = "linux")]
            {
                let Some(start) = pid.child_start else { return Delivery::Gone };
                let Ok(mut session) = crate::proc::Session::pin_gate(pid.child_pid, start) else {
                    return Delivery::Gone;
                };
                return if matches!(session.signal(sig, true), Ok(sent) if sent > 0) {
                    Delivery::Delivered
                } else {
                    Delivery::Gone
                };
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = sig;
                return Delivery::Gone;
            }
        }
        // Only a verified group leader: the child leads its group and is the
        // process recorded at launch (an unreaped zombie still counts, since
        // it keeps the group id reserved). Any unverified record and any
        // send error (ESRCH included) is `Gone`: Unix never says `Refused`.
        let verified = pid.child_pid == pid.pgid
            && pid.child_start.is_some_and(|start| crate::proc::leader_start(pid.child_pid) == Some(start));
        if verified && crate::proc::signal_group(pid.pgid, sig).is_ok() { Delivery::Delivered } else { Delivery::Gone }
    }

    fn kill_and_confirm(pid: &PidInfo, _timeout: std::time::Duration) -> io::Result<Stop> {
        // Unix does not wait for a confirmation and never refuses or
        // reports a delivered-but-not-stopped job.
        Ok(match Self::signal_job(pid, Sig::Kill) {
            Delivery::Delivered => Stop::Stopped,
            Delivery::Gone | Delivery::Refused | Delivery::Unsupported => Stop::Gone,
        })
    }

    fn run_shim(dir: &Path) -> anyhow::Result<()> {
        crate::shim::run(dir)
    }
}

/// Placeholder until the Windows line (ADR-0015, W-01…) lands: jobs cannot
/// start, nothing is signalled, no process is reported alive.
#[cfg(not(any(unix, windows)))]
#[derive(Debug)]
pub enum Unsupported {}

#[cfg(not(any(unix, windows)))]
impl Os for Unsupported {
    fn default_shell() -> String {
        bash_or_sh()
    }

    fn shell_argv(shell: &str, script: &str, job_dir: &Path) -> io::Result<Vec<String>> {
        let capture = crate::shellwrap::sticky_path(job_dir);
        Ok(vec![shell.to_owned(), "-c".into(), crate::shellwrap::wrap(script, &capture)])
    }

    fn spawn_detached(cmd: &mut Command) -> io::Result<Child> {
        cmd.spawn()
    }

    fn login_environment() -> bool {
        true
    }

    fn own_group(_cmd: &mut Command) {}

    fn kill_group(_child_pid: u32) -> io::Result<()> {
        Err(io::Error::other("process groups are not supported on this platform yet (P4)"))
    }

    fn process_start(_pid: u32) -> Option<u64> {
        None
    }

    fn signal_job(_pid: &PidInfo, _sig: Sig) -> Delivery {
        Delivery::Unsupported
    }

    fn kill_and_confirm(_pid: &PidInfo, _timeout: std::time::Duration) -> io::Result<Stop> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "signals are not supported on this platform yet (P4)"))
    }

    fn run_shim(dir: &Path) -> anyhow::Result<()> {
        crate::shim::run(dir)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn own_process_identity() {
        let me = std::process::id();
        let start = process_start(me).unwrap_or(0);
        assert!(start > 0);
        assert!(same_process_alive(me, start));
        assert!(!same_process_alive(me, start + 1));
    }

    #[test]
    fn shell_argv_passes_the_script_as_one_argument() {
        let argv = shell_argv("bash", "echo 'a b'; exit 3", Path::new("/tmp/x")).unwrap_or_default();
        assert_eq!(argv.len(), 3);
        assert_eq!((argv[0].as_str(), argv[1].as_str()), ("bash", "-c"));
        assert!(argv[2].contains("echo 'a b'; exit 3"));
        assert!(argv[2].contains("/tmp/x/sticky.raw"));
    }

    #[test]
    fn signal_job_refuses_unverified_leaders() -> io::Result<()> {
        let mut cmd = Command::new("sleep");
        cmd.arg("5");
        own_group(&mut cmd);
        let mut child = cmd.spawn()?;
        let id = child.id();
        let start = crate::proc::leader_start(id);
        let base = PidInfo {
            shim_pid: 0,
            shim_start: 0,
            child_pid: id,
            child_start: start,
            pgid: id,
            input: None,
            pty: false,
        };
        // Not the group leader, or no / wrong start time: `Gone` (Unix
        // never says `Refused`), and the child is not signalled.
        let unverified = [
            PidInfo { pgid: id + 1, ..base.clone() },
            PidInfo { child_start: None, ..base.clone() },
            PidInfo { child_start: start.map(|s| s + 1), ..base.clone() },
        ];
        for info in &unverified {
            let outcome = signal_job(info, Sig::Kill);
            assert_eq!(outcome, Delivery::Gone, "an unverified leader is Gone");
            assert_ne!(outcome, Delivery::Refused, "Unix never returns Refused");
        }
        assert!(child.try_wait()?.is_none(), "a Gone signal must not reach the child");
        // The recorded leader: delivered.
        assert_eq!(signal_job(&base, Sig::Kill), Delivery::Delivered);
        let status = child.wait()?;
        assert!(!status.success());
        // After the leader is reaped the group is gone: ESRCH is Gone too,
        // never Refused.
        assert_eq!(signal_job(&base, Sig::Kill), Delivery::Gone);
        Ok(())
    }

    #[test]
    fn kill_group_kills_the_whole_group() -> io::Result<()> {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30 & sleep 30"]);
        own_group(&mut cmd);
        let mut child = cmd.spawn()?;
        let pgid = child.id();
        let ready = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if std::time::Instant::now() >= ready {
                break;
            }
            if crate::proc::count_group_members(pgid, ready).is_some_and(|n| n >= 2) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let members =
            crate::proc::count_group_members(pgid, std::time::Instant::now() + std::time::Duration::from_secs(5))
                .expect("group scan within deadline");
        kill_group(pgid)?;
        child.wait()?;
        assert!(members >= 2, "background member never appeared ({members})");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            assert!(std::time::Instant::now() < deadline, "group {pgid} still alive");
            if crate::proc::group_alive(pgid, deadline) == Some(false) {
                break;
            }
            // No result (None) past the deadline is not empty; the next
            // iteration's deadline assertion fails.
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Ok(())
    }
}
