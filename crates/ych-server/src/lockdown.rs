//! Lockdown state (P2-08, spec §17.4). The host-local commands live here too.
//!
//! While `<state_dir>/lockdown` exists the daemon answers every request except
//! `whoami` and `hello` with `423 locked`. The file is written atomically and
//! is only ever created or removed by host-local CLI commands, so it survives
//! daemon restarts and cannot be changed remotely.
//!
//! `ych panic` (W-04, spec §12.3 "Lockdown") locks first, then runs two
//! delivery rounds one second apart through [`os::kill_and_confirm`]. Jobs
//! that could not be verified or stopped are reported as refused and jobs
//! whose termination was delivered but not confirmed stopped (`ActiveProcesses`
//! never reached zero) as delivered-but-not-stopped; enumeration and query
//! errors fail the command.
use std::io;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use ych_platform::os::Stop;
use ych_platform::{EXIT_FILE, PID_FILE, PidInfo, os};

/// Name of the lock file under the daemon's state directory.
pub const LOCKDOWN_FILE: &str = "lockdown";

/// How long a delivered termination may take to bring the job's active
/// processes to zero (spec §12.3 "Lockdown": 10 s).
const STOP_CONFIRM_TIMEOUT: Duration = Duration::from_secs(10);

/// Contents of `<state_dir>/lockdown` (spec §17.4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockInfo {
    /// Unix time in milliseconds when the lock was written.
    pub t: u64,
    /// Always `"local"`: no remote op writes the lock (§17.1, §17.4).
    pub by: String,
    /// True when created by `ych panic`.
    pub panic: bool,
}

/// Jobs `ych panic` could not stop, after its two rounds and excluding jobs
/// that have an `exit.json` by then (spec §12.3 "Lockdown").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanicReport {
    /// Jobs whose record could not be verified or whose access was denied
    /// (`Refused`), sorted and deduplicated. Only these are listed as
    /// refused.
    pub refused: Vec<String>,
    /// Jobs whose termination was delivered but whose processes were not
    /// confirmed gone within the bound ("delivered but not stopped"), an
    /// independent failure not listed among refused jobs; sorted and
    /// deduplicated.
    pub not_stopped: Vec<String>,
}

impl PanicReport {
    /// True when every non-final job was confirmed stopped or gone.
    pub fn is_empty(&self) -> bool {
        self.refused.is_empty() && self.not_stopped.is_empty()
    }
}

/// True while `<state_dir>/lockdown` exists (spec §17.4).
pub fn is_locked(state_dir: &Path) -> bool {
    state_dir.join(LOCKDOWN_FILE).exists()
}

/// Host-local `ych lockdown`: lock the host, leaving running jobs alone.
pub fn lock(state_dir: &Path) -> io::Result<()> {
    write_lock(state_dir, false)
}

/// Host-local `ych unlock`: remove the lock file.
pub fn unlock(state_dir: &Path) -> io::Result<()> {
    match std::fs::remove_file(state_dir.join(LOCKDOWN_FILE)) {
        Ok(()) => sync_dir(state_dir),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Host-local `ych panic`: lock first, then send KILL to every non-final job
/// and repeat once after one second (spec §17.4). The lock is written even
/// when delivery later fails and is kept. Returns the jobs still refused and
/// the jobs delivered but not stopped after the second round (spec §12.3
/// "Lockdown"); enumeration or query errors are returned as errors.
pub fn panic(state_dir: &Path) -> io::Result<PanicReport> {
    write_lock(state_dir, true)?;
    let _first = kill_running_jobs(state_dir)?;
    std::thread::sleep(Duration::from_secs(1));
    let second = kill_running_jobs(state_dir)?;
    let mut report = PanicReport::default();
    for (id, stop) in second {
        // A job that wrote its exit record by the end of the second round is
        // final and not reported.
        if is_final(&state_dir.join("jobs").join(&id)) {
            continue;
        }
        match stop {
            Stop::Refused => report.refused.push(id),
            Stop::NotStopped => report.not_stopped.push(id),
            Stop::Stopped | Stop::Gone => {}
        }
    }
    report.refused.sort();
    report.refused.dedup();
    report.not_stopped.sort();
    report.not_stopped.dedup();
    Ok(report)
}

fn write_lock(state_dir: &Path, panic: bool) -> io::Result<()> {
    let info = LockInfo { t: ych_platform::now_ms(), by: "local".into(), panic };
    // `write_json_atomic` writes a 0600 temp file, fsyncs it, renames it into
    // place and fsyncs the parent directory.
    ych_platform::write_json_atomic(&state_dir.join(LOCKDOWN_FILE), &info)
}

fn is_final(dir: &Path) -> bool {
    ych_platform::read_json::<ych_platform::ExitInfo>(&dir.join(EXIT_FILE)).is_some()
}

/// Debug-only fault injection: `YCH_TEST_PANIC_FAIL=jobs_read` makes the
/// enumeration of `jobs/` fail, so tests can prove that an enumeration error
/// fails `ych panic` and is never treated as no jobs.
fn panic_fail(key: &str) -> bool {
    if !cfg!(debug_assertions) {
        return false;
    }
    std::env::var("YCH_TEST_PANIC_FAIL").is_ok_and(|value| value.split(',').any(|item| item.trim() == key))
}

/// Read `jobs/` entries. On Windows every read error is an error (spec §12.3
/// "Lockdown": enumeration errors always fail the command); Unix keeps its
/// previous lenient behaviour and treats an unreadable directory as empty.
#[cfg(windows)]
fn read_job_entries(dir: &Path) -> io::Result<Vec<std::fs::DirEntry>> {
    std::fs::read_dir(dir)?.collect()
}

#[cfg(not(windows))]
fn read_job_entries(dir: &Path) -> io::Result<Vec<std::fs::DirEntry>> {
    Ok(std::fs::read_dir(dir).into_iter().flatten().flatten().collect())
}

/// Send KILL to every non-final job through [`os::kill_and_confirm`] and
/// return each job's outcome. Enumeration/query errors are errors.
fn kill_running_jobs(state_dir: &Path) -> io::Result<Vec<(String, Stop)>> {
    if panic_fail("jobs_read") {
        return Err(io::Error::other("YCH_TEST_PANIC_FAIL=jobs_read"));
    }
    let entries = read_job_entries(&state_dir.join("jobs"))?;
    let mut results = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        let Some(id) = name.to_str() else { continue };
        if !is_job_id(id) {
            continue;
        }
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        // Final jobs are left alone.
        if is_final(&dir) {
            continue;
        }
        let pid = ych_platform::read_json::<PidInfo>(&dir.join(PID_FILE));
        // A job whose `pid.json` is missing or unreadable is refused on
        // Windows (panic must not skip it); Unix skips it as before (the shim
        // may not have written `pid.json` yet, and the second sweep picks it
        // up).
        #[cfg(windows)]
        let pid = match pid {
            Some(pid) => pid,
            None => {
                results.push((id.to_owned(), Stop::Refused));
                continue;
            }
        };
        #[cfg(not(windows))]
        let Some(pid) = pid else { continue };
        let stop = os::kill_and_confirm(&pid, STOP_CONFIRM_TIMEOUT)?;
        results.push((id.to_owned(), stop));
    }
    Ok(results)
}

fn is_job_id(name: &str) -> bool {
    name.strip_prefix('j').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}
