//! W-01: detached shim start (ADR-0017 item 6, ADR-0023, spec §12.3 "Job Object").

use std::io;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use std::ptr;
use std::sync::Once;

use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::System::JobObjects::IsProcessInJob;
use windows_sys::Win32::System::Threading::{CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};

const DETACHED_FLAGS: u32 = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB;

/// Start the per-job shim, outside the daemon's Job Object where Windows
/// allows it. Some machines do not: breakaway is denied, or an enclosing job
/// keeps the shim. The shim then runs inside that job (ADR-0023), and the
/// daemon's log says so once.
pub fn spawn_detached(cmd: &mut Command) -> io::Result<Child> {
    static NOTED: Once = Once::new();
    let child = spawn_leaving_job(cmd)?;
    if in_any_job(&child) {
        NOTED.call_once(|| {
            eprintln!(
                "ychd: Windows keeps the jobs in a Job Object around ychd; they run, but may end when ychd is stopped or restarted"
            );
        });
    }
    Ok(child)
}

/// Only `ERROR_ACCESS_DENIED` from `CreateProcessW` (no process was created)
/// is retried: once with the same flags, then once without breakaway.
fn spawn_leaving_job(cmd: &mut Command) -> io::Result<Child> {
    cmd.creation_flags(DETACHED_FLAGS);
    for _ in 0..2 {
        match cmd.spawn() {
            Err(e) if access_denied(&e) => {}
            result => return result,
        }
    }
    cmd.creation_flags(DETACHED_FLAGS & !CREATE_BREAKAWAY_FROM_JOB);
    cmd.spawn()
}

/// Whether `child` is in any Job Object; a failed query counts as no.
#[allow(unsafe_code)]
fn in_any_job(child: &Child) -> bool {
    let mut in_job = 0i32;
    // SAFETY: `child` owns a live process handle; a null job handle asks about
    // any job; `in_job` is a valid out pointer.
    let ok = unsafe { IsProcessInJob(child.as_raw_handle(), ptr::null_mut(), &mut in_job) };
    ok != 0 && in_job != 0
}

fn access_denied(e: &io::Error) -> bool {
    e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::windows::task::{current_job_flags, job_allows_breakaway};

    fn ping_command() -> Command {
        let mut cmd = Command::new("ping");
        cmd.args(["-n", "30", "127.0.0.1"]);
        cmd
    }

    #[test]
    fn only_access_denied_retries_breakaway() {
        assert!(access_denied(&io::Error::from_raw_os_error(5)));
        assert!(!access_denied(&io::Error::from_raw_os_error(2)));
        assert!(!access_denied(&io::Error::from_raw_os_error(87)));
    }

    /// Cargo runs Windows tests in a Job Object without breakaway, as some
    /// machines run scheduled tasks: the child must start there and stay in
    /// the job (ADR-0023). Outside such a job this is a plain detached start.
    #[test]
    fn detached_child_runs() -> io::Result<()> {
        let kept = matches!(current_job_flags()?, Some(flags) if !job_allows_breakaway(true, flags));
        eprintln!("detached_child_runs: in a job without breakaway: {kept}");
        let mut child = spawn_detached(&mut ping_command())?;
        let alive = crate::os::process_start(child.id());
        let in_job = in_any_job(&child);
        child.kill()?;
        child.wait()?;
        assert!(alive.is_some(), "the child must be found by process_start");
        if kept {
            assert!(in_job, "a job without breakaway keeps the child");
        }
        Ok(())
    }
}
