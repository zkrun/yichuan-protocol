//! W-01: detached shim start (ADR-0017 item 6, spec §12.3 "Job Object").

use std::env;
use std::io;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};

use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::System::Threading::{CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};

const DETACHED_FLAGS: u32 = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB;

/// Start the per-job shim outside the daemon's Job Object.
///
/// `allow_in_job` is a test hook that is only ever true in debug builds with
/// `YCH_TEST_SHIM_IN_JOB=1` (exported by `./check`): Cargo runs Windows test
/// processes inside a Job Object without `BREAKAWAY_OK`, so a shim cannot
/// leave it there. Release builds never allow it; they fail closed.
pub fn spawn_detached(cmd: &mut Command) -> io::Result<Child> {
    let allow_in_job = cfg!(debug_assertions) && env::var_os("YCH_TEST_SHIM_IN_JOB").is_some_and(|v| v == "1");
    spawn_detached_with(cmd, allow_in_job)
}

/// Start the shim with `CREATE_BREAKAWAY_FROM_JOB`. Only `ERROR_ACCESS_DENIED`
/// from `CreateProcessW` (no process was created) retries, once and with the
/// same flags. When both attempts are denied and `allow_in_job` is set (the
/// debug-only test hook), retry once without breakaway and say so on stderr.
/// Any other failure fails the start: the shim is never run inside the
/// daemon's job unless the test hook allows it. Breakaway can still leave
/// the shim in an enclosing job that forbids breakaway (nested jobs); the
/// shim checks at startup that it is in no job at all (spec §12.3, W-02).
pub(crate) fn spawn_detached_with(cmd: &mut Command, allow_in_job: bool) -> io::Result<Child> {
    cmd.creation_flags(DETACHED_FLAGS);
    match cmd.spawn() {
        Ok(child) => return Ok(child),
        Err(e) if !access_denied(&e) => return Err(e),
        Err(_) => {}
    }
    cmd.creation_flags(DETACHED_FLAGS);
    match cmd.spawn() {
        Ok(child) => Ok(child),
        Err(e) if access_denied(&e) && allow_in_job => {
            eprintln!("ychd: shim kept in the daemon's job (YCH_TEST_SHIM_IN_JOB, debug build)");
            cmd.creation_flags(DETACHED_FLAGS & !CREATE_BREAKAWAY_FROM_JOB);
            cmd.spawn()
        }
        Err(e) => Err(e),
    }
}

fn access_denied(e: &io::Error) -> bool {
    e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::mem::size_of;
    use std::ptr;

    use windows_sys::Win32::System::JobObjects::{
        IsProcessInJob, JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    use windows_sys::core::BOOL;

    /// Whether this process is in a Job Object that forbids breakaway
    /// (`BREAKAWAY_OK` and `SILENT_BREAKAWAY_OK` both clear). Cargo runs
    /// Windows tests inside such a job.
    #[allow(unsafe_code)]
    fn in_job_without_breakaway() -> bool {
        let mut in_job: BOOL = 0;
        // SAFETY: `GetCurrentProcess` returns this process's pseudo-handle; a
        // null job handle asks about whatever job the process is in; `in_job`
        // is a valid out pointer.
        let ok = unsafe { IsProcessInJob(GetCurrentProcess(), ptr::null_mut(), &mut in_job) };
        if ok == 0 || in_job == 0 {
            return false;
        }
        // SAFETY: all-zero bytes are a valid initial value for this plain C
        // struct (integers and pointers).
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a writable buffer of the size given, a null job
        // handle queries the current job, and the out length is not requested.
        let ok = unsafe {
            QueryInformationJobObject(
                ptr::null_mut(),
                JobObjectExtendedLimitInformation,
                (&mut info as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return false;
        }
        let flags = info.BasicLimitInformation.LimitFlags;
        flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) == 0
    }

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

    #[test]
    fn detached_child_runs() -> io::Result<()> {
        let mut cmd = ping_command();
        if in_job_without_breakaway() {
            eprintln!("detached_child_runs: in a job without breakaway (fail closed, then the allow_in_job path)");
            match spawn_detached_with(&mut cmd, false) {
                Ok(mut child) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("spawn_detached_with(.., false) must fail closed inside a job without breakaway");
                }
                Err(e) => assert_eq!(e.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32)),
            }
            let mut cmd = ping_command();
            let mut child = spawn_detached_with(&mut cmd, true)?;
            let pid = child.id();
            let alive = crate::os::process_start(pid);
            child.kill()?;
            child.wait()?;
            assert!(alive.is_some(), "a child kept in the job must be found by process_start");
        } else {
            eprintln!("detached_child_runs: not in a job without breakaway (plain detached start)");
            let mut child = spawn_detached_with(&mut cmd, false)?;
            let pid = child.id();
            let alive = crate::os::process_start(pid);
            child.kill()?;
            child.wait()?;
            assert!(alive.is_some(), "a detached child must be found by process_start");
        }
        Ok(())
    }
}
