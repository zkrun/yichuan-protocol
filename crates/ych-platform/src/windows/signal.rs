//! W-04: `signal_job` and `kill_and_confirm` for Windows Job Objects
//! (spec §12.3 "Signals and timeouts", "Lockdown").
//!
//! `KILL` and `TERM` terminate every process of the job at once through
//! `TerminateJobObject` on the handle [`job::open_verified`] returned; `INT`
//! and `HUP` are never delivered. A delivered termination is confirmed by
//! polling `ActiveProcesses` on that same handle until it reaches zero.

use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::time::{Duration, Instant};

use windows_sys::Win32::System::JobObjects::TerminateJobObject;

use crate::PidInfo;
use crate::os::{Delivery, Stop};
use crate::proc::ych_signal::Sig;
use crate::windows::job::{self, Verify};

/// Interval between `ActiveProcesses` queries while confirming a stop.
const CONFIRM_POLL: Duration = Duration::from_millis(20);

/// Deliver `sig` to the job recorded in `pid` (spec §12.3 "Signals and
/// timeouts"). `INT`/`HUP` are `Unsupported` and do nothing. `TERM`/`KILL`
/// verify the job through [`job::open_verified`] (`Gone`/`Refused` as it
/// reports) and call `TerminateJobObject` with [`job::TERM_CODE`] or
/// [`job::KILL_CODE`] on that same handle; only a call that succeeds is
/// `Delivered`, a failed call is `Refused`. The handle is closed before
/// returning.
pub fn signal_job(pid: &PidInfo, sig: Sig) -> Delivery {
    let code = match sig {
        Sig::Int | Sig::Hup => return Delivery::Unsupported,
        Sig::Term => job::TERM_CODE,
        Sig::Kill => job::KILL_CODE,
    };
    let handle = match job::open_verified(pid) {
        Ok(handle) => handle,
        Err(Verify::Gone) => return Delivery::Gone,
        Err(Verify::Refused(_)) => return Delivery::Refused,
    };
    if terminate(&handle, code) { Delivery::Delivered } else { Delivery::Refused }
}

/// Terminate the job recorded in `pid` with `KILL` and wait up to `timeout`
/// for `ActiveProcesses` to reach zero on the same verified handle
/// (spec §12.3 "Lockdown"). `open_verified` decides `Gone`/`Refused`;
/// a failed `TerminateJobObject` is `Refused`; then `Stopped` once the count
/// is zero or `NotStopped` when it is still non-zero at the deadline. A
/// failed query is an `Err`, never zero.
pub fn kill_and_confirm(pid: &PidInfo, timeout: Duration) -> io::Result<Stop> {
    let handle = match job::open_verified(pid) {
        Ok(handle) => handle,
        Err(Verify::Gone) => return Ok(Stop::Gone),
        Err(Verify::Refused(_)) => return Ok(Stop::Refused),
    };
    // Test hook (debug builds only): treat the delivery as successful
    // without terminating the job, so the confirmation polling sees the real
    // `ActiveProcesses > 0` and times out (`NotStopped`).
    let delivered = if not_stopped_hook() { true } else { terminate(&handle, job::KILL_CODE) };
    if !delivered {
        return Ok(Stop::Refused);
    }
    confirm_zero(&handle, timeout)
}

#[cfg(debug_assertions)]
fn not_stopped_hook() -> bool {
    std::env::var_os("YCH_TEST_SIGNAL_NOT_STOPPED").is_some_and(|v| !v.is_empty())
}

#[cfg(not(debug_assertions))]
fn not_stopped_hook() -> bool {
    false
}

#[allow(unsafe_code)]
fn terminate(handle: &OwnedHandle, code: u32) -> bool {
    // SAFETY: `handle` is a live job handle opened with terminate access by
    // `job::open_verified`; `TerminateJobObject` takes it by value and the
    // handle stays owned by the caller across the call.
    unsafe { TerminateJobObject(handle.as_raw_handle(), code) != 0 }
}

fn confirm_zero(handle: &OwnedHandle, timeout: Duration) -> io::Result<Stop> {
    poll_zero(timeout, || job::active_processes(handle))
}

/// Poll `query` (the job's `ActiveProcesses`) until it reports zero or
/// `timeout` has passed. Query errors are returned as `Err`.
fn poll_zero(timeout: Duration, mut query: impl FnMut() -> io::Result<u32>) -> io::Result<Stop> {
    let deadline = Instant::now() + timeout;
    loop {
        if query()? == 0 {
            return Ok(Stop::Stopped);
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(Stop::NotStopped);
        }
        std::thread::sleep(CONFIRM_POLL.min(deadline.saturating_duration_since(now)));
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::mem::size_of;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::process::{Child, Command, Stdio};
    use std::ptr;

    use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
        EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, ResumeThread, STARTUPINFOEXW, UpdateProcThreadAttribute,
        WaitForSingleObject,
    };

    use crate::windows::job::{
        KILL_CODE, TERM_CODE, active_processes, create, create_denied_for_test, name, open_verified,
    };
    use crate::windows::proc::{process_creation_time, process_start};

    struct Fixture {
        shim: Child,
        job: OwnedHandle,
        child: OwnedHandle,
        child_pid: u32,
        child_start: u64,
        shim_pid: u32,
        shim_start: u64,
    }

    impl Fixture {
        fn new() -> io::Result<Self> {
            let shim = Command::new("ping")
                .args(["-n", "60", "127.0.0.1"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let shim_pid = shim.id();
            let shim_start = process_start(shim_pid).expect("shim process start time");
            let job = create(&name(shim_pid, shim_start))?;
            let (child, child_pid) = spawn_in_job(&job, "ping -n 60 127.0.0.1")?;
            let child_start = process_creation_time(&child)?;
            Ok(Self { shim, job, child, child_pid, child_start, shim_pid, shim_start })
        }

        fn info(&self) -> PidInfo {
            PidInfo {
                shim_pid: self.shim_pid,
                shim_start: self.shim_start,
                child_pid: self.child_pid,
                child_start: Some(self.child_start),
                pgid: self.child_pid,
                input: None,
                pty: false,
            }
        }
    }

    impl Drop for Fixture {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: `job` and `child` are live handles owned by this fixture;
            // both calls take them by value.
            unsafe {
                TerminateJobObject(self.job.as_raw_handle(), KILL_CODE);
                WaitForSingleObject(self.child.as_raw_handle(), 2000);
            }
            let _ = self.shim.kill();
            let _ = self.shim.wait();
        }
    }

    /// Start `command_line` suspended inside `job` (same `JOB_LIST` attribute
    /// as the shim) and resume it. Test helper only.
    #[allow(unsafe_code)]
    fn spawn_in_job(job: &OwnedHandle, command_line: &str) -> io::Result<(OwnedHandle, u32)> {
        let mut size = 0usize;
        // SAFETY: a null list with a valid size out pointer asks for the size.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size) };
        assert!(size > 0, "attribute list size");
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list: LPPROC_THREAD_ATTRIBUTE_LIST = storage.as_mut_ptr().cast();
        // SAFETY: `list` has `size` bytes and `size` is the required size.
        if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let job_handles = [job.as_raw_handle()];
        // SAFETY: `list` is initialized with one attribute slot; the job handle
        // array outlives the CreateProcessW call below.
        let updated = unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                job_handles.as_ptr().cast(),
                size_of::<RawHandle>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if updated == 0 {
            let err = io::Error::last_os_error();
            // SAFETY: `list` was initialized above.
            unsafe { DeleteProcThreadAttributeList(list) };
            return Err(err);
        }
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = list;
        let mut cmd: Vec<u16> = command_line.encode_utf16().chain(std::iter::once(0)).collect();
        let flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: `cmd` is a mutable NUL-terminated command line, `startup` is
        // a valid STARTUPINFOEXW whose attribute list lives across the call,
        // and `info` is a valid out pointer.
        let ok = unsafe {
            CreateProcessW(
                ptr::null(),
                cmd.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                flags,
                ptr::null(),
                ptr::null(),
                &startup.StartupInfo,
                &mut info,
            )
        };
        let err = io::Error::last_os_error();
        // SAFETY: `list` was initialized above and is no longer used.
        unsafe { DeleteProcThreadAttributeList(list) };
        if ok == 0 {
            return Err(err);
        }
        // SAFETY: on success the process and thread handles are fresh and
        // owned by this function.
        let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
        let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
        // SAFETY: `thread` is a live thread handle created suspended.
        if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        Ok((process, info.dwProcessId))
    }

    #[allow(unsafe_code)]
    fn wait_handle(handle: &OwnedHandle, ms: u32) -> u32 {
        // SAFETY: `handle` is a live handle owned by the caller.
        unsafe { WaitForSingleObject(handle.as_raw_handle(), ms) }
    }

    /// A pid that is not running, with a job name that does not exist.
    fn gone_info() -> PidInfo {
        let pid = u32::MAX - 7;
        PidInfo {
            shim_pid: pid,
            shim_start: 1,
            child_pid: pid,
            child_start: Some(1),
            pgid: pid,
            input: None,
            pty: false,
        }
    }

    /// spec §12.3 "Signals and timeouts": "`INT` and `HUP` are never
    /// delivered (`delivered: false`, the job keeps running)."
    #[test]
    fn int_and_hup_are_unsupported() {
        let info = gone_info();
        assert_eq!(signal_job(&info, Sig::Int), Delivery::Unsupported);
        assert_eq!(signal_job(&info, Sig::Hup), Delivery::Unsupported);
        let fixture = Fixture::new().expect("fixture");
        let info = fixture.info();
        assert_eq!(signal_job(&info, Sig::Int), Delivery::Unsupported);
        assert_eq!(signal_job(&info, Sig::Hup), Delivery::Unsupported);
        // The job was not touched by the unsupported signals.
        let handle = open_verified(&info).expect("job still verified after INT/HUP");
        assert!(active_processes(&handle).expect("active") > 0);
    }

    /// spec §12.3 "Signals and timeouts": "`delivered` is true only when a
    /// verified job was terminated (`TerminateJobObject` succeeded)."
    /// `KILL` uses `KILL_CODE`, `TERM` uses `TERM_CODE`; tampered records are
    /// `Refused` and a job whose name is gone is `Gone`.
    #[test]
    #[allow(unsafe_code)]
    fn signal_job_delivers_term_and_kill() -> io::Result<()> {
        for (sig, code) in [(Sig::Kill, KILL_CODE), (Sig::Term, TERM_CODE)] {
            let fixture = Fixture::new()?;
            let info = fixture.info();
            assert_eq!(signal_job(&info, sig), Delivery::Delivered);
            assert_eq!(wait_handle(&fixture.child, 5000), WAIT_OBJECT_0, "{sig:?} must terminate the job");
            // The exit code recorded by the termination is the sentinel.
            let mut exit_code = 0u32;
            // SAFETY: `child` is a live process handle and `exit_code` is a
            // valid out pointer.
            let ok = unsafe {
                windows_sys::Win32::System::Threading::GetExitCodeProcess(fixture.child.as_raw_handle(), &mut exit_code)
            };
            assert_ne!(ok, 0, "GetExitCodeProcess: {}", io::Error::last_os_error());
            assert_eq!(exit_code, code, "{sig:?} exit code");
        }
        let fixture = Fixture::new()?;
        let info = fixture.info();
        let wrong = PidInfo { shim_start: fixture.shim_start + 1, ..info.clone() };
        assert_eq!(signal_job(&wrong, Sig::Kill), Delivery::Refused);
        let incomplete = PidInfo { child_start: None, ..info.clone() };
        assert_eq!(signal_job(&incomplete, Sig::Kill), Delivery::Refused);
        assert_eq!(signal_job(&gone_info(), Sig::Kill), Delivery::Gone);
        Ok(())
    }

    /// spec §12.3 "Lockdown": "After a delivered termination it polls
    /// `ActiveProcesses` on the same verified handle to zero within a fixed
    /// bound ..."; `Gone` for a job that no longer exists; `Refused` for a
    /// mismatched record or refused access.
    #[test]
    fn kill_and_confirm_cases() -> io::Result<()> {
        // A real job: delivered and confirmed on the same handle.
        let fixture = Fixture::new()?;
        let info = fixture.info();
        assert_eq!(kill_and_confirm(&info, Duration::from_secs(5))?, Stop::Stopped);
        assert_eq!(wait_handle(&fixture.child, 2000), WAIT_OBJECT_0);
        let handle = open_verified(&info).expect("job still verifiable after stop");
        assert_eq!(active_processes(&handle)?, 0, "ActiveProcesses must be zero after Stopped");

        // A job whose name and shim are gone.
        assert_eq!(kill_and_confirm(&gone_info(), Duration::from_secs(5))?, Stop::Gone);

        // Identity mismatch: the live shim's start time differs from the record.
        let fixture = Fixture::new()?;
        let info = fixture.info();
        let wrong = PidInfo { shim_start: fixture.shim_start + 1, ..info.clone() };
        assert_eq!(kill_and_confirm(&wrong, Duration::from_secs(5))?, Stop::Refused);
        assert_eq!(wait_handle(&fixture.child, 0), WAIT_TIMEOUT, "a refused job must keep running");

        // Access denied: the job exists with a SYSTEM-only DACL.
        let me = std::process::id();
        let start = process_start(me).expect("own start");
        let denied = create_denied_for_test(&name(me, start))?;
        let denied_info = PidInfo {
            shim_pid: me,
            shim_start: start,
            child_pid: me,
            child_start: Some(1),
            pgid: me,
            input: None,
            pty: false,
        };
        assert!(matches!(open_verified(&denied_info), Err(Verify::Refused(_))));
        assert_eq!(kill_and_confirm(&denied_info, Duration::from_secs(5))?, Stop::Refused);
        drop(denied);
        Ok(())
    }

    /// spec §12.3 "Lockdown": "if the wait times out the outcome is reported
    /// as 'delivered but not stopped'". With the debug hook the delivery
    /// counts as successful without terminating the job; the job is really
    /// still running (`ActiveProcesses > 0`) and the confirmation times out.
    #[test]
    fn kill_and_confirm_not_stopped_with_hook() -> io::Result<()> {
        let exe = std::env::current_exe()?;
        let out = Command::new(exe)
            .args(["--ignored", "--nocapture", "not_stopped_hook_helper"])
            .env("YCH_TEST_SIGNAL_NOT_STOPPED", "1")
            .output()?;
        assert!(
            out.status.success(),
            "hook helper failed: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(())
    }

    #[test]
    #[ignore = "run as a subprocess by kill_and_confirm_not_stopped_with_hook"]
    fn not_stopped_hook_helper() -> io::Result<()> {
        assert!(not_stopped_hook(), "hook must be active in the helper");
        let fixture = Fixture::new()?;
        let info = fixture.info();
        let started = Instant::now();
        let stop = kill_and_confirm(&info, Duration::from_millis(400))?;
        let elapsed = started.elapsed();
        assert_eq!(stop, Stop::NotStopped);
        assert!(elapsed >= Duration::from_millis(350), "confirmation must wait for the bound: {elapsed:?}");
        assert_eq!(wait_handle(&fixture.child, 0), WAIT_TIMEOUT, "the job must really still be running");
        let handle = open_verified(&info).expect("job still verifies");
        assert!(active_processes(&handle)? > 0, "ActiveProcesses must be > 0, not reported zero");
        Ok(())
    }

    /// spec §12.3 "Lockdown": "Enumeration or query errors always fail the
    /// command and are never treated as zero active processes." A failed
    /// `ActiveProcesses` query surfaces as `Err`, never as `Stopped`.
    #[test]
    fn confirm_query_failure_is_error() {
        let err = poll_zero(Duration::from_secs(5), || Err(io::Error::other("query failed")));
        assert!(err.is_err(), "a failed query must be an error: {err:?}");
        let mut counts = [2u32, 1, 0].into_iter();
        let stop = poll_zero(Duration::from_secs(5), || Ok(counts.next().unwrap_or(0))).expect("poll");
        assert_eq!(stop, Stop::Stopped);
        let stop = poll_zero(Duration::ZERO, || Ok(1)).expect("poll");
        assert_eq!(stop, Stop::NotStopped);
    }
}
