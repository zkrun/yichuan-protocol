//! W-02: named Job Objects for Windows jobs (spec §12.3 "Job Object",
//! "Identity", ADR-0017 item 2).

use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, GetLastError,
    SetLastError, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    OpenJobObjectW, QueryInformationJobObject, SetInformationJobObject,
};
use windows_sys::Win32::System::SystemServices::{JOB_OBJECT_QUERY, JOB_OBJECT_TERMINATE};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject};
use windows_sys::core::BOOL;

use crate::PidInfo;
use crate::windows::proc;
use crate::windows::security::SecurityDescriptor;

/// The job name derived from the shim's own `pid.json` fields
/// (spec §12.3 "Job Object"): `Global\ych-<shim_pid>-<shim_start>`.
pub fn name(shim_pid: u32, shim_start: u64) -> String {
    format!("Global\\ych-{shim_pid}-{shim_start}")
}

/// The job's only limit: kill all processes when its last handle closes.
/// No breakaway flags are set.
pub const LIMIT_FLAGS: u32 = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

/// Exit code written by a `TERM` termination (also the timeout).
pub const TERM_CODE: u32 = 0x5943_000F;
/// Exit code written by a `KILL` termination (cleanup and `ych panic`).
pub const KILL_CODE: u32 = 0x5943_0009;

/// Why [`open_verified`] did not return a job handle (spec §12.3
/// "Identity"). `Gone` is the only outcome that proves the job no longer
/// exists; failures and refused access are always `Refused`.
#[derive(Debug)]
pub enum Verify {
    Gone,
    Refused(io::Error),
}

fn wide_string(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Create the named job with its DACL and limit flags. An existing name is
/// `AlreadyExists`: the shim never reuses another job's name.
#[allow(unsafe_code)]
pub fn create(name: &str) -> io::Result<OwnedHandle> {
    let sid = crate::windows::security::current_user_sid()?;
    let sddl = format!("D:P(A;;GA;;;SY)(A;;0x0012000c;;;{sid})S:(ML;;NW;;;ME)");
    let descriptor = SecurityDescriptor::from_sddl(&sddl)?;
    let attributes = descriptor.attributes();
    let wide = wide_string(name);
    // SAFETY: `SetLastError` takes a value; resetting it lets `GetLastError`
    // tell a newly created job from an existing one.
    unsafe { SetLastError(0) };
    // SAFETY: `attributes` is a valid SECURITY_ATTRIBUTES for the call and
    // `wide` is a NUL-terminated UTF-16 name alive across it. A non-null
    // return is a handle owned by this function from here on.
    let handle = unsafe { CreateJobObjectW(attributes.as_ptr(), wide.as_ptr()) };
    if handle.is_null() {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) && job_name_exists(name) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("job object already exists: {name}")));
        }
        return Err(err);
    }
    // SAFETY: `GetLastError` reads the calling thread's last error and takes
    // no pointers.
    let last = unsafe { GetLastError() };
    // SAFETY: `handle` was just returned by `CreateJobObjectW` and has no
    // other owner; `OwnedHandle` closes it on drop.
    let job = unsafe { OwnedHandle::from_raw_handle(handle) };
    if last == ERROR_ALREADY_EXISTS {
        drop(job);
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("job object already exists: {name}")));
    }
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = LIMIT_FLAGS;
    // SAFETY: `info` is a valid, initialized structure of the given size;
    // `job` is a live job handle with full access.
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

/// Whether a job with `name` already exists. `CreateJobObjectW` on an
/// existing name whose DACL does not grant this user full access fails with
/// `ERROR_ACCESS_DENIED` instead of returning a handle with
/// `ERROR_ALREADY_EXISTS`; opening by name distinguishes that case (an
/// existing object denies or allows, only a missing name is
/// `FILE_NOT_FOUND`).
fn job_name_exists(name: &str) -> bool {
    match open_job_by_name(name) {
        Ok(job) => {
            drop(job);
            true
        }
        Err(e) => e.raw_os_error() != Some(ERROR_FILE_NOT_FOUND as i32),
    }
}

#[allow(unsafe_code)]
fn open_job_by_name(name: &str) -> io::Result<OwnedHandle> {
    let wide = wide_string(name);
    // SAFETY: `wide` is a NUL-terminated UTF-16 name alive across the call;
    // `bInheritHandle` is FALSE and a non-null return is a handle owned by
    // this function.
    let handle = unsafe { OpenJobObjectW(JOB_OBJECT_QUERY | JOB_OBJECT_TERMINATE, 0, wide.as_ptr()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` was just returned by `OpenJobObjectW` and has no
    // other owner; `OwnedHandle` closes it on drop.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Number of active processes in `job` (`JobObjectBasicAccountingInformation`).
#[allow(unsafe_code)]
pub fn active_processes(job: &OwnedHandle) -> io::Result<u32> {
    let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    // SAFETY: `info` is a valid writable structure of the given size; `job`
    // is a live job handle opened with query access.
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicAccountingInformation,
            (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
            size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.ActiveProcesses)
}

/// Open and verify the job described by `pid` (spec §12.3 "Identity").
///
/// Ownership is proved jointly by opening the job by the name the record
/// gives and the shim's creation time matching `shim_start`; while the
/// recorded child still runs it must also be in the job. A non-zero active
/// count alone never proves ownership. `Gone` holds only when the shim is
/// not running and opening the job by name returns `FILE_NOT_FOUND`;
/// failures and refused access are `Refused`, never `Gone`.
#[allow(unsafe_code)]
pub fn open_verified(pid: &PidInfo) -> Result<OwnedHandle, Verify> {
    let Some(child_start) = pid.child_start else {
        return Err(Verify::Refused(io::Error::new(io::ErrorKind::InvalidInput, "record has no child_start")));
    };
    let shim_running = proc::try_process_start(pid.shim_pid).map_err(Verify::Refused)?;
    let Some(actual_shim_start) = shim_running else {
        // The shim is not running: gone only if the job name no longer exists.
        return match open_job_by_name(&name(pid.shim_pid, pid.shim_start)) {
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => Err(Verify::Gone),
            Err(e) => Err(Verify::Refused(e)),
            Ok(_still_exists) => Err(Verify::Refused(io::Error::other("job still exists after its shim exited"))),
        };
    };
    if actual_shim_start != pid.shim_start {
        return Err(Verify::Refused(io::Error::other("shim start time does not match shim_start")));
    }
    let job = open_job_by_name(&name(pid.shim_pid, pid.shim_start)).map_err(Verify::Refused)?;
    // The job's limits must be the shim's.
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // SAFETY: `info` is a valid writable structure of the given size and
    // `job` is a live handle opened with query access.
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&mut info as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(Verify::Refused(io::Error::last_os_error()));
    }
    if info.BasicLimitInformation.LimitFlags != LIMIT_FLAGS {
        return Err(Verify::Refused(io::Error::other("job limits do not match LIMIT_FLAGS")));
    }
    verify_child(&job, pid.child_pid, child_start)?;
    // An active-count query failure is never treated as zero (or as Gone).
    active_processes(&job).map_err(Verify::Refused)?;
    Ok(job)
}

/// While the recorded child still runs (creation time equals `child_start`
/// and a zero-timeout wait times out) it must be in `job`; an exited child or
/// a reused pid leaves the proof to the name and the shim's start time.
/// Every failed query or refused access is `Refused`.
#[allow(unsafe_code)]
fn verify_child(job: &OwnedHandle, child_pid: u32, child_start: u64) -> Result<(), Verify> {
    // SAFETY: `OpenProcess` takes its arguments by value; a non-null return
    // is a handle owned by this function.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, child_pid) };
    if raw.is_null() {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            // The recorded child has exited; the first two proofs suffice.
            return Ok(());
        }
        return Err(Verify::Refused(err));
    }
    // SAFETY: `raw` was just returned by `OpenProcess` and has no other
    // owner; `OwnedHandle` closes it on drop.
    let child = unsafe { OwnedHandle::from_raw_handle(raw) };
    let creation = proc::process_creation_time(&child).map_err(Verify::Refused)?;
    if creation != child_start {
        // The pid was reused by another process; the recorded child exited.
        return Ok(());
    }
    // SAFETY: `child` is a live process handle owned by this function.
    let wait = unsafe { WaitForSingleObject(child.as_raw_handle(), 0) };
    match wait {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT => {
            let mut in_job: BOOL = 0;
            // SAFETY: both handles are valid for the call and `in_job` is a
            // valid out pointer.
            let ok = unsafe { IsProcessInJob(child.as_raw_handle(), job.as_raw_handle(), &mut in_job) };
            if ok == 0 {
                return Err(Verify::Refused(io::Error::last_os_error()));
            }
            if in_job == 0 {
                return Err(Verify::Refused(io::Error::other("recorded child is not in the job")));
            }
            Ok(())
        }
        WAIT_FAILED => Err(Verify::Refused(io::Error::last_os_error())),
        other => Err(Verify::Refused(io::Error::other(format!("unexpected wait result {other}")))),
    }
}

/// Test helper only: create a job named `name` whose DACL grants full
/// access to SYSTEM only (`D:P(A;;GA;;;SY)`), so opening it as any other
/// account — this user included — is refused. The caller holds the returned
/// handle, which keeps the job alive (without kill-on-close limits) for the
/// test's fixture. Not part of the public API.
#[doc(hidden)]
#[allow(unsafe_code)]
pub fn create_denied_for_test(name: &str) -> io::Result<OwnedHandle> {
    let descriptor = SecurityDescriptor::from_sddl("D:P(A;;GA;;;SY)")?;
    let attributes = descriptor.attributes();
    let wide = wide_string(name);
    // SAFETY: `attributes` is a valid SECURITY_ATTRIBUTES for the call and
    // `wide` is a NUL-terminated UTF-16 name alive across it. A non-null
    // return is a handle owned by this function from here on.
    let handle = unsafe { CreateJobObjectW(attributes.as_ptr(), wide.as_ptr()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` was just returned by `CreateJobObjectW` and has no
    // other owner; `OwnedHandle` closes it on drop.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::os::windows::io::RawHandle;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use crate::windows::proc::process_start;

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
        fn new(command_line: &str) -> io::Result<Self> {
            let shim = Command::new("ping")
                .args(["-n", "60", "127.0.0.1"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let shim_pid = shim.id();
            let shim_start = process_start(shim_pid).expect("shim process start time");
            let job = create(&name(shim_pid, shim_start))?;
            let (child, child_pid) = spawn_in_job(&job, command_line)?;
            let child_start = proc::process_creation_time(&child)?;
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

    use windows_sys::Win32::System::JobObjects::TerminateJobObject;
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
        EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, ResumeThread, STARTUPINFOEXW, UpdateProcThreadAttribute,
    };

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
    fn create_job_with_sddl(name: &str, sddl: &str) -> io::Result<OwnedHandle> {
        let descriptor = SecurityDescriptor::from_sddl(sddl)?;
        let attributes = descriptor.attributes();
        let wide = wide_string(name);
        // SAFETY: `attributes` and `wide` are valid for the call; a non-null
        // return is a fresh handle owned here.
        let handle = unsafe { CreateJobObjectW(attributes.as_ptr(), wide.as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `handle` was just returned and has no other owner.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }

    #[allow(unsafe_code)]
    fn wait_handle(handle: &OwnedHandle, ms: u32) -> u32 {
        // SAFETY: `handle` is a live handle owned by the caller.
        unsafe { WaitForSingleObject(handle.as_raw_handle(), ms) }
    }

    #[allow(unsafe_code)]
    fn is_in_job(child: &OwnedHandle, job: &OwnedHandle) -> bool {
        let mut in_job: BOOL = 0;
        // SAFETY: both handles are live and `in_job` is a valid out pointer.
        let ok = unsafe { IsProcessInJob(child.as_raw_handle(), job.as_raw_handle(), &mut in_job) };
        ok != 0 && in_job != 0
    }

    /// Find a pid that is guaranteed not to be running any more.
    fn dead_pid() -> io::Result<(u32, u64)> {
        let mut child = Command::new("cmd")
            .args(["/c", "exit", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = child.id();
        let start = process_start(pid).unwrap_or(0);
        child.wait()?;
        drop(child);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if matches!(proc::try_process_start(pid), Ok(None)) {
                return Ok((pid, start));
            }
            assert!(Instant::now() < deadline, "pid {pid} did not become absent");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Creating the same job name twice fails with `AlreadyExists`, and the
    /// limit flags are exactly `LIMIT_FLAGS` (no breakaway flag).
    #[test]
    #[allow(unsafe_code)]
    fn job_names_are_exclusive() -> io::Result<()> {
        let job_name = name(std::process::id(), crate::now_ms().wrapping_mul(1_000_000).wrapping_add(77));
        let job = create(&job_name)?;
        let err = create(&job_name).expect_err("second create with the same name must fail");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // SAFETY: `info` is valid for writing and `job` is a live handle.
        let ok = unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&mut info as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "query limits: {}", io::Error::last_os_error());
        assert_eq!(info.BasicLimitInformation.LimitFlags, LIMIT_FLAGS);
        assert_eq!(LIMIT_FLAGS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE);
        Ok(())
    }

    /// spec §12.3 "Identity": the verified-running, mismatched-start, exited,
    /// incomplete-record, swapped-child, descendant-only, refused-open and
    /// caller-checked cases of `open_verified`.
    #[test]
    fn open_verified_cases() -> io::Result<()> {
        // A real running job verifies, has active processes and passes the
        // live-child membership check.
        let running = Fixture::new("ping -n 30 127.0.0.1")?;
        let info = running.info();
        let handle = match open_verified(&info) {
            Ok(handle) => handle,
            Err(e) => panic!("a real job must verify: {e:?}"),
        };
        assert!(active_processes(&handle)? > 0);
        assert!(is_in_job(&running.child, &handle), "live child must be in the job");
        assert_eq!(wait_handle(&running.child, 0), WAIT_TIMEOUT);
        drop(handle);

        // A live shim with a different creation time in the record (or a
        // reused pid) is Refused, never Gone; a non-zero active count alone
        // does not prove ownership.
        assert!(active_processes(&running.job)? > 0);
        let wrong_shim = PidInfo { shim_start: running.shim_start + 1, ..info.clone() };
        assert!(matches!(open_verified(&wrong_shim), Err(Verify::Refused(_))));

        // An incomplete record is Refused.
        let no_child_start = PidInfo { child_start: None, ..info.clone() };
        assert!(matches!(open_verified(&no_child_start), Err(Verify::Refused(_))));

        // The recorded child pid swapped for another live process with its
        // real start time: it is not in the job, so Refused.
        let mut other = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let other_pid = other.id();
        let other_start = process_start(other_pid).expect("other start");
        let swapped = PidInfo { child_pid: other_pid, pgid: other_pid, child_start: Some(other_start), ..info.clone() };
        assert!(matches!(open_verified(&swapped), Err(Verify::Refused(_))));
        other.kill()?;
        other.wait()?;
        drop(running);

        // The main process exited but descendants remain: ownership is proved
        // by the name and the live matching shim; ActiveProcesses > 0 makes
        // the job running, not Gone.
        let descendants = Fixture::new("cmd.exe /c \"start /b ping -n 30 127.0.0.1\"")?;
        assert_eq!(wait_handle(&descendants.child, 5000), WAIT_OBJECT_0, "main cmd must exit");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if active_processes(&descendants.job)? > 0 {
                break;
            }
            assert!(Instant::now() < deadline, "background descendant never appeared");
            std::thread::sleep(Duration::from_millis(20));
        }
        let desc_info = descendants.info();
        let desc_handle = match open_verified(&desc_info) {
            Ok(handle) => handle,
            Err(e) => panic!("job with descendants must verify: {e:?}"),
        };
        assert!(active_processes(&desc_handle)? > 0);
        drop(desc_handle);
        drop(descendants);

        // The shim is gone and opening the job name returns FILE_NOT_FOUND:
        // Gone.
        let (gone_pid, gone_start) = dead_pid()?;
        let gone_info = PidInfo {
            shim_pid: gone_pid,
            shim_start: gone_start.max(1),
            child_pid: gone_pid,
            child_start: Some(1),
            pgid: gone_pid,
            input: None,
            pty: false,
        };
        assert!(matches!(open_verified(&gone_info), Err(Verify::Gone)));

        // The shim is gone but the job name exists and its DACL denies this
        // user (SYSTEM-only): Refused, not Gone.
        let denied_name = name(gone_pid, gone_start.max(1));
        let denied = create_job_with_sddl(&denied_name, "D:P(A;;GA;;;SY)")?;
        assert!(matches!(open_verified(&gone_info), Err(Verify::Refused(_))));
        drop(denied);

        // pid.json missing or unreadable is the caller's (W-04 panic) check:
        // read_json yields None, which the caller treats as Refused.
        let dir = std::env::temp_dir().join(format!("ych-job-test-{}-{}", std::process::id(), crate::now_ms()));
        std::fs::create_dir_all(&dir)?;
        assert!(crate::read_json::<PidInfo>(&dir.join(crate::PID_FILE)).is_none());
        std::fs::write(dir.join(crate::PID_FILE), b"not json")?;
        assert!(crate::read_json::<PidInfo>(&dir.join(crate::PID_FILE)).is_none());
        let _ = std::fs::remove_dir_all(&dir);

        Ok(())
    }
}
