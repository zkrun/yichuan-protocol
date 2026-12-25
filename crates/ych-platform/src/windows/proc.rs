//! W-01: process identity on Windows (spec §12.3 "Identity").

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, FILETIME, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
};

/// Open process `pid` with `access`; `None` if `OpenProcess` fails.
#[allow(unsafe_code)]
pub(crate) fn open_process(pid: u32, access: u32) -> Option<OwnedHandle> {
    // SAFETY: `OpenProcess` takes its arguments by value; a non-null return
    // is a handle owned by this function from here on.
    let handle = unsafe { OpenProcess(access, 0, pid) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: `handle` was just returned by `OpenProcess` and has no other
    // owner; `OwnedHandle` closes it on drop.
    Some(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Creation time of process `pid` in 100 ns units since 1601 if it is
/// running, else `None`. A process runs when it can be opened for query and
/// synchronize access, a zero-timeout wait on it times out, and its creation
/// time can be read; anything else (a failed wait included) is not running.
/// The exit code (259 = `STILL_ACTIVE`) is never consulted.
#[allow(unsafe_code)]
pub fn process_start(pid: u32) -> Option<u64> {
    let handle = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)?;
    // SAFETY: `handle` is a live process handle owned by this function.
    let wait = unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) };
    if wait != WAIT_TIMEOUT {
        // WAIT_OBJECT_0 means the process has exited; WAIT_FAILED and any
        // other result are not alive either.
        return None;
    }
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the four out pointers are valid, writable `FILETIME`s for the
    // duration of the call and `handle` was opened with query access.
    let ok = unsafe { GetProcessTimes(handle.as_raw_handle(), &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    Some((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

/// Like [`process_start`], but distinguishes "no such process" (`Ok(None)`)
/// from a failed query (`Err`, for example access denied): only
/// `ERROR_INVALID_PARAMETER` from `OpenProcess` means the pid is gone; a
/// `WAIT_OBJECT_0` means the process has exited. Every other failure is an
/// error and is never treated as "no process".
#[allow(unsafe_code)]
pub fn try_process_start(pid: u32) -> io::Result<Option<u64>> {
    // SAFETY: `OpenProcess` takes its arguments by value; a non-null return
    // is a handle owned by this function from here on.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            return Ok(None);
        }
        return Err(err);
    }
    // SAFETY: `handle` was just returned by `OpenProcess` and has no other
    // owner; `OwnedHandle` closes it on drop.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    // SAFETY: `handle` is a live process handle owned by this function.
    let wait = unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) };
    match wait {
        WAIT_TIMEOUT => {}
        WAIT_OBJECT_0 => return Ok(None),
        WAIT_FAILED => return Err(io::Error::last_os_error()),
        other => return Err(io::Error::other(format!("unexpected wait result {other}"))),
    }
    Ok(Some(process_creation_time(&handle)?))
}

/// Creation time (100 ns units since 1601) of the process behind `handle`.
#[allow(unsafe_code)]
pub(crate) fn process_creation_time(handle: &OwnedHandle) -> io::Result<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the four out pointers are valid, writable `FILETIME`s for the
    // duration of the call and `handle` was opened with query access.
    let ok = unsafe { GetProcessTimes(handle.as_raw_handle(), &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

#[cfg(all(test, windows))]
mod tests {
    use super::process_start;
    use crate::os::{process_start as host_process_start, same_process_alive};
    use std::process::Command;

    #[test]
    fn own_process_identity() {
        let me = std::process::id();
        let start = host_process_start(me).expect("own process must have a start token");
        assert!(same_process_alive(me, start));
        assert!(!same_process_alive(me, start + 1));
    }

    #[test]
    fn running_child_is_alive() -> std::io::Result<()> {
        let mut child = Command::new("ping").args(["-n", "30", "127.0.0.1"]).spawn()?;
        let pid = child.id();
        let first = process_start(pid);
        let second = process_start(pid);
        child.kill()?;
        child.wait()?;
        assert!(first.is_some(), "a running child must have a start token");
        assert_eq!(first, second);
        // `child` is still in scope, so its process handle keeps the process
        // object (and the pid) alive; the exited process is not alive.
        assert_eq!(process_start(pid), None);
        Ok(())
    }

    #[test]
    fn exit_code_259_is_not_alive() -> std::io::Result<()> {
        let mut child = Command::new("cmd").args(["/c", "exit", "259"]).spawn()?;
        let status = child.wait()?;
        assert_eq!(status.code(), Some(259));
        // 259 is STILL_ACTIVE, but the process has exited; `child` still
        // holds its handle while we ask.
        assert_eq!(process_start(child.id()), None);
        Ok(())
    }
}
