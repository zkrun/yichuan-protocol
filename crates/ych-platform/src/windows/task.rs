//! W-07: scheduled-task runtime support (spec §12.3 "Task mode", ADR-0018).
//!
//! Plain std only (no Tokio): a named stop event replaces the SCM stop, a
//! `daemon.json` record names the running daemon (pid, process start time,
//! readiness) and the Job Object flags of the task's job are checked at
//! startup so a job that forbids breakaway fails at install time, not at the
//! first job.

use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, GetLastError, SetLastError, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::JobObjects::{
    IsProcessInJob, JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, QueryInformationJobObject,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    CreateEventW, EVENT_MODIFY_STATE, GetCurrentProcess, INFINITE, OpenEventW, SetEvent, WaitForSingleObject,
};

use crate::windows::security::SecurityDescriptor;

/// The scheduled task name (registered in the root folder as `\ych`).
pub const TASK_NAME: &str = "ych";
/// The running daemon record under the state root (`{"pid","start","ready"}`).
pub const DAEMON_FILE: &str = "daemon.json";
/// The stop event name prefix: `Global\ych-daemon-<pid>-<start>`.
const EVENT_PREFIX: &str = "Global\\ych-daemon-";
/// The account's rights on the stop event: `EVENT_MODIFY_STATE` | `SYNCHRONIZE`.
const EVENT_ACCOUNT_ACCESS: u32 = 0x0010_0002;

/// The stop event's name for the daemon with process id `pid` and creation
/// time `start` (100 ns units since 1601).
pub fn event_name(pid: u32, start: u64) -> String {
    format!("{EVENT_PREFIX}{pid}-{start}")
}

/// The stop event's SDDL (spec §12.3 "Task mode", ADR-0018 item 4): SYSTEM
/// and Administrators have full access, the daemon's account may signal and
/// synchronize without elevation, and the mandatory label is medium
/// (`S:(ML;;NW;;;ME)`).
pub fn event_sddl(account_sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x{EVENT_ACCOUNT_ACCESS:08x};;;{account_sid})S:(ML;;NW;;;ME)")
}

/// The record written to `<state>\daemon.json` and read by `ych daemonctl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonRecord {
    pub pid: u32,
    pub start: u64,
    pub ready: bool,
}

/// Atomically write `<state>\daemon.json`.
pub fn write_daemon_record(state_dir: &Path, record: &DaemonRecord) -> io::Result<()> {
    crate::write_json_atomic(&state_dir.join(DAEMON_FILE), record)
}

/// Read `<state>\daemon.json`; `None` when it is missing or unreadable.
pub fn read_daemon_record(state_dir: &Path) -> Option<DaemonRecord> {
    crate::read_json(&state_dir.join(DAEMON_FILE))
}

fn wide_string(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct StopState {
    triggered: bool,
    callback: Option<Box<dyn Fn() + Send>>,
}

/// A created stop event plus the waiter thread that bridges it to the
/// daemon's stop callback. The event handle stays open as long as this value
/// (or the waiter thread before the event fires) holds it, so the event
/// disappears only when the daemon exits.
#[derive(Clone)]
pub struct StopEvent {
    state: Arc<Mutex<StopState>>,
    /// Held so the kernel event stays alive until the daemon's `StopEvent` is
    /// dropped (the wait thread only holds a clone until the event fires).
    _handle: Arc<OwnedHandle>,
}

impl std::fmt::Debug for StopEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StopEvent").field("triggered", &self.is_triggered()).finish_non_exhaustive()
    }
}

impl StopEvent {
    /// Create the named stop event for this process (manual reset, initially
    /// non-signaled). A name that already exists is an error. A standard
    /// thread waits on the event and calls the callback registered with
    /// [`StopEvent::on_stop`]; a signal before registration is remembered and
    /// the callback runs as soon as it is registered.
    pub fn create(pid: u32, start: u64, account_sid: &str) -> io::Result<Self> {
        let handle = create_event(&event_name(pid, start), account_sid)?;
        let state = Arc::new(Mutex::new(StopState { triggered: false, callback: None }));
        let waiter_state = Arc::clone(&state);
        let waiter_handle = Arc::clone(&handle);
        std::thread::Builder::new()
            .name("ych-stop-event".to_owned())
            .spawn(move || wait_for_stop(&waiter_handle, &waiter_state))?;
        Ok(Self { state, _handle: handle })
    }

    /// Register the callback to run when the event is signaled. If the event
    /// was already signaled, the callback runs immediately (outside the lock).
    pub fn on_stop(&self, cb: Box<dyn Fn() + Send>) {
        let pending = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.triggered {
                Some(cb)
            } else {
                state.callback = Some(cb);
                None
            }
        };
        if let Some(cb) = pending {
            cb();
        }
    }

    /// Whether the stop event has been signaled.
    pub fn is_triggered(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).triggered
    }
}

#[allow(unsafe_code)]
fn wait_for_stop(handle: &OwnedHandle, state: &Mutex<StopState>) {
    // SAFETY: `handle` is a live event handle owned by the Arc held by this
    // thread; the wait only reads the object's signaled state.
    let wait = unsafe { WaitForSingleObject(handle.as_raw_handle(), INFINITE) };
    if wait != WAIT_OBJECT_0 {
        return;
    }
    let pending = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard.triggered = true;
        guard.callback.take()
    };
    if let Some(cb) = pending {
        cb();
    }
}

#[allow(unsafe_code)]
fn create_event(name: &str, account_sid: &str) -> io::Result<Arc<OwnedHandle>> {
    let descriptor = SecurityDescriptor::from_sddl(&event_sddl(account_sid))?;
    let attributes = descriptor.attributes();
    let wide = wide_string(name);
    // SAFETY: `SetLastError` takes a value; resetting it lets `GetLastError`
    // tell a newly created event from an existing one.
    unsafe { SetLastError(0) };
    // SAFETY: `attributes` is a valid SECURITY_ATTRIBUTES for the call and
    // `wide` is a NUL-terminated UTF-16 name alive across it. A non-null
    // return is a handle owned by this function from here on. Manual reset is
    // TRUE (1) and the initial state is non-signaled (0).
    let handle = unsafe { CreateEventW(attributes.as_ptr(), 1, 0, wide.as_ptr()) };
    if handle.is_null() {
        let err = io::Error::last_os_error();
        // An existing event whose DACL does not grant this user full access
        // fails with ERROR_ACCESS_DENIED instead of returning a handle with
        // ERROR_ALREADY_EXISTS; opening by name distinguishes that case.
        if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) && event_alive(name).unwrap_or(false) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("event already exists: {name}")));
        }
        return Err(err);
    }
    // SAFETY: `GetLastError` reads the calling thread's last error and takes
    // no pointers.
    let last = unsafe { GetLastError() };
    // SAFETY: `handle` was just returned by `CreateEventW` and has no other
    // owner; `OwnedHandle` closes it on drop.
    let event = unsafe { OwnedHandle::from_raw_handle(handle) };
    if last == ERROR_ALREADY_EXISTS {
        drop(event);
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("event already exists: {name}")));
    }
    Ok(Arc::new(event))
}

/// Signal the named event, if it exists: `Ok(true)` when it was opened and
/// signaled, `Ok(false)` when the object does not exist (the daemon is not
/// running). The handle used for signaling is closed before returning.
#[allow(unsafe_code)]
pub fn try_signal_event(name: &str) -> io::Result<bool> {
    let wide = wide_string(name);
    // SAFETY: `wide` is a NUL-terminated UTF-16 name alive across the call;
    // a non-null return is a handle owned here.
    let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, wide.as_ptr()) };
    if handle.is_null() {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
            return Ok(false);
        }
        return Err(err);
    }
    // SAFETY: `handle` was just returned by `OpenEventW` and has no other
    // owner; `OwnedHandle` closes it on drop.
    let event = unsafe { OwnedHandle::from_raw_handle(handle) };
    // SAFETY: `event` is a live event handle opened with EVENT_MODIFY_STATE.
    let ok = unsafe { SetEvent(event.as_raw_handle()) };
    drop(event);
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

/// Whether a kernel object (the stop event) with `name` exists. The event
/// exists only while the daemon process holding it is alive.
#[allow(unsafe_code)]
pub fn event_alive(name: &str) -> io::Result<bool> {
    let wide = wide_string(name);
    // SAFETY: `wide` is a NUL-terminated UTF-16 name alive across the call;
    // a non-null return is a handle owned here.
    let handle = unsafe { OpenEventW(SYNCHRONIZE, 0, wide.as_ptr()) };
    if handle.is_null() {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
            return Ok(false);
        }
        return Err(err);
    }
    // SAFETY: `handle` was just returned by `OpenEventW` and is closed here.
    let event = unsafe { OwnedHandle::from_raw_handle(handle) };
    drop(event);
    Ok(true)
}

/// Wait up to `timeout` for the named event to disappear. Returns `true` once
/// it is gone, `false` on timeout.
pub fn wait_event_gone(name: &str, timeout: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        if !event_alive(name)? {
            return Ok(true);
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(50).min(deadline.saturating_duration_since(now)));
    }
}

/// Whether a process in a Job Object may start the shim detached (spec §12.3
/// "Task mode"): outside every job always; inside a job only when its limit
/// flags include `JOB_OBJECT_LIMIT_BREAKAWAY_OK` (0x800) or
/// `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK` (0x1000).
pub fn job_allows_breakaway(in_job: bool, flags: u32) -> bool {
    !in_job || flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0
}

/// The current process's Job Object limit flags: `Ok(None)` when it is in no
/// job, `Ok(Some(flags))` when it is in one, and an error when either query
/// fails (the caller treats failures as "breakaway not allowed").
#[allow(unsafe_code)]
pub fn current_job_flags() -> io::Result<Option<u32>> {
    let mut in_job = 0i32;
    // SAFETY: `GetCurrentProcess` returns this process's pseudo-handle; a null
    // job handle asks about whatever job the process is in; `in_job` is a
    // valid out pointer.
    let ok = unsafe { IsProcessInJob(GetCurrentProcess(), ptr::null_mut(), &mut in_job) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if in_job == 0 {
        return Ok(None);
    }
    // SAFETY: all-zero bytes are a valid initial value for this plain C
    // struct (integers and pointers).
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a writable buffer of the size given, a null job handle
    // queries the current job, and the out length is not requested.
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
        return Err(io::Error::last_os_error());
    }
    Ok(Some(info.BasicLimitInformation.LimitFlags))
}

/// The Windows system directory (`GetSystemDirectoryW`), e.g. `C:\Windows\System32`.
#[allow(unsafe_code)]
pub fn system_directory() -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 1024];
    // SAFETY: `buf` has `len` writable UTF-16 units and the size is passed in
    // characters; on success the return value excludes the terminating NUL.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let len = len as usize;
    if len >= buf.len() {
        return Err(io::Error::other("GetSystemDirectoryW returned an oversized path"));
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

/// Absolute path of `schtasks.exe` under the system directory.
pub fn schtasks_exe() -> io::Result<PathBuf> {
    Ok(system_directory()?.join("schtasks.exe"))
}

#[cfg(all(test, windows))]
mod tests {
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };

    use super::{
        StopEvent, create_event, current_job_flags, event_name, job_allows_breakaway, try_signal_event, wait_event_gone,
    };
    use crate::windows::security::current_user_sid;

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn unique_pid() -> u32 {
        // A unique "pid" for test event names: real pid plus a counter.
        u32::try_from(NEXT.fetch_add(1, Ordering::Relaxed) + 1).unwrap_or(1)
    }

    fn wait_until(mut cond: impl FnMut() -> bool, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if cond() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[allow(unsafe_code)]
    fn descriptor_to_sddl(sd: PSECURITY_DESCRIPTOR) -> io::Result<String> {
        let mut ptr: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sd` is a live security descriptor; `ptr` is a valid out
        // pointer for the allocated string.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                &mut ptr,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0usize;
        // SAFETY: `ptr` is a NUL-terminated UTF-16 string allocated above.
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
        }
        // SAFETY: `ptr` points to `len` valid UTF-16 units.
        let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) });
        // SAFETY: `ptr` was allocated with the local allocator.
        unsafe { LocalFree(ptr.cast()) };
        Ok(text)
    }

    /// spec §12.3 "Task mode" / ADR-0018 item 4: the stop event's DACL and
    /// mandatory label read back from the live kernel object equal the
    /// specified SDDL (SYSTEM and Administrators GA, the account
    /// `0x00100002`, medium integrity label).
    #[test]
    #[allow(unsafe_code)]
    fn stop_event_dacl_and_label_read_back() -> io::Result<()> {
        use std::os::windows::io::AsRawHandle;

        let sid = current_user_sid()?;
        let name = event_name(std::process::id(), 0x7007_0000 + u64::from(unique_pid()));
        let handle = create_event(&name, &sid)?;
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `handle` is a live event handle owned by this test; the out
        // pointers are valid. On success `sd` is allocated with the local
        // allocator.
        let code = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                &mut sacl,
                &mut sd,
            )
        };
        assert_eq!(code, 0, "GetSecurityInfo failed: {}", io::Error::from_raw_os_error(code as i32));
        let actual = descriptor_to_sddl(sd)?;
        // SAFETY: `sd` was allocated by `GetSecurityInfo` with the local allocator.
        unsafe { LocalFree(sd) };
        assert!(actual.starts_with("D:P"), "the event DACL must be protected: {actual}");
        // The descriptor is applied to a kernel event object, so GENERIC_ALL
        // reads back as EVENT_ALL_ACCESS (0x1f0003); accept either spelling.
        let has_full = |trustee: &str| {
            actual.contains(&format!("(A;;GA;;;{trustee})"))
                || actual.contains(&format!("(A;;0x1f0003;;;{trustee})"))
                || actual.contains(&format!("(A;;0x001f0003;;;{trustee})"))
        };
        assert!(has_full("SY"), "SYSTEM has full access: {actual}");
        assert!(has_full("BA"), "Administrators have full access: {actual}");
        // Windows abbreviates well-known trustees in SDDL: a local account
        // with RID 500 (the built-in Administrator, e.g. the CI runner) reads
        // back as `LA` instead of its full SID string.
        let account_mask = ["(A;;0x100002;;;", "(A;;0x00100002;;;"];
        let account_ace = account_mask.iter().any(|prefix| {
            actual.contains(&format!("{prefix}{sid})"))
                || (sid.ends_with("-500") && actual.contains(&format!("{prefix}LA)")))
        });
        assert!(account_ace, "the account {sid} has exactly EVENT_MODIFY_STATE | SYNCHRONIZE: {actual}");
        assert_eq!(actual.matches("(A;;").count(), 3, "exactly three allow ACEs: {actual}");
        assert!(actual.to_ascii_uppercase().contains("ML;;NW;;;ME"), "medium mandatory label: {actual}");
        // A second event with the same name must fail: names are unique.
        let again = create_event(&name, &sid);
        assert!(
            matches!(&again, Err(e) if e.kind() == io::ErrorKind::AlreadyExists),
            "creating an existing event name must fail with AlreadyExists: {again:?}"
        );
        assert!(super::event_alive(&name)?, "the event must exist while its handle is held");
        assert!(try_signal_event(&name)?, "the account may signal its stop event without elevation");
        drop(handle);
        Ok(())
    }

    /// The same-name rule: `CreateEventW` reports `ERROR_ALREADY_EXISTS` and
    /// the daemon refuses to start instead of sharing an event.
    #[test]
    fn existing_stop_event_name_fails() -> io::Result<()> {
        let sid = current_user_sid()?;
        let name = event_name(std::process::id(), 0x7007_1000 + u64::from(unique_pid()));
        let first = create_event(&name, &sid)?;
        let second = create_event(&name, &sid);
        assert!(matches!(second, Err(ref e) if e.kind() == io::ErrorKind::AlreadyExists), "{second:?}");
        assert!(try_signal_event(&name)?);
        drop(first);
        Ok(())
    }

    /// A stop already signaled before `on_stop` registration is not lost:
    /// registering the callback afterwards runs it at once.
    #[test]
    fn stop_before_registration_is_not_lost() -> io::Result<()> {
        let sid = current_user_sid()?;
        let pid = unique_pid();
        let name = event_name(std::process::id(), 0x7007_2000 + u64::from(pid));
        let stop = StopEvent::create(std::process::id(), 0x7007_2000 + u64::from(pid), &sid)?;
        assert!(try_signal_event(&name)?, "the stop event must exist after creation");
        assert!(
            wait_until(|| stop.is_triggered(), Duration::from_secs(10)),
            "the waiter thread must observe the signal"
        );
        let called = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&called);
        stop.on_stop(Box::new(move || flag.store(true, Ordering::SeqCst)));
        assert!(called.load(Ordering::SeqCst), "a stop before on_stop registration must not be lost");
        assert!(wait_event_gone(&name, Duration::from_millis(0)).is_ok());
        Ok(())
    }

    /// A stop signaled after registration calls the registered callback.
    #[test]
    fn stop_after_registration_calls_callback() -> io::Result<()> {
        let sid = current_user_sid()?;
        let pid = unique_pid();
        let name = event_name(std::process::id(), 0x7007_3000 + u64::from(pid));
        let stop = StopEvent::create(std::process::id(), 0x7007_3000 + u64::from(pid), &sid)?;
        let called = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&called);
        stop.on_stop(Box::new(move || flag.store(true, Ordering::SeqCst)));
        assert!(!called.load(Ordering::SeqCst));
        assert!(try_signal_event(&name)?);
        assert!(
            wait_until(|| called.load(Ordering::SeqCst), Duration::from_secs(10)),
            "the registered callback must run when the event is signaled"
        );
        assert!(stop.is_triggered());
        Ok(())
    }

    /// spec §12.3 "Task mode": the Job Object check accepts an absent job or
    /// `BREAKAWAY_OK` (0x800) / `SILENT_BREAKAWAY_OK` (0x1000), and refuses
    /// any other limit flags (0x2000, 0x0). The current process's own job is
    /// queried without failing.
    #[test]
    fn job_breakaway_flags() -> io::Result<()> {
        assert!(job_allows_breakaway(false, 0));
        assert!(job_allows_breakaway(false, 0x2000));
        assert!(job_allows_breakaway(true, 0x800));
        assert!(job_allows_breakaway(true, 0x1000));
        assert!(job_allows_breakaway(true, 0x1800));
        assert!(!job_allows_breakaway(true, 0x2000));
        assert!(!job_allows_breakaway(true, 0x0));
        assert!(!job_allows_breakaway(true, 0x400));
        let flags = current_job_flags();
        assert!(flags.is_ok(), "the current process job flags must be queryable: {flags:?}");
        Ok(())
    }
}
