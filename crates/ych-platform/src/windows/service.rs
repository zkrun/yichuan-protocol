//! W-06: Windows service runtime: SCM protocol, state machine and the stop
//! callback bridge (spec §12.3 "Accounts", ADR-0015, ADR-0017 item 1).
//!
//! Plain std only (no Tokio): the server registers a callback with
//! [`ServiceCtl::on_stop`] that sends on its own watch channel. The SCM
//! control handler runs on the SCM's control thread and only calls that
//! non-blocking callback.
//!
//! State only moves forward:
//! - normal stop: `START_PENDING -> RUNNING -> STOP_PENDING -> STOPPED`;
//! - STOP/SHUTDOWN before ready: `START_PENDING -> STOP_PENDING -> STOPPED`
//!   (`set_ready` after `STOP_PENDING` does nothing, never `RUNNING`);
//! - body failure or exit before ready: `START_PENDING -> STOPPED` (non-zero
//!   service-specific exit code, never `RUNNING`).

use std::ffi::c_void;
use std::io;
use std::mem::ManuallyDrop;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Context;
use windows_sys::Win32::Foundation::{ERROR_SERVICE_SPECIFIC_ERROR, HANDLE, NO_ERROR};
use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetStdHandle};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW,
};

const ACCEPT_STOP: u32 = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
const WAIT_HINT_MS: u32 = 30_000;

type StatusReporter = Arc<dyn Fn(&SERVICE_STATUS) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    StartPending,
    Running,
    StopPending,
    Stopped,
}

/// A phase change and its report are one step: the lock on `Inner::state` is
/// held across `SetServiceStatus`, so the SCM never sees an outdated state after
/// a newer one. `SetServiceStatus` does not wait for the control handler. The
/// stop callback runs after the lock is released.
struct State {
    phase: Phase,
    ever_ready: bool,
    stop_requested: bool,
    on_stop: Option<Box<dyn Fn() + Send>>,
}

struct Inner {
    reporter: StatusReporter,
    state: Mutex<State>,
}

/// Shared handle to one running service: register the stop callback, report
/// readiness or a stop. Clones share the same state and status handle. All
/// methods take `&self`.
#[derive(Clone)]
pub struct ServiceCtl {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ServiceCtl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.lock();
        f.debug_struct("ServiceCtl").field("phase", &state.phase).field("ever_ready", &state.ever_ready).finish()
    }
}

fn status(state: u32, controls: u32, win32_exit: u32, specific: u32, wait_hint: u32) -> SERVICE_STATUS {
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: win32_exit,
        dwServiceSpecificExitCode: specific,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    }
}

impl ServiceCtl {
    fn with_reporter(reporter: StatusReporter) -> Self {
        let state = State { phase: Phase::StartPending, ever_ready: false, stop_requested: false, on_stop: None };
        ServiceCtl { inner: Arc::new(Inner { reporter, state: Mutex::new(state) }) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn report(&self, value: SERVICE_STATUS) {
        (self.inner.reporter)(&value);
    }

    fn report_start_pending(&self) {
        let state = self.lock();
        if state.phase != Phase::StartPending {
            return;
        }
        self.report(status(SERVICE_START_PENDING, ACCEPT_STOP, NO_ERROR, 0, WAIT_HINT_MS));
    }

    /// Register the stop callback (the SCM control thread calls it on `STOP`
    /// or `SHUTDOWN`). The callback must only do a non-blocking send. If a
    /// stop already arrived before registration, the callback runs at once so
    /// a stop at the ready boundary is never lost.
    pub fn on_stop(&self, cb: Box<dyn Fn() + Send>) {
        let mut state = self.lock();
        if state.stop_requested {
            drop(state);
            cb();
            return;
        }
        if state.phase == Phase::Stopped {
            return;
        }
        state.on_stop = Some(cb);
    }

    /// Report `SERVICE_RUNNING`. Only from `START_PENDING`: after
    /// `STOP_PENDING` (or `STOPPED`) this does nothing and never reports
    /// `RUNNING`.
    pub fn set_ready(&self) {
        let mut state = self.lock();
        if state.phase != Phase::StartPending {
            return;
        }
        state.phase = Phase::Running;
        state.ever_ready = true;
        self.report(status(SERVICE_RUNNING, ACCEPT_STOP, NO_ERROR, 0, 0));
    }

    /// Report `SERVICE_STOPPED` with `ERROR_SERVICE_SPECIFIC_ERROR` and the
    /// service-specific exit code `code`. Does nothing once stopped.
    pub fn set_stopped(&self, code: u32) {
        let mut state = self.lock();
        if state.phase == Phase::Stopped {
            return;
        }
        state.phase = Phase::Stopped;
        self.report(status(SERVICE_STOPPED, 0, ERROR_SERVICE_SPECIFIC_ERROR, code, 0));
    }

    /// The body returned. A body that became ready and returned `Ok` stopped
    /// normally (no error); anything else (failure, or exit before ready)
    /// reports a non-zero service-specific exit code.
    fn finish(&self, body_ok: bool) {
        let mut state = self.lock();
        if state.phase == Phase::Stopped {
            return;
        }
        let ok_stop = body_ok && state.ever_ready;
        state.phase = Phase::Stopped;
        if ok_stop {
            self.report(status(SERVICE_STOPPED, 0, NO_ERROR, 0, 0));
        } else {
            self.report(status(SERVICE_STOPPED, 0, ERROR_SERVICE_SPECIFIC_ERROR, 1, 0));
        }
    }

    /// Dispatch one SCM control code (the logic behind the real handler).
    fn handle_control(&self, control: u32) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                let cb = {
                    let mut state = self.lock();
                    if state.phase == Phase::Stopped {
                        None
                    } else {
                        if state.phase != Phase::StopPending {
                            state.phase = Phase::StopPending;
                            state.stop_requested = true;
                            self.report(status(SERVICE_STOP_PENDING, ACCEPT_STOP, NO_ERROR, 0, WAIT_HINT_MS));
                        }
                        state.on_stop.take()
                    }
                };
                if let Some(cb) = cb {
                    cb();
                }
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => {
                let state = self.lock();
                let value = match state.phase {
                    Phase::StartPending => status(SERVICE_START_PENDING, ACCEPT_STOP, NO_ERROR, 0, WAIT_HINT_MS),
                    Phase::Running => status(SERVICE_RUNNING, ACCEPT_STOP, NO_ERROR, 0, 0),
                    Phase::StopPending => status(SERVICE_STOP_PENDING, ACCEPT_STOP, NO_ERROR, 0, WAIT_HINT_MS),
                    // STOPPED is the last report; it already carried the exit code.
                    Phase::Stopped => return NO_ERROR,
                };
                self.report(value);
                NO_ERROR
            }
            _ => NO_ERROR,
        }
    }
}

/// The real SCM control handler. `context` is the leaked `Arc<Inner>` stored
/// with `RegisterServiceCtrlHandlerExW`; it stays valid for the process life.
#[allow(unsafe_code)]
unsafe extern "system" fn service_control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    context: *mut c_void,
) -> u32 {
    if context.is_null() {
        return NO_ERROR;
    }
    // SAFETY: `context` was produced by `Arc::into_raw` on an `Arc<Inner>` that
    // is kept alive for the process lifetime. `ManuallyDrop` does not release
    // that reference; the clone is released when this call returns.
    let borrowed = unsafe { ManuallyDrop::new(Arc::from_raw(context.cast::<Inner>())) };
    let ctl = ServiceCtl { inner: Arc::clone(&borrowed) };
    ctl.handle_control(control)
}

type ServiceBody = Box<dyn FnOnce(ServiceCtl) -> anyhow::Result<()> + Send>;
static SERVICE_BODY: Mutex<Option<ServiceBody>> = Mutex::new(None);
static SERVICE_NAME: Mutex<Option<Vec<u16>>> = Mutex::new(None);

#[allow(unsafe_code)]
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = SERVICE_NAME
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_else(|| "ych".encode_utf16().chain(std::iter::once(0)).collect());

    let slot = Arc::new(AtomicUsize::new(0));
    let ctl = ServiceCtl::with_reporter({
        let slot = Arc::clone(&slot);
        Arc::new(move |value: &SERVICE_STATUS| {
            let handle = slot.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
            if handle.is_null() {
                return;
            }
            // SAFETY: `handle` is the live status handle returned by
            // `RegisterServiceCtrlHandlerExW` for this service.
            unsafe {
                SetServiceStatus(handle, value);
            }
        })
    });
    let context = Arc::into_raw(Arc::clone(&ctl.inner)) as *mut c_void;
    // SAFETY: `name` is a NUL-terminated UTF-16 service name alive across the
    // call; `context` is a leaked `Arc<Inner>` pointer the handler borrows.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_control_handler), context) };
    if handle.is_null() {
        // SAFETY: reclaim the reference created by `Arc::into_raw` above.
        unsafe { drop(Arc::from_raw(context.cast::<Inner>())) };
        return;
    }
    slot.store(handle as usize, Ordering::SeqCst);
    ctl.report_start_pending();

    let body = SERVICE_BODY.lock().unwrap_or_else(|e| e.into_inner()).take();
    let result = match body {
        Some(body) => match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(ctl.clone()))) {
            Ok(result) => result,
            Err(_) => Err(anyhow::anyhow!("service body panicked")),
        },
        None => Err(anyhow::anyhow!("no service body registered")),
    };
    if let Err(e) = &result {
        eprintln!("ychd: service failed: {e:#}");
    }
    ctl.finish(result.is_ok());
}

/// Run `body` as the service `name` (SERVICE_WIN32_OWN_PROCESS) by handing
/// control to the SCM dispatcher. `body` runs on the ServiceMain thread after
/// `SERVICE_START_PENDING` has been reported; it calls [`ServiceCtl::set_ready`]
/// once the config is loaded and every listener is bound.
#[allow(unsafe_code)]
pub fn run_service(name: &str, body: Box<dyn FnOnce(ServiceCtl) -> anyhow::Result<()> + Send>) -> anyhow::Result<()> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    *SERVICE_NAME.lock().unwrap_or_else(|e| e.into_inner()) = Some(wide.clone());
    *SERVICE_BODY.lock().unwrap_or_else(|e| e.into_inner()) = Some(body);
    let mut name_buf = wide;
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name_buf.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: ptr::null_mut(), lpServiceProc: None },
    ];
    // SAFETY: `table` is a NUL-terminated array of entries alive across the
    // call; `name_buf` stays alive until the dispatcher returns.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        return Err(anyhow::anyhow!("StartServiceCtrlDispatcherW failed: {err}"));
    }
    Ok(())
}

/// Debug-only test hook (W-06): when `YCH_TEST_STOP_AT_READY=1`, send a STOP
/// through the service's own control path right at the `on_ready` boundary.
/// Called from the service body before `set_ready()`.
#[cfg(debug_assertions)]
pub fn test_stop_at_ready(ctl: &ServiceCtl) {
    if std::env::var_os("YCH_TEST_STOP_AT_READY").is_some_and(|v| v == "1") {
        ctl.handle_control(SERVICE_CONTROL_STOP);
    }
}

/// Redirect this process's standard error to `<state_dir>\ychd.log` (append),
/// rotating the log to `ychd.log.1` first when it is over 10 MiB. The file is
/// created inside the already prepared private state root and inherits its
/// DACL.
#[allow(unsafe_code)]
pub fn redirect_stderr_to_log(state_dir: &Path) -> anyhow::Result<()> {
    const LIMIT: u64 = 10 * 1024 * 1024;
    let log = state_dir.join("ychd.log");
    if let Ok(meta) = std::fs::metadata(&log)
        && meta.len() > LIMIT
    {
        let old = state_dir.join("ychd.log.1");
        match std::fs::remove_file(&old) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("remove {}", old.display())),
        }
        std::fs::rename(&log, &old).with_context(|| format!("rotate {}", log.display()))?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .with_context(|| format!("open {}", log.display()))?;
    let raw = file.as_raw_handle();
    // SAFETY: `raw` is a valid open file handle and `SetStdHandle` only stores
    // it in this process's standard-handle table.
    let ok = unsafe { SetStdHandle(STD_ERROR_HANDLE, raw as HANDLE) };
    if ok == 0 {
        return Err(io::Error::last_os_error()).context("SetStdHandle(STD_ERROR_HANDLE)");
    }
    // The handle stays open for the process lifetime (the service process
    // exits when the dispatcher returns).
    std::mem::forget(file);
    Ok(())
}

/// Test-only helpers for the W-06 conformance tests and unit tests: fake SCM
/// dispatcher, service install/query APIs, a second-account process launcher,
/// CI password reset and console helpers. Debug builds only; not
/// part of the public API.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod test_support {
    use std::ffi::c_void;
    use std::io::{self, Read};
    use std::mem::size_of;
    use std::os::windows::io::FromRawHandle;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_SERVICE_SPECIFIC_ERROR, GENERIC_READ, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        SetHandleInformation, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::NetworkManagement::NetManagement::{NetUserSetInfo, USER_INFO_1003};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Console::{CTRL_C_EVENT, GenerateConsoleCtrlEvent, SetConsoleCtrlHandler};
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
        OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO,
        SERVICE_ALL_ACCESS, SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_NO_CHANGE, SERVICE_QUERY_STATUS, SERVICE_START,
        SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CreateProcessWithLogonW, GetExitCodeProcess, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
        STARTUPINFOW, WaitForSingleObject,
    };

    use super::{
        Inner, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP_PENDING, SERVICE_STOPPED, ServiceCtl,
        service_control_handler,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Fake SCM dispatcher: records every status reported by `ServiceCtl` and
    /// delivers control codes to the real control handler.
    pub struct FakeScm {
        ctl: ServiceCtl,
        events: Arc<Mutex<Vec<SERVICE_STATUS>>>,
        ctx: *mut c_void,
    }

    impl Default for FakeScm {
        fn default() -> Self {
            Self::new()
        }
    }

    impl std::fmt::Debug for FakeScm {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("FakeScm").field("ctl", &self.ctl).finish_non_exhaustive()
        }
    }

    impl FakeScm {
        pub fn new() -> Self {
            let events = Arc::new(Mutex::new(Vec::new()));
            let ctl = ServiceCtl::with_reporter({
                let events = Arc::clone(&events);
                Arc::new(move |value: &SERVICE_STATUS| {
                    events.lock().unwrap_or_else(|e| e.into_inner()).push(*value);
                })
            });
            let ctx = Arc::into_raw(Arc::clone(&ctl.inner)) as *mut c_void;
            Self { ctl, events, ctx }
        }

        pub fn start_pending(&self) {
            self.ctl.report_start_pending();
        }

        pub fn set_ready(&self) {
            self.ctl.set_ready();
        }

        pub fn set_stopped(&self, code: u32) {
            self.ctl.set_stopped(code);
        }

        pub fn on_stop(&self, cb: Box<dyn Fn() + Send>) {
            self.ctl.on_stop(cb);
        }

        pub fn finish(&self, body_ok: bool) {
            self.ctl.finish(body_ok);
        }

        /// Deliver `control` through the real control handler with the fake
        /// SCM's context.
        #[allow(unsafe_code)]
        pub fn send_control(&self, control: u32) -> u32 {
            // SAFETY: `ctx` is a leaked `Arc<Inner>` pointer that lives until
            // `Drop`; the handler only borrows it for the call.
            unsafe { service_control_handler(control, 0, ptr::null_mut(), self.ctx) }
        }

        pub fn states(&self) -> Vec<u32> {
            self.statuses().iter().map(|s| s.dwCurrentState).collect()
        }

        pub fn statuses(&self) -> Vec<SERVICE_STATUS> {
            self.events.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }
    }

    impl Drop for FakeScm {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: `ctx` was produced by `Arc::into_raw(Arc::clone)` above
            // and is reclaimed exactly once here.
            unsafe { drop(Arc::from_raw(self.ctx.cast::<Inner>())) };
        }
    }

    /// Platform state-machine check: every `SetServiceStatus` call is recorded
    /// and the sequences only move forward.
    pub fn scm_state_check() -> io::Result<()> {
        let accept = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;

        // Normal start and stop.
        let f = FakeScm::new();
        f.start_pending();
        f.set_ready();
        assert_eq!(f.send_control(SERVICE_CONTROL_STOP), 0);
        f.finish(true);
        assert_eq!(
            f.states(),
            vec![SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOPPED],
            "normal start/stop sequence"
        );
        let events = f.statuses();
        assert_eq!(events[0].dwControlsAccepted, accept);
        assert_eq!(events[0].dwWaitHint, 30_000, "START_PENDING wait hint");
        assert_eq!(events[1].dwControlsAccepted, accept, "RUNNING accepts STOP and SHUTDOWN");
        assert_eq!(events[2].dwWaitHint, 30_000, "STOP_PENDING wait hint");
        assert_eq!(events[3].dwWin32ExitCode, 0, "normal stop has no error");
        assert_eq!(events[3].dwServiceSpecificExitCode, 0);

        // STOP before ready: no RUNNING; set_ready after STOP_PENDING is a no-op.
        let f = FakeScm::new();
        f.start_pending();
        assert_eq!(f.send_control(SERVICE_CONTROL_STOP), 0);
        f.set_ready();
        f.set_ready();
        f.finish(true);
        assert_eq!(
            f.states(),
            vec![SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED],
            "stop before ready never reports RUNNING"
        );
        let events = f.statuses();
        assert_eq!(events[2].dwWin32ExitCode, ERROR_SERVICE_SPECIFIC_ERROR);
        assert_ne!(events[2].dwServiceSpecificExitCode, 0, "never-ready stop exit code is non-zero");

        // SHUTDOWN behaves like STOP.
        let f = FakeScm::new();
        f.start_pending();
        f.send_control(SERVICE_CONTROL_SHUTDOWN);
        f.finish(true);
        assert_eq!(f.states(), vec![SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED]);

        // Body failure before ready: START_PENDING -> STOPPED, non-zero code.
        let f = FakeScm::new();
        f.start_pending();
        f.finish(false);
        assert_eq!(
            f.states(),
            vec![SERVICE_START_PENDING, SERVICE_STOPPED],
            "failure before ready never reports RUNNING"
        );
        let events = f.statuses();
        assert_eq!(events[1].dwWin32ExitCode, ERROR_SERVICE_SPECIFIC_ERROR);
        assert_ne!(events[1].dwServiceSpecificExitCode, 0);

        // set_stopped(code) reports the code once; extra calls are ignored.
        let f = FakeScm::new();
        f.start_pending();
        f.set_stopped(3);
        f.set_stopped(4);
        f.finish(false);
        assert_eq!(f.states(), vec![SERVICE_START_PENDING, SERVICE_STOPPED]);
        let events = f.statuses();
        assert_eq!(events[1].dwWin32ExitCode, ERROR_SERVICE_SPECIFIC_ERROR);
        assert_eq!(events[1].dwServiceSpecificExitCode, 3);

        // INTERROGATE reports the current state without moving it; after
        // STOPPED set_ready does nothing.
        let f = FakeScm::new();
        f.start_pending();
        f.set_ready();
        assert_eq!(f.send_control(SERVICE_CONTROL_INTERROGATE), 0);
        assert_eq!(f.states(), vec![SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_RUNNING]);
        f.finish(true);
        f.set_ready();
        assert_eq!(
            f.states(),
            vec![SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_RUNNING, SERVICE_STOPPED],
            "set_ready after STOPPED must not report RUNNING"
        );
        Ok(())
    }

    /// Platform stop-at-boundary check: STOP is delivered through the real
    /// control handler (fake SCM dispatcher) before registration / readiness.
    pub fn stop_at_boundary_check() -> io::Result<()> {
        // STOP arrives before `on_stop`: the callback must run when registered.
        let f = FakeScm::new();
        f.start_pending();
        assert_eq!(f.send_control(SERVICE_CONTROL_STOP), 0);
        let called = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&called);
        f.on_stop(Box::new(move || flag.store(true, Ordering::SeqCst)));
        assert!(called.load(Ordering::SeqCst), "STOP before on_stop registration must not be lost");
        f.set_ready();
        f.finish(true);
        assert_eq!(f.states(), vec![SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED]);

        // STOP arrives after `on_stop` registration and before ready: the
        // handler invokes the callback; set_ready afterwards reports nothing.
        let f = FakeScm::new();
        f.start_pending();
        let called = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&called);
        f.on_stop(Box::new(move || flag.store(true, Ordering::SeqCst)));
        assert!(!called.load(Ordering::SeqCst));
        f.send_control(SERVICE_CONTROL_STOP);
        assert!(called.load(Ordering::SeqCst), "the control handler must call the registered on_stop callback");
        f.set_ready();
        assert_eq!(
            f.states(),
            vec![SERVICE_START_PENDING, SERVICE_STOP_PENDING],
            "set_ready after STOP_PENDING must not report RUNNING"
        );
        f.finish(true);
        assert_eq!(f.states(), vec![SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED]);
        Ok(())
    }

    /// Set `username`'s password through `NetUserSetInfo` level 1003 (CI only;
    /// never called from local runs). The password is not printed.
    #[allow(unsafe_code)]
    pub fn net_user_set_password(username: &str, password: &str) -> io::Result<()> {
        let user_w = wide(username);
        let mut password_w = wide(password);
        let info = USER_INFO_1003 { usri1003_password: password_w.as_mut_ptr() };
        let mut parm_err = 0u32;
        // SAFETY: both strings are NUL-terminated UTF-16 and alive across the
        // call; `info` points at `password_w`; `parm_err` is a valid out pointer.
        let code = unsafe {
            NetUserSetInfo(
                ptr::null(),
                user_w.as_ptr(),
                1003,
                (&info as *const USER_INFO_1003).cast::<u8>(),
                &mut parm_err,
            )
        };
        for unit in password_w.iter_mut() {
            *unit = 0;
        }
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn open_scm(access: u32) -> io::Result<*mut c_void> {
        // SAFETY: null machine and database names select the local SCM.
        let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), access) };
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(scm)
    }

    #[allow(unsafe_code)]
    fn with_service<T>(name: &str, access: u32, run: impl FnOnce(*mut c_void) -> io::Result<T>) -> io::Result<T> {
        let name_w = wide(name);
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let result = (|| -> io::Result<T> {
            // SAFETY: `scm` is an open SCM handle and `name_w` is a
            // NUL-terminated UTF-16 service name alive across the call.
            let service = unsafe { OpenServiceW(scm, name_w.as_ptr(), access) };
            if service.is_null() {
                return Err(io::Error::last_os_error());
            }
            let out = run(service);
            // SAFETY: `service` was returned by OpenServiceW and has no other owner.
            unsafe { CloseServiceHandle(service) };
            out
        })();
        // SAFETY: `scm` was returned by OpenSCManagerW and has no other owner.
        unsafe { CloseServiceHandle(scm) };
        result
    }

    /// Install a demand-start test service under `account` with `password`
    /// (`CreateServiceW`; the password never goes through a command line).
    #[allow(unsafe_code)]
    pub fn create_service(
        name: &str,
        display: &str,
        binary_path: &str,
        account: &str,
        password: &str,
    ) -> io::Result<()> {
        let name_w = wide(name);
        let display_w = wide(display);
        let binary_w = wide(binary_path);
        let account_w = wide(account);
        let mut password_w = wide(password);
        let scm = open_scm(SC_MANAGER_CREATE_SERVICE)?;
        let result = (|| -> io::Result<()> {
            // SAFETY: `scm` is an open SCM handle; every string is
            // NUL-terminated UTF-16 and alive across the call.
            let service = unsafe {
                CreateServiceW(
                    scm,
                    name_w.as_ptr(),
                    display_w.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_DEMAND_START,
                    SERVICE_ERROR_NORMAL,
                    binary_w.as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    account_w.as_ptr(),
                    password_w.as_ptr(),
                )
            };
            if service.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `service` was returned by CreateServiceW and has no other owner.
            unsafe { CloseServiceHandle(service) };
            Ok(())
        })();
        for unit in password_w.iter_mut() {
            *unit = 0;
        }
        // SAFETY: `scm` was returned by OpenSCManagerW and has no other owner.
        unsafe { CloseServiceHandle(scm) };
        result
    }

    /// Update only the service account credentials (`ChangeServiceConfigW`
    /// with everything else `SERVICE_NO_CHANGE` or NULL).
    #[allow(unsafe_code)]
    pub fn change_service_credentials(name: &str, account: &str, password: &str) -> io::Result<()> {
        let account_w = wide(account);
        let mut password_w = wide(password);
        let result = with_service(name, SERVICE_CHANGE_CONFIG, |service| {
            // SAFETY: `service` has SERVICE_CHANGE_CONFIG; both strings are
            // NUL-terminated UTF-16 and alive across the call.
            let ok = unsafe {
                ChangeServiceConfigW(
                    service,
                    SERVICE_NO_CHANGE,
                    SERVICE_NO_CHANGE,
                    SERVICE_NO_CHANGE,
                    ptr::null(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    account_w.as_ptr(),
                    password_w.as_ptr(),
                    ptr::null(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
        for unit in password_w.iter_mut() {
            *unit = 0;
        }
        result
    }

    #[allow(unsafe_code)]
    pub fn change_service_binary_path(name: &str, binary_path: &str) -> io::Result<()> {
        let binary_w = wide(binary_path);
        with_service(name, SERVICE_CHANGE_CONFIG, |service| {
            // SAFETY: `service` has SERVICE_CHANGE_CONFIG and `binary_w` is a
            // NUL-terminated UTF-16 string alive across the call.
            let ok = unsafe {
                ChangeServiceConfigW(
                    service,
                    SERVICE_NO_CHANGE,
                    SERVICE_NO_CHANGE,
                    SERVICE_NO_CHANGE,
                    binary_w.as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })
    }

    #[allow(unsafe_code)]
    pub fn start_service(name: &str) -> io::Result<()> {
        with_service(name, SERVICE_START, |service| {
            // SAFETY: `service` has SERVICE_START; no arguments are passed.
            let ok = unsafe { StartServiceW(service, 0, ptr::null()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })
    }

    #[allow(unsafe_code)]
    pub fn stop_service(name: &str) -> io::Result<()> {
        with_service(name, SERVICE_STOP, |service| {
            let mut status = SERVICE_STATUS::default();
            // SAFETY: `service` has SERVICE_STOP and `status` is a valid out pointer.
            let ok = unsafe { ControlService(service, SERVICE_CONTROL_STOP, &mut status) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })
    }

    const DELETE_ACCESS: u32 = 0x0001_0000;

    #[allow(unsafe_code)]
    pub fn delete_service(name: &str) -> io::Result<()> {
        with_service(name, DELETE_ACCESS, |service| {
            // SAFETY: `service` has DELETE access.
            let ok = unsafe { DeleteService(service) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ScmStatus {
        pub state: u32,
        pub win32_exit_code: u32,
        pub service_exit_code: u32,
        pub process_id: u32,
    }

    #[allow(unsafe_code)]
    pub fn service_status(name: &str) -> io::Result<ScmStatus> {
        with_service(name, SERVICE_QUERY_STATUS, |service| {
            let mut info = SERVICE_STATUS_PROCESS::default();
            let mut needed = 0u32;
            // SAFETY: `service` has SERVICE_QUERY_STATUS; `info` is a valid
            // buffer of the given size and `needed` a valid out pointer.
            let ok = unsafe {
                QueryServiceStatusEx(
                    service,
                    SC_STATUS_PROCESS_INFO,
                    (&mut info as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                    size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut needed,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(ScmStatus {
                state: info.dwCurrentState,
                win32_exit_code: info.dwWin32ExitCode,
                service_exit_code: info.dwServiceSpecificExitCode,
                process_id: info.dwProcessId,
            })
        })
    }

    pub fn service_exists(name: &str) -> bool {
        service_status(name).is_ok()
    }

    /// Run `command_line` as `username` (`CreateProcessWithLogonW`, no
    /// window) and return its exit code and combined output.
    #[allow(unsafe_code)]
    pub fn run_process_as_user(username: &str, password: &str, command_line: &str) -> io::Result<(u32, String)> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 1,
        };
        let mut read_h: HANDLE = ptr::null_mut();
        let mut write_h: HANDLE = ptr::null_mut();
        // SAFETY: valid out pointers and a live SECURITY_ATTRIBUTES.
        if unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `read_h` is a live pipe handle just created.
        unsafe { SetHandleInformation(read_h, HANDLE_FLAG_INHERIT, 0) };
        let nul_w = wide("NUL");
        let inherit_sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 1,
        };
        // SAFETY: `nul_w` is NUL-terminated; `inherit_sa` makes the NUL handle
        // inheritable for the child.
        let nul_h = unsafe {
            CreateFileW(
                nul_w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &inherit_sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if nul_h == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            // SAFETY: both handles were created above.
            unsafe {
                CloseHandle(read_h);
                CloseHandle(write_h);
            }
            return Err(err);
        }
        let mut si = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, ..Default::default() };
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = nul_h;
        si.hStdOutput = write_h;
        si.hStdError = write_h;
        let mut pi = PROCESS_INFORMATION::default();
        let user_w = wide(username);
        let mut password_w = wide(password);
        let mut cmd_w = wide(command_line);
        // SAFETY: all pointers are valid for the call and `cmd_w` is writable.
        let ok = unsafe {
            CreateProcessWithLogonW(
                user_w.as_ptr(),
                ptr::null(),
                password_w.as_ptr(),
                0,
                ptr::null(),
                cmd_w.as_mut_ptr(),
                CREATE_NO_WINDOW,
                ptr::null(),
                ptr::null(),
                &si,
                &mut pi,
            )
        };
        let create_err = if ok == 0 { Some(io::Error::last_os_error()) } else { None };
        // SAFETY: parent copies closed once; the child has its own copies.
        unsafe {
            CloseHandle(write_h);
            CloseHandle(nul_h);
        }
        for unit in password_w.iter_mut() {
            *unit = 0;
        }
        if let Some(err) = create_err {
            // SAFETY: `read_h` is a live handle.
            unsafe { CloseHandle(read_h) };
            return Err(err);
        }
        // SAFETY: process and thread handles are live handles from CreateProcessWithLogonW.
        let wait = unsafe { WaitForSingleObject(pi.hProcess, 15_000) };
        let mut code = 0u32;
        // SAFETY: `pi.hProcess` is live and `code` is a valid out pointer.
        unsafe {
            GetExitCodeProcess(pi.hProcess, &mut code);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        // SAFETY: `read_h` is a live, non-inherited pipe handle owned by us.
        let mut file = unsafe { std::fs::File::from_raw_handle(read_h) };
        let mut buf = Vec::new();
        let _ = file.read_to_end(&mut buf);
        drop(file);
        if wait != WAIT_OBJECT_0 {
            return Err(io::Error::other(format!("child did not exit (wait {wait})")));
        }
        Ok((code, String::from_utf8_lossy(&buf).into_owned()))
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn ignore_ctrl_c(_ctrl: u32) -> i32 {
        1
    }

    /// Make this (helper) process ignore Ctrl-C through a handler so it stays
    /// alive when the console event reaches its console; the ignored state is
    /// not inherited by the daemon child.
    #[allow(unsafe_code)]
    pub fn helper_ignore_ctrl_c() -> io::Result<()> {
        // Clear an inherited "ignore Ctrl+C" attribute first, so the daemon
        // child spawned by the helper does not inherit it (a shell may start
        // non-interactive children with Ctrl+C ignored).
        // SAFETY: a NULL handler with Add = FALSE clears the ignore state.
        let cleared = unsafe { SetConsoleCtrlHandler(None, 0) };
        if cleared == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: installs a valid handler routine for this process only.
        let ok = unsafe { SetConsoleCtrlHandler(Some(ignore_ctrl_c), 1) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Send `CTRL_C_EVENT` to every process attached to this process's console.
    #[allow(unsafe_code)]
    pub fn generate_ctrl_c() -> io::Result<()> {
        // SAFETY: CTRL_C_EVENT with group 0 targets this process's console.
        let ok = unsafe { GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(all(test, windows, debug_assertions))]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    use super::{
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STOP_PENDING, SERVICE_STOPPED, ServiceCtl, test_support,
    };

    /// The reported states when `second` runs on another thread while the
    /// first report made by `first` is still inside `SetServiceStatus`.
    fn overlapped(setup: fn(&ServiceCtl), first: fn(&ServiceCtl), second: fn(&ServiceCtl)) -> io::Result<Vec<u32>> {
        type Gate = Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>;
        let events = Arc::new(Mutex::new(Vec::new()));
        let gate: Arc<Mutex<Gate>> = Arc::new(Mutex::new(None));
        let ctl = ServiceCtl::with_reporter({
            let (events, gate) = (Arc::clone(&events), Arc::clone(&gate));
            Arc::new(move |value: &SERVICE_STATUS| {
                let held = gate.lock().unwrap_or_else(|e| e.into_inner()).take();
                if let Some((entered, release)) = held {
                    let _ = entered.send(());
                    let _ = release.recv_timeout(Duration::from_secs(10));
                }
                events.lock().unwrap_or_else(|e| e.into_inner()).push(value.dwCurrentState);
            })
        });
        setup(&ctl);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *gate.lock().unwrap_or_else(|e| e.into_inner()) = Some((entered_tx, release_rx));
        std::thread::scope(|scope| -> io::Result<()> {
            scope.spawn(|| first(&ctl));
            entered_rx.recv_timeout(Duration::from_secs(10)).map_err(io::Error::other)?;
            let (done_tx, done_rx) = mpsc::channel();
            let ctl = &ctl;
            scope.spawn(move || {
                second(ctl);
                let _ = done_tx.send(());
            });
            // Without ordering `second` reports now and overtakes `first`;
            // with ordering it waits for `first`, so this times out.
            let _ = done_rx.recv_timeout(Duration::from_millis(300));
            let _ = release_tx.send(());
            Ok(())
        })?;
        let states = events.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Ok(states)
    }

    /// spec §12.3 "Accounts": reports made from the control thread and the
    /// service thread reach the SCM in the order of the state changes.
    #[test]
    fn scm_reports_keep_order_across_threads() -> io::Result<()> {
        fn ready(ctl: &ServiceCtl) {
            ctl.report_start_pending();
            ctl.set_ready();
        }
        fn stop(ctl: &ServiceCtl) {
            ctl.handle_control(SERVICE_CONTROL_STOP);
        }
        fn interrogate(ctl: &ServiceCtl) {
            ctl.handle_control(SERVICE_CONTROL_INTERROGATE);
        }
        assert_eq!(
            overlapped(ServiceCtl::report_start_pending, ServiceCtl::set_ready, stop)?,
            [SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOP_PENDING],
            "STOP while RUNNING is being reported"
        );
        assert_eq!(
            overlapped(ready, stop, |ctl| ctl.finish(true))?,
            [SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOPPED],
            "body returns while STOP_PENDING is being reported"
        );
        assert_eq!(
            overlapped(ready, interrogate, stop)?,
            [SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_RUNNING, SERVICE_STOP_PENDING],
            "STOP while INTERROGATE is being answered"
        );
        assert_eq!(
            overlapped(ready, |ctl| ctl.finish(true), interrogate)?,
            [SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOPPED],
            "nothing is reported after STOPPED"
        );
        Ok(())
    }

    /// spec §12.3 "Accounts" (service lifecycle): the SCM state machine only
    /// moves forward; a fake SCM dispatcher records the full state sequence of
    /// every `SetServiceStatus` call.
    #[test]
    fn scm_state_only_moves_forward() -> std::io::Result<()> {
        test_support::scm_state_check()
    }

    /// spec §12.3 "Accounts": a STOP that arrives before `on_stop`
    /// registration and before readiness is not lost; the fake SCM dispatcher
    /// delivers the control code through the real control handler.
    #[test]
    fn stop_at_ready_boundary_not_lost_platform() -> std::io::Result<()> {
        test_support::stop_at_boundary_check()
    }
}
