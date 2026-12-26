//! W-02: Windows per-job shim (`run`), spec §12.3, ADR-0017.
//!
//! Responsibilities: create the named Job Object, start the child suspended
//! inside it (`PROC_THREAD_ATTRIBUTE_JOB_LIST`), publish `pid.json` before
//! resuming, copy stdout/stderr through the redactor into the job log, enforce
//! `timeout_ms` with `TerminateJobObject(TERM_CODE)`, clean up remaining job
//! processes with `KILL_CODE`, and publish `exit.json` only after cleanup is
//! confirmed.

use std::io::{self, Read};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GENERIC_READ, GetLastError, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation, TRUE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::JobObjects::{IsProcessInJob, TerminateJobObject};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::core::BOOL;

use crate::joblog::{STDERR, STDOUT, Writer};
use crate::windows::{cmdline, job, proc};
use crate::{EXIT_FILE, ExitInfo, PID_FILE, PidInfo, ShimSpec, ShimStdin};

/// Fixed confirmation bound after a successful TERM delivery (and the wait for
/// the child after a failed start; spec §12.3).
const TERM_GRACE: Duration = Duration::from_secs(5);
/// Fixed confirmation bound after KILL delivery during cleanup.
const KILL_GRACE: Duration = Duration::from_secs(2);
/// How long after the main process exits the shim waits for the job to
/// drain before running cleanup (spec §12.3 "Exit records").
const CLEANUP_WAIT: Duration = Duration::from_millis(500);
const POLL: Duration = Duration::from_millis(20);
const POLL_MS: u32 = 20;
const DRAIN: Duration = Duration::from_millis(500);

#[cfg(debug_assertions)]
fn test_fail(key: &str) -> bool {
    std::env::var("YCH_TEST_SHIM_FAIL").is_ok_and(|value| value.split(',').any(|item| item.trim() == key))
}

#[cfg(not(debug_assertions))]
fn test_fail(_key: &str) -> bool {
    false
}

/// Whether this process is in any Job Object (`IsProcessInJob(me, NULL)`).
/// A failed query counts as "in a job" (fail closed).
#[allow(unsafe_code)]
fn current_in_job() -> bool {
    let mut in_job: BOOL = 0;
    // SAFETY: `GetCurrentProcess` returns this process's pseudo-handle; a
    // null job handle asks about the current job; `in_job` is a valid out
    // pointer.
    let ok = unsafe { IsProcessInJob(GetCurrentProcess(), ptr::null_mut(), &mut in_job) };
    ok == 0 || in_job != 0
}

/// Startup check (W-00 decision, card 5b): a shim that breakaway left in an
/// enclosing job (nested jobs) must start nothing. The debug-only test switch
/// (`YCH_TEST_SHIM_IN_JOB=1`) allows it because Cargo runs Windows tests in a
/// job without breakaway.
fn check_inherited_job(allow_in_job: bool) -> io::Result<()> {
    if current_in_job() && !allow_in_job { Err(io::Error::other("shim inside an inherited job")) } else { Ok(()) }
}

struct Spawned {
    process: OwnedHandle,
    thread: OwnedHandle,
    pid: u32,
}

struct SpawnError {
    code: i32,
    message: String,
}

#[allow(unsafe_code)]
fn inheritable_sa() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: TRUE,
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[allow(unsafe_code)]
fn open_nul_inheritable() -> io::Result<OwnedHandle> {
    let sa = inheritable_sa();
    let name = wide("\\\\.\\NUL");
    // SAFETY: `name` is a NUL-terminated UTF-16 device name alive across the
    // call and `sa` is a valid SECURITY_ATTRIBUTES requesting inheritance.
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a freshly opened handle owned by this function.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    // SAFETY: `handle` is live; the call reads no pointers.
    let ok = unsafe { SetHandleInformation(handle.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

#[allow(unsafe_code)]
fn open_stdin_file_inheritable(path: &Path) -> io::Result<OwnedHandle> {
    let file = std::fs::File::open(path)?;
    let handle: OwnedHandle = file.into();
    // SAFETY: `handle` is live; the call reads no pointers.
    let ok = unsafe { SetHandleInformation(handle.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

/// One anonymous pipe pair: the read end is not inheritable, the write end
/// is inheritable (and reaches the child only via the handle list).
#[allow(unsafe_code)]
fn make_pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let sa = inheritable_sa();
    let mut read: HANDLE = ptr::null_mut();
    let mut write: HANDLE = ptr::null_mut();
    // SAFETY: both out pointers are valid and `sa` is valid for the call.
    let ok = unsafe { CreatePipe(&mut read, &mut write, &sa, 0) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both handles are freshly created and owned here.
    let read = unsafe { OwnedHandle::from_raw_handle(read) };
    // SAFETY: `write` is freshly created and owned here.
    let write = unsafe { OwnedHandle::from_raw_handle(write) };
    // SAFETY: `read` is live; the call reads no pointers.
    let ok = unsafe { SetHandleInformation(read.as_raw_handle(), HANDLE_FLAG_INHERIT, 0) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the write end is live; only the three standard handles are
    // inheritable and are passed through `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
    let ok = unsafe { SetHandleInformation(write.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((read, write))
}

/// Start the child suspended inside `job` with the three inheritable
/// standard handles passed through the handle list. Only `ERROR_ACCESS_DENIED`
/// retries once, with `CREATE_BREAKAWAY_FROM_JOB`; a second failure fails the
/// start so a child never runs outside its job.
#[allow(unsafe_code)]
fn spawn_suspended(
    program_name: &str,
    app_wide: &[u16],
    command_line: &[u16],
    env_block: &[u16],
    cwd_wide: &[u16],
    job: &OwnedHandle,
    std_handles: [RawHandle; 3],
) -> Result<Spawned, SpawnError> {
    let spawn_error = |code: i32, message: String| SpawnError { code, message };
    let mut size = 0usize;
    // SAFETY: a null list with a valid size out pointer asks for the required
    // size; the call fails with ERROR_INSUFFICIENT_BUFFER as documented.
    unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 2, 0, &mut size) };
    if size == 0 {
        return Err(spawn_error(126, format!("cannot size process attributes: {}", io::Error::last_os_error())));
    }
    let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
    let list: LPPROC_THREAD_ATTRIBUTE_LIST = storage.as_mut_ptr().cast();
    // SAFETY: `list` points to `size` writable bytes and `size` is the size
    // returned by the first call.
    if unsafe { InitializeProcThreadAttributeList(list, 2, 0, &mut size) } == 0 {
        return Err(spawn_error(126, format!("cannot initialize process attributes: {}", io::Error::last_os_error())));
    }
    let result = (|| -> Result<Spawned, SpawnError> {
        let job_handles = [job.as_raw_handle()];
        // SAFETY: `list` was initialized with two attribute slots; the job
        // handle array and `std_handles` stay alive through the
        // `CreateProcessW` call below.
        if unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                job_handles.as_ptr().cast(),
                size_of::<RawHandle>(),
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            return Err(spawn_error(126, format!("cannot set job list attribute: {}", io::Error::last_os_error())));
        }
        // SAFETY: as above; `std_handles` is an array of three inheritable
        // handles passed only to the child.
        if unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                std_handles.as_ptr().cast(),
                size_of::<[RawHandle; 3]>(),
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            return Err(spawn_error(126, format!("cannot set handle list attribute: {}", io::Error::last_os_error())));
        }
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = std_handles[0];
        startup.StartupInfo.hStdOutput = std_handles[1];
        startup.StartupInfo.hStdError = std_handles[2];
        startup.lpAttributeList = list;

        let base_flags =
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
        let mut flags = base_flags;
        let mut retried = false;
        loop {
            let mut cmd_buf = command_line.to_vec();
            let mut info = PROCESS_INFORMATION::default();
            // SAFETY: all pointers are valid for the call: `app_wide`,
            // `env_block`, `cwd_wide` are NUL-terminated UTF-16 buffers alive
            // here, `cmd_buf` is a mutable NUL-terminated command line,
            // `startup` is a valid STARTUPINFOEXW and `info` a valid out
            // pointer.
            let ok = unsafe {
                CreateProcessW(
                    app_wide.as_ptr(),
                    cmd_buf.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    TRUE,
                    flags,
                    env_block.as_ptr().cast(),
                    cwd_wide.as_ptr(),
                    &startup.StartupInfo,
                    &mut info,
                )
            };
            if ok != 0 {
                // SAFETY: on success `hProcess` and `hThread` are fresh
                // handles owned by this function.
                let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
                // SAFETY: as above for the thread handle.
                let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
                return Ok(Spawned { process, thread, pid: info.dwProcessId });
            }
            // SAFETY: `CreateProcessW` failed and sets the thread's last error.
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED && !retried {
                retried = true;
                flags |= CREATE_BREAKAWAY_FROM_JOB;
                continue;
            }
            let code = if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND { 127 } else { 126 };
            let message =
                format!("ych: cannot execute \"{program_name}\": {}", io::Error::from_raw_os_error(err as i32));
            return Err(spawn_error(code, message));
        }
    })();
    // SAFETY: `list` was initialized above and is not used after this call.
    unsafe { DeleteProcThreadAttributeList(list) };
    result
}

/// The environment block: `NAME=VALUE\0` entries sorted by the ASCII
/// upper-case name, plus the final NUL terminator (card 4, spec §12.3
/// "Environment and paths"). Hidden entries starting with `=` are skipped;
/// any other invalid entry is the start error 126 `invalid environment
/// entry`.
fn build_env_block(env: &[(String, String)]) -> Result<Vec<u16>, i32> {
    let mut entries: Vec<&(String, String)> = Vec::with_capacity(env.len());
    for entry in env {
        let (name, value) = entry;
        // Windows hidden entries start with `=` (`=C:` per-drive current
        // directories, `=ExitCode` from shells). `std::env::vars()` returns
        // them, they are not variables, and they have no `NAME=VALUE`
        // environment-block form, so they are skipped.
        if name.starts_with('=') {
            continue;
        }
        if name.is_empty() || name.contains('=') || name.contains('\0') || value.contains('\0') {
            return Err(126);
        }
        entries.push(entry);
    }
    entries.sort_by_key(|a| a.0.to_ascii_uppercase());
    let mut block = Vec::new();
    for (name, value) in entries {
        let line = format!("{name}={value}");
        block.extend(line.encode_utf16());
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Drop the extended-length prefix before handing the job cwd to
/// `CreateProcessW` (spec §12.3 "Environment and paths"): `\\?\UNC\x` becomes
/// `\\x`, `\\?\X:\…` becomes `X:\…`, anything else is unchanged.
pub(crate) fn plain_cwd(cwd: &Path) -> String {
    let s = cwd.to_string_lossy().into_owned();
    if s.len() >= 8 && s.as_bytes()[..8].eq_ignore_ascii_case(b"\\\\?\\UNC\\") {
        return format!("\\\\{}", &s[8..]);
    }
    if let Some(rest) = s.strip_prefix("\\\\?\\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
            return rest.to_owned();
        }
    }
    s
}

fn unterminated(log: &Mutex<Writer>, mask: impl Fn(&str) -> String, child_pid: u32) -> anyhow::Error {
    let msg = format!("child {child_pid} unterminated");
    if let Ok(mut writer) = log.lock() {
        let _ = writer.append(STDERR, mask(&format!("{msg}\n")).as_bytes());
    }
    anyhow::anyhow!("{msg}")
}

#[allow(unsafe_code)]
pub fn run(dir: &Path) -> Result<()> {
    use ych_text::redact::{Policy, Redactor};

    // 5b (spec §12.3 "Job Object"): before creating anything, refuse to run
    // inside an inherited Job Object. Only the debug test switch allows it.
    let allow_in_job = cfg!(debug_assertions) && std::env::var_os("YCH_TEST_SHIM_IN_JOB").is_some_and(|v| v == "1");
    if check_inherited_job(allow_in_job).is_err() {
        crate::write_json_atomic(
            &dir.join(EXIT_FILE),
            &ExitInfo {
                code: Some(126),
                error: Some("shim inside an inherited job".to_owned()),
                end_ms: crate::now_ms(),
                ..Default::default()
            },
        )?;
        return Ok(());
    }

    let spec: ShimSpec = crate::read_json(&dir.join(crate::SPEC_FILE)).context("read spec.json")?;
    // Rev 4 (spec §12.3, W-00 decision H): pipe stdin and pty are not
    // offered on Windows; fail before creating any process and publish no
    // exit.json (never turn this into a 126 job result).
    if spec.pty.is_some() {
        anyhow::bail!("pty is not supported on Windows");
    }
    if spec.stdin == ShimStdin::Pipe {
        anyhow::bail!("stdin mode \"pipe\" is not supported on Windows");
    }

    let log = Arc::new(Mutex::new(Writer::create(dir)?));
    let finish = |info: ExitInfo| crate::write_json_atomic(&dir.join(EXIT_FILE), &info);

    let scope = dir.file_name().and_then(|s| s.to_str()).context("job id")?.to_owned();
    let mut key = [0u8; 32];
    std::io::stdin().read_exact(&mut key)?;
    // W-05 (spec §12.3 "Private files and secrets", §14): load the registered
    // secrets under the secrets shared lock before starting the child, exactly
    // as the Linux shim does; the lock is held until the shim ends.
    let registration = (|| -> io::Result<_> {
        let state = dir.parent().and_then(Path::parent).context("missing state directory").map_err(io::Error::other)?;
        let lock = crate::secret_store::private_dir(state)?;
        lock.try_lock_shared().map_err(io::Error::other)?;
        Ok((lock, crate::secret_store::registered(state)?))
    })();
    let Ok((_lock, values)) = registration else {
        finish(ExitInfo {
            code: Some(126),
            error: Some("cannot load private secrets".into()),
            end_ms: crate::now_ms(),
            ..Default::default()
        })?;
        return Ok(());
    };
    let redactor = Arc::new(Redactor::new(&values, &key));
    let mask = |msg: &str| redactor.scrub_text(&scope, msg, Policy::RegisteredOnly);

    let fail_start = |code: i32, message: &str| -> Result<()> {
        let msg = mask(message);
        if let Ok(mut writer) = log.lock() {
            writer.append(STDERR, format!("{msg}\n").as_bytes())?;
        }
        finish(ExitInfo {
            code: Some(code),
            error: Some(msg.trim().to_owned()),
            end_ms: crate::now_ms(),
            ..Default::default()
        })?;
        Ok(())
    };

    let Some((program, args)) = spec.program.split_first() else {
        return fail_start(127, "empty argv");
    };
    let resolved = match cmdline::resolve(program, &spec.env, &spec.cwd) {
        Ok(path) => path,
        Err(e) => return fail_start(e.code, &e.message),
    };
    let command_line = match cmdline::join(&resolved, args) {
        Ok(line) => line,
        Err(e) => return fail_start(e.code, &e.message),
    };
    let env_block = match build_env_block(&spec.env) {
        Ok(block) => block,
        Err(code) => return fail_start(code, "invalid environment entry"),
    };
    let app_wide: Vec<u16> = resolved.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let cwd_plain = plain_cwd(&spec.cwd);
    let cwd_wide = wide(&cwd_plain);

    // 1. The shim's own start token (part of the job name).
    let me = std::process::id();
    let Some(shim_start) = proc::process_start(me) else {
        return fail_start(126, "cannot read own start time");
    };
    // 2. Create the named Job Object. No child exists yet.
    let job_name = job::name(me, shim_start);
    let job = match job::create(&job_name) {
        Ok(job) => Arc::new(job),
        Err(e) => return fail_start(126, &format!("cannot create job: {e}")),
    };

    // 3. Pipes and standard input (spec §12.3, card 12).
    let stdin = match spec.stdin {
        ShimStdin::Null => match open_nul_inheritable() {
            Ok(handle) => handle,
            Err(e) => return fail_start(126, &format!("ych: cannot open stdin: {e}")),
        },
        ShimStdin::File => match open_stdin_file_inheritable(&dir.join(crate::STDIN_FILE)) {
            Ok(handle) => handle,
            Err(e) => return fail_start(126, &format!("ych: cannot open stdin: {e}")),
        },
        ShimStdin::Pipe => unreachable!("pipe stdin is rejected before the job exists"),
    };
    let (stdout_read, stdout_write) = match make_pipe() {
        Ok(pair) => pair,
        Err(e) => return fail_start(126, &format!("cannot create stdout pipe: {e}")),
    };
    let (stderr_read, stderr_write) = match make_pipe() {
        Ok(pair) => pair,
        Err(e) => return fail_start(126, &format!("cannot create stderr pipe: {e}")),
    };
    let std_handles = [stdin.as_raw_handle(), stdout_write.as_raw_handle(), stderr_write.as_raw_handle()];

    // 4. Create the child suspended inside the job. The job handle and the
    // supervision handles are not inheritable; only the three standard
    // handles above are, through PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
    let spawned = match spawn_suspended(program, &app_wide, &command_line, &env_block, &cwd_wide, &job, std_handles) {
        Ok(spawned) => spawned,
        Err(e) => return fail_start(e.code, &e.message),
    };
    // 5. Close our copies of the child-side standard handles.
    drop(stdin);
    drop(stdout_write);
    drop(stderr_write);

    let child_proc = Arc::new(spawned.process);
    let child_thread = spawned.thread;
    let child_pid = spawned.pid;

    // 6. pid.json (with the child's creation time) before 7. ResumeThread.
    let startup_step: io::Result<()> = (|| {
        if test_fail("start") {
            return Err(io::Error::other("YCH_TEST_SHIM_FAIL=start"));
        }
        let child_start = proc::process_creation_time(&child_proc)?;
        let pid = PidInfo {
            shim_pid: me,
            shim_start,
            child_pid,
            child_start: Some(child_start),
            pgid: child_pid,
            input: None,
            pty: false,
        };
        crate::write_json_atomic(&dir.join(PID_FILE), &pid)?;
        if test_fail("resume") {
            return Err(io::Error::other("YCH_TEST_SHIM_FAIL=resume"));
        }
        // SAFETY: `child_thread` is a live thread handle created suspended.
        if unsafe { ResumeThread(child_thread.as_raw_handle()) } == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    drop(child_thread);
    if let Err(e) = startup_step {
        // Any failure after the child exists terminates the job and waits for
        // the child before publishing exit.json with the error.
        let cause = mask(&format!("start failed: {e}"));
        if let Ok(mut writer) = log.lock() {
            let _ = writer.append(STDERR, format!("{cause}\n").as_bytes());
        }
        eprintln!("{cause}");
        let terminated = if test_fail("terminate") {
            false
        } else {
            // SAFETY: `job` is a live job handle owned here.
            unsafe { TerminateJobObject(job.as_raw_handle(), job::KILL_CODE) != 0 }
        };
        // SAFETY: `child_proc` is a live process handle owned here.
        let confirmed = terminated
            && unsafe {
                WaitForSingleObject(child_proc.as_raw_handle(), TERM_GRACE.as_millis() as u32) == WAIT_OBJECT_0
            };
        if confirmed {
            let error = mask(&format!("{cause}; child {child_pid} terminated"));
            finish(ExitInfo { code: Some(126), error: Some(error), end_ms: crate::now_ms(), ..Default::default() })?;
            drop(job);
            return Ok(());
        }
        return Err(unterminated(&log, mask, child_pid));
    }

    // 8. Output readers: one thread per stream; each reports EOF.
    let log_failed = Arc::new(AtomicBool::new(false));
    let (eof_tx, eof_rx) = mpsc::channel::<()>();
    let mut readers = Vec::new();
    let streams: [(OwnedHandle, u8); 2] = [(stdout_read, STDOUT), (stderr_read, STDERR)];
    for (handle, stream) in streams {
        let mut pipe = std::fs::File::from(handle);
        let log = Arc::clone(&log);
        let log_failed = Arc::clone(&log_failed);
        let tx = eof_tx.clone();
        let redactor = Arc::clone(&redactor);
        let scope = scope.clone();
        readers.push(std::thread::spawn(move || {
            let chunks = std::iter::from_fn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) => return None,
                        Ok(n) => {
                            buf.truncate(n);
                            return Some(buf);
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => return None,
                    }
                }
            });
            redactor.scrub_stream(&scope, chunks, Policy::RegisteredOnly, |safe| {
                match log.lock() {
                    Ok(mut writer) => {
                        if writer.append(stream, safe).is_err() {
                            log_failed.store(true, Ordering::SeqCst);
                        }
                    }
                    Err(_) => {
                        log_failed.store(true, Ordering::SeqCst);
                    }
                }
            });
            let _ = tx.send(());
        }));
    }
    drop(eof_tx);

    // 9/10. Timeout thread and supervision loop (spec §12.3 "Signals and
    // timeouts", "Job Object").
    let finished = Arc::new(Mutex::new(false));
    let timed_out = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let (fail_tx, fail_rx) = mpsc::channel::<String>();
    let keep_background = spec.keep_background;
    let timeout_thread = spec.timeout_ms.filter(|&ms| ms > 0).map(|ms| {
        let job = Arc::clone(&job);
        let child_proc = Arc::clone(&child_proc);
        let finished = Arc::clone(&finished);
        let timed_out = Arc::clone(&timed_out);
        let fail_tx = fail_tx.clone();
        std::thread::spawn(move || {
            if done_rx.recv_timeout(Duration::from_millis(ms)).is_ok() {
                return;
            }
            let delivered = {
                let done = finished.lock().unwrap_or_else(|e| e.into_inner());
                if *done {
                    return;
                }
                let running = if keep_background {
                    !matches!(job::active_processes(&job), Ok(0))
                } else {
                    // SAFETY: `child_proc` is a live process handle.
                    unsafe { WaitForSingleObject(child_proc.as_raw_handle(), 0) == WAIT_TIMEOUT }
                };
                if !running {
                    return;
                }
                timed_out.store(true, Ordering::SeqCst);
                if test_fail("terminate") {
                    false
                } else if test_fail("term_never_zero") {
                    // Debug fault: pretend TERM succeeded without terminating
                    // the job, so the 5 s confirmation bound is exercised.
                    true
                } else {
                    // SAFETY: `job` is a live job handle.
                    unsafe { TerminateJobObject(job.as_raw_handle(), job::TERM_CODE) != 0 }
                }
            };
            if !delivered {
                let _ = fail_tx.send("TERM delivery failed".to_owned());
                return;
            }
            // Confirmation bound: 5 s from successful TERM delivery, polling
            // ActiveProcesses every 20 ms.
            let deadline = Instant::now() + TERM_GRACE;
            loop {
                if matches!(job::active_processes(&job), Ok(0)) {
                    return;
                }
                let done = finished.lock().unwrap_or_else(|e| e.into_inner());
                if *done {
                    return;
                }
                drop(done);
                let now = Instant::now();
                if now >= deadline {
                    let _ = fail_tx.send("TERM confirmation timed out".to_owned());
                    return;
                }
                std::thread::sleep(POLL.min(deadline - now));
            }
        })
    });

    let mut stopped: Option<u32> = None;
    let mut failure: Option<String> = None;
    if keep_background {
        // Wait until the job has no active processes, or a termination
        // failure wakes the loop (never one without the other).
        loop {
            if let Ok(reason) = fail_rx.try_recv() {
                failure = Some(reason);
                break;
            }
            match job::active_processes(&job) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    failure = Some(format!("active process query failed: {e}"));
                    break;
                }
            }
            match fail_rx.recv_timeout(POLL) {
                Ok(reason) => {
                    failure = Some(reason);
                    break;
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {}
            }
        }
    } else {
        // Wait for the main process to exit or a termination failure to wake
        // the loop.
        loop {
            // SAFETY: `child_proc` is a live process handle.
            let wait = unsafe { WaitForSingleObject(child_proc.as_raw_handle(), POLL_MS) };
            if let Ok(reason) = fail_rx.try_recv() {
                failure = Some(reason);
                break;
            }
            if wait == WAIT_OBJECT_0 {
                break;
            }
            if wait == WAIT_FAILED {
                failure = Some(format!("wait for child failed: {}", io::Error::last_os_error()));
                break;
            }
        }
        if failure.is_none() {
            // Spec §12.3 "Exit records": cleanup runs only if the job still
            // has processes 500 ms after the main process exited. Poll every
            // 20 ms; reaching zero in this window skips cleanup (no
            // `stopped`). At the deadline `n` is the count the job reports
            // at that moment.
            let deadline = Instant::now() + CLEANUP_WAIT;
            let mut remaining = 0u32;
            loop {
                match job::active_processes(&job) {
                    Ok(0) => {
                        remaining = 0;
                        break;
                    }
                    Ok(n) => remaining = n,
                    Err(e) => {
                        failure = Some(format!("active process query failed: {e}"));
                        break;
                    }
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                match fail_rx.recv_timeout(POLL.min(deadline - now)) {
                    Ok(reason) => {
                        failure = Some(reason);
                        break;
                    }
                    Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {}
                }
            }
            if failure.is_none() && remaining > 0 {
                stopped = Some(remaining);
                let delivered = if test_fail("terminate") {
                    false
                } else {
                    // SAFETY: `job` is a live job handle.
                    unsafe { TerminateJobObject(job.as_raw_handle(), job::KILL_CODE) != 0 }
                };
                if !delivered {
                    failure = Some("KILL delivery failed".to_owned());
                } else {
                    let deadline = Instant::now() + KILL_GRACE;
                    loop {
                        if matches!(job::active_processes(&job), Ok(0)) {
                            break;
                        }
                        let now = Instant::now();
                        if now >= deadline {
                            failure = Some("KILL confirmation timed out".to_owned());
                            break;
                        }
                        std::thread::sleep(POLL.min(deadline - now));
                    }
                }
            }
        }
    }
    if failure.is_none() && fail_rx.try_recv().is_ok() {
        failure = Some("termination failure".to_owned());
    }
    if let Some(_reason) = failure {
        return Err(unterminated(&log, mask, child_pid));
    }

    // Cleanup is confirmed zero: only now set `finished` and wake the timer.
    {
        let mut done = finished.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        let _ = done_tx.send(());
    }
    if let Some(handle) = timeout_thread {
        let _ = handle.join();
    }
    // A TERM confirmation timeout may have raced with the confirmation;
    // never publish a result after a termination failure fired.
    if fail_rx.try_recv().is_ok() {
        return Err(unterminated(&log, mask, child_pid));
    }

    // 11. Exit record: TERM/KILL sentinels become the signal, everything else
    // the signed 32-bit exit code (spec §12.3 "Exit records").
    let mut raw_code = 0u32;
    // SAFETY: `child_proc` is a live process handle and `raw_code` is a valid
    // out pointer.
    let ok = unsafe { GetExitCodeProcess(child_proc.as_raw_handle(), &mut raw_code) };
    if ok == 0 {
        let e = io::Error::last_os_error();
        return Err(anyhow::anyhow!("cannot read exit code: {e}"));
    }
    let (exit_code, exit_signal) = match raw_code {
        job::TERM_CODE => (None, Some("TERM".to_owned())),
        job::KILL_CODE => (None, Some("KILL".to_owned())),
        other => (Some(other as i32), None),
    };

    // DRAIN: a bounded wait for the output readers; an inherited pipe must
    // not delay completion.
    let drain_deadline = Instant::now() + DRAIN;
    let mut eof = 0usize;
    while eof < readers.len() {
        let now = Instant::now();
        if now >= drain_deadline {
            break;
        }
        match eof_rx.recv_timeout(drain_deadline - now) {
            Ok(()) => eof += 1,
            Err(_) => break,
        }
    }
    if let Ok(mut w) = log.lock() {
        w.flush_stats();
    }
    finish(ExitInfo {
        code: exit_code,
        signal: exit_signal,
        timed_out: timed_out.load(Ordering::SeqCst),
        end_ms: crate::now_ms(),
        error: None,
        stopped,
        output_incomplete: log_failed.load(Ordering::SeqCst),
    })?;
    // Last: close the job handle (KILL_ON_JOB_CLOSE ends any stragglers).
    drop(job);
    drop(child_proc);
    if eof == readers.len() {
        for reader in readers {
            let _ = reader.join();
        }
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::{build_env_block, check_inherited_job, current_in_job};

    /// Card D2 (spec §12.3 "Environment and paths"): hidden entries starting
    /// with `=` are skipped; empty names, other names with `=` and NUL in a
    /// name or value are still rejected with 126 `invalid environment entry`.
    #[test]
    fn env_block_skips_hidden_entries() {
        let env = vec![
            ("=C:".to_owned(), "C:\\x".to_owned()),
            ("=ExitCode".to_owned(), "0".to_owned()),
            ("A".to_owned(), "1".to_owned()),
        ];
        let block = build_env_block(&env).expect("hidden entries are skipped, not rejected");
        assert_eq!(block, "A=1\0\0".encode_utf16().collect::<Vec<u16>>());
        for bad in [
            vec![(String::new(), "x".to_owned())],
            vec![("A=B".to_owned(), "1".to_owned())],
            vec![("A".to_owned(), "x\0".to_owned())],
        ] {
            assert_eq!(build_env_block(&bad), Err(126), "invalid environment entry must be 126: {bad:?}");
        }
    }

    /// Card 5b (spec §12.3 "Job Object"): inside Cargo's Job Object the check
    /// refuses when the debug test switch is off and allows it when on.
    #[test]
    fn shim_in_inherited_job_refuses() {
        if current_in_job() {
            let err = check_inherited_job(false).expect_err("switch off must refuse inside a job");
            assert_eq!(err.to_string(), "shim inside an inherited job");
        } else {
            eprintln!("shim_in_inherited_job_refuses: not in a job (Cargo normally runs tests in one)");
        }
        assert!(check_inherited_job(true).is_ok(), "the debug test switch must allow the inherited job");
    }
}
