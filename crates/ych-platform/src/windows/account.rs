//! W-04/W-07: installed identity for the host-local lockdown commands on
//! Windows (spec §12.3 "Accounts", "Lockdown", ADR-0017 item 3, ADR-0018).
//!
//! `ych lockdown`, `ych unlock` and `ych panic` are only for the account ychd
//! is installed for. [`check_service_account`] verifies the caller against
//! three sources that must agree before any write:
//! - `<state>\service.json`, written by the installer: the account SID, the
//!   state root's absolute path and the install mode (`service` when missing);
//! - the installed definition of that mode only: for `service` the service's
//!   SCM configuration ([`service_config`], `QueryServiceConfigW`):
//!   `lpServiceStartName` resolved to a SID and `lpBinaryPathName`; for `task`
//!   the registered task `\ych` read through the Task Scheduler
//!   ([`task_config`]): the principal's `UserId` resolved to a SID and the
//!   single action's command line. The `--daemon-config` in that command line
//!   names the config file whose `state_dir` (relative paths relative to the
//!   config file's directory) must resolve to that same absolute state path;
//! - the caller's process token user SID ([`current_user_sid`]) and the
//!   state path the caller resolved first (so a copied config with a relative
//!   path cannot redirect the check).
//!
//! The other mode is never consulted as a fallback. `run_as` in a
//! caller-supplied config is never consulted.

use std::ffi::c_void;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, LocalFree};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{LookupAccountNameW, LookupAccountSidW, PSID, SID_NAME_USE};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_MANAGER_CONNECT,
    SERVICE_QUERY_CONFIG,
};
use windows_sys::Win32::System::WindowsProgramming::{GetComputerNameW, MAX_COMPUTERNAME_LENGTH};
use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

use crate::windows::security::current_user_sid;

/// The service name whose configuration [`check_service_account`] checks.
pub const SERVICE_NAME: &str = "ych";
/// Install identity record under the state root (`{"sid","state_dir","mode"}`).
pub const SERVICE_FILE: &str = "service.json";
/// The command-line flag naming the daemon config in the installed command line.
pub const DAEMON_CONFIG_FLAG: &str = "--daemon-config";

/// The fields of the `ych` service's SCM configuration the identity check
/// needs (`lpServiceStartName` and `lpBinaryPathName`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    pub start_name: String,
    pub binary_path: String,
}

/// The account and command line of the installed definition (whichever mode
/// `service.json` names): the SCM service's start name and ImagePath, or the
/// scheduled task's principal `UserId` and its single action's command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountConfig {
    pub account: String,
    pub command_line: String,
}

/// The `\ych` scheduled task fields the identity check reads through the
/// Task Scheduler: the principal's `UserId`, the single action's `Command`
/// and `Arguments`, and the number of actions (must be 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskConfig {
    pub user_id: String,
    pub command: String,
    pub arguments: String,
    pub actions: u32,
}

/// The install identity record written to `<state>\service.json` (W-06, W-07).
/// `mode` is `"service"` or `"task"`; a missing `mode` means `service`
/// (spec §12.3 "Accounts").
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceIdentity {
    pub sid: String,
    pub state_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Quote one argument with the Microsoft C runtime rules so that
/// `CommandLineToArgvW` returns the same text.
fn quote_arg(arg: &str) -> String {
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                backslashes = 0;
                out.push('"');
            }
            other => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(other);
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// The command-line argument naming `config`'s daemon config, with the
/// Microsoft C runtime quoting, for a service ImagePath
/// (e.g. `--daemon-config "C:\Program Files\ych\daemon.toml"`). The parser
/// [`daemon_config_from_image_path`] uses the same flag and rules.
pub fn daemon_config_arg(config: &Path) -> String {
    format!("{DAEMON_CONFIG_FLAG} {}", quote_arg(&config.to_string_lossy()))
}

/// Split a Windows command line (such as a service ImagePath) into its
/// arguments with `CommandLineToArgvW`.
#[allow(unsafe_code)]
pub fn split_command_line(line: &str) -> io::Result<Vec<String>> {
    let text = wide(line);
    let mut argc = 0i32;
    // SAFETY: `text` is a NUL-terminated UTF-16 command line alive across the
    // call and `argc` is a valid out pointer. A non-null return is an array
    // allocated by the local allocator, freed below.
    let argv = unsafe { CommandLineToArgvW(text.as_ptr(), &mut argc) };
    if argv.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut args = Vec::with_capacity(argc.max(0) as usize);
    for i in 0..argc.max(0) as usize {
        // SAFETY: `argv` holds `argc` valid NUL-terminated UTF-16 pointers.
        let p = unsafe { *argv.add(i) };
        let mut n = 0usize;
        // SAFETY: each element of `argv` is a NUL-terminated UTF-16 string.
        unsafe {
            while *p.add(n) != 0 {
                n += 1;
            }
        }
        // SAFETY: `p` points to `n` valid UTF-16 units.
        args.push(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) }));
    }
    // SAFETY: `argv` was allocated by `CommandLineToArgvW`; freed once here.
    unsafe { LocalFree(argv.cast()) };
    Ok(args)
}

/// Extract the config file path after `--daemon-config` from a service
/// ImagePath (`lpBinaryPathName`). The flag must appear exactly once with a
/// non-empty value; the path is returned as written.
pub fn daemon_config_from_image_path(binary_path: &str) -> io::Result<PathBuf> {
    let args = split_command_line(binary_path)?;
    let mut found: Option<&str> = None;
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == DAEMON_CONFIG_FLAG {
            let Some(value) = iter.next() else {
                return Err(invalid(format!("service ImagePath: {DAEMON_CONFIG_FLAG} has no value")));
            };
            if value.is_empty() {
                return Err(invalid(format!("service ImagePath: {DAEMON_CONFIG_FLAG} has an empty value")));
            }
            if found.is_some() {
                return Err(invalid(format!("service ImagePath: {DAEMON_CONFIG_FLAG} appears more than once")));
            }
            found = Some(value);
        }
    }
    let Some(value) = found else {
        return Err(invalid(format!("service ImagePath has no {DAEMON_CONFIG_FLAG}")));
    };
    Ok(PathBuf::from(value))
}

/// Query the SCM for `service_name` (`QueryServiceConfigW`) and return its
/// `lpServiceStartName` and `lpBinaryPathName`; a failed query returns its
/// error as is.
#[allow(unsafe_code)]
pub fn query_service_config(service_name: &str) -> io::Result<ServiceConfig> {
    let name = wide(service_name);
    // SAFETY: null machine and database name the local SCM; a non-null
    // return is a handle closed below.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(io::Error::last_os_error());
    }
    let result = (|| -> io::Result<ServiceConfig> {
        // SAFETY: `scm` is an open SCM handle and `name` is a NUL-terminated
        // UTF-16 service name alive across the call; a non-null return is a
        // handle closed below.
        let service = unsafe { OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_CONFIG) };
        if service.is_null() {
            return Err(io::Error::last_os_error());
        }
        let config = (|| -> io::Result<ServiceConfig> {
            let mut needed = 0u32;
            // SAFETY: a null buffer with size 0 asks for the required size;
            // `needed` is a valid out pointer and `service` has query access.
            let ok = unsafe { QueryServiceConfigW(service, ptr::null_mut(), 0, &mut needed) };
            if ok != 0 {
                return Err(io::Error::other("QueryServiceConfigW returned no size"));
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || needed == 0 {
                return Err(err);
            }
            // u64 words keep the buffer aligned for QUERY_SERVICE_CONFIGW.
            let mut buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
            let mut got = 0u32;
            // SAFETY: `buf` has at least `needed` bytes and is suitably
            // aligned; `got` is a valid out pointer.
            let ok = unsafe {
                QueryServiceConfigW(service, buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(), needed, &mut got)
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: on success `QueryServiceConfigW` wrote a
            // QUERY_SERVICE_CONFIGW at the start of `buf`, which stays alive
            // while the strings it points into are read below.
            let raw = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
            // SAFETY: both pointers are NUL-terminated UTF-16 strings inside `buf`.
            let start_name = unsafe { pwstr_to_string(raw.lpServiceStartName) };
            let binary_path = unsafe { pwstr_to_string(raw.lpBinaryPathName) };
            Ok(ServiceConfig { start_name, binary_path })
        })();
        // SAFETY: `service` was returned by OpenServiceW and has no other owner.
        unsafe { CloseServiceHandle(service) };
        config
    })();
    // SAFETY: `scm` was returned by OpenSCManagerW and has no other owner.
    unsafe { CloseServiceHandle(scm) };
    result
}

/// Query the `ych` service configuration. Debug builds honour the test hook
/// `YCH_TEST_SERVICE_CONFIG=<start_name>|<binary_path>` (a fixed value, no
/// SCM query, no installed service needed); otherwise the real
/// [`query_service_config`] runs.
pub fn service_config(service_name: &str) -> io::Result<ServiceConfig> {
    #[cfg(debug_assertions)]
    if let Some(value) = std::env::var_os("YCH_TEST_SERVICE_CONFIG") {
        let value = value.to_str().ok_or_else(|| invalid("YCH_TEST_SERVICE_CONFIG is not valid Unicode"))?;
        let (start_name, binary_path) = value
            .split_once('|')
            .ok_or_else(|| invalid("YCH_TEST_SERVICE_CONFIG must be <start_name>|<binary_path>"))?;
        return Ok(ServiceConfig { start_name: start_name.to_owned(), binary_path: binary_path.to_owned() });
    }
    query_service_config(service_name)
}

/// Fixed Windows PowerShell script (W-07) that reads the `\ych` scheduled
/// task through `Schedule.Service`, parses its `Xml` and prints
/// `{user_id, command, arguments, actions}` as UTF-8 JSON in base64. The
/// script is passed with `-EncodedCommand` so no quoting or code page is
/// involved; `schtasks.exe` output is never parsed.
const TASK_QUERY_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
try {
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    $task = $svc.GetFolder('\').GetTask('ych')
    $xml = $task.Xml
    $doc = New-Object System.Xml.XmlDocument
    $doc.LoadXml($xml)
    $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
    $ns.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
    $principal = $doc.SelectSingleNode('/t:Task/t:Principals/t:Principal/t:UserId', $ns)
    if ($null -eq $principal) { throw 'task has no principal UserId' }
    $actions = $doc.SelectNodes('/t:Task/t:Actions/*', $ns)
    $command = ''
    $arguments = ''
    if ($actions.Count -eq 1) {
        $cmd = $actions[0].SelectSingleNode('t:Command', $ns)
        if ($null -ne $cmd) { $command = $cmd.InnerText }
        $arg = $actions[0].SelectSingleNode('t:Arguments', $ns)
        if ($null -ne $arg) { $arguments = $arg.InnerText }
    }
    $obj = [ordered]@{ user_id = $principal.InnerText; command = $command; arguments = $arguments; actions = $actions.Count }
    $json = ConvertTo-Json -InputObject $obj -Compress
    [Console]::Out.WriteLine([Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json)))
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
"#;

#[derive(Deserialize)]
struct TaskConfigWire {
    user_id: String,
    command: String,
    #[serde(default)]
    arguments: String,
    actions: u32,
}

fn utf16le(bytes: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for unit in bytes.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let word = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((word >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((word >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((word >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(word & 0x3f) as usize] as char } else { '=' });
    }
    out
}

fn base64_decode(text: &str) -> io::Result<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err(invalid("base64 output has an invalid length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut sextets = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if i < 2 {
                    return Err(invalid("base64 output has invalid padding"));
                }
                pad += 1;
            } else if pad > 0 {
                return Err(invalid("base64 output has data after padding"));
            } else {
                sextets[i] = value(b).ok_or_else(|| invalid("base64 output has an invalid character"))?;
            }
        }
        let word = (u32::from(sextets[0]) << 18)
            | (u32::from(sextets[1]) << 12)
            | (u32::from(sextets[2]) << 6)
            | u32::from(sextets[3]);
        out.push(((word >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((word >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((word & 0xff) as u8);
        }
    }
    Ok(out)
}

/// Run `command` with empty stdin and capture stdout/stderr, killing it and
/// returning `TimedOut` after `timeout`.
fn run_command_with_timeout(
    command: &mut Command,
    timeout: Duration,
) -> io::Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("timed out after {} s", timeout.as_secs())));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_end(&mut stdout)?;
    }
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_end(&mut stderr)?;
    }
    Ok((status, stdout, stderr))
}

/// Query the registered `\ych` scheduled task through the Task Scheduler:
/// run `WindowsPowerShell\v1.0\powershell.exe` (absolute path under the
/// system directory) with the fixed script and a 15 s bound. The task must
/// have exactly one action.
fn query_task_config() -> io::Result<TaskConfig> {
    let exe = crate::windows::task::system_directory()?.join("WindowsPowerShell").join("v1.0").join("powershell.exe");
    let encoded = base64_encode(&utf16le(TASK_QUERY_SCRIPT));
    let mut cmd = Command::new(exe);
    cmd.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded]);
    let (status, stdout, stderr) = run_command_with_timeout(&mut cmd, Duration::from_secs(15))?;
    if !status.success() {
        return Err(invalid(format!(
            "cannot read scheduled task {}: {}",
            crate::windows::task::TASK_NAME,
            String::from_utf8_lossy(&stderr).trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&stdout);
    let line = stdout
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .ok_or_else(|| invalid("scheduled task query produced no output"))?;
    let bytes = base64_decode(line)?;
    let wire: TaskConfigWire =
        serde_json::from_slice(&bytes).map_err(|e| invalid(format!("scheduled task query returned bad JSON: {e}")))?;
    if wire.actions != 1 {
        return Err(invalid(format!(
            "scheduled task {} must have exactly one action (found {})",
            crate::windows::task::TASK_NAME,
            wire.actions
        )));
    }
    if wire.command.is_empty() {
        return Err(invalid(format!("scheduled task {} has no command", crate::windows::task::TASK_NAME)));
    }
    Ok(TaskConfig { user_id: wire.user_id, command: wire.command, arguments: wire.arguments, actions: wire.actions })
}

/// Read the `\ych` scheduled task configuration. Debug builds honour the test
/// hook `YCH_TEST_TASK_CONFIG=<user_id>|<command>|<arguments>` (a fixed value
/// with one action, no Task Scheduler query); otherwise [`query_task_config`]
/// runs.
pub fn task_config() -> io::Result<TaskConfig> {
    #[cfg(debug_assertions)]
    if let Some(value) = std::env::var_os("YCH_TEST_TASK_CONFIG") {
        let value = value.to_str().ok_or_else(|| invalid("YCH_TEST_TASK_CONFIG is not valid Unicode"))?;
        let mut parts = value.splitn(3, '|');
        let user_id = parts.next().unwrap_or_default();
        let command =
            parts.next().ok_or_else(|| invalid("YCH_TEST_TASK_CONFIG must be <user_id>|<command>|<arguments>"))?;
        let arguments =
            parts.next().ok_or_else(|| invalid("YCH_TEST_TASK_CONFIG must be <user_id>|<command>|<arguments>"))?;
        if user_id.is_empty() || command.is_empty() {
            return Err(invalid("YCH_TEST_TASK_CONFIG needs a non-empty user_id and command"));
        }
        return Ok(TaskConfig {
            user_id: user_id.to_owned(),
            command: command.to_owned(),
            arguments: arguments.to_owned(),
            actions: 1,
        });
    }
    query_task_config()
}

/// The installed definition for `mode` only (never the other mode): for
/// `"service"` the SCM configuration; for `"task"` the `\ych` scheduled task
/// (the account is the principal's `UserId`, the command line is the action's
/// `Command` quoted with [`quote_arg`] followed by its `Arguments`).
pub fn installed_config(mode: &str) -> io::Result<AccountConfig> {
    match mode {
        "service" => {
            let cfg = service_config(SERVICE_NAME)?;
            Ok(AccountConfig { account: cfg.start_name, command_line: cfg.binary_path })
        }
        "task" => {
            let cfg = task_config()?;
            let command_line = if cfg.arguments.is_empty() {
                quote_arg(&cfg.command)
            } else {
                format!("{} {}", quote_arg(&cfg.command), cfg.arguments)
            };
            Ok(AccountConfig { account: cfg.user_id, command_line })
        }
        other => Err(invalid(format!("unknown install mode {other:?}"))),
    }
}

/// Read a NUL-terminated UTF-16 string pointer (null is the empty string).
#[allow(unsafe_code)]
unsafe fn pwstr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0usize;
    // SAFETY: the caller guarantees `p` is a NUL-terminated UTF-16 string.
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

/// Convert a SID to its canonical `S-1-…` string form.
#[allow(unsafe_code)]
fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is a valid SID for the duration of the call and `text` is
    // a valid out pointer for the allocated NUL-terminated string.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut text) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `text` is a NUL-terminated UTF-16 string allocated by
    // `ConvertSidToStringSidW`, read before it is freed.
    let out = unsafe { pwstr_to_string(text) };
    // SAFETY: `text` was allocated with the local allocator.
    unsafe { LocalFree(text.cast::<c_void>()) };
    Ok(out)
}

/// Resolve an account name or SID string to the canonical `S-1-…` SID:
/// `S-1-…` strings are parsed and normalized with `ConvertStringSidToSidW`;
/// `LocalSystem`, `SYSTEM` and `NT AUTHORITY\SYSTEM` are `S-1-5-18`; any
/// other name is resolved with `LookupAccountNameW`. The SCM reports a local
/// account as `.\name`, which `LookupAccountNameW` does not accept, so a
/// leading `.\` is replaced with this computer's name first (never dropped:
/// an unqualified name could match an account elsewhere).
#[allow(unsafe_code)]
pub fn account_sid(name: &str) -> io::Result<String> {
    if name.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("S-1-")) {
        let text = wide(name);
        let mut sid: PSID = ptr::null_mut();
        // SAFETY: `text` is a NUL-terminated UTF-16 SID string and `sid` is a
        // valid out pointer for the allocated SID.
        let ok = unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut sid) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let out = sid_to_string(sid);
        // SAFETY: `sid` was allocated with the local allocator.
        unsafe { LocalFree(sid) };
        return out;
    }
    if name.eq_ignore_ascii_case("LocalSystem")
        || name.eq_ignore_ascii_case("SYSTEM")
        || name.eq_ignore_ascii_case("NT AUTHORITY\\SYSTEM")
    {
        return Ok("S-1-5-18".to_owned());
    }
    if let Some(user) = name.strip_prefix(".\\") {
        if user.is_empty() || user.contains('\\') {
            return Err(invalid("malformed local account name"));
        }
        return lookup_account_name(&format!("{}\\{user}", computer_name()?));
    }
    lookup_account_name(name)
}

/// This computer's NetBIOS name, the domain part of its local accounts.
#[allow(unsafe_code)]
fn computer_name() -> io::Result<String> {
    let mut buf = [0u16; MAX_COMPUTERNAME_LENGTH as usize + 1];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` has `len` writable UTF-16 units and `len` is a valid
    // in/out length.
    let ok = unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // On success `len` excludes the terminating NUL.
    Ok(String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]))
}

#[allow(unsafe_code)]
fn lookup_account_name(name: &str) -> io::Result<String> {
    let text = wide(name);
    let mut sid_len = 0u32;
    let mut domain_len = 0u32;
    let mut use_type: SID_NAME_USE = 0;
    // SAFETY: null buffers with zero lengths ask for the required sizes; the
    // three size/type pointers are valid out pointers.
    let ok = unsafe {
        LookupAccountNameW(
            ptr::null(),
            text.as_ptr(),
            ptr::null_mut(),
            &mut sid_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut use_type,
        )
    };
    if ok != 0 {
        return Err(io::Error::other("LookupAccountNameW returned no size"));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || sid_len == 0 {
        return Err(err);
    }
    // u64 words keep the buffer aligned for a SID.
    let mut sid_buf = vec![0u64; (sid_len as usize).div_ceil(std::mem::size_of::<u64>())];
    let mut domain_buf = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: both buffers have the sizes reported above; `sid_len` and
    // `domain_len` are valid in/out lengths and `use_type` is a valid out
    // pointer.
    let ok = unsafe {
        LookupAccountNameW(
            ptr::null(),
            text.as_ptr(),
            sid_buf.as_mut_ptr().cast::<c_void>(),
            &mut sid_len,
            domain_buf.as_mut_ptr(),
            &mut domain_len,
            &mut use_type,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `LookupAccountNameW` wrote a binary SID into `sid_buf`, which
    // stays alive across the call.
    sid_to_string(sid_buf.as_mut_ptr().cast::<c_void>())
}

/// The account name for `sid` (`LookupAccountSidW`), in the form
/// [`account_sid`] resolves back to the same SID (normally `DOMAIN\name`).
/// Useful for tests and scripts that need a name for the token SID.
#[allow(unsafe_code)]
pub fn account_name_for_sid(sid: &str) -> io::Result<String> {
    let canonical = account_sid(sid)?;
    let text = wide(&canonical);
    let mut binary_sid: PSID = ptr::null_mut();
    // SAFETY: `text` is a NUL-terminated UTF-16 SID string and `binary_sid`
    // is a valid out pointer for the allocated SID.
    let ok = unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut binary_sid) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let looked_up = (|| -> io::Result<(String, String)> {
        let mut name_len = 0u32;
        let mut domain_len = 0u32;
        let mut use_type: SID_NAME_USE = 0;
        // SAFETY: null buffers with zero lengths ask for the required sizes;
        // the size/type pointers are valid out pointers.
        let ok = unsafe {
            LookupAccountSidW(
                ptr::null(),
                binary_sid,
                ptr::null_mut(),
                &mut name_len,
                ptr::null_mut(),
                &mut domain_len,
                &mut use_type,
            )
        };
        if ok != 0 {
            return Err(io::Error::other("LookupAccountSidW returned no size"));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || name_len == 0 {
            return Err(err);
        }
        let mut name_buf = vec![0u16; name_len as usize];
        let mut domain_buf = vec![0u16; domain_len.max(1) as usize];
        // SAFETY: both buffers have the sizes reported above and the length
        // pointers are valid in/out values.
        let ok = unsafe {
            LookupAccountSidW(
                ptr::null(),
                binary_sid,
                name_buf.as_mut_ptr(),
                &mut name_len,
                domain_buf.as_mut_ptr(),
                &mut domain_len,
                &mut use_type,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let name = String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
        let domain = String::from_utf16_lossy(&domain_buf[..(domain_len as usize).min(domain_buf.len())]);
        Ok((domain, name))
    })();
    // SAFETY: `binary_sid` was allocated with the local allocator.
    unsafe { LocalFree(binary_sid) };
    let (domain, name) = looked_up?;
    let qualified = if domain.is_empty() { name.clone() } else { format!("{domain}\\{name}") };
    if account_sid(&qualified).is_ok_and(|s| s == canonical) {
        return Ok(qualified);
    }
    if account_sid(&name).is_ok_and(|s| s == canonical) {
        return Ok(name);
    }
    Ok(qualified)
}

/// Resolve `path` to a normalized absolute path: relative paths are relative
/// to the current directory, `.` and `..` are removed lexically, trailing
/// separators are dropped and the verbatim `\\?\` prefix is removed so that
/// equivalent spellings compare equal.
pub fn normalize_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir()?.join(path) };
    let mut out = PathBuf::new();
    for comp in absolute.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    let text = out.to_string_lossy().into_owned();
    let stripped = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        text
    };
    Ok(PathBuf::from(stripped))
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

/// Verify that the caller may run `ych lockdown`, `ych unlock` or `ych panic`
/// for the state directory `state_dir` (already resolved to an absolute path
/// by the caller). See the module docs: the mode from `service.json` (missing
/// means `service`, unknown is refused and the other mode is never tried),
/// the installed definition's account, the caller's token SID and both state
/// paths (`service.json`, the caller's and the one the installed
/// `--daemon-config` config resolves to) must all agree. Any failure is an
/// error and the caller refuses before writing.
///
/// `load_state_dir` parses a daemon config file (the absolute path after
/// `--daemon-config` in the installed command line) by the daemon's own rules
/// and returns its resolved `state_dir`; `ych-cli` passes
/// `ych_server::DaemonConfig::load`.
pub fn check_service_account(
    state_dir: &Path,
    load_state_dir: &dyn Fn(&Path) -> io::Result<PathBuf>,
) -> io::Result<()> {
    check_service_account_with(state_dir, &installed_config, load_state_dir)
}

/// [`check_service_account`] with an injected configuration query
/// (`mode -> AccountConfig`) and state loader, for tests that do not touch the
/// SCM or the Task Scheduler. The query is called with `"service"` or
/// `"task"` only, matching `service.json`'s `mode`.
pub fn check_service_account_with<F>(
    state_dir: &Path,
    query: &F,
    load_state_dir: &dyn Fn(&Path) -> io::Result<PathBuf>,
) -> io::Result<()>
where
    F: Fn(&str) -> io::Result<AccountConfig>,
{
    let caller_state = normalize_path(state_dir)?;
    let record_path = caller_state.join(SERVICE_FILE);
    let record: ServiceIdentity =
        crate::read_json(&record_path).ok_or_else(|| invalid(format!("cannot read {}", record_path.display())))?;
    let mode = match record.mode.as_deref() {
        None | Some("service") => "service",
        Some("task") => "task",
        Some(other) => return Err(invalid(format!("service.json has unknown install mode {other:?}"))),
    };
    let recorded_raw = PathBuf::from(&record.state_dir);
    if !recorded_raw.is_absolute() {
        return Err(invalid("service.json state_dir is not an absolute path"));
    }
    let recorded_state = normalize_path(&recorded_raw)?;
    if !same_path(&recorded_state, &caller_state) {
        return Err(invalid("caller state path does not match service.json"));
    }
    let recorded_sid = account_sid(&record.sid)?;
    let installed = query(mode)?;
    let installed_sid = account_sid(&installed.account)?;
    if installed_sid != recorded_sid {
        return Err(invalid(format!("installed {mode} account SID does not match service.json")));
    }
    let caller_sid = current_user_sid()?;
    if caller_sid != recorded_sid {
        return Err(invalid("caller token SID does not match the installed account"));
    }
    let config_path = daemon_config_from_image_path(&installed.command_line)?;
    if !config_path.is_absolute() {
        return Err(invalid("installed --daemon-config path is not absolute"));
    }
    let installed_state = normalize_path(&load_state_dir(&config_path)?)?;
    if !same_path(&installed_state, &recorded_state) {
        return Err(invalid("installed config state_dir does not match service.json"));
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    fn temp_dir(tag: &str) -> io::Result<PathBuf> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ych-account-{tag}-{}-{}-{}", std::process::id(), crate::now_ms(), n));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn other_sid(current: &str) -> String {
        let last = current.rsplit('-').next().and_then(|n| n.parse::<u64>().ok()).unwrap_or(0);
        let prefix = current.rsplit_once('-').map(|(p, _)| p).unwrap_or(current);
        format!("{prefix}-{}", last.wrapping_add(1))
    }

    struct Fixture {
        root: PathBuf,
        state: PathBuf,
        config: PathBuf,
        sid: String,
        start_name: String,
        binary_path: String,
    }

    impl Fixture {
        fn new(tag: &str) -> io::Result<Self> {
            let root = temp_dir(tag)?;
            let host = root.join("host");
            let state = host.join("state");
            std::fs::create_dir_all(&state)?;
            let config = host.join("daemon.toml");
            let sid = current_user_sid()?;
            let start_name = account_name_for_sid(&sid)?;
            let binary_path =
                format!("\"C:\\Program Files\\ych\\ych.exe\" daemon --service {}", daemon_config_arg(&config));
            let fx = Self { root, state, config, sid, start_name, binary_path };
            fx.write_record(&fx.sid, &normalize_path(&fx.state)?)?;
            Ok(fx)
        }

        fn write_record(&self, sid: &str, state_dir: &Path) -> io::Result<()> {
            self.write_record_with_mode(sid, state_dir, None)
        }

        fn write_record_with_mode(&self, sid: &str, state_dir: &Path, mode: Option<&str>) -> io::Result<()> {
            let mut map = serde_json::Map::new();
            map.insert("sid".to_owned(), json!(sid));
            map.insert("state_dir".to_owned(), json!(state_dir.to_string_lossy()));
            if let Some(mode) = mode {
                map.insert("mode".to_owned(), json!(mode));
            }
            std::fs::write(self.state.join(SERVICE_FILE), serde_json::to_vec(&map)?)
        }

        fn remove_record(&self) -> io::Result<()> {
            match std::fs::remove_file(self.state.join(SERVICE_FILE)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                other => other,
            }
        }

        fn check_with(
            &self,
            state: &Path,
            start_name: &str,
            binary_path: &str,
            load_state_dir: &dyn Fn(&Path) -> io::Result<PathBuf>,
        ) -> io::Result<()> {
            let account = AccountConfig { account: start_name.to_owned(), command_line: binary_path.to_owned() };
            self.check_mode_with("service", &account, state, load_state_dir)
        }

        fn check_mode_with(
            &self,
            expected_mode: &str,
            installed: &AccountConfig,
            state: &Path,
            load_state_dir: &dyn Fn(&Path) -> io::Result<PathBuf>,
        ) -> io::Result<()> {
            let installed = installed.clone();
            check_service_account_with(
                state,
                &|mode| {
                    assert_eq!(mode, expected_mode);
                    Ok(installed.clone())
                },
                load_state_dir,
            )
        }

        fn task_command_line(&self, config: &Path) -> String {
            format!("\"C:\\Program Files\\ych\\ych.exe\" daemon --task {}", daemon_config_arg(config))
        }

        fn check_task(&self, config: &Path) -> io::Result<()> {
            let account = AccountConfig { account: self.sid.clone(), command_line: self.task_command_line(config) };
            self.check_mode_with("task", &account, &self.state, &|_path| Ok(self.state.clone()))
        }

        fn check_in(&self, state: &Path, start_name: &str, binary_path: &str) -> io::Result<()> {
            self.check_with(state, start_name, binary_path, &|_path| Ok(self.state.clone()))
        }

        fn check(&self) -> io::Result<()> {
            self.check_in(&self.state, &self.start_name, &self.binary_path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// spec §12.3 "Accounts": `account_sid` resolves the current account
    /// (name and SID-string spellings) to the token SID, and LocalSystem
    /// spellings to `S-1-5-18`.
    #[test]
    fn account_sid_resolves_current_account_and_system() -> io::Result<()> {
        let sid = current_user_sid()?;
        let name = account_name_for_sid(&sid)?;
        assert_eq!(account_sid(&name)?, sid, "account name {name:?} must resolve to the token SID");
        assert_eq!(account_sid(&sid)?, sid, "the SID string must normalize to itself");
        assert_eq!(account_sid("LocalSystem")?, "S-1-5-18");
        assert_eq!(account_sid("SYSTEM")?, "S-1-5-18");
        assert_eq!(account_sid("NT AUTHORITY\\SYSTEM")?, "S-1-5-18");
        assert!(account_sid("no-such-account-ych-test").is_err());
        assert!(account_sid("S-1-not-a-sid").is_err());
        Ok(())
    }

    /// spec §12.3 "Accounts": the SCM reports a local service account as
    /// `.\name`; it resolves to the same SID as `COMPUTER\name`.
    #[test]
    fn account_sid_resolves_dot_prefixed_local_account() -> io::Result<()> {
        assert!(account_sid(".\\").is_err());
        assert!(account_sid(".\\no-such-account-ych-test").is_err());
        assert!(account_sid(".\\a\\b").is_err());
        let sid = current_user_sid()?;
        let name = account_name_for_sid(&sid)?;
        match name.split_once('\\') {
            Some((domain, user)) if domain.eq_ignore_ascii_case(&computer_name()?) => {
                assert_eq!(account_sid(&format!(".\\{user}"))?, sid);
            }
            _ => eprintln!("skipped: the current account is not a local account"),
        }
        Ok(())
    }

    /// `daemon_config_arg` and `daemon_config_from_image_path` round-trip
    /// with spaces and non-ASCII paths; a missing or duplicate flag is an
    /// error.
    #[test]
    fn daemon_config_arg_round_trips() -> io::Result<()> {
        for path in
            [r"C:\Program Files\ych\daemon.toml", r"C:\Users\张三\AppData\Local\ych\daemon.toml", r"C:\dir\daemon.toml"]
        {
            let line =
                format!("\"C:\\Program Files\\ych\\ych.exe\" daemon --service {}", daemon_config_arg(Path::new(path)));
            assert_eq!(daemon_config_from_image_path(&line)?, Path::new(path));
        }
        let line =
            format!("\"C:\\x\\ych.exe\" daemon --service {}", daemon_config_arg(Path::new(r"C:\a b\daemon.toml")));
        let args = split_command_line(&line)?;
        assert_eq!(args[0], r"C:\x\ych.exe");
        assert_eq!(args[3], "--daemon-config");
        assert_eq!(args[4], r"C:\a b\daemon.toml");
        assert!(daemon_config_from_image_path("\"C:\\x\\ych.exe\" daemon --service").is_err());
        assert!(daemon_config_from_image_path("\"C:\\x\\ych.exe\" --daemon-config").is_err());
        assert!(
            daemon_config_from_image_path("\"C:\\x\\ych.exe\" --daemon-config a.toml --daemon-config b.toml").is_err()
        );
        Ok(())
    }

    /// spec §12.3 "Accounts"/"Lockdown": a consistent fixture passes — the
    /// service account name resolves to the `service.json` SID, the loader
    /// returns the same state (also with a non-normalized spelling), and the
    /// token SID matches. `run_as` is never consulted.
    #[test]
    fn identity_check_accepts_consistent_fixture() -> io::Result<()> {
        let fx = Fixture::new("ok")?;
        fx.check()?;
        // A non-normalized spelling of the caller's state path resolves to the same path.
        let odd = fx.state.join("..").join("state");
        fx.check_in(&odd, &fx.start_name, &fx.binary_path)?;
        // A non-normalized loader result (and a verbatim `\\?\` spelling) resolves to the same path.
        let dotdot = fx.state.join("..").join("state");
        fx.check_with(&fx.state, &fx.start_name, &fx.binary_path, &|_path| Ok(dotdot.clone()))?;
        let verbatim = PathBuf::from(format!(r"\\?\{}", normalize_path(&fx.state)?.display()));
        fx.check_with(&fx.state, &fx.start_name, &fx.binary_path, &|_path| Ok(verbatim.clone()))?;
        Ok(())
    }

    /// spec §12.3 "Accounts": a missing, corrupt or mismatched `service.json`,
    /// a different start-name SID, a different caller SID, a different state
    /// path in `service.json` or at the caller fail (the caller refuses before
    /// writing).
    #[test]
    fn identity_check_rejects_mismatches() -> io::Result<()> {
        // service.json SID is not the current token SID.
        let fx = Fixture::new("sid-record")?;
        fx.write_record(&other_sid(&fx.sid), &normalize_path(&fx.state)?)?;
        assert!(fx.check().is_err(), "a different SID in service.json must be refused");
        fx.write_record(&fx.sid, &normalize_path(&fx.state)?)?;
        fx.check()?;

        // start_name resolves to another SID.
        let other_start = if fx.sid == "S-1-5-19" { "S-1-5-18" } else { "S-1-5-19" };
        assert!(
            fx.check_in(&fx.state, other_start, &fx.binary_path).is_err(),
            "a different service account must be refused"
        );

        // Missing or corrupt service.json.
        fx.remove_record()?;
        assert!(fx.check().is_err(), "missing service.json must be refused");
        std::fs::write(fx.state.join(SERVICE_FILE), b"not json")?;
        assert!(fx.check().is_err(), "corrupt service.json must be refused");
        std::fs::write(fx.state.join(SERVICE_FILE), br#"{"sid":"S-1-5-18"}"#)?;
        assert!(fx.check().is_err(), "service.json without state_dir must be refused");
        fx.write_record(&fx.sid, &normalize_path(&fx.state)?)?;
        fx.check()?;

        // Same SID, service.json state_dir is another absolute path.
        let other_state = fx.root.join("other-state");
        std::fs::create_dir_all(&other_state)?;
        fx.write_record(&fx.sid, &normalize_path(&other_state)?)?;
        assert!(fx.check().is_err(), "a different state_dir in service.json must be refused");

        // Relative state_dir in service.json is malformed.
        std::fs::write(
            fx.state.join(SERVICE_FILE),
            serde_json::to_vec(&json!({ "sid": fx.sid, "state_dir": "state" }))?,
        )?;
        assert!(fx.check().is_err(), "a relative state_dir in service.json must be refused");
        fx.write_record(&fx.sid, &normalize_path(&fx.state)?)?;
        fx.check()?;

        // The caller's state dir differs from the one in service.json (for
        // example a copy of the config or of service.json elsewhere).
        let caller_elsewhere = fx.root.join("caller-state");
        std::fs::create_dir_all(&caller_elsewhere)?;
        std::fs::copy(fx.state.join(SERVICE_FILE), caller_elsewhere.join(SERVICE_FILE))?;
        assert!(
            fx.check_in(&caller_elsewhere, &fx.start_name, &fx.binary_path).is_err(),
            "caller path mismatch must be refused"
        );
        Ok(())
    }

    /// spec §12.3 "Accounts": the service config is parsed by the injected
    /// `load_state_dir` (daemon rules); the path passed to it must be the
    /// `--daemon-config` value from ImagePath, and its result must normalize
    /// to the recorded state path. Another path or a loader error is refused;
    /// a missing or relative `--daemon-config` and a failed query are refused
    /// without calling the loader.
    #[test]
    fn identity_check_rejects_service_config_and_path_mismatches() -> io::Result<()> {
        let fx = Fixture::new("config")?;
        fx.check()?;

        // The loader gets exactly the `--daemon-config` path from the ImagePath.
        let seen = RefCell::new(None);
        fx.check_with(&fx.state, &fx.start_name, &fx.binary_path, &|path: &Path| {
            *seen.borrow_mut() = Some(path.to_path_buf());
            Ok(fx.state.clone())
        })?;
        assert_eq!(seen.into_inner().as_deref(), Some(fx.config.as_path()), "loader path must be the ImagePath config");

        // The service's config resolves state_dir to another absolute path.
        let other_state = fx.root.join("other-state");
        std::fs::create_dir_all(&other_state)?;
        assert!(
            fx.check_with(&fx.state, &fx.start_name, &fx.binary_path, &|_path| Ok(other_state.clone())).is_err(),
            "different absolute state must be refused"
        );

        // A relative state_dir resolving elsewhere.
        assert!(
            fx.check_with(&fx.state, &fx.start_name, &fx.binary_path, &|_path| Ok(PathBuf::from("../elsewhere")))
                .is_err(),
            "different relative state must be refused"
        );

        // The loader fails (missing, unreadable or malformed config).
        for msg in ["missing config", "malformed config"] {
            assert!(
                fx.check_with(&fx.state, &fx.start_name, &fx.binary_path, &|_path| Err(invalid(msg))).is_err(),
                "a loader error ({msg}) must be refused"
            );
        }

        // ImagePath without --daemon-config: refused without calling the loader.
        let untouched = |_path: &Path| -> io::Result<PathBuf> { panic!("load_state_dir must not be called") };
        assert!(
            fx.check_with(&fx.state, &fx.start_name, "\"C:\\ych\\ych.exe\" daemon --service", &untouched).is_err(),
            "ImagePath without --daemon-config must be refused"
        );

        // A relative --daemon-config path is refused without calling the loader.
        let rel_bin = "\"C:\\ych\\ych.exe\" --daemon-config daemon.toml";
        assert!(
            fx.check_with(&fx.state, &fx.start_name, rel_bin, &untouched).is_err(),
            "relative --daemon-config must be refused"
        );

        // The query itself fails: refused without calling the loader.
        let err =
            check_service_account_with(&fx.state, &|_name: &str| Err(io::Error::other("SCM query failed")), &untouched);
        assert!(err.is_err(), "a failed service_config query must be refused");
        Ok(())
    }

    /// spec §12.3 "Accounts"/"Task mode": `service.json`'s `mode` selects the
    /// only definition consulted. `task` reads the task's principal `UserId`
    /// (a SID string is accepted) and its action's `Command` + `Arguments`;
    /// a missing `mode` means `service`; an unknown `mode` is refused without
    /// querying anything; a missing task is refused even when a service
    /// exists — the other mode is never tried as a fallback.
    #[test]
    fn identity_check_task_mode_never_falls_back() -> io::Result<()> {
        let fx = Fixture::new("task")?;
        let state = normalize_path(&fx.state)?;

        // mode = task: only "task" is queried; the principal is a SID string.
        fx.write_record_with_mode(&fx.sid, &state, Some("task"))?;
        let task = AccountConfig { account: fx.sid.clone(), command_line: fx.task_command_line(&fx.config) };
        let service = AccountConfig { account: fx.sid.clone(), command_line: fx.binary_path.clone() };
        let calls = RefCell::new(Vec::new());
        check_service_account_with(
            &fx.state,
            &|mode| {
                calls.borrow_mut().push(mode.to_owned());
                match mode {
                    "task" => Ok(task.clone()),
                    "service" => Ok(service.clone()),
                    other => Err(invalid(format!("unexpected mode {other}"))),
                }
            },
            &|path| {
                assert_eq!(path, fx.config.as_path(), "the loader gets the task action's --daemon-config");
                Ok(fx.state.clone())
            },
        )?;
        assert_eq!(*calls.borrow(), vec!["task".to_owned()], "task mode must query only the task");
        fx.check_task(&fx.config)?;

        // A task account resolving to another SID is refused.
        let other_start = if fx.sid == "S-1-5-19" { "S-1-5-18" } else { "S-1-5-19" };
        let wrong_account = AccountConfig { account: other_start.to_owned(), command_line: task.command_line.clone() };
        assert!(
            fx.check_mode_with("task", &wrong_account, &fx.state, &|_path| Ok(fx.state.clone())).is_err(),
            "a task principal with another SID must be refused"
        );

        // A task whose action has no absolute --daemon-config is refused
        // without calling the loader.
        let untouched = |_path: &Path| -> io::Result<PathBuf> { panic!("load_state_dir must not be called") };
        let rel = AccountConfig {
            account: fx.sid.clone(),
            command_line: "\"C:\\ych\\ych.exe\" daemon --task --daemon-config daemon.toml".to_owned(),
        };
        assert!(
            fx.check_mode_with("task", &rel, &fx.state, &untouched).is_err(),
            "a relative --daemon-config in the task action must be refused"
        );
        let missing =
            AccountConfig { account: fx.sid.clone(), command_line: "\"C:\\ych\\ych.exe\" daemon --task".to_owned() };
        assert!(
            fx.check_mode_with("task", &missing, &fx.state, &untouched).is_err(),
            "a task action without --daemon-config must be refused"
        );

        // The task does not exist: refused even though the service definition
        // would be consistent; "service" is never queried.
        let calls = RefCell::new(Vec::new());
        let missing_task = check_service_account_with(
            &fx.state,
            &|mode| -> io::Result<AccountConfig> {
                calls.borrow_mut().push(mode.to_owned());
                match mode {
                    "task" => Err(invalid("task \\ych does not exist")),
                    "service" => Ok(service.clone()),
                    other => Err(invalid(format!("unexpected mode {other}"))),
                }
            },
            &untouched,
        );
        assert!(missing_task.is_err(), "a missing task must be refused, not answered by the service");
        assert_eq!(*calls.borrow(), vec!["task".to_owned()], "the other mode must never be consulted");

        // An unknown mode is refused before any query.
        fx.write_record_with_mode(&fx.sid, &state, Some("bogus"))?;
        let err = check_service_account_with(
            &fx.state,
            &|mode| -> io::Result<AccountConfig> { panic!("query must not run for unknown mode {mode}") },
            &untouched,
        );
        assert!(err.is_err(), "an unknown mode must be refused");

        // A missing mode means service and queries only the service.
        fx.write_record(&fx.sid, &state)?;
        let calls = RefCell::new(Vec::new());
        check_service_account_with(
            &fx.state,
            &|mode| {
                calls.borrow_mut().push(mode.to_owned());
                Ok(service.clone())
            },
            &|_path| Ok(fx.state.clone()),
        )?;
        assert_eq!(*calls.borrow(), vec!["service".to_owned()], "a missing mode means service");

        // An explicit "service" mode queries only the service.
        fx.write_record_with_mode(&fx.sid, &state, Some("service"))?;
        calls.borrow_mut().clear();
        check_service_account_with(
            &fx.state,
            &|mode| {
                calls.borrow_mut().push(mode.to_owned());
                Ok(service.clone())
            },
            &|_path| Ok(fx.state.clone()),
        )?;
        assert_eq!(*calls.borrow(), vec!["service".to_owned()]);
        Ok(())
    }

    /// The base64 codec and UTF-16LE encoding used for the PowerShell
    /// `-EncodedCommand` and the task XML query output; an unknown mode makes
    /// `installed_config` fail without touching the system.
    #[test]
    fn base64_utf16_and_unknown_mode() {
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
        assert_eq!(base64_encode(&utf16le("A")), "QQA=");
        for sample in [&b""[..], b"a", b"ab", b"abc", b"abcd", b"task\0\0xml", "配置 目录".as_bytes()] {
            let encoded = base64_encode(sample);
            assert_eq!(base64_decode(&encoded).ok().as_deref(), Some(sample), "round-trip {encoded}");
        }
        assert!(base64_decode("aGVsbG8").is_err());
        assert!(base64_decode("aGVsbG8=!!").is_err());
        assert!(base64_decode("=").is_err());
        assert!(installed_config("bogus").is_err(), "an unknown install mode must be refused");
    }
}
