//! W-06: Windows service, install/uninstall scripts and guidance
//! (spec §12.3 "Accounts", "Lockdown"; ADR-0015, ADR-0017 items 1 and 6).
//!
//! Each test names the sentence of the spec it checks. The service tests
//! install a temporary `ych` service under the current runner account (never
//! LocalSystem) and only run when `GITHUB_ACTIONS=true` or
//! `YCH_TEST_SERVICE=1`; otherwise they print one line and skip.
//!
//! On CI (`GITHUB_ACTIONS=true`) the runner account has no known password,
//! so the first service test resets the current runner account's password to a
//! random value with `NetUserSetInfo` (level 1003) and grants
//! `SeServiceLogonRight`. Locally (`YCH_TEST_SERVICE=1`) the password is
//! read from `YCH_TEST_SERVICE_PASSWORD` and never changed.

use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ych_platform::windows::account::{
    SERVICE_FILE, SERVICE_NAME, account_name_for_sid, account_sid, daemon_config_arg, daemon_config_from_image_path,
    normalize_path, query_service_config, split_command_line,
};
use ych_platform::windows::acl::{is_private_root, prepare_private_root};
use ych_platform::windows::security::current_user_sid;
use ych_platform::windows::service::test_support as svc;
use ych_platform::{EXIT_FILE, ExitInfo, PID_FILE, PidInfo};

use super::harness::{R, Res, YCH, err_code};

const STATE_STOPPED: u32 = 1;
const STATE_START_PENDING: u32 = 2;
const STATE_STOP_PENDING: u32 = 3;
const STATE_RUNNING: u32 = 4;

/// Service tests share the one service name `ych`, so they run one at a time.
pub(super) fn service_lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
}

static SERVICE_CREDS: OnceLock<Result<String, String>> = OnceLock::new();

/// The service account's password for installing the test service, or `None`
/// when the service tests must skip (prints one line).
pub(super) fn service_password() -> Option<String> {
    let ci = std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true");
    let local = std::env::var("YCH_TEST_SERVICE").is_ok_and(|v| v == "1");
    if !ci && !local {
        eprintln!("skipping service test: set GITHUB_ACTIONS=true (CI) or YCH_TEST_SERVICE=1 (local) to run");
        return None;
    }
    match SERVICE_CREDS.get_or_init(|| init_credentials(ci)) {
        Ok(password) => Some(password.clone()),
        Err(message) if ci => panic!("CI service credential setup failed: {message}"),
        Err(message) => {
            eprintln!("skipping service test: {message}");
            None
        }
    }
}

fn init_credentials(ci: bool) -> Result<String, String> {
    let sid = current_user_sid().map_err(|e| format!("current user SID: {e}"))?;
    if ci {
        let username = std::env::var("USERNAME").map_err(|e| format!("USERNAME: {e}"))?;
        let password = random_password();
        // Never print the password and never pass it on a command line.
        svc::net_user_set_password(&username, &password)
            .map_err(|e| format!("NetUserSetInfo(level 1003) for {username}: {e}"))?;
        grant_logon_right(&sid).map_err(|e| format!("grant SeServiceLogonRight: {e}"))?;
        Ok(password)
    } else {
        let password = std::env::var("YCH_TEST_SERVICE_PASSWORD")
            .map_err(|_| "YCH_TEST_SERVICE_PASSWORD is not set".to_owned())?;
        if password.is_empty() {
            return Err("YCH_TEST_SERVICE_PASSWORD is empty".to_owned());
        }
        if svc::service_exists(SERVICE_NAME) {
            return Err(format!("service {SERVICE_NAME} already exists (local run skips)"));
        }
        grant_logon_right(&sid).map_err(|e| format!("grant SeServiceLogonRight: {e}"))?;
        Ok(password)
    }
}

/// A random account password (upper, lower, digit, symbol; 24 chars) from
/// time, pid and a counter without extra dependencies.
fn random_password() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mut state = (nanos as u64)
        ^ ((nanos >> 64) as u64).rotate_left(17)
        ^ (u64::from(std::process::id()) << 32)
        ^ COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut next = move || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGIT: &[u8] = b"23456789";
    const SYMBOL: &[u8] = b"!@#%_-+";
    let mut out = vec![
        LOWER[(next() % LOWER.len() as u64) as usize],
        UPPER[(next() % UPPER.len() as u64) as usize],
        DIGIT[(next() % DIGIT.len() as u64) as usize],
        SYMBOL[(next() % SYMBOL.len() as u64) as usize],
    ];
    let all: Vec<u8> = LOWER.iter().chain(UPPER).chain(DIGIT).chain(SYMBOL).copied().collect();
    while out.len() < 24 {
        out.push(all[(next() % all.len() as u64) as usize]);
    }
    for i in (1..out.len()).rev() {
        let j = (next() % (i as u64 + 1)) as usize;
        out.swap(i, j);
    }
    String::from_utf8(out).unwrap_or_else(|_| "Ych!Test9Passw0rdAbcd".to_owned())
}

/// Grant `SeServiceLogonRight` to `sid` with `LsaOpenPolicy` +
/// `LsaAddAccountRights` (the same call the install script embeds).
fn grant_logon_right(sid: &str) -> Res<()> {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "ych-w06-grant-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir)?;
    let script = dir.join("grant.ps1");
    let body = format!(
        r#"$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class YchW06Grant {{
  [StructLayout(LayoutKind.Sequential)] public struct LSA_UNICODE_STRING {{ public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }}
  [StructLayout(LayoutKind.Sequential)] public struct LSA_OBJECT_ATTRIBUTES {{ public uint Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }}
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern uint LsaOpenPolicy(IntPtr systemName, ref LSA_OBJECT_ATTRIBUTES attrs, uint access, out IntPtr policy);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern uint LsaAddAccountRights(IntPtr policy, IntPtr sid, ref LSA_UNICODE_STRING rights, uint count);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern uint LsaEnumerateAccountRights(IntPtr policy, IntPtr sid, out IntPtr rights, out uint count);
  [DllImport("advapi32.dll")] static extern uint LsaFreeMemory(IntPtr p);
  [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr policy);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] static extern bool ConvertStringSidToSidW(string sid, out IntPtr psid);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr h);
  public static string Ensure(string sid) {{
    IntPtr psid;
    if (!ConvertStringSidToSidW(sid, out psid)) return "ConvertStringSidToSid failed " + Marshal.GetLastWin32Error();
    var attrs = new LSA_OBJECT_ATTRIBUTES();
    IntPtr policy;
    uint st = LsaOpenPolicy(IntPtr.Zero, ref attrs, 0x000F0FFF, out policy);
    if (st != 0) {{ LocalFree(psid); return "LsaOpenPolicy failed 0x" + st.ToString("X"); }}
    string err = null;
    IntPtr rights; uint count;
    uint enumSt = LsaEnumerateAccountRights(policy, psid, out rights, out count);
    bool has = false;
    if (enumSt == 0) {{
      int size = Marshal.SizeOf(typeof(LSA_UNICODE_STRING));
      for (uint i = 0; i < count; i++) {{
        var u = (LSA_UNICODE_STRING)Marshal.PtrToStructure(new IntPtr(rights.ToInt64() + (long)i * size), typeof(LSA_UNICODE_STRING));
        string s = Marshal.PtrToStringUni(u.Buffer, u.Length / 2);
        if (s == "SeServiceLogonRight") has = true;
      }}
      LsaFreeMemory(rights);
    }}
    if (!has) {{
      string rightName = "SeServiceLogonRight";
      var right = new LSA_UNICODE_STRING();
      right.Buffer = Marshal.StringToHGlobalUni(rightName);
      right.Length = (ushort)(rightName.Length * 2);
      right.MaximumLength = (ushort)(right.Length + 2);
      st = LsaAddAccountRights(policy, psid, ref right, 1);
      Marshal.FreeHGlobal(right.Buffer);
      if (st != 0) err = "LsaAddAccountRights failed 0x" + st.ToString("X");
    }}
    LsaClose(policy);
    LocalFree(psid);
    return err ?? "";
  }}
}}
'@
$msg = [YchW06Grant]::Ensure('{sid}')
if ($msg) {{ [Console]::Error.WriteLine($msg); exit 1 }}
"#
    );
    fs::write(&script, body.as_bytes())?;
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .output()?;
    let _ = fs::remove_dir_all(&dir);
    if !out.status.success() {
        return Err(format!(
            "grant script failed ({}): {} {}",
            out.status,
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    Ok(())
}

pub(super) fn free_port() -> Res<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// Readable test config directory (the temporary standard user in
/// `other_account_commands_refused` must be able to read `daemon.toml`; the
/// private state root keeps its own protected DACL and is not widened).
fn public_dir(tag: &str) -> Res<PathBuf> {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = PathBuf::from(r"C:\Users\Public").join(format!(
        "ych-w06-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let out = Command::new("icacls").arg(&dir).args(["/grant", "*S-1-5-32-545:(OI)(CI)R"]).output()?;
    if !out.status.success() {
        return Err(format!("icacls /grant failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(dir)
}

pub(super) fn keygen(dir: &Path, name: &str) -> Res<String> {
    fs::create_dir_all(dir)?;
    let out = Command::new(YCH).args(["keygen", "--name", name, "--out"]).arg(dir).output()?;
    if !out.status.success() {
        return Err(format!("keygen failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

struct ServiceFixture {
    dir: PathBuf,
    config: PathBuf,
    state: PathBuf,
    client_config: PathBuf,
    port: u16,
    service_installed: bool,
}

impl ServiceFixture {
    fn new(tag: &str) -> Res<Self> {
        let dir = public_dir(tag)?;
        let host = dir.join("host");
        let client = dir.join("client");
        let host_fp = keygen(&host, "host")?;
        let client_fp = keygen(&client, "client")?;
        fs::write(host.join("authorized_clients"), format!("{client_fp} name=test role=admin\n"))?;
        let port = free_port()?;
        let config = host.join("daemon.toml");
        let toml = format!(
            "name = \"t\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
             authorized_clients = \"authorized_clients\"\n\n[[listen]]\naddr = \"127.0.0.1:{port}\"\n"
        );
        fs::write(&config, toml)?;
        let client_config = client.join("config.toml");
        fs::write(
            &client_config,
            format!(
                "budget_s = 60\ncert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n\
                 [hosts.t]\nurl = \"https://127.0.0.1:{port}\"\nfp = \"{host_fp}\"\n"
            ),
        )?;
        let state = host.join("state");
        prepare_private_root(&state)?;
        assert!(is_private_root(&state)?, "test state root must be private and protected");
        let fx = Self { dir, config, state, client_config, port, service_installed: false };
        fx.write_identity()?;
        Ok(fx)
    }

    /// Write the test identity record: `sid` is the current token SID and
    /// `state_dir` the resolved absolute state path (inherits the private root).
    fn write_identity(&self) -> Res<()> {
        let record = json!({
            "sid": current_user_sid()?,
            "state_dir": normalize_path(&self.state)?.to_string_lossy(),
        });
        fs::write(self.state.join(SERVICE_FILE), serde_json::to_vec(&record)?)?;
        Ok(())
    }

    fn binary_path(&self) -> String {
        format!("\"{YCH}\" daemon --service {}", daemon_config_arg(&self.config))
    }

    fn install(&mut self, password: &str) -> R {
        let start_name = account_name_for_sid(&current_user_sid()?)?;
        svc::create_service(SERVICE_NAME, "Yichuan daemon (ych test)", &self.binary_path(), &start_name, password)?;
        self.service_installed = true;
        Ok(())
    }

    fn call(&self, op: &str, args: &Value) -> Res<Value> {
        let input = serde_json::to_vec(args)?;
        let mut child = Command::new(YCH)
            .env("YCH_CONFIG", &self.client_config)
            .args(["--json", "call", "t", op])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(&input)?;
        }
        let out = child.wait_with_output()?;
        serde_json::from_slice(&out.stdout).map_err(|e| {
            format!(
                "bad JSON from {op}: {e}: {} / {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .into()
        })
    }

    fn ych_client(&self, args: &[&str]) -> Res<Output> {
        Ok(Command::new(YCH).env("YCH_CONFIG", &self.client_config).args(args).output()?)
    }

    fn log_text(&self) -> Res<String> {
        let bytes = fs::read(self.state.join("ychd.log")).unwrap_or_default();
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

impl Drop for ServiceFixture {
    fn drop(&mut self) {
        if self.service_installed {
            if let Ok(status) = svc::service_status(SERVICE_NAME)
                && matches!(status.state, STATE_RUNNING | STATE_START_PENDING | STATE_STOP_PENDING)
            {
                let _ = svc::stop_service(SERVICE_NAME);
                let _ = wait_state(&[STATE_STOPPED], Duration::from_secs(30));
            }
            let _ = svc::delete_service(SERVICE_NAME);
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline && svc::service_exists(SERVICE_NAME) {
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = clear_service_environment();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn wait_state(want: &[u32], within: Duration) -> Res<svc::ScmStatus> {
    let deadline = Instant::now() + within;
    let mut last = None;
    loop {
        if let Ok(status) = svc::service_status(SERVICE_NAME) {
            if want.contains(&status.state) {
                return Ok(status);
            }
            last = Some(status);
        }
        if Instant::now() >= deadline {
            return Err(format!("service status did not reach {want:?} within {within:?}; last {last:?}").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn sc_exe(args: &[&str]) -> Res<Output> {
    Ok(Command::new("sc.exe").args(args).output()?)
}

/// spec §12.3 "Accounts": "ychd runs as a Windows service under the host
/// owner's account" and "Install records the service account's SID and the
/// absolute state path in `service.json` under the service's own state root".
/// The temporary service is installed under the current runner account (never
/// LocalSystem); it reaches `Running` within 30 s, answers `whoami`, and stops
/// within 30 s leaving `shutting down` in `ychd.log`. `QueryServiceConfigW`
/// returns the install `--daemon-config` and the start name resolves to the
/// SID recorded in `service.json`.
#[test]
fn service_starts_and_stops() -> R {
    let _serial = service_lock();
    let Some(password) = service_password() else { return Ok(()) };
    let mut fx = ServiceFixture::new("starts")?;
    fx.install(&password)?;

    svc::start_service(SERVICE_NAME)?;
    let running = wait_state(&[STATE_RUNNING], Duration::from_secs(30))?;
    assert_eq!(running.state, STATE_RUNNING);

    // `query_service_config` (QueryServiceConfigW) returns the real SCM
    // values; the ImagePath --daemon-config is the test config and the start
    // name resolves to the SID recorded in service.json.
    let scm = query_service_config(SERVICE_NAME)?;
    eprintln!("SCM service config: start_name={:?} binary_path={:?}", scm.start_name, scm.binary_path);
    assert_eq!(daemon_config_from_image_path(&scm.binary_path)?, fx.config, "ImagePath --daemon-config");
    let start_name = account_name_for_sid(&current_user_sid()?)?;
    assert_eq!(account_sid(&scm.start_name)?, account_sid(&start_name)?, "lpServiceStartName SID");
    let record: Value = serde_json::from_slice(&fs::read(fx.state.join(SERVICE_FILE))?)?;
    assert_eq!(record["sid"], current_user_sid()?, "service.json sid is the runner token SID");
    assert_eq!(account_sid(&scm.start_name)?, record["sid"].as_str().unwrap_or_default());
    assert_ne!(account_sid(&scm.start_name)?, "S-1-5-18", "CI must never run the service as LocalSystem");

    let whoami = fx.call("whoami", &json!({}))?;
    assert_eq!(whoami["host"], "t", "{whoami}");
    assert_eq!(whoami["proto"], "ych/1", "{whoami}");

    svc::stop_service(SERVICE_NAME)?;
    let stopped = wait_state(&[STATE_STOPPED], Duration::from_secs(30))?;
    assert_eq!(stopped.state, STATE_STOPPED);
    assert_eq!(stopped.win32_exit_code, 0, "a normal stop has no error: {stopped:?}");
    assert_eq!(stopped.service_exit_code, 0, "{stopped:?}");
    let log = fx.log_text()?;
    assert!(log.contains("shutting down"), "ychd.log must contain the shutdown line: {log}");
    Ok(())
}

/// spec §12.3 "Accounts": startup loads the config first; a corrupt
/// `daemon.toml` fails the service start before anything is created. The
/// service stops within 30 s, never reaches `Running`, and its `WIN32_EXIT_CODE`
/// / `SERVICE_EXIT_CODE` are non-zero.
#[test]
fn corrupt_config_never_runs() -> R {
    let _serial = service_lock();
    let Some(password) = service_password() else { return Ok(()) };
    let mut fx = ServiceFixture::new("corrupt")?;
    let _ = fs::remove_dir_all(&fx.state);
    fs::write(&fx.config, "name = \"t\"\nnot valid toml [[[\n")?;
    fx.install(&password)?;

    svc::start_service(SERVICE_NAME)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen_running = false;
    let stopped = loop {
        if let Ok(status) = svc::service_status(SERVICE_NAME) {
            if status.state == STATE_RUNNING {
                seen_running = true;
            }
            if status.state == STATE_STOPPED {
                break status;
            }
        }
        if Instant::now() >= deadline {
            return Err("corrupt config service did not stop within 30 s".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!seen_running, "a corrupt config must never reach Running");
    assert_eq!(stopped.state, STATE_STOPPED);
    assert_ne!(stopped.win32_exit_code, 0, "WIN32_EXIT_CODE must be non-zero: {stopped:?}");
    assert_ne!(stopped.service_exit_code, 0, "SERVICE_EXIT_CODE must be non-zero: {stopped:?}");
    // `sc.exe queryex` reports the same non-zero exit codes.
    let out = sc_exe(&["queryex", SERVICE_NAME])?;
    assert!(out.status.success(), "sc.exe queryex failed: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    let field = |label: &str| -> Res<u32> {
        let value = text
            .lines()
            .find_map(|line| line.trim().strip_prefix(label))
            .ok_or_else(|| format!("sc.exe queryex has no {label}: {text}"))?;
        let value = value.trim_start_matches(|c: char| c == ':' || c.is_whitespace());
        value
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u32>().ok())
            .ok_or_else(|| format!("sc.exe queryex {label} is not a number: {text}").into())
    };
    assert_eq!(field("WIN32_EXIT_CODE")?, stopped.win32_exit_code, "sc.exe WIN32_EXIT_CODE: {text}");
    assert_eq!(field("SERVICE_EXIT_CODE")?, stopped.service_exit_code, "sc.exe SERVICE_EXIT_CODE: {text}");
    assert!(!fx.state.exists(), "a failed start before prepare_private_root must not create the state root");
    Ok(())
}

fn start_service_and_wait() -> Res<()> {
    svc::start_service(SERVICE_NAME)?;
    wait_state(&[STATE_RUNNING], Duration::from_secs(30))?;
    Ok(())
}

fn wait_pid_file(fx: &ServiceFixture, job: &str, within: Duration) -> Res<PidInfo> {
    let path = fx.state.join("jobs").join(job).join(PID_FILE);
    let deadline = Instant::now() + within;
    loop {
        if let Ok(bytes) = fs::read(&path)
            && let Ok(pid) = serde_json::from_slice::<PidInfo>(&bytes)
        {
            return Ok(pid);
        }
        if Instant::now() >= deadline {
            return Err(format!("{job} wrote no pid.json within {within:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_exit_file(fx: &ServiceFixture, job: &str, within: Duration) -> Res<ExitInfo> {
    let path = fx.state.join("jobs").join(job).join(EXIT_FILE);
    let deadline = Instant::now() + within;
    loop {
        if let Ok(bytes) = fs::read(&path)
            && let Ok(exit) = serde_json::from_slice::<ExitInfo>(&bytes)
        {
            return Ok(exit);
        }
        if Instant::now() >= deadline {
            return Err(format!("{job} wrote no exit.json within {within:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn local_command(_fx: &ServiceFixture, op: &str, config: &Path) -> Res<Output> {
    Ok(Command::new(YCH)
        .args([op, "--daemon-config"])
        .arg(config)
        .env_remove("YCH_TEST_SERVICE_CONFIG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?)
}

fn journal_bytes(fx: &ServiceFixture) -> Res<Option<Vec<u8>>> {
    match fs::read(fx.state.join("journal").join("journal.jsonl")) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// spec §12.3 "Accounts"/"Lockdown": a refused local command exits 1 with the
/// fixed line (no account name) and leaves the lock file and journal unchanged.
fn assert_refused(fx: &ServiceFixture, op: &str, config: &Path) -> R {
    let before_lock = fx.state.join("lockdown").exists();
    let before_journal = journal_bytes(fx)?;
    let out = local_command(fx, op, config)?;
    assert_eq!(out.status.code(), Some(1), "ych {op} stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!("ych {op}: refused: this command must be run as the service account\n"),
        "ych {op} must print the fixed refused line"
    );
    assert_eq!(fx.state.join("lockdown").exists(), before_lock, "a refused {op} must not change the lock file");
    assert_eq!(journal_bytes(fx)?, before_journal, "a refused {op} must not change the journal");
    Ok(())
}

fn assert_refused_all(fx: &ServiceFixture, config: &Path) -> R {
    for op in ["lockdown", "unlock", "panic"] {
        assert_refused(fx, op, config)?;
    }
    Ok(())
}

fn write_record(fx: &ServiceFixture, sid: &str, state_dir: &str) -> Res<()> {
    let record = json!({ "sid": sid, "state_dir": state_dir });
    fs::write(fx.state.join(SERVICE_FILE), serde_json::to_vec(&record)?)?;
    Ok(())
}

fn set_service_environment(entry: &str) -> Res<()> {
    let out = Command::new("reg.exe")
        .args([
            "add",
            r"HKLM\SYSTEM\CurrentControlSet\Services\ych",
            "/v",
            "Environment",
            "/t",
            "REG_MULTI_SZ",
            "/d",
            entry,
            "/f",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "reg add Environment failed: {} {}",
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    Ok(())
}

fn clear_service_environment() -> Res<()> {
    let out = Command::new("reg.exe")
        .args(["delete", r"HKLM\SYSTEM\CurrentControlSet\Services\ych", "/v", "Environment", "/f"])
        .output()?;
    if !out.status.success() && svc::service_exists(SERVICE_NAME) {
        return Err(format!(
            "reg delete Environment failed: {} {}",
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    Ok(())
}

async fn watch_wait_stop(rx: &mut tokio::sync::watch::Receiver<bool>) -> bool {
    loop {
        if *rx.borrow_and_update() {
            return true;
        }
        if rx.changed().await.is_err() {
            return true;
        }
    }
}

/// spec §12.3 "Accounts" / ADR-0015: the service stop bridge keeps a stateful
/// watch and reads the current value before waiting, so STOP at the ready
/// boundary is never lost. Layers: (1) `tokio::sync::watch` loop semantics
/// (`loop { if *rx.borrow_and_update() { return } rx.changed().await? }`);
/// (2) the platform control handler with a fake SCM dispatcher (STOP before
/// `on_stop` and before ready); (3) a real service started with
/// `YCH_TEST_STOP_AT_READY=1` (debug) stops within 5 s (not hung, not left
/// Running) and a later normal start reaches Running.
#[test]
fn stop_at_ready_boundary_not_lost() -> R {
    // 1. watch semantics: read the current value first, then wait for changes.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        // send_replace(true) before subscribe: a later terminate() reads true
        // immediately (never awaits changed() alone).
        let (tx, _first) = tokio::sync::watch::channel(false);
        let _ = tx.send_replace(true);
        let mut late = tx.subscribe();
        assert!(*late.borrow_and_update(), "a stop sent before subscribe is kept in the current value");
        let mut late2 = tx.subscribe();
        let got = tokio::time::timeout(Duration::from_millis(200), watch_wait_stop(&mut late2))
            .await
            .expect("terminate must return at once when the stored value is true");
        assert!(got);

        // Subscribed before ready, callback registered before ready; the stop
        // arrives between register_on_stop and on_ready: both receivers read true.
        let (tx2, mut receiver_after) = tokio::sync::watch::channel(false);
        let mut receiver_before = tx2.subscribe();
        let callback: Box<dyn Fn() + Send> = {
            let tx2 = tx2.clone();
            Box::new(move || {
                let _ = tx2.send_replace(true);
            })
        };
        callback();
        let got_after = tokio::time::timeout(Duration::from_millis(200), watch_wait_stop(&mut receiver_after))
            .await
            .expect("receiver subscribed after the stop must see the current value");
        assert!(got_after);
        let got_before = tokio::time::timeout(Duration::from_millis(200), watch_wait_stop(&mut receiver_before))
            .await
            .expect("receiver subscribed before the stop must be woken");
        assert!(got_before);

        // Waiting before the stop: the loop is pending, send_replace wakes it.
        let (tx3, mut receiver_waiting) = tokio::sync::watch::channel(false);
        let mut fut = Box::pin(watch_wait_stop(&mut receiver_waiting));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut fut).await.is_err(),
            "must not return before a stop is sent"
        );
        let _ = tx3.send_replace(true);
        let woke = tokio::time::timeout(Duration::from_millis(500), fut)
            .await
            .expect("a waiting receiver must wake on send_replace");
        assert!(woke);
    });

    // 2. Platform: real control handler with a fake SCM dispatcher.
    svc::stop_at_boundary_check()?;

    // 3. Real service with the debug test hook at the on_ready boundary.
    let _serial = service_lock();
    let Some(password) = service_password() else { return Ok(()) };
    if !cfg!(debug_assertions) {
        eprintln!("skipping YCH_TEST_STOP_AT_READY service check: debug builds only");
        return Ok(());
    }
    let mut fx = ServiceFixture::new("stop-ready")?;
    fx.install(&password)?;
    set_service_environment("YCH_TEST_STOP_AT_READY=1")?;
    svc::start_service(SERVICE_NAME)?;
    let started = Instant::now();
    let stopped = loop {
        if let Ok(status) = svc::service_status(SERVICE_NAME)
            && status.state == STATE_STOPPED
        {
            break status;
        }
        if started.elapsed() > Duration::from_secs(5) {
            let last = svc::service_status(SERVICE_NAME).ok();
            let _ = clear_service_environment();
            return Err(format!("stop at ready did not reach Stopped within 5 s; last {last:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(stopped.state, STATE_STOPPED);
    clear_service_environment()?;
    // A normal start afterwards still reaches Running.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last_start = String::new();
    loop {
        if let Ok(status) = svc::service_status(SERVICE_NAME) {
            if status.state == STATE_RUNNING {
                break;
            }
            if status.state == STATE_STOPPED {
                let out = sc_exe(&["start", SERVICE_NAME])?;
                if !out.status.success() {
                    last_start = format!(
                        "{} {}",
                        String::from_utf8_lossy(&out.stdout).trim(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(format!("normal start after the boundary stop did not reach Running: {last_start}").into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// spec §12.3 "Accounts" (service lifecycle): the SCM state machine only moves
/// forward (checked by the platform fake SCM dispatcher that records every
/// `SetServiceStatus` state sequence).
#[test]
fn scm_state_only_moves_forward() -> R {
    svc::scm_state_check()?;
    Ok(())
}

fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

pub(super) fn powershell_exe() -> Res<PathBuf> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    Ok(PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
}

/// spec §12.3 "Job Object": "The shim itself is started detached from the
/// daemon's Job Object ... so stopping or restarting the service does not
/// affect running jobs." Start a job that runs at least 30 s until a stop file
/// appears (200 ms poll, then exit 7); `sc.exe stop` + `sc.exe start` leaves
/// the same job: same `pid.json`, the same named Job Object verifies and has
/// active processes; the stop file then yields exit 7 through `ych wait`. The
/// service process is not given `YCH_TEST_SHIM_IN_JOB`.
#[test]
fn jobs_survive_service_restart() -> R {
    let _serial = service_lock();
    let Some(password) = service_password() else { return Ok(()) };
    let mut fx = ServiceFixture::new("restart")?;
    fx.install(&password)?;
    start_service_and_wait()?;

    let stop_file = fx.dir.join("stop-w06-job");
    let script = format!(
        "$stop = {0}; $end = (Get-Date).AddMinutes(10); while ((Get-Date) -lt $end) {{ if (Test-Path -LiteralPath $stop) {{ exit 7 }}; Start-Sleep -Milliseconds 200 }}; exit 9",
        ps_quote(&stop_file.to_string_lossy())
    );
    let powershell = powershell_exe()?;
    let v = fx.call(
        "exec",
        &json!({
            "argv": [powershell.to_string_lossy().to_string(), "-NoProfile", "-NonInteractive", "-Command", script],
            "wait_ms": 1000
        }),
    )?;
    assert_eq!(err_code(&v), None, "{v}");
    assert_eq!(v["state"], "running", "{v}");
    let job = v["job"].as_str().ok_or("job id in exec result")?.to_owned();
    let before = wait_pid_file(&fx, &job, Duration::from_secs(10))?;
    let handle = ych_platform::windows::job::open_verified(&before)
        .map_err(|e| format!("open_verified before the restart: {e:?}"))?;
    assert!(
        ych_platform::windows::job::active_processes(&handle)? > 0,
        "the job must have active processes before the restart"
    );
    assert!(!stop_file.exists());

    let out = sc_exe(&["stop", SERVICE_NAME])?;
    assert!(out.status.success(), "sc.exe stop failed: {}", String::from_utf8_lossy(&out.stderr));
    wait_state(&[STATE_STOPPED], Duration::from_secs(30))?;
    let out = sc_exe(&["start", SERVICE_NAME])?;
    assert!(out.status.success(), "sc.exe start failed: {}", String::from_utf8_lossy(&out.stderr));
    wait_state(&[STATE_RUNNING], Duration::from_secs(30))?;

    let after = wait_pid_file(&fx, &job, Duration::from_secs(5))?;
    assert_eq!(after.shim_pid, before.shim_pid, "same shim pid after the service restart");
    assert_eq!(after.shim_start, before.shim_start, "same shim start after the service restart");
    assert_eq!(after.child_pid, before.child_pid, "same child pid after the service restart");
    assert_eq!(
        ych_platform::windows::job::name(after.shim_pid, after.shim_start),
        ych_platform::windows::job::name(before.shim_pid, before.shim_start),
        "the same Job Object name"
    );
    let handle = ych_platform::windows::job::open_verified(&after)
        .map_err(|e| format!("open_verified after the restart: {e:?}"))?;
    assert!(
        ych_platform::windows::job::active_processes(&handle)? > 0,
        "the job must still have active processes after the restart"
    );
    let v = fx.call("job.get", &json!({ "job": job }))?;
    assert_eq!(v["state"], "running", "the job is still running after the restart: {v}");

    fs::write(&stop_file, b"stop\n")?;
    let out = fx.ych_client(&["wait", "t", &job])?;
    assert_eq!(
        out.status.code(),
        Some(7),
        "ych wait must return the job exit code 7: stdout {} stderr {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let exit = wait_exit_file(&fx, &job, Duration::from_secs(10))?;
    assert_eq!(exit.code, Some(7), "exit.json: {exit:?}");
    Ok(())
}

struct TempUser {
    name: String,
    password: String,
}

impl TempUser {
    fn create() -> Res<Option<Self>> {
        let name = format!("ych-test-{}", std::process::id());
        let password = format!("Ych!{}aA1z", std::process::id());
        let out = Command::new("net.exe").args(["user", &name, &password, "/add"]).output()?;
        if !out.status.success() {
            eprintln!(
                "skipping temporary standard user: net user failed: {} {}",
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
            return Ok(None);
        }
        Ok(Some(Self { name, password }))
    }
}

impl Drop for TempUser {
    fn drop(&mut self) {
        let _ = Command::new("net.exe").args(["user", &self.name, "/delete"]).output();
    }
}

/// spec §12.3 "Accounts": "The host-local commands of §17.4 are supported for
/// that account ... Other accounts, administrators included, are refused by
/// the access rules below and leave the lock file unchanged." A temporary
/// local standard user (different SID) runs `ych lockdown`, `ych unlock`,
/// `ych panic --daemon-config <service config>`: exit 1, the fixed refused
/// line, lock and journal unchanged. The job started before is then stopped
/// through the service with `job.signal KILL`.
#[test]
fn other_account_commands_refused() -> R {
    let _serial = service_lock();
    let Some(password) = service_password() else { return Ok(()) };
    let mut fx = ServiceFixture::new("other-account")?;
    fx.install(&password)?;
    start_service_and_wait()?;

    // The standard user must be able to run the binary and read the config.
    let public_exe = fx.dir.join("ych.exe");
    fs::copy(YCH, &public_exe)?;

    let v = fx.call("exec", &json!({ "argv": ["ping", "-n", "60", "127.0.0.1"], "wait_ms": 1000 }))?;
    assert_eq!(err_code(&v), None, "{v}");
    assert_eq!(v["state"], "running", "{v}");
    let job = v["job"].as_str().ok_or("job id in exec result")?.to_owned();
    wait_pid_file(&fx, &job, Duration::from_secs(10))?;
    std::thread::sleep(Duration::from_millis(300));
    let before_lock = fx.state.join("lockdown").exists();
    let before_journal = journal_bytes(&fx)?;

    if let Some(user) = TempUser::create()? {
        for op in ["lockdown", "unlock", "panic"] {
            let command = format!("\"{}\" {op} --daemon-config \"{}\"", public_exe.display(), fx.config.display());
            let (code, output) = svc::run_process_as_user(&user.name, &user.password, &command)?;
            assert_eq!(code, 1, "standard user `ych {op}` exit code (output: {output})");
            assert_eq!(
                output.trim(),
                format!("ych {op}: refused: this command must be run as the service account"),
                "a different account must print the fixed refused line (spec §12.3 Accounts/Lockdown)"
            );
            assert_eq!(fx.state.join("lockdown").exists(), before_lock, "refused {op} must not write the lock");
            assert_eq!(journal_bytes(&fx)?, before_journal, "refused {op} must not change the journal");
        }
    }

    let killed = fx.call("job.signal", &json!({ "job": job, "signal": "KILL" }))?;
    assert_eq!(killed["delivered"], true, "{killed}");
    let out = fx.ych_client(&["wait", "t", &job])?;
    assert_eq!(out.status.code(), Some(137), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    Ok(())
}

/// spec §12.3 "Accounts": the SID, the `service.json` state path and the
/// service's actual state (from the ImagePath `--daemon-config` config) must
/// all agree; a missing/corrupt `service.json`, a SID mismatch, a state-path
/// mismatch (including a copied config with a relative path) and a changed
/// service config are refused before writing, while `run_as` is not trusted
/// and a consistent record lets the current account lock and unlock.
#[test]
fn service_json_sid_and_path_mismatch_refused() -> R {
    let _serial = service_lock();
    let Some(password) = service_password() else { return Ok(()) };
    let mut fx = ServiceFixture::new("identity")?;
    fx.install(&password)?;
    start_service_and_wait()?;
    let sid = current_user_sid()?;
    let state = normalize_path(&fx.state)?;

    let v = fx.call("exec", &json!({ "argv": ["ping", "-n", "60", "127.0.0.1"], "wait_ms": 1000 }))?;
    assert_eq!(err_code(&v), None, "{v}");
    let job = v["job"].as_str().ok_or("job id in exec result")?.to_owned();
    wait_pid_file(&fx, &job, Duration::from_secs(10))?;
    std::thread::sleep(Duration::from_millis(300));

    // 1. service.json SID is not the service account / caller SID.
    write_record(&fx, "S-1-5-18", &state.to_string_lossy())?;
    assert_refused_all(&fx, &fx.config)?;

    // 2. service.json missing.
    fs::remove_file(fx.state.join(SERVICE_FILE))?;
    assert_refused_all(&fx, &fx.config)?;

    // 3. service.json corrupt.
    fs::write(fx.state.join(SERVICE_FILE), b"not json")?;
    assert_refused_all(&fx, &fx.config)?;

    // 4. Same SID, service.json state_dir is another absolute path.
    let other_state = normalize_path(&fx.dir.join("other-state"))?;
    write_record(&fx, &sid, &other_state.to_string_lossy())?;
    assert_refused_all(&fx, &fx.config)?;

    // Restore; a consistent record lets the current account lock and unlock.
    write_record(&fx, &sid, &state.to_string_lossy())?;
    let scm_dbg = query_service_config(SERVICE_NAME).map_or_else(
        |e| format!("query failed: {e}"),
        |c| format!("start_name={:?} binary_path={:?}", c.start_name, c.binary_path),
    );
    let out = local_command(&fx, "lockdown", &fx.config)?;
    assert_eq!(out.status.code(), Some(0), "stderr: {} scm: {scm_dbg}", String::from_utf8_lossy(&out.stderr));
    assert!(fx.state.join("lockdown").is_file(), "authorized lockdown writes the lock");
    let out = local_command(&fx, "unlock", &fx.config)?;
    assert_eq!(out.status.code(), Some(0), "stderr: {} scm: {scm_dbg}", String::from_utf8_lossy(&out.stderr));
    assert!(!fx.state.join("lockdown").exists(), "authorized unlock removes the lock");

    // 5. The service ImagePath --daemon-config resolves state_dir to another
    // absolute path (same SID): service actual state differs from service.json.
    let alt_dir = fx.dir.join("alt-host");
    fs::create_dir_all(&alt_dir)?;
    let alt_config = alt_dir.join("daemon.toml");
    fs::write(
        &alt_config,
        format!(
            "name = \"t\"\nstate_dir = \"other-state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
             authorized_clients = \"authorized_clients\"\n\n[[listen]]\naddr = \"127.0.0.1:{}\"\n",
            fx.port
        ),
    )?;
    let alt_binary = format!("\"{YCH}\" daemon --service {}", daemon_config_arg(&alt_config));
    svc::change_service_binary_path(SERVICE_NAME, &alt_binary)?;
    assert_refused_all(&fx, &fx.config)?;
    svc::change_service_binary_path(SERVICE_NAME, &fx.binary_path())?;

    // 6. A copy of daemon.toml in another directory with a relative state_dir
    // resolves to another path and cannot redirect the check.
    let copied_dir = fx.dir.join("copied-host");
    fs::create_dir_all(&copied_dir)?;
    let copied_config = copied_dir.join("daemon.toml");
    fs::copy(&fx.config, &copied_config)?;
    assert_refused_all(&fx, &copied_config)?;

    // 7. run_as in the config is not trusted: changing it changes nothing.
    let original_config = fs::read_to_string(&fx.config)?;
    let marker = "name = \"t\"\n";
    assert!(original_config.contains(marker), "fixture config: {original_config}");
    let changed = original_config.replacen(marker, "name = \"t\"\nrun_as = \"some-other-account\"\n", 1);
    fs::write(&fx.config, &changed)?;
    let out = local_command(&fx, "lockdown", &fx.config)?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "run_as is never consulted: stderr {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(fx.state.join("lockdown").is_file(), "authorized lockdown writes the lock");
    let out = local_command(&fx, "unlock", &fx.config)?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(!fx.state.join("lockdown").exists(), "authorized unlock removes the lock");
    fs::write(&fx.config, &original_config)?;

    let killed = fx.call("job.signal", &json!({ "job": job, "signal": "KILL" }))?;
    assert_eq!(killed["delivered"], true, "{killed}");
    let out = fx.ych_client(&["wait", "t", &job])?;
    assert_eq!(out.status.code(), Some(137), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    Ok(())
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// spec §12.3 (foreground daemon): `ych daemon --daemon-config <config>`
/// exits with code 0 within 5 s of Ctrl-C and the process is gone (no
/// lingering blocking thread). The helper process has its own hidden console
/// (`CREATE_NO_WINDOW`), ignores Ctrl-C itself and sends `CTRL_C_EVENT` to its
/// console; the daemon inherits that console and handles the event.
#[test]
fn foreground_ctrl_c_exits_within_5s() -> R {
    let fx = ServiceFixture::new("ctrlc")?;
    let report = fx.dir.join("ctrlc-report.txt");
    let exe = std::env::current_exe()?;
    let mut command = Command::new(exe);
    command
        .args(["--exact", "service::foreground_ctrl_c_helper", "--nocapture"])
        .env("YCH_TEST_CTRL_C_HELPER", &report)
        .env("YCH_TEST_CTRL_C_YCH", YCH)
        .env("YCH_TEST_CTRL_C_CONFIG", &fx.config)
        .env("YCH_TEST_CTRL_C_PORT", fx.port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let out = command.output()?;
    let report_text = fs::read_to_string(&report).unwrap_or_default();
    assert!(
        out.status.success(),
        "ctrl-c helper exited with {}: stdout {} stderr {} report {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        report_text
    );
    let field = |name: &str| -> String {
        report_text
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("missing {name} in helper report: {report_text}"))
            .to_owned()
    };
    let elapsed_ms: u128 = field("elapsed_ms").parse()?;
    assert_eq!(field("code"), "0", "foreground daemon must exit with code 0: {report_text}");
    assert!(elapsed_ms <= 5000, "foreground daemon took {elapsed_ms} ms after Ctrl-C (must be <= 5 s)");
    assert!(report_text.contains("exited=true"), "helper must confirm the daemon process exited: {report_text}");
    Ok(())
}

/// Helper process for [`foreground_ctrl_c_exits_within_5s`]. Does nothing
/// unless `YCH_TEST_CTRL_C_HELPER` names the report file.
#[test]
fn foreground_ctrl_c_helper() -> R {
    let Ok(report_path) = std::env::var("YCH_TEST_CTRL_C_HELPER") else {
        return Ok(());
    };
    let ych = std::env::var("YCH_TEST_CTRL_C_YCH")?;
    let config = std::env::var("YCH_TEST_CTRL_C_CONFIG")?;
    let port: u16 = std::env::var("YCH_TEST_CTRL_C_PORT")?.parse()?;
    svc::helper_ignore_ctrl_c()?;
    let mut child = Command::new(&ych)
        .args(["daemon", "--daemon-config", &config])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        if let Some(status) = child.try_wait()? {
            return Err(format!("daemon exited before listening: {status}").into());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("daemon did not listen within 15 s".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    svc::generate_ctrl_c()?;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            fs::write(&report_path, format!("elapsed_ms={}\nexited=false\n", started.elapsed().as_millis()))?;
            return Err("daemon did not exit within 10 s of Ctrl-C".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let elapsed_ms = started.elapsed().as_millis();
    let code = status.code().map_or_else(|| "none".to_owned(), |c| c.to_string());
    fs::write(&report_path, format!("elapsed_ms={elapsed_ms}\ncode={code}\nexited=true\n"))?;
    if !status.success() {
        return Err(format!("daemon exited with {status}").into());
    }
    Ok(())
}

fn repo_file(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(relative)
}

fn is_ci() -> bool {
    std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true")
}

fn shell_available(program: &str) -> bool {
    Command::new(program)
        .args(["-NoProfile", "-NonInteractive", "-Command", "exit 0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// PowerShell 5.1 and 7 where available; on CI both must exist.
pub(super) fn shells() -> Vec<&'static str> {
    let mut out = Vec::new();
    if shell_available("powershell.exe") {
        out.push("powershell.exe");
    } else if is_ci() {
        panic!("Windows PowerShell 5.1 (powershell.exe) must exist on CI");
    } else {
        eprintln!("skipping Windows PowerShell 5.1 checks: powershell.exe not available");
    }
    if shell_available("pwsh") {
        out.push("pwsh");
    } else if is_ci() {
        panic!("PowerShell 7 (pwsh) must exist on CI");
    } else {
        eprintln!("skipping PowerShell 7 checks: pwsh not available locally");
    }
    out
}

pub(super) fn function_body<'a>(text: &'a str, start: &str) -> Res<&'a str> {
    let index = text.find(start).ok_or_else(|| format!("missing {start}"))?;
    let rest = &text[index..];
    let end = rest[1..].find("\n}\n").map(|i| i + 1 + 2).ok_or_else(|| format!("unterminated {start}"))?;
    Ok(&rest[..end])
}

/// True when `text` contains a bare `sc` command (PowerShell 5.1 aliases `sc`
/// to `Set-Content`); `sc.exe` and identifiers containing `sc` are allowed.
fn has_bare_sc(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] != b's' || bytes[i + 1] != b'c' {
            continue;
        }
        let prev = if i == 0 { b' ' } else { bytes[i - 1] };
        let next = bytes.get(i + 2).copied().unwrap_or(b' ');
        let prev_boundary = !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.' || prev == b'-');
        let next_boundary = !(next.is_ascii_alphanumeric() || next == b'_');
        if prev_boundary && next_boundary && !lower[i..].starts_with("sc.exe") {
            return true;
        }
    }
    false
}

/// Card completion: the install and uninstall scripts parse with
/// `[System.Management.Automation.Language.Parser]::ParseFile` without errors
/// under Windows PowerShell 5.1 and PowerShell 7. The existing-service path
/// calls `ChangeServiceConfigW` and does not call `sc.exe delete`, `New-Service`
/// or copy the binary; `sc.exe delete` appears only in the mode-switch
/// function that removes the other mode; `Get-Credential` appears only in the
/// Service mode path; every service command in both scripts is `sc.exe` (no
/// bare `sc`).
#[test]
fn scripts_parse_and_use_only_sc_exe() -> R {
    let install = repo_file("deploy/windows/install.ps1");
    let uninstall = repo_file("deploy/windows/uninstall.ps1");
    let install_text = fs::read_to_string(&install)?;
    let uninstall_text = fs::read_to_string(&uninstall)?;

    for (name, text) in [("install", &install_text), ("uninstall", &uninstall_text)] {
        assert!(!has_bare_sc(text), "{name} script must use sc.exe everywhere (no bare sc command)");
        assert!(text.contains("sc.exe"), "{name} script must call sc.exe");
    }
    assert!(install_text.contains("ChangeServiceConfigW"), "existing-service path must call ChangeServiceConfigW");
    assert!(
        install_text.contains("LsaOpenPolicy") && install_text.contains("LsaAddAccountRights"),
        "SeServiceLogonRight is granted through LsaOpenPolicy + LsaAddAccountRights"
    );
    assert!(!install_text.contains("secedit"), "the install script must not call secedit");
    let switch_fn = function_body(&install_text, "function Remove-ExistingService")?;
    assert!(
        switch_fn.contains("sc.exe delete"),
        "the mode-switch function must delete the other mode's service with sc.exe delete"
    );
    let without_switch = install_text.replacen(switch_fn, "", 1);
    assert!(
        !without_switch.to_ascii_lowercase().contains("sc.exe delete"),
        "sc.exe delete must appear only in the mode-switch function Remove-ExistingService"
    );
    assert!(
        install_text.contains("Get-Credential") && install_text.contains("not your PIN"),
        "the credential prompt must say account password, not PIN"
    );
    let service_mode = function_body(&install_text, "function Install-ServiceMode")?;
    assert!(service_mode.contains("Get-Credential"), "the Service mode path prompts for credentials");
    let outside_service = install_text.replacen(service_mode, "", 1);
    assert!(
        !outside_service.contains("Get-Credential"),
        "Get-Credential must appear only in the Service mode code path"
    );
    let task_mode = function_body(&install_text, "function Install-TaskMode")?;
    assert!(task_mode.contains("RegisterTask"), "Task mode registers \\ych with Schedule.Service RegisterTask");
    assert!(task_mode.contains("SeBatchLogonRight"), "Task mode grants SeBatchLogonRight");
    assert!(
        !task_mode.contains("Get-Credential") && !task_mode.contains("sc.exe delete"),
        "Task mode must not prompt for credentials or delete a service"
    );
    let update = function_body(&install_text, "function Update-ExistingService")?;
    assert!(update.contains("ChangeServiceConfigW"), "existing-service path must call ChangeServiceConfigW");
    for forbidden in ["New-Service", "Copy-Item", "Remove-Item", "sc.exe delete"] {
        assert!(!update.contains(forbidden), "existing-service path must not contain {forbidden}");
    }
    let fresh = function_body(&install_text, "function Install-NewService")?;
    assert!(fresh.contains("New-Service"), "fresh install registers the service with New-Service");
    assert!(fresh.contains("Copy-Item"), "fresh install copies the binary once");
    assert!(fresh.contains("WritePrivateFile") && fresh.contains("service.json"), "fresh install writes service.json");
    assert!(uninstall_text.contains("sc.exe delete"), "uninstall stops and deletes the service with sc.exe delete");
    assert!(
        uninstall_text.contains("daemonctl stop") && uninstall_text.contains("DeleteTask"),
        "uninstall stops the task daemon through daemonctl and deletes the scheduled task"
    );
    assert!(!uninstall_text.contains("Remove-Item"), "uninstall must keep config, keys, service.json and state");
    assert!(!uninstall_text.contains("New-Service"), "uninstall must not create a service");

    for shell in shells() {
        for (name, path) in [("install", &install), ("uninstall", &uninstall)] {
            let escaped = path.to_string_lossy().replace('\'', "''");
            let command = format!(
                "$errors = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{escaped}', [ref]$null, [ref]$errors); if ($errors.Count -gt 0) {{ $errors | ForEach-Object {{ [Console]::Error.WriteLine($_.Message) }}; exit 1 }}"
            );
            let out = Command::new(shell)
                .args(["-NoProfile", "-NonInteractive", "-Command", &command])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()?;
            assert!(
                out.status.success(),
                "{shell} cannot parse the {name} script: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).trim().is_empty(),
                "{shell} parse errors in the {name} script: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    Ok(())
}

/// Card completion: `install.ps1 -PrintBinaryPath -Binary <another path>
/// -DaemonConfig <config with spaces and non-ASCII>` prints exactly one line
/// (the command line fresh install registers) and touches nothing; the W-04
/// `--daemon-config` parser round-trips the config path and the binary path is
/// `$env:LOCALAPPDATA\ych\bin\ych.exe`, not `-Binary`. Both `-Mode Task` and
/// `-Mode Service` are tested, and the default mode is Task (`--task`). Runs
/// under PowerShell 5.1 and 7.
#[test]
fn install_binpath_round_trips() -> R {
    let _serial = service_lock();
    let install = repo_file("deploy/windows/install.ps1");
    let unique = format!("ych w06 安装 路径-{}", std::process::id());
    let root = std::env::temp_dir().join(unique);
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root)?;
    let local_appdata = root.join("Local AppData 本地");
    let config = root.join("配置 目录").join("daemon.toml");
    let binary = root.join("构建 输出").join("other-name.exe");
    let expected_install = local_appdata.join("ych").join("bin").join("ych.exe");
    let service_before = svc::service_exists(SERVICE_NAME);
    let result = (|| -> R {
        assert!(!local_appdata.exists());
        assert!(!config.exists());
        assert!(!binary.exists());
        let shell_list = shells();
        assert!(!shell_list.is_empty(), "at least one PowerShell must be available");
        for shell in shell_list {
            for (mode, flag) in [(None, "--task"), (Some("Task"), "--task"), (Some("Service"), "--service")] {
                let mut command = Command::new(shell);
                command.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]).arg(&install);
                if let Some(mode) = mode {
                    command.args(["-Mode", mode]);
                }
                command
                    .args(["-PrintBinaryPath", "-Binary"])
                    .arg(&binary)
                    .args(["-DaemonConfig"])
                    .arg(&config)
                    .env("LOCALAPPDATA", &local_appdata)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let out = command.output()?;
                let label = mode.unwrap_or("default");
                assert!(
                    out.status.success(),
                    "{shell} -Mode {label} -PrintBinaryPath failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let stdout = String::from_utf8(out.stdout)?;
                let lines: Vec<&str> = stdout.lines().filter(|line| !line.trim().is_empty()).collect();
                assert_eq!(
                    lines.len(),
                    1,
                    "{shell} -Mode {label} -PrintBinaryPath must print exactly one line: {stdout:?}"
                );
                let line = lines[0];
                assert_eq!(
                    daemon_config_from_image_path(line)?,
                    config,
                    "{shell} -Mode {label}: --daemon-config must round-trip: {line}"
                );
                let args = split_command_line(line)?;
                assert_eq!(
                    args.len(),
                    5,
                    "{shell} -Mode {label}: command line must be `<binary> daemon {flag} --daemon-config <config>`: {line}"
                );
                assert_eq!(
                    PathBuf::from(&args[0]),
                    expected_install,
                    "{shell} -Mode {label}: binary path must be the install path"
                );
                assert_ne!(PathBuf::from(&args[0]), binary, "{shell} -Mode {label}: binary path must not be -Binary");
                assert_eq!(args[1], "daemon");
                assert_eq!(args[2], flag, "{shell} -Mode {label}: mode flag");
                assert_eq!(args[3], "--daemon-config");
                assert_eq!(PathBuf::from(&args[4]), config);
                assert!(!local_appdata.exists(), "{shell} -Mode {label}: -PrintBinaryPath must not create files");
                assert!(!config.exists(), "{shell} -Mode {label}: -PrintBinaryPath must not write the config");
                assert!(!binary.exists(), "{shell} -Mode {label}: -PrintBinaryPath must not touch -Binary");
                assert_eq!(
                    svc::service_exists(SERVICE_NAME),
                    service_before,
                    "{shell} -Mode {label}: -PrintBinaryPath must not touch the service"
                );
            }
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&root);
    result
}

/// Card completion: `deploy/windows.md` documents the known limitations
/// (Microsoft account / PIN versus account password, no desktop, INT/HUP
/// not delivered, `\\?\` paths, P3 features not offered) and the one-line
/// recovery after an account password change: rerun the install
/// script, which only updates credentials through `ChangeServiceConfigW`
/// (no delete, no recreate, no binary copy; daemon.toml and keys untouched),
/// then `Start-Service ych`.
#[test]
fn known_limitations_and_recovery_documented() -> R {
    let doc = fs::read_to_string(repo_file("deploy/windows.md"))?;
    for needle in [
        "Microsoft",
        "PIN",
        "账户密码",
        "not your PIN",
        "无桌面",
        "INT",
        "HUP",
        "不投递",
        "\\\\?\\",
        "P3 功能不提供",
        "pty",
        "job.input",
        "ChangeServiceConfigW",
        "install.ps1",
    ] {
        assert!(doc.contains(needle), "deploy/windows.md must document {needle:?}");
    }
    let recovery = doc
        .lines()
        .find(|line| line.contains("ChangeServiceConfigW") && line.contains("install.ps1"))
        .ok_or("deploy/windows.md must have the one-line credential recovery step")?;
    for needle in ["不删", "不重建", "不复制", "daemon.toml", "密钥不动", "Start-Service ych"] {
        assert!(recovery.contains(needle), "the recovery line must say {needle:?}: {recovery}");
    }
    // Task mode (the default) is documented first: no account password, the
    // daemonctl subcommands, the PATH restart note, S4U job credential limits,
    // the DPAPI risk and recovery, and when to use -Mode Service.
    for needle in [
        "任务方式",
        "daemonctl status",
        "daemonctl stop",
        "daemonctl restart",
        "Disable-ScheduledTask",
        "SeBatchLogonRight",
        "S4U",
        "DPAPI",
        "PATH",
        "-Mode Service",
        "Restart-Service ych",
    ] {
        assert!(doc.contains(needle), "deploy/windows.md must document task mode: {needle:?}");
    }
    let task_pos = doc.find("任务方式").ok_or("task mode section")?;
    let service_pos = doc.find("-Mode Service").ok_or("service mode section")?;
    assert!(task_pos < service_pos, "deploy/windows.md must present task mode before service mode");
    Ok(())
}
