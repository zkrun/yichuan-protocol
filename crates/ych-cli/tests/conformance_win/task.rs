//! W-07: password-free install as the scheduled task `\ych`, `ych daemonctl`
//! and uninstall (spec §12.3 "Accounts", "Task mode", ADR-0018).
//!
//! Each test names the sentence of the spec or ADR it checks. Tests that
//! touch the real scheduled task only run when `GITHUB_ACTIONS=true` (CI) or
//! `YCH_TEST_TASK=1` (local elevated PowerShell); otherwise they print one
//! line and skip. They share `service_lock` with the W-06 service tests
//! (service name `ych` / task name `\ych`) and remove the task at the end.
//! Every install uses the real `install.ps1` script with a pre-placed
//! `daemon.toml` (free loopback port) and `LOCALAPPDATA` pointing at a
//! temporary directory with spaces and non-ASCII characters.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ych_platform::windows::account::{
    SERVICE_FILE, account_name_for_sid, account_sid, daemon_config_arg, normalize_path,
};
use ych_platform::windows::job;
use ych_platform::windows::security::current_user_sid;
use ych_platform::windows::service::test_support as svc;
use ych_platform::windows::task as platform_task;
use ych_platform::{EXIT_FILE, ExitInfo, OUT_FILE, PID_FILE, PidInfo};

use super::harness::{R, Res, YCH, err_code};
use super::service::{free_port, function_body, keygen, powershell_exe, service_lock, service_password, shells};

const SERVICE_NAME: &str = "ych";
const STATE_STOPPED: u32 = 1;
const STATE_RUNNING: u32 = 4;

fn task_enabled() -> bool {
    let ci = std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true");
    let local = std::env::var("YCH_TEST_TASK").is_ok_and(|v| v == "1");
    if !ci && !local {
        eprintln!("skipping task test: set GITHUB_ACTIONS=true (CI) or YCH_TEST_TASK=1 (local) to run");
        return false;
    }
    true
}

fn repo_file(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(relative)
}

fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn schtasks_exe() -> Res<PathBuf> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    Ok(PathBuf::from(root).join(r"System32\schtasks.exe"))
}

fn schtasks(args: &[&str]) -> Res<Output> {
    Ok(Command::new(schtasks_exe()?)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?)
}

const QUERY_TASK_SCRIPT: &str = r#"param([string]$OutFile)
$ErrorActionPreference = 'Stop'
try {
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    $task = $svc.GetFolder('\').GetTask('ych')
    $doc = New-Object System.Xml.XmlDocument
    $doc.LoadXml($task.Xml)
    $ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
    $ns.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
    function Get-Node([string]$xpath) {
        $node = $doc.SelectSingleNode($xpath, $ns)
        if ($null -eq $node) { return $null }
        return $node.InnerText
    }
    $userId = Get-Node '/t:Task/t:Principals/t:Principal/t:UserId'
    $logon = Get-Node '/t:Task/t:Principals/t:Principal/t:LogonType'
    $runLevel = Get-Node '/t:Task/t:Principals/t:Principal/t:RunLevel'
    $acts = $doc.SelectNodes('/t:Task/t:Actions/*', $ns)
    $cmd = ''
    $arguments = ''
    if ($acts.Count -eq 1) {
        $c = $acts[0].SelectSingleNode('t:Command', $ns)
        if ($null -ne $c) { $cmd = $c.InnerText }
        $a = $acts[0].SelectSingleNode('t:Arguments', $ns)
        if ($null -ne $a) { $arguments = $a.InnerText }
    }
    $firstTime = '/t:Task/t:Triggers/t:TimeTrigger[1]'
    $obj = [ordered]@{
        user_id = $userId
        logon_type = $logon
        run_level = $runLevel
        command = $cmd
        arguments = $arguments
        actions = $acts.Count
        sddl = $task.GetSecurityDescriptor(4)
        boot_triggers = $doc.SelectNodes('/t:Task/t:Triggers/t:BootTrigger', $ns).Count
        time_triggers = $doc.SelectNodes('/t:Task/t:Triggers/t:TimeTrigger', $ns).Count
        time_start_boundary = Get-Node "$firstTime/t:StartBoundary"
        time_end_boundary = Get-Node "$firstTime/t:EndBoundary"
        time_interval = Get-Node "$firstTime/t:Repetition/t:Interval"
        time_duration = Get-Node "$firstTime/t:Repetition/t:Duration"
        multiple_instances = Get-Node '/t:Task/t:Settings/t:MultipleInstancesPolicy'
        disallow_start_if_on_batteries = Get-Node '/t:Task/t:Settings/t:DisallowStartIfOnBatteries'
        stop_if_going_on_batteries = Get-Node '/t:Task/t:Settings/t:StopIfGoingOnBatteries'
        start_when_available = Get-Node '/t:Task/t:Settings/t:StartWhenAvailable'
        stop_on_idle_end = Get-Node '/t:Task/t:Settings/t:IdleSettings/t:StopOnIdleEnd'
        restart_on_idle = Get-Node '/t:Task/t:Settings/t:IdleSettings/t:RestartOnIdle'
        execution_time_limit = Get-Node '/t:Task/t:Settings/t:ExecutionTimeLimit'
        priority = Get-Node '/t:Task/t:Settings/t:Priority'
        restart_on_failure = ($doc.SelectSingleNode('/t:Task/t:Settings/t:RestartOnFailure', $ns) -ne $null)
    }
    [System.IO.File]::WriteAllText($OutFile, (ConvertTo-Json -InputObject $obj -Compress), (New-Object System.Text.UTF8Encoding($false)))
} catch {
    [System.IO.File]::WriteAllText($OutFile, '{"error":"query failed"}', (New-Object System.Text.UTF8Encoding($false)))
    exit 1
}
"#;

const STOP_TASK_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$svc = New-Object -ComObject Schedule.Service
$svc.Connect()
$task = $svc.GetFolder('\').GetTask('ych')
$task.Stop($null)
"#;

const REGISTER_TASK_SCRIPT: &str = r#"param([string]$XmlFile, [string]$Sddl)
$ErrorActionPreference = 'Stop'
$svc = New-Object -ComObject Schedule.Service
$svc.Connect()
$folder = $svc.GetFolder('\')
$xml = [System.IO.File]::ReadAllText($XmlFile, [System.Text.Encoding]::UTF8)
$null = $folder.RegisterTask('ych', $xml, 6, $null, $null, 2, $Sddl)
"#;

/// Prints `exists` or `absent`. Any other failure ends the script with an
/// error, so it cannot be taken for a missing task.
const TASK_EXISTS_SCRIPT: &str = r#"param([string]$Folder, [string]$Name)
$ErrorActionPreference = 'Stop'
$svc = New-Object -ComObject Schedule.Service
$svc.Connect()
$dir = $svc.GetFolder($Folder)
try {
    $null = $dir.GetTask($Name)
} catch {
    # -2147024894 = 0x80070002 (file not found): the task is not registered.
    for ($e = $_.Exception; $null -ne $e; $e = $e.InnerException) {
        if ($e.HResult -eq -2147024894) { 'absent'; exit 0 }
    }
    throw
}
'exists'
"#;

fn task_xml(sid: &str, exe: &Path, arguments: &str) -> String {
    fn escape(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger />
    <TimeTrigger><Repetition><Interval>PT1M</Interval></Repetition><StartBoundary>2020-01-01T00:00:00</StartBoundary></TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>{}</UserId><LogonType>S4U</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{}</Command><Arguments>{}</Arguments></Exec></Actions>
</Task>
"#,
        escape(sid),
        escape(&exe.to_string_lossy()),
        escape(arguments)
    )
}

struct TaskFixture {
    root: PathBuf,
    local_appdata: PathBuf,
    host: PathBuf,
    config: PathBuf,
    state: PathBuf,
    client_config: PathBuf,
    port: u16,
    install_path: PathBuf,
    jobs: Vec<String>,
    task_touched: bool,
    service_installed: bool,
}

impl TaskFixture {
    fn new(tag: &str) -> Res<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let unique = format!("{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let root = std::env::temp_dir().join(format!("ych w07 任务 测试 {tag} {unique}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root)?;
        let local_appdata = root.join("Local App Data 本地");
        let host = root.join("配置 目录").join("host");
        let client = root.join("client");
        fs::create_dir_all(&host)?;
        fs::create_dir_all(&client)?;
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
        let install_path = local_appdata.join("ych").join("bin").join("ych.exe");
        Ok(Self {
            root,
            local_appdata,
            host,
            config,
            state,
            client_config,
            port,
            install_path,
            jobs: Vec::new(),
            task_touched: false,
            service_installed: false,
        })
    }

    fn install_script(&self, binary: &Path, mode: Option<&str>, extra: &[&str]) -> Res<Output> {
        let script = repo_file("deploy/windows/install.ps1");
        let mut command = Command::new(powershell_exe()?);
        command.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]).arg(&script);
        if let Some(mode) = mode {
            command.args(["-Mode", mode]);
        }
        command
            .args(["-Binary"])
            .arg(binary)
            .arg("-DaemonConfig")
            .arg(&self.config)
            .args(extra)
            .env("LOCALAPPDATA", &self.local_appdata)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Ok(command.output()?)
    }

    /// Run the real install script with an empty stdin and `-NonInteractive`.
    fn install(&mut self, binary: &Path, mode: Option<&str>) -> Res<()> {
        self.task_touched = true;
        let out = self.install_script(binary, mode, &[])?;
        if !out.status.success() {
            return Err(format!(
                "install script failed (status {:?})\nstdout:\n{}\nstderr:\n{}\nlog:\n{}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
                self.log_text().unwrap_or_default()
            )
            .into());
        }
        Ok(())
    }

    fn daemonctl(&self, action: &str) -> Res<Output> {
        Ok(Command::new(&self.install_path)
            .args(["daemonctl", action, "--daemon-config"])
            .arg(&self.config)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?)
    }

    fn status(&self) -> Res<(bool, Option<Value>, String)> {
        let out = self.daemonctl("status")?;
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let parsed = serde_json::from_str::<Value>(&stdout).ok();
        Ok((out.status.code() == Some(0), parsed, format!("{stdout} / {}", String::from_utf8_lossy(&out.stderr))))
    }

    fn wait_record(
        &self,
        old: Option<&platform_task::DaemonRecord>,
        within: Duration,
    ) -> Res<platform_task::DaemonRecord> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(record) = platform_task::read_daemon_record(&self.state) {
                let is_new = old.is_none_or(|o| o.pid != record.pid || o.start != record.start);
                let alive =
                    platform_task::event_alive(&platform_task::event_name(record.pid, record.start)).unwrap_or(false);
                if is_new && alive && record.ready {
                    return Ok(record);
                }
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "no new ready daemon.json record within {within:?}; log:\n{}",
                    self.log_text().unwrap_or_default()
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn wait_status_ready(&self, within: Duration) -> Res<Value> {
        let deadline = Instant::now() + within;
        loop {
            let (ok, parsed, detail) = self.status()?;
            if ok
                && let Some(value) = parsed
                && value["running"] == true
                && value["ready"] == true
            {
                return Ok(value);
            }
            if Instant::now() >= deadline {
                return Err(format!("daemonctl status not ready within {within:?}: {detail}").into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Make sure the task daemon is ready again after its task definition was
    /// re-registered (the running instance may have ended).
    fn ensure_daemon_running(&self) -> Res<()> {
        let (ok, parsed, _) = self.status()?;
        if ok {
            return Ok(());
        }
        if !parsed.as_ref().is_some_and(|value| value["running"] == true) {
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let out = schtasks(&["/Run", "/TN", r"\ych"])?;
                if out.status.success() {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "schtasks /Run failed: {} {}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    )
                    .into());
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        let _ = self.wait_status_ready(Duration::from_secs(30))?;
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
            use std::io::Write;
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

    fn job_dir(&self, job: &str) -> PathBuf {
        self.state.join("jobs").join(job)
    }

    fn wait_pid(&self, job: &str, within: Duration) -> Res<PidInfo> {
        let path = self.job_dir(job).join(PID_FILE);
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

    fn wait_exit(&self, job: &str, within: Duration) -> Res<ExitInfo> {
        let path = self.job_dir(job).join(EXIT_FILE);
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

    fn wait_job_text(&self, job: &str, within: Duration) -> Res<String> {
        let _ = self.wait_exit(job, within)?;
        let bytes = fs::read(self.job_dir(job).join(OUT_FILE)).unwrap_or_default();
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn start_job(&mut self, argv: &[&str]) -> Res<String> {
        let v = self.call("exec", &json!({ "argv": argv, "wait_ms": 1000 }))?;
        assert_eq!(err_code(&v), None, "{v}");
        assert_eq!(v["state"], "running", "{v}");
        let job = v["job"].as_str().ok_or("job id in exec result")?.to_owned();
        self.jobs.push(job.clone());
        let _ = self.wait_pid(&job, Duration::from_secs(15))?;
        Ok(job)
    }

    fn run_ps(&self, tag: &str, script: &str, args: &[&str]) -> Res<Output> {
        let dir = self.root.join("ps");
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{tag}.ps1"));
        fs::write(&path, script.as_bytes())?;
        Ok(Command::new(powershell_exe()?)
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(&path)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?)
    }

    fn task_info(&self) -> Res<Value> {
        let out_file = self.root.join("ps").join("task-info.json");
        fs::create_dir_all(out_file.parent().ok_or("ps dir")?)?;
        let _ = fs::remove_file(&out_file);
        let out_path = out_file.to_string_lossy().into_owned();
        let out = self.run_ps("query-task", QUERY_TASK_SCRIPT, &[&out_path])?;
        let text = fs::read_to_string(&out_file).unwrap_or_default();
        if !out.status.success() {
            return Err(format!(
                "task query failed: stdout {} stderr {} file {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
                text
            )
            .into());
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// Whether the task `\ych` is registered. `Err` means the query itself
    /// failed: the task may or may not exist.
    fn task_exists(&self) -> Res<bool> {
        self.query_task_exists(r"\", "ych")
    }

    fn query_task_exists(&self, folder: &str, name: &str) -> Res<bool> {
        let out = self.run_ps("task-exists", TASK_EXISTS_SCRIPT, &[folder, name])?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        match stdout.trim() {
            "exists" if out.status.success() => Ok(true),
            "absent" if out.status.success() => Ok(false),
            other => Err(format!(
                "task query failed (status {:?}): {other} {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            )
            .into()),
        }
    }

    fn register_task(&self, arguments: &str, sid: &str) -> Res<()> {
        let dir = self.root.join("ps");
        fs::create_dir_all(&dir)?;
        let xml_path = dir.join("register-task.xml");
        let xml = task_xml(sid, &self.install_path, arguments);
        fs::write(&xml_path, xml.as_bytes())?;
        let xml_arg = xml_path.to_string_lossy().into_owned();
        let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;{sid})");
        let out = self.run_ps("register-task", REGISTER_TASK_SCRIPT, &[&xml_arg, &sddl])?;
        if !out.status.success() {
            return Err(format!(
                "RegisterTask failed: {} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(())
    }

    fn stop_task_com(&self) -> Res<()> {
        let out = self.run_ps("stop-task", STOP_TASK_SCRIPT, &[])?;
        if !out.status.success() {
            return Err(format!(
                "task Stop failed: {} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(())
    }

    fn delete_task(&self) -> Res<()> {
        let out = schtasks(&["/Delete", "/TN", r"\ych", "/F"])?;
        if !out.status.success() {
            return Err(format!(
                "schtasks /Delete failed: {} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(())
    }

    fn write_record(&self, sid: &str, state_dir: &str, mode: Option<&str>) -> Res<()> {
        let mut map = serde_json::Map::new();
        map.insert("sid".to_owned(), json!(sid));
        map.insert("state_dir".to_owned(), json!(state_dir));
        if let Some(mode) = mode {
            map.insert("mode".to_owned(), json!(mode));
        }
        fs::write(self.state.join(SERVICE_FILE), serde_json::to_vec(&map)?)?;
        Ok(())
    }

    fn journal_bytes(&self) -> Res<Option<Vec<u8>>> {
        match fs::read(self.state.join("journal").join("journal.jsonl")) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn local_command(&self, op: &str) -> Res<Output> {
        Ok(Command::new(YCH)
            .args([op, "--daemon-config"])
            .arg(&self.config)
            .env_remove("YCH_TEST_SERVICE_CONFIG")
            .env_remove("YCH_TEST_TASK_CONFIG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?)
    }

    fn assert_refused(&self, op: &str) -> R {
        let before_lock = self.state.join("lockdown").exists();
        let before_journal = self.journal_bytes()?;
        let out = self.local_command(op)?;
        assert_eq!(out.status.code(), Some(1), "ych {op} stderr: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("ych {op}: refused: this command must be run as the service account\n"),
            "ych {op} must print the fixed refused line"
        );
        assert_eq!(self.state.join("lockdown").exists(), before_lock, "a refused {op} must not change the lock file");
        assert_eq!(self.journal_bytes()?, before_journal, "a refused {op} must not change the journal");
        Ok(())
    }

    fn assert_refused_all(&self) -> R {
        for op in ["lockdown", "unlock", "panic"] {
            self.assert_refused(op)?;
        }
        Ok(())
    }
}

impl Drop for TaskFixture {
    fn drop(&mut self) {
        // Best-effort cleanup (a panicking test still drops), but every
        // failure is printed with what was left behind: task, directory,
        // process.
        // Disable the task first so the minute trigger cannot restart ychd.
        // Only a confirmed missing task is skipped: when the query fails, the
        // task may exist, so disable and delete are still tried.
        if self.task_touched && !matches!(self.task_exists(), Ok(false)) {
            match schtasks(&["/Change", "/TN", r"\ych", "/DISABLE"]) {
                Ok(out) if out.status.success() => {}
                Ok(out) => eprintln!(
                    "ych task fixture cleanup: cannot disable task \\ych: {} {}",
                    String::from_utf8_lossy(&out.stdout).trim(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                Err(e) => eprintln!("ych task fixture cleanup: cannot disable task \\ych: {e}"),
            }
        }
        for job in &self.jobs {
            let pid_path = self.job_dir(job).join(PID_FILE);
            match fs::read(&pid_path) {
                Ok(bytes) => match serde_json::from_slice::<PidInfo>(&bytes) {
                    Ok(pid) => match ych_platform::windows::signal::kill_and_confirm(&pid, Duration::from_secs(5)) {
                        Ok(ych_platform::os::Stop::Stopped | ych_platform::os::Stop::Gone) => {}
                        Ok(outcome) => eprintln!(
                            "ych task fixture cleanup: job {job} processes (shim {}, child {}) may still be running ({outcome:?}); job dir {}",
                            pid.shim_pid,
                            pid.child_pid,
                            self.job_dir(job).display()
                        ),
                        Err(e) => eprintln!(
                            "ych task fixture cleanup: job {job} processes (shim {}, child {}) could not be killed: {e}; job dir {}",
                            pid.shim_pid,
                            pid.child_pid,
                            self.job_dir(job).display()
                        ),
                    },
                    Err(e) => {
                        eprintln!("ych task fixture cleanup: cannot parse {} for job {job}: {e}", pid_path.display())
                    }
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => eprintln!("ych task fixture cleanup: cannot read {} for job {job}: {e}", pid_path.display()),
            }
        }
        let daemon_file = self.state.join(platform_task::DAEMON_FILE);
        match platform_task::read_daemon_record(&self.state) {
            Some(record) => {
                let name = platform_task::event_name(record.pid, record.start);
                if let Err(e) = platform_task::try_signal_event(&name) {
                    eprintln!(
                        "ych task fixture cleanup: cannot signal daemon process {} stop event {name}: {e}; state dir {}",
                        record.pid,
                        self.state.display()
                    );
                }
                match platform_task::wait_event_gone(&name, Duration::from_secs(15)) {
                    Ok(true) => {}
                    Ok(false) => eprintln!(
                        "ych task fixture cleanup: daemon process {} did not stop within 15 s (event {name}); state dir {}",
                        record.pid,
                        self.state.display()
                    ),
                    Err(e) => eprintln!(
                        "ych task fixture cleanup: cannot wait for daemon process {} stop event {name}: {e}; state dir {}",
                        record.pid,
                        self.state.display()
                    ),
                }
                match platform_task::event_alive(&name) {
                    Ok(true) => {
                        let pid = record.pid.to_string();
                        match Command::new("taskkill").args(["/F", "/PID", pid.as_str()]).output() {
                            Ok(out) if out.status.success() => {}
                            Ok(out) => eprintln!(
                                "ych task fixture cleanup: taskkill daemon process {pid} failed: {} {}",
                                String::from_utf8_lossy(&out.stdout).trim(),
                                String::from_utf8_lossy(&out.stderr).trim()
                            ),
                            Err(e) => {
                                eprintln!("ych task fixture cleanup: cannot run taskkill for daemon process {pid}: {e}")
                            }
                        }
                        match platform_task::wait_event_gone(&name, Duration::from_secs(10)) {
                            Ok(true) => {}
                            Ok(false) => eprintln!(
                                "ych task fixture cleanup: daemon process {pid} still running (stop event {name} alive); state dir {}",
                                self.state.display()
                            ),
                            Err(e) => eprintln!(
                                "ych task fixture cleanup: cannot check stop event {name} of daemon process {pid}: {e}; state dir {}",
                                self.state.display()
                            ),
                        }
                    }
                    Ok(false) => {}
                    Err(e) => eprintln!(
                        "ych task fixture cleanup: cannot check stop event {name} of daemon process {}: {e}; state dir {}",
                        record.pid,
                        self.state.display()
                    ),
                }
            }
            None if daemon_file.exists() => {
                eprintln!(
                    "ych task fixture cleanup: cannot read {} (state dir {})",
                    daemon_file.display(),
                    self.state.display()
                )
            }
            None => {}
        }
        if self.task_touched {
            if !matches!(self.task_exists(), Ok(false)) {
                match schtasks(&["/Delete", "/TN", r"\ych", "/F"]) {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => eprintln!(
                        "ych task fixture cleanup: cannot delete task \\ych: {} {}",
                        String::from_utf8_lossy(&out.stdout).trim(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                    Err(e) => eprintln!("ych task fixture cleanup: cannot delete task \\ych: {e}"),
                }
            }
            match self.task_exists() {
                Ok(false) => {}
                Ok(true) => eprintln!(
                    "ych task fixture cleanup: scheduled task \\ych still exists (its minute trigger can restart ychd)"
                ),
                Err(e) => eprintln!(
                    "ych task fixture cleanup: scheduled task \\ych may still exist (its minute trigger can restart ychd): {e}"
                ),
            }
        }
        if self.service_installed && svc::service_exists(SERVICE_NAME) {
            if let Err(e) = svc::stop_service(SERVICE_NAME) {
                eprintln!("ych task fixture cleanup: cannot stop service {SERVICE_NAME}: {e}");
            }
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut stopped = false;
            while Instant::now() < deadline {
                match svc::service_status(SERVICE_NAME) {
                    Ok(status) if status.state == STATE_STOPPED => {
                        stopped = true;
                        break;
                    }
                    Err(_) => {
                        stopped = true;
                        break;
                    }
                    _ => std::thread::sleep(Duration::from_millis(100)),
                }
            }
            if !stopped {
                eprintln!("ych task fixture cleanup: service {SERVICE_NAME} did not reach Stopped within 30 s");
            }
            if let Err(e) = svc::delete_service(SERVICE_NAME) {
                eprintln!("ych task fixture cleanup: cannot delete service {SERVICE_NAME}: {e}");
            }
            let deadline = Instant::now() + Duration::from_secs(15);
            while svc::service_exists(SERVICE_NAME) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
            }
            if svc::service_exists(SERVICE_NAME) {
                eprintln!("ych task fixture cleanup: service {SERVICE_NAME} still exists after delete");
            }
        }
        match fs::remove_dir_all(&self.root) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!("ych task fixture cleanup: cannot remove temporary directory {}: {e}", self.root.display())
            }
        }
        if self.root.exists() {
            eprintln!("ych task fixture cleanup: temporary directory {} still exists", self.root.display());
        }
    }
}

/// W-07a: a missing task is `Ok(false)`, a failed query is `Err`. Read-only,
/// never touches `\ych`, so it runs without `YCH_TEST_TASK`.
#[test]
fn task_query_tells_missing_from_failed() -> R {
    let fx = TaskFixture::new("query")?;
    let missing = format!("ych-w07a-missing-{}", std::process::id());
    assert!(!fx.query_task_exists(r"\", &missing)?, "a task that was never registered is absent");
    // The folder does not exist, so the query fails before it looks for the task.
    let failed = fx.query_task_exists(&format!(r"\{missing}"), "ych");
    assert!(failed.is_err(), "a failed query must not look like an answer: {failed:?}");
    Ok(())
}

/// Fake `Schedule.Service` for `scripts_do_not_take_a_failed_query_for_a_missing_task`.
const FAKE_TASK_SERVICE: &str = r#"
$script:TaskName = 'ych'
function New-TaskService {
    if ($script:case -eq 'connect') { throw (New-Object System.IO.FileNotFoundException) }
    $folder = New-Object PSObject
    $folder | Add-Member ScriptMethod GetTask {
        if ($script:case -eq 'missing') { throw (New-Object System.IO.FileNotFoundException) }
        if ($script:case -eq 'denied') { throw (New-Object System.UnauthorizedAccessException) }
        return (New-Object PSObject -Property @{ Xml = '<Task />' })
    }
    $svc = New-Object PSObject -Property @{ Folder = $folder }
    $svc | Add-Member ScriptMethod GetFolder { return $this.Folder }
    return $svc
}
foreach ($case in 'missing', 'denied', 'connect', 'found') {
    try { $answer = [bool](Get-Answer) } catch { $answer = 'error' }
    "$($script:case)=$answer"
}
"#;

/// W-07b: in both deploy scripts only "not found" from `GetTask` means that
/// the task is missing; every other failure is thrown. Runs the functions
/// from the scripts against a fake service, so no real task is touched.
#[test]
fn scripts_do_not_take_a_failed_query_for_a_missing_task() -> R {
    let fx = TaskFixture::new("script-query")?;
    for (file, function, answer) in [
        ("install.ps1", "function Test-TaskExists", "Test-TaskExists"),
        ("uninstall.ps1", "function Get-TaskInfo", "$null -ne (Get-TaskInfo)"),
    ] {
        let text = fs::read_to_string(repo_file("deploy/windows").join(file))?;
        let body = function_body(&text, function)?;
        let path = fx.root.join(file);
        fs::write(&path, format!("{body}\nfunction Get-Answer {{ {answer} }}\n{FAKE_TASK_SERVICE}"))?;
        for shell in shells() {
            let out = Command::new(shell)
                .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
                .arg(&path)
                .stdin(Stdio::null())
                .output()?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            let lines: Vec<&str> = stdout.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
            assert_eq!(
                lines,
                ["missing=False", "denied=error", "connect=error", "found=True"],
                "{shell} {file}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    Ok(())
}

fn stop_file_script(stop_file: &Path) -> String {
    format!(
        "$stop = {0}; $end = (Get-Date).AddMinutes(10); while ((Get-Date) -lt $end) {{ if (Test-Path -LiteralPath $stop) {{ exit 7 }}; Start-Sleep -Milliseconds 200 }}; exit 9",
        ps_quote(&stop_file.to_string_lossy())
    )
}

/// Checks the task DACL by meaning (task card appendix, ADR-0018): only allow
/// ACEs for SYSTEM, Administrators and the current account; SYSTEM and
/// Administrators each have full control (FA); the account's union of rights
/// stays within read/execute and includes both read and execute; no ACE is
/// inherited.
fn assert_task_dacl(sddl: &str, sid: &str) {
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const READ_EXECUTE: u32 = 0x0012_00A9; // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
    const READ_AND_EXECUTE: u32 = 0x0000_0021; // FILE_READ_DATA | FILE_EXECUTE

    fn parse_rights(field: &str) -> Option<u32> {
        const RIGHTS: [(&str, u32); 21] = [
            ("REA", 0x0000_0008), // FILE_READ_EA
            ("WEA", 0x0000_0010), // FILE_WRITE_EA
            ("FA", 0x001F_01FF),  // FILE_ALL_ACCESS
            ("FR", 0x0012_0089),  // FILE_GENERIC_READ
            ("FW", 0x0012_0116),  // FILE_GENERIC_WRITE
            ("FX", 0x0012_00A0),  // FILE_GENERIC_EXECUTE
            ("GA", 0x1000_0000),  // GENERIC_ALL
            ("GR", 0x8000_0000),  // GENERIC_READ
            ("GW", 0x4000_0000),  // GENERIC_WRITE
            ("GX", 0x2000_0000),  // GENERIC_EXECUTE
            ("RC", 0x0002_0000),  // READ_CONTROL
            ("SD", 0x0001_0000),  // DELETE
            ("WD", 0x0004_0000),  // WRITE_DAC (FILE_WRITE_DATA is a write right too)
            ("WO", 0x0008_0000),  // WRITE_OWNER
            ("RD", 0x0000_0001),  // FILE_READ_DATA
            ("AD", 0x0000_0004),  // FILE_APPEND_DATA
            ("DC", 0x0000_0040),  // FILE_DELETE_CHILD
            ("RA", 0x0000_0080),  // FILE_READ_ATTRIBUTES
            ("WA", 0x0000_0100),  // FILE_WRITE_ATTRIBUTES
            ("X", 0x0000_0020),   // FILE_EXECUTE
            ("S", 0x0010_0000),   // SYNCHRONIZE
        ];
        if let Some(hex) = field.strip_prefix("0x").or_else(|| field.strip_prefix("0X")) {
            return u32::from_str_radix(hex, 16).ok();
        }
        let mut mask = 0u32;
        let mut rest = field;
        while !rest.is_empty() {
            let (code, bits) = RIGHTS.iter().find(|(code, _)| rest.starts_with(*code))?;
            mask |= *bits;
            rest = &rest[code.len()..];
        }
        Some(mask)
    }

    let sid_upper = sid.to_ascii_uppercase();
    let normalize = |trustee: &str| -> Option<u8> {
        let trustee = trustee.to_ascii_uppercase();
        if trustee == "SY" || trustee == "S-1-5-18" {
            Some(0) // SYSTEM
        } else if trustee == "BA" || trustee == "S-1-5-32-544" {
            Some(1) // Administrators
        } else if trustee == sid_upper || (sid_upper.ends_with("-500") && trustee == "LA") {
            Some(2) // current account; Windows abbreviates RID 500 as LA
        } else {
            None
        }
    };

    let rest = sddl.strip_prefix("D:").unwrap_or_else(|| panic!("task SDDL has a DACL: {sddl}"));
    let flags_len = rest.find('(').unwrap_or(rest.len());
    let dacl_flags = &rest[..flags_len];
    assert!(dacl_flags.is_empty() || dacl_flags == "P", "DACL flags are empty or P only (no AI/AR etc.): {sddl}");
    let mut rest = &rest[flags_len..];
    let mut system_fa = false;
    let mut admins_fa = false;
    let mut account_rights = 0u32;
    while let Some(after_open) = rest.strip_prefix('(') {
        let close = after_open.find(')').unwrap_or_else(|| panic!("unterminated ACE in task SDDL: {sddl}"));
        let ace = &after_open[..close];
        rest = &after_open[close + 1..];
        let fields: Vec<&str> = ace.split(';').collect();
        assert_eq!(fields.len(), 6, "ACE has six fields ({ace:?}) in: {sddl}");
        let (ace_type, ace_flags, rights_field, object_guid, inherit_guid, trustee) =
            (fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]);
        assert_eq!(ace_type, "A", "task DACL has allow ACEs only ({ace:?}) in: {sddl}");
        assert!(
            ace_flags.is_empty(),
            "task DACL has no inherited ACEs (ACE flags ID/OI/CI/IO/NP must be absent: {ace_flags:?}) ({ace:?}) in: {sddl}"
        );
        assert!(object_guid.is_empty() && inherit_guid.is_empty(), "task DACL has no object ACEs ({ace:?}) in: {sddl}");
        let rights = parse_rights(rights_field)
            .unwrap_or_else(|| panic!("unknown SDDL rights {rights_field:?} in {ace:?}: {sddl}"));
        let full_control = (rights & FILE_ALL_ACCESS) == FILE_ALL_ACCESS || (rights & GENERIC_ALL) != 0;
        match normalize(trustee) {
            Some(0) => system_fa |= full_control,
            Some(1) => admins_fa |= full_control,
            Some(2) => account_rights |= rights,
            _ => panic!("unexpected principal {trustee:?} in {ace:?}: {sddl}"),
        }
    }
    assert!(rest.is_empty(), "trailing text after task DACL: {rest:?} in: {sddl}");
    assert!(system_fa, "SYSTEM has full control (FA): {sddl}");
    assert!(admins_fa, "Administrators have full control (FA): {sddl}");
    assert_eq!(
        account_rights & !READ_EXECUTE,
        0,
        "the account has read/execute rights only (no write, delete, WRITE_DAC or WRITE_OWNER), got {account_rights:#010x}: {sddl}"
    );
    assert_eq!(
        account_rights & READ_AND_EXECUTE,
        READ_AND_EXECUTE,
        "the account has read and execute, got {account_rights:#010x}: {sddl}"
    );
}

/// spec §12.3 "Accounts"/"Task mode", ADR-0018 item 1: the real install
/// script in default mode (`Task`) succeeds with an empty stdin and
/// `-NonInteractive` (no password prompt). The principal is the current account's
/// SID, S4U, HighestAvailable; the pre-placed `daemon.toml` is byte-identical
/// afterwards; `whoami` succeeds; a job runs as this account; `service.json`
/// records mode `task` and `daemon.json` becomes ready.
#[test]
fn task_install_needs_no_password() -> R {
    let _serial = service_lock();
    if !task_enabled() {
        return Ok(());
    }
    let mut fx = TaskFixture::new("install")?;
    let config_before = fs::read(&fx.config)?;
    // Default -Mode is Task; stdin is empty (Stdio::null) and PowerShell runs
    // with -NonInteractive inside install().
    fx.install(Path::new(YCH), None)?;

    assert_eq!(fs::read(&fx.config)?, config_before, "the pre-placed daemon.toml must be byte-identical");
    let sid = current_user_sid()?;
    let info = fx.task_info()?;
    let principal = info["user_id"].as_str().unwrap_or_default();
    assert_eq!(account_sid(principal)?, sid, "principal UserId resolves to the current SID: {info}");
    assert_ne!(account_sid(principal)?, "S-1-5-18", "never LocalSystem: {info}");
    assert_eq!(info["logon_type"], "S4U", "logon type is S4U: {info}");
    assert_eq!(info["run_level"], "HighestAvailable", "run level is Highest: {info}");
    assert_eq!(info["actions"], 1, "exactly one action: {info}");
    let command = info["command"].as_str().unwrap_or_default();
    assert_eq!(command.to_ascii_lowercase(), fx.install_path.to_string_lossy().to_ascii_lowercase(), "{info}");
    let arguments = info["arguments"].as_str().unwrap_or_default();
    assert!(
        arguments.to_ascii_lowercase().starts_with("daemon --task --daemon-config "),
        "task arguments: {arguments:?}"
    );
    assert!(
        arguments.to_ascii_lowercase().contains(&fx.config.to_string_lossy().to_ascii_lowercase()),
        "task arguments name the config: {arguments:?}"
    );
    // Card appendix (ADR-0018): both triggers, IgnoreNew, no time limit,
    // priority 5, battery/idle settings off, StartWhenAvailable, no
    // RestartOnFailure.
    assert_eq!(info["boot_triggers"], 1, "exactly one BootTrigger: {info}");
    assert_eq!(info["time_triggers"], 1, "exactly one TimeTrigger: {info}");
    assert_eq!(info["time_interval"], "PT1M", "the TimeTrigger repeats every minute: {info}");
    assert_eq!(info["time_start_boundary"], "2020-01-01T00:00:00", "the TimeTrigger starts in the past: {info}");
    let empty_or_null = |value: &Value| value.is_null() || value.as_str().is_some_and(str::is_empty);
    assert!(empty_or_null(&info["time_duration"]), "the TimeTrigger has no repetition duration (no end): {info}");
    assert!(empty_or_null(&info["time_end_boundary"]), "the TimeTrigger has no end boundary: {info}");
    assert_eq!(info["multiple_instances"], "IgnoreNew", "MultipleInstancesPolicy: {info}");
    assert_eq!(info["execution_time_limit"], "PT0S", "no execution time limit: {info}");
    assert_eq!(info["priority"], "5", "Priority: {info}");
    assert_eq!(info["disallow_start_if_on_batteries"], "false", "DisallowStartIfOnBatteries: {info}");
    assert_eq!(info["stop_if_going_on_batteries"], "false", "StopIfGoingOnBatteries: {info}");
    assert_eq!(info["stop_on_idle_end"], "false", "IdleSettings StopOnIdleEnd: {info}");
    assert_eq!(info["restart_on_idle"], "false", "IdleSettings RestartOnIdle: {info}");
    assert_eq!(info["start_when_available"], "true", "StartWhenAvailable: {info}");
    assert_eq!(info["restart_on_failure"], false, "no RestartOnFailure: {info}");
    // Task Scheduler normalizes the task SDDL on registration: it drops the
    // `P` (protected DACL) flag and adds a read ACE for the task principal,
    // so judge the DACL by meaning instead of comparing one exact string.
    let sddl = info["sddl"].as_str().unwrap_or_default();
    assert_task_dacl(sddl, &sid);

    let record: Value = serde_json::from_slice(&fs::read(fx.state.join(SERVICE_FILE))?)?;
    assert_eq!(record["sid"], sid, "service.json sid: {record}");
    assert_eq!(record["mode"], "task", "service.json mode: {record}");
    assert_eq!(
        record["state_dir"].as_str(),
        Some(normalize_path(&fx.state)?.to_string_lossy().as_ref()),
        "service.json state_dir: {record}"
    );
    let ready = fx.wait_status_ready(Duration::from_secs(10))?;
    assert_eq!(ready["running"], true, "{ready}");
    assert_eq!(ready["ready"], true, "{ready}");
    let daemon = fx.wait_record(None, Duration::from_secs(10))?;
    assert!(daemon.ready);

    let whoami = fx.call("whoami", &json!({}))?;
    assert_eq!(whoami["host"], "t", "{whoami}");
    assert_eq!(whoami["proto"], "ych/1", "{whoami}");

    let me = String::from_utf8_lossy(&Command::new("whoami").output()?.stdout).trim().to_owned();
    let v = fx.call("exec", &json!({ "argv": ["cmd", "/c", "whoami"], "wait_ms": 10000 }))?;
    assert_eq!(err_code(&v), None, "{v}");
    let job = v["job"].as_str().ok_or("job id in exec result")?.to_owned();
    fx.jobs.push(job.clone());
    let text = fx.wait_job_text(&job, Duration::from_secs(10))?;
    assert_eq!(
        text.trim().to_ascii_lowercase(),
        me.to_ascii_lowercase(),
        "a job runs as this account (expected {me:?}, got {text:?})"
    );
    Ok(())
}

/// spec §12.3 "Task mode" / card item 1: when `daemon.json` cannot be marked
/// ready (`YCH_TEST_FAIL_DAEMON_READY`, debug builds), the daemon logs the
/// failure, triggers its stop event and exits 1 instead of serving while
/// `daemonctl status` reports not ready.
#[test]
fn daemon_exits_1_when_ready_record_write_fails() -> R {
    let fx = TaskFixture::new("ready-fail")?;
    let mut child = Command::new(YCH)
        .args(["daemon", "--task", "--daemon-config"])
        .arg(&fx.config)
        .env("YCH_TEST_FAIL_DAEMON_READY", "1")
        .env_remove("YCH_TEST_SERVICE_CONFIG")
        .env_remove("YCH_TEST_TASK_CONFIG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            return Err(format!(
                "ych daemon --task kept running after the ready write failed; log:\n{}",
                fx.log_text()?
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let log = fx.log_text()?;
    assert_eq!(status.code(), Some(1), "ready write failure must exit 1; log:\n{log}");
    let record = platform_task::read_daemon_record(&fx.state).ok_or("daemon.json must exist")?;
    assert!(!record.ready, "daemon.json must not say ready: {record:?}");
    let name = platform_task::event_name(record.pid, record.start);
    assert!(!platform_task::event_alive(&name)?, "the stop event {name} must be gone after exit");
    assert!(log.contains("cannot mark daemon.json ready"), "log must name the failed ready write:\n{log}");
    Ok(())
}

/// spec §12.3 "Task mode": "ending the task or restarting ychd does not
/// affect running jobs." With a job running: `ych daemonctl restart` changes
/// `daemon.json`'s pid; the job's `pid.json` is unchanged and
/// `job::open_verified` succeeds; stopping the task through the Task
/// Scheduler (COM `Stop`) leaves the job running; after the daemon recovers,
/// the stop file yields exit 7 through `ych wait`.
#[test]
fn jobs_survive_task_restart_and_stop() -> R {
    let _serial = service_lock();
    if !task_enabled() {
        return Ok(());
    }
    let mut fx = TaskFixture::new("restart")?;
    fx.install(Path::new(YCH), Some("Task"))?;
    let _ = fx.wait_record(None, Duration::from_secs(10))?;

    let stop_file = fx.root.join("stop-w07-job");
    let script = stop_file_script(&stop_file);
    let powershell = powershell_exe()?.to_string_lossy().into_owned();
    let job = fx.start_job(&[&powershell, "-NoProfile", "-NonInteractive", "-Command", &script])?;
    let before = fx.wait_pid(&job, Duration::from_secs(15))?;
    let handle = job::open_verified(&before).map_err(|e| format!("open_verified before restart: {e:?}"))?;
    assert!(job::active_processes(&handle)? > 0, "the job must have active processes before the restart");
    let old_record = platform_task::read_daemon_record(&fx.state).ok_or("daemon.json before restart")?;
    assert!(old_record.ready);

    let out = fx.daemonctl("restart")?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "daemonctl restart failed: stdout {} stderr {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let new_record = fx.wait_record(Some(&old_record), Duration::from_secs(15))?;
    assert!(new_record.ready);
    assert_ne!(new_record.pid, old_record.pid, "daemon.json pid must change after daemonctl restart");
    assert_ne!(new_record.start, old_record.start, "daemon.json start must change after daemonctl restart");

    let after = fx.wait_pid(&job, Duration::from_secs(5))?;
    assert_eq!(after, before, "the job's pid.json must not change across a daemon restart");
    let handle = job::open_verified(&after).map_err(|e| format!("open_verified after restart: {e:?}"))?;
    assert!(job::active_processes(&handle)? > 0, "the job must still have active processes after restart");
    let v = fx.call("job.get", &json!({ "job": job }))?;
    assert_eq!(v["state"], "running", "the job is still running after the restart: {v}");

    // Stop the task through the Task Scheduler (COM Stop): the daemon ends,
    // the job (its shim left the task's job) stays alive.
    let before_stop = platform_task::read_daemon_record(&fx.state).ok_or("daemon.json before task stop")?;
    fx.stop_task_com()?;
    let old_name = platform_task::event_name(before_stop.pid, before_stop.start);
    assert!(
        platform_task::wait_event_gone(&old_name, Duration::from_secs(30))?,
        "the stopped task's daemon event must disappear"
    );
    let after_stop = fx.wait_pid(&job, Duration::from_secs(5))?;
    assert_eq!(after_stop, before, "the job's pid.json must not change when the task is stopped");
    let handle = job::open_verified(&after_stop).map_err(|e| format!("open_verified after task stop: {e:?}"))?;
    assert!(job::active_processes(&handle)? > 0, "the job must still run after the task is stopped");

    // Recovery: the every-minute TimeTrigger starts ychd again (bounded 90 s).
    let _recovered = fx.wait_record(Some(&before_stop), Duration::from_secs(90))?;
    let _ = fx.wait_status_ready(Duration::from_secs(15))?;

    fs::write(&stop_file, b"stop\n")?;
    let out = fx.ych_client(&["wait", "t", &job])?;
    assert_eq!(
        out.status.code(),
        Some(7),
        "ych wait must return the job exit code 7: stdout {} stderr {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let exit = fx.wait_exit(&job, Duration::from_secs(10))?;
    assert_eq!(exit.code, Some(7), "exit.json: {exit:?}");
    Ok(())
}

/// spec §12.3 "Task mode": "within about a minute after it ended for any
/// reason" — ending the daemon process makes the task restart it and be ready
/// within 90 s.
#[test]
fn killed_daemon_comes_back() -> R {
    let _serial = service_lock();
    if !task_enabled() {
        return Ok(());
    }
    let mut fx = TaskFixture::new("killed")?;
    fx.install(Path::new(YCH), Some("Task"))?;
    let old = fx.wait_record(None, Duration::from_secs(10))?;
    assert!(old.ready);

    let out = Command::new("taskkill").args(["/F", "/PID", &old.pid.to_string()]).output()?;
    assert!(
        out.status.success(),
        "taskkill failed: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let old_name = platform_task::event_name(old.pid, old.start);
    assert!(
        platform_task::wait_event_gone(&old_name, Duration::from_secs(15))?,
        "the killed daemon's stop event must disappear"
    );
    let started = Instant::now();
    let new = fx.wait_record(Some(&old), Duration::from_secs(90))?;
    assert!(new.ready);
    assert_ne!(new.pid, old.pid, "a new daemon process must be running");
    assert!(
        started.elapsed() <= Duration::from_secs(90),
        "the daemon must come back within 90 s (took {:?})",
        started.elapsed()
    );
    let status = fx.wait_status_ready(Duration::from_secs(15))?;
    assert_eq!(status["ready"], true, "{status}");
    Ok(())
}

/// spec §12.3 "Task mode", ADR-0018 item 1: repeating the install script is
/// a repair/upgrade: with a different `ych.exe` (a few bytes appended) the
/// installed binary is replaced, the new daemon becomes ready and a running
/// job is unaffected (`pid.json` unchanged, `job::open_verified` succeeds),
/// while `daemon.toml` and the host key stay unchanged.
#[test]
fn reinstall_upgrades_in_place() -> R {
    let _serial = service_lock();
    if !task_enabled() {
        return Ok(());
    }
    let mut fx = TaskFixture::new("upgrade")?;
    fx.install(Path::new(YCH), Some("Task"))?;
    let old_record = fx.wait_record(None, Duration::from_secs(10))?;

    let stop_file = fx.root.join("stop-w07-upgrade");
    let script = stop_file_script(&stop_file);
    let powershell = powershell_exe()?.to_string_lossy().into_owned();
    let job = fx.start_job(&[&powershell, "-NoProfile", "-NonInteractive", "-Command", &script])?;
    let before = fx.wait_pid(&job, Duration::from_secs(15))?;
    let handle = job::open_verified(&before).map_err(|e| format!("open_verified before upgrade: {e:?}"))?;
    assert!(job::active_processes(&handle)? > 0);
    let config_before = fs::read(&fx.config)?;
    let key_before = fs::read(fx.host.join("host.key.pem"))?;

    let upgrade_dir = fx.root.join("升级 输出");
    fs::create_dir_all(&upgrade_dir)?;
    let upgraded = upgrade_dir.join("ych-upgraded.exe");
    let mut bytes = fs::read(YCH)?;
    bytes.extend_from_slice(b"YCHW07");
    fs::write(&upgraded, &bytes)?;

    fx.install(&upgraded, Some("Task"))?;
    assert_eq!(fs::read(&fx.install_path)?, bytes, "the installed ych.exe must be the new binary");
    let new_record = fx.wait_record(Some(&old_record), Duration::from_secs(30))?;
    assert!(new_record.ready);
    assert_ne!(new_record.pid, old_record.pid, "the new daemon must run from the upgraded binary");
    let status = fx.wait_status_ready(Duration::from_secs(10))?;
    assert_eq!(status["ready"], true, "{status}");

    let after = fx.wait_pid(&job, Duration::from_secs(5))?;
    assert_eq!(after, before, "the running job's pid.json must not change across the upgrade");
    let handle = job::open_verified(&after).map_err(|e| format!("open_verified after upgrade: {e:?}"))?;
    assert!(job::active_processes(&handle)? > 0, "the running job must survive the upgrade");
    assert_eq!(fs::read(&fx.config)?, config_before, "daemon.toml must not change during an upgrade");
    assert_eq!(fs::read(fx.host.join("host.key.pem"))?, key_before, "host.key.pem must not change during an upgrade");

    fs::write(&stop_file, b"stop\n")?;
    let out = fx.ych_client(&["wait", "t", &job])?;
    assert_eq!(out.status.code(), Some(7), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    Ok(())
}

/// spec §12.3 "Accounts": "installed in one of two modes, never both at
/// once" and ADR-0018 item 1: with a `ych` service already installed, running
/// the install script in Task mode removes the service and brings the task to
/// ready while `daemon.toml`, the host key and the state stay unchanged.
#[test]
fn service_install_is_converted() -> R {
    let _serial = service_lock();
    if !task_enabled() {
        return Ok(());
    }
    let Some(password) = service_password() else {
        eprintln!("skipping service_install_is_converted: no service credentials locally");
        return Ok(());
    };
    let mut fx = TaskFixture::new("convert")?;
    let sid = current_user_sid()?;
    let start_name = account_name_for_sid(&sid)?;
    let binary_path = format!("\"{YCH}\" daemon --service {}", daemon_config_arg(&fx.config));
    svc::create_service(SERVICE_NAME, "Yichuan daemon (ych test)", &binary_path, &start_name, &password)?;
    fx.service_installed = true;
    svc::start_service(SERVICE_NAME)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(status) = svc::service_status(SERVICE_NAME)
            && status.state == STATE_RUNNING
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err("the test service did not reach Running".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let config_before = fs::read(&fx.config)?;
    let key_before = fs::read(fx.host.join("host.key.pem"))?;

    fx.install(Path::new(YCH), Some("Task"))?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while svc::service_exists(SERVICE_NAME) {
        if Instant::now() >= deadline {
            return Err("service ych still exists after the Task-mode install".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let ready = fx.wait_status_ready(Duration::from_secs(15))?;
    assert_eq!(ready["ready"], true, "{ready}");
    let info = fx.task_info()?;
    let principal = info["user_id"].as_str().unwrap_or_default();
    assert_eq!(account_sid(principal)?, sid, "task principal resolves to the current SID: {info}");
    assert_eq!(info["logon_type"], "S4U", "{info}");
    let record: Value = serde_json::from_slice(&fs::read(fx.state.join(SERVICE_FILE))?)?;
    assert_eq!(record["sid"], sid, "{record}");
    assert_eq!(record["mode"], "task", "service.json mode after conversion: {record}");
    assert_eq!(fs::read(&fx.config)?, config_before, "daemon.toml must not change during conversion");
    assert_eq!(fs::read(fx.host.join("host.key.pem"))?, key_before, "host.key.pem must not change during conversion");
    Ok(())
}

/// spec §12.3 "Accounts"/"Lockdown"/"Task mode": the identity check reads the
/// mode's installed definition only and never falls back to the other mode.
/// A tampered SID or `state_dir`, an unknown `mode`, and a task action whose
/// `--daemon-config` resolves to another state each make `lockdown`,
/// `unlock` and `panic` exit 1 with the fixed line while the lock file and
/// journal stay unchanged; a consistent record can lock and unlock; with
/// `mode` = `task` and the task missing, the commands are refused even when a
/// matching `ych` service exists.
#[test]
fn task_identity_mismatch_refused() -> R {
    let _serial = service_lock();
    if !task_enabled() {
        return Ok(());
    }
    let mut fx = TaskFixture::new("identity")?;
    fx.install(Path::new(YCH), Some("Task"))?;
    let _ = fx.wait_record(None, Duration::from_secs(10))?;
    let sid = current_user_sid()?;
    let state = normalize_path(&fx.state)?;
    let state_str = state.to_string_lossy().into_owned();

    let job = fx.start_job(&["ping", "-n", "120", "127.0.0.1"])?;
    std::thread::sleep(Duration::from_millis(300));

    // 1. service.json SID is not the installed account / caller SID.
    fx.write_record("S-1-5-18", &state_str, Some("task"))?;
    fx.assert_refused_all()?;

    // 2. Same SID, service.json state_dir is another absolute path.
    let other_state = normalize_path(&fx.root.join("other-state"))?;
    fx.write_record(&sid, &other_state.to_string_lossy(), Some("task"))?;
    fx.assert_refused_all()?;

    // 3. mode is an unknown value.
    fx.write_record(&sid, &state_str, Some("bogus"))?;
    fx.assert_refused_all()?;

    // Restore: a consistent record lets the current account lock and unlock.
    fx.write_record(&sid, &state_str, Some("task"))?;
    let out = fx.local_command("lockdown")?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(fx.state.join("lockdown").is_file(), "authorized lockdown writes the lock");
    let out = fx.local_command("unlock")?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(!fx.state.join("lockdown").exists(), "authorized unlock removes the lock");

    // 4. The task action's --daemon-config points to another state (same SID).
    let alt_dir = fx.root.join("alt-host");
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
    let alt_arguments = format!("daemon --task --daemon-config \"{}\"", alt_config.display());
    fx.register_task(&alt_arguments, &sid)?;
    fx.assert_refused_all()?;
    let original_arguments = format!("daemon --task --daemon-config \"{}\"", fx.config.display());
    fx.register_task(&original_arguments, &sid)?;
    let out = fx.local_command("lockdown")?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(fx.state.join("lockdown").is_file(), "restored task allows lockdown");
    let out = fx.local_command("unlock")?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    fx.ensure_daemon_running()?;

    let killed = fx.call("job.signal", &json!({ "job": job, "signal": "KILL" }))?;
    assert_eq!(killed["delivered"], true, "{killed}");
    let out = fx.ych_client(&["wait", "t", &job])?;
    assert_eq!(out.status.code(), Some(137), "stderr: {}", String::from_utf8_lossy(&out.stderr));

    // 5. mode = task with the task missing: refused even when a matching ych
    // service exists (the other mode is never consulted as a fallback).
    if let Some(password) = service_password() {
        // Disable and stop the task daemon before deleting it so the minute
        // trigger cannot start a new instance during the check.
        let _ = schtasks(&["/Change", "/TN", r"\ych", "/DISABLE"])?;
        let stopped = fx.daemonctl("stop")?;
        assert_eq!(stopped.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&stopped.stderr));
        fx.delete_task()?;
        assert!(!fx.task_exists()?, "the task must be gone for the missing-task check");
        let start_name = account_name_for_sid(&sid)?;
        let binary_path = format!("\"{YCH}\" daemon --service {}", daemon_config_arg(&fx.config));
        svc::create_service(SERVICE_NAME, "Yichuan daemon (ych test)", &binary_path, &start_name, &password)?;
        fx.service_installed = true;
        fx.assert_refused_all()?;
        if svc::service_exists(SERVICE_NAME) {
            let _ = svc::stop_service(SERVICE_NAME);
        }
        let _ = svc::delete_service(SERVICE_NAME);
        let deadline = Instant::now() + Duration::from_secs(15);
        while svc::service_exists(SERVICE_NAME) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        if svc::service_exists(SERVICE_NAME) {
            return Err("service ych was not removed after the missing-task check".into());
        }
        fx.service_installed = false;
    } else {
        eprintln!(
            "skipping missing-task-with-service subcase: no service credentials (set YCH_TEST_SERVICE_PASSWORD locally)"
        );
    }
    Ok(())
}

/// spec §12.3 "Task mode" / ADR-0018: `uninstall.ps1` removes the task
/// (disable -> daemonctl stop -> delete) and only the task: `daemon.toml`,
/// keys, `service.json` and state remain, and the running job is not ended
/// (it finishes normally with exit 7 when its stop file appears).
#[test]
fn uninstall_removes_only_the_task() -> R {
    let _serial = service_lock();
    if !task_enabled() {
        return Ok(());
    }
    let mut fx = TaskFixture::new("uninstall")?;
    fx.install(Path::new(YCH), Some("Task"))?;
    let _ = fx.wait_record(None, Duration::from_secs(10))?;

    let stop_file = fx.root.join("stop-w07-uninstall");
    let script = stop_file_script(&stop_file);
    let powershell = powershell_exe()?.to_string_lossy().into_owned();
    let job = fx.start_job(&[&powershell, "-NoProfile", "-NonInteractive", "-Command", &script])?;
    let before = fx.wait_pid(&job, Duration::from_secs(15))?;
    let _handle = job::open_verified(&before).map_err(|e| format!("open_verified before uninstall: {e:?}"))?;
    let config_before = fs::read(&fx.config)?;
    let key_before = fs::read(fx.host.join("host.key.pem"))?;
    let cert_before = fs::read(fx.host.join("host.cert.pem"))?;
    let record_before = fs::read(fx.state.join(SERVICE_FILE))?;

    assert!(fx.task_exists()?, "the installed task must be found before uninstall");
    let uninstall = repo_file("deploy/windows/uninstall.ps1");
    let out = Command::new(powershell_exe()?)
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&uninstall)
        .env("LOCALAPPDATA", &fx.local_appdata)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    assert!(
        out.status.success(),
        "uninstall.ps1 failed (status {:?}): stdout {} stderr {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!fx.task_exists()?, "the scheduled task must be deleted");

    assert_eq!(fs::read(&fx.config)?, config_before, "daemon.toml must remain unchanged");
    assert_eq!(fs::read(fx.host.join("host.key.pem"))?, key_before, "host.key.pem must remain unchanged");
    assert_eq!(fs::read(fx.host.join("host.cert.pem"))?, cert_before, "host.cert.pem must remain unchanged");
    assert!(fx.state.is_dir(), "the state directory must remain");
    assert_eq!(fs::read(fx.state.join(SERVICE_FILE))?, record_before, "service.json must remain unchanged");

    let after = fx.wait_pid(&job, Duration::from_secs(5))?;
    assert_eq!(after, before, "uninstall must not change the running job's pid.json");
    let handle = job::open_verified(&after).map_err(|e| format!("open_verified after uninstall: {e:?}"))?;
    assert!(job::active_processes(&handle)? > 0, "the running job must not be ended by uninstall");
    fs::write(&stop_file, b"stop\n")?;
    let exit = fx.wait_exit(&job, Duration::from_secs(15))?;
    assert_eq!(exit.code, Some(7), "the job ends normally after uninstall: {exit:?}");
    Ok(())
}
