//! `ych up` on Windows (ADR-0024). Everything runs with the rights of the
//! caller, except one step that Windows asks the owner to confirm: the
//! scheduled task, installed by deploy/windows/install.ps1, and the firewall.
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use ych_platform::windows::{account, security, task};

use super::host::{Setup, WorkDir, say, tail};
use super::{Reach, UpOptions, reach, valid_name};

const INSTALL_PS1: &str = include_str!("../../../../deploy/windows/install.ps1");
const INSTALL_LOG: &str = "install.log";

/// Exit codes of the elevated step.
const FAILED: u8 = 1;
const FIREWALL_FAILED: u8 = 4;
const OTHER_ACCOUNT: u8 = 5;
/// Of `ELEVATE`: the step did not run at all.
const NOT_CONFIRMED: i32 = 223;

/// Run the program in `YCH_UP_EXE` as administrator and wait for it. Windows
/// asks the owner, unless this process is elevated already.
const ELEVATE: &str = "\
$ErrorActionPreference = 'Stop'; \
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent(); \
$a = @{ FilePath = $env:YCH_UP_EXE; ArgumentList = $env:YCH_UP_ARGS; Wait = $true; PassThru = $true; WindowStyle = 'Hidden' }; \
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { $a.Verb = 'RunAs' }; \
try { $p = Start-Process @a } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 223 }; \
exit $p.ExitCode";

const FIREWALL_ADD: &str = "\
$ErrorActionPreference = 'Stop'; \
Get-NetFirewallRule -Name $env:YCH_UP_RULE -ErrorAction SilentlyContinue | Remove-NetFirewallRule; \
$null = New-NetFirewallRule -Name $env:YCH_UP_RULE -DisplayName $env:YCH_UP_RULE -Direction Inbound -Action Allow \
-Protocol TCP -LocalPort 7022 -RemoteAddress $env:YCH_UP_REMOTE.Split(',')";

const FIREWALL_CHECK: &str = "\
$r = Get-NetFirewallRule -Name $env:YCH_UP_RULE -ErrorAction SilentlyContinue; \
if ($r -and [string]$r.Enabled -eq 'True') { exit 0 }; exit 1";

#[derive(clap::Args, Debug)]
pub(crate) struct ElevatedOptions {
    #[arg(long)]
    sid: String,
    #[arg(long)]
    account: String,
    #[arg(long)]
    daemon_config: PathBuf,
    /// Working directory of `ych up`; the log goes there
    #[arg(long)]
    dir: PathBuf,
    /// Firewall rule for port 7022, and the addresses that it lets in
    #[arg(long, requires = "remote")]
    rule: Option<String>,
    #[arg(long, requires = "rule")]
    remote: Option<String>,
}

/// One rule for each group, so that a second `ych up` takes nothing away
/// from the agents of the first.
fn firewall_rule(reach: &Reach) -> (&'static str, &'static str) {
    match reach {
        Reach::Tailnet => ("ych-7022-tailnet", "100.64.0.0/10,fd7a:115c:a1e0::/48"),
        Reach::Private => {
            ("ych-7022-private", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fc00::/7,fe80::/10")
        }
        Reach::Unknown => ("ych-7022-any", "Any"),
    }
}

/// Windows PowerShell. A `PSModulePath` inherited from PowerShell 7 would make
/// it load modules that it cannot run.
fn powershell() -> Result<Command> {
    let mut cmd = Command::new(task::system_directory()?.join(r"WindowsPowerShell\v1.0\powershell.exe"));
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]).env_remove("PSModulePath");
    cmd.stdin(Stdio::null());
    Ok(cmd)
}

/// `ych up-elevated`: runs without a visible window, so all it has to say goes
/// into the log.
pub(crate) fn elevated(opts: &ElevatedOptions) -> Result<u8> {
    let mut log = File::options().create(true).append(true).open(opts.dir.join(INSTALL_LOG))?;
    // A standard user can only confirm with another account, which would then
    // be the one that gets the installation.
    if security::current_user_sid()? != opts.sid {
        return Ok(OTHER_ACCOUNT);
    }
    let result = install(opts, &log);
    if let Err(e) = &result {
        writeln!(log, "{e:#}")?;
    }
    Ok(result.unwrap_or(FAILED))
}

fn install(opts: &ElevatedOptions, log: &File) -> Result<u8> {
    let script = opts.dir.join("install.ps1");
    fs::write(&script, INSTALL_PS1)?;
    let status = powershell()?
        .arg("-File")
        .arg(&script)
        .arg("-Binary")
        .arg(std::env::current_exe()?)
        .arg("-Account")
        .arg(&opts.account)
        .arg("-DaemonConfig")
        .arg(&opts.daemon_config)
        .stdout(log.try_clone()?)
        .stderr(log.try_clone()?)
        .status()
        .context("run install.ps1")?;
    if !status.success() {
        return Ok(FAILED);
    }
    if let (Some(rule), Some(remote)) = (&opts.rule, &opts.remote) {
        let status = powershell()?
            .args(["-Command", FIREWALL_ADD])
            .env("YCH_UP_RULE", rule)
            .env("YCH_UP_REMOTE", remote)
            .stdout(log.try_clone()?)
            .stderr(log.try_clone()?)
            .status()
            .context("run New-NetFirewallRule")?;
        if !status.success() {
            return Ok(FIREWALL_FAILED);
        }
    }
    Ok(0)
}

fn installed_binary() -> Result<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is not set")?;
    Ok(Path::new(&local).join(r"ych\bin\ych.exe"))
}

/// Whether the daemon of the scheduled task runs and is ready.
fn daemon_ready(state_dir: &Path) -> bool {
    task::read_daemon_record(state_dir)
        .is_some_and(|r| r.ready && task::event_alive(&task::event_name(r.pid, r.start)).unwrap_or(false))
}

fn firewall_open(rule: &str) -> bool {
    let check = powershell().and_then(|mut ps| {
        Ok(ps
            .args(["-Command", FIREWALL_CHECK])
            .env("YCH_UP_RULE", rule)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?)
    });
    check.is_ok_and(|s| s.success())
}

/// Refuse to replace the service of `install.ps1 -Mode Service` in passing.
fn ensure_no_service() -> Result<()> {
    let found = Command::new(task::system_directory()?.join("sc.exe"))
        .args(["query", account::SERVICE_NAME])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("run sc.exe")?;
    ensure!(
        !found.success(),
        "ych is installed here as the Windows service \"ych\", which ych up does not manage. `ych pair` makes a code \
         for it. To change to the scheduled task, run deploy\\windows\\uninstall.ps1 first; keys and clients stay"
    );
    Ok(())
}

/// For Start-Process, which takes the arguments as one string. None of them
/// can contain a quotation mark: paths, account names and constants.
fn quoted(args: &[OsString]) -> Result<OsString> {
    let mut line = OsString::new();
    for arg in args {
        let text = arg.to_string_lossy();
        ensure!(!text.contains('"') && !text.ends_with('\\'), "cannot pass {text:?} to the installer");
        if !line.is_empty() {
            line.push(" ");
        }
        line.push("\"");
        line.push(arg);
        line.push("\"");
    }
    Ok(line)
}

/// Run `ych up-elevated`. `Ok(false)`: the owner did not confirm it.
fn run_elevated(path: &Path, work: &Path, firewall: Option<(&str, &str)>) -> Result<bool> {
    let sid = security::current_user_sid()?;
    let mut args: Vec<OsString> = vec!["up-elevated".into(), "--sid".into(), sid.clone().into()];
    args.extend(["--account".into(), account::account_name_for_sid(&sid)?.into()]);
    args.extend(["--daemon-config".into(), path.into(), "--dir".into(), work.into()]);
    if let Some((rule, remote)) = firewall {
        args.extend(["--rule".into(), rule.into(), "--remote".into(), remote.into()]);
    }
    let out = powershell()?
        .args(["-Command", ELEVATE])
        .env("YCH_UP_EXE", std::env::current_exe()?)
        .env("YCH_UP_ARGS", quoted(&args)?)
        .output()
        .context("run PowerShell")?;
    let log = tail(&work.join(INSTALL_LOG), 40);
    match out.status.code() {
        Some(0) => Ok(true),
        Some(NOT_CONFIRMED) => {
            eprintln!("{}", String::from_utf8_lossy(&out.stderr).trim());
            Ok(false)
        }
        Some(code) if code == i32::from(FIREWALL_FAILED) => {
            eprintln!(
                "warning: Windows Firewall did not accept the rule for port 7022. If another program manages the \
                 firewall, allow incoming TCP port 7022 there.\n{log}"
            );
            Ok(true)
        }
        Some(code) if code == i32::from(OTHER_ACCOUNT) => bail!(
            "the installation was confirmed with another account. It must be the account that the agent's commands \
             shall use, and that account must be an administrator of this computer. Nothing was installed"
        ),
        code => bail!("the installation failed (exit code {code:?}):\n{log}"),
    }
}

/// Tailscale on Windows disconnects when nobody is signed in, unless told not to.
fn keep_tailscale_connected() {
    let done = super::tailscale()
        .args(["set", "--unattended=true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !done.is_ok_and(|s| s.success()) {
        eprintln!(
            "warning: `tailscale set --unattended=true` failed. Until it succeeds, this host cannot be reached over \
             Tailscale while nobody is signed in to Windows."
        );
    }
}

fn host_name(opts: &UpOptions) -> Result<String> {
    let name = match &opts.host_name {
        Some(name) => name.clone(),
        None => std::env::var("COMPUTERNAME").context("COMPUTERNAME is not set; pass --host-name")?.to_lowercase(),
    };
    ensure!(valid_name(&name), "the host name {name:?} cannot go into a code; pass --host-name");
    Ok(name)
}

/// Install the daemon on this host, try it, and print a pairing code.
pub(crate) async fn up(cli: &crate::Cli, opts: &UpOptions) -> Result<u8> {
    ensure_no_service()?;
    let account = || Ok(account::account_name_for_sid(&security::current_user_sid()?)?);
    let setup = Setup::prepare(opts, || host_name(opts), account)?;
    let firewall = setup.seen.as_deref().map(|host| firewall_rule(&reach(host)));
    if setup.tailnet() {
        keep_tailscale_connected();
    }

    // The one step for the administrator, if anything is left to do for it.
    let same_binary =
        || Ok::<_, anyhow::Error>(fs::read(installed_binary()?).ok() == Some(fs::read(std::env::current_exe()?)?));
    let work = WorkDir::create(&setup.dir)?;
    if setup.unfinished().await
        || !daemon_ready(&setup.cfg.state_dir)
        || !same_binary()?
        || firewall.is_some_and(|(rule, _)| !firewall_open(rule))
    {
        setup.mark()?;
        eprintln!(
            "Installing ych as a scheduled task that also runs while nobody is signed in. Windows may ask for \
             administrator rights: the owner has to click Yes. No Windows password is needed."
        );
        if !run_elevated(&setup.path, &work.0, firewall)? {
            setup.undo()?;
            bail!(
                "Windows did not run the installer as administrator: the question was declined, ran out of time, or \
                 could not be shown. Nothing was installed. Run the same command again and click Yes. If no question \
                 appears, the owner runs the command in PowerShell opened with \"Run as administrator\", signed in \
                 with this account"
            );
        }
    } else {
        say(cli, "ych is installed and runs already; no installation needed.");
    }
    setup.finish(cli, opts, work).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_for_start_process_are_quoted() -> Result<()> {
        assert_eq!(quoted(&["a".into(), r"C:\a b\c".into()])?, OsString::from(r#""a" "C:\a b\c""#));
        assert!(quoted(&["a\"b".into()]).is_err() && quoted(&["C:\\".into()]).is_err());
        Ok(())
    }
}
