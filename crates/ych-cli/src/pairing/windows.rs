//! `ych up` on Windows (ADR-0024). Everything runs with the rights of the
//! caller, except one step that Windows asks the owner to confirm: the
//! scheduled task, installed by deploy/windows/install.ps1, and the firewall.
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use tokio::time::Instant;
use ych_auth::{Identity, Role};
use ych_platform::windows::{account, security, task};
use ych_relay::RelayInvite;
use ych_server::DaemonConfig;
use ych_server::config::AuthMode;

use super::super::enroll::{self, Existing};
use super::super::relay_setup;
use super::{Code, Reach, UpOptions, bearer_listener, listen_ip, public_url, reach, relay_code, up_letter, valid_name};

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

/// How the agent reaches this host.
enum Route {
    /// The key listener, at an address that also works from this computer.
    Key(SocketAddr),
    /// The bearer listener on loopback, behind a public address.
    Bearer(SocketAddr),
    Relay(RelayInvite),
}

impl Route {
    fn listener(&self) -> Option<SocketAddr> {
        match self {
            Route::Key(addr) | Route::Bearer(addr) => Some(*addr),
            Route::Relay(_) => None,
        }
    }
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

/// A directory for the files of one run, deleted at the end.
struct WorkDir(PathBuf);

impl WorkDir {
    fn create(parent: &Path) -> Result<Self> {
        let dir = parent.join(format!(".up-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        Ok(Self(dir))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read_optional(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// Whether two versions of daemon.toml differ in blank lines at most.
fn same_settings(a: &str, b: &str) -> bool {
    let lines =
        |text: &str| text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect::<Vec<_>>();
    lines(a) == lines(b)
}

fn new_config(name: &str, account: &str) -> String {
    format!(
        "name = {}\nrun_as = {}\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
         authorized_clients = \"authorized_clients\"\ntokens = \"tokens\"\n",
        relay_setup::toml_string(name),
        relay_setup::toml_string(account)
    )
}

/// `text` without the `[[listen]]` block of `addr`.
fn without_listener(text: &str, addr: SocketAddr) -> Result<String> {
    let mut blocks: Vec<Vec<&str>> = vec![Vec::new()];
    for line in text.lines() {
        if line.trim_start().starts_with('[') {
            blocks.push(Vec::new());
        }
        if let Some(block) = blocks.last_mut() {
            block.push(line);
        }
    }
    let value = format!("\"{addr}\"");
    blocks.retain(|block| {
        let listen = block.first().is_some_and(|l| l.trim() == "[[listen]]");
        let here = |l: &&str| l.split_once('=').is_some_and(|(k, v)| k.trim() == "addr" && v.trim() == value);
        !(listen && block.iter().any(here))
    });
    let mut out = blocks.concat().join("\n");
    out.push('\n');
    let (old, new) = (DaemonConfig::parse(text)?, DaemonConfig::parse(&out)?);
    ensure!(
        new.listen.len() + 1 == old.listen.len() && new.listen.iter().all(|l| l.addr != addr),
        "daemon.toml has a listener on {addr}, which is no longer an address of this computer; remove it by hand"
    );
    Ok(out)
}

/// The next daemon.toml. A `fresh` text has neither listener nor relay yet, so
/// it does not parse. `add` is the listener that the route needs and
/// whether it is the bearer one; `held` tells whether this computer has an
/// address. ychd does not start while a listener has an address that is gone,
/// such as the one that the router gave out last week.
fn next_config(
    text: &str,
    fresh: bool,
    add: Option<(SocketAddr, bool)>,
    invite: Option<&RelayInvite>,
    held: impl Fn(IpAddr) -> bool,
) -> Result<String> {
    let mut text = match add {
        Some((addr, bearer)) if fresh => format!("{text}{}", enroll::listen_block(addr, bearer)),
        Some((addr, bearer)) => match enroll::existing_decision(text, addr, bearer) {
            Existing::Keep => text.to_owned(),
            Existing::Append(merged) => merged,
            Existing::Refuse(code) => bail!(enroll::refusal(code)),
        },
        None => text.to_owned(),
    };
    if let Some(invite) = invite {
        text = relay_setup::with_invite(&text, invite)?;
    }
    for lost in DaemonConfig::parse(&text)?.listen.iter().map(|l| l.addr) {
        if lost.ip().is_unspecified() || held(lost.ip()) {
            continue;
        }
        ensure!(
            reach(&lost.ip().to_string()) != Reach::Tailnet,
            "daemon.toml has a listener on the Tailscale address {lost}, but Tailscale is not connected. Connect it \
             (tailscale up) and run ych up again; if it is not used here any more, delete that [[listen]] block"
        );
        eprintln!("note: {lost} is no longer an address of this computer; its listener is removed from daemon.toml.");
        text = without_listener(&text, lost)?;
    }
    Ok(text)
}

/// What the installed daemon serves, for `--no-code`.
fn installed_route(cfg: &DaemonConfig) -> Result<Route> {
    if let Some(l) = cfg.listen.iter().find(|l| l.auth == AuthMode::Key && l.use_tls()) {
        let mut addr = l.addr;
        if addr.ip().is_unspecified() {
            addr.set_ip(if addr.is_ipv4() { Ipv4Addr::LOCALHOST.into() } else { Ipv6Addr::LOCALHOST.into() });
        }
        return Ok(Route::Key(addr));
    }
    if let Some(l) = cfg.listen.iter().find(|l| enroll::plain_bearer(l)) {
        return Ok(Route::Bearer(l.addr));
    }
    relay_setup::stored_invite(cfg).map(Route::Relay)
}

/// Keys and client lists that install.ps1 makes only together with a config.
fn create_host_files(dir: &Path) -> Result<()> {
    let (cert, key) = (dir.join("host.cert.pem"), dir.join("host.key.pem"));
    if !cert.try_exists()? && !key.try_exists()? {
        let id = Identity::generate()?;
        crate::create_new_private(&key, &id.key_pem)?;
        crate::create_new_private(&cert, &id.cert_pem)?;
    }
    Identity::load(&cert, &key).context("the key of this host")?;
    for name in ["authorized_clients", "tokens"] {
        let path = dir.join(name);
        if !path.try_exists()? {
            crate::create_new_private(&path, "")?;
        }
    }
    Ok(())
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

fn tail(path: &Path, lines: usize) -> String {
    let bytes = fs::read(path).unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    let all: Vec<_> = text.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect();
    all[all.len().saturating_sub(lines)..].join("\n")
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

/// Pair as a client that has never seen this host, run one small command and
/// remove the client again. This finds what an agent would run into: a
/// listener or a relay that does not answer, a refused code, jobs that Windows
/// does not let start.
async fn self_check(route: &Route, cfg: &DaemonConfig, work: &Path) -> Result<()> {
    let name = format!("self-check-{}", &ych_auth::bearer::generate()?[4..8]);
    let fp = Identity::load(&cfg.cert, &cfg.key)?.fingerprint()?;
    let host_id = ych_server::pair::host_id(&cfg.state_dir).context("the daemon has not written its host id")?;
    let secret = ych_server::pair::issue(&cfg.state_dir, &name, Role::Admin, Duration::from_secs(300))?;
    let code = match route {
        Route::Relay(invite) => relay_code("self-check", invite, &fp, &host_id, &secret)?,
        Route::Key(addr) => {
            Code { host: "self-check".into(), url: format!("https://{addr}"), fp, host_id, secret }.print()
        }
        Route::Bearer(addr) => {
            Code { host: "self-check".into(), url: format!("http://{addr}"), fp: String::new(), host_id, secret }
                .print()
        }
    };
    let result = async {
        run_client(route, work, &["join", &code]).await.context("connecting to the daemon failed")?;
        run_client(route, work, &["x", "self-check", "--", "hostname.exe"]).await.context("running a command failed")
    }
    .await;
    ych_server::pair::revoke(cfg, &name).with_context(|| format!("remove the client {name}"))?;
    result
}

async fn run_client(route: &Route, work: &Path, args: &[&str]) -> Result<()> {
    let mut cmd = tokio::process::Command::new(std::env::current_exe()?);
    cmd.arg("--config").arg(work.join("client.toml")).args(args).current_dir(work);
    cmd.stdin(Stdio::null()).kill_on_drop(true);
    if route.listener().is_some() {
        // This computer's own address is not reached through a proxy.
        for var in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
            cmd.env_remove(var);
        }
    }
    let out = tokio::time::timeout(Duration::from_secs(90), cmd.output()).await.context("no result within 90 s")??;
    ensure!(
        out.status.success(),
        "{}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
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
    let path = std::path::absolute(crate::daemon_config_path(None)?)?;
    let dir = path.parent().context("daemon.toml has no directory")?;
    let before = read_optional(&path)?;
    ensure!(!opts.no_code || before.is_some(), "no daemon to update here; run `ych up`");
    crate::create_config_dir(dir)?;
    let lock = File::options().create(true).truncate(false).write(true).open(dir.join(".enroll.lock"))?;
    lock.try_lock().context("another ych up is in progress")?;
    let say = |text: &str| {
        if !cli.json {
            eprintln!("{text}");
        }
    };

    // What the agent will use, and the daemon.toml for it.
    let invite = opts.relay.as_deref().map(RelayInvite::parse).transpose()?;
    let public = opts.url.as_deref().map(public_url).transpose()?;
    let add = if invite.is_some() || opts.no_code {
        None
    } else if public.is_some() {
        Some((SocketAddr::from((Ipv4Addr::LOCALHOST, 7023)), true))
    } else {
        Some((SocketAddr::new(listen_ip(opts.addr.as_deref())?, 7022), false))
    };
    let mut changed = false;
    if add.is_some() || invite.is_some() {
        let old = match &before {
            Some(text) => text.clone(),
            None => new_config(&host_name(opts)?, &account::account_name_for_sid(&security::current_user_sid()?)?),
        };
        let held = |ip| std::net::UdpSocket::bind((ip, 0)).is_ok();
        let next = next_config(&old, before.is_none(), add, invite.as_ref(), held)?;
        // With --relay, an existing file may name other paths for them.
        if before.is_none() || invite.is_none() {
            create_host_files(dir)?;
        }
        changed = before.as_deref().is_none_or(|text| !same_settings(text, &next));
        if changed {
            if let Some(text) = &before {
                ych_server::pair::write_atomic_private(&dir.join("daemon.toml.before-enroll"), text)?;
            }
            ych_server::pair::write_atomic_private(&path, &next)?;
        }
    }
    let cfg = DaemonConfig::load(&path)?;
    let route = match (invite, add) {
        (Some(invite), _) => Route::Relay(invite),
        (None, Some((_, true))) => Route::Bearer(bearer_listener(&cfg)?),
        (None, Some((addr, false))) => Route::Key(addr),
        (None, None) => installed_route(&cfg)?,
    };
    // As the agent sees this host: `--addr` can be the address of a router.
    let seen = add.filter(|(_, bearer)| !bearer).map(|(a, _)| opts.addr.clone().unwrap_or_else(|| a.ip().to_string()));
    let firewall = seen.as_deref().map(|host| firewall_rule(&reach(host)));
    let tailnet = seen.as_deref().is_some_and(|host| reach(host) == Reach::Tailnet)
        || public.as_deref().is_some_and(|url| {
            ych_client::parse_host_url(url).is_ok_and(|u| u.host_str().is_some_and(|h| h.ends_with(".ts.net")))
        });
    if tailnet {
        keep_tailscale_connected();
    }

    // The one step for the administrator, if anything is left to do for it.
    // The marker stays after a failure, so that the next run repairs.
    let marker = dir.join(".up-unfinished");
    let same_binary =
        || Ok::<_, anyhow::Error>(fs::read(installed_binary()?).ok() == Some(fs::read(std::env::current_exe()?)?));
    let answers = match route.listener() {
        Some(addr) => tokio::net::TcpStream::connect(addr).await.is_ok(),
        None => true,
    };
    let work = WorkDir::create(dir)?;
    if changed
        || marker.exists()
        || !answers
        || !daemon_ready(&cfg.state_dir)
        || !same_binary()?
        || firewall.is_some_and(|(rule, _)| !firewall_open(rule))
    {
        fs::write(&marker, "")?;
        eprintln!(
            "Installing ych as a scheduled task that also runs while nobody is signed in. Windows may ask for \
             administrator rights: the owner has to click Yes. No Windows password is needed."
        );
        if !run_elevated(&path, &work.0, firewall)? {
            if changed {
                match &before {
                    Some(text) => ych_server::pair::write_atomic_private(&path, text)?,
                    None => fs::remove_file(&path)?,
                }
            }
            bail!(
                "Windows did not run the installer as administrator: the question was declined, ran out of time, or \
                 could not be shown. Nothing was installed. Run the same command again and click Yes. If no question \
                 appears, the owner runs the command in PowerShell opened with \"Run as administrator\", signed in \
                 with this account"
            );
        }
    } else {
        say("ych is installed and runs already; no installation needed.");
    }

    let log = cfg.state_dir.join("ychd.log");
    if let Some(addr) = route.listener() {
        let deadline = Instant::now() + Duration::from_secs(15);
        while tokio::net::TcpStream::connect(addr).await.is_err() {
            ensure!(
                Instant::now() < deadline,
                "the daemon does not answer on {addr}. Its log ends with:\n{}",
                tail(&log, 20)
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    say("Trying it: connecting as a client and running one command.");
    if let Err(e) = self_check(&route, &cfg, &work.0).await {
        fs::write(&marker, "")?;
        let hint = match &route {
            Route::Relay(invite) => format!(
                "The daemon is installed, but a client cannot use it through {}. Check that the relay runs and that \
                 this computer can reach it",
                invite.url
            ),
            _ => "The daemon is installed, but a client on this computer cannot use it".to_owned(),
        };
        bail!(
            "{hint}. No code was made. Fix the cause and run the same command again.\n{e:#}\nThe log of the daemon ends with:\n{}",
            tail(&log, 20)
        );
    }
    let _ = fs::remove_file(&marker);
    drop(work);

    if opts.no_code {
        let version = env!("CARGO_PKG_VERSION");
        let listen = route.listener().map(|a| a.to_string());
        crate::print_json_or(cli, &serde_json::json!({ "version": version, "listen": listen }), || {
            format!("the daemon is now ych {version} and works; its clients stay")
        });
        return Ok(0);
    }
    match route {
        Route::Relay(invite) => super::emit_relay_code(cli, &path, None, "admin", opts.minutes, &invite).await,
        Route::Key(addr) | Route::Bearer(addr) => up_letter(cli, opts, public, addr.ip(), addr).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn invite() -> RelayInvite {
        RelayInvite {
            url: "wss://relay.example.com/v1/relay".into(),
            room: "home".into(),
            host_token: "host-secret".into(),
            client_token: "client-secret".into(),
        }
    }

    #[test]
    fn a_new_config_serves_only_its_route() -> Result<()> {
        let new = new_config("pc", r"PC\some one");
        let key =
            DaemonConfig::parse(&next_config(&new, true, Some((addr("100.64.0.7:7022"), false)), None, |_| true)?)?;
        assert_eq!((key.listen.len(), key.listen[0].auth, key.relay.len()), (1, AuthMode::Key, 0));
        let bearer =
            DaemonConfig::parse(&next_config(&new, true, Some((addr("127.0.0.1:7023"), true)), None, |_| true)?)?;
        assert!(bearer.listen.len() == 1 && enroll::plain_bearer(&bearer.listen[0]));
        let relay = DaemonConfig::parse(&next_config(&new, true, None, Some(&invite()), |_| true)?)?;
        assert_eq!((relay.listen.len(), relay.relay.len()), (0, 1));
        Ok(())
    }

    #[test]
    fn routes_add_up_and_repeating_changes_nothing() -> Result<()> {
        let (key, bearer) = ((addr("100.64.0.7:7022"), false), (addr("127.0.0.1:7023"), true));
        let one = next_config(&new_config("pc", "PC\\me"), true, Some(key), None, |_| true)?;
        let two = next_config(&one, false, Some(bearer), None, |_| true)?;
        let three = next_config(&two, false, None, Some(&invite()), |_| true)?;
        let cfg = DaemonConfig::parse(&three)?;
        assert_eq!((cfg.listen.len(), cfg.relay.len()), (2, 1));
        assert!(same_settings(&three, &next_config(&three, false, Some(key), None, |_| true)?));
        assert!(same_settings(&three, &next_config(&three, false, None, Some(&invite()), |_| true)?));
        assert!(!same_settings(&two, &three));
        Ok(())
    }

    /// ychd would not start with it (`bind`).
    #[test]
    fn a_listener_on_a_lost_address_is_replaced() -> Result<()> {
        let old = next_config(&new_config("pc", "me"), true, Some((addr("192.168.1.5:7022"), false)), None, |_| true)?;
        let held = |ip: IpAddr| ip.to_string() != "192.168.1.5";
        let next = next_config(&old, false, Some((addr("192.168.1.9:7022"), false)), None, held)?;
        let listen: Vec<_> = DaemonConfig::parse(&next)?.listen.iter().map(|l| l.addr).collect();
        assert_eq!(listen, [addr("192.168.1.9:7022")]);
        // Tailscale may only be off for the moment.
        let old = old.replace("192.168.1.5", "100.64.0.7");
        let e = next_config(&old, false, Some((addr("192.168.1.9:7022"), false)), None, |ip| {
            ip.to_string() != "100.64.0.7"
        });
        assert!(e.is_err_and(|e| e.to_string().contains("tailscale up")));
        Ok(())
    }

    #[test]
    fn arguments_for_start_process_are_quoted() -> Result<()> {
        assert_eq!(quoted(&["a".into(), r"C:\a b\c".into()])?, OsString::from(r#""a" "C:\a b\c""#));
        assert!(quoted(&["a\"b".into()]).is_err() && quoted(&["C:\\".into()]).is_err());
        Ok(())
    }
}
