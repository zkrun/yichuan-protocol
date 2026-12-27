//! What `ych up` does alike on Windows (ADR-0024) and macOS (ADR-0026): choose
//! the way in, write daemon.toml, and try the result before printing a code.
use std::fs::{self, File};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use tokio::time::Instant;
use ych_auth::{Identity, Role};
use ych_relay::RelayInvite;
use ych_server::DaemonConfig;
use ych_server::config::AuthMode;

use super::super::enroll::{self, Existing};
use super::super::relay_setup;
use super::{Code, Reach, UpOptions, bearer_listener, listen_ip, public_url, reach, relay_code, up_letter};

const HOSTNAME: &str = if cfg!(windows) { "hostname.exe" } else { "hostname" };

/// One run of `ych up`: what the agent will use, and the daemon.toml for it.
pub(super) struct Setup {
    /// daemon.toml
    pub(super) path: PathBuf,
    pub(super) dir: PathBuf,
    /// daemon.toml as it was
    before: Option<String>,
    /// Whether daemon.toml is another one now
    pub(super) changed: bool,
    pub(super) cfg: DaemonConfig,
    pub(super) route: Route,
    /// `--url`, checked
    public: Option<String>,
    /// How the agent sees the key listener: `--addr` can be the address of a router
    pub(super) seen: Option<String>,
    /// Stays after a failure, so that the next run repairs
    marker: PathBuf,
    _lock: File,
}

impl Setup {
    /// `name` and `account` go into a new daemon.toml.
    pub(super) fn prepare(
        opts: &UpOptions,
        name: impl FnOnce() -> Result<String>,
        account: impl FnOnce() -> Result<String>,
    ) -> Result<Self> {
        let path = std::path::absolute(crate::daemon_config_path(None)?)?;
        let dir = path.parent().context("daemon.toml has no directory")?.to_owned();
        let before = read_optional(&path)?;
        ensure!(!opts.no_code || before.is_some(), "no daemon to update here; run `ych up`");
        crate::create_config_dir(&dir)?;
        let lock = File::options().create(true).truncate(false).write(true).open(dir.join(".enroll.lock"))?;
        lock.try_lock().context("another ych up is in progress")?;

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
                None => new_config(&name()?, &account()?),
            };
            let held = |ip| std::net::UdpSocket::bind((ip, 0)).is_ok();
            let next = next_config(&old, before.is_none(), add, invite.as_ref(), held)?;
            // With --relay, an existing file may name other paths for them.
            if before.is_none() || invite.is_none() {
                create_host_files(&dir)?;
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
        let seen =
            add.filter(|(_, bearer)| !bearer).map(|(a, _)| opts.addr.clone().unwrap_or_else(|| a.ip().to_string()));
        let marker = dir.join(".up-unfinished");
        Ok(Self { path, dir, before, changed, cfg, route, public, seen, marker, _lock: lock })
    }

    /// Whether the agent comes over Tailscale, Funnel included.
    pub(super) fn tailnet(&self) -> bool {
        self.seen.as_deref().is_some_and(|host| reach(host) == Reach::Tailnet)
            || self.public.as_deref().is_some_and(|url| {
                ych_client::parse_host_url(url).is_ok_and(|u| u.host_str().is_some_and(|h| h.ends_with(".ts.net")))
            })
    }

    /// Whether the last run failed, daemon.toml is new or nobody answers.
    pub(super) async fn unfinished(&self) -> bool {
        self.changed
            || self.marker.exists()
            || match self.route.listener() {
                Some(addr) => tokio::net::TcpStream::connect(addr).await.is_err(),
                None => false,
            }
    }

    pub(super) fn mark(&self) -> Result<()> {
        Ok(fs::write(&self.marker, "")?)
    }

    /// Nothing was installed: bring back the daemon.toml of before.
    pub(super) fn undo(&self) -> Result<()> {
        match &self.before {
            _ if !self.changed => Ok(()),
            Some(text) => Ok(ych_server::pair::write_atomic_private(&self.path, text)?),
            None => Ok(fs::remove_file(&self.path)?),
        }
    }

    /// Wait for the installed daemon, try it as a client, print the letter.
    pub(super) async fn finish(self, cli: &crate::Cli, opts: &UpOptions, work: WorkDir) -> Result<u8> {
        let log = self.cfg.state_dir.join("ychd.log");
        if let Some(addr) = self.route.listener() {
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
        say(cli, "Trying it: connecting as a client and running one command.");
        if let Err(e) = self_check(&self.route, &self.cfg, &work.0).await {
            self.mark()?;
            let hint = match &self.route {
                Route::Relay(invite) => format!(
                    "The daemon is installed, but a client cannot use it through {}. Check that the relay runs and \
                     that this computer can reach it",
                    invite.url
                ),
                _ => "The daemon is installed, but a client on this computer cannot use it".to_owned(),
            };
            bail!(
                "{hint}. No code was made. Fix the cause and run the same command again.\n{e:#}\nThe log of the \
                 daemon ends with:\n{}",
                tail(&log, 20)
            );
        }
        let _ = fs::remove_file(&self.marker);
        drop(work);

        if opts.no_code {
            let version = env!("CARGO_PKG_VERSION");
            let listen = self.route.listener().map(|a| a.to_string());
            crate::print_json_or(cli, &serde_json::json!({ "version": version, "listen": listen }), || {
                format!("the daemon is now ych {version} and works; its clients stay")
            });
            return Ok(0);
        }
        match self.route {
            Route::Relay(invite) => super::emit_relay_code(cli, &self.path, None, "admin", opts.minutes, &invite).await,
            Route::Key(addr) | Route::Bearer(addr) => up_letter(cli, opts, self.public, addr.ip(), addr).await,
        }
    }
}

pub(super) fn say(cli: &crate::Cli, text: &str) {
    if !cli.json {
        eprintln!("{text}");
    }
}

/// How the agent reaches this host.
pub(super) enum Route {
    /// The key listener, at an address that also works from this computer.
    Key(SocketAddr),
    /// The bearer listener on loopback, behind a public address.
    Bearer(SocketAddr),
    Relay(RelayInvite),
}

impl Route {
    pub(super) fn listener(&self) -> Option<SocketAddr> {
        match self {
            Route::Key(addr) | Route::Bearer(addr) => Some(*addr),
            Route::Relay(_) => None,
        }
    }
}

/// A directory for the files of one run, deleted at the end.
pub(super) struct WorkDir(pub(super) PathBuf);

impl WorkDir {
    pub(super) fn create(parent: &Path) -> Result<Self> {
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

pub(super) fn tail(path: &Path, lines: usize) -> String {
    let bytes = fs::read(path).unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    let all: Vec<_> = text.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

/// Pair as a client that has never seen this host, run one small command and
/// remove the client again. This finds what an agent would run into: a
/// listener or a relay that does not answer, a refused code, jobs that the
/// system does not let start.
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
        run_client(route, work, &["x", "self-check", "--", HOSTNAME]).await.context("running a command failed")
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
}
