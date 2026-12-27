//! `ych pair` (on the host) and `ych join` (on the client): connect an agent
//! without SSH (spec §6.7, ADR-0020).
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::time::Instant;
use ych_auth::{Identity, Role};
use ych_client::{CallError, Client, ClientConfig, HostEntry};
use ych_proto::{ErrorCode, PairArgs, WhoamiResult};
use ych_server::config::AuthMode;

use super::enroll;

#[cfg(any(target_os = "macos", windows))]
mod host;
#[cfg(target_os = "macos")]
pub(super) mod macos;
#[cfg(target_os = "macos")]
pub(super) use macos::up;
#[cfg(windows)]
pub(super) mod windows;
#[cfg(windows)]
pub(super) use windows::up;

#[derive(clap::Args, Debug)]
pub(super) struct PairOptions {
    /// Public https:// address that forwards to this host's bearer listener.
    /// Without it the code is for the key listener (port 7022)
    #[arg(long)]
    url: Option<String>,
    /// Address or name of this host as the agent sees it (key listener on all addresses)
    #[arg(long, conflicts_with = "url")]
    addr: Option<String>,
    /// Name of the new client in the history of this host
    #[arg(long)]
    name: Option<String>,
    /// admin, or ro for read-only operations
    #[arg(long, default_value = "admin", value_parser = ["admin", "ro"])]
    role: String,
    /// How long the code can be used
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=1440))]
    minutes: u64,
    #[arg(long, value_name = "PATH")]
    daemon_config: Option<PathBuf>,
    /// Relay invite from ych relay init, or the stored relay when passed alone
    #[arg(long, value_name = "INVITE", num_args = 0..=1, default_missing_value = "")]
    relay: Option<String>,
}

// No Debug: the code is a secret.
#[derive(clap::Args)]
pub(super) struct JoinOptions {
    /// The line starting with ychp1,
    code: String,
    /// Name for this host (default: the name in the code)
    #[arg(long = "as", value_name = "NAME")]
    host: Option<String>,
    /// Keep the host in ./.ych of this directory instead of the user's config
    #[arg(long)]
    here: bool,
    /// Reach the host through this proxy, now and later: http://HOST:PORT
    /// (CONNECT) or socks5h://HOST:PORT
    #[arg(long, value_name = "URL", value_parser = proxy_url)]
    proxy: Option<String>,
    /// Environment variable with the credentials for --proxy, read at every
    /// run: a proxy URL or a literal USER:PASSWORD. For credentials that change
    #[arg(long, value_name = "NAME", requires = "proxy", value_parser = variable_name)]
    proxy_auth_env: Option<String>,
}

fn variable_name(name: &str) -> Result<String, String> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("expected the name of a variable, not its value".into());
    }
    Ok(name.to_owned())
}

/// The lines for `--proxy` in a host entry.
fn proxy_lines(opts: &JoinOptions) -> String {
    let mut lines = String::new();
    for (key, value) in [("proxy", &opts.proxy), ("proxy_auth_env", &opts.proxy_auth_env)] {
        if let Some(value) = value {
            lines.push_str(&format!("{key} = \"{value}\"\n"));
        }
    }
    lines
}

/// Goes into TOML as it is; whether it is a proxy URL is checked on connecting.
fn proxy_url(url: &str) -> Result<String, String> {
    if url.is_empty() || !url.chars().all(|c| c.is_ascii_graphic() && c != '"' && c != '\\') {
        return Err("expected http://HOST:PORT or socks5h://HOST:PORT".into());
    }
    Ok(url.to_owned())
}

impl std::fmt::Debug for JoinOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinOptions").field("host", &self.host).field("here", &self.here).finish_non_exhaustive()
    }
}

/// `ychp1,<host name>,<url>,<fingerprint or ->,<host_id>,<secret>` (spec §6.7).
struct Code {
    host: String,
    url: String,
    /// Empty in bearer mode.
    fp: String,
    host_id: String,
    secret: String,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Plain ASCII without quotes, commas or spaces: it goes into the code and
/// into config.toml. The client checks the rest when it connects.
fn check_url(url: &str) -> Result<()> {
    ensure!(url.bytes().all(|b| b.is_ascii_graphic() && !b"\"',\\".contains(&b)), "invalid character in the URL");
    let parsed = ych_client::parse_host_url(url).map_err(|e| anyhow!("{e}"))?;
    ensure!(parsed.query().is_none() && parsed.fragment().is_none(), "the URL must not have a query or fragment");
    Ok(())
}

impl Code {
    fn parse(text: &str) -> Result<Self> {
        let fields: Vec<_> = text.trim().split(',').collect();
        let [tag, host, url, fp, host_id, secret] = fields[..] else {
            bail!("not a pairing code: expected ychp1, and five more fields");
        };
        ensure!(tag == "ychp1", "not a pairing code, or one from a newer version of ych");
        ensure!(valid_name(host), "pairing code: invalid host name");
        check_url(url).context("pairing code")?;
        ensure!(fp == "-" || enroll::valid_pin(fp), "pairing code: invalid fingerprint");
        ensure!(ych_proto::is_host_id(host_id), "pairing code: invalid host id");
        ensure!(ych_server::pair::is_token(secret), "pairing code: it seems to be cut off");
        Ok(Code {
            host: host.to_owned(),
            url: url.to_owned(),
            fp: if fp == "-" { String::new() } else { fp.to_owned() },
            host_id: host_id.to_owned(),
            secret: secret.to_owned(),
        })
    }

    fn print(&self) -> String {
        let fp = if self.fp.is_empty() { "-" } else { &self.fp };
        format!("ychp1,{},{},{fp},{},{}", self.host, self.url, self.host_id, self.secret)
    }
}

/// Installs the latest release; the path must stay valid for old versions.
const INSTALL: &str = "curl -fsSL https://raw.githubusercontent.com/zkrun/yichuan-protocol/main/deploy/install.sh | sh";
/// Has the commands for Windows; the heading must stay valid for old versions.
const README_CONNECT: &str = "https://github.com/zkrun/yichuan-protocol#connect-a-host";
const TUNNEL_GUIDE: &str = "https://github.com/zkrun/yichuan-protocol/blob/main/deploy/funnel.md";

/// Who can connect to an address, as far as the address itself tells.
#[derive(Debug, PartialEq, Eq)]
enum Reach {
    Tailnet,
    Private,
    /// A public address or a name.
    Unknown,
}

fn reach(host: &str) -> Reach {
    let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() else { return Reach::Unknown };
    match ip.to_canonical() {
        IpAddr::V4(ip) if ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64 => Reach::Tailnet,
        IpAddr::V6(ip) if ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0] => Reach::Tailnet,
        IpAddr::V4(ip) if ip.is_private() || ip.is_link_local() || ip.is_loopback() => Reach::Private,
        IpAddr::V6(ip) if ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_loopback() => Reach::Private,
        _ => Reach::Unknown,
    }
}

/// Tell the owner who can use a code for `url`, an address that ych chose.
/// `command` is the one to run again with another address.
fn say_who_can_connect(cli: &super::Cli, url: &str, command: &str) -> Result<()> {
    let parsed = ych_client::parse_host_url(url)?;
    let host = parsed.host_str().unwrap_or_default();
    match reach(host) {
        Reach::Private => eprintln!(
            "warning: {host} is a private address: only machines in the same network can use this code.\n\
             For an agent elsewhere, run one of these instead:\n  \
             {command} --addr PUBLIC_ADDRESS   (port {} open to the internet)\n  \
             {command} --url https://...       (through a tunnel, no open port: {TUNNEL_GUIDE})",
            parsed.port_or_known_default().unwrap_or(7022)
        ),
        Reach::Tailnet if !cli.json => eprintln!("{host} is a Tailscale address: the agent must be in your tailnet."),
        _ => {}
    }
    Ok(())
}

/// What the owner sends to the agent: everything it needs, in one piece.
fn letter(code: &Code, minutes: u64) -> Result<String> {
    let parsed = ych_client::parse_host_url(&code.url)?;
    let address = parsed.host_str().unwrap_or_default();
    let port = parsed.port_or_known_default().unwrap_or(7022);
    let need = match reach(address) {
        Reach::Tailnet => "Your machine must be in my tailnet.".to_owned(),
        Reach::Private => format!("Your machine must be in the same network as {address}."),
        Reach::Unknown => format!("Your machine must be able to connect to {address}:{port}."),
    };
    let host = &code.host;
    let check = if cfg!(windows) { "hostname" } else { "uname -a" };
    Ok(format!(
        // One line per sentence: chat windows and terminals wrap by themselves.
        "Please connect to my machine \"{host}\" with ych, which runs commands on remote hosts for AI agents: \
         https://github.com/zkrun/yichuan-protocol\n\
         {need}\n\n\
         1. If `ych guide` does not work, install or update ych (Linux or macOS):\n   \
            {INSTALL}\n   \
            On Windows use the commands in {README_CONNECT} instead.\n\
         2. Connect. The code works once, for {minutes} minutes:\n   \
            ych join {}\n\
         3. Check it:\n   \
            ych x {host} -- {check}\n\
         4. Run `ych guide` and follow those rules.\n\
         5. Add to your instructions file (such as AGENTS.md): run commands on {host} with ych; rules: ych guide",
        code.print()
    ))
}

/// Try the key listener's port before anything is sent or written: without a
/// route, the calls below would only wait. Without `--proxy` only.
async fn check_connection(url: &str) -> Result<()> {
    let parsed = ych_client::parse_host_url(url)?;
    let host = parsed.host_str().unwrap_or_default();
    let port = parsed.port_or_known_default().unwrap_or(7022);
    let connect = tokio::net::TcpStream::connect((host.trim_start_matches('[').trim_end_matches(']'), port));
    let error = match tokio::time::timeout(Duration::from_secs(10), connect).await {
        Ok(Ok(_)) => return Ok(()),
        Ok(Err(e)) => e.to_string(),
        Err(_) => "no answer within 10 s".to_owned(),
    };
    let need = match reach(host) {
        Reach::Tailnet => "That is a Tailscale address: this machine must be in the same tailnet.".to_owned(),
        Reach::Private => "That is a private address: this machine must be in the same network.".to_owned(),
        Reach::Unknown => {
            format!("Port {port} must be open in the host's firewall and in the rules of its cloud or router.")
        }
    };
    bail!(
        "cannot connect to {host}:{port}: {error}. This attempt did not use up the code.\n{need}\n\
         If this machine reaches that network only through a proxy, run the same command with \
         --proxy http://HOST:PORT or --proxy socks5h://HOST:PORT.\n\
         If that is not possible, the owner runs one of these on the host and sends the new code:\n  \
         ych up --addr PUBLIC_ADDRESS   (port {port} open to the internet)\n  \
         ych up --url https://...       (through a tunnel, no open port: {TUNNEL_GUIDE})"
    )
}

/// The key listener's address as the agent reaches it.
fn key_url(cfg: &ych_server::DaemonConfig, addr: Option<&str>) -> Result<String> {
    let listeners: Vec<_> = cfg.listen.iter().filter(|l| l.auth == AuthMode::Key).map(|l| l.addr).collect();
    if let Some(ip) = addr.and_then(|a| a.parse::<std::net::IpAddr>().ok())
        && let Some(own) = listeners.iter().find(|l| l.ip() == ip)
    {
        return Ok(format!("https://{own}"));
    }
    let mut listeners = listeners.into_iter();
    let first = listeners
        .next()
        .context("this host has no key listener; for a bearer host pass --url with its public https:// address")?;
    if let Some(addr) = addr {
        let host = match addr.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => format!("[{ip}]"),
            Err(_) => addr.to_owned(),
        };
        return Ok(format!("https://{host}:{}", first.port()));
    }
    let named = std::iter::once(first).chain(listeners).find(|a| !a.ip().is_unspecified());
    let addr = named.context("the key listener serves all addresses; pass --addr with the one the agent can reach")?;
    Ok(format!("https://{addr}"))
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(clap::Args, Debug)]
pub(super) struct UpOptions {
    /// Address or name of this host as the agent sees it (default: the
    /// Tailscale address, else the address of the default route)
    #[arg(long)]
    addr: Option<String>,
    /// Public https:// address of this host, for agents outside your network.
    /// You forward it to 127.0.0.1:7023; port 7022 is not opened
    #[arg(long, conflicts_with = "addr")]
    url: Option<String>,
    /// Name of this host for the agent (default: the hostname)
    #[arg(long, value_name = "NAME")]
    host_name: Option<String>,
    /// How long the code can be used
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=1440))]
    minutes: u64,
    /// Only update the installed daemon to this ych; make no code
    #[arg(long, conflicts_with_all = ["addr", "url", "host_name", "minutes"])]
    no_code: bool,
    /// Relay invite from ych relay init: connect this host through that relay
    #[arg(long, value_name = "INVITE", conflicts_with_all = ["addr", "url"])]
    relay: Option<String>,
}

/// Where the installed daemon listens, and whether that is the listener for
/// a public address: what `ych up` was told the first time.
#[cfg(target_os = "linux")]
fn installed_listener() -> Result<(IpAddr, bool)> {
    let path = super::daemon_config_path(None)?;
    let cfg = ych_server::DaemonConfig::load(&path).context("no daemon to update here; run `ych up`")?;
    if let Some(l) = cfg.listen.iter().find(|l| l.auth == AuthMode::Key && l.use_tls() && l.addr.port() == 7022) {
        return Ok((l.addr.ip(), false));
    }
    ensure!(
        cfg.listen.iter().any(enroll::plain_bearer),
        "{} has no listener that ych up manages; replace the binary yourself",
        path.display()
    );
    Ok((std::net::Ipv4Addr::LOCALHOST.into(), true))
}

/// The Tailscale program, also where Windows and macOS have it outside `PATH`.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn tailscale() -> std::process::Command {
    #[cfg(windows)]
    if let Some(dir) = std::env::var_os("ProgramFiles") {
        let exe = Path::new(&dir).join(r"Tailscale\tailscale.exe");
        if exe.is_file() {
            return std::process::Command::new(exe);
        }
    }
    #[cfg(target_os = "macos")]
    {
        // Homebrew links it into PATH; the app does so only when asked.
        let app = Path::new("/Applications/Tailscale.app/Contents/MacOS/Tailscale");
        let found = std::process::Command::new("tailscale").arg("version").output().is_ok();
        if !found && app.is_file() {
            return std::process::Command::new(app);
        }
    }
    std::process::Command::new("tailscale")
}

/// The local address to listen on: `--addr` if it is one of ours.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn listen_ip(addr: Option<&str>) -> Result<IpAddr> {
    use std::net::UdpSocket;
    let given = addr.and_then(|a| a.parse::<IpAddr>().ok());
    if let Some(ip) = given {
        ensure!(!ip.is_unspecified(), "--addr must be an address that the agent can connect to");
        if UdpSocket::bind((ip, 0)).is_ok() {
            return Ok(ip);
        }
    }
    // An address that is not ours is translated by a router, which forwards to
    // the address of the default route, never to the Tailscale one.
    let translated = given.is_some() && addr.is_some_and(|a| reach(a) != Reach::Tailnet);
    let tailscale = tailscale().args(["ip", "-4"]).stderr(std::process::Stdio::null()).output();
    if !translated
        && let Ok(out) = tailscale
        && out.status.success()
        && let Some(ip) =
            String::from_utf8_lossy(&out.stdout).lines().next().and_then(|l| l.trim().parse::<IpAddr>().ok())
    {
        return Ok(ip);
    }
    // Connecting a UDP socket sends nothing; it only picks the route.
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect("192.0.2.1:9").context("this host has no route to a network; pass --addr")?;
    Ok(socket.local_addr()?.ip())
}

/// Install the daemon on this host and print a pairing code.
#[cfg(target_os = "linux")]
pub(super) async fn up(cli: &super::Cli, opts: &UpOptions) -> Result<u8> {
    ensure!(
        Path::new("/run/systemd/system").is_dir(),
        "ych up needs systemd; without it, run `ych daemon` yourself and then `ych pair`"
    );
    ensure!(
        ych_platform::shim::sudo::effective_uid() != 0 || std::env::var_os("SUDO_USER").is_none(),
        "run ych up without sudo, as the account that the agent's commands shall use; it calls sudo itself"
    );
    let name = match &opts.host_name {
        Some(name) => name.clone(),
        None => {
            let full = fs::read_to_string("/proc/sys/kernel/hostname")?;
            full.trim().split('.').next().unwrap_or_default().to_owned()
        }
    };
    ensure!(valid_name(&name), "the host name {name:?} cannot go into a code; pass --host-name");
    if let Some(invite) = &opts.relay {
        return up_relay(cli, opts, &name, invite).await;
    }
    let public = opts.url.as_deref().map(public_url).transpose()?;
    let (ip, bearer) = match &public {
        _ if opts.no_code => installed_listener()?,
        Some(_) => (std::net::Ipv4Addr::LOCALHOST.into(), true),
        None => (listen_ip(opts.addr.as_deref())?, false),
    };
    if !cli.json {
        eprintln!("Installing ych as a service on {ip}; sudo may ask for your password.");
    }
    enroll::install_here(&name, ip, bearer).await?;
    let listener = if bearer {
        bearer_listener(&ych_server::DaemonConfig::load(&super::daemon_config_path(None)?)?)?
    } else {
        std::net::SocketAddr::new(ip, 7022)
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    while tokio::net::TcpStream::connect(listener).await.is_err() {
        ensure!(
            Instant::now() < deadline,
            "the service does not answer on {listener}; see `journalctl -u ychd.service`"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if opts.no_code {
        let version = env!("CARGO_PKG_VERSION");
        super::print_json_or(cli, &serde_json::json!({ "version": version, "listen": listener.to_string() }), || {
            format!("the daemon on {listener} is now ych {version}; its clients and running jobs stay")
        });
        return Ok(0);
    }
    up_letter(cli, opts, public, ip, listener).await
}

/// The last step of `ych up`: who can connect, and the letter.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
async fn up_letter(
    cli: &super::Cli,
    opts: &UpOptions,
    public: Option<String>,
    ip: IpAddr,
    listener: std::net::SocketAddr,
) -> Result<u8> {
    if public.is_none() {
        if !cli.json {
            eprintln!("The service runs. The agent's machine must be able to connect to port 7022 of this host.");
        }
        if opts.addr.is_none() {
            say_who_can_connect(cli, &format!("https://{listener}"), "ych up")?;
        }
    }
    let addr = public.is_none().then(|| opts.addr.clone().unwrap_or_else(|| ip.to_string()));
    pair(
        cli,
        &PairOptions {
            url: public,
            addr,
            name: None,
            role: "admin".into(),
            minutes: opts.minutes,
            daemon_config: None,
            relay: None,
        },
    )
    .await
}

/// A bearer address: https, or http on loopback (spec §5.2), no trailing `/`.
fn public_url(url: &str) -> Result<String> {
    check_url(url)?;
    let parsed = ych_client::parse_host_url(url)?;
    let loopback = matches!(parsed.host_str(), Some("127.0.0.1" | "[::1]"));
    ensure!(parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback), "--url must start with https://");
    Ok(url.trim_end_matches('/').to_owned())
}

/// Where a tunnel on this host has to forward the public address.
fn bearer_listener(cfg: &ych_server::DaemonConfig) -> Result<std::net::SocketAddr> {
    let own =
        cfg.listen.iter().find(|l| enroll::plain_bearer(l)).or(cfg.listen.iter().find(|l| l.auth == AuthMode::Bearer));
    Ok(own.context("this host has no bearer listener; run `ych up --url URL`, or see deploy/funnel.md")?.addr)
}

/// Whether `url` leads to a daemon: ychd answers 401 without a token. Only a
/// hint: a wrong host is found by `ych join`, which compares the host id, and
/// a host may see its own public name differently. With Tailscale Funnel it is
/// a tailnet address there, where another web server may answer (trial T-03).
async fn leads_to_a_daemon(url: &str) -> bool {
    let entry = HostEntry { url: url.to_owned(), ..HostEntry::default() };
    let cfg = ClientConfig {
        budget_s: None,
        preconnect: None,
        cert: PathBuf::new(),
        key: PathBuf::new(),
        hosts: [("self".to_owned(), entry)].into(),
    };
    let Ok(client) = Client::without_token(&cfg, "self", Instant::now() + Duration::from_secs(10)) else {
        return false;
    };
    let answer: Result<WhoamiResult, CallError> = client.call("whoami", &serde_json::json!({})).await;
    matches!(answer, Err(CallError::Api { body, .. }) if body.error.code == ErrorCode::Unauthorized)
}

pub(super) async fn pair(cli: &super::Cli, opts: &PairOptions) -> Result<u8> {
    if opts.relay.is_some() {
        return pair_relay(cli, opts).await;
    }
    let cfg = super::manage::host_config(opts.daemon_config.as_deref(), "pair")?;
    if cfg.listen.is_empty() && !cfg.relay.is_empty() {
        return pair_relay(cli, opts).await;
    }
    ensure!(valid_name(&cfg.name), "the host name {:?} in daemon.toml cannot go into a code", cfg.name);
    let (url, fp) = match &opts.url {
        Some(url) => {
            let url = public_url(url)?;
            let own = bearer_listener(&cfg)?;
            if !leads_to_a_daemon(&url).await {
                eprintln!(
                    "note: could not confirm from this host that {url} leads to ych. That is normal with Tailscale \
                     Funnel, and before the forwarding to http://{own} is set up.\n\
                     To be sure, open {url}/v1/whoami on a device outside your network, such as a phone \
                     without Wi-Fi and Tailscale: it must answer \"unauthorized\"."
                );
            }
            (url, String::new())
        }
        None => (key_url(&cfg, opts.addr.as_deref())?, Identity::load(&cfg.cert, &cfg.key)?.fingerprint()?),
    };
    check_url(&url)?;
    if opts.url.is_none() && opts.addr.is_none() {
        say_who_can_connect(cli, &url, "ych pair")?;
    }
    let host_id = ych_server::pair::host_id(&cfg.state_dir)
        .context("this host has no id yet; start the daemon once, then run ych pair again")?;
    let name = match &opts.name {
        Some(name) => name.clone(),
        None => format!("agent-{}", &ych_auth::bearer::generate()?[4..8]),
    };
    let role = if opts.role == "ro" { Role::Ro } else { Role::Admin };
    let secret = ych_server::pair::issue(&cfg.state_dir, &name, role, Duration::from_secs(opts.minutes * 60))?;
    let code = Code { host: cfg.name, url, fp, host_id, secret };
    let letter = letter(&code, opts.minutes)?;
    if !cli.json {
        eprintln!("The code is for one client, {name} (role {}). Whoever has it can use this host.", opts.role);
        eprintln!("Send this to your agent:\n");
    }
    super::print_json_or(
        cli,
        &serde_json::json!({ "code": code.print(), "name": name, "role": opts.role, "minutes": opts.minutes }),
        || letter,
    );
    Ok(0)
}

pub(super) async fn join(cli: &super::Cli, opts: &JoinOptions) -> Result<u8> {
    if opts.code.trim().starts_with("ychr1,") {
        return join_relay(cli, opts).await;
    }
    let code = Code::parse(&opts.code)?;
    let name = opts.host.clone().unwrap_or_else(|| code.host.clone());
    ensure!(valid_name(&name), "invalid host name {name:?}");
    let path = cli.config_to_extend(opts.here)?;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_owned();
    super::create_config_dir(&dir)?;
    let lock = fs::File::options().create(true).truncate(false).write(true).open(dir.join(".enroll.lock"))?;
    lock.try_lock().context("another enrollment is in progress")?;

    let (mut cfg, mut text) = if path.try_exists()? {
        (ClientConfig::load(&path)?, fs::read_to_string(&path)?)
    } else {
        (
            ClientConfig {
                budget_s: None,
                preconnect: None,
                cert: PathBuf::new(),
                key: PathBuf::new(),
                hosts: Default::default(),
            },
            String::new(),
        )
    };
    ensure!(
        !cfg.hosts.contains_key(&name),
        "{} already has a host {name:?}; pass --as NAME, or delete its block there first",
        path.display()
    );

    let bearer = code.fp.is_empty();
    if !bearer && opts.proxy.is_none() {
        check_connection(&code.url).await?;
    }
    // Named after the code: a repeated `ych join` with it finds the token the
    // host may already have, and no other entry uses the same file.
    let token_name = format!("{name}-{}.token", &ych_auth::bearer::hash(&code.secret)[..8]);
    let mut new_token = false;
    let mut entry = format!("\n{}\nurl = \"{}\"\n", enroll::host_table(&name), code.url);
    if bearer {
        let file = dir.join(&token_name);
        if !file.try_exists()? {
            super::create_new_private(&file, &format!("{}\n", ych_auth::bearer::generate()?))?;
            new_token = true;
        }
        entry.push_str(&format!("host_id = \"{}\"\ntoken_file = \"{token_name}\"\n", code.host_id));
    } else {
        if cfg.cert.as_os_str().is_empty() && cfg.key.as_os_str().is_empty() {
            enroll::identity(&dir)?;
            text.insert_str(0, "cert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n");
            (cfg.cert, cfg.key) = (dir.join("client.cert.pem"), dir.join("client.key.pem"));
        }
        entry.push_str(&format!("fp = \"{}\"\n", code.fp));
    }
    entry.push_str(&proxy_lines(opts));
    cfg.hosts.insert(
        name.clone(),
        HostEntry {
            url: code.url.clone(),
            fp: code.fp.clone(),
            host_id: Some(code.host_id.clone()),
            proxy: opts.proxy.clone(),
            proxy_auth_env: opts.proxy_auth_env.clone(),
            token_file: bearer.then(|| dir.join(&token_name)),
            ..HostEntry::default()
        },
    );

    let connect = || Client::new(&cfg, &name, Instant::now() + Duration::from_secs(20));
    let paired: Result<WhoamiResult, CallError> =
        connect()?.call("pair", &PairArgs { code: code.secret.clone() }).await;
    // The answer that counts is whoami's: it also settles a lost reply to
    // `pair` and a key that this host already knows (spec §6.7).
    let check: Result<WhoamiResult, CallError> = connect()?.call("whoami", &serde_json::json!({})).await;
    if let Err(e) = check {
        // `pair` failed first and knows more, unless it succeeded.
        let e = paired.err().unwrap_or(e);
        // Without an answer the host may have registered the token: keep it.
        if new_token && matches!(e, CallError::Api { .. }) {
            let _ = fs::remove_file(dir.join(&token_name));
        }
        return Err(match e {
            CallError::Api { body, .. } if body.error.code == ErrorCode::Unauthorized => {
                anyhow!("{} refused the code: {}. Run `ych pair` there again", code.url, body.error.msg)
            }
            CallError::Transport(e) => anyhow!(
                "no answer from {}: {e:#}. Run the same command again when this machine can reach that address",
                code.url
            ),
            e => anyhow!("{}: {e}", code.url),
        });
    }
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&entry);
    enroll::replace_config(&path, &text)?;
    super::print_json_or(cli, &serde_json::json!({ "host": name, "url": code.url, "host_id": code.host_id }), || {
        format!("joined {name} at {} (saved in {}); the rules for agents: ych guide", code.url, path.display())
    });
    Ok(0)
}

#[cfg(target_os = "linux")]
async fn up_relay(cli: &super::Cli, opts: &UpOptions, name: &str, invite_text: &str) -> Result<u8> {
    let invite = ych_relay::RelayInvite::parse(invite_text)?;
    ensure!(
        Path::new("/run/systemd/system").is_dir(),
        "ych up needs systemd; without it, run ych daemon yourself and then ych pair --relay"
    );
    if !cli.json {
        eprintln!("Installing ych as a service; sudo may ask for your password.");
    }
    // Keep the usual local listener so an existing direct setup stays usable.
    // The agent itself connects through the relay and needs no open port.
    let ip = listen_ip(None)?;
    enroll::install_here(name, ip, false).await?;
    let path = super::daemon_config_path(None)?;
    super::relay_setup::apply_invite(&path, &invite)?;
    restart_service()?;
    if opts.no_code {
        super::print_json_or(cli, &serde_json::json!({ "relay": invite.url, "room": invite.room }), || {
            "the daemon now connects to the relay; no pairing code was made".to_owned()
        });
        return Ok(0);
    }
    emit_relay_code(cli, &path, None, "admin", opts.minutes, &invite).await
}

#[cfg(target_os = "linux")]
fn restart_service() -> Result<()> {
    let status = std::process::Command::new("sudo")
        .args(["systemctl", "restart", "ychd.service"])
        .status()
        .context("restart ychd.service")?;
    ensure!(status.success(), "could not restart ychd.service");
    Ok(())
}

async fn pair_relay(cli: &super::Cli, opts: &PairOptions) -> Result<u8> {
    let path = super::daemon_config_path(opts.daemon_config.as_deref())?;
    let invite = if let Some(text) = opts.relay.as_deref().filter(|s| !s.is_empty()) {
        let invite = ych_relay::RelayInvite::parse(text)?;
        let name = opts.name.as_deref().unwrap_or("ych");
        // A client name is not the host name. Use a stable default host name.
        let _ = name;
        super::relay_setup::ensure_daemon_config(&path, "ych")?;
        super::relay_setup::apply_invite(&path, &invite)?;
        invite
    } else {
        let cfg = ych_server::DaemonConfig::load(&path)
            .with_context(|| format!("cannot load daemon config {}", path.display()))?;
        super::relay_setup::stored_invite(&cfg)?
    };
    emit_relay_code(cli, &path, opts.name.as_deref(), &opts.role, opts.minutes, &invite).await
}

async fn emit_relay_code(
    cli: &super::Cli,
    path: &Path,
    client_name: Option<&str>,
    role_name: &str,
    minutes: u64,
    invite: &ych_relay::RelayInvite,
) -> Result<u8> {
    let cfg = ych_server::DaemonConfig::load(path)?;
    ensure!(valid_name(&cfg.name), "the host name {:?} in daemon.toml cannot go into a code", cfg.name);
    prepare_state_dir(&cfg.state_dir)?;
    let fp = Identity::load(&cfg.cert, &cfg.key)?.fingerprint()?;
    let Some(host_id) = ych_server::pair::host_id(&cfg.state_dir) else {
        super::print_json_or(
            cli,
            &serde_json::json!({ "relay": invite.url, "room": invite.room, "code": null }),
            || "relay settings saved; start the daemon, then run ych pair --relay".to_owned(),
        );
        return Ok(0);
    };
    let name = match client_name {
        Some(name) => name.to_owned(),
        None => format!("agent-{}", &ych_auth::bearer::generate()?[4..8]),
    };
    let role = if role_name == "ro" { Role::Ro } else { Role::Admin };
    let secret = ych_server::pair::issue(&cfg.state_dir, &name, role, Duration::from_secs(minutes * 60))?;
    let code = relay_code(&cfg.name, invite, &fp, &host_id, &secret)?;
    let letter = relay_letter(&cfg.name, &code, minutes);
    if !cli.json {
        eprintln!("The code is for one client, {name} (role {role_name}). Whoever has it can use this host.");
        eprintln!("Send this to your agent:\n");
    }
    super::print_json_or(
        cli,
        &serde_json::json!({ "code": code, "name": name, "role": role_name, "minutes": minutes }),
        || letter,
    );
    Ok(0)
}

/// `ychr1,…`: what `RelayCode::parse` reads (spec §20).
fn relay_code(host: &str, invite: &ych_relay::RelayInvite, fp: &str, host_id: &str, secret: &str) -> Result<String> {
    let code = format!("ychr1,{host},{},{},{},{fp},{host_id},{secret}", invite.url, invite.room, invite.client_token);
    ensure!(!code.contains(&invite.host_token), "pairing code must not contain the host token");
    Ok(code)
}

fn prepare_state_dir(state_dir: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        ych_platform::windows::acl::prepare_private_root(state_dir)?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::fs::create_dir_all(state_dir)?;
        Ok(())
    }
}

fn relay_letter(host: &str, code: &str, minutes: u64) -> String {
    let check = if cfg!(windows) { "hostname" } else { "uname -a" };
    format!(
        "Please connect to my machine \"{host}\" with ych, through its relay: \
         https://github.com/zkrun/yichuan-protocol\n\
         Your machine only needs to reach that relay.\n\n\
         1. If ych guide does not work, install or update ych (Linux or macOS):\n   \
            {INSTALL}\n   \
            On Windows use the commands in {README_CONNECT} instead.\n\
         2. Connect. The code works once, for {minutes} minutes:\n   \
            ych join {code}\n\
         3. Check it:\n   \
            ych x {host} -- {check}\n\
         4. Run ych guide and follow those rules.\n\
         5. Add to your instructions file (such as AGENTS.md): run commands on {host} with ych; rules: ych guide"
    )
}

struct RelayCode {
    host: String,
    url: String,
    room: String,
    client_token: String,
    fp: String,
    host_id: String,
    secret: String,
}

impl RelayCode {
    fn parse(text: &str) -> Result<Self> {
        let fields: Vec<_> = text.trim().split(',').collect();
        let [tag, host, url, room, client_token, fp, host_id, secret] = fields[..] else {
            bail!("not a relay pairing code: expected ychr1 and seven more fields");
        };
        ensure!(tag == "ychr1", "not a relay pairing code");
        ensure!(valid_name(host), "pairing code: invalid host name");
        ych_relay::validate_relay_url(url).map_err(|_| anyhow!("pairing code: invalid relay url"))?;
        ensure!(
            !room.is_empty() && room.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "pairing code: invalid room"
        );
        ensure!(
            !client_token.is_empty() && !client_token.bytes().any(|b| b.is_ascii_whitespace()),
            "pairing code: invalid relay token"
        );
        ensure!(enroll::valid_pin(fp), "pairing code: invalid fingerprint");
        ensure!(ych_proto::is_host_id(host_id), "pairing code: invalid host id");
        ensure!(ych_server::pair::is_token(secret), "pairing code: it seems to be cut off");
        Ok(Self {
            host: host.to_owned(),
            url: url.to_owned(),
            room: room.to_owned(),
            client_token: client_token.to_owned(),
            fp: fp.to_owned(),
            host_id: host_id.to_owned(),
            secret: secret.to_owned(),
        })
    }
}

async fn join_relay(cli: &super::Cli, opts: &JoinOptions) -> Result<u8> {
    let code = RelayCode::parse(&opts.code)?;
    let name = opts.host.clone().unwrap_or_else(|| code.host.clone());
    ensure!(valid_name(&name), "invalid host name {name:?}");
    let path = cli.config_to_extend(opts.here)?;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_owned();
    super::create_config_dir(&dir)?;
    let lock = fs::File::options().create(true).truncate(false).write(true).open(dir.join(".enroll.lock"))?;
    lock.try_lock().context("another enrollment is in progress")?;

    let (mut cfg, mut text) = if path.try_exists()? {
        (ClientConfig::load(&path)?, fs::read_to_string(&path)?)
    } else {
        (
            ClientConfig {
                budget_s: None,
                preconnect: None,
                cert: PathBuf::new(),
                key: PathBuf::new(),
                hosts: Default::default(),
            },
            String::new(),
        )
    };
    ensure!(
        !cfg.hosts.contains_key(&name),
        "{} already has a host {name:?}; pass --as NAME, or delete its block there first",
        path.display()
    );
    if cfg.cert.as_os_str().is_empty() && cfg.key.as_os_str().is_empty() {
        enroll::identity(&dir)?;
        text.insert_str(0, "cert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n");
        (cfg.cert, cfg.key) = (dir.join("client.cert.pem"), dir.join("client.key.pem"));
    }
    let mut entry = format!(
        "\n{}\nrelay = \"{}\"\nrelay_room = \"{}\"\nrelay_token = \"{}\"\nfp = \"{}\"\nhost_id = \"{}\"\n",
        enroll::host_table(&name),
        code.url,
        code.room,
        code.client_token,
        code.fp,
        code.host_id
    );
    entry.push_str(&proxy_lines(opts));
    cfg.hosts.insert(
        name.clone(),
        HostEntry {
            fp: code.fp.clone(),
            host_id: Some(code.host_id.clone()),
            relay: Some(code.url.clone()),
            relay_token: Some(code.client_token.clone()),
            relay_room: Some(code.room.clone()),
            proxy: opts.proxy.clone(),
            proxy_auth_env: opts.proxy_auth_env.clone(),
            ..HostEntry::default()
        },
    );
    let connect = || Client::new(&cfg, &name, Instant::now() + Duration::from_secs(30));
    let paired: Result<WhoamiResult, CallError> =
        connect()?.call("pair", &PairArgs { code: code.secret.clone() }).await;
    let check: Result<WhoamiResult, CallError> = connect()?.call("whoami", &serde_json::json!({})).await;
    if let Err(e) = check {
        let e = paired.err().unwrap_or(e);
        return Err(match e {
            CallError::Api { body, .. } if body.error.code == ErrorCode::Unauthorized => {
                anyhow!("the host refused the code: {}. Run ych pair there again", body.error.msg)
            }
            CallError::Transport(e) => anyhow!("no answer through the relay: {e:#}"),
            e => anyhow!("relay pairing failed: {e}"),
        });
    }
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&entry);
    enroll::replace_config(&path, &text)?;
    super::print_json_or(cli, &serde_json::json!({ "host": name, "relay": code.url, "host_id": code.host_id }), || {
        format!("joined {name} through the relay (saved in {}); the rules for agents: ych guide", path.display())
    });
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn addresses_tell_who_can_connect() {
        for (host, want) in [
            ("100.64.0.7", Reach::Tailnet),
            ("100.127.255.1", Reach::Tailnet),
            ("[fd7a:115c:a1e0::7]", Reach::Tailnet),
            ("10.0.0.5", Reach::Private),
            ("172.31.9.1", Reach::Private),
            ("192.168.1.2", Reach::Private),
            ("::ffff:10.0.0.5", Reach::Private),
            ("[fd00::1]", Reach::Private),
            ("127.0.0.1", Reach::Private),
            ("100.128.0.1", Reach::Unknown),
            ("172.32.0.1", Reach::Unknown),
            ("203.0.113.9", Reach::Unknown),
            ("[2001:db8::1]", Reach::Unknown),
            ("host.example.com", Reach::Unknown),
        ] {
            assert_eq!(reach(host), want, "{host}");
        }
    }

    #[test]
    fn code_round_trips_and_rejects_damage() -> Result<()> {
        let fp = Identity::generate()?.fingerprint()?;
        let secret = ych_auth::bearer::generate()?;
        for (url, fp) in [("https://100.64.0.7:7022", fp.as_str()), ("https://h.example.com", "")] {
            let code = Code {
                host: "mini".into(),
                url: url.into(),
                fp: fp.into(),
                host_id: ID.into(),
                secret: secret.clone(),
            };
            let line = code.print();
            let back = Code::parse(&format!(" {line}\n"))?;
            assert_eq!((back.print(), back.fp.as_str()), (line.clone(), fp));
            assert!(Code::parse(&line[..line.len() - 1]).is_err(), "cut off");
            assert!(Code::parse(&line.replace("ychp1", "ychp2")).is_err());
            assert!(Code::parse(&line.replace("https://", "https://u:p@")).is_err(), "user info");
            assert!(Code::parse(&line.replace("mini", "a\"]\nx")).is_err(), "host name goes into TOML");
            assert!(Code::parse(&line.replace("https://", "https://\"")).is_err(), "URL goes into TOML");
        }
        Ok(())
    }
}
