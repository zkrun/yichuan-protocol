//! `ych pair` (on the host) and `ych join` (on the client): connect an agent
//! without SSH (spec §6.7, ADR-0020).
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::time::Instant;
use ych_auth::{Identity, Role};
use ych_client::{CallError, Client, ClientConfig, HostEntry};
use ych_proto::{ErrorCode, PairArgs, WhoamiResult};
use ych_server::config::AuthMode;

use super::enroll;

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
}

// No Debug: the code is a secret.
#[derive(clap::Args)]
pub(super) struct JoinOptions {
    /// The line starting with ychp1,
    code: String,
    /// Name for this host (default: the name in the code)
    #[arg(long = "as", value_name = "NAME")]
    host: Option<String>,
}

impl std::fmt::Debug for JoinOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinOptions").field("host", &self.host).finish_non_exhaustive()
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

#[cfg(target_os = "linux")]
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
}

/// The local address to listen on: `--addr` if it is one of ours.
#[cfg(target_os = "linux")]
fn listen_ip(addr: Option<&str>) -> Result<std::net::IpAddr> {
    use std::net::{IpAddr, UdpSocket};
    if let Some(ip) = addr.and_then(|a| a.parse::<IpAddr>().ok()) {
        ensure!(!ip.is_unspecified(), "--addr must be an address that the agent can connect to");
        if UdpSocket::bind((ip, 0)).is_ok() {
            return Ok(ip);
        }
    }
    let tailscale =
        std::process::Command::new("tailscale").args(["ip", "-4"]).stderr(std::process::Stdio::null()).output();
    if let Ok(out) = tailscale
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
    let public = opts.url.as_deref().map(public_url).transpose()?;
    let ip = match &public {
        Some(_) => std::net::Ipv4Addr::LOCALHOST.into(),
        None => listen_ip(opts.addr.as_deref())?,
    };
    if !cli.json {
        eprintln!("Installing ych as a service on {ip}; sudo may ask for your password.");
    }
    enroll::install_here(&name, ip, public.is_some()).await?;
    let listener = match &public {
        Some(_) => bearer_listener(&ych_server::DaemonConfig::load(&super::daemon_config_path(None)?)?)?,
        None => std::net::SocketAddr::new(ip, 7022),
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    while tokio::net::TcpStream::connect(listener).await.is_err() {
        ensure!(
            Instant::now() < deadline,
            "the service does not answer on {listener}; see `journalctl -u ychd.service`"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if !cli.json && public.is_none() {
        eprintln!("The service runs. The agent's machine must be able to reach port 7022 (firewall, VPN).");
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
    Ok(own.context("this host has no bearer listener; run `ych up --url URL`, or see deploy/cloudflare.md")?.addr)
}

/// Whether `url` leads to a daemon: ychd answers 401 without a token. Only a
/// hint: a wrong host is found by `ych join`, which compares the host id.
async fn leads_to_a_daemon(url: &str) -> bool {
    let entry = HostEntry { url: url.to_owned(), fp: String::new(), host_id: None, proxy: None, token_file: None };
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
    let path = super::daemon_config_path(opts.daemon_config.as_deref())?;
    let cfg = ych_server::DaemonConfig::load(&path)
        .with_context(|| format!("cannot load daemon config {} (pass --daemon-config PATH)", path.display()))?;
    ensure!(valid_name(&cfg.name), "the host name {:?} in {} cannot go into a code", cfg.name, path.display());
    let (url, fp) = match &opts.url {
        Some(url) => {
            let url = public_url(url)?;
            let own = bearer_listener(&cfg)?;
            if !leads_to_a_daemon(&url).await {
                eprintln!(
                    "warning: {url} does not lead to this host yet; forward it to http://{own} before the agent joins."
                );
            }
            (url, String::new())
        }
        None => (key_url(&cfg, opts.addr.as_deref())?, Identity::load(&cfg.cert, &cfg.key)?.fingerprint()?),
    };
    check_url(&url)?;
    // On Windows the state directory itself refuses other accounts (spec
    // §12.3 "Private files and secrets").
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = fs::metadata(&cfg.state_dir)
            .with_context(|| format!("read {}; has the daemon been started?", cfg.state_dir.display()))?
            .uid();
        ensure!(
            owner == ych_platform::shim::sudo::effective_uid(),
            "run ych pair as the account of the daemon (uid {owner}), without sudo"
        );
    }
    let host_id = ych_server::pair::host_id(&cfg.state_dir)
        .context("this host has no id yet; start the daemon once, then run ych pair again")?;
    let name = match &opts.name {
        Some(name) => name.clone(),
        None => format!("agent-{}", &ych_auth::bearer::generate()?[4..8]),
    };
    let role = if opts.role == "ro" { Role::Ro } else { Role::Admin };
    let secret = ych_server::pair::issue(&cfg.state_dir, &name, role, Duration::from_secs(opts.minutes * 60))?;
    let code = Code { host: cfg.name, url, fp, host_id, secret }.print();
    if !cli.json {
        eprintln!("Valid once, for {} min, for a client named {name} (role {}).", opts.minutes, opts.role);
        eprintln!("Whoever runs this can use this host. Let the agent run:\n");
    }
    super::print_json_or(
        cli,
        &serde_json::json!({ "code": code, "name": name, "role": opts.role, "minutes": opts.minutes }),
        || format!("ych join {code}"),
    );
    Ok(0)
}

pub(super) async fn join(cli: &super::Cli, opts: &JoinOptions) -> Result<u8> {
    let code = Code::parse(&opts.code)?;
    let name = opts.host.clone().unwrap_or_else(|| code.host.clone());
    ensure!(valid_name(&name), "invalid host name {name:?}");
    let path = cli.client_config().unwrap_or_else(|| PathBuf::from(".ych/config.toml"));
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_owned();
    fs::create_dir_all(&dir)?;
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
    ensure!(!cfg.hosts.contains_key(&name), "{} already has a host {name:?}; pass --as NAME", path.display());

    let bearer = code.fp.is_empty();
    // Named after the code: a repeated `ych join` with it finds the token the
    // host may already have, and no other entry uses the same file.
    let token_name = format!("{name}-{}.token", &ych_auth::bearer::hash(&code.secret)[..8]);
    let mut new_token = false;
    let mut entry = format!("\n[hosts.\"{name}\"]\nurl = \"{}\"\n", code.url);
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
    cfg.hosts.insert(
        name.clone(),
        HostEntry {
            url: code.url.clone(),
            fp: code.fp.clone(),
            host_id: Some(code.host_id.clone()),
            proxy: None,
            token_file: bearer.then(|| dir.join(&token_name)),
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
        format!("joined {name} at {}; try: ych x {name} -- uname -a", code.url)
    });
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";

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
