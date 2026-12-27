//! Bootstrap key mode using a single authenticated SSH connection.
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use ych_auth::Identity;
use ych_client::ClientConfig;

#[derive(clap::Args, Debug)]
pub(super) struct Options {
    host: String,
    /// SSH destination (user@host). Requires key authentication and sudo -n.
    #[arg(long)]
    via_ssh: String,
    /// OpenSSH configuration file, e.g. for a nonstandard port
    #[arg(long)]
    ssh_config: Option<PathBuf>,
    /// Linux ych executable for the target architecture (default: current executable)
    #[arg(long)]
    binary: Option<PathBuf>,
    /// Keep the host in ./.ych of this directory instead of the user's config
    #[arg(long)]
    here: bool,
}

/// What enroll.sh does with an existing `daemon.toml` (card P2-20).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Existing {
    /// A TLS key listener already serves the SSH address: keep the file.
    Keep,
    /// The file with one key `[[listen]]` block appended.
    Append(String),
    /// Refuse with this enroll.sh exit code (see `exit_outcome`).
    Refuse(u8),
}

/// Port 7022 held by another listener, or one enroll cannot prove free.
const REFUSE_PORT: u8 = 7;
/// Invalid TOML, or a file that cannot take a `[[listen]]` block.
const REFUSE_INVALID: u8 = 8;
/// `cert`, `key` or `authorized_clients` not at the paths enroll manages.
const REFUSE_PATHS: u8 = 9;

/// The TOML table header of a host. Quoted only where TOML needs it: people
/// and scripts look for `[hosts.NAME]`.
pub(crate) fn host_table(name: &str) -> String {
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        format!("[hosts.{name}]")
    } else {
        format!("[hosts.\"{name}\"]")
    }
}

/// A listener that a tunnel on this host can forward to (spec §6.6).
pub(super) fn plain_bearer(l: &ych_server::config::Listen) -> bool {
    l.auth == ych_server::config::AuthMode::Bearer && !l.use_tls()
}

/// The block for a key listener, or for a plain bearer one.
pub(super) fn listen_block(addr: std::net::SocketAddr, bearer: bool) -> String {
    let mode = if bearer { "\"bearer\"\ntls = false" } else { "\"key\"" };
    format!("\n[[listen]]\naddr = \"{addr}\"\nauth = {mode}\n")
}

/// Why `existing_decision` refused, for the owner.
pub(super) fn refusal(code: u8) -> &'static str {
    match code {
        REFUSE_PORT => "existing daemon.toml: port 7022 is held by another listener; daemon.toml was not changed",
        REFUSE_PATHS => {
            "existing daemon.toml uses its own cert, key or authorized_clients paths, which enroll does not manage; \
             not changed"
        }
        _ => "existing daemon.toml is invalid or cannot take a [[listen]] block (inline listen array?); not changed",
    }
}

/// Keep a hand-written `daemon.toml` (for example a bearer host from P2-10)
/// when re-enrolling with key mode on `addr`, or `bearer` mode on loopback.
pub(super) fn existing_decision(text: &str, addr: std::net::SocketAddr, bearer: bool) -> Existing {
    use ych_server::config::AuthMode;
    let Ok(cfg) = ych_server::DaemonConfig::parse(text) else { return Existing::Refuse(REFUSE_INVALID) };
    // enroll.sh pins host.cert.pem and edits authorized_clients next to
    // daemon.toml; other layouts would pin or authorize the wrong files.
    if cfg.cert != Path::new("host.cert.pem")
        || cfg.key != Path::new("host.key.pem")
        || cfg.authorized_clients != Path::new("authorized_clients")
    {
        return Existing::Refuse(REFUSE_PATHS);
    }
    // Same port and the addresses may overlap. The daemon does not set
    // IPV6_V6ONLY, so on Linux `[::]` can hold the IPv4 port as well, and an
    // IPv4-mapped address `[::ffff:a.b.c.d]` is the same socket as a.b.c.d.
    let overlaps = |l: &std::net::SocketAddr| {
        let (li, ai) = (l.ip().to_canonical(), addr.ip().to_canonical());
        l.port() == addr.port() && (li == ai || li.is_unspecified() || ai.is_unspecified())
    };
    // Only a TLS key listener on the same address, or the same family's
    // wildcard, certainly serves the address; any other overlap is refused.
    let serves = |l: &ych_server::config::Listen| {
        l.auth == AuthMode::Key
            && l.use_tls()
            && (l.addr.ip() == addr.ip() || (l.addr.ip().is_unspecified() && l.addr.is_ipv4() == addr.is_ipv4()))
    };
    // Any plain loopback bearer listener can take the forwarded requests.
    if bearer && cfg.listen.iter().any(plain_bearer) {
        return Existing::Keep;
    }
    let holders: Vec<_> = cfg.listen.iter().filter(|l| overlaps(&l.addr)).collect();
    if !holders.is_empty() {
        let keep = !bearer && holders.len() == 1 && serves(holders[0]);
        return if keep { Existing::Keep } else { Existing::Refuse(REFUSE_PORT) };
    }
    let mut merged = text.to_owned();
    if !merged.is_empty() && !merged.ends_with('\n') {
        merged.push('\n');
    }
    merged.push_str(&listen_block(addr, bearer));
    // The block must add exactly this listener and leave the rest as parsed.
    let Ok(check) = ych_server::DaemonConfig::parse(&merged) else { return Existing::Refuse(REFUSE_INVALID) };
    let same_prefix = check.listen.len() == cfg.listen.len() + 1
        && check.listen.iter().zip(&cfg.listen).all(|(a, b)| a.addr == b.addr && a.auth == b.auth && a.tls == b.tls)
        && check.listen.last().is_some_and(|l| {
            l.addr == addr && if bearer { plain_bearer(l) } else { l.auth == AuthMode::Key && l.use_tls() }
        });
    if same_prefix { Existing::Append(merged) } else { Existing::Refuse(REFUSE_INVALID) }
}

/// `ych enroll-config SNAPSHOT ADDR OUT` (hidden; run by enroll.sh on the
/// host). Writes the file to keep or install to OUT and exits 0, or exits
/// with a refusal code and writes nothing. Prints nothing (stdout carries
/// the fingerprint).
pub(super) fn existing_config(snapshot: &Path, addr: std::net::SocketAddr, out: &Path, bearer: bool) -> Result<u8> {
    let Ok(text) = fs::read_to_string(snapshot) else { return Ok(REFUSE_INVALID) };
    match existing_decision(&text, addr, bearer) {
        Existing::Keep => fs::write(out, &text)?,
        Existing::Append(merged) => fs::write(out, merged)?,
        Existing::Refuse(code) => return Ok(code),
    }
    Ok(0)
}

pub(super) fn valid_pin(fp: &str) -> bool {
    fp.strip_prefix("SHA256:")
        .is_some_and(|b| b.len() == 43 && b.bytes().all(|c| c.is_ascii_alphanumeric() || b"+/".contains(&c)))
}

fn endpoint(dest: &str) -> Result<String> {
    let address = dest.rsplit_once('@').map_or(dest, |(_, a)| a);
    ensure!(!dest.starts_with('-') && !address.is_empty() && dest.matches('@').count() <= 1, "invalid SSH destination");
    ensure!(dest.bytes().all(|c| c.is_ascii_alphanumeric() || b"@._-:".contains(&c)), "invalid SSH destination");
    if address.contains(':') {
        Ok(format!("https://[{}]:7022", address.parse::<std::net::Ipv6Addr>()?))
    } else {
        Ok(format!("https://{address}:7022"))
    }
}

pub(super) fn create(path: &Path, contents: &str) -> Result<()> {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.write(true).create_new(true).open(path)?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

pub(super) fn identity(dir: &Path) -> Result<Identity> {
    let cert = dir.join("client.cert.pem");
    let key = dir.join("client.key.pem");
    if !cert.try_exists()? && !key.try_exists()? {
        let id = Identity::generate()?;
        create(&key, &id.key_pem)?;
        create(&cert, &id.cert_pem)?;
        return Ok(id);
    }
    Identity::load(&cert, &key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitOutcome {
    Ok,
    ChconFallback,
    UnitMismatch,
    PortHeld,
    ConfigInvalid,
    CustomPaths,
    ConfigChanged,
    PinMismatch,
    SelinuxFailed,
    Failed,
}

fn exit_outcome(code: Option<i32>) -> ExitOutcome {
    match code {
        Some(0) => ExitOutcome::Ok,
        Some(3) => ExitOutcome::UnitMismatch,
        Some(7) => ExitOutcome::PortHeld,
        Some(8) => ExitOutcome::ConfigInvalid,
        Some(9) => ExitOutcome::CustomPaths,
        Some(10) => ExitOutcome::ConfigChanged,
        Some(4) => ExitOutcome::PinMismatch,
        Some(5) => ExitOutcome::SelinuxFailed,
        Some(6) => ExitOutcome::ChconFallback,
        _ => ExitOutcome::Failed,
    }
}

/// deploy/enroll.sh with its unit file.
fn script() -> String {
    include_str!("../../../deploy/enroll.sh")
        .replace("@UNIT@", include_str!("../../../deploy/ychd.service").trim_end())
        .replace('\r', "")
}

async fn install(opts: &Options, client: &str, pin: &str) -> Result<String> {
    let binary = match &opts.binary {
        Some(path) => path.clone(),
        None => std::env::current_exe()?,
    };
    // Only the static script is interpreted by the remote shell. Metadata and
    // executable bytes travel on stdin. Neither private key crosses the wire.
    let mut ssh = Command::new("ssh");
    if let Some(path) = &opts.ssh_config {
        ssh.arg("-F").arg(path);
    }
    ssh.args(["-T", "-oBatchMode=yes", "-oConnectTimeout=15", "--", &opts.via_ssh, &script()]).stderr(Stdio::null());
    run_script(ssh, &binary, [&opts.host, client, pin]).await
}

/// `ych up`: the same script on this machine, listening on `addr`, or with
/// `bearer` on loopback for a public address that leads there. sudo may
/// ask for a password, which it reads from the terminal, not from stdin.
#[cfg(target_os = "linux")]
pub(super) async fn install_here(name: &str, addr: std::net::IpAddr, bearer: bool) -> Result<String> {
    let mut bash = Command::new("bash");
    bash.arg("-c").arg(script().replace("sudo -n ", "sudo ")).env("SSH_CONNECTION", format!("- - {addr} -"));
    bash.env("YCH_UP_BEARER", if bearer { "1" } else { "" });
    run_script(bash, &std::env::current_exe()?, [name, "", ""]).await
}

/// Run enroll.sh through `shell` and return the host's fingerprint.
async fn run_script(mut shell: Command, binary: &Path, [name, client, pin]: [&str; 3]) -> Result<String> {
    let mut file = tokio::fs::File::open(binary).await?;
    let size = file.metadata().await?.len();
    let mut magic = [0; 4];
    file.read_exact(&mut magic).await?;
    ensure!(&magic == b"\x7fELF", "supply a Linux ych executable with --binary");

    let mut child = shell.stdin(Stdio::piped()).stdout(Stdio::piped()).kill_on_drop(true).spawn()?;
    let mut input = child.stdin.take().context("installer stdin")?;
    input.write_all(format!("{name}\n{client}\n{pin}\n{size}\n").as_bytes()).await?;
    input.write_all(&magic).await?;
    tokio::io::copy(&mut file, &mut input).await?;
    drop(input);
    let mut reply = String::new();
    child.stdout.take().context("installer stdout")?.take(128).read_to_string(&mut reply).await?;
    let status = child.wait().await?;
    let outcome = exit_outcome(status.code());
    match outcome {
        ExitOutcome::UnitMismatch => anyhow::bail!(
            "ychd.service as systemd loads it (drop-ins included) does not run ~/.config/ych/ych daemon \
             ~/.config/ych/daemon.toml as this user with KillMode=process; nothing was restarted"
        ),
        ExitOutcome::PortHeld => anyhow::bail!(refusal(REFUSE_PORT)),
        ExitOutcome::ConfigInvalid => anyhow::bail!(refusal(REFUSE_INVALID)),
        ExitOutcome::CustomPaths => anyhow::bail!(refusal(REFUSE_PATHS)),
        ExitOutcome::ConfigChanged => {
            anyhow::bail!("daemon.toml changed on the host during enroll; not overwritten, run enroll again")
        }
        ExitOutcome::PinMismatch => anyhow::bail!("host fingerprint mismatch"),
        ExitOutcome::SelinuxFailed => {
            anyhow::bail!("cannot label ych as bin_t for SELinux; check sudo -n, semanage and restorecon")
        }
        ExitOutcome::Failed => {
            ensure!(status.success(), "installation failed ({status}); check SSH (for ych enroll), sudo and systemd");
        }
        ExitOutcome::Ok | ExitOutcome::ChconFallback => {}
    }
    let fp = reply.trim();
    ensure!(valid_pin(fp) && (pin.is_empty() || fp == pin), "invalid or mismatched host fingerprint");
    if outcome == ExitOutcome::ChconFallback {
        eprintln!(
            "warning: ych is labelled bin_t with chcon only; a full relabel removes it. Install policycoreutils-python-utils and run `ych enroll` again."
        );
    }
    Ok(fp.to_owned())
}

/// Replace the client config, unless the new text does not parse.
pub(super) fn replace_config(path: &Path, text: &str) -> Result<()> {
    let tmp = path.with_file_name(format!(".enroll-{}.toml", std::process::id()));
    create(&tmp, text)?;
    let result = ClientConfig::load(&tmp)
        .map_err(|_| anyhow::anyhow!("cannot append host to client config"))
        .and_then(|_| Ok(fs::rename(&tmp, path)?));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

pub(super) async fn run(cli: &super::Cli, opts: &Options) -> Result<u8> {
    let name = &opts.host;
    ensure!(
        !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
        "invalid host name"
    );
    let url = endpoint(&opts.via_ssh)?;
    let cfg_path = cli.config_to_extend(opts.here)?;
    let path = cfg_path.as_path();
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    super::create_config_dir(dir)?;
    let lock = File::options().create(true).truncate(false).write(true).open(dir.join(".enroll.lock"))?;
    lock.try_lock().context("another enrollment is in progress")?;
    let (id, pin, mut text) = if path.try_exists()? {
        let cfg = ClientConfig::load(path).map_err(|_| anyhow::anyhow!("invalid client config"))?;
        let entry = cfg.hosts.get(name);
        if let Some(e) = entry {
            ensure!(valid_pin(&e.fp), "invalid configured fingerprint");
        }
        (Identity::load(&cfg.cert, &cfg.key)?, entry.map(|e| e.fp.clone()), fs::read_to_string(path)?)
    } else {
        (identity(dir)?, None, "cert = \"client.cert.pem\"\nkey = \"client.key.pem\"\n".to_owned())
    };
    let client = id.fingerprint()?;
    ych_auth::client_config(&id, &client)?;
    let fp = tokio::time::timeout(Duration::from_secs(90), install(opts, &client, pin.as_deref().unwrap_or("")))
        .await
        .context("SSH enrollment timed out")??;
    if pin.is_none() {
        text.push_str(&format!("\n{}\nurl = \"{url}\"\nfp = \"{fp}\"\n", host_table(name)));
        replace_config(path, &text)?;
    }
    super::print_json_or(cli, &serde_json::json!({"host":name,"fp":fp}), || format!("{name} {fp}"));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    const BEARER_ONLY: &str = "name = \"oci\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
        authorized_clients = \"authorized_clients\"\ntokens = \"tokens\"\n\n[[listen]]\naddr = \"127.0.0.1:7023\"\n\
        auth = \"bearer\"\ntls = false\n";

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn with_listener(listen: &str) -> String {
        format!("{BEARER_ONLY}\n[[listen]]\n{listen}\n")
    }

    #[test]
    fn existing_config_gains_one_tls_key_listener() -> Result<()> {
        for addr in [sa("100.64.0.7:7022"), sa("[fd7a:115c::7]:7022")] {
            let Existing::Append(merged) = existing_decision(BEARER_ONLY, addr, false) else {
                panic!("{addr}: no append")
            };
            assert!(merged.starts_with(BEARER_ONLY), "existing text must be kept verbatim");
            let (old, new) = (ych_server::DaemonConfig::parse(BEARER_ONLY)?, ych_server::DaemonConfig::parse(&merged)?);
            assert_eq!((new.name, new.state_dir, new.tokens), (old.name, old.state_dir, old.tokens));
            assert_eq!(new.listen.len(), 2);
            assert_eq!(
                (new.listen[0].addr, new.listen[0].auth, new.listen[0].tls),
                (sa("127.0.0.1:7023"), old.listen[0].auth, Some(false))
            );
            assert_eq!(
                (new.listen[1].addr, new.listen[1].auth, new.listen[1].use_tls()),
                (addr, ych_server::config::AuthMode::Key, true)
            );
            // Re-running on the merged text keeps it.
            assert_eq!(existing_decision(&merged, addr, false), Existing::Keep);
        }
        // A different concrete address on the same port does not overlap.
        assert!(matches!(
            existing_decision(&with_listener("addr = \"10.0.0.1:7022\""), sa("100.64.0.7:7022"), false),
            Existing::Append(_)
        ));
        Ok(())
    }

    #[test]
    fn existing_config_gains_one_loopback_bearer_listener() {
        let key_only = "name = \"h\"\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
            authorized_clients = \"authorized_clients\"\n[[listen]]\naddr = \"100.64.0.7:7022\"\n";
        let addr = sa("127.0.0.1:7023");
        let Existing::Append(merged) = existing_decision(key_only, addr, true) else { panic!("no append") };
        assert!(merged.starts_with(key_only) && merged.ends_with("auth = \"bearer\"\ntls = false\n"), "{merged}");
        assert_eq!(existing_decision(&merged, addr, true), Existing::Keep);
        // One on another port serves as well; a key listener on the port does not.
        assert_eq!(existing_decision(&BEARER_ONLY.replace("7023", "8080"), addr, true), Existing::Keep);
        let held = key_only.replace("100.64.0.7:7022", "0.0.0.0:7023");
        assert_eq!(existing_decision(&held, addr, true), Existing::Refuse(REFUSE_PORT));
    }

    #[test]
    fn existing_tls_key_listener_is_kept() {
        let v4 = sa("100.64.0.7:7022");
        assert_eq!(
            existing_decision(&with_listener("addr = \"100.64.0.7:7022\"\nauth = \"key\""), v4, false),
            Existing::Keep
        );
        assert_eq!(existing_decision(&with_listener("addr = \"0.0.0.0:7022\""), v4, false), Existing::Keep);
        assert_eq!(
            existing_decision(&with_listener("addr = \"[::]:7022\""), sa("[fd7a::7]:7022"), false),
            Existing::Keep
        );
    }

    #[test]
    fn overlapping_port_holders_are_refused() {
        let v4 = sa("100.64.0.7:7022");
        // A bearer listener on the address, with or without TLS.
        assert_eq!(
            existing_decision(&with_listener("addr = \"100.64.0.7:7022\"\nauth = \"bearer\""), v4, false),
            Existing::Refuse(REFUSE_PORT)
        );
        let loopback = BEARER_ONLY.replace("7023", "7022");
        assert_eq!(existing_decision(&loopback, sa("127.0.0.1:7022"), false), Existing::Refuse(REFUSE_PORT));
        // Dual stack: [::] can hold the IPv4 port on Linux, so it is never
        // taken as free, and a key listener there is not proof of IPv4 service.
        assert_eq!(
            existing_decision(&with_listener("addr = \"[::]:7022\"\nauth = \"bearer\""), v4, false),
            Existing::Refuse(REFUSE_PORT)
        );
        assert_eq!(existing_decision(&with_listener("addr = \"[::]:7022\""), v4, false), Existing::Refuse(REFUSE_PORT));
        // An IPv4-mapped listener holds the IPv4 address it maps, and a key
        // listener there is not taken as proof of IPv4 service either.
        assert_eq!(
            existing_decision(&with_listener("addr = \"[::ffff:100.64.0.7]:7022\"\nauth = \"bearer\""), v4, false),
            Existing::Refuse(REFUSE_PORT)
        );
        assert_eq!(
            existing_decision(&with_listener("addr = \"[::ffff:100.64.0.7]:7022\""), v4, false),
            Existing::Refuse(REFUSE_PORT)
        );
        assert_eq!(
            existing_decision(
                &with_listener("addr = \"100.64.0.7:7022\"\nauth = \"bearer\""),
                sa("[::ffff:100.64.0.7]:7022"),
                false
            ),
            Existing::Refuse(REFUSE_PORT)
        );
        // A wildcard bearer listener holds every address of its family.
        assert_eq!(
            existing_decision(&with_listener("addr = \"0.0.0.0:7022\"\nauth = \"bearer\""), v4, false),
            Existing::Refuse(REFUSE_PORT)
        );
    }

    #[test]
    fn unsupported_configs_are_refused() {
        let addr = sa("100.64.0.7:7022");
        // An inline listener array cannot take a [[listen]] block.
        let inline = "name = \"h\"\nstate_dir = \"s\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\n\
            authorized_clients = \"authorized_clients\"\nlisten = [{ addr = \"127.0.0.1:7023\", auth = \"bearer\", tls = false }]\n";
        assert!(ych_server::DaemonConfig::parse(inline).is_ok());
        assert_eq!(existing_decision(inline, addr, false), Existing::Refuse(REFUSE_INVALID));
        assert_eq!(existing_decision("name = 1\n", addr, false), Existing::Refuse(REFUSE_INVALID));
        // Paths enroll does not manage.
        for (from, to) in [
            ("cert = \"host.cert.pem\"", "cert = \"/etc/ych/host.cert.pem\""),
            ("key = \"host.key.pem\"", "key = \"keys/host.key.pem\""),
            ("authorized_clients = \"authorized_clients\"", "authorized_clients = \"clients\""),
        ] {
            assert_eq!(
                existing_decision(&BEARER_ONLY.replace(from, to), addr, false),
                Existing::Refuse(REFUSE_PATHS),
                "{to}"
            );
        }
    }

    #[test]
    fn ssh_destination_is_data() -> Result<()> {
        assert_eq!(endpoint("alice@mini.example")?, "https://mini.example:7022");
        assert_eq!(endpoint("alice@::1")?, "https://[::1]:7022");
        for s in ["-oProxyCommand=id", "a@b@c", "host\nx", "a@host;id", "a@"] {
            assert!(endpoint(s).is_err());
        }
        Ok(())
    }

    #[test]
    fn strict_pin_and_identity_reuse() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let fp = identity(dir.path())?.fingerprint()?;
        assert!(valid_pin(&fp));
        assert!(!valid_pin(&format!("{fp}\nrole=admin")));
        assert!(!valid_pin("SHA256:short"));
        assert_eq!(fp, identity(dir.path())?.fingerprint()?);
        let key = dir.path().join("client.key.pem");
        let original = fs::read(&key)?;
        fs::remove_file(dir.path().join("client.cert.pem"))?;
        assert!(identity(dir.path()).is_err());
        assert_eq!(fs::read(key)?, original);
        Ok(())
    }

    #[test]
    fn exit_code_6_is_chcon_fallback_success() {
        assert_eq!(exit_outcome(Some(0)), ExitOutcome::Ok);
        assert_eq!(exit_outcome(Some(6)), ExitOutcome::ChconFallback);
        assert_eq!(exit_outcome(Some(3)), ExitOutcome::UnitMismatch);
        assert_eq!(exit_outcome(Some(7)), ExitOutcome::PortHeld);
        assert_eq!(exit_outcome(Some(8)), ExitOutcome::ConfigInvalid);
        assert_eq!(exit_outcome(Some(9)), ExitOutcome::CustomPaths);
        assert_eq!(exit_outcome(Some(10)), ExitOutcome::ConfigChanged);
        assert_eq!(exit_outcome(Some(4)), ExitOutcome::PinMismatch);
        assert_eq!(exit_outcome(Some(5)), ExitOutcome::SelinuxFailed);
        assert_eq!(exit_outcome(Some(1)), ExitOutcome::Failed);
        assert_eq!(exit_outcome(None), ExitOutcome::Failed);
    }
}
