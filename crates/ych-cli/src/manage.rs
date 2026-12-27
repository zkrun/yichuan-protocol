//! Host-local `ych clients` and `ych revoke`, and `ych uninstall` on Linux and macOS.
use std::path::Path;

use anyhow::{Context, Result, ensure};
use ych_auth::Role;
use ych_server::DaemonConfig;
use ych_server::pair::Access;

/// The daemon's config, for `command`. Refuses other accounts: what they
/// write would not belong to the daemon any more.
pub(super) fn host_config(path: Option<&Path>, command: &str) -> Result<DaemonConfig> {
    let path = super::daemon_config_path(path)?;
    let cfg = DaemonConfig::load(&path)
        .with_context(|| format!("cannot load daemon config {} (pass --daemon-config PATH)", path.display()))?;
    // On Windows the state directory itself refuses other accounts (spec
    // §12.3 "Private files and secrets").
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(&cfg.state_dir)
            .with_context(|| format!("read {}; has the daemon been started?", cfg.state_dir.display()))?
            .uid();
        ensure!(
            owner == ych_platform::shim::sudo::effective_uid(),
            "run ych {command} as the account of the daemon (uid {owner}), without sudo"
        );
    }
    #[cfg(not(unix))]
    let _ = command;
    Ok(cfg)
}

fn role(a: &Access) -> &'static str {
    if a.role == Role::Admin { "admin" } else { "ro" }
}

fn as_json(entries: &[Access]) -> Vec<serde_json::Value> {
    let one = |a: &Access| serde_json::json!({ "name": a.name, "role": role(a), "kind": a.kind, "id": a.id, "expires": a.expires });
    entries.iter().map(one).collect()
}

fn describe(a: &Access, now: u64) -> String {
    let id: String = a.id.chars().take(19).collect();
    let left = match a.expires.map(|t| t.saturating_sub(now)) {
        None => String::new(),
        Some(0) => "  expired".into(),
        Some(s) if s < 7200 => format!("  {} min left", s.div_ceil(60)),
        Some(s) if s < 172_800 => format!("  {} h left", s / 3600),
        Some(s) => format!("  {} days left", s / 86_400),
    };
    let kind = if a.kind == "code" { "unused code" } else { a.kind };
    format!("{:<20} {:<5} {kind:<11} {id}{left}", a.name, role(a))
}

pub(super) fn clients(cli: &super::Cli, daemon_config: Option<&Path>) -> Result<u8> {
    let cfg = host_config(daemon_config, "clients")?;
    let all = ych_server::pair::list(&cfg)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    super::print_json_or(cli, &as_json(&all), || {
        if all.is_empty() {
            return "no client; `ych pair` makes a code for one".into();
        }
        all.iter().map(|a| describe(a, now)).collect::<Vec<_>>().join("\n")
    });
    Ok(0)
}

pub(super) fn revoke(cli: &super::Cli, daemon_config: Option<&Path>, who: &str) -> Result<u8> {
    let cfg = host_config(daemon_config, "revoke")?;
    let gone = ych_server::pair::revoke(&cfg, who)?;
    ensure!(!gone.is_empty(), "no client {who:?}; `ych clients` lists them");
    super::print_json_or(cli, &as_json(&gone), || {
        gone.iter().map(|a| format!("revoked {} ({})", a.name, a.kind)).collect::<Vec<_>>().join("\n")
    });
    if !cli.json {
        eprintln!("Refused from the next request on. Jobs that run already go on; `ych panic` stops all of them.");
    }
    Ok(0)
}

#[cfg(target_os = "linux")]
const SERVICE: &str = "/etc/systemd/system/ychd.service";
#[cfg(target_os = "macos")]
use super::pairing::macos::PLIST as SERVICE;

/// Undo `ych up` or `ych enroll` on this host.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn uninstall(cli: &super::Cli, purge: bool) -> Result<u8> {
    ensure!(
        ych_platform::shim::sudo::effective_uid() != 0 || std::env::var_os("SUDO_USER").is_none(),
        "run ych uninstall without sudo, as the account of the daemon; it calls sudo itself"
    );
    let dir = super::home_dir().context("HOME is not set")?.join(".config/ych");
    let (binary, config) = (dir.join("ych"), dir.join("daemon.toml"));

    // Everything that may refuse comes first.
    let unit = match std::fs::read_to_string(SERVICE) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("read {SERVICE}")),
    };
    #[cfg(target_os = "linux")]
    let ours = |text: &str| {
        let start = format!("ExecStart={} daemon {}", binary.display(), config.display());
        text.lines().any(|l| l.trim() == start)
    };
    #[cfg(target_os = "macos")]
    let ours = |text: &str| super::pairing::macos::runs_daemon_of(text, &dir);
    ensure!(
        unit.as_deref().is_none_or(ours),
        "{SERVICE} does not run {} with {}; nothing was changed",
        binary.display(),
        config.display()
    );
    let state = dir.join("state");
    if purge && config.exists() {
        let cfg = DaemonConfig::load(&config).with_context(|| format!("load {}", config.display()))?;
        ensure!(
            cfg.state_dir == state,
            "the daemon keeps its data in {}, not in {}; nothing was changed. Leave out --purge and delete it yourself",
            cfg.state_dir.display(),
            state.display()
        );
    }

    if unit.is_some() {
        if !cli.json {
            eprintln!("Removing the service; sudo may ask for your password.");
        }
        #[cfg(target_os = "linux")]
        {
            sudo(&["systemctl", "disable", "--now", "ychd.service"])?;
            sudo(&["rm", "-f", SERVICE])?;
            sudo(&["systemctl", "daemon-reload"])?;
            drop_selinux_rule(&binary);
        }
        #[cfg(target_os = "macos")]
        super::pairing::macos::remove_service(&binary)?;
    }
    let mut files = vec![binary];
    if purge {
        if state.is_dir() {
            let left = ych_server::lockdown::panic(&state)?;
            ensure!(left.is_empty(), "some jobs could not be stopped; keys and history were kept, run it again");
            std::fs::remove_dir_all(&state).with_context(|| format!("delete {}", state.display()))?;
        }
        let names = ["host.key.pem", "host.cert.pem", "authorized_clients", "tokens", "daemon.toml.before-enroll"];
        files.extend(names.map(|n| dir.join(n)));
        files.extend([dir.join(".enroll.lock"), dir.join(".up-unfinished"), config]);
    }
    for file in files {
        remove(&file)?;
    }
    if purge {
        // Stays if it holds anything else, such as `client/`.
        let _ = std::fs::remove_dir(&dir);
    }
    super::print_json_or(cli, &serde_json::json!({ "service": unit.is_some(), "purged": purge }), || {
        let service = if unit.is_some() { "service removed" } else { "no service was installed" };
        if purge {
            format!("{service}; keys, clients and history deleted")
        } else {
            format!(
                "{service}; keys, clients and history stay in {}: `ych up` uses them again, \
                 `ych uninstall --purge` deletes them",
                dir.display()
            )
        }
    });
    Ok(0)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove(file: &Path) -> Result<()> {
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("delete {}", file.display()))
        }
        _ => Ok(()),
    }
}

#[cfg(target_os = "linux")]
fn sudo(args: &[&str]) -> Result<()> {
    let status = std::process::Command::new("sudo").args(args).status().context("run sudo")?;
    ensure!(status.success(), "sudo {} failed ({status})", args.join(" "));
    Ok(())
}

/// The label rule that enroll.sh added for the binary. Harmless if it stays.
#[cfg(target_os = "linux")]
fn drop_selinux_rule(binary: &Path) {
    let quiet = |cmd: &str, args: &[&str]| {
        let null = std::process::Stdio::null;
        let status = std::process::Command::new(cmd).args(args).stdout(null()).stderr(null()).status();
        status.is_ok_and(|s| s.success())
    };
    if quiet("selinuxenabled", &[])
        && let Ok(real) = std::fs::canonicalize(binary)
    {
        // enroll.sh accepts only home directories in which `.` is the one
        // character with a meaning in the pattern.
        let _ = quiet("sudo", &["semanage", "fcontext", "-d", &real.display().to_string().replace('.', "\\.")]);
    }
}
