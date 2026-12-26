//! Foolproof relay setup: ych relay init, ych relay add-room, and
//! writing [[relay]] into daemon.toml.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail, ensure};
use ych_relay::{RelayInvite, RelayServerConfig};

pub(super) fn default_relay_config() -> Result<PathBuf> {
    let home = super::home_dir().ok_or_else(|| anyhow!("pass --config PATH"))?;
    Ok(home.join(".config/ych/relay.toml"))
}

fn toml_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn room_block(name: &str, host: &str, client: &str) -> String {
    format!(
        "\n[[rooms]]\nname = {}\nhost_token = {}\nclient_token = {}\n",
        toml_string(name),
        toml_string(host),
        toml_string(client)
    )
}

fn valid_room(room: &str) -> bool {
    !room.is_empty()
        && room.len() <= 64
        && room.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn write_private_config(path: &Path, contents: &str, exclusive: bool) -> Result<()> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        super::create_config_dir(dir)?;
    }
    if exclusive {
        return super::create_new_private(path, contents)
            .with_context(|| format!("{} already exists; pass --force to replace it", path.display()));
    }
    let tmp = path.with_file_name(format!(".relay-{}.toml", std::process::id()));
    if tmp.try_exists()? {
        std::fs::remove_file(&tmp).with_context(|| format!("remove {}", tmp.display()))?;
    }
    super::create_new_private(&tmp, contents)?;
    let renamed = std::fs::rename(&tmp, path);
    if renamed.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    renamed.with_context(|| format!("write {}", path.display()))
}

pub(super) struct InitOpts {
    pub url: String,
    pub config: Option<PathBuf>,
    pub listen: Option<std::net::SocketAddr>,
    pub room: Option<String>,
    pub allow_insecure_ws: bool,
    pub force: bool,
}

pub(super) fn init(opts: &InitOpts) -> Result<String> {
    ych_relay::validate_relay_url_with(&opts.url, opts.allow_insecure_ws)
        .map_err(|_| anyhow!("--url must be wss:// (plain ws:// only on loopback or with --allow-insecure-ws)"))?;
    let room = opts.room.clone().unwrap_or_else(|| "default".to_owned());
    ensure!(valid_room(&room), "invalid room name");
    let path = match &opts.config {
        Some(p) => p.clone(),
        None => default_relay_config()?,
    };
    if path.try_exists()? && !opts.force {
        bail!("{} already exists; pass --force to replace it", path.display());
    }
    let listen = opts.listen.unwrap_or_else(|| std::net::SocketAddr::from(([127, 0, 0, 1], 7024)));
    let host_token = ych_auth::bearer::generate()?;
    let client_token = ych_auth::bearer::generate()?;
    let body =
        format!("listen = {}\n{}", toml_string(&listen.to_string()), room_block(&room, &host_token, &client_token));
    RelayServerConfig::parse(&body).context("generated relay config is invalid")?;
    write_private_config(&path, &body, !opts.force)?;
    let invite = RelayInvite {
        url: opts.url.trim_end_matches('/').to_owned(),
        room,
        host_token,
        client_token,
        allow_insecure_ws: opts.allow_insecure_ws,
    };
    Ok(setup_text(&path, &invite))
}

pub(super) struct AddRoomOpts {
    pub config: Option<PathBuf>,
    pub url: String,
    pub room: Option<String>,
    pub allow_insecure_ws: bool,
}

pub(super) fn add_room(opts: &AddRoomOpts) -> Result<String> {
    ych_relay::validate_relay_url_with(&opts.url, opts.allow_insecure_ws)
        .map_err(|_| anyhow!("--url must be wss:// (plain ws:// only on loopback or with --allow-insecure-ws)"))?;
    let path = match &opts.config {
        Some(p) => p.clone(),
        None => default_relay_config()?,
    };
    let mut text = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let cfg = RelayServerConfig::load(&path)?;
    let room = match &opts.room {
        Some(room) => room.clone(),
        None => {
            let mut n = cfg.rooms.len() + 1;
            loop {
                let candidate = format!("room-{n}");
                if !cfg.rooms.iter().any(|r| r.name == candidate) {
                    break candidate;
                }
                n += 1;
            }
        }
    };
    ensure!(valid_room(&room), "invalid room name");
    ensure!(!cfg.rooms.iter().any(|r| r.name == room), "room {room:?} already exists");
    let host_token = ych_auth::bearer::generate()?;
    let client_token = ych_auth::bearer::generate()?;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&room_block(&room, &host_token, &client_token));
    RelayServerConfig::parse(&text).context("updated relay config is invalid")?;
    write_private_config(&path, &text, false)?;
    let invite = RelayInvite {
        url: opts.url.trim_end_matches('/').to_owned(),
        room,
        host_token,
        client_token,
        allow_insecure_ws: opts.allow_insecure_ws,
    };
    Ok(format!(
        "Added room {} to {}.\nOn that host, run:\n  ych up --relay {}\n",
        invite.room,
        path.display(),
        invite.encode()
    ))
}

fn setup_text(path: &Path, invite: &RelayInvite) -> String {
    format!(
        "Wrote {}.\n\nStart the relay:\n  ych relay {}\n\nOn the host, run:\n  ych up --relay {}\n",
        path.display(),
        path.display(),
        invite.encode()
    )
}

/// Insert or replace the [[relay]] block for this invite. Other settings stay.
pub(super) fn apply_invite(daemon_toml: &Path, invite: &RelayInvite) -> Result<()> {
    let text = std::fs::read_to_string(daemon_toml).with_context(|| format!("read {}", daemon_toml.display()))?;
    // A relay-only daemon.toml has no [[listen]] until this block is added,
    // so validate the updated text rather than the old file.
    let updated = replace_relay_block(&text, invite);
    let parsed = ych_server::DaemonConfig::parse(&updated).context("updated daemon.toml is invalid")?;
    ensure!(
        parsed.relay.iter().any(|r| r.url == invite.url && r.room.as_deref() == Some(invite.room.as_str())),
        "could not write the relay block"
    );
    ych_server::pair::write_atomic_private(daemon_toml, &updated)?;
    Ok(())
}

fn replace_relay_block(text: &str, invite: &RelayInvite) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "[[relay]]" {
            let start = i;
            i += 1;
            while i < lines.len() && !lines[i].trim_start().starts_with('[') {
                i += 1;
            }
            let block = lines[start..i].join("\n");
            if !block_matches(&block, &invite.url, &invite.room) {
                out.push_str(&block);
                out.push('\n');
            }
            continue;
        }
        out.push_str(lines[i]);
        out.push('\n');
        i += 1;
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&relay_block(invite));
    out
}

fn block_matches(block: &str, url: &str, room: &str) -> bool {
    let mut got_url = None;
    let mut got_room = None;
    for line in block.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("url") {
            got_url = v.split_once('=').map(|(_, r)| unquote(r.trim()));
        }
        if let Some(v) = line.strip_prefix("room") {
            got_room = v.split_once('=').map(|(_, r)| unquote(r.trim()));
        }
    }
    got_url.as_deref() == Some(url) && got_room.as_deref().unwrap_or("default") == room
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        value[1..value.len() - 1].replace("\\\"", "\"").replace("\\\\", "\\")
    } else if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
        value[1..value.len() - 1].to_owned()
    } else {
        value.to_owned()
    }
}

fn relay_block(invite: &RelayInvite) -> String {
    let mut block = format!(
        "\n[[relay]]\nurl = {}\ntoken = {}\nclient_token = {}\nroom = {}\n",
        toml_string(&invite.url),
        toml_string(&invite.host_token),
        toml_string(&invite.client_token),
        toml_string(&invite.room)
    );
    if invite.allow_insecure_ws {
        block.push_str("allow_insecure_ws = true\n");
    }
    block
}

/// Create a relay-only daemon config when none exists. Does not create state_dir.
pub(super) fn ensure_daemon_config(path: &Path, name: &str) -> Result<()> {
    if path.try_exists()? {
        return Ok(());
    }
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    super::create_config_dir(dir)?;
    let id = ych_auth::Identity::generate()?;
    let cert = dir.join("host.cert.pem");
    let key = dir.join("host.key.pem");
    if !cert.try_exists()? {
        super::create_new_private(&cert, &id.cert_pem)?;
    }
    if !key.try_exists()? {
        super::create_new_private(&key, &id.key_pem)?;
    }
    let authorized = dir.join("authorized_clients");
    if !authorized.try_exists()? {
        super::create_new_private(&authorized, "")?;
    }
    let body = format!(
        "name = {}\nstate_dir = \"state\"\ncert = \"host.cert.pem\"\nkey = \"host.key.pem\"\nauthorized_clients = \"authorized_clients\"\n",
        toml_string(name)
    );
    super::create_new_private(path, &body)?;
    Ok(())
}

pub(super) fn stored_invite(cfg: &ych_server::DaemonConfig) -> Result<RelayInvite> {
    let relay =
        cfg.relay.first().context("this host has no relay; pass --relay with the invite from ych relay init")?;
    let client_token = relay.client_token.clone().context(
        "this relay has no client_token; run ych pair --relay INVITE once with the invite from ych relay init",
    )?;
    Ok(RelayInvite {
        url: relay.url.clone(),
        room: relay.room.clone().unwrap_or_else(|| "default".to_owned()),
        host_token: relay.resolve_token()?,
        client_token,
        allow_insecure_ws: relay.allow_insecure_ws,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_apply_is_idempotent_and_keeps_other_settings() -> Result<()> {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("ych-relay-setup-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("daemon.toml");
        std::fs::write(
            &path,
            "name = \"mini\"\nstate_dir = \"state\"\ncert = \"c.pem\"\nkey = \"k.pem\"\nauthorized_clients = \"ac\"\n\n[[listen]]\naddr = \"127.0.0.1:7022\"\n",
        )?;
        let invite = RelayInvite {
            url: "wss://relay.example.com/v1/relay".into(),
            room: "home".into(),
            host_token: "host-secret".into(),
            client_token: "client-secret".into(),
            allow_insecure_ws: false,
        };
        apply_invite(&path, &invite)?;
        apply_invite(&path, &invite)?;
        let text = std::fs::read_to_string(&path)?;
        assert_eq!(text.matches("[[relay]]").count(), 1, "{text}");
        assert!(text.contains("[[listen]]"), "{text}");
        let cfg = ych_server::DaemonConfig::load(&path)?;
        assert_eq!(cfg.relay.len(), 1);
        assert_eq!(cfg.relay[0].client_token.as_deref(), Some("client-secret"));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
