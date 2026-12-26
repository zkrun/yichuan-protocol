//! Relay server configuration and constant-time room/role token matching.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Which side of a paired relay tunnel is connecting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayRole {
    Host,
    Client,
}

impl RelayRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Client => "client",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("host") {
            Some(Self::Host)
        } else if value.eq_ignore_ascii_case("client") {
            Some(Self::Client)
        } else {
            None
        }
    }
}

/// One pairing room: a distinct host token and client token.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomConfig {
    pub name: String,
    #[serde(default)]
    pub host_token: Option<String>,
    #[serde(default)]
    pub host_token_sha256: Option<String>,
    #[serde(default)]
    pub client_token: Option<String>,
    #[serde(default)]
    pub client_token_sha256: Option<String>,
}

impl fmt::Debug for RoomConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomConfig").field("name", &self.name).finish_non_exhaustive()
    }
}

/// Configuration for `ych relay`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayServerConfig {
    /// Address to bind (e.g. `127.0.0.1:7024` behind Caddy/Cloudflare, or `0.0.0.0:7024`).
    pub listen: SocketAddr,
    /// Optional TLS certificate PEM (when not terminating TLS at a reverse proxy).
    #[serde(default)]
    pub cert: Option<PathBuf>,
    /// Optional TLS private key PEM (must be set together with `cert`).
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Rooms permitted to pair through this relay.
    pub rooms: Vec<RoomConfig>,
    /// Maximum concurrent WebSocket connections across the whole relay.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Maximum waiting host connections per room.
    #[serde(default = "default_max_waiting_hosts")]
    pub max_waiting_hosts_per_room: usize,
    /// Maximum waiting client connections per room.
    #[serde(default = "default_max_waiting_clients")]
    pub max_waiting_clients_per_room: usize,
    /// WebSocket keepalive ping interval in seconds (design §2.7: 20 s).
    #[serde(default = "default_ping_interval_s")]
    pub ping_interval_s: u64,
    /// Maximum time a waiting host connection stays idle before closing.
    #[serde(default = "default_host_wait_timeout_s")]
    pub host_wait_timeout_s: u64,
    /// Maximum time a client waits for a host before the relay closes the socket.
    #[serde(default = "default_client_wait_timeout_s")]
    pub client_wait_timeout_s: u64,
    /// Idle timeout for an active paired tunnel with no traffic or pong.
    #[serde(default = "default_idle_timeout_s")]
    pub idle_timeout_s: u64,
}

impl fmt::Debug for RelayServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayServerConfig")
            .field("listen", &self.listen)
            .field("tls", &self.cert.is_some())
            .field("rooms", &self.rooms.len())
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

fn default_max_connections() -> usize {
    256
}
fn default_max_waiting_hosts() -> usize {
    16
}
fn default_max_waiting_clients() -> usize {
    32
}
fn default_ping_interval_s() -> u64 {
    20
}
fn default_host_wait_timeout_s() -> u64 {
    300
}
fn default_client_wait_timeout_s() -> u64 {
    30
}
fn default_idle_timeout_s() -> u64 {
    120
}

impl RelayServerConfig {
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let mut cfg = Self::parse(&text).with_context(|| format!("parse {}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        for p in cfg.cert.iter_mut().chain(cfg.key.iter_mut()) {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.cert.is_some() == self.key.is_some(), "cert and key must either both be set or both be omitted");
        ensure!(self.max_connections > 0, "max_connections must be > 0");
        ensure!(self.max_waiting_hosts_per_room > 0, "max_waiting_hosts_per_room must be > 0");
        ensure!(self.max_waiting_clients_per_room > 0, "max_waiting_clients_per_room must be > 0");
        ensure!(self.ping_interval_s > 0, "ping_interval_s must be > 0");
        ensure!(self.host_wait_timeout_s > 0, "host_wait_timeout_s must be > 0");
        ensure!(self.client_wait_timeout_s > 0, "client_wait_timeout_s must be > 0");
        ensure!(self.idle_timeout_s > 0, "idle_timeout_s must be > 0");
        let _ = AuthTable::from_rooms(&self.rooms)?;
        Ok(())
    }

    pub fn ping_interval(&self) -> Duration {
        Duration::from_secs(self.ping_interval_s)
    }

    pub fn host_wait_timeout(&self) -> Duration {
        Duration::from_secs(self.host_wait_timeout_s)
    }

    pub fn client_wait_timeout(&self) -> Duration {
        Duration::from_secs(self.client_wait_timeout_s)
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_s)
    }
}

/// Pre-hashed token entry used for constant-time authentication.
#[derive(Clone)]
pub(crate) struct AuthEntry {
    pub room: String,
    pub role: RelayRole,
    digest: [u8; 32],
}

#[derive(Clone)]
pub(crate) struct AuthTable {
    entries: Vec<AuthEntry>,
}

impl AuthTable {
    pub(crate) fn from_rooms(rooms: &[RoomConfig]) -> Result<Self> {
        ensure!(!rooms.is_empty(), "at least one room must be configured");
        let mut names = HashSet::new();
        let mut seen_digests: HashMap<[u8; 32], (&str, RelayRole)> = HashMap::new();
        let mut entries = Vec::with_capacity(rooms.len() * 2);

        for room in rooms {
            let name = room.name.trim();
            ensure!(!name.is_empty(), "room name must not be empty");
            ensure!(
                name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
                "room name {name:?} contains invalid characters"
            );
            ensure!(names.insert(name.to_owned()), "duplicate room name {name:?}");

            let host_digest =
                resolve_token_digest(name, "host", room.host_token.as_deref(), room.host_token_sha256.as_deref())?;
            let client_digest = resolve_token_digest(
                name,
                "client",
                room.client_token.as_deref(),
                room.client_token_sha256.as_deref(),
            )?;
            ensure!(host_digest != client_digest, "room {name:?}: host and client tokens must be distinct");

            if let Some((other, _)) = seen_digests.insert(host_digest, (name, RelayRole::Host)) {
                bail!("room {name:?}: host token collides with room {other:?}");
            }
            if let Some((other, _)) = seen_digests.insert(client_digest, (name, RelayRole::Client)) {
                bail!("room {name:?}: client token collides with room {other:?}");
            }

            entries.push(AuthEntry { room: name.to_owned(), role: RelayRole::Host, digest: host_digest });
            entries.push(AuthEntry { room: name.to_owned(), role: RelayRole::Client, digest: client_digest });
        }
        Ok(Self { entries })
    }

    /// Authenticate a presented bearer token in constant time across all entries.
    pub(crate) fn authenticate(&self, presented: &str) -> Option<(String, RelayRole)> {
        if presented.is_empty() {
            return None;
        }
        let got: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        let mut matched: Option<(String, RelayRole)> = None;
        for entry in &self.entries {
            if ct_eq_32(&got, &entry.digest) && matched.is_none() {
                matched = Some((entry.room.clone(), entry.role));
            }
        }
        matched
    }
}

fn resolve_token_digest(room: &str, label: &str, plain: Option<&str>, hash: Option<&str>) -> Result<[u8; 32]> {
    match (plain, hash) {
        (Some(_), Some(_)) => bail!("room {room:?}: specify either {label}_token or {label}_token_sha256, not both"),
        (None, None) => bail!("room {room:?}: missing {label}_token or {label}_token_sha256"),
        (Some(raw), None) => {
            let trimmed = raw.trim();
            ensure!(!trimmed.is_empty(), "room {room:?}: {label}_token must not be empty");
            ensure!(
                !trimmed.bytes().any(|b| b.is_ascii_whitespace()),
                "room {room:?}: {label}_token must not contain whitespace"
            );
            Ok(Sha256::digest(trimmed.as_bytes()).into())
        }
        (None, Some(raw)) => {
            let hex = raw.trim().strip_prefix("sha256:").unwrap_or_else(|| raw.trim());
            decode_hex_32(hex)
                .ok_or_else(|| anyhow!("room {room:?}: invalid {label}_token_sha256 (expected 64 hex chars)"))
        }
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_config_and_authenticates() -> Result<()> {
        let host_tok = ych_auth::bearer::generate()?;
        let client_tok = ych_auth::bearer::generate()?;
        let client_hash = ych_auth::bearer::hash(&client_tok);
        let toml = format!(
            "listen = '127.0.0.1:7024'\n[[rooms]]\nname = 'main'\nhost_token = '{host_tok}'\nclient_token_sha256 = 'sha256:{client_hash}'\n"
        );
        let cfg = RelayServerConfig::parse(&toml)?;
        assert_eq!(cfg.ping_interval_s, 20);
        let table = AuthTable::from_rooms(&cfg.rooms)?;
        assert_eq!(table.authenticate(&host_tok), Some(("main".to_owned(), RelayRole::Host)));
        assert_eq!(table.authenticate(&client_tok), Some(("main".to_owned(), RelayRole::Client)));
        assert_eq!(table.authenticate("wrong"), None);
        Ok(())
    }

    #[test]
    fn rejects_invalid_configs() {
        let bad_same = "listen = '127.0.0.1:7024'\n[[rooms]]\nname = 'a'\nhost_token = 'tok'\nclient_token = 'tok'\n";
        assert!(RelayServerConfig::parse(bad_same).is_err());

        let bad_tls =
            "listen = '127.0.0.1:7024'\ncert = 'c.pem'\n[[rooms]]\nname = 'a'\nhost_token = 'h'\nclient_token = 'c'\n";
        assert!(RelayServerConfig::parse(bad_tls).is_err());

        let bad_dup = "listen = '127.0.0.1:7024'\n[[rooms]]\nname = 'a'\nhost_token = 'h1'\nclient_token = 'c1'\n[[rooms]]\nname = 'a'\nhost_token = 'h2'\nclient_token = 'c2'\n";
        assert!(RelayServerConfig::parse(bad_dup).is_err());

        let bad_tok = "listen = '127.0.0.1:7024'\n[[rooms]]\nname = 'a'\nhost_token = 'shared'\nclient_token = 'c1'\n[[rooms]]\nname = 'b'\nhost_token = 'h2'\nclient_token = 'shared'\n";
        assert!(RelayServerConfig::parse(bad_tok).is_err());
    }
}
