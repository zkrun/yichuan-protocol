//! Daemon configuration (`daemon.toml`).

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

/// Default retention age for finished jobs in days (`0` disables age pruning).
pub const DEFAULT_JOB_RETAIN_DAYS: u32 = 30;
/// Default maximum number of finished jobs to keep (`0` disables count pruning).
pub const DEFAULT_JOB_RETAIN_MAX: usize = 500;

/// Retention policy for finished jobs and their `exec` idempotency bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobRetention {
    /// Remove finished jobs older than this many days (`0` disables age pruning).
    pub max_age_days: u32,
    /// Keep at most this many newest finished jobs (`0` disables count pruning).
    pub max_finished: usize,
}

impl Default for JobRetention {
    fn default() -> Self {
        Self { max_age_days: DEFAULT_JOB_RETAIN_DAYS, max_finished: DEFAULT_JOB_RETAIN_MAX }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    /// Host name returned by `whoami`.
    pub name: String,
    /// Where sessions, jobs and the journal live.
    pub state_dir: PathBuf,
    /// Host identity (PEM).
    pub cert: PathBuf,
    pub key: PathBuf,
    /// `SHA256:... name=... role=...` per line.
    pub authorized_clients: PathBuf,
    #[serde(default)]
    pub listen: Vec<Listen>,
    /// Optional outbound WSS pairing relays (P6, design §2.7).
    #[serde(default)]
    pub relay: Vec<RelayConfig>,
    /// Executable used for `shim` (defaults to the running binary).
    #[serde(default)]
    pub shim_exe: Option<PathBuf>,
    /// Account the daemon runs as; used by the installer for systemd `User=`.
    #[serde(default)]
    pub run_as: Option<String>,
    /// Bearer token hashes (spec §6.6). Default: `tokens` next to daemon.toml.
    #[serde(default)]
    pub tokens: Option<PathBuf>,
    /// Days to retain finished jobs on disk (default 30; 0 disables age pruning).
    #[serde(default)]
    pub job_retain_days: Option<u32>,
    /// Maximum finished jobs to retain on disk (default 500; 0 disables count pruning).
    #[serde(default)]
    pub job_retain_max: Option<usize>,
}

/// Outbound relay target for key-mode end-to-end mTLS over a WSS pairing relay.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    pub url: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    #[serde(default)]
    pub room: Option<String>,
    /// Number of waiting host connections kept ready on this relay (1..=16, default 2).
    #[serde(default = "default_relay_standby")]
    pub standby: usize,
    /// Client role token, kept so `ych pair` can put it in a relay pairing code.
    /// Optional: hand-written configs without it stay valid.
    #[serde(default)]
    pub client_token: Option<String>,
}

impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayConfig")
            .field("url", &self.url)
            .field("room", &self.room)
            .field("standby", &self.standby)
            .finish_non_exhaustive()
    }
}

fn default_relay_standby() -> usize {
    2
}

impl RelayConfig {
    /// Load the host role token from `token` or `token_file`.
    pub fn resolve_token(&self) -> Result<String> {
        let raw = match (&self.token, &self.token_file) {
            (Some(t), None) => t.clone(),
            (None, Some(path)) => {
                std::fs::read_to_string(path).with_context(|| format!("read relay token {}", path.display()))?
            }
            _ => anyhow::bail!("relay {}: specify either token or token_file", self.url),
        };
        let trimmed = raw.trim();
        anyhow::ensure!(!trimmed.is_empty(), "relay {}: token must not be empty", self.url);
        anyhow::ensure!(
            !trimmed.bytes().any(|b| b.is_ascii_whitespace()),
            "relay {}: token must not contain whitespace",
            self.url
        );
        Ok(trimmed.to_owned())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    pub addr: SocketAddr,
    #[serde(default)]
    pub auth: AuthMode,
    /// Default true. `false` is only valid for `auth = "bearer"` on a loopback
    /// address (spec §5.2, §6.6); the daemon refuses to start otherwise.
    #[serde(default)]
    pub tls: Option<bool>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    #[default]
    Key,
    /// `Authorization: Bearer` checked against `tokens` (spec §6.6, P2-01).
    Bearer,
}

impl Listen {
    /// Whether TLS is enabled on this listener (defaults to true).
    pub fn use_tls(&self) -> bool {
        self.tls.unwrap_or(true)
    }
}

impl DaemonConfig {
    /// Parse and validate `daemon.toml` text; paths stay as written.
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: DaemonConfig = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let mut cfg = Self::parse(&text).with_context(|| format!("parse {}", path.display()))?;
        // Relative paths are relative to the config file.
        let base = path.parent().unwrap_or(Path::new("."));
        if cfg.tokens.is_none() {
            cfg.tokens = Some(PathBuf::from("tokens"));
        }
        for p in [&mut cfg.state_dir, &mut cfg.cert, &mut cfg.key, &mut cfg.authorized_clients]
            .into_iter()
            .chain(cfg.shim_exe.iter_mut())
            .chain(cfg.tokens.iter_mut())
            .chain(cfg.relay.iter_mut().filter_map(|r| r.token_file.as_mut()))
        {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        Ok(cfg)
    }

    /// Validate listener and relay constraints (spec §5.2, §6.6, P6).
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.listen.is_empty() || !self.relay.is_empty(),
            "at least one listener or relay is required"
        );
        for listen in &self.listen {
            if !listen.use_tls() {
                anyhow::ensure!(
                    listen.auth == AuthMode::Bearer,
                    "listen {}: tls = false is only allowed for bearer listeners",
                    listen.addr
                );
                anyhow::ensure!(
                    listen.addr.ip().is_loopback(),
                    "listen {}: plain HTTP (tls = false) is only allowed on a loopback address",
                    listen.addr
                );
            }
        }
        for relay in &self.relay {
            ych_relay::validate_relay_url(&relay.url)?;
            anyhow::ensure!(
                relay.token.is_some() != relay.token_file.is_some(),
                "relay {}: specify either token or token_file",
                relay.url
            );
            if let Some(tok) = &relay.token {
                let trimmed = tok.trim();
                anyhow::ensure!(!trimmed.is_empty(), "relay {}: token must not be empty", relay.url);
                anyhow::ensure!(
                    !trimmed.bytes().any(|b| b.is_ascii_whitespace()),
                    "relay {}: token must not contain whitespace",
                    relay.url
                );
            }
            anyhow::ensure!((1..=16).contains(&relay.standby), "relay {}: standby must be between 1 and 16", relay.url);
        }
        Ok(())
    }

    /// Path to the bearer `tokens` file (defaults to `tokens` next to `daemon.toml`).
    pub fn tokens_path(&self) -> PathBuf {
        self.tokens.clone().unwrap_or_else(|| PathBuf::from("tokens"))
    }

    /// Effective retention policy for finished jobs.
    pub fn job_retention(&self) -> JobRetention {
        JobRetention {
            max_age_days: self.job_retain_days.unwrap_or(DEFAULT_JOB_RETAIN_DAYS),
            max_finished: self.job_retain_max.unwrap_or(DEFAULT_JOB_RETAIN_MAX),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_toml(body: &str) -> Result<DaemonConfig> {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ych-cfg-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("daemon.toml");
        std::fs::write(&path, body)?;
        let res = DaemonConfig::load(&path);
        let _ = std::fs::remove_dir_all(&dir);
        res
    }

    fn base_toml(extra: &str) -> String {
        format!(
            "name = 't'\nstate_dir = 'state'\ncert = 'c.pem'\nkey = 'k.pem'\n             authorized_clients = 'ac'\n{extra}"
        )
    }

    #[test]
    fn plain_http_only_for_loopback_bearer() -> Result<()> {
        let ok_v4 = load_toml(&base_toml("[[listen]]\naddr = '127.0.0.1:7023'\nauth = 'bearer'\ntls = false\n"))?;
        assert!(!ok_v4.listen[0].use_tls());
        assert!(ok_v4.tokens_path().ends_with("tokens"));

        assert!(load_toml(&base_toml("[[listen]]\naddr = '[::1]:7023'\nauth = 'bearer'\ntls = false\n")).is_ok());
        assert!(load_toml(&base_toml("[[listen]]\naddr = '0.0.0.0:7023'\nauth = 'bearer'\n")).is_ok());

        for bad in [
            "[[listen]]\naddr = '0.0.0.0:7023'\nauth = 'bearer'\ntls = false\n",
            "[[listen]]\naddr = '[::]:7023'\nauth = 'bearer'\ntls = false\n",
            "[[listen]]\naddr = '192.0.2.1:7023'\nauth = 'bearer'\ntls = false\n",
            "[[listen]]\naddr = '127.0.0.1:7022'\nauth = 'key'\ntls = false\n",
            "[[listen]]\naddr = '[::1]:7022'\ntls = false\n",
        ] {
            assert!(load_toml(&base_toml(bad)).is_err(), "expected failure for:\n{bad}");
        }
        Ok(())
    }

    #[test]
    fn relay_only_and_validation() -> Result<()> {
        let ok = load_toml(&base_toml(
            "[[relay]]\nurl = 'wss://relay.example.com/v1/relay'\ntoken = 'host-tok'\nroom = 'home'\n",
        ))?;
        assert!(ok.listen.is_empty());
        assert_eq!(ok.relay.len(), 1);
        assert_eq!(ok.relay[0].standby, 2);

        let ok_loopback_ws =
            load_toml(&base_toml("[[relay]]\nurl = 'ws://127.0.0.1:7024/v1/relay'\ntoken_file = 'relay.tok'\n"))?;
        assert!(ok_loopback_ws.relay[0].token_file.as_ref().is_some_and(|p| p.ends_with("relay.tok")));

        for bad in [
            "",
            "[[relay]]\nurl = 'ws://relay.example.com/v1/relay'\ntoken = 'host-tok'\n",
            "[[relay]]\nurl = 'wss://relay.example.com/v1/relay'\n",
            "[[relay]]\nurl = 'wss://relay.example.com/v1/relay'\ntoken = 'a'\ntoken_file = 'b'\n",
            "[[relay]]\nurl = 'wss://relay.example.com/v1/relay'\ntoken = 'a'\nstandby = 0\n",
            "[[relay]]\nurl = 'wss://relay.example.com/v1/relay'\ntoken = 'a'\nstandby = 17\n",
        ] {
            assert!(load_toml(&base_toml(bad)).is_err(), "expected failure for:\n{bad}");
        }
        Ok(())
    }

    #[test]
    fn job_retention_defaults_and_overrides() -> Result<()> {
        let listen = "[[listen]]\naddr = \"127.0.0.1:7023\"\nauth = \"bearer\"\ntls = false\n";
        let default_cfg = load_toml(&base_toml(listen))?;
        assert_eq!(default_cfg.job_retention(), JobRetention::default());

        let custom = load_toml(&format!("job_retain_days = 7\njob_retain_max = 100\n{}", base_toml(listen)))?;
        assert_eq!(custom.job_retention(), JobRetention { max_age_days: 7, max_finished: 100 });

        let disabled = load_toml(&format!("job_retain_days = 0\njob_retain_max = 0\n{}", base_toml(listen)))?;
        assert_eq!(disabled.job_retention(), JobRetention { max_age_days: 0, max_finished: 0 });
        Ok(())
    }
}
