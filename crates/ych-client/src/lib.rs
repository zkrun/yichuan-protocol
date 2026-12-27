//! Client library: config, connection, budgeted calls.
//!
//! The client is stateless (spec §1.4): everything it needs to resume is a
//! job id or cursor held by the server. Each invocation has a wall-clock
//! budget (default 90 s) because sandbox calls are killed at ~120 s.

pub mod pending;
mod relay;
pub mod transfer;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, ensure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use ych_proto::{Effects, ErrorBody, ErrorCode, ExecArgs, HelloResult, JobResult, JobWaitArgs, View};

/// Default per-invocation budget.
pub const DEFAULT_BUDGET: Duration = Duration::from_secs(90);
/// Longest single long-poll (proxies such as Cloudflare cut at 100 s).
pub const MAX_POLL: Duration = Duration::from_secs(50);
/// Time reserved at the end of the budget for rendering and exit.
const RESERVE: Duration = Duration::from_secs(5);
/// The client caches `hello` for one day (design §2.6).
pub const HELLO_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const HELLO_CACHE_TTL_MS: u64 = 24 * 60 * 60 * 1000;
static STATE_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Keep cached responses and pending records in `dir` instead of `./.ych`.
/// Called at most once, before the first request.
pub fn set_state_dir(dir: PathBuf) {
    let _ = STATE_DIR.set(dir);
}

fn state_dir() -> &'static Path {
    STATE_DIR.get().map_or(Path::new(".ych"), PathBuf::as_path)
}

/// Directory holding cached responses.
fn cache_dir() -> PathBuf {
    state_dir().join("cache")
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    #[serde(default)]
    pub budget_s: Option<u64>,
    /// Shell command run once when the proxy/host is unreachable (e.g. restart tailscaled).
    #[serde(default)]
    pub preconnect: Option<String>,
    #[serde(default)]
    pub cert: PathBuf,
    #[serde(default)]
    pub key: PathBuf,
    pub hosts: BTreeMap<String, HostEntry>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEntry {
    /// Direct host URL (`https://...` or loopback `http://...`). Optional when `relay` is set.
    #[serde(default)]
    pub url: String,
    /// Pinned server certificate fingerprint (key mode). Empty/absent selects bearer mode.
    #[serde(default)]
    pub fp: String,
    /// Expected server `host_id` sent as `Ych-Expected-Host` (ADR-0010, spec §5.9).
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub proxy: Option<String>,
    /// Environment variable with the user name and password for `proxy`, read
    /// at every run: a proxy URL (escaped as every URL) or `user:password`
    /// taken literally. For sandboxes that get new credentials in each session.
    #[serde(default)]
    pub proxy_auth_env: Option<String>,
    /// File with this host's bearer token, relative to the config file
    /// (written by `ych join`). Wins over `YCH_TOKEN`; bearer mode only.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Optional WSS pairing relay URL (`wss://...` or loopback `ws://...`, P6 design §2.7).
    /// Always runs key-mode end-to-end Ed25519 mTLS inside the relay tunnel.
    #[serde(default)]
    pub relay: Option<String>,
    /// Client role token for the relay (inline). Prefer `relay_token_file` or `YCH_RELAY_TOKEN`.
    #[serde(default)]
    pub relay_token: Option<String>,
    /// File with the client role token for the relay, relative to config.toml.
    #[serde(default)]
    pub relay_token_file: Option<PathBuf>,
    /// Optional room name verified against the relay token.
    #[serde(default)]
    pub relay_room: Option<String>,
}

impl HostEntry {
    /// True when this host uses bearer authentication (no pinned `fp` and no `relay`).
    pub fn is_bearer(&self) -> bool {
        self.fp.is_empty() && self.relay.is_none()
    }

    /// `proxy` with the credentials that `proxy_auth_env` names.
    pub fn proxy_url(&self) -> Result<Option<String>> {
        let Some(name) = &self.proxy_auth_env else { return Ok(self.proxy.clone()) };
        let proxy = self.proxy.as_deref().context("proxy_auth_env needs proxy")?;
        let value = std::env::var(name).ok().filter(|v| !v.is_empty());
        let value = value.with_context(|| format!("proxy_auth_env: the variable {name} is not set"))?;
        with_credentials(proxy, &value).with_context(|| format!("proxy_auth_env {name}")).map(Some)
    }

    /// Resolve the client role token for a relay host from `relay_token_file`,
    /// `relay_token`, or `YCH_RELAY_TOKEN`.
    fn resolve_relay_token(&self, host: &str) -> Result<String> {
        ensure!(
            !(self.relay_token.is_some() && self.relay_token_file.is_some()),
            "host {host:?}: specify either relay_token or relay_token_file, not both"
        );
        let raw = if let Some(path) = &self.relay_token_file {
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?
        } else if let Some(tok) = &self.relay_token {
            tok.clone()
        } else if let Ok(tok) = std::env::var("YCH_RELAY_TOKEN") {
            tok
        } else {
            anyhow::bail!("host {host:?}: relay requires relay_token, relay_token_file, or YCH_RELAY_TOKEN");
        };
        let trimmed = raw.trim();
        ensure!(!trimmed.is_empty(), "host {host:?}: relay token must not be empty");
        ensure!(
            !trimmed.bytes().any(|b| b.is_ascii_whitespace()),
            "host {host:?}: relay token must not contain whitespace"
        );
        Ok(trimmed.to_owned())
    }
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let mut cfg: ClientConfig = toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        for p in [&mut cfg.cert, &mut cfg.key] {
            if !p.as_os_str().is_empty() && p.is_relative() {
                *p = base.join(&*p);
            }
        }
        for h in cfg.hosts.values_mut() {
            for p in h.token_file.iter_mut().chain(h.relay_token_file.iter_mut()) {
                if p.is_relative() {
                    *p = base.join(&*p);
                }
            }
        }
        Ok(cfg)
    }

    pub fn budget(&self) -> Duration {
        self.budget_s.map(Duration::from_secs).unwrap_or(DEFAULT_BUDGET).min(Duration::from_secs(600))
    }
}

/// Error from a call: either the server answered with an error body, or we
/// could not get an answer at all.
#[derive(Debug)]
pub enum CallError {
    Api { status: u16, body: ErrorBody },
    Transport(anyhow::Error),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Api { status, body } => {
                write!(f, "{status} {:?}: {}", body.error.code, body.error.msg)
            }
            CallError::Transport(e) => write!(f, "transport: {e:#}"),
        }
    }
}

impl std::error::Error for CallError {}

pub struct Client {
    http: reqwest::Client,
    base: String,
    cache_url: String,
    host: String,
    expected_host: Option<String>,
    bearer_token: Option<String>,
    deadline: Instant,
    preconnect: Option<String>,
    preconnect_done: std::sync::atomic::AtomicBool,
    relay_bridge: Option<relay::RelayBridge>,
    /// To open more connections for a transfer, see [`Client::lanes`].
    cfg: ClientConfig,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base", &self.base)
            .field("host", &self.host)
            .field("expected_host", &self.expected_host)
            .field("bearer_token", &self.bearer_token.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

fn is_https(url: &str) -> bool {
    url.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://"))
}

fn is_loopback_authority(rest: &str) -> bool {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((inner, tail)) = after_open.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok()) {
            return false;
        }
        return inner.parse::<std::net::Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if p.is_empty() || p.parse::<u16>().is_err() {
            return false;
        }
        h
    } else {
        authority
    };
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_loopback_http(url: &str) -> bool {
    url.get(..7)
        .filter(|s| s.eq_ignore_ascii_case("http://"))
        .and_then(|_| url.get(7..))
        .is_some_and(is_loopback_authority)
}

fn is_loopback_url(url: &str) -> bool {
    let rest = if is_https(url) {
        url.get(8..)
    } else if url.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://")) {
        url.get(7..)
    } else {
        None
    };
    rest.is_some_and(is_loopback_authority)
}

/// True if the URL's authority has `userinfo@` (string check; see
/// [`parse_host_url`] for the authoritative one).
fn url_has_userinfo(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', '?', '#']).next().unwrap_or("").contains('@')
}

/// Put the credentials from `source`, a proxy URL or a literal
/// `user:password`, into `proxy`. Errors never show either.
fn with_credentials(proxy: &str, source: &str) -> Result<String> {
    ensure!(!url_has_userinfo(proxy), "the proxy URL already has a user name");
    let info = match source.split_once("://") {
        Some((_, rest)) => {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let (info, _) = authority
                .rsplit_once('@')
                .context("the URL in that variable has no user name, or a / ? # in its password is not escaped")?;
            info.to_owned()
        }
        // `user:password@HOST:PORT` of this very proxy is a URL without its
        // scheme. Any other `@` belongs to the password.
        None => match source.rsplit_once('@') {
            Some((info, address)) if proxy_host(address).eq_ignore_ascii_case(proxy_host(proxy)) => info.to_owned(),
            _ => match source.split_once(':') {
                Some((user, password)) => format!("{}:{}", escape(user), escape(password)),
                None => escape(source),
            },
        },
    };
    let (scheme, rest) = proxy.split_once("://").unwrap_or(("http", proxy));
    Ok(format!("{scheme}://{info}@{rest}"))
}

/// `HOST` of `[scheme://]HOST[:PORT][/]`.
fn proxy_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split('/').next().unwrap_or("");
    match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    }
}

/// Percent-encode everything but RFC 3986 unreserved characters.
fn escape(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Parse a host URL exactly as requests will (reqwest's WHATWG parser) and
/// reject user info: reqwest would turn `user:pass@` into a Basic
/// Authorization header, which neither mode may send (spec §6). The parser
/// normalises forms a string check misses, e.g. `https:///u:p@host`.
/// Errors never contain the URL.
pub fn parse_host_url(url: &str) -> Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(url).map_err(|e| anyhow!("url must be an absolute https:// URL ({e})"))?;
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none() && !url_has_userinfo(url),
        "url must not contain user info (user:pass@)"
    );
    Ok(parsed)
}

fn env_nonempty(upper: &str, lower: &str) -> Option<String> {
    std::env::var(upper).ok().filter(|v| !v.is_empty()).or_else(|| std::env::var(lower).ok().filter(|v| !v.is_empty()))
}

impl Client {
    pub fn new(cfg: &ClientConfig, host: &str, deadline: Instant) -> Result<Self> {
        // Bearer mode without a token sends no Authorization: the platform
        // proxy injects it (design §2.3).
        let token = match cfg.hosts.get(host).filter(|e| e.is_bearer()).and_then(|e| e.token_file.as_ref()) {
            Some(path) => {
                let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
                Some(text.trim().to_owned()).filter(|t| !t.is_empty())
            }
            None => std::env::var("YCH_TOKEN").ok().filter(|t| !t.is_empty()),
        };
        Self::with_bearer_token(cfg, host, deadline, token)
    }

    /// A bearer client that sends no token, whatever the environment holds:
    /// to see whether an address leads to a daemon (it answers 401).
    pub fn without_token(cfg: &ClientConfig, host: &str, deadline: Instant) -> Result<Self> {
        Self::with_bearer_token(cfg, host, deadline, None)
    }

    /// [`new`](Self::new) with the bearer token given explicitly instead of
    /// read from `YCH_TOKEN` (tests). Key mode ignores it.
    pub(crate) fn with_bearer_token(
        cfg: &ClientConfig,
        host: &str,
        deadline: Instant,
        token: Option<String>,
    ) -> Result<Self> {
        let entry = cfg.hosts.get(host).ok_or_else(|| anyhow!("unknown host {host:?} (not in config)"))?;
        let proxy = entry.proxy_url().with_context(|| format!("host {host:?}"))?;
        let mut relay_bridge: Option<relay::RelayBridge> = None;
        let (builder, bearer_token, base, cache_url) = if let Some(relay_url) = &entry.relay {
            let parsed_relay = ych_relay::validate_relay_url(relay_url).map_err(|e| anyhow!("host {host:?}: {e}"))?;
            ensure!(!entry.fp.is_empty(), "host {host:?}: relay requires pinned server fingerprint (fp)");
            ensure!(
                !cfg.cert.as_os_str().is_empty() && !cfg.key.as_os_str().is_empty(),
                "host {host:?}: relay key mode requires cert and key in config"
            );
            let relay_tok = entry.resolve_relay_token(host)?;
            let identity = ych_auth::Identity::load(&cfg.cert, &cfg.key)?;
            let tls = ych_auth::client_config(&identity, &entry.fp)?;
            let budget = deadline.saturating_duration_since(Instant::now()).saturating_sub(RESERVE);
            let dial_cfg = {
                let mut dial =
                    ych_relay::RelayDialConfig::new(parsed_relay.as_str(), relay_tok, ych_relay::RelayRole::Client)
                        .with_room(entry.relay_room.clone());
                // Ready wait is capped by the call budget; leave a little for TLS.
                let tls_slop = Duration::from_secs(2).min(budget / 4);
                dial.ready_timeout = dial.ready_timeout.min(budget.saturating_sub(tls_slop));
                dial.proxy =
                    proxy.clone().filter(|p| !p.trim().is_empty()).or_else(|| ych_relay::ambient_proxy(relay_url));
                dial
            };
            // reqwest connect covers local accept + relay ready wait + tunnel TLS,
            // so it must exceed ready_timeout while staying inside the budget.
            let connect_timeout = if budget > dial_cfg.ready_timeout {
                budget
            } else {
                dial_cfg.ready_timeout.saturating_add(Duration::from_millis(1))
            };
            let bridge = relay::RelayBridge::start(dial_cfg)?;
            let local_base = bridge.local_base().to_owned();
            relay_bridge = Some(bridge);
            let builder = reqwest::Client::builder()
                .tls_backend_preconfigured(tls)
                .connect_timeout(connect_timeout)
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy();
            (builder, None, local_base, parsed_relay.as_str().trim_end_matches('/').to_owned())
        } else if entry.is_bearer() {
            // Every check below and every request use the parsed, normalised URL,
            // so what is validated is what is sent. Don't echo the URL.
            let parsed = parse_host_url(&entry.url).map_err(|e| anyhow!("host {host:?}: {e}"))?;
            let url = parsed.as_str();
            let https = is_https(url);
            let loopback_http = is_loopback_http(url);
            let loopback = loopback_http || is_loopback_url(url);
            ensure!(
                https || loopback_http,
                "host {host:?}: bearer url must start with https:// (or http:// on loopback only)"
            );
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
            let mut builder = reqwest::Client::builder()
                .tls_backend_rustls()
                .tls_version_min(reqwest::tls::Version::TLS_1_3)
                .connect_timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none());
            if https {
                builder = builder.https_only(true);
                if let Some(cert_file) = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty()) {
                    let pem = std::fs::read(&cert_file)
                        .with_context(|| format!("read SSL_CERT_FILE {}", Path::new(&cert_file).display()))?;
                    let certs = reqwest::Certificate::from_pem_bundle(&pem)
                        .with_context(|| format!("parse SSL_CERT_FILE {}", Path::new(&cert_file).display()))?;
                    ensure!(
                        !certs.is_empty(),
                        "SSL_CERT_FILE {} contains no certificates",
                        Path::new(&cert_file).display()
                    );
                    builder = builder.tls_certs_merge(certs);
                }
            }
            builder = match &proxy {
                Some(p) => builder.proxy(reqwest::Proxy::all(p).map_err(|_| bad_proxy("proxy", p))?),
                // Never send loopback URLs to ambient HTTP_PROXY/HTTPS_PROXY
                // even when NO_PROXY is unset (a proxy cannot reach local loopback).
                None if loopback => builder.no_proxy(),
                None => {
                    let no_proxy = reqwest::NoProxy::from_env();
                    if let Some(p) = env_nonempty("HTTPS_PROXY", "https_proxy") {
                        builder = builder.proxy(
                            reqwest::Proxy::https(&p)
                                .map_err(|_| bad_proxy("HTTPS_PROXY", &p))?
                                .no_proxy(no_proxy.clone()),
                        );
                    }
                    if let Some(p) = env_nonempty("HTTP_PROXY", "http_proxy") {
                        builder = builder.proxy(
                            reqwest::Proxy::http(&p)
                                .map_err(|_| bad_proxy("HTTP_PROXY", &p))?
                                .no_proxy(no_proxy.clone()),
                        );
                    }
                    if let Some(p) = env_nonempty("ALL_PROXY", "all_proxy") {
                        builder = builder
                            .proxy(reqwest::Proxy::all(&p).map_err(|_| bad_proxy("ALL_PROXY", &p))?.no_proxy(no_proxy));
                    }
                    builder
                }
            };
            let base = url.trim_end_matches('/').to_owned();
            (builder, token.clone(), base.clone(), base)
        } else {
            let parsed = parse_host_url(&entry.url).map_err(|e| anyhow!("host {host:?}: {e}"))?;
            let url = parsed.as_str();
            // Pinning lives in the TLS layer, so plain HTTP or a redirect would
            // bypass it (spec §5.2, §6.4; review R-00 #1).
            ensure!(is_https(url), "host {host:?}: url must start with https://");
            ensure!(
                !cfg.cert.as_os_str().is_empty() && !cfg.key.as_os_str().is_empty(),
                "host {host:?}: key mode requires cert and key in config"
            );
            let identity = ych_auth::Identity::load(&cfg.cert, &cfg.key)?;
            let tls = ych_auth::client_config(&identity, &entry.fp)?;
            let mut builder = reqwest::Client::builder()
                .tls_backend_preconfigured(tls)
                .connect_timeout(Duration::from_secs(10))
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none());
            builder = match &proxy {
                Some(p) => builder.proxy(reqwest::Proxy::all(p).map_err(|_| bad_proxy("proxy", p))?),
                None => builder.no_proxy(),
            };
            let base = url.trim_end_matches('/').to_owned();
            (builder, None, base.clone(), base)
        };
        // Every request, including the raw put.chunk / fs.read_bytes ones in
        // transfer.rs, carries these (spec §5.9, design §2.3).
        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(id) = &entry.host_id {
            headers.insert(ych_proto::headers::EXPECTED_HOST, reqwest::header::HeaderValue::from_str(id)?);
        }
        if let Some(token) = &bearer_token {
            let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))?;
            value.set_sensitive(true);
            headers.insert(reqwest::header::AUTHORIZATION, value);
        }
        Ok(Client {
            http: builder.default_headers(headers).build()?,
            base,
            cache_url,
            host: host.to_owned(),
            expected_host: entry.host_id.clone(),
            bearer_token,
            deadline,
            preconnect: cfg.preconnect.clone(),
            preconnect_done: std::sync::atomic::AtomicBool::new(false),
            relay_bridge,
            cfg: cfg.clone(),
        })
    }

    /// Up to `max` HTTP clients for this host, this one first. Requests of one
    /// client share a connection under HTTP/2, and on a long way (Tailscale
    /// Funnel) one connection is slow. A relay pairs each connection with one
    /// of the few the host keeps ready, so it gets no more than one here.
    fn lanes(&self, max: usize) -> Vec<reqwest::Client> {
        let mut lanes = vec![self.http.clone()];
        while self.relay_bridge.is_none() && lanes.len() < max {
            match Self::with_bearer_token(&self.cfg, &self.host, self.deadline, self.bearer_token.clone()) {
                Ok(more) => lanes.push(more.http),
                Err(_) => break,
            }
        }
        lanes
    }

    /// Path of the hello cache file for this host.
    pub fn hello_cache_path(&self) -> PathBuf {
        hello_cache_path(&cache_dir(), &self.host)
    }

    /// Age of a fresh cached `hello` for this host, if one exists.
    pub fn cached_hello_age(&self) -> Option<Duration> {
        read_hello_cache(&cache_dir(), &self.host, &self.cache_url).map(|(_, age)| age)
    }

    /// Store a fresh `hello` result in the cache.
    pub fn save_hello(&self, hello: &HelloResult) -> std::io::Result<PathBuf> {
        write_hello_cache(&cache_dir(), &self.host, &self.cache_url, hello)
    }

    /// Return the cached `hello` if it is younger than one day, otherwise
    /// fetch it from the server and cache it (design §2.6).
    pub async fn hello(&self) -> Result<HelloResult, CallError> {
        if let Some((hello, _)) = read_hello_cache(&cache_dir(), &self.host, &self.cache_url) {
            return Ok(hello);
        }
        let hello: HelloResult = self.call("hello", &serde_json::json!({})).await?;
        let _ = self.save_hello(&hello);
        Ok(hello)
    }

    fn clear_hello_cache(&self) {
        clear_hello_cache(&cache_dir(), &self.host);
    }

    /// Time left before the reserve.
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now()).saturating_sub(RESERVE)
    }

    /// Leave at most `max` before the reserve; never extends the budget.
    pub fn limit(&mut self, max: Duration) {
        if let Some(deadline) = Instant::now().checked_add(max.saturating_add(RESERVE)) {
            self.deadline = self.deadline.min(deadline);
        }
    }

    /// Call `op`. Mutating ops get an `Idempotency-Key`. Connection failures
    /// (request never sent) are retried within the budget, running the
    /// `preconnect` hook once.
    pub async fn call<A: Serialize, R: DeserializeOwned>(&self, op: &str, args: &A) -> Result<R, CallError> {
        self.call_with(op, || serde_json::to_vec(args)).await
    }

    /// Rebuild budget-derived fields on connection retries (review R-00 #3).
    /// Once a mutation might have been sent, preserve its exact wire bytes.
    async fn call_with<R: DeserializeOwned>(
        &self,
        op: &str,
        body: impl FnMut() -> serde_json::Result<Vec<u8>>,
    ) -> Result<R, CallError> {
        self.call_with_key(op, None, body).await
    }

    async fn call_with_key<R: DeserializeOwned>(
        &self,
        op: &str,
        idem_override: Option<String>,
        mut body: impl FnMut() -> serde_json::Result<Vec<u8>>,
    ) -> Result<R, CallError> {
        let spec = ych_proto::ops::lookup(op);
        let get = spec.is_some_and(|s| s.methods == ["GET"]);
        let idem = spec
            .is_some_and(|s| s.effects == Effects::Mutate)
            .then(|| idem_override.unwrap_or_else(|| ulid::Ulid::generate().to_string()));
        // The HTTP timeout still shrinks when replaying a frozen body.
        let mut replay: Option<Vec<u8>> = None;
        loop {
            let timeout = self.remaining() + RESERVE / 2;
            let url = format!("{}/v1/{op}", self.base);
            let mut sent = None;
            let bytes = if get {
                None
            } else if let Some(bytes) = &replay {
                Some(bytes.clone())
            } else {
                let bytes = body().map_err(|e| CallError::Transport(e.into()))?;
                sent = idem.as_ref().map(|_| bytes.clone());
                Some(bytes)
            };
            // Record a mutating request before it is sent; the server's answer
            // removes it. A killed CLI leaves the record for `ych pending`.
            // P3-07 (spec §7.1 rev 4): `op.get` finds a `job.input` key only
            // with its job, so the record keeps the job from the request body.
            if let (Some(key), Some(wire)) = (&idem, bytes.as_deref()) {
                let job = if op == "job.input" {
                    serde_json::from_slice::<serde_json::Value>(wire)
                        .ok()
                        .and_then(|v| v.get("job").and_then(|j| j.as_str()).map(str::to_owned))
                } else {
                    None
                };
                if let Err(e) = pending::record(&pending::dir(), &self.host, op, key, wire, job.as_deref()) {
                    eprintln!("ych: warning: cannot record pending request: {e}");
                }
            }
            let mut req = match bytes {
                Some(bytes) => self.http.post(&url).body(bytes),
                None => self.http.get(&url),
            };
            req = req.header("content-type", "application/json").timeout(timeout);
            if let Some(key) = &idem {
                req = req.header("idempotency-key", key);
            }
            let mut relay_refused = false;
            let result: Result<R, CallError> = match req.send().await {
                Ok(resp) => {
                    let decoded: Result<R, CallError> = decode(resp).await;
                    // A 409 conflict while the server is still accepting or
                    // reserving the request has no outcome yet; keep the record
                    // so `ych pending` can ask again. Any other server answer
                    // settles what happened to the key.
                    let unsettled = matches!(
                        &decoded,
                        Err(CallError::Api { status, body }) if keep_pending_on_conflict(*status, body)
                    );
                    if !matches!(decoded, Err(CallError::Transport(_)))
                        && !unsettled
                        && let Some(key) = &idem
                    {
                        pending::clear(&pending::dir(), key);
                    }
                    decoded
                }
                Err(e) => {
                    if let Some(msg) = self.relay_bridge.as_ref().and_then(relay::RelayBridge::take_last_error) {
                        if msg.contains("401") || msg.contains("403") || msg.contains("400") || msg.contains("404") {
                            relay_refused = true;
                            Err(CallError::Transport(anyhow!("{msg}")))
                        } else {
                            Err(CallError::Transport(anyhow::Error::new(e).context(msg)))
                        }
                    } else {
                        Err(CallError::Transport(anyhow::Error::new(e).context(url)))
                    }
                }
            };
            if let Err(CallError::Api { ref body, .. }) = result
                && should_refresh_hello(body.error.code)
            {
                self.clear_hello_cache();
            }
            let error = match result {
                Err(CallError::Transport(error)) => error,
                settled => return settled,
            };
            let failure = error.downcast_ref::<reqwest::Error>();
            let connect = failure.is_some_and(reqwest::Error::is_connect);
            // Earlier attempts count: one of them may have reached the host.
            let never_sent =
                replay.is_none() && (connect || relay_refused || failure.is_some_and(reqwest::Error::is_builder));
            let again = self.remaining() > Duration::from_secs(2)
                && failure.is_some_and(|e| {
                    !is_pin_failure(e) && !proxy_refused(e) && !e.is_builder() && (connect || idem.is_some())
                });
            if again {
                if connect {
                    self.run_preconnect().await;
                } else {
                    replay = replay.or(sent);
                }
            }
            if !again || self.remaining() <= Duration::from_secs(1) {
                let mut error = in_plain_words(error);
                if op == "exec" && !never_sent {
                    error = error.context(format!(
                        "the command may have started; look for it with `ych jobs {}` before you run it again",
                        self.host
                    ));
                }
                return Err(CallError::Transport(error));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn run_preconnect(&self) {
        let Some(cmd) = &self.preconnect else { return };
        if self.preconnect_done.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        eprintln!("ych: host unreachable, running preconnect hook");
        let child = tokio::process::Command::new("sh").arg("-c").arg(cmd).kill_on_drop(true).status();
        let _ = tokio::time::timeout(Duration::from_secs(15).min(self.remaining()), child).await;
    }

    /// Run a command, waiting for it within the budget (spec §10).
    pub async fn exec(&self, args: ExecArgs) -> Result<JobResult, CallError> {
        self.exec_with_key(args, None).await
    }

    /// A fresh ULID suitable for an `Idempotency-Key`.
    pub fn new_idempotency_key() -> String {
        ulid::Ulid::generate().to_string()
    }

    /// Call a mutating `op` with a caller-supplied `Idempotency-Key`.
    pub async fn call_with_idempotency_key<A: Serialize, R: DeserializeOwned>(
        &self,
        op: &str,
        key: String,
        args: &A,
    ) -> Result<R, CallError> {
        self.call_with_key(op, Some(key), || serde_json::to_vec(args)).await
    }

    /// Run a command with an optional caller-supplied `Idempotency-Key` (ULID).
    pub async fn exec_with_key(
        &self,
        mut args: ExecArgs,
        idempotency_key: Option<String>,
    ) -> Result<JobResult, CallError> {
        let view = args.view.clone();
        let result: JobResult = self
            .call_with_key("exec", idempotency_key, || {
                args.wait_ms = Some(self.poll_ms());
                serde_json::to_vec(&args)
            })
            .await?;
        self.wait_loop(result, view).await
    }

    /// Run a command with a caller-supplied key and a `wait_ms` fixed by the
    /// caller, not taken from the remaining budget. Retries with the same key
    /// and the same arguments then send the same request bytes. What the budget
    /// holds beyond `wait` is only for a slow start, not for more waiting.
    pub async fn exec_with_stable_wait(
        &mut self,
        mut args: ExecArgs,
        idempotency_key: Option<String>,
        wait: Duration,
    ) -> Result<JobResult, CallError> {
        let view = args.view.clone();
        let called = Instant::now();
        args.wait_ms = Some(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX).min(ych_proto::MAX_WAIT_MS));
        let result: JobResult = self.call_with_key("exec", idempotency_key, || serde_json::to_vec(&args)).await?;
        self.limit(wait.saturating_sub(called.elapsed()));
        self.wait_loop(result, view).await
    }

    /// Start a command and return the server's first answer without waiting
    /// for the job (`wait_ms` 0).
    pub async fn exec_no_wait(&self, mut args: ExecArgs) -> Result<JobResult, CallError> {
        args.wait_ms = Some(0);
        self.call("exec", &args).await
    }

    /// Wait for a job until it finishes, waits for input (rev 4), or the budget runs out.
    pub async fn wait(&self, job: &str, view: Option<View>) -> Result<JobResult, CallError> {
        let first = self.wait_once(job, &view).await.map_err(|e| self.still_there(job, e))?;
        self.wait_loop(first, view).await
    }

    async fn wait_once(&self, job: &str, view: &Option<View>) -> Result<JobResult, CallError> {
        self.call_with("job.wait", || {
            serde_json::to_vec(&JobWaitArgs { job: job.into(), wait_ms: Some(self.poll_ms()), view: view.clone() })
        })
        .await
    }

    async fn wait_loop(&self, mut result: JobResult, view: Option<View>) -> Result<JobResult, CallError> {
        // `awaiting_input` is an answer, not a reason to poll again (spec §11, §12.10).
        while !result.state.is_final()
            && result.state != ych_proto::JobState::AwaitingInput
            && self.remaining() > Duration::from_secs(1)
        {
            match self.wait_once(&result.job.clone(), &view).await {
                Ok(next) => result = next,
                // The answer to the last poll came too late, over a slow link
                // for instance. The job is known: report its last state, so
                // that the caller waits again instead of seeing a failure.
                Err(CallError::Transport(e)) if self.remaining().is_zero() && timed_out(&e) => break,
                Err(e) => return Err(self.still_there(&result.job, e)),
            }
        }
        Ok(result)
    }

    /// Losing the connection does not end a job: name it in the error, so that
    /// the caller continues with it instead of starting the command again.
    fn still_there(&self, job: &str, e: CallError) -> CallError {
        match e {
            CallError::Transport(e) => CallError::Transport(e.context(format!(
                "lost contact with job {job}, which may still be running; \
                 do not start it again, continue with `ych wait {} {job}`",
                self.host
            ))),
            answer => answer,
        }
    }

    fn poll_ms(&self) -> u64 {
        self.remaining().min(MAX_POLL).as_millis() as u64
    }
}

fn timed_out(e: &anyhow::Error) -> bool {
    e.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_timeout)
}

fn keep_pending_on_conflict(status: u16, body: &ErrorBody) -> bool {
    if status != 409 || body.error.code != ErrorCode::Conflict {
        return false;
    }
    let reason = body.error.detail.as_ref().and_then(|d| d.get("reason")).and_then(|r| r.as_str());
    reason != Some("outcome_unknown")
}

fn is_pin_failure(e: &reqwest::Error) -> bool {
    format!("{e:?}").contains("fingerprint mismatch")
}

/// The proxy answered 407: other credentials are needed, not another attempt.
/// The text is hyper-util's (`TunnelError`); a test in `ych-cli` pins it.
fn proxy_refused(e: &reqwest::Error) -> bool {
    let mut next = std::error::Error::source(e);
    while let Some(cause) = next {
        if cause.to_string().ends_with("proxy authorization required") {
            return true;
        }
        next = cause.source();
    }
    false
}

/// Say which kind of connection failure this is; the details stay behind it.
fn in_plain_words(error: anyhow::Error) -> anyhow::Error {
    let Some(e) = error.downcast_ref::<reqwest::Error>() else { return error };
    let what = if is_pin_failure(e) {
        "the certificate does not match the pinned fingerprint (fp): the host was set up again, or this is another machine"
    } else if proxy_refused(e) {
        "the proxy refused the user name and password (407), the host was not reached"
    } else if e.is_connect() {
        "cannot connect to the host"
    } else if e.is_timeout() {
        "no answer from the host in time"
    } else {
        return error;
    };
    error.context(what)
}

async fn decode<R: DeserializeOwned>(resp: reqwest::Response) -> Result<R, CallError> {
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.map_err(|e| CallError::Transport(e.into()))?;
    if (200..300).contains(&status) {
        serde_json::from_slice(&bytes).map_err(|e| CallError::Transport(anyhow!("bad response: {e}")))
    } else {
        match serde_json::from_slice::<ErrorBody>(&bytes) {
            Ok(body) => Err(CallError::Api { status, body }),
            Err(_) => Err(CallError::Transport(anyhow!("HTTP {status}: {}", String::from_utf8_lossy(&bytes)))),
        }
    }
}

/// Error for a proxy reqwest refused to parse. The raw reqwest error chain
/// can embed the URL, password included, so keep only the redacted form and
/// a fixed category (spec §4 item 4, §14.2; secrets never appear in errors).
fn bad_proxy(name: &str, raw: &str) -> anyhow::Error {
    anyhow!("bad {name} {}: invalid or unsupported proxy URL", without_userinfo(raw))
}

/// Proxy URLs may carry `user:password@`; never print that part.
pub fn without_userinfo(url: &str) -> String {
    const HIDDEN: &str = "<url not shown>";
    // Read the string the way reqwest reads a proxy (`IntoProxy`): parse it
    // as is, and only when that fails for lack of a scheme or yields no host
    // (e.g. `user:pass@host:3128`) parse it again with `http://` in front.
    // Any other parse error leaves the user info boundary unknown, so
    // nothing is shown. Host URLs are parsed as is; for them this is only
    // stricter.
    let (mut parsed, schemeless) = match reqwest::Url::parse(url) {
        Ok(u) if u.has_host() => (u, false),
        Ok(_) => match reqwest::Url::parse(&format!("http://{url}")) {
            Ok(u) if u.has_host() => (u, true),
            _ => return HIDDEN.to_owned(),
        },
        Err(e) if e.to_string() == RELATIVE_WITHOUT_BASE => match reqwest::Url::parse(&format!("http://{url}")) {
            Ok(u) if u.has_host() => (u, true),
            _ => return HIDDEN.to_owned(),
        },
        Err(_) => return HIDDEN.to_owned(),
    };
    let has_userinfo = !parsed.username().is_empty() || parsed.password().is_some() || url_has_userinfo(url);
    if has_userinfo && (parsed.set_username("***").is_err() || parsed.set_password(None).is_err()) {
        return HIDDEN.to_owned();
    }
    let mut shown = parsed.to_string();
    if parsed.path() == "/" && !url.ends_with('/') && parsed.query().is_none() && parsed.fragment().is_none() {
        shown.pop();
    }
    if schemeless { shown.trim_start_matches("http://").to_owned() } else { shown }
}

/// `url::ParseError::RelativeUrlWithoutBase` as displayed; reqwest does not
/// re-export the error type (pinned by a test).
const RELATIVE_WITHOUT_BASE: &str = "relative URL without a base";

// ------------------------------------------------------------ hello cache

#[derive(Debug, Serialize, Deserialize)]
struct HelloCacheFile {
    fetched_at_ms: u64,
    url: String,
    hello: HelloResult,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Host names are opaque config keys; encode anything outside `[A-Za-z0-9._-]`
/// so the key can never escape the cache directory.
fn cache_file_name(host: &str) -> String {
    let mut out = String::new();
    for b in host.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
            out.push(b as char);
        } else {
            out.push_str(&format!("_{b:02x}"));
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

fn hello_cache_path(cache_dir: &Path, host: &str) -> PathBuf {
    cache_dir.join(format!("hello-{}.json", cache_file_name(host)))
}

fn read_hello_cache(cache_dir: &Path, host: &str, base_url: &str) -> Option<(HelloResult, Duration)> {
    let bytes = std::fs::read(hello_cache_path(cache_dir, host)).ok()?;
    let file: HelloCacheFile = serde_json::from_slice(&bytes).ok()?;
    if file.url != base_url {
        return None;
    }
    let age_ms = now_ms().saturating_sub(file.fetched_at_ms);
    if age_ms >= HELLO_CACHE_TTL_MS {
        return None;
    }
    Some((file.hello, Duration::from_millis(age_ms)))
}

fn write_hello_cache(cache_dir: &Path, host: &str, base_url: &str, hello: &HelloResult) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(cache_dir)?;
    let path = hello_cache_path(cache_dir, host);
    let file = HelloCacheFile { fetched_at_ms: now_ms(), url: base_url.to_owned(), hello: hello.clone() };
    let bytes = serde_json::to_vec(&file).map_err(std::io::Error::other)?;
    std::fs::write(&path, bytes)?;
    Ok(path)
}

fn clear_hello_cache(cache_dir: &Path, host: &str) {
    let _ = std::fs::remove_file(hello_cache_path(cache_dir, host));
}

/// Hello must be refreshed when the server rejects a field or feature.
fn should_refresh_hello(code: ErrorCode) -> bool {
    matches!(code, ErrorCode::UnknownField | ErrorCode::UnsupportedFeature | ErrorCode::UnsupportedOp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hello() -> HelloResult {
        HelloResult {
            rev: ych_proto::REV,
            host_id: None,
            server: "ych/test".into(),
            features: vec![],
            locked: false,
            limits: ych_proto::Limits { max_wait_ms: ych_proto::MAX_WAIT_MS, max_body: 1024, max_jobs: 1 },
            host: ych_proto::HostInfo {
                os: "linux".into(),
                arch: "x86_64".into(),
                name: "t".into(),
                shell: "sh".into(),
                now: 1,
            },
        }
    }

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        std::env::temp_dir().join(format!("ych-client-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn hello_cache_roundtrip_and_scope() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("rt");
        let hello = sample_hello();
        let path = write_hello_cache(&dir, "t", "https://host", &hello)?;
        assert!(path.starts_with(&dir), "{}", path.display());
        let (got, age) = read_hello_cache(&dir, "t", "https://host").ok_or("missing fresh cache")?;
        assert_eq!(got.rev, ych_proto::REV);
        assert_eq!(got.host.name, "t");
        assert!(age <= HELLO_CACHE_TTL);
        // A different URL invalidates the entry for the same name.
        assert!(read_hello_cache(&dir, "t", "https://other").is_none());
        // Host names cannot escape the cache directory.
        let escaped = hello_cache_path(&dir, "../../etc/passwd");
        assert!(escaped.starts_with(&dir), "{}", escaped.display());
        clear_hello_cache(&dir, "t");
        assert!(read_hello_cache(&dir, "t", "https://host").is_none());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn hello_cache_expires_after_one_day() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("ttl");
        let path = hello_cache_path(&dir, "t");
        std::fs::create_dir_all(&dir)?;
        let old = HelloCacheFile {
            fetched_at_ms: now_ms().saturating_sub(HELLO_CACHE_TTL_MS + 1),
            url: "https://host".into(),
            hello: sample_hello(),
        };
        let bytes = serde_json::to_vec(&old)?;
        std::fs::write(&path, bytes)?;
        assert!(read_hello_cache(&dir, "t", "https://host").is_none());
        // A corrupt file is ignored as well.
        std::fs::write(&path, b"{not json")?;
        assert!(read_hello_cache(&dir, "t", "https://host").is_none());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn hello_refreshes_on_protocol_drift_errors() {
        for code in [ErrorCode::UnknownField, ErrorCode::UnsupportedFeature, ErrorCode::UnsupportedOp] {
            assert!(should_refresh_hello(code), "{code:?}");
        }
        for code in [ErrorCode::Unauthorized, ErrorCode::BadRequest, ErrorCode::Conflict, ErrorCode::Internal] {
            assert!(!should_refresh_hello(code), "{code:?}");
        }
    }

    #[test]
    fn conflict_before_outcome_keeps_pending_record() {
        let conflict = |reason: Option<&str>| {
            let body = ErrorBody::new(ErrorCode::Conflict, "in progress");
            match reason {
                Some(reason) => body.with_detail(serde_json::json!({ "reason": reason })),
                None => body,
            }
        };
        assert!(keep_pending_on_conflict(409, &conflict(None)));
        assert!(keep_pending_on_conflict(409, &conflict(Some("acceptance_in_progress"))));
        assert!(!keep_pending_on_conflict(409, &conflict(Some("outcome_unknown"))));
        assert!(!keep_pending_on_conflict(409, &ErrorBody::new(ErrorCode::Exists, "exists")));
        assert!(!keep_pending_on_conflict(422, &conflict(None)));
    }

    fn config_for(dir: &Path, url: &str) -> std::result::Result<ClientConfig, Box<dyn std::error::Error>> {
        std::fs::create_dir_all(dir)?;
        let id = ych_auth::Identity::generate()?;
        let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
        std::fs::write(&cert, &id.cert_pem)?;
        std::fs::write(&key, &id.key_pem)?;
        let fp = id.fingerprint()?;
        let mut hosts = BTreeMap::new();
        hosts.insert("t".to_owned(), HostEntry { url: url.to_owned(), fp, ..HostEntry::default() });
        Ok(ClientConfig { budget_s: None, preconnect: None, cert, key, hosts })
    }

    /// Key mode never sends a bearer token, even when one is supplied
    /// (`YCH_TOKEN` is bearer-only, design §2.3).
    #[test]
    fn key_mode_ignores_bearer_token() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("keytoken");
        let cfg = config_for(&dir, "https://127.0.0.1:7022")?;
        let client = Client::with_bearer_token(&cfg, "t", Instant::now(), Some("ych_synthetic".into()))?;
        assert!(client.bearer_token.is_none());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn bearer_url_rules_allow_https_and_loopback_http_only() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let make = |url: &str| {
            let mut hosts = BTreeMap::new();
            hosts.insert("b".to_owned(), HostEntry { url: url.to_owned(), ..HostEntry::default() });
            ClientConfig { budget_s: None, preconnect: None, cert: PathBuf::new(), key: PathBuf::new(), hosts }
        };
        for ok in [
            "https://ych-mini.example.com",
            "HTTPS://127.0.0.1:7023",
            "http://127.0.0.1:7023",
            "http://[::1]:7023",
            "http://localhost:7023",
        ] {
            assert!(Client::new(&make(ok), "b", Instant::now()).is_ok(), "expected ok for {ok}");
        }
        for bad in [
            "http://ych-mini.example.com",
            "http://0.0.0.0:7023",
            "http://[::]:7023",
            "http://192.168.1.10:7023",
            "http://127.0.0.1@evil.example:7023",
            "ftp://127.0.0.1:7023",
        ] {
            assert!(Client::new(&make(bad), "b", Instant::now()).is_err(), "expected error for {bad}");
        }
        Ok(())
    }

    #[test]
    fn plain_http_url_is_rejected() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("http");
        for url in ["http://127.0.0.1:7022", "HTTP://x:1", "127.0.0.1:7022", "ftp://x"] {
            let err = Client::new(&config_for(&dir, url)?, "t", Instant::now()).err().ok_or(url)?;
            assert!(err.to_string().contains("https://"), "{url}: {err}");
        }
        assert!(Client::new(&config_for(&dir, "HTTPS://127.0.0.1:7022")?, "t", Instant::now()).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Review of #29 item 6: `user:pass@` in a host URL is refused in both
    /// modes (reqwest would send Basic auth) and the error hides the URL.
    #[test]
    fn userinfo_in_host_url_is_rejected() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("userinfo");
        let key_mode = config_for(&dir, "https://user:s3cret@127.0.0.1:7022")?;
        let err = Client::new(&key_mode, "t", Instant::now()).err().ok_or("key mode accepted userinfo")?;
        assert!(err.to_string().contains("user info") && !err.to_string().contains("s3cret"), "{err}");
        let mut bearer = key_mode.clone();
        if let Some(e) = bearer.hosts.get_mut("t") {
            e.fp.clear();
        }
        let err = Client::new(&bearer, "t", Instant::now()).err().ok_or("bearer mode accepted userinfo")?;
        assert!(!err.to_string().contains("s3cret"), "{err}");
        // An `@` after the authority (path, query) is fine.
        assert!(Client::new(&config_for(&dir, "https://127.0.0.1:7022/a@b")?, "t", Instant::now()).is_ok());
        // Round 2/3: forms the URL parser normalises into user info (extra
        // slashes, backslashes) are refused too, in both modes, without echo.
        for url in [
            "https:///u:synthpw@127.0.0.1:7022",
            "https:////u:synthpw@127.0.0.1:7022",
            "https:\\\\u:synthpw@127.0.0.1:7022",
        ] {
            let mut cfg = config_for(&dir, url)?;
            let err = Client::new(&cfg, "t", Instant::now()).err().ok_or(url)?;
            assert!(err.to_string().contains("user info") && !err.to_string().contains("synthpw"), "{url}: {err}");
            if let Some(e) = cfg.hosts.get_mut("t") {
                e.fp.clear();
            }
            let err = Client::new(&cfg, "t", Instant::now()).err().ok_or(url)?;
            assert!(!err.to_string().contains("synthpw"), "{url}: {err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// `without_userinfo` hides whatever user info the URL parser would find,
    /// including normalised and schemeless (proxy) forms; unparseable input
    /// is not shown at all.
    #[test]
    fn without_userinfo_hides_parsed_user_info() {
        for (url, shown) in [
            ("https://u:synthpw@h.example:7022", "https://***@h.example:7022"),
            ("https:///u:synthpw@h.example:7022", "https://***@h.example:7022"),
            ("u:synthpw@proxy.example:3128", "***@proxy.example:3128"),
            ("http://proxy.example:3128", "http://proxy.example:3128"),
            ("https://h.example/a@b", "https://h.example/a@b"),
            ("http://[::1", "<url not shown>"),
            // Explicit schemes that WHATWG normalises: the authority is still
            // found by the as-is parse, not by prefixing http://.
            ("https:\\\\u:synthpw@h.example:7022", "https://***@h.example:7022"),
            ("https:u:synthpw@h.example:7022", "https://***@h.example:7022"),
            ("http:\\\\u:synthpw@proxy.example:3128", "http://***@proxy.example:3128"),
            ("socks5h://u:synthpw@proxy.example:1080", "socks5h://***@proxy.example:1080"),
            // No host on the as-is parse: reqwest retries with http://.
            ("u:synthpw@proxy.example", "***@proxy.example"),
            ("proxy.example:3128", "proxy.example:3128"),
            // Not parseable either way: nothing shown.
            ("u:synthpw@[::1", "<url not shown>"),
            ("ht tp://u:synthpw@h.example", "<url not shown>"),
        ] {
            assert_eq!(without_userinfo(url), shown, "{url}");
            assert!(!without_userinfo(url).contains("synthpw"), "{url}");
        }
        let relative = reqwest::Url::parse("u@h").err().map(|e| e.to_string());
        assert_eq!(relative.as_deref(), Some(RELATIVE_WITHOUT_BASE));
    }

    /// Review of #39 split (medium 2): reqwest's proxy parse error can carry
    /// the raw proxy URL, password included, in its source chain. Client
    /// setup must expose only the redacted URL and a fixed category in both
    /// modes (spec §4 item 4, §14.2).
    #[test]
    fn invalid_proxy_error_does_not_echo_password() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("badproxy");
        let base = config_for(&dir, "https://127.0.0.1:7022")?;
        let secret = "synthpw_badproxy_7f3a";
        for bearer in [false, true] {
            let mut cfg = base.clone();
            let host = cfg.hosts.get_mut("t").ok_or("missing host")?;
            if bearer {
                host.fp.clear();
            }
            // A parseable URL with user info but no proxy host.
            host.proxy = Some(format!("http://u:{secret}@"));
            let err = Client::new(&cfg, "t", Instant::now()).err().ok_or("bad proxy accepted")?;
            let chain = format!("{err:#}");
            assert!(chain.contains("bad proxy"), "bearer={bearer}: {chain}");
            assert!(chain.contains("invalid or unsupported proxy URL"), "bearer={bearer}: {chain}");
            assert!(chain.contains("***@") || chain.contains("<url not shown>"), "bearer={bearer}: {chain}");
            assert!(!chain.contains(secret), "bearer={bearer}: {chain}");
            assert!(!format!("{err:?}").contains(secret), "bearer={bearer}: {err:?}");
            assert!(!err.root_cause().to_string().contains(secret), "bearer={bearer}: {err:#}");
        }
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn proxy_credentials_come_from_a_url_or_a_pair() -> Result<()> {
        let proxy = "http://proxy.example:3130";
        for source in ["http://u:p%40w@other.example:8080/", "u:p%40w@proxy.example:8080", "u:p@w"] {
            assert_eq!(with_credentials(proxy, source)?, "http://u:p%40w@proxy.example:3130", "{source}");
        }
        // A pair is literal: nothing in it is an escape or ends the password.
        assert_eq!(
            with_credentials(proxy, "u:1/a?b#c:d%40@é")?,
            "http://u:1%2Fa%3Fb%23c%3Ad%2540%40%C3%A9@proxy.example:3130"
        );
        assert_eq!(with_credentials(proxy, "token")?, "http://token@proxy.example:3130");
        assert_eq!(with_credentials("proxy.example:3130", "u:p")?, "http://u:p@proxy.example:3130");
        assert_eq!(with_credentials("socks5h://127.0.0.1:1055", "u:p")?, "socks5h://u:p@127.0.0.1:1055");
        assert!(with_credentials(proxy, "http://other.example:8080").is_err());
        let err = with_credentials("http://a:synthpw1@proxy.example", "u:synthpw2").err().context("accepted")?;
        assert!(!format!("{err:?}").contains("synthpw"), "{err:?}");
        Ok(())
    }

    /// `ych wait --timeout`: a limit shortens the budget and never extends it.
    #[tokio::test]
    async fn limit_only_shortens() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("limit");
        let cfg = config_for(&dir, "https://127.0.0.1:7022")?;
        let mut client = Client::new(&cfg, "t", Instant::now() + DEFAULT_BUDGET)?;
        assert!(client.remaining() > Duration::from_secs(60), "{:?}", client.remaining());
        client.limit(Duration::from_secs(3));
        let left = client.remaining();
        assert!(left <= Duration::from_secs(3) && left > Duration::from_secs(1), "{left:?}");
        for longer in [Duration::from_secs(3600), Duration::MAX] {
            client.limit(longer);
            assert!(client.remaining() <= Duration::from_secs(3), "{:?}", client.remaining());
        }
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Review R-00 #3: a retried request must carry a wait_ms that still fits
    /// the remaining budget, so the body is rebuilt for every attempt.
    #[tokio::test]
    async fn retries_rebuild_wait_ms() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("retry");
        let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port(); // closed after drop
        let cfg = config_for(&dir, &format!("https://127.0.0.1:{port}"))?;
        let client = Client::new(&cfg, "t", Instant::now() + RESERVE + Duration::from_secs(5))?;
        let mut seen = Vec::new();
        let r: Result<serde_json::Value, CallError> = client
            .call_with("job.wait", || {
                seen.push(client.poll_ms());
                serde_json::to_vec(&serde_json::json!({"job": "j1", "wait_ms": client.poll_ms()}))
            })
            .await;
        assert!(matches!(r, Err(CallError::Transport(_))));
        assert!(seen.len() >= 2, "expected retries, saw {seen:?}");
        assert!(seen.windows(2).all(|w| w[1] + 500 < w[0]), "wait_ms must shrink per attempt: {seen:?}");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Spec §11, §12.10 (rev 4): `awaiting_input` ends the client's wait loop
    /// at once. The host URL is a closed port, so any further call would fail.
    #[tokio::test]
    async fn awaiting_input_stops_the_wait_loop() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("await");
        let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port(); // closed after drop
        let cfg = config_for(&dir, &format!("https://127.0.0.1:{port}"))?;
        let client = Client::new(&cfg, "t", Instant::now() + RESERVE + Duration::from_secs(30))?;
        let first: JobResult = serde_json::from_value(serde_json::json!({
            "job": "j1", "state": "awaiting_input", "t": {"start": 1, "dur_ms": 0},
            "cwd": "/", "session": "main", "untrusted": ["out.view", "prompt.text"],
            "out": {"stdout_bytes": 0, "stderr_bytes": 0, "lines": 0, "cursor": 0,
                    "oldest_cursor": 0, "truncated": false, "view": ""},
            "input": {"mode": "pipe", "open": true, "queued": 0},
            "prompt": {"text": "Continue? [y/N]", "kind": "confirm", "since_ms": 1000}
        }))?;
        let started = Instant::now();
        let got = client.wait_loop(first, None).await?;
        assert_eq!(got.state, ych_proto::JobState::AwaitingInput);
        assert!(started.elapsed() < Duration::from_secs(1));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// A known job stays known when the last poll gets no answer in time: the
    /// caller sees `running` (exit 75) and waits again. Another failure, here
    /// a refused connection, is still an error.
    #[tokio::test]
    async fn a_late_answer_to_the_last_poll_keeps_the_job() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = unique_temp_dir("late");
        let first: JobResult = serde_json::from_value(serde_json::json!({
            "job": "j1", "state": "running", "t": {"start": 1, "dur_ms": 0},
            "cwd": "/", "session": "main", "untrusted": ["out.view"],
            "out": {"stdout_bytes": 0, "stderr_bytes": 0, "lines": 0, "cursor": 0,
                    "oldest_cursor": 0, "truncated": false, "view": ""}
        }))?;
        // Connections are accepted by the system, but nobody answers.
        let silent = std::net::TcpListener::bind("127.0.0.1:0")?;
        let cfg = config_for(&dir, &format!("https://{}", silent.local_addr()?))?;
        let client = Client::new(&cfg, "t", Instant::now() + RESERVE + Duration::from_secs(3))?;
        let got = client.wait_loop(first.clone(), None).await?;
        assert_eq!((got.job.as_str(), got.state), ("j1", ych_proto::JobState::Running));

        let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port(); // closed after drop
        let cfg = config_for(&dir, &format!("https://127.0.0.1:{port}"))?;
        let client = Client::new(&cfg, "t", Instant::now() + RESERVE + Duration::from_secs(3))?;
        let fresh = Client::new(&cfg, "t", Instant::now() + RESERVE + Duration::from_secs(3))?;
        for lost in [client.wait_loop(first, None).await, fresh.wait("j1", None).await] {
            let said = lost.err().ok_or("waited without a host")?.to_string();
            assert!(said.contains("`ych wait t j1`") && said.contains("cannot connect to the host"), "{said}");
        }
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Without an answer to `exec` the caller learns whether the command can
    /// have started: yes after a request was sent, no without a connection.
    #[tokio::test]
    async fn an_unanswered_exec_says_whether_it_may_have_started() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let dir = unique_temp_dir("unanswered");
        let args = || serde_json::from_value::<ExecArgs>(serde_json::json!({"sh": "true"}));
        // Plain HTTP on loopback (bearer mode): the request itself is sent.
        let silent = std::net::TcpListener::bind("127.0.0.1:0")?;
        let mut cfg = config_for(&dir, &format!("http://{}", silent.local_addr()?))?;
        cfg.hosts.get_mut("t").ok_or("no host")?.fp.clear();
        let client = Client::with_bearer_token(&cfg, "t", Instant::now() + RESERVE + Duration::from_secs(3), None)?;
        let said = client.exec(args()?).await.err().ok_or("an answer from nobody")?.to_string();
        assert!(said.contains("may have started") && said.contains("`ych jobs t`"), "{said}");

        let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port(); // closed after drop
        let cfg = config_for(&dir, &format!("https://127.0.0.1:{port}"))?;
        let client = Client::new(&cfg, "t", Instant::now() + RESERVE + Duration::from_secs(3))?;
        let said = client.exec(args()?).await.err().ok_or("an answer from nobody")?.to_string();
        assert!(said.contains("cannot connect to the host") && !said.contains("may have started"), "{said}");
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn relay_host_validation() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ych-client-relay-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let id = ych_auth::Identity::generate()?;
        let cert = dir.join("c.pem");
        let key = dir.join("k.pem");
        std::fs::write(&cert, &id.cert_pem)?;
        std::fs::write(&key, &id.key_pem)?;
        let fp = id.fingerprint()?;
        let deadline = Instant::now() + Duration::from_secs(10);

        let make_cfg = |entry: HostEntry| ClientConfig {
            budget_s: None,
            preconnect: None,
            cert: cert.clone(),
            key: key.clone(),
            hosts: [("r".to_owned(), entry)].into(),
        };

        // Missing fp must fail
        let no_fp = make_cfg(HostEntry {
            relay: Some("ws://127.0.0.1:7024/v1/relay".to_owned()),
            relay_token: Some("tok".to_owned()),
            ..HostEntry::default()
        });
        assert!(Client::new(&no_fp, "r", deadline).is_err());

        // Plain ws:// non-loopback must fail
        let non_loopback_ws = make_cfg(HostEntry {
            relay: Some("ws://relay.example.com/v1/relay".to_owned()),
            relay_token: Some("tok".to_owned()),
            fp: fp.clone(),
            ..HostEntry::default()
        });
        assert!(Client::new(&non_loopback_ws, "r", deadline).is_err());

        // Missing token must fail
        let no_tok = make_cfg(HostEntry {
            relay: Some("ws://127.0.0.1:7024/v1/relay".to_owned()),
            fp: fp.clone(),
            ..HostEntry::default()
        });
        assert!(Client::new(&no_tok, "r", deadline).is_err());

        // Valid loopback ws:// relay with fp + token succeeds
        let ok = make_cfg(HostEntry {
            relay: Some("ws://127.0.0.1:7024/v1/relay".to_owned()),
            relay_token: Some("tok".to_owned()),
            fp,
            ..HostEntry::default()
        });
        assert!(Client::new(&ok, "r", deadline).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
