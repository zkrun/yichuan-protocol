//! WSS pairing relay for Yichuan (P6, design §2.7).
//!
//! A thin WebSocket pairing relay that matches outbound host connections with
//! outbound client connections by room and role token (FIFO), emits
//! `{"ready":true}`, and transparently forwards binary frames with periodic
//! keepalive pings. End-to-end Ed25519 mTLS runs inside the forwarded byte
//! stream, so the relay never sees plaintext and cannot impersonate either
//! peer.

pub mod client;
pub mod config;
pub mod invite;
pub mod server;

pub use client::{RelayDialConfig, connect};
pub use config::{RelayRole, RelayServerConfig, RoomConfig};
pub use invite::RelayInvite;
pub use server::RelayServer;

/// Default WebSocket path accepted by the relay server.
pub const DEFAULT_PATH: &str = "/v1/relay";
/// Header identifying whether the caller is a `host` or `client`.
pub const HEADER_ROLE: &str = "x-ych-role";
/// Optional header naming the room to pair in.
pub const HEADER_ROOM: &str = "x-ych-room";
/// Control text frame sent to both peers right before binary forwarding starts.
pub const READY_FRAME: &str = r#"{"ready":true}"#;

/// Check whether a relay URL is valid (`ws://` only on loopback, `wss://` anywhere)
/// and contains no embedded userinfo.
pub fn validate_relay_url(raw: &str) -> anyhow::Result<url::Url> {
    validate_relay_url_with(raw, false)
}

/// Like [`validate_relay_url`], but `allow_insecure_ws` also permits plain
/// `ws://` to a non-loopback relay (explicit opt-in).
pub fn validate_relay_url_with(raw: &str, allow_insecure_ws: bool) -> anyhow::Result<url::Url> {
    let parsed = url::Url::parse(raw).map_err(|e| anyhow::anyhow!("invalid relay url ({e})"))?;
    anyhow::ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "relay url must not contain user info (user:pass@)"
    );
    match parsed.scheme() {
        "wss" => {
            anyhow::ensure!(parsed.host_str().is_some(), "relay url must include a host");
        }
        "ws" => {
            anyhow::ensure!(
                allow_insecure_ws || is_loopback_host(&parsed),
                "plain ws:// relay url is only allowed on loopback; use wss:// otherwise"
            );
        }
        other => anyhow::bail!("relay url must use wss:// or ws:// (got {other}://)"),
    }
    Ok(parsed)
}

fn is_loopback_host(parsed: &url::Url) -> bool {
    match parsed.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}
