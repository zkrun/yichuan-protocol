//! Compact relay invite for the host (`ych up --relay` / `ych pair --relay`).
//!
//! Format: `ych-relay-v1,<url>,<room>,<host_token>,<client_token>`.
//! The invite is for the host only. Pairing codes sent to a client never
//! include `host_token`.

use anyhow::{Result, bail, ensure};

use crate::validate_relay_url;

const PREFIX: &str = "ych-relay-v1";

/// Host-side invite. Do not Debug-print: it holds both role tokens.
#[derive(Clone)]
pub struct RelayInvite {
    pub url: String,
    pub room: String,
    pub host_token: String,
    pub client_token: String,
}

impl std::fmt::Debug for RelayInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayInvite").field("url", &self.url).field("room", &self.room).finish_non_exhaustive()
    }
}

impl RelayInvite {
    pub fn encode(&self) -> String {
        format!("{PREFIX},{},{},{},{}", self.url.trim_end_matches('/'), self.room, self.host_token, self.client_token)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let line = raw.trim();
        let parts: Vec<&str> = line.split(',').collect();
        let (url, room, host_token, client_token) = match parts.as_slice() {
            [PREFIX, url, room, host, client] => (*url, *room, *host, *client),
            [tag, ..] if *tag != PREFIX => bail!("not a relay invite, or one from a newer version of ych"),
            _ => bail!("not a relay invite: expected ych-relay-v1 and four more fields"),
        };
        ensure!(!url.contains(','), "relay invite: invalid url");
        validate_relay_url(url).map_err(|_| anyhow::anyhow!("relay invite: invalid relay url"))?;
        ensure!(valid_room(room), "relay invite: invalid room name");
        ensure!(valid_token(host_token) && valid_token(client_token), "relay invite: invalid token");
        ensure!(host_token != client_token, "relay invite: host and client tokens must differ");
        Ok(Self {
            url: url.to_owned(),
            room: room.to_owned(),
            host_token: host_token.to_owned(),
            client_token: client_token.to_owned(),
        })
    }
}

fn valid_room(room: &str) -> bool {
    !room.is_empty()
        && room.len() <= 64
        && room.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= 256 && !token.bytes().any(|b| b.is_ascii_whitespace() || b == b',')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_round_trip_and_rejects_damage() -> Result<()> {
        let invite = RelayInvite {
            url: "wss://relay.example.com/v1/relay".into(),
            room: "home".into(),
            host_token: "ych_hosttoken".into(),
            client_token: "ych_clienttoken".into(),
        };
        let line = invite.encode();
        let back = RelayInvite::parse(&format!(" {line}\n"))?;
        assert_eq!(back.encode(), line);
        assert!(RelayInvite::parse(&line.replace("ych-relay-v1", "ych-relay-v2")).is_err());
        assert!(RelayInvite::parse("ych-relay-v1,ws://relay.example.com/v1/relay,home,a,b").is_err());
        assert!(RelayInvite::parse(&format!("{line},insecure")).is_err());
        Ok(())
    }
}
