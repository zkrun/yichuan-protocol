//! Compact relay invite for the host (`ych up --relay` / `ych pair --relay`).
//!
//! Format: `ych-relay-v1,<url>,<room>,<host_token>,<client_token>[,insecure]`.
//! The invite is for the host only. Pairing codes sent to a client never
//! include `host_token`.

use anyhow::{Result, bail, ensure};

use crate::validate_relay_url_with;

const PREFIX: &str = "ych-relay-v1";

/// Host-side invite. Do not Debug-print: it holds both role tokens.
#[derive(Clone)]
pub struct RelayInvite {
    pub url: String,
    pub room: String,
    pub host_token: String,
    pub client_token: String,
    pub allow_insecure_ws: bool,
}

impl std::fmt::Debug for RelayInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayInvite")
            .field("url", &self.url)
            .field("room", &self.room)
            .field("allow_insecure_ws", &self.allow_insecure_ws)
            .finish_non_exhaustive()
    }
}

fn valid_room(room: &str) -> bool {
    !room.is_empty()
        && room.len() <= 64
        && room.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= 200 && token.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

impl RelayInvite {
    pub fn encode(&self) -> String {
        let mut out = format!("{PREFIX},{},{},{},{}", self.url, self.room, self.host_token, self.client_token);
        if self.allow_insecure_ws {
            out.push_str(",insecure");
        }
        out
    }

    pub fn parse(text: &str) -> Result<Self> {
        let fields: Vec<&str> = text.trim().split(',').collect();
        let (url, room, host_token, client_token, allow) = match fields.as_slice() {
            [PREFIX, url, room, host, client] => (*url, *room, *host, *client, false),
            [PREFIX, url, room, host, client, "insecure"] => (*url, *room, *host, *client, true),
            [tag, ..] if *tag != PREFIX => bail!("not a relay invite, or one from a newer version of ych"),
            _ => bail!("not a relay invite: expected ych-relay-v1 and four more fields"),
        };
        ensure!(!url.contains(','), "relay invite: invalid url");
        validate_relay_url_with(url, allow).map_err(|_| anyhow::anyhow!("relay invite: invalid relay url"))?;
        ensure!(valid_room(room), "relay invite: invalid room name");
        ensure!(valid_token(host_token) && valid_token(client_token), "relay invite: invalid token");
        ensure!(host_token != client_token, "relay invite: host and client tokens must differ");
        Ok(Self {
            url: url.to_owned(),
            room: room.to_owned(),
            host_token: host_token.to_owned(),
            client_token: client_token.to_owned(),
            allow_insecure_ws: allow,
        })
    }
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
            allow_insecure_ws: false,
        };
        let line = invite.encode();
        let back = RelayInvite::parse(&format!(" {line}\n"))?;
        assert_eq!(back.encode(), line);
        assert!(RelayInvite::parse(&line.replace("ych-relay-v1", "ych-relay-v2")).is_err());
        assert!(RelayInvite::parse("ych-relay-v1,ws://relay.example.com/v1/relay,home,a,b").is_err());
        let insecure = RelayInvite { url: "ws://relay.example.com/v1/relay".into(), allow_insecure_ws: true, ..invite };
        assert!(RelayInvite::parse(&insecure.encode()).is_ok());
        Ok(())
    }
}
