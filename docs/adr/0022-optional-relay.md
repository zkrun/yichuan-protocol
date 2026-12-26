# 0022: An optional relay of our own

- Status: accepted (owner, 2026-12-26); replaces the relay entry under
  "Rejected" in ADR-0020 and settles the revisit asked for in ADR-0003
- Date: 2026-12-26

## Context
A host without Tailscale, a public port or a tunnel cannot be reached at all.
ADR-0020 rejected a relay as "a service to run and to trust". Design §2.7 (P6)
keeps the trust small: both ends dial out over WSS, the relay only pairs them.

## Decision
- `ych relay` is optional and self-hosted; we run no public one. Tailscale, an
  open port and `ych up --url` stay the first choices in README and page.
- Key mode only. The pinned mTLS of spec §5.2 runs inside the tunnel. Relay
  tokens only give access to a room, never to a host.
- Relay addresses are `wss://`, or `ws://` on loopback. There is no option to
  allow plain `ws://` elsewhere: it would show the relay token to the network.
- New crate `ych-relay` (depends on ych-auth; used by server, client and cli).
  New dependency `tokio-tungstenite` (brings `tungstenite` and `sha1`, which
  the WebSocket handshake needs), without its TLS features: TLS comes from
  `ych_auth::provider()`. No other new crates.
- Keep ring (ADR-0003): aws-lc-rs would still complicate the musl builds.

## Consequences
The relay sees who connects, when and how much, and can refuse service; it
cannot read or forge requests. It could record the traffic, and without
post-quantum key exchange a future quantum computer might decrypt it. Revisit
when ring offers ML-KEM or aws-lc-rs builds for all our targets.
