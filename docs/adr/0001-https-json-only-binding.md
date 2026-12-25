# 0001: HTTPS + JSON is the only binding

- Status: accepted
- Date: 2026-12-14

## Context
The assistant platform can inject `Authorization: Bearer` per domain, but only
into HTTPS requests. Cloudflare Tunnel, a future WSS relay and MCP are all HTTP.
v1 has no server push (long-poll only). Sandbox SOCKS5 is effectively TCP-only.

## Decision
`POST /v1/<op>` (plus `GET` for whoami/hello) over TLS, JSON bodies. Binary
data only in three dedicated ops with raw bodies. No custom framing, no QUIC,
no CBOR, no SSH channel.

## Consequences
curl-debuggable; one binding to secure and test. Streaming (PTY live) would need
NDJSON responses later (reserved). Per-request header overhead is negligible.
