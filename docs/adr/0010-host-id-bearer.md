# 0010: Host ID check in bearer mode

- Status: accepted (implementation P2)
- Date: 2026-12-14

## Context
In key mode the client pins the host's public key end to end. In bearer mode
TLS ends at Cloudflare, so a misrouted hostname or a re-imaged machine would
answer without the client noticing.

## Decision
ychd creates a random `host_id` on first start (state dir). `whoami` and
`hello` return it; the client stores it per host and sends
`Ych-Expected-Host: <id>` on every request. On mismatch the server answers
`409 host_mismatch` and runs nothing. Key mode may omit the header.
Cloning a machine's state dir clones the id: re-imaging tools should delete it.

## Consequences
"Wrong machine" becomes a hard error in bearer mode. Resetting the state dir
changes the id, so clients must re-learn it deliberately (`ych hosts --relearn`).
