# 0014: Byte reads refuse registered secrets

- Status: accepted (owner delegated the decision to the integrator, 2026-12-15; W0-02)
- Date: 2026-12-15

## Context
Spec §14.1 masks registered secrets everywhere, including raw reads. A
download must be byte-exact to match `fs.hash`, so it cannot mask. Files
fetched with `ych get` land in the agent's workdir, one `cat` away from
its context, so leaving downloads unmasked would undo §14.1.

## Decision
`fs.read_bytes` returns exact bytes but refuses (`403 forbidden`,
`detail.reason: "registered_secret"`) any range that overlaps an
occurrence of a registered candidate, checking `L−1` bytes on each side.
There is no override, also not for admin. Pattern matches (API keys,
private keys found by pattern) are not checked: byte reads stay exact.
Hashes are not masked.

## Consequences
Downloading a file that holds a registered secret fails at the chunk that
contains it; copy such files on the host instead (`ych x … cp`).
Pattern-only secrets in downloaded files are exposed, as with any
`exec cat`; registered secrets are the protected set (spec §4 item 4).
