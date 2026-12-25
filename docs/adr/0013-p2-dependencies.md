# 0013: Dependencies for P2

- Status: accepted (owner delegated the decision to the integrator, 2026-12-15; W0-02)
- Date: 2026-12-15

## Context
P2-02 must decode and re-encode GBK, GB18030 and UTF-16 exactly. Writing
these codecs by hand is error-prone. Journal, CAS and transfers need
SHA-256 in the server and client.

## Decision
- Add `encoding_rs` to ych-text only (WHATWG codecs: GBK, GB18030,
  UTF-16LE/BE; no unsafe in our code). Spec §15.2 refers to its behaviour.
- `sha2` (already in the tree via ych-auth and ych-text) may be a direct
  dependency of ych-server, ych-client and ych-cli tests.
- Randomness for tokens and host_id comes from the existing rustls/ring
  provider (`SecureRandom`); no `rand` crate.
- `nix` may enable its `fs` feature for statvfs (host.info, disk space).
No other new crates in P2 without another ADR.

## Consequences
Encoding behaviour follows the WHATWG standard, including its GBK quirks
(e.g. 0x80 ↔ €). Shift-JIS, EUC-KR and other legacy code pages stay
unsupported and read as `encoding_mismatch`.
