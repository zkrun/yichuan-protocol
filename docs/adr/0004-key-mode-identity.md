# 0004: Key-mode identity and authorization

- Status: accepted
- Date: 2026-12-14

## Context
No PKI: hosts and clients are pinned by public key, like SSH. Rejecting an
unknown client during the TLS 1.3 handshake is racy: the client may already
have sent its request and sees "connection closed" instead of a clear error.

## Decision
- Identity = Ed25519 key in a self-signed cert; fingerprint =
  `SHA256:` + unpadded base64 of SHA-256 over the **certificate DER**
  (no X.509 parsing needed; we never re-issue a cert for the same key).
- TLS 1.3 only. The server requires a client cert and verifies proof of
  possession but accepts any key; the HTTP layer answers every request from an
  unknown key with `401 unauthorized` and its fingerprint in `detail`.
- Clients pin the server fingerprint and ignore names/dates.

## Consequences
Deterministic, actionable errors. Unknown keys can reach the HTTP parser
(same exposure as bearer mode). Regenerating a cert changes the fingerprint.
