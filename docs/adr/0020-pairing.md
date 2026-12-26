# 0020: Pairing codes

- Status: accepted (owner, 2026-12-25)
- Date: 2026-12-25

## Context
`ych enroll` needs SSH with a key and password-free sudo from the agent's
machine. Sandboxes have neither. Copying a long-lived token into a chat instead
leaves a working credential in the transcript.

## Decision
- The owner runs a host-local command that prints a **pairing code**: address,
  pinned fingerprint, `host_id` and a random secret, valid once and for minutes.
- The client makes its own credential (key or token) and calls `pair` **with
  it**; the host records its fingerprint or hash. No answer ever carries a
  secret, so after a lost reply `whoami` tells whether pairing worked.
- `pair` is the only op an unknown client may call. The secret has 256 bits, so
  guessing needs no rate limit. The check that needs no lock comes first. A
  connection of an unknown client ends with its first request, even a reset one.
- The code is consumed before the credential is stored: a crash in between
  costs a new code, never a second use.
- The code is plain text, not base64, so the owner sees where it leads.
- Pairings, and the token commands, change files under one lock. `enroll.sh`
  does not take it: do not enroll and pair at the same moment.

- `ych up` runs `enroll.sh` on the host itself, where sudo can ask for its
  password, and then does what `ych pair` does. One installer, two ways in.

## Rejected
- Handing out the credential itself, even with an expiry: it stays valid for
  whoever reads the chat first, and nobody notices.
- Our own relay: a service to run and to trust. (Since then accepted as an
  option: ADR-0022.)

## Consequences
One unauthenticated op more. Whoever gets the code first is in: the real agent
then fails to join, which is the sign to revoke. Spec rev 5.
