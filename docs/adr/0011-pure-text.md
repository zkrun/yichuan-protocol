# 0011: Share pure text processing in ych-text

- Status: accepted (merged with W0-01, 2026-12-15)
- Date: 2026-12-15

## Context
The shim must mask secrets before writing logs. The daemon renders bounded
views and will verify file encodings in P2. Both need deterministic tests
without a running daemon or access to real secrets.

## Decision
Introduce ych-text with no I/O or async runtime. Callers supply tagged log
bytes, secrets, scope and host key. Reuse ych-proto's ViewMode.
Use regex for credential and diagnostic matching, hmac with sha2 for the
keyed SHA-256 placeholder IDs in ADR-0006. Defer codec dependencies to P2.

## Consequences
The shim and server can share identical rules and run the same vectors.
W0-01 exposes signatures only. Wire callers in subsequent cards after
the implementations pass their vectors.
