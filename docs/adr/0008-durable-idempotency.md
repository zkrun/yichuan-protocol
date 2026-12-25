# 0008: Durable de-duplication via Idempotency-Key in job metadata

- Status: accepted (implementation P1b)
- Date: 2026-12-14

## Context
A mutating request whose answer is lost (disconnect, sandbox kills the CLI)
must be safe to resend. An in-memory key cache is lost on daemon restart.
ghostd solves this by letting the client choose the job id.

## Decision
The server stores the request's `Idempotency-Key` and a hash of its body in
the job's `meta.json` and keeps a key → job index on disk. Same key + same
body → the existing job's result (waiting as usual). Same key + different
body → `422`. Key reuse while the first request is still being accepted →
`409`. Job ids stay short (`j41`) for the AI. `op.get {key}` looks a key up.

## Consequences
De-duplication survives daemon restarts and lives as long as the job record.
Index cleanup follows job retention.
