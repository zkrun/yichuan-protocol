# 0006: Redaction placeholders with stable ids

- Status: accepted (implementation P1b/P2)
- Date: 2026-12-14

## Context
Secrets must never enter the AI's context or logs, including through
`ych cat .env`, but the AI must still be able to edit lines containing them.

## Decision
Pattern redaction is on for all AI-facing text including `fs.read`.
Placeholders are `[REDACTED:<id>]`, id = first hex chars of
HMAC-SHA256(host key, path ‖ 0 ‖ value), lengthened on collision. `fs.edit`
restores placeholders in `old`, keeps the original value for placeholders in
`new`, and rejects ids not present in the same file. New secrets are written
via `[SECRET:name]`. `redact:false` (CLI `--raw`) is admin-only, journaled,
and still masks registered secrets.

## Consequences
The AI can edit around secrets without seeing them. Values cannot move between
files via edits. Design details: docs/design/设计与计划.md §3.7.1.
