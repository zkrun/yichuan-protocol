# 0007: Reject unknown request fields

- Status: accepted
- Date: 2026-12-14

## Context
AI agents hand-write JSON; a typo like `wait_m` silently ignored would wait 0 s
or do something unintended.

## Decision
All request types use `deny_unknown_fields`; the server answers
`400 unknown_field` with `detail.field`. Responses stay open: clients ignore
unknown fields. Compatibility within `/v1/` comes from `hello.features`:
clients only send fields the server advertises.

## Consequences
Typos fail loudly. Newer clients talking to older servers must check features
before using new fields.
