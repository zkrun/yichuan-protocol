# 0012: Journal, CAS and mutation keys on disk

- Status: accepted (owner delegated the decision to the integrator, 2026-12-15; revised after the #19 review)
- Date: 2026-12-15

## Context
File changes must be undoable, auditable and safe to retry (ADR-0008),
even if the daemon dies between any two steps.

## Decision
Under `state_dir` (files 0600, directories 0700):
- `journal/journal.jsonl` + `head`: hash chain (spec §17.1), masked paths only.
- `journal/ops/<seq>.json`: unmasked `path`/`to` of a file change, for
  recovery and undo; never returned to clients.
- `journal/keys/<scope>-<op>-<key>.json`: key binding of a non-exec
  mutation (`reserved` → `prepared` with the full result → `done`, or
  `unknown`); `scope` hashes the identity like `jobs/exec/`. Exec keeps
  its P1b index.
- `cas/sha256/<2 hex>/<64 hex>`: pre-images ≤ 10 MiB, LRU above 1 GiB.
- `xfer/<xfer>.json`; data in `.ych-<xfer>.part` next to the target
  (Windows: in a private staging directory, spec §12.3 "Files").
- Step order (spec §17.1): reserve → locks → compute + CAS → `begin` →
  ops file + `prepared` → act → `end` → finish key. Nothing changes on disk
  before the ops file exists, and every result is stored before acting,
  so recovery decides each operation from current file states alone and
  replays return the original result.
Server code reaches it only through `journal.rs` hooks (P2-05). No pruning in rev 3.

## Consequences
Retries never repeat a file change; an undeterminable crash outcome is
reported as `unknown`, not guessed. Tampering is detected, not prevented.
