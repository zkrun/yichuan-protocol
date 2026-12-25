# 0005: A per-job shim supervises each job

- Status: accepted
- Date: 2026-12-14

## Context
Jobs must survive daemon restarts, and output must be one combined log that
still knows which bytes came from stderr. If the child writes files directly
(belay's design) the streams cannot be tagged; if the daemon reads pipes, a
daemon restart breaks them.

## Decision
The daemon spawns `ych shim <jobdir>` in its own process group. The shim is the
child's parent: it copies stdout/stderr into `out.log` + `idx.log`, enforces
`timeout_ms` (TERM, 5 s, KILL), and writes `exit.json` atomically. The daemon
derives job state from the directory: exit.json → final; shim alive
(pid + start time) → running; otherwise `lost`.

## Consequences
Real exit codes/signals and tagged output with no daemon in the data path.
Cost: one small process per running job. Windows needs its own shim (P4).
