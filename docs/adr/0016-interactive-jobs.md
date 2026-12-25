# 0016: Interactive jobs: input log, daemon-side prompt detection, per-job tmux

- Status: proposed (W0-04, revised after reviews 1–3)
- Date: 2026-12-18

## Context
P3 adds stdin, `job.input`, `awaiting_input` and terminal jobs. The shim
outlives the daemon (ADR-0005), a replay must never type twice, every
accepted call needs one durable journal event, secret values stay out of
logs, argv, environments and screens, and tmux 3.2a (oci) reports no signals.

## Decision
- `job.input` under `input.lock`: stage in `input.jsonl` (`after_seq`),
  journal, then `input.commit`; the shim delivers only committed records.
  Recovery commits a staged record only on an event at or below the
  published head (fsynced), appends one only if none exists, else waits.
- Terminal text goes through `tmux load-buffer -` (stdin) and
  `paste-buffer -d -r`. Screens are masked on rows joined across possible
  wraps with ~64 KiB of context rows above (tmux keeps that much more
  history), then the context is dropped. `awaiting_input`: one bounded
  evaluation (4 KiB of log found by size, `/proc`, capture; 300 ms) per tick.
- `pty` jobs: one tmux server per job, started with exactly the job's
  environment; the pane runs `ych pty-gate`, which records the status and
  stays until released after cleanup. A pidfd does not reserve a pid, so a
  process is a member only if an anchor (gate or pinned member, same start
  time and session id) is present after it was read; signals go through
  members' pidfds. tmux ≥ 3.2 and pidfd, else `501` before a job id.

## Consequences
Restart-safe input and screens without daemon memory; terminal jobs need tmux.
