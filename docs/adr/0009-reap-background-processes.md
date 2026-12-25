# 0009: Stop leftover background processes by default

- Status: accepted (implementation P1b; supersedes the "orphans keep running" note in spec rev 1)
- Date: 2026-12-14

## Context
Agents often write `cmd &` or `nohup cmd &` in a script. Left running, these
hold pipes, ports and CPU nobody tracks. ghostd stops them and asks for an
explicit job when a server must keep running.

## Decision
When a job's main process exits, the shim sends TERM to what is left in the
job's process group, KILL after the grace period, and reports `stopped: N`.
`exec {keep_background: true}` keeps them: the job then ends only when the
whole group is gone, and `job.signal` / `timeout_ms` still stop all of it.

## Consequences
No silent leaks. Processes that leave the group themselves (`setsid`,
double-forking daemons, `systemctl start`) are not tracked: documented, and
a cgroup-based tracker (P5) can close the gap on Linux.
