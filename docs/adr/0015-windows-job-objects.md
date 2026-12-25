# 0015: Platform interface; Windows direction (Job Objects)

- Status: accepted for the interface and direction; Windows details in ADR-0017
- Date: 2026-12-18

## Context
Process start, signals, liveness, the shell dialect and group cleanup were
Linux code in ych-platform and ych-server. Windows (P4) has no process
groups, no POSIX signals, no tree-wide graceful stop without a shared
console, and object names and access checks that differ per session.

## Decision
- `ych_platform::os::Os` is the interface; ych-server calls only `os::*`
  for these. Linux keeps its behaviour (ADR-0005, ADR-0009).
- Windows direction: the daemon runs as a service; each shim puts its
  child into a Job Object before the child runs any code and owns the job
  until cleanup ends; `Kill` and `Term` → `TerminateJobObject` (forced),
  `Int` and `Hup` are not delivered; `login_environment()` is false;
  PowerShell is the shell; `windows-sys` is the only new dependency
  (Windows targets).
- Not decided here: job identity and naming in `pid.json`, failures
  between process creation and job assignment, which callers may signal
  or `panic` across sessions and how failure is reported, exit records for
  terminations, long-script files. The W-00 contract settles them: ADR-0017
  and spec §12.3 (`docs/tasks/W-00-windows-profile.md`).

## Consequences
Windows work stays in ych-platform except the server pieces each W card
names (W-03 environment, W-04 signals and panic, W-05 secrets, W-06 service).
The service stop bridge is plain std: ych-platform exposes `ServiceCtl`
(`on_stop` callback registration, `set_ready`, `set_stopped`) and
ych-server's callback sends on a Tokio watch channel there, so ych-platform
never depends on Tokio.
