# 0017: Windows profile (service account, Job Objects, PowerShell files)

- Status: accepted (#50); item 1 is changed by ADR-0018 (the SCM service is the optional mode)
- Date: 2026-12-19

## Context
ADR-0015 left open job identity, the creation window, cross-session callers,
exit records, liveness, long scripts, breakaway; secrets, owner/mode Linux-only.

## Decision
1. ychd is an SCM service under the host owner's account (password given to
   the SCM at install, never to ych); lockdown commands: that account only.
2. Per job one Job Object `Global\ych-<shim_pid>-<shim_start>` made by
   the shim (an existing name fails); DACL SYSTEM full, account query/
   terminate/synchronize; kill on close, no breakaway. The child starts
   suspended inside it (`PROC_THREAD_ATTRIBUTE_JOB_LIST`, Windows 10+), no
   assign-later path. Name derived from `pid.json`; verify, kill on one handle.
3. `TerminateJobObject` with sentinel exit codes for TERM/KILL, no grace
   period; a self-chosen sentinel is a known limit, no termination record.
4. Liveness: open + zero-timeout wait times out + creation time readable.
5. `sh` always runs from files (`script.ps1` verbatim, `wrap.ps1`, `-File`):
   no length threshold, no quoting of user text. `argv`: `.exe`/`.com` only.
6. Breakaway retried only if the shim's `CreateProcessW` is access denied.
7. Private = DACL for account, SYSTEM, Administrators; the protected bit
   is only on the state root (new roots get the fixed DACL; existing roots
   are validated per ACE and refused, unchanged, on extra allow ACEs);
   writes keep the replaced file's DACL (`ReplaceFileW`); `mode` is `501`.
8. CI: a `windows` job in `check.yml` (one Actions run covers both).

## Consequences
Normative: spec §12.3. GUI programs are invisible, INT/HUP do nothing, a dead
shim takes its job down, no directory fsync; P3 features later.
