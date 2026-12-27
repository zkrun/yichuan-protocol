# 0018: Windows install without a password (S4U scheduled task)

- Status: accepted (#86); effect on saved credentials is checked in the W-07 acceptance
- Date: 2026-12-25
- Changes ADR-0017 item 1: the SCM service becomes the optional mode
- Decision 3 is replaced by ADR-0023

## Context
A service that runs as a user needs that user's password. Most Windows users sign in to a
Microsoft account with a PIN and do not know it, and a changed password breaks the service.
On the owner's laptop the W-06 service cannot log on (event 7038). Longer than usual: the
owner asked for the facts and their sources here.

| Fact about S4U scheduled tasks | Basis |
|---|---|
| No password is stored; "no access to either the network or to encrypted files" | Microsoft [1]; measured (PR #86): listening on loopback and outbound TCP work, so "network" means logging on to other machines as the user |
| An administrator registers one for their own account without a password; another account's password is needed for that account; `HighestAvailable` needs an elevated process; the account needs the batch logon right, which Administrators have | Microsoft [2] |
| Works on Windows Server 2025 with a local account: registers without a password, runs elevated in session 0 with the user's profile; a shim-like child leaves the task's job (limit flags `0x1000`) and survives the end of the task; nested Job Objects work | measured, PR #86 (one-off probe script, commit `48031f6`) |
| Works for a Microsoft account that signs in with a PIN only | measured on Windows 11 10.0.26300 (PR #86, comment 8055511996), same results as above; also one user report [3]; no Microsoft statement found |
| The task's job lets children leave | measured `0x1000` on both machines; two projects measured `0x0`, breakaway refused [4][5]; cause unknown, so ychd checks at startup (Decision 3); Windows 10 not measured |
| `RestartOnFailure` ignores a non-zero exit | measured (one run after exit 3 in 170 s), also [6]; a one-minute repetition did start it again |
| Default priority 7 is below normal, and children inherit it | Microsoft [7] |
| S4U and DPAPI: a Windows 10 2004 bug in which S4U damaged DPAPI keys was fixed in KB4598291 (2021) | Microsoft [8] |
| S4U still breaks saved credentials on a Microsoft account with a PIN | one user's suspicion in 2026, unproven [3]; recovery needed the account password |

## Decision
1. `install.ps1` defaults to `-Mode Task`: task `\ych`, S4U, highest run level, the owner's
   own account, never LocalSystem. `-Mode Service` keeps the W-06 service.
2. A boot trigger plus a one-minute repetition with `IgnoreNew` replace `RestartOnFailure`;
   no time limit; battery and idle stops off; priority 5.
3. Shims keep the ADR-0017 rule: outside every job or not at all. ychd refuses to start in a
   job that forbids breakaway, so a wrong assumption shows at install, not at the first job.
4. A named event replaces the SCM stop. `service.json` records the mode; the identity check
   reads the task's principal and `--daemon-config`, and never falls back to the other mode.

## Consequences
- One elevated command installs; password and PIN changes do not matter.
- The daemon needs none of what S4U lacks, but **jobs do**: Git Credential Manager, `gh`, saved
  browser sessions, mapped drives and other DPAPI or Windows-identity logons fail in them.
  Tokens in files, SSH keys in files and `ych secret` work. Who needs the rest uses `-Mode Service`.
- If DPAPI is damaged after all, recovery needs one sign-in with the account password, so the
  owner should know or reset it before installing. This is documented, not solved.
- Jobs run elevated, as in service mode. The binary and config are writable by the account
  without elevation, so that account's programs can gain elevation through ychd (already so in W-06).
- Rejected: LocalSystem or a SYSTEM launcher; a task that runs only while signed in (nothing
  before sign-in, ends at sign-out). Fallback for machines where children cannot leave the
  job: the task runs a supervisor that restarts the daemon inside the same job; it needs a new contract.

[1]: https://learn.microsoft.com/en-us/windows/win32/api/taskschd/ne-taskschd-task_logon_type
[2]: https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks
[3]: https://blog.lhotka.net/2026/10/08/Remote-Control-Server-Password-Logon
[4]: https://github.com/runkids/skillshare/pull/343
[5]: https://github.com/maccavelli/go-selfupdate-lib/issues/6
[6]: https://github.com/erikdarlingdata/PerformanceMonitor/issues/9184
[7]: https://learn.microsoft.com/en-us/windows/win32/taskschd/tasksettings-priority
[8]: https://support.microsoft.com/en-us/topic/february-2-2021-kb4598291-os-builds-19041-789-and-19042-789-preview-6a766199-a4f1-616e-1f5c-58bdc3ca5e3b
