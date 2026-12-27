# 0025: macOS as a host

- Status: accepted (owner, 2026-12-27)
- Date: 2026-12-27

## Context
The client has always compiled on macOS. The daemon did not work there: without `/proc` it
could not identify a process, so jobs were not cleaned up and could not be found again after
a restart. The owner wants agents to connect to a Mac, but nobody in the project has one.

## Decision
- A process is its pid and the start time that the kernel recorded, read through libproc.
  Members of a process group come from `proc_listpgrppids`, exits from `waitid` with
  `WNOWAIT`. No new dependency; the calls are in `ych-platform/src/proc/macos.rs`.
- What was limited to Linux without needing it (registered secrets, the sudo helper, stdin
  pipes) covers every Unix.
- `host.info` reads the system's own tools by full path.
- The environment of a session comes from the login shell of the account, which is zsh unless
  it uses bash. Scripts still run in bash.
- Not in this version: terminal jobs (their sessions need pidfds) and seeing that a job
  waits for input (needs `/proc`). `hello.features` leaves out `pty`.
- The full test suite runs on macOS in CI and must pass to merge.

## Consequences
- Tested on CI runners only. The documentation says that macOS is experimental until
  somebody has used it on a real Mac.
- macOS keeps programs away from Desktop, Documents, Downloads and other private places
  unless the owner grants them access; ych cannot do that for them.
