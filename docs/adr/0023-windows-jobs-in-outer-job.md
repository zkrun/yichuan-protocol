# 0023: Windows jobs run even when they cannot leave an outer Job Object

- Status: accepted (owner, 2026-12-27)
- Date: 2026-12-27
- Replaces ADR-0018 decision 3 and the "never inside it" part of ADR-0017 item 6

## Context
Shims had to run outside every Job Object, or not at all, so that a restart of
ychd never ends a job. On one user's Windows machine (2026-12-27) the task install
succeeded and ychd started, but every job failed with 126 "shim inside an
inherited job": breakaway left the task's job, not a job around it. What creates
that job is not known. The only way out was `-Mode Service`, which needs the
account password; the owner requires an install without one.

## Decision
- The shim still asks for breakaway first, so nothing changes where it works.
- If Windows denies it, or an enclosing job keeps the shim, the shim runs there.
  ychd logs this once and no longer refuses to start.
- The debug switch `YCH_TEST_SHIM_IN_JOB` is gone. Cargo's Job Object forbids
  breakaway, so the Windows tests now take the same path as release builds.

## Consequences
- On such machines, stopping or restarting ychd may end running jobs. They are
  reported as `lost`, never as finished.
- Each job still has its own Job Object: timeout, kill and cleanup are unchanged.
- An outer job with UI limits cannot hold nested jobs; there a job still fails
  with 126. Whether Task Scheduler restarts ychd at once while old jobs still run
  in the task's job has not been measured. Revisit if either is seen.
