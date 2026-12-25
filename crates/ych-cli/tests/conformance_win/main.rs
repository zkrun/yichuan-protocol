#![cfg(windows)]

//! Windows conformance tests (spec §12.3, ADR-0017). Cards add their tests
//! in their own module file; the shared harness is the P2 one
//! (`p2_harness`, integrator-owned, included read-only via `#[path]`).

#[path = "../conformance_p2/p2_harness.rs"]
mod harness;

/// W0-06: Windows CI smoke tests (daemon whoami and hello).
mod smoke;

/// W-02: Windows shim: Job Object, suspended start, command line, pipes, timeout, exit records.
mod argv;

/// W-03: PowerShell dialect, sticky capture, upper-case env names.
mod shell;

/// W-04: `signal_job` outcome and Windows termination.
mod signal;

/// W-05: Private state dir and Windows secret store.
mod secrets;

/// W-05b: Windows file writes: DACL preservation, `mode` → 501, undo.
mod files;

/// W-05c: `host.info` and `disk_free` on Windows.
mod machine;

/// W-06: Windows service and install/uninstall.
mod service;

/// W-07: scheduled-task install, `ych daemonctl` and uninstall.
mod task;
