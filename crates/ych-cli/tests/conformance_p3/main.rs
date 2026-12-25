//! P3 acceptance slots (W0-04, spec rev 4). Each card replaces its
//! `unimplemented!` with assertions that cite the spec, then removes
//! `#[ignore]`. Never count an empty test as green (docs/tasks/README.md rule
//! 2). Put each card's tests and private helpers in that card's module file;
//! the shared harness is the P2 one (`p2_harness`, integrator-owned).

#[path = "../conformance_p2/p2_harness.rs"]
mod p2_harness;

/// Contract checks that hold before any P3 card lands (W0-04).
mod contract;

/// P3-01: stdin, job.input, input log, op.get by job (spec §12.9, §7, §17.1).
mod input;

/// P3-03: awaiting_input for pipe jobs (spec §12.10; acceptance C1, C3).
mod awaiting;

/// P3-04: terminal jobs on tmux (spec §12.12, ADR-0016; acceptance C2 part).
mod pty;

/// P3-05: job.screen and the terminal prompt row (spec §12.11, §12.10 3(a)).
mod screen;

/// P3-06: machine-side wait (spec §19).
mod wait;

/// P3-07: CLI `ych in`, `ych screen`, `ych wait` conditions, exec flags, pending.
mod cli;
