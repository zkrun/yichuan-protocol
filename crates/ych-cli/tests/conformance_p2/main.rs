//! P2 acceptance slots (W0-02). Each card replaces its `unimplemented!` with
//! assertions that cite the spec, then removes `#[ignore]`. Never count an
//! empty test as green (docs/tasks/README.md rule 2). Put each card's tests and
//! private helpers in that card's module file (`conformance_p2/<mod>.rs`); the shared harness is `p2_harness`.

mod p2_harness;

/// P2-01: bearer listener, tokens, host ID (spec §5.9, §6.6, §8; ADR-0010).
mod bearer;

/// P2-03: fs read ops (spec §15.1–§15.3, §14).
mod fs_read;

/// P2-04: fs write/edit and placeholders (spec §15.4–§15.7, ADR-0006).
mod fs_write;

/// P2-05: journal, CAS, hist, undo (spec §17.1–§17.3, ADR-0012).
mod journal;

/// P2-06: resumable transfers (spec §16).
mod transfer;

/// P2-07: op.get and pending (spec §7.1, design §3.11).
mod pending;

/// P2-08: lockdown, panic, unlock (spec §17.4).
mod lockdown;

/// P2-09: host.info (spec §18.3).
mod machine;

/// P2-11: job.lines (spec §12.8, §13.2 region starts).
mod lines;

/// The core profile: docs/client.md and examples/python (spec §1.1, §1.2).
mod core_client;

/// Pairing codes (spec §6.7, ADR-0020).
mod pairing;

/// Contract checks that hold before any P2 card lands (W0-02).
mod contract;

/// P2-12: JSON field state checkpoints (spec §13.2 JSON field state).
mod json_state;
