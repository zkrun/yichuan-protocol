//! Operation registry with effects annotations (spec §8.5).
//!
//! `effects` drives: whether `Idempotency-Key` is required, MCP annotations
//! (P7), and `ych schema`. Add new ops here first.

use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Effects {
    /// No side effects.
    Read,
    /// Side effects; repeating it is harmless.
    Idempotent,
    /// Side effects; must carry `Idempotency-Key` (enforced from P1b).
    Mutate,
}

/// Which side of an op carries raw bytes instead of JSON (spec §5.8).
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Binary {
    /// JSON request and JSON result.
    No,
    /// `application/octet-stream` request body; arguments in the query string.
    Request,
    /// JSON request; `application/octet-stream` result with metadata headers.
    Response,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct OpSpec {
    pub name: &'static str,
    pub effects: Effects,
    /// Allowed HTTP methods.
    pub methods: &'static [&'static str],
    /// Phase in which the op became available.
    pub since: &'static str,
    pub binary: Binary,
}

const POST: &[&str] = &["POST"];

const fn op(name: &'static str, effects: Effects, since: &'static str) -> OpSpec {
    OpSpec { name, effects, methods: POST, since, binary: Binary::No }
}

pub const OP_SPECS: &[OpSpec] = &[
    OpSpec { name: "whoami", effects: Effects::Read, methods: &["GET", "POST"], since: "P1a", binary: Binary::No },
    OpSpec { name: "hello", effects: Effects::Read, methods: &["GET"], since: "P1a", binary: Binary::No },
    op("exec", Effects::Mutate, "P1a"),
    op("job.wait", Effects::Read, "P1a"),
    op("job.get", Effects::Read, "P1a"),
    op("job.output", Effects::Read, "P1a"),
    op("job.list", Effects::Read, "P1a"),
    op("job.signal", Effects::Idempotent, "P1a"),
    op("session.open", Effects::Idempotent, "P1b"),
    op("session.get", Effects::Read, "P1b"),
    op("session.set", Effects::Idempotent, "P1b"),
    op("session.list", Effects::Read, "P1b"),
    op("session.close", Effects::Idempotent, "P1b"),
    // P2 (spec rev 3, §15–§18)
    op("host.info", Effects::Read, "P2"),
    op("job.lines", Effects::Read, "P2"),
    op("fs.stat", Effects::Read, "P2"),
    op("fs.list", Effects::Read, "P2"),
    op("fs.read", Effects::Read, "P2"),
    OpSpec { binary: Binary::Response, ..op("fs.read_bytes", Effects::Read, "P2") },
    op("fs.hash", Effects::Read, "P2"),
    op("fs.write", Effects::Mutate, "P2"),
    op("fs.edit", Effects::Mutate, "P2"),
    op("fs.move", Effects::Mutate, "P2"),
    op("fs.remove", Effects::Idempotent, "P2"),
    op("fs.mkdir", Effects::Idempotent, "P2"),
    op("put.begin", Effects::Idempotent, "P2"),
    OpSpec { binary: Binary::Request, ..op("put.chunk", Effects::Idempotent, "P2") },
    op("put.commit", Effects::Idempotent, "P2"),
    op("put.abort", Effects::Idempotent, "P2"),
    op("hist.list", Effects::Read, "P2"),
    op("hist.get", Effects::Read, "P2"),
    op("undo", Effects::Mutate, "P2"),
    op("journal.verify", Effects::Read, "P2"),
    op("op.get", Effects::Read, "P2"),
    // P3 (spec rev 4, §12.9–§12.12, §19)
    op("job.input", Effects::Mutate, "P3"),
    op("job.screen", Effects::Read, "P3"),
    op("wait", Effects::Read, "P3"),
    // Rev 5 (spec §6.7): the only op for unknown credentials
    op("pair", Effects::Idempotent, "rev 5"),
];

pub fn lookup(name: &str) -> Option<&'static OpSpec> {
    OP_SPECS.iter().find(|op| op.name == name)
}
