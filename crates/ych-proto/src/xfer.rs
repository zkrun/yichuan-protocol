//! Resumable upload contracts (spec §16). Downloads use `fs.hash` and
//! `fs.read_bytes`; their resume state is the client's part file.
use serde::{Deserialize, Serialize};

/// Chunk size the server assigns in rev 3. Every chunk but the last is exactly this long.
pub const PUT_CHUNK: u64 = 1024 * 1024;
/// Incomplete uploads idle for longer than this may be deleted.
pub const PUT_IDLE_EXPIRY_MS: u64 = 24 * 60 * 60 * 1000;

/// `untrusted` of put results (spec §14.5).
pub const BEGIN_UNTRUSTED: &[&str] = &["path"];
pub const COMMIT_UNTRUSTED: &[&str] = &["path"];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutBeginArgs {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    pub size: u64,
    /// SHA-256 of the complete content, lowercase hex.
    pub sha256: String,
    /// Permission bits for a new file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Create missing parent directories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parents: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutBeginResult {
    /// Deterministic: equal for equal (identity, absolute path, size, sha256).
    pub xfer: String,
    pub path: String,
    pub chunk: u64,
    /// Number of chunks, `ceil(size / chunk)`.
    pub chunks: u64,
    /// Received chunk index ranges, `[start, end)`, ascending, non-overlapping.
    pub have: Vec<[u64; 2]>,
    /// The target already has this content; nothing to send or commit.
    pub done: bool,
    pub untrusted: Vec<String>,
}

/// Query string of `POST /v1/put.chunk?xfer=<id>&index=<n>` (spec §5.8).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutChunkQuery {
    pub xfer: String,
    pub index: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutChunkResult {
    pub xfer: String,
    pub index: u64,
    /// Chunks received so far, including this one.
    pub received: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutCommitArgs {
    pub xfer: String,
    /// Condition on the target being replaced (spec §15.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_match: Option<crate::fs::IfMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutCommitResult {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutAbortArgs {
    pub xfer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutAbortResult {
    pub aborted: bool,
}
