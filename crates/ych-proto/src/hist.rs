//! Journal, undo and op lookup contracts (spec §7.1, §17, ADR-0012).
use serde::{Deserialize, Serialize};

use crate::{ErrorCode, JobExit, JobState, View};

/// `prev` of the first journal line.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// State value meaning "the path did not exist" in `pre`/`post`.
pub const HASH_ABSENT: &str = "absent";
/// State value meaning "a directory" in `pre`/`post` (contents not tracked).
pub const HASH_DIR: &str = "dir";
/// State value for anything else (symlink, device, socket): never undoable.
pub const HASH_OTHER: &str = "other";

/// `untrusted` of journal results (spec §14.5).
pub const HIST_LIST_UNTRUSTED: &[&str] =
    &["entries[].by", "entries[].path", "entries[].to", "entries[].cmd", "entries[].note"];
pub const HIST_GET_UNTRUSTED: &[&str] =
    &["entries[].by", "entries[].auth", "entries[].path", "entries[].to", "entries[].cmd", "entries[].note"];
pub const UNDO_UNTRUSTED: &[&str] = &["path"];
/// Longest `cmd` or `note` kept in a journal line, in Unicode characters.
pub const MAX_JOURNAL_TEXT: usize = 200;
/// CAS keeps pre-images up to this size; larger changes are not undoable.
pub const CAS_MAX_FILE: u64 = 10 * 1024 * 1024;
pub const CAS_MAX_TOTAL: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Written before a change; carries the intended `post`.
    Begin,
    /// Outcome of the `begin` line named by `ref`.
    End,
    /// A complete record with no separate outcome (raw reads, lockdown, exec acceptance).
    #[default]
    Event,
}

/// One line of `journal.jsonl`. The line's bytes, not this struct, are hashed.
/// Values are masked before writing (spec §14.1); `cmd` and `note` are shortened.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalEntry {
    pub seq: u64,
    /// Unix milliseconds.
    pub t: u64,
    /// Lowercase hex SHA-256 of the previous line without its newline.
    pub prev: String,
    /// Client name (`name=` / token name), or `local` for host-only commands.
    pub by: String,
    /// `key:SHA256:…`, `bearer:<token name>` or `local`.
    pub auth: String,
    pub op: String,
    pub phase: Phase,
    /// For `end`: the `begin` sequence it completes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#ref: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Destination of `fs.move` (masked like `path`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// State of `path` before / after: SHA-256, `absent`, `dir` or `other`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post: Option<String>,
    /// The pre-image of `path` is stored in CAS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas: Option<bool>,
    /// State of `to` before / after a move, and whether its pre-image is in CAS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_pre: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_post: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_cas: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<JobState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<JobExit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    /// Outcome found during startup recovery, not observed directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered: Option<bool>,
    /// Recovery found neither the `pre` nor the `post` state: the outcome is
    /// unknown and the operation is never repeated (spec §17.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_of: Option<u64>,
    /// `fs.remove {recursive: true}` (spec §17.1, §17.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recursive: Option<bool>,
    /// Pattern redaction was off for this read (spec §14.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<bool>,
    /// `job.input` (rev 4, spec §17.1): record number in the job's input log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<u64>,
    /// `job.input`: item kinds in order (`text`, `line`, `secret`, `key`, `eof`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<String>>,
    /// `job.input`: total bytes of `text` and `line` items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistListArgs {
    /// Only operations with `seq` below this (from `next`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Only operations whose `path` or `to` equals this absolute path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

pub const DEFAULT_HIST_LIMIT: u32 = 20;
pub const MAX_HIST_LIMIT: u32 = 100;

/// One operation: a `begin` merged with its `end`, or one `event`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistItem {
    pub seq: u64,
    pub t: u64,
    pub by: String,
    pub op: String,
    /// Absent while the outcome is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<JobState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<JobExit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub undoable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undone_by: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistListResult {
    pub entries: Vec<HistItem>,
    /// Pass as `before` for older entries; absent at the start of the journal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<u64>,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistGetArgs {
    pub seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistGetResult {
    /// The operation's lines in journal order (`begin`/`end`, or one `event`).
    pub entries: Vec<JournalEntry>,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndoArgs {
    /// `seq` of the operation to revert (its `begin`).
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoResult {
    /// The undo's own journal sequence.
    pub seq: u64,
    pub undone: u64,
    pub path: String,
    /// Content hash after the undo, or `absent`.
    pub sha256: String,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpGetArgs {
    pub key: String,
    /// Required when the caller used the key with more than one op (§7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    /// Rev 4: look a `job.input` key up in this job's input log (§7.1, §12.9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    /// Rendering of `result.out.view` when the op is `exec`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<View>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OpState {
    /// Accepted; the outcome is not recorded yet. Ask again; do not resend.
    Pending,
    /// Completed; `result` is what the original request returned
    /// (for `exec`, the job's current JobResult).
    Done,
    /// A crash left the outcome undeterminable (spec §17.1). Inspect the
    /// target yourself; the server will not run the request again.
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpGetResult {
    pub key: String,
    pub op: String,
    pub state: OpState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// The op's `untrusted` paths, prefixed with `result.`.
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalVerifyArgs {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalFault {
    /// 1-based line number in journal.jsonl (0 for the head file).
    pub line: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// `json`, `seq`, `prev` or `head`.
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalVerifyResult {
    pub ok: bool,
    pub lines: u64,
    /// First fault found, in file order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault: Option<JournalFault>,
}
