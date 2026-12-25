//! File operation contracts (spec §15, ADR-0006, ADR-0014).
//!
//! Paths are UTF-8 with `/` separators. Relative paths resolve against the
//! named session's cwd (default `main`, home if the session does not exist).
use serde::{Deserialize, Serialize};

/// `sha256` of the current file, or [`IF_MATCH_ABSENT`] to require that the
/// path does not exist yet.
pub type IfMatch = String;
pub const IF_MATCH_ABSENT: &str = "absent";

/// Largest file `fs.read`, `fs.write` and `fs.edit` process as text (spec §15.3).
pub const MAX_TEXT_FILE: u64 = 16 * 1024 * 1024;
/// Default and maximum `fs.read` text bytes per call.
pub const DEFAULT_READ_BYTES: u64 = 64 * 1024;
pub const MAX_READ_BYTES: u64 = 1024 * 1024;
/// Default and maximum `fs.read_bytes` length per call.
pub const DEFAULT_RANGE_BYTES: u64 = 1024 * 1024;
pub const MAX_RANGE_BYTES: u64 = 4 * 1024 * 1024;
/// `fs.hash` bounds: chunk size range, chunks per call, bytes per call.
pub const MIN_HASH_CHUNK: u64 = 64 * 1024;
pub const MAX_HASH_CHUNK: u64 = 64 * 1024 * 1024;
pub const MAX_HASH_CHUNKS: u64 = 10_000;
pub const MAX_HASH_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// `fs.list` page size default and maximum.
pub const DEFAULT_LIST_LIMIT: u32 = 200;
pub const MAX_LIST_LIMIT: u32 = 1000;
/// Maximum UTF-8 bytes of the diff returned by `fs.edit`.
pub const MAX_DIFF_BYTES: usize = 4000;

/// `untrusted` of each result (spec §14.5). Every other string field is a
/// server-generated fixed format (hash, enum, number, id).
pub const STAT_UNTRUSTED: &[&str] = &["path", "link"];
pub const LIST_UNTRUSTED: &[&str] = &["path", "entries[].name", "next"];
pub const READ_UNTRUSTED: &[&str] = &["path", "text"];
pub const HASH_UNTRUSTED: &[&str] = &["path"];
pub const WRITE_UNTRUSTED: &[&str] = &["path"];
pub const EDIT_UNTRUSTED: &[&str] = &["path", "diff"];
pub const MOVE_UNTRUSTED: &[&str] = &["from", "to"];
pub const REMOVE_UNTRUSTED: &[&str] = &["path"];
pub const MKDIR_UNTRUSTED: &[&str] = &["path"];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileType {
    File,
    Dir,
    Symlink,
    Other,
}

/// Wire names of text encodings (spec §15.2).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum TextEncoding {
    #[serde(rename = "utf-8")]
    Utf8,
    #[serde(rename = "utf-16le")]
    Utf16Le,
    #[serde(rename = "utf-16be")]
    Utf16Be,
    #[serde(rename = "gbk")]
    Gbk,
    #[serde(rename = "gb18030")]
    Gb18030,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Eol {
    Lf,
    Crlf,
    Cr,
    Mixed,
    /// No line break at all.
    None,
}

// ---------------------------------------------------------------- stat / list

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsStatArgs {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

/// A missing path is `exists: false`, not an error.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsStatResult {
    /// Absolute path after resolving relative paths (not symlinks).
    pub path: String,
    pub exists: bool,
    /// Type of the target if the path is a symlink to an existing target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<FileType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<u64>,
    /// Permission bits, e.g. 420 for 0644.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Link text when `path` itself is a symlink.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsListArgs {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Return names strictly after this one (byte order); from `next`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsEntry {
    pub name: String,
    /// lstat type: symlinks are reported as `symlink`.
    pub r#type: FileType,
    pub size: u64,
    pub mtime: u64,
    /// Set when the on-disk name is not UTF-8; such entries are not addressable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lossy: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsListResult {
    pub path: String,
    pub entries: Vec<FsEntry>,
    /// Total entries in the directory at the time of the call.
    pub total: u64,
    /// Pass as `after` to continue; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    pub untrusted: Vec<String>,
}

// ---------------------------------------------------------------- read

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsReadArgs {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// First line to return, 1-based (default 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<u64>,
    /// Last line to return, inclusive (default: as many as fit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Skip detection and use this encoding (still verified).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<TextEncoding>,
    /// Default true. False skips pattern matching only; admin, journaled (§14.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redact: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Redaction {
    pub id: String,
    /// Original line on which the masked value starts.
    pub line: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsReadResult {
    pub path: String,
    pub encoding: TextEncoding,
    pub bom: bool,
    pub eol: Eol,
    pub size: u64,
    /// SHA-256 of the file bytes; use as `if_match`.
    pub sha256: String,
    pub total_lines: u64,
    /// Original line numbers of the returned range (inclusive). `to < from`
    /// when the file is empty.
    pub from: u64,
    pub to: u64,
    /// True when lines after `to` exist or a line was shortened.
    pub truncated: bool,
    pub text: String,
    pub redactions: Vec<Redaction>,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsReadBytesArgs {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub len: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsHashArgs {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Also return per-chunk hashes of this size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk: Option<u64>,
    /// Range to hash; must be chunk-aligned when `chunk` is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub len: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsHashResult {
    pub path: String,
    pub size: u64,
    pub mtime: u64,
    pub offset: u64,
    pub len: u64,
    /// SHA-256 of the hashed range (the whole file by default).
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunks: Option<Vec<String>>,
    pub untrusted: Vec<String>,
}

// ---------------------------------------------------------------- write / edit

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsWriteArgs {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// May contain placeholders from this file and `[SECRET:name]` (§15.6).
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_match: Option<IfMatch>,
    /// Defaults: the existing file's; UTF-8, no BOM, LF for new files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<TextEncoding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bom: Option<bool>,
    /// `lf` or `crlf` (others are rejected).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eol: Option<Eol>,
    /// Permission bits for a new file (default 0644 minus umask).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Create missing parent directories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parents: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsWriteResult {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub created: bool,
    /// Journal sequence of this change (absent until the journal is wired).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub old: String,
    pub new: String,
    /// Replace every occurrence instead of requiring exactly one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsEditArgs {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    pub edits: Vec<Edit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_match: Option<IfMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsEditResult {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// Total replacements across all edits.
    pub replaced: u64,
    /// Unified diff of the masked old and new text, at most MAX_DIFF_BYTES.
    pub diff: String,
    pub diff_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub untrusted: Vec<String>,
}

// ---------------------------------------------------------------- move / remove / mkdir

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsMoveArgs {
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Replace an existing destination file (never a directory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overwrite: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsMoveResult {
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsRemoveArgs {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Required to remove a non-empty directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recursive: Option<bool>,
    /// Files only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_match: Option<IfMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsRemoveResult {
    pub path: String,
    /// False when nothing existed (not an error).
    pub removed: bool,
    /// True when `undo` can restore it (a file whose content is in CAS).
    pub undoable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsMkdirArgs {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parents: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsMkdirResult {
    pub path: String,
    /// False when the directory already existed (not an error).
    pub created: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub untrusted: Vec<String>,
}
