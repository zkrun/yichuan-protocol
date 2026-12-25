//! Wire types for the Yichuan protocol (`ych/1`).
//!
//! This crate is pure data: no I/O, no async. Every request type uses
//! `deny_unknown_fields` (spec §5.4: unknown request fields MUST be rejected);
//! every result type tolerates unknown fields when deserialized by clients.
//!
//! Changing anything here is a protocol change: update `spec/` and the
//! conformance tests in the same commit (see AGENTS.md).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub mod error;
pub mod fs;
pub mod hist;
pub mod interact;
pub mod machine;
pub mod ops;
mod session;
pub mod xfer;

pub use error::{ErrorBody, ErrorCode, ErrorDetail};
pub use ops::{Binary, Effects, OP_SPECS, OpSpec};
pub use session::*;

/// Protocol identifier returned by `whoami`.
pub const PROTO: &str = "ych/1";
/// Spec revision. Only ever increases; only additive changes within `/v1/`.
pub const REV: u32 = 5;

/// HTTP header names (spec §5.7–§5.9).
pub mod headers {
    /// ULID on every `mutate` request (spec §7).
    pub const IDEMPOTENCY_KEY: &str = "Idempotency-Key";
    /// The host_id the client expects; mismatch → `409 host_mismatch` (ADR-0010).
    pub const EXPECTED_HOST: &str = "Ych-Expected-Host";
    /// Binary results (`fs.read_bytes`): file size, range start, mtime (ms).
    pub const SIZE: &str = "Ych-Size";
    pub const OFFSET: &str = "Ych-Offset";
    pub const MTIME: &str = "Ych-Mtime";
}

/// `host_id` format: 32 lowercase hex digits from 128 random bits (ADR-0010).
pub fn is_host_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Default and maximum long-poll wait the server will honour (spec §11).
pub const DEFAULT_WAIT_MS: u64 = 10_000;
pub const MAX_WAIT_MS: u64 = 55_000;
/// Default view budget in bytes (spec §13.4).
pub const DEFAULT_VIEW_BUDGET: u32 = 8_000;

// ---------------------------------------------------------------- connection

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WhoamiResult {
    pub host: String,
    pub proto: String,
    pub rev: u32,
    /// Rev 3: random per state dir (ADR-0010). Absent from older servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
}

/// `pair` (rev 5, spec §6.7); the result is a [`WhoamiResult`]. No `Debug`:
/// the code is a secret.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(missing_debug_implementations)]
pub struct PairArgs {
    pub code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloResult {
    pub rev: u32,
    /// Rev 3, same value as in `whoami`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub server: String,
    pub features: Vec<String>,
    pub locked: bool,
    pub limits: Limits,
    pub host: HostInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Limits {
    pub max_wait_ms: u64,
    pub max_body: u64,
    pub max_jobs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInfo {
    pub os: String,
    pub arch: String,
    pub name: String,
    pub shell: String,
    /// Server clock, Unix milliseconds.
    pub now: u64,
}

// ---------------------------------------------------------------- views

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ViewMode {
    #[default]
    Auto,
    Head,
    Tail,
    All,
    None,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct View {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ViewMode>,
}

// ---------------------------------------------------------------- exec / jobs

/// `POST /v1/exec`. Exactly one of `argv` / `sh` must be present.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// `null` value removes the variable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, Option<String>>>,
    /// Wait for the whole process group (default false, ADR-0009).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_background: Option<bool>,
    /// Job lifetime limit; the job is terminated when exceeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// How long this call waits for the job before returning `running`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<View>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Rev 4: `"null"` (default), `"pipe"` or `{text}` (spec §12.9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<interact::Stdin>,
    /// Rev 4: run in a terminal (spec §12.12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pty: Option<interact::PtySize>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Running,
    AwaitingInput,
    Exited,
    Killed,
    TimedOut,
    Lost,
}

impl JobState {
    pub fn is_final(self) -> bool {
        !matches!(self, JobState::Running | JobState::AwaitingInput)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobExit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobTimes {
    pub start: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<u64>,
    pub dur_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobOut {
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub lines: u64,
    pub cursor: u64,
    pub oldest_cursor: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<u64>,
    pub truncated: bool,
    pub view: String,
    /// Rev 4 (spec §12.12): a terminal job became final before its output
    /// pipe reached its end; the log may lack its last bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobResult {
    pub job: String,
    pub state: JobState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<JobExit>,
    pub t: JobTimes,
    pub cwd: String,
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticky: Option<Sticky>,
    pub out: JobOut,
    /// Rev 4: present for `stdin: "pipe"` and `pty` jobs (spec §12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<interact::JobInput>,
    /// Rev 4: present exactly when `state` is `awaiting_input` (spec §12.10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<interact::Prompt>,
    /// JSON paths of fields whose text originated on the remote machine.
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobWaitArgs {
    pub job: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<View>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobGetArgs {
    pub job: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<View>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobOutputArgs {
    pub job: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Default true. False disables pattern matching only (§14).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redact: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobOutputResult {
    pub job: String,
    pub state: JobState,
    /// Cursor of the first byte in `data` (may be > requested `since` if dropped).
    pub cursor: u64,
    pub next: u64,
    pub oldest_cursor: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<u64>,
    /// True when the job is final and `next` is the end of the log.
    pub eof: bool,
    pub data: String,
    pub untrusted: Vec<String>,
}

/// `untrusted` of `job.lines` (spec §14.5).
pub const LINES_UNTRUSTED: &[&str] = &["lines[].text"];

/// `job.lines` bounds (spec §12.8).
pub const DEFAULT_LINES_CONTEXT: u32 = 2;
pub const MAX_LINES_CONTEXT: u32 = 10;
pub const DEFAULT_LINES_MATCHES: u32 = 20;
pub const MAX_LINES_MATCHES: u32 = 200;
pub const MAX_LINES_BUDGET: u32 = 65_536;
pub const MAX_GREP_LEN: usize = 1000;

/// `job.lines`: original line ranges or regex hits with context (spec §12.8).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobLinesArgs {
    pub job: String,
    /// First and last original line (inclusive) to consider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<u64>,
    /// Rust regex matched against masked, normalized lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grep: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_matches: Option<u32>,
    /// Upper bound for the UTF-8 bytes of all returned `text` (default 8000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<u32>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OutStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobLine {
    /// Original one-based line number (§13.2).
    pub n: u64,
    pub stream: OutStream,
    pub text: String,
    /// The line matched `grep`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobLinesResult {
    pub job: String,
    pub state: JobState,
    /// Ascending; a jump in `n` means lines were skipped.
    pub lines: Vec<JobLine>,
    /// Matching lines in the scanned text, including ones not returned.
    pub matches: u64,
    /// Lines were left out for `budget` or `max_matches`, or a line was shortened.
    pub truncated: bool,
    /// Requested lines that were not scanned (rotated or outside the scan windows).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<LineRange>,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct LineRange {
    pub first: u64,
    pub last: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobListArgs {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSummary {
    pub job: String,
    pub state: JobState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<JobExit>,
    pub start: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<u64>,
    /// Short, client-supplied description of the command (argv joined or first sh line).
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobListResult {
    pub jobs: Vec<JobSummary>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Signal {
    Int,
    Term,
    Kill,
    Hup,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobSignalArgs {
    pub job: String,
    pub signal: Signal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSignalResult {
    pub job: String,
    pub state: JobState,
    pub delivered: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_reject_unknown_fields() {
        let err = serde_json::from_str::<JobWaitArgs>(r#"{"job":"j1","wait_m":5}"#)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(err.contains("unknown field `wait_m`"), "{err}");
    }

    #[test]
    fn signal_names_are_uppercase() {
        let s: Signal = serde_json::from_str("\"TERM\"").unwrap_or(Signal::Kill);
        assert_eq!(s, Signal::Term);
    }

    #[test]
    fn revision_two_contract() -> Result<(), serde_json::Error> {
        use serde_json::{from_value, json, to_value};

        let code = ErrorCode::IdempotencyMismatch;
        assert_eq!(to_value(code)?, "idempotency_mismatch");
        assert_eq!(code.http_status(), 422);
        assert!(!code.retry());
        let args: ExecArgs = from_value(json!({"sh": "true"}))?;
        assert_eq!(to_value(args)?, json!({"sh":"true"}));
        let mut result = json!({
            "job":"j1", "state":"running", "t":{"start":1,"dur_ms":0},
            "cwd":"/", "session":"main", "untrusted":["out.view"],
            "out":{"stdout_bytes":0,"stderr_bytes":0,"lines":0,"cursor":0,
                   "oldest_cursor":0,"truncated":false,"view":""}
        });
        assert_eq!(to_value(from_value::<JobResult>(result.clone())?)?, result);
        result["sticky"] = json!({"cwd":"/tmp","env":["PATH"],"future":true});
        result["stopped"] = json!(2);
        let job: JobResult = from_value(result)?;
        assert_eq!(job.stopped, Some(2));
        assert_eq!(job.sticky.map(|s| s.env), Some(vec!["PATH".to_owned()]));
        Ok(())
    }

    #[test]
    fn session_contracts() -> Result<(), serde_json::Error> {
        use serde_json::{from_value, json};

        for (name, effect) in [
            ("session.open", Effects::Idempotent),
            ("session.get", Effects::Read),
            ("session.set", Effects::Idempotent),
            ("session.list", Effects::Read),
            ("session.close", Effects::Idempotent),
        ] {
            let op = ops::lookup(name).expect("missing session op");
            assert_eq!(op.effects, effect);
            assert_eq!(op.methods, ["POST"]);
            assert_eq!(op.since, "P1b");
        }
        let bad = json!({"name":"main","extra":true});
        assert!(from_value::<SessionOpenArgs>(bad.clone()).is_err());
        assert!(from_value::<SessionGetArgs>(bad.clone()).is_err());
        assert!(from_value::<SessionSetArgs>(bad.clone()).is_err());
        assert!(from_value::<SessionCloseArgs>(bad).is_err());
        assert!(from_value::<SessionListArgs>(json!({"extra":true})).is_err());
        let args: SessionSetArgs = from_value(json!({"name":"main","env":{"OLD":null}}))?;
        assert_eq!(args.env.unwrap_or_default().get("OLD"), Some(&None));
        Ok(())
    }
}
