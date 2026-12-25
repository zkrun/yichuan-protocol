//! Rev 4 (P3): stdin, `job.input`, `awaiting_input`, terminal jobs,
//! `job.screen` and the machine-side `wait` (spec §12.9–§12.12, §19).
//!
//! Items and conditions are flat structs with `deny_unknown_fields`, so an
//! unknown key is `400 unknown_field` like everywhere else (§5.4); use
//! [`InputItem::kind`] and [`WaitCond::kind`] for the "exactly one of" rule.

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::JobState;

/// `hello.features` entries (spec §12.9).
pub const FEATURE_STDIN_PIPE: &str = "stdin_pipe";
pub const FEATURE_PTY: &str = "pty";

/// `job.input` bounds (spec §12.9).
pub const MAX_INPUT_ITEMS: usize = 64;
/// How long `job.input` waits for delivery of its record.
pub const INPUT_DELIVERY_WAIT_MS: u64 = 1_000;
/// Key names accepted by `{key}` items (spec §12.9), besides `F1`–`F12` and `C-a`–`C-z`.
pub const INPUT_KEYS: &[&str] = &[
    "Enter", "Tab", "Escape", "BSpace", "Space", "Up", "Down", "Left", "Right", "Home", "End", "PageUp", "PageDown",
    "Delete", "Insert",
];

/// True for every key name of spec §12.9.
pub fn is_input_key(name: &str) -> bool {
    if INPUT_KEYS.contains(&name) {
        return true;
    }
    // Exactly the names `F1`–`F12`: no sign, no leading zero (`F+1`, `F01` are not keys).
    if let Some(n) = name.strip_prefix('F') {
        return matches!(n, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "10" | "11" | "12");
    }
    matches!(name.as_bytes(), [b'C', b'-', c] if c.is_ascii_lowercase())
}

/// `awaiting_input` (spec §12.10).
pub const QUIET_MS: u64 = 1_000;
/// Waiting calls evaluate `awaiting_input` at least this often.
pub const AWAIT_CHECK_MS: u64 = 100;
/// One evaluation (including a terminal capture or a `/proc` probe) gives
/// up after this long and counts as "not awaiting" for that check.
pub const AWAIT_EVAL_MS: u64 = 300;
/// Longest line `prompt::detect` considers, in bytes.
pub const PROMPT_MAX_LINE: usize = 300;
/// `prompt.text` is shortened to this many characters.
pub const PROMPT_TEXT_CHARS: usize = 200;

/// Terminal size defaults and ranges (spec §12.12).
pub const PTY_DEFAULT_COLS: u32 = 120;
pub const PTY_DEFAULT_ROWS: u32 = 40;
pub const PTY_COLS: std::ops::RangeInclusive<u32> = 20..=500;
pub const PTY_ROWS: std::ops::RangeInclusive<u32> = 5..=200;
/// Oldest tmux release with what ADR-0016 needs (`capture-pane -N` is 3.1;
/// 3.2a on oci is the oldest release the acceptance runs on).
pub const TMUX_MIN_VERSION: (u32, u32) = (3, 2);
/// Longest tmux socket path the daemon uses (spec §12.12).
pub const PTY_SOCKET_MAX: usize = 100;

/// `job.screen` bounds (spec §12.11).
pub const MAX_SCREEN_HISTORY: u32 = 2_000;
pub const DEFAULT_SCREEN_BUDGET: u32 = 8_000;
pub const MIN_SCREEN_BUDGET: u32 = 64;
pub const MAX_SCREEN_BUDGET: u32 = 65_536;
/// Text above a screen window that is masked with it and then dropped, like
/// the 64 KiB context of log reads (spec §12.11 "Context", §13.2 rule 1).
pub const SCREEN_CONTEXT_BYTES: u32 = 65_536;

/// Context rows of a `cols`-wide terminal (spec §12.11 "Context"):
/// `⌈SCREEN_CONTEXT_BYTES / (cols − 1)⌉ + 1`. A row that may continue holds at
/// least `cols − 1` bytes, so a value of up to `SCREEN_CONTEXT_BYTES` that
/// touches the window's first row starts within this many rows above it.
pub fn screen_context_rows(cols: u32) -> u32 {
    SCREEN_CONTEXT_BYTES.div_ceil(cols.max(2) - 1) + 1
}

/// tmux `history-limit` of a terminal job (spec §12.12): the history
/// `job.screen` may return plus its context rows, so tmux's own limit never
/// cuts the context of a returned row.
pub fn tmux_history_limit(cols: u32) -> u32 {
    MAX_SCREEN_HISTORY + screen_context_rows(cols)
}

/// `wait` bounds (spec §19).
pub const MAX_WAIT_CONDS: usize = 16;
pub const WAIT_ROUND_MS: u64 = 500;
pub const WAIT_TCP_MS: u64 = 1_000;
pub const WAIT_HTTP_MS: u64 = 2_000;
/// Limit of one `file`, `job` or `pid` probe.
pub const WAIT_LOCAL_MS: u64 = 1_000;
pub const MAX_WAIT_STATUSES: usize = 16;

/// `untrusted` lists (spec §14.5).
pub const INPUT_UNTRUSTED: &[&str] = &[];
pub const SCREEN_UNTRUSTED: &[&str] = &["text"];
pub const WAIT_UNTRUSTED: &[&str] = &["conditions[].line.text"];
/// Added to a JobResult's `untrusted` when `prompt` is present.
pub const PROMPT_UNTRUSTED: &str = "prompt.text";

/// For fields of [`InputItem`] and [`WaitCond`]: absent is `None`, but an
/// explicit JSON `null` is an error, so `{"text": "a", "eof": null}` is not
/// "exactly one" item (spec §12.9, §19: a field given as null is invalid).
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

// ---------------------------------------------------------------- exec additions

/// `exec.stdin`: `"null"`, `"pipe"` or `{text}` (spec §12.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Stdin {
    Mode(StdinMode),
    Text(StdinText),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdinMode {
    Null,
    Pipe,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StdinText {
    pub text: String,
}

/// Hand-written so `{text, extra}` stays `unknown_field` (an untagged enum
/// would only say "no variant matched").
impl<'de> Deserialize<'de> for Stdin {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Stdin;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(r#""null", "pipe" or {"text": ...}"#)
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Stdin, E> {
                match v {
                    "null" => Ok(Stdin::Mode(StdinMode::Null)),
                    "pipe" => Ok(Stdin::Mode(StdinMode::Pipe)),
                    other => Err(E::invalid_value(de::Unexpected::Str(other), &self)),
                }
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Stdin, A::Error> {
                StdinText::deserialize(de::value::MapAccessDeserializer::new(map)).map(Stdin::Text)
            }
        }
        d.deserialize_any(V)
    }
}

/// `exec.pty` (spec §12.12).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtySize {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u32>,
}

// ---------------------------------------------------------------- JobResult additions

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputMode {
    Pipe,
    Pty,
}

/// `JobResult.input` (spec §12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobInput {
    pub mode: InputMode,
    /// False once `eof` was delivered, the pipe broke or the job is final.
    pub open: bool,
    /// Accepted `job.input` calls not yet fully delivered.
    pub queued: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptKind {
    Password,
    Confirm,
    Line,
    /// Only the platform probe saw the job reading its input (§12.10 3(b)).
    Unknown,
}

/// `JobResult.prompt`, present exactly when `state` is `awaiting_input`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompt {
    /// Untrusted (`prompt.text`), masked, at most 200 characters.
    pub text: String,
    pub kind: PromptKind,
    pub since_ms: u64,
}

// ---------------------------------------------------------------- job.input

/// One `job.input` item; exactly one field is set (spec §12.9).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputItem {
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub eof: Option<bool>,
}

/// Borrowed view of a valid [`InputItem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind<'a> {
    Text(&'a str),
    Line(&'a str),
    Secret(&'a str),
    Key(&'a str),
    Eof,
}

impl InputKind<'_> {
    /// Name used in the journal event's `items` (spec §17.1).
    pub fn name(self) -> &'static str {
        match self {
            InputKind::Text(_) => "text",
            InputKind::Line(_) => "line",
            InputKind::Secret(_) => "secret",
            InputKind::Key(_) => "key",
            InputKind::Eof => "eof",
        }
    }
}

impl InputItem {
    /// The single field that is set, or why the item is invalid. Checks only
    /// the item itself: key names, secret name syntax, `eof: true`. Rules
    /// that depend on the job (pipe or terminal, `eof` last) are the server's.
    pub fn kind(&self) -> Result<InputKind<'_>, &'static str> {
        let set =
            [self.text.is_some(), self.line.is_some(), self.secret.is_some(), self.key.is_some(), self.eof.is_some()];
        if set.iter().filter(|&&b| b).count() != 1 {
            return Err("each item needs exactly one of text, line, secret, key, eof");
        }
        if let Some(t) = &self.text {
            return Ok(InputKind::Text(t));
        }
        if let Some(t) = &self.line {
            return Ok(InputKind::Line(t));
        }
        if let Some(name) = &self.secret {
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                return Err("secret names are [A-Za-z0-9_-]+");
            }
            return Ok(InputKind::Secret(name));
        }
        if let Some(k) = &self.key {
            if !is_input_key(k) {
                return Err("unknown key name");
            }
            return Ok(InputKind::Key(k));
        }
        match self.eof {
            Some(true) => Ok(InputKind::Eof),
            _ => Err("eof must be true"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobInputArgs {
    pub job: String,
    pub items: Vec<InputItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobInputResult {
    pub job: String,
    /// Record number of this call in the job's input log (1, 2, …).
    pub n: u64,
    pub state: JobState,
    /// Every item of record `n` was written to the pipe or terminal.
    pub delivered: bool,
    pub input: JobInput,
    pub untrusted: Vec<String>,
}

// ---------------------------------------------------------------- job.screen

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobScreenArgs {
    pub job: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub x: u32,
    pub y: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobScreenResult {
    pub job: String,
    pub state: JobState,
    pub cols: u32,
    pub rows: u32,
    pub cursor: Cursor,
    pub alt_screen: bool,
    /// Untrusted, masked plain text of the screen (§12.11).
    pub text: String,
    pub truncated: bool,
    /// Answered from the copy saved when the job ended.
    #[serde(rename = "final")]
    pub final_: bool,
    pub untrusted: Vec<String>,
}

// ---------------------------------------------------------------- wait

/// One `wait` condition; exactly one of `tcp`, `http`, `file`, `job`, `pid`
/// is set (spec §19).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitCond {
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub tcp: Option<String>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub http: Option<String>,
    /// `http` only.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub status: Option<Vec<u16>>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// `file` only (default true).
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub exists: Option<bool>,
    /// `file` or `job`.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub grep: Option<String>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// Borrowed view of a valid [`WaitCond`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CondKind<'a> {
    Tcp(&'a str),
    Http { url: &'a str, status: Option<&'a [u16]> },
    File { path: &'a str, exists: bool, grep: Option<&'a str> },
    Job { job: &'a str, grep: Option<&'a str> },
    Pid(u32),
}

impl WaitCond {
    /// The condition kind, or why the combination of fields is invalid.
    /// Does not compile patterns, resolve paths or parse addresses.
    pub fn kind(&self) -> Result<CondKind<'_>, &'static str> {
        let set =
            [self.tcp.is_some(), self.http.is_some(), self.file.is_some(), self.job.is_some(), self.pid.is_some()];
        if set.iter().filter(|&&b| b).count() != 1 {
            return Err("each condition needs exactly one of tcp, http, file, job, pid");
        }
        if self.status.is_some() && self.http.is_none() {
            return Err("status is only valid with http");
        }
        if self.exists.is_some() && self.file.is_none() {
            return Err("exists is only valid with file");
        }
        if self.grep.is_some() && self.file.is_none() && self.job.is_none() {
            return Err("grep is only valid with file or job");
        }
        if let Some(t) = &self.tcp {
            return Ok(CondKind::Tcp(t));
        }
        if let Some(url) = &self.http {
            if let Some(s) = &self.status
                && (s.is_empty() || s.len() > MAX_WAIT_STATUSES || s.iter().any(|c| !(100..=599).contains(c)))
            {
                return Err("status needs 1-16 codes in 100-599");
            }
            return Ok(CondKind::Http { url, status: self.status.as_deref() });
        }
        if let Some(path) = &self.file {
            let exists = self.exists.unwrap_or(true);
            if !exists && self.grep.is_some() {
                return Err("grep needs exists to be true");
            }
            return Ok(CondKind::File { path, exists, grep: self.grep.as_deref() });
        }
        if let Some(job) = &self.job {
            return Ok(CondKind::Job { job, grep: self.grep.as_deref() });
        }
        Ok(CondKind::Pid(self.pid.unwrap_or_default()))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitArgs {
    pub any: Vec<WaitCond>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    /// Base for relative `file` paths (spec §15.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CondState {
    Met,
    NotMet,
    Failed,
}

/// Why the last probe of a condition could not complete (spec §19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CondNote {
    Refused,
    Timeout,
    Dns,
    Tls,
    Http,
    NotFound,
    Permission,
    TooLarge,
    Encoding,
    /// `grep` on a path that is not a regular file (never opened).
    NotFile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineHit {
    pub n: u64,
    /// Untrusted (`conditions[].line.text`), masked, at most 200 characters.
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CondResult {
    pub state: CondState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<CondNote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<LineHit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_state: Option<JobState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitResult {
    pub met: bool,
    /// First met condition in request order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,
    pub conditions: Vec<CondResult>,
    pub elapsed_ms: u64,
    pub untrusted: Vec<String>,
}

#[cfg(test)]
mod tests;
