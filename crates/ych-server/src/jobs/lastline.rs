//! The last output line of a pipe job, bounded (spec §12.10 3(a), W0-04).
//! Reads at most `PROMPT_TAIL_BYTES` of the log, never the view windows.

use std::path::Path;

use ych_platform::joblog;
use ych_text::redact::Policy;

use super::JobStore;

/// How much of the end of the log the prompt rule looks at.
pub(super) const PROMPT_TAIL_BYTES: u64 = 4096;

/// What spec §12.10 needs from the end of a pipe job's log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct LastLine {
    /// The last line, normalized (§13.3) and masked alone (§14: registered
    /// values, then policy Full, scope = job id). `None` when the log is
    /// empty, ends with a line feed, or the line cannot be known from the
    /// window (no LF and no CR in it, more output before it).
    pub(super) text: Option<String>,
    /// The output is empty or ends with a line feed.
    pub(super) ends_with_lf: bool,
    /// Unix ms of the last output (quiet of item 2), if known.
    pub(super) last_ms: Option<u64>,
}

impl JobStore {
    /// See [`LastLine`]. I/O errors give the empty answer (no prompt).
    pub(super) fn last_line(&self, scope: &str, dir: &Path) -> LastLine {
        let Ok(t) = joblog::tail(dir, PROMPT_TAIL_BYTES) else { return LastLine::default() };
        let text = (!t.ends_with_lf).then(|| line_bytes(&t.bytes, t.cut)).flatten().map(|raw| {
            // Policy Full covers registered values and patterns (§14).
            self.redactor().scrub_text(scope, &ych_text::view::normalize_line(raw), Policy::Full)
        });
        LastLine { text, ends_with_lf: t.ends_with_lf, last_ms: t.last_ms }
    }
}

/// The raw bytes of the last line in `window`. Without a line feed in a
/// window that does not reach the start of the output, only text after a
/// carriage return is known (normalization keeps only that).
fn line_bytes(window: &[u8], cut: bool) -> Option<&[u8]> {
    match window.iter().rposition(|&b| b == b'\n') {
        Some(i) => Some(&window[i + 1..]),
        None if !cut => Some(window),
        None => window.iter().rposition(|&b| b == b'\r').map(|i| &window[i + 1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::line_bytes;

    #[test]
    fn last_line_rules() {
        assert_eq!(line_bytes(b"a\nName? ", true), Some(&b"Name? "[..]));
        assert_eq!(line_bytes(b"Name? ", false), Some(&b"Name? "[..]));
        // Window cut inside a long line: unknown, unless a CR restarts it.
        assert_eq!(line_bytes(b"xxxxxxxx", true), None);
        assert_eq!(line_bytes(b"99%\rContinue? [y/N] ", true), Some(&b"Continue? [y/N] "[..]));
    }
}
