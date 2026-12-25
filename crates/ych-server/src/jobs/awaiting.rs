//! `awaiting_input` (spec §12.10). Card P3-03 (pipe jobs) and P3-05 (the
//! cursor row of terminal jobs). Detection only reads the job directory,
//! `/proc` (through `os::input_waiting`) and, for terminal jobs, the screen.

use std::path::Path;
use std::time::Instant;

use ych_platform::{INPUT_ACK, InputAck, PID_FILE, PidInfo, ShimSpec, os};
use ych_proto::JobState;
use ych_proto::interact::{InputMode, JobInput, PROMPT_TEXT_CHARS, Prompt, PromptKind, QUIET_MS};
use ych_text::redact::Policy;
use ych_text::screen::mask_window;

use super::JobStore;
use super::store::Meta;

impl JobStore {
    /// `Some(prompt)` exactly when the job is `awaiting_input` now. `state`
    /// is the state derived from the job directory; `input` its input state.
    /// Runs on a blocking thread (never a Tokio worker) and returns by
    /// `deadline`: a step that would end later (terminal capture, `/proc`
    /// probe) is skipped and counts as not matching (spec §12.10).
    /// The pipe job's last line and last output time come from
    /// [`JobStore::last_line`] (bounded: 4 KiB of the log, lastline.rs); never
    /// render the output view here.
    pub(super) fn awaiting(
        &self,
        dir: &Path,
        meta: &Meta,
        state: JobState,
        input: Option<&JobInput>,
        deadline: Instant,
    ) -> Option<Prompt> {
        // Step 1 (spec §12.10 1): not final, an open pipe input, nothing queued.
        if expired(deadline) || state.is_final() {
            return None;
        }
        let input = input?;
        if !input.open || !matches!(input.mode, InputMode::Pipe | InputMode::Pty) || input.queued != 0 {
            return None;
        }
        // Steps 2 and 3(a) share one bounded read of the end of the log.
        if expired(deadline) {
            return None;
        }
        let line = self.last_line(&meta.id, dir);
        if expired(deadline) {
            return None;
        }
        let ack_ms = ych_platform::read_json::<InputAck>(&dir.join(INPUT_ACK)).map(|a| a.t).filter(|&t| t != 0);
        if expired(deadline) {
            return None;
        }
        // Step 2: quiet = now − max(last output, last delivery), else from job start.
        let now = ych_platform::now_ms();
        let since_ms = now.saturating_sub(line.last_ms.into_iter().chain(ack_ms).max().unwrap_or(meta.start_ms));
        if since_ms < QUIET_MS {
            return None;
        }
        // Step 3(a): the log does not end with LF and the last line is a prompt
        // (pipe), or the cursor row of a terminal screen is a prompt (P3-05).
        if expired(deadline) {
            return None;
        }
        let examined: Option<String>;
        let detected: Option<PromptKind>;
        match input.mode {
            InputMode::Pipe => {
                let last = line.text.as_deref();
                detected = (!line.ends_with_lf).then_some(last).flatten().and_then(ych_text::prompt::detect);
                examined = last.map(str::to_owned);
            }
            InputMode::Pty => {
                let row = self.terminal_cursor_row(dir, &meta.id, deadline);
                detected = if expired(deadline) { None } else { row.as_deref().and_then(ych_text::prompt::detect) };
                examined = row;
            }
        }
        if let Some(kind) = detected {
            if expired(deadline) {
                return None;
            }
            return Some(Prompt { text: prompt_text(examined.as_deref()), kind, since_ms });
        }
        // Step 3(b): only when (a) did not match and the deadline still permits the probe.
        if expired(deadline) {
            return None;
        }
        let pid: PidInfo = ych_platform::read_json(&dir.join(PID_FILE))?;
        if expired(deadline) {
            return None;
        }
        let waiting = os::input_waiting(&pid, deadline);
        if expired(deadline) || waiting != Some(true) {
            return None;
        }
        Some(Prompt { text: prompt_text(examined.as_deref()), kind: PromptKind::Unknown, since_ms })
    }

    /// The cursor row of a terminal job's visible screen, masked as
    /// `job.screen` masks it (window = the visible rows with their context),
    /// when nothing but spaces follows the cursor: the unmasked row without
    /// trailing spaces has at most `cursor_x` characters (spec §12.10 3(a)).
    /// `None` when the capture fails, the deadline passes, or text follows
    /// the cursor.
    fn terminal_cursor_row(&self, dir: &Path, scope: &str, deadline: Instant) -> Option<String> {
        if expired(deadline) {
            return None;
        }
        let spec: ShimSpec = ych_platform::read_json(&dir.join(ych_platform::SPEC_FILE))?;
        let pty = spec.pty?;
        if expired(deadline) {
            return None;
        }
        let raw = ych_platform::pty::capture(&pty, 0, deadline).ok()?;
        if expired(deadline) {
            return None;
        }
        let masked =
            mask_window(&self.redactor(), scope, &raw.lines, raw.context as usize, raw.cols, raw.top_cut, Policy::Full);
        let rows = raw.rows as usize;
        let cursor_y = raw.cursor_y as usize;
        if cursor_y >= rows {
            return None;
        }
        let masked_row = masked.get(masked.len().checked_sub(rows)?.checked_add(cursor_y)?)?;
        let visible_up = (raw.context as usize).checked_add(raw.history as usize)?;
        let raw_row = raw.lines.get(visible_up.checked_add(cursor_y)?)?;
        if raw_row.trim_end_matches(' ').chars().count() > raw.cursor_x as usize {
            return None;
        }
        Some(masked_row.clone())
    }
}

/// A step does not start once `deadline` has passed (spec §12.10).
fn expired(deadline: Instant) -> bool {
    Instant::now() >= deadline
}

/// `prompt.text`: the line examined by `prompt::detect` (trailing spaces and
/// tabs removed, as `detect` does and as terminal rows are), shortened to
/// `PROMPT_TEXT_CHARS` characters with `…` when longer; empty when there is
/// no line (spec §12.10).
fn prompt_text(line: Option<&str>) -> String {
    let Some(line) = line else { return String::new() };
    let line = line.trim_end_matches([' ', '\t']);
    match line.char_indices().nth(PROMPT_TEXT_CHARS) {
        Some((cut, _)) => format!("{}…", &line[..cut]),
        None => line.to_owned(),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    use ych_proto::JobState;
    use ych_proto::interact::{AWAIT_CHECK_MS, AWAIT_EVAL_MS, InputMode, JobInput};

    use super::*;
    use crate::jobs::test_util::test_store;

    fn meta(start_ms: u64) -> Meta {
        Meta {
            id: "j1".into(),
            cmd: "test".into(),
            cwd: "/".into(),
            session: "main".into(),
            client: "test".into(),
            start_ms,
            shim_pid: 0,
            shim_start: 0,
            note: None,
            binding: None,
        }
    }

    fn pipe_input() -> JobInput {
        JobInput { mode: InputMode::Pipe, open: true, queued: 0 }
    }

    /// Card criterion: one `awaiting` call takes at most `AWAIT_EVAL_MS` plus
    /// one check interval of jitter, even on a 64 GiB sparse log and a
    /// 100k-line `input.jsonl` (spec §12.10 bounded read: 4 KiB of log, small
    /// state files, never the view or `joblog::stats`).
    #[test]
    fn awaiting_is_bounded_on_huge_sparse_log_and_input_log() -> std::io::Result<()> {
        let (store, dir) = test_store("awaiting-fast", &[])?;
        let meta = meta(ych_platform::now_ms().saturating_sub(5_000));
        let prompt_line = b"\nContinue? [y/N] ";
        let log_len = 64u64 << 30;
        let log_path = dir.join(ych_platform::OUT_FILE);
        let log = File::create(&log_path)?;
        log.set_len(log_len)?;
        drop(log);
        let mut log = OpenOptions::new().write(true).open(&log_path)?;
        log.seek(SeekFrom::Start(log_len - prompt_line.len() as u64))?;
        log.write_all(prompt_line)?;
        log.sync_all()?;
        drop(log);
        let mut input_log = std::io::BufWriter::new(File::create(dir.join(ych_platform::INPUT_LOG))?);
        for n in 1..=100_000u64 {
            writeln!(input_log, "{{\"n\":{n},\"fill\":\"{}\"}}", "x".repeat(160))?;
        }
        input_log.flush()?;
        drop(input_log);

        let started = Instant::now();
        let deadline = started + Duration::from_millis(AWAIT_EVAL_MS);
        let prompt = store.awaiting(&dir, &meta, JobState::Running, Some(&pipe_input()), deadline);
        let elapsed = started.elapsed();
        let _ = std::fs::remove_dir_all(&store.state_dir);
        let prompt = prompt.ok_or_else(|| {
            std::io::Error::other("awaiting returned None for a prompt at the end of a 64 GiB sparse log")
        })?;
        let bound = Duration::from_millis(AWAIT_EVAL_MS + AWAIT_CHECK_MS);
        assert!(elapsed <= bound, "one awaiting call took {elapsed:?} (bound {bound:?})");
        assert_eq!(prompt.kind, PromptKind::Confirm);
        assert_eq!(prompt.text, "Continue? [y/N]");
        assert!(prompt.since_ms >= QUIET_MS, "since_ms {}", prompt.since_ms);
        Ok(())
    }

    /// Card criterion: a step does not start after `deadline`. With an
    /// expired deadline `awaiting` returns `None` without reading the log;
    /// `log.json` is a FIFO that would block any reader (spec §12.10).
    #[test]
    fn awaiting_past_deadline_starts_no_step() -> std::io::Result<()> {
        let (store, dir) = test_store("awaiting-deadline", &[])?;
        let fifo = dir.join("log.json");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status()?;
        assert!(made.success(), "mkfifo failed");
        let meta = meta(ych_platform::now_ms().saturating_sub(5_000));
        let input = pipe_input();
        let deadline = Instant::now() - Duration::from_millis(1);
        let (tx, rx) = std::sync::mpsc::channel();
        let cleanup = store.state_dir.clone();
        std::thread::spawn(move || {
            let value = store.awaiting(&dir, &meta, JobState::Running, Some(&input), deadline);
            let _ = tx.send(value);
        });
        let value =
            rx.recv_timeout(Duration::from_millis(500)).expect("awaiting blocked on a file read past the deadline");
        let _ = std::fs::remove_dir_all(cleanup);
        assert!(value.is_none(), "past the deadline awaiting must return None");
        Ok(())
    }
}
