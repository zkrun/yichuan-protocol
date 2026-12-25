//! `job.screen` (spec §12.11). Card P3-05.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::json;
use ych_platform::{RawScreen, SCREEN_FILE, SPEC_FILE, ShimSpec};
use ych_proto::interact::{
    Cursor, DEFAULT_SCREEN_BUDGET, JobScreenArgs, JobScreenResult, MAX_SCREEN_BUDGET, MAX_SCREEN_HISTORY,
    MIN_SCREEN_BUDGET, SCREEN_UNTRUSTED,
};
use ych_proto::{ErrorBody, ErrorCode};
use ych_text::redact::Policy;
use ych_text::screen::{fit, mask_window};

use super::{ApiResult, JobStore, internal};
use crate::Resp;
use crate::routes::Call;

/// The live capture of `job.screen` gets this long (spec §12.11, card P3-05).
const SCREEN_CAPTURE_MS: u64 = 2_000;

pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    let args: JobScreenArgs = match crate::parse(&call.body) {
        Ok(args) => args,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    crate::reply(call.state.jobs.blocking(move |jobs| jobs.screen(&args)).await)
}

impl JobStore {
    /// `job.screen` (spec §12.11): the visible screen plus up to `history`
    /// history rows, masked with policy Full and the job id as scope, then
    /// fitted into `budget` bytes. Runs on a blocking thread.
    pub(super) fn screen(&self, args: &JobScreenArgs) -> ApiResult<JobScreenResult> {
        let history = args.history.unwrap_or(0);
        if history > MAX_SCREEN_HISTORY {
            return Err(bad("history", "history must be at most 2000"));
        }
        let budget = args.budget.unwrap_or(DEFAULT_SCREEN_BUDGET);
        if !(MIN_SCREEN_BUDGET..=MAX_SCREEN_BUDGET).contains(&budget) {
            return Err(bad("budget", "budget must be 64-65536"));
        }
        let dir = self.dir(&args.job)?;
        let meta = Self::meta(&dir)?;
        let spec: ShimSpec =
            ych_platform::read_json(&dir.join(SPEC_FILE)).ok_or_else(|| internal("spec.json unreadable"))?;
        let Some(pty) = spec.pty.as_ref() else {
            return Err(ErrorBody::new(ErrorCode::BadRequest, "job is not a terminal job")
                .with_detail(json!({ "reason": "not_pty" })));
        };
        let (state, _) = self.state(&dir, &meta);
        let (raw, final_) = if state.is_final() {
            (read_saved(&dir)?, true)
        } else {
            let deadline = Instant::now() + Duration::from_millis(SCREEN_CAPTURE_MS);
            match ych_platform::pty::capture(pty, history, deadline) {
                Ok(raw) => (raw, false),
                // The tmux server may have just gone away: fall back to the
                // copy saved when the job ended (spec §12.11).
                Err(_) => match ych_platform::read_json::<RawScreen>(&dir.join(SCREEN_FILE)) {
                    Some(saved) => (saved, true),
                    None => {
                        if self.state(&dir, &meta).0.is_final() {
                            return Err(screen_missing());
                        }
                        return Err(internal("screen capture failed"));
                    }
                },
            }
        };
        let state = if final_ { self.state(&dir, &meta).0 } else { state };
        // Live rows are masked together with their context; the saved copy is
        // already masked the same way (P3-04). A final copy is cut to the
        // visible rows and the requested history first (card P3-05, PR #71
        // ruling M1); cutting never needs masking again.
        let lines: Vec<String> = if final_ {
            final_rows(&raw, history)?.to_vec()
        } else {
            mask_window(
                &self.redactor(),
                &meta.id,
                &raw.lines,
                raw.context as usize,
                raw.cols,
                raw.top_cut,
                Policy::Full,
            )
        };
        let mut end = lines.len();
        while end > 0 && lines[end - 1].is_empty() {
            end -= 1;
        }
        let text = lines[..end].join("\n");
        let (text, truncated) = fit(&text, budget as usize);
        Ok(JobScreenResult {
            job: meta.id,
            state,
            cols: raw.cols,
            rows: raw.rows,
            cursor: Cursor { x: raw.cursor_x, y: raw.cursor_y },
            alt_screen: raw.alt_screen,
            text,
            truncated,
            final_,
            untrusted: SCREEN_UNTRUSTED.iter().map(|path| (*path).to_owned()).collect(),
        })
    }
}

/// The rows `job.screen` returns from the copy saved when a terminal job
/// ended: the visible rows (the last `saved.rows` lines) and the
/// `min(history, saved.history)` history rows directly above them (spec
/// §12.11; card P3-05, PR #71 ruling M1). The saved copy is already masked
/// with its context, so cutting it does not mask again.
fn final_rows(saved: &RawScreen, history: u32) -> ApiResult<&[String]> {
    let expected = u64::from(saved.history) + u64::from(saved.rows);
    if saved.lines.len() as u64 != expected {
        return Err(internal(format!(
            "saved screen has {} rows, expected {} history + {} rows",
            saved.lines.len(),
            saved.history,
            saved.rows
        )));
    }
    let history_len = saved.history as usize;
    let take = history.min(saved.history) as usize;
    let start = history_len - take;
    Ok(&saved.lines[start..])
}

fn read_saved(dir: &Path) -> ApiResult<RawScreen> {
    ych_platform::read_json::<RawScreen>(&dir.join(SCREEN_FILE)).ok_or_else(screen_missing)
}

fn screen_missing() -> ErrorBody {
    ErrorBody::new(ErrorCode::NotFound, "no saved screen for this job").with_detail(json!({ "reason": "screen" }))
}

fn bad(reason: &str, msg: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::BadRequest, msg.to_owned()).with_detail(json!({ "reason": reason }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved(history: u32, rows: u32, lines: Vec<String>) -> RawScreen {
        RawScreen {
            cols: 80,
            rows,
            cursor_x: 0,
            cursor_y: 0,
            alt_screen: false,
            history,
            context: 0,
            top_cut: false,
            lines,
        }
    }

    fn texts(rows: &[String]) -> Vec<&str> {
        rows.iter().map(String::as_str).collect()
    }

    /// Card P3-05, PR #71 ruling M1/T1: a saved copy keeps only the visible
    /// rows and up to `history` rows directly above them; an inconsistent
    /// saved copy is `500 internal`.
    #[test]
    fn final_rows_honours_history() {
        let lines: Vec<String> = (1..=8).map(|n| format!("L{n}")).collect();
        let copy = saved(5, 3, lines.clone());
        assert_eq!(texts(final_rows(&copy, 0).expect("history 0")), vec!["L6", "L7", "L8"]);
        assert_eq!(texts(final_rows(&copy, 2).expect("history 2")), vec!["L4", "L5", "L6", "L7", "L8"]);
        assert_eq!(
            texts(final_rows(&copy, 9).expect("history 9")),
            lines.iter().map(String::as_str).collect::<Vec<_>>()
        );
        let err = final_rows(&saved(5, 3, vec!["L1".into(), "L2".into()]), 0).expect_err("length mismatch");
        assert_eq!(err.error.code, ErrorCode::Internal, "{err:?}");
    }
}
