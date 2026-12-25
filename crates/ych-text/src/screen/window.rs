//! Masking a screen window with the context rows above it (spec §12.11
//! "Context", §13.2 rules 2–4). The window is never masked alone.

use std::sync::OnceLock;

use regex::Regex;

use super::{mask_rows, may_continue};
use crate::redact::{PARTIAL_PLACEHOLDER, Policy, Redactor, region::inside_key_block};

/// Mask the screen window in `rows`, together with the context rows above it,
/// and return the masked window rows (spec §12.11 "Context").
///
/// `rows` holds the `context` context rows followed by the window rows, all
/// with trailing spaces kept; `top_cut` says the context is cut (rows above
/// it were not captured or tmux already dropped history). [`mask_rows`] masks
/// all rows together and the context is then dropped. §13.2 rules 2–4 apply
/// to the window:
/// - long line (rule 2): when the context is cut and every context row may
///   continue (vacuously true with no context rows), the window rows through
///   the first one that may not continue are replaced by
///   [`PARTIAL_PLACEHOLDER`];
/// - private key block (rules 3 and 4, [`Policy::Full`] only): when
///   [`inside_key_block`] says the window starts inside a block (from the
///   context and the window joined as rows), the window rows through the row
///   holding the last byte of the first §14.2 END marker in the joined window
///   — all of them if none — are replaced the same way.
///
/// Replaced rows do not take part in other processing; the others are the
/// [`mask_rows`] result with trailing spaces removed. Returns
/// `rows.len() - context` rows (`context` beyond `rows.len()` is clamped).
pub fn mask_window(
    redactor: &Redactor,
    scope: &str,
    rows: &[String],
    context: usize,
    cols: u32,
    top_cut: bool,
    policy: Policy,
) -> Vec<String> {
    let context = context.min(rows.len());
    let window = &rows[context..];
    if window.is_empty() {
        return Vec::new();
    }
    let mut masked = mask_rows(redactor, scope, rows, cols, policy);
    let mut window_masked = masked.split_off(context);
    // Long line: R starts inside a line that began before any available context.
    let mut hidden = if top_cut && rows[..context].iter().all(|row| may_continue(row, cols)) {
        window.iter().position(|row| !may_continue(row, cols)).map_or(window.len(), |i| i + 1)
    } else {
        0
    };
    // Private key block: decide from P (context) and R (window), then mask
    // through the window row holding the last byte of the first END marker in
    // R (all rows if none). R joins continuation rows, so an END marker split
    // over rows is still found.
    if policy == Policy::Full {
        let (p, _) = block_text(&rows[..context], cols);
        let (r, r_ranges) = block_text(window, cols);
        if inside_key_block(p.as_bytes(), top_cut, r.as_bytes()) {
            let through = end_marker()
                .find(&r)
                .and_then(|m| {
                    let last = m.end() - 1;
                    r_ranges.iter().position(|range| range.contains(&last))
                })
                .map_or(window.len(), |k| k + 1);
            hidden = hidden.max(through);
        }
    }
    for row in window_masked.iter_mut().take(hidden) {
        *row = PARTIAL_PLACEHOLDER.to_owned();
    }
    window_masked
}

/// Rows joined for `inside_key_block`: trailing spaces removed, nothing after
/// a row that may continue, `\n` after every other row (spec §13.2 rule 3).
/// Also returns each row's byte range in the joined text (the trimmed row).
fn block_text(rows: &[String], cols: u32) -> (String, Vec<std::ops::Range<usize>>) {
    let mut text = String::new();
    let mut ranges = Vec::with_capacity(rows.len());
    for row in rows {
        let start = text.len();
        text.push_str(row.trim_end_matches(' '));
        ranges.push(start..text.len());
        if !may_continue(row, cols) {
            text.push('\n');
        }
    }
    (text, ranges)
}

/// §14.2 private key END marker, anywhere in a line.
fn end_marker() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----").expect("static PEM END marker regex")
    })
}
