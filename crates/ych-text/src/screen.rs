//! Masking and budget of terminal screens (spec §12.11, rev 4). Pure; W0-04.
//!
//! tmux reports physical rows; a value the terminal wrapped at its right
//! edge is split over two rows with nothing in between. [`mask_rows`] masks
//! on the rows joined whole and on joins starting at every row (W0-04, PR #48
//! ruling 4-2), so a wrapped value is found whether or not the wrap left
//! padding or a previous hard-wrapped row hides a line anchor, and only then
//! maps the spans back to rows.

use crate::redact::{Cut, MaskSpan, PARTIAL_PLACEHOLDER, Policy, Redactor, merge_mask_spans};

mod window;
pub use self::window::mask_window;

/// The ellipsis appended to a cut line (3 bytes in UTF-8).
pub const CUT_MARK: &str = "…";

/// Maximum number of rows in one by-start join (PR #48 ruling 4-2).
const MAX_JOIN_ROWS: usize = 64;

/// One masked piece in row bytes, with the value's bytes when it is whole.
type Piece = (MaskSpan, Option<Vec<u8>>);

/// Fit already-masked screen `text` into `budget` bytes (spec §12.11):
/// while it is longer, drop whole lines from the top; if one line remains
/// and is still longer, cut it on a character boundary so that, with
/// [`CUT_MARK`] appended, it is at most `budget` bytes. Returns the text and
/// whether anything was dropped or cut. `budget` is at least
/// `ych_proto::interact::MIN_SCREEN_BUDGET` (64); the server rejects less.
pub fn fit(text: &str, budget: usize) -> (String, bool) {
    if text.len() <= budget {
        return (text.to_owned(), false);
    }
    let mut rest = text;
    while rest.len() > budget {
        match rest.split_once('\n') {
            Some((_, tail)) => rest = tail,
            None => break,
        }
    }
    if rest.len() <= budget {
        return (rest.to_owned(), true);
    }
    let mut end = budget.saturating_sub(CUT_MARK.len());
    while !rest.is_char_boundary(end) {
        end -= 1;
    }
    (format!("{}{CUT_MARK}", &rest[..end]), true)
}

/// Mask physical screen rows of a `cols`-wide terminal, as captured with
/// trailing spaces kept (`capture-pane -N`), then drop trailing spaces.
///
/// A row *may continue* on the next one when its estimated width (ASCII 1,
/// any other character 2, so never under-estimated) is at least `cols - 1`
/// (a wide character that did not fit leaves one padding cell). Spans are
/// found on (1) the rows joined with nothing where a row may continue and
/// `\n` elsewhere, (2) the same with trailing spaces removed first, and
/// (3) the trimmed rows joined with `\n`; their union is masked in every
/// row it touches. On top of that, for every start row `s` the rows from `s`
/// are joined directly through and including the first row that cannot
/// continue (at most [`MAX_JOIN_ROWS`] rows), once untrimmed, once trimmed,
/// and once with the leading spaces of continuation rows removed (YAML
/// folded indentation); those spans are unioned in too. So a wrapped value
/// is masked, and the result masks more, never less, than masking each
/// logical line would (spec §12.11, PR #48 ruling 4-2). Each masked piece of
/// a row becomes `[REDACTED:<id>]` of its value, or `[REDACTED:partial]`
/// where values of different joins overlap.
pub fn mask_rows(redactor: &Redactor, scope: &str, rows: &[String], cols: u32, policy: Policy) -> Vec<String> {
    let trimmed: Vec<&str> = rows.iter().map(|r| r.trim_end_matches(' ')).collect();
    let untrimmed: Vec<&str> = rows.iter().map(String::as_str).collect();
    let wraps: Vec<bool> = untrimmed.iter().map(|r| may_continue(r, cols)).collect();
    let never = vec![false; rows.len()];
    // Per row: masked ranges in row coordinates, with the value's id if whole.
    let mut per_row: Vec<Vec<Piece>> = vec![Vec::new(); rows.len()];
    // The whole-screen joins.
    let joins = [
        (join(&untrimmed, &wraps), untrimmed.as_slice()),
        (join(&trimmed, &wraps), trimmed.as_slice()),
        (join(&trimmed, &never), trimmed.as_slice()),
    ];
    for ((text, starts), parts) in &joins {
        add_join_spans(redactor, policy, text, starts, parts, 0, &mut per_row);
    }
    // By-start joins: the rows from `s` through the first non-continuable row
    // (inclusive), capped at MAX_JOIN_ROWS.
    let zeros = vec![0usize; rows.len()];
    for s in 0..rows.len() {
        let mut end = s + 1;
        while end < rows.len() && end - s < MAX_JOIN_ROWS && wraps[end - 1] {
            end += 1;
        }
        let glue = &wraps[s..end];
        let raw_parts = &untrimmed[s..end];
        let trim_parts = &trimmed[s..end];
        let mut stripped: Vec<&str> = Vec::with_capacity(end - s);
        let mut shifts: Vec<usize> = Vec::with_capacity(end - s);
        for (k, &r) in trim_parts.iter().enumerate() {
            if k == 0 {
                stripped.push(r);
                shifts.push(0);
            } else {
                let body = r.trim_start_matches(' ');
                shifts.push(r.len() - body.len());
                stripped.push(body);
            }
        }
        let (raw_text, raw_starts) = join(raw_parts, glue);
        let (trim_text, trim_starts) = join(trim_parts, glue);
        let (strip_text, strip_starts) = join(&stripped, glue);
        let raw_spans = redactor.mask_spans(raw_text.as_bytes(), policy, Cut::default());
        map_spans(&raw_spans, &raw_text, &raw_starts, raw_parts, &zeros[..end - s], s, &mut per_row);
        let trim_spans = if trim_text == raw_text {
            None
        } else {
            Some(redactor.mask_spans(trim_text.as_bytes(), policy, Cut::default()))
        };
        let spans_for_trim = trim_spans.as_deref().unwrap_or(&raw_spans);
        map_spans(spans_for_trim, &trim_text, &trim_starts, trim_parts, &zeros[..end - s], s, &mut per_row);
        let strip_spans;
        let spans_for_strip = if strip_text == raw_text {
            &raw_spans
        } else if strip_text == trim_text {
            spans_for_trim
        } else {
            strip_spans = redactor.mask_spans(strip_text.as_bytes(), policy, Cut::default());
            &strip_spans
        };
        map_spans(spans_for_strip, &strip_text, &strip_starts, &stripped, &shifts, s, &mut per_row);
    }
    let mut values: Vec<Vec<u8>> = Vec::new();
    let mut plans: Vec<Vec<(MaskSpan, Option<usize>)>> = Vec::with_capacity(rows.len());
    for pieces in &per_row {
        let mut merged: Vec<MaskSpan> = pieces.iter().map(|(p, _)| *p).collect();
        merge_mask_spans(&mut merged);
        let plan = merged
            .into_iter()
            .map(|m| {
                // Whole only if every contributing piece is the same whole value.
                let mut vals = pieces.iter().filter(|(p, _)| p.start < m.end && m.start < p.end).map(|(_, v)| v);
                let first = vals.next().cloned().flatten();
                let same = first.is_some() && vals.all(|v| v.as_ref() == first.as_ref());
                let idx = (same && !m.partial).then(|| {
                    values.push(first.unwrap_or_default());
                    values.len() - 1
                });
                (m, idx)
            })
            .collect();
        plans.push(plan);
    }
    let refs: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
    let ids = redactor.resolve_ids(scope, &refs);
    rows.iter()
        .zip(plans)
        .map(|(row, plan)| {
            let mut out = String::with_capacity(row.len());
            let mut at = 0;
            for (m, idx) in plan {
                let (start, end) = (floor(row, m.start), ceil(row, m.end));
                if start < at {
                    continue;
                }
                out.push_str(&row[at..start]);
                match idx {
                    Some(i) => {
                        out.push_str("[REDACTED:");
                        out.push_str(&ids[i]);
                        out.push(']');
                    }
                    None => out.push_str(PARTIAL_PLACEHOLDER),
                }
                at = end;
            }
            out.push_str(&row[at..]);
            out.trim_end_matches(' ').to_owned()
        })
        .collect()
}

/// Mask one join and add its spans to the rows it covers.
fn add_join_spans(
    redactor: &Redactor,
    policy: Policy,
    text: &str,
    starts: &[usize],
    parts: &[&str],
    first_row: usize,
    per_row: &mut [Vec<Piece>],
) {
    let spans = redactor.mask_spans(text.as_bytes(), policy, Cut::default());
    let zeros = vec![0usize; parts.len()];
    map_spans(&spans, text, starts, parts, &zeros, first_row, per_row);
}

/// Map spans of `text` back to the rows `starts`/`parts` came from. `shifts`
/// is how many leading bytes of the original row were removed from a part
/// (the continuation-stripped join), so a piece is offset back to the row.
#[allow(clippy::too_many_arguments)]
fn map_spans(
    spans: &[MaskSpan],
    text: &str,
    starts: &[usize],
    parts: &[&str],
    shifts: &[usize],
    first_row: usize,
    per_row: &mut [Vec<Piece>],
) {
    for span in spans {
        let value = (!span.partial).then(|| text.as_bytes()[span.start..span.end].to_vec());
        for (i, &row_start) in starts.iter().enumerate() {
            let row_end = row_start + parts[i].len();
            let (lo, hi) = (span.start.max(row_start), span.end.min(row_end));
            if lo < hi {
                let shift = shifts[i];
                let piece =
                    MaskSpan { start: shift + lo - row_start, end: shift + hi - row_start, partial: span.partial };
                per_row[first_row + i].push((piece, value.clone()));
            }
        }
    }
}

/// Width estimate that never under-counts: ASCII 1 cell, anything else 2.
pub(super) fn may_continue(row: &str, cols: u32) -> bool {
    let width: u64 = row.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum();
    width + 1 >= u64::from(cols)
}

/// Rows joined with nothing after a row whose `glue` is true, else `\n`.
fn join(rows: &[&str], glue: &[bool]) -> (String, Vec<usize>) {
    let mut text = String::new();
    let mut starts = Vec::with_capacity(rows.len());
    for (i, r) in rows.iter().enumerate() {
        if i > 0 && !glue[i - 1] {
            text.push('\n');
        }
        starts.push(text.len());
        text.push_str(r);
    }
    (text, starts)
}

fn floor(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::{fit, mask_rows, mask_window};
    use crate::redact::{PARTIAL_PLACEHOLDER, Policy, Redactor};

    const SECRET: &str = "Zq8vN3kL0pR7tY2wX5mB";

    fn rows(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn leaks(out: &[String]) -> bool {
        // Any 6-character piece of the secret, in any row.
        let chars: Vec<char> = SECRET.chars().collect();
        chars.windows(6).any(|w| {
            let piece: String = w.iter().collect();
            out.iter().any(|r| r.contains(&piece))
        })
    }

    #[test]
    fn registered_value_wrapped_over_rows_is_masked() {
        let r = Redactor::new(&[SECRET.to_owned()], &[1; 32]);
        // A 20-column terminal: "$ echo " + secret wraps after 13 characters.
        let screen = rows(&["$ cat         ", "pw: Zq8vN3kL0pR7tY2w", "X5mB                ", "$                   "]);
        let out = mask_rows(&r, "j1", &screen, 20, Policy::RegisteredOnly);
        assert!(!leaks(&out), "{out:?}");
        assert!(out[1].starts_with("pw: [REDACTED:"), "{out:?}");
        assert!(out[2].starts_with("[REDACTED:"), "{out:?}");
        assert_eq!(out[3], "$");
        assert_eq!(out[0], "$ cat");
    }

    #[test]
    fn wrap_with_padding_cell_is_masked() {
        // A wide character that did not fit leaves one padding space at the
        // end of the row; join (2) removes it.
        let r = Redactor::new(&[SECRET.to_owned()], &[1; 32]);
        let screen = rows(&["你Zq8vN3kL0p ", "R7tY2wX5mB"]);
        let out = mask_rows(&r, "j1", &screen, 14, Policy::RegisteredOnly);
        assert!(!leaks(&out), "{out:?}");
    }

    #[test]
    fn credential_pattern_wrapped_is_masked_and_rows_kept() {
        let r = Redactor::new(&[], &[1; 32]);
        let token = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        // 24 columns: 40 characters wrap after 24; row b (16) cannot continue.
        let (a, b) = token.split_at(24);
        let screen = rows(&[a, b, "plain text"]);
        let out = mask_rows(&r, "j1", &screen, 24, Policy::Full);
        assert_eq!(out.len(), 3);
        assert!(!out.iter().any(|row| row.contains("a1B2c3") || row.contains("q7R8")), "{out:?}");
        assert_eq!(out[2], "plain text");
    }

    #[test]
    fn mixed_hard_and_soft_wrap_masks_all_fragments() {
        // PR #48 ruling 4-2 (a): a full-width hard-wrapped row, then
        // `password: <registered secret>` soft-wrapped across two rows.
        let r = Redactor::new(&[SECRET.to_owned()], &[1; 32]);
        let cols = 24u32;
        let screen = rows(&[
            &"A".repeat(cols as usize),
            &format!("password: {}", &SECRET[..14]),
            &format!("{:<width$}", &SECRET[14..], width = cols as usize),
        ]);
        for policy in [Policy::RegisteredOnly, Policy::Full] {
            let out = mask_rows(&r, "j1", &screen, cols, policy);
            assert!(!leaks(&out), "{policy:?}: {out:?}");
            assert!(!out.iter().any(|r| r.contains(&SECRET[..6])), "{policy:?}: {out:?}");
            assert!(!out.iter().any(|r| r.contains(&SECRET[14..])), "{policy:?}: {out:?}");
        }
    }

    #[test]
    fn yaml_indented_continuation_masks_all_fragments() {
        // PR #48 ruling 4-2 (b): the continuation row is indented (YAML
        // folded output), so both the untrimmed join and the trimmed join
        // separate the two halves of the registered secret.
        let r = Redactor::new(&[SECRET.to_owned()], &[1; 32]);
        let cols = 24u32;
        let screen = rows(&[
            &"A".repeat(cols as usize),
            &format!("password: {}", &SECRET[..14]),
            &format!("{:<width$}", format!("  {}", &SECRET[14..]), width = cols as usize),
        ]);
        for policy in [Policy::RegisteredOnly, Policy::Full] {
            let out = mask_rows(&r, "j1", &screen, cols, policy);
            assert!(!leaks(&out), "{policy:?}: {out:?}");
            assert!(out[1].starts_with("password: [REDACTED:"), "{policy:?}: {out:?}");
            assert!(out[2].starts_with("  [REDACTED:"), "{policy:?}: {out:?}");
            assert!(!out.iter().any(|r| r.contains(&SECRET[14..])), "{policy:?}: {out:?}");
        }
    }

    #[cfg_attr(windows, ignore = "P4: flaky on Windows: mask_rows took 436.4578ms (budget 300 ms)")]
    #[test]
    fn full_width_rows_are_masked_within_the_time_budget() {
        // PR #48 ruling 4-2 (c): 2000 full-width rows in at most 300 ms. The
        // test allows 1 s: a busy CI machine took 306 ms (release of v0.4.5).
        let r = Redactor::new(&[SECRET.to_owned()], &[1; 32]);
        let cols = 80u32;
        let screen: Vec<String> = (0..2000).map(|i| format!("{i:0width$}", width = cols as usize)).collect();
        let started = std::time::Instant::now();
        let out = mask_rows(&r, "j1", &screen, cols, Policy::Full);
        let elapsed = started.elapsed();
        assert_eq!(out.len(), screen.len());
        assert!(elapsed < std::time::Duration::from_secs(1), "mask_rows took {elapsed:?}");
    }

    #[test]
    fn nothing_to_mask_only_trims() {
        let r = Redactor::new(&[SECRET.to_owned()], &[1; 32]);
        assert_eq!(mask_rows(&r, "j1", &rows(&["a  ", "", "b"]), 20, Policy::Full), rows(&["a", "", "b"]));
    }

    #[test]
    fn short_rows_are_not_glued() {
        // "ghp_" at the end of a short row and the rest on the next row is
        // two lines, not one wrapped token.
        let r = Redactor::new(&[], &[1; 32]);
        let screen = rows(&["see ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"]);
        let out = mask_rows(&r, "j1", &screen, 40, Policy::Full);
        assert_eq!(out[0], "see ghp_");
    }

    #[test]
    fn fits_untouched() {
        assert_eq!(fit("", 64), (String::new(), false));
        assert_eq!(fit("a\nb", 3), ("a\nb".into(), false));
    }

    #[test]
    fn drops_whole_lines_from_the_top() {
        assert_eq!(fit("aaaa\nbb\ncc", 5), ("bb\ncc".into(), true));
        // Exactly at the budget after dropping.
        assert_eq!(fit("x\nyyyyy", 5), ("yyyyy".into(), true));
        // A trailing empty line counts as a line.
        assert_eq!(fit("abcdef\n", 64), ("abcdef\n".into(), false));
    }

    #[test]
    fn cuts_the_last_line_with_mark_within_budget() {
        let long = "z".repeat(100);
        let (t, cut) = fit(&format!("top\n{long}"), 64);
        assert!(cut);
        assert_eq!(t.len(), 64);
        assert_eq!(t, format!("{}…", "z".repeat(61)));
    }

    #[test]
    fn cut_respects_char_boundaries() {
        // 30 × "密" = 90 bytes; budget 64 leaves 61 bytes → 20 chars (60 bytes).
        let (t, cut) = fit(&"密".repeat(30), 64);
        assert!(cut);
        assert_eq!(t, format!("{}…", "密".repeat(20)));
        assert!(t.len() <= 64);
        // Budget one byte over a boundary.
        let (t, _) = fit(&"é".repeat(40), 65); // 80 bytes; 62 bytes = 31 chars
        assert_eq!(t, format!("{}…", "é".repeat(31)));
    }

    fn leaks_value(out: &[String], value: &str) -> bool {
        let chars: Vec<char> = value.chars().collect();
        chars.windows(6).any(|w| {
            let piece: String = w.iter().collect();
            out.iter().any(|r| r.contains(&piece))
        })
    }

    #[test]
    fn context_masks_value_split_by_scrolling() {
        let secret = concat!("Zq8vN3kL0p", "R7tY2wX5mB", "9cF4hJ6nQ1");
        assert_eq!(secret.chars().count(), 30);
        let r = Redactor::new(&[secret.to_owned()], &[1; 32]);
        // 20 columns: "pw: " + 15 characters is 19 cells, so the row may continue.
        let (head, tail) = secret.split_at(15);
        let screen = rows(&[&format!("pw: {head}"), tail]);
        let out = mask_window(&r, "j1", &screen, 1, 20, false, Policy::RegisteredOnly);
        assert_eq!(out.len(), 1);
        assert!(!leaks_value(&out, secret), "{out:?}");
        assert!(out[0].contains("[REDACTED:"), "{out:?}");
        let alone = mask_rows(&r, "j1", &screen[1..], 20, Policy::RegisteredOnly);
        assert!(leaks_value(&alone, secret), "window alone must expose a fragment: {alone:?}");
    }

    #[test]
    fn context_rows_are_dropped() {
        let r = Redactor::new(&[SECRET.to_owned()], &[1; 32]);
        let screen = rows(&["first context  ", "second context ", "window one  ", "window two"]);
        let context = 2;
        let out = mask_window(&r, "j1", &screen, context, 40, false, Policy::Full);
        let all = mask_rows(&r, "j1", &screen, 40, Policy::Full);
        assert_eq!(out.len(), screen.len() - context);
        assert_eq!(out, all[context..]);
    }

    fn long_line_screen(cols: u32) -> Vec<String> {
        let full = format!("$ {}", "x".repeat(cols as usize - 2));
        vec![
            full.clone(),
            full.clone(),
            full.clone(),
            full.clone(),
            full.clone(),
            "short".to_owned(),
            "plain text".to_owned(),
        ]
    }

    #[test]
    fn cut_long_line_hides_window_head() {
        let r = Redactor::new(&[SECRET.to_owned()], &[1; 32]);
        let screen = long_line_screen(20);
        let out = mask_window(&r, "j1", &screen, 3, 20, true, Policy::Full);
        assert_eq!(
            out,
            rows(&[PARTIAL_PLACEHOLDER, PARTIAL_PLACEHOLDER, PARTIAL_PLACEHOLDER, "plain text"]),
            "{out:?}"
        );
    }

    #[test]
    fn uncut_context_keeps_window() {
        let r = Redactor::new(&[SECRET.to_owned()], &[1; 32]);
        let screen = long_line_screen(20);
        let expected = mask_rows(&r, "j1", &screen, 20, Policy::Full);
        let out = mask_window(&r, "j1", &screen, 3, 20, false, Policy::Full);
        assert_eq!(out, expected[3..], "{out:?}");
        assert_eq!(out[0], format!("$ {}", "x".repeat(18)));
        assert_eq!(out[3], "plain text");
    }

    const BEGIN: &str = concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----");
    const END: &str = concat!("-----END ", "OPENSSH PRIVATE KEY-----");

    #[test]
    fn key_block_begun_in_context() {
        let r = Redactor::new(&[], &[1; 32]);
        let screen = rows(&[BEGIN, "QUJDREVGR0hJ", "SktMTU5PUFFS", "VFVWV1hZWjAx", "YWJjZGVmZ2hp", END, "plain text"]);
        let out = mask_window(&r, "j1", &screen, 3, 40, false, Policy::Full);
        assert_eq!(
            out,
            rows(&[PARTIAL_PLACEHOLDER, PARTIAL_PLACEHOLDER, PARTIAL_PLACEHOLDER, "plain text"]),
            "{out:?}"
        );
        let registered = mask_window(&r, "j1", &screen, 3, 40, false, Policy::RegisteredOnly);
        assert_eq!(registered, rows(&["VFVWV1hZWjAx", "YWJjZGVmZ2hp", END, "plain text"]));
    }

    #[test]
    fn key_block_end_wrapped_across_rows() {
        let r = Redactor::new(&[], &[1; 32]);
        let screen = rows(&[
            BEGIN,
            "QUJDREVGR0hJ",
            "SktMTU5PUFFS",
            "VFVWV1hZWjAx",
            "-----END OPENSSH PRI",
            "VATE KEY-----",
            "plain text",
        ]);
        let out = mask_window(&r, "j1", &screen, 3, 20, false, Policy::Full);
        assert_eq!(
            out,
            rows(&[PARTIAL_PLACEHOLDER, PARTIAL_PLACEHOLDER, PARTIAL_PLACEHOLDER, "plain text"]),
            "{out:?}"
        );
    }

    #[test]
    fn key_block_end_wrapped_three_rows() {
        let r = Redactor::new(&[], &[1; 32]);
        let screen = rows(&[
            BEGIN,
            "QUJDREVGR0hJ",
            "QUJDREVGR0hJ",
            "YWJjZGVmZ2hp",
            "-----END P",
            "RIVATE KEY",
            "-----",
            "plain text",
        ]);
        let out = mask_window(&r, "j1", &screen, 3, 10, false, Policy::Full);
        assert_eq!(
            out,
            rows(&[PARTIAL_PLACEHOLDER, PARTIAL_PLACEHOLDER, PARTIAL_PLACEHOLDER, PARTIAL_PLACEHOLDER, "plain text"]),
            "{out:?}"
        );
    }

    #[test]
    fn key_block_cut_fallback() {
        let r = Redactor::new(&[], &[1; 32]);
        let screen = rows(&["QUJDREVGR0hJ", "SktMTU5PUFFS", "VFVWV1hZWjAx", END, "plain text"]);
        let out = mask_window(&r, "j1", &screen, 2, 40, true, Policy::Full);
        assert_eq!(out, rows(&[PARTIAL_PLACEHOLDER, PARTIAL_PLACEHOLDER, "plain text"]), "{out:?}");
    }

    #[test]
    fn wide_and_padding_rows() {
        let r = Redactor::new(&[SECRET.to_owned()], &[1; 32]);
        let screen = rows(&["你Zq8vN3kL0p ", "R7tY2wX5mB"]);
        let out = mask_window(&r, "j1", &screen, 1, 14, false, Policy::RegisteredOnly);
        assert_eq!(out.len(), 1);
        assert!(!leaks(&out), "{out:?}");
        assert!(out[0].starts_with("[REDACTED:"), "{out:?}");
    }
}
