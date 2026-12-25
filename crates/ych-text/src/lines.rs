//! Line ranges and regex hits over job output (P2-11, spec §12.8).
//!
//! Input is the same masked `LogSlice` views use, so a pattern can never
//! probe a secret's value. Lines are normalized as in §13.3 except that
//! repeated lines are NOT collapsed: every original line keeps its number.
use std::borrow::Cow;

use regex::{Regex, RegexBuilder};

use crate::view::{LogSlice, Region, Stream, for_each_region_line, shorten};

/// Lines longer than this many UTF-8 bytes are shortened in the middle with `…`.
pub const MAX_LINE_BYTES: usize = 1000;

/// Cap compiled regex size so pathological patterns fail fast with `PatternError`.
const REGEX_SIZE_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct LineQuery<'a> {
    pub from: Option<u64>,
    pub to: Option<u64>,
    pub grep: Option<&'a str>,
    pub context: u32,
    pub max_matches: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedLine {
    pub n: u64,
    pub stream: Stream,
    pub text: String,
    pub hit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    pub lines: Vec<SelectedLine>,
    pub matches: u64,
    pub truncated: bool,
    /// `(first, last)` requested lines that the slice does not contain.
    pub gaps: Vec<(u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternError {
    /// Longer than `ych_proto::MAX_GREP_LEN`, invalid syntax, or too large compiled.
    Invalid(String),
}

/// Scan one region line by line without collecting all lines into memory.
/// Calls `f(n, stream, text, advance)`; returns `(last_line_n, next_line_n)`.
fn scan_region<'a>(region: &Region<'a>, mut f: impl FnMut(u64, Stream, Cow<'a, str>)) -> (Option<u64>, u64) {
    let mut next_n = region.first_line;
    let mut last_n = None;
    for_each_region_line(region, |stream, text, _newline, advance| {
        let n = next_n;
        if advance {
            next_n += 1;
        }
        last_n = Some(n);
        f(n, stream, text);
    });
    (last_n, next_n)
}

fn push_gap(gaps: &mut Vec<(u64, u64)>, raw_first: u64, raw_last: u64, req_from: u64, req_to: u64) {
    if raw_first > raw_last || req_from > req_to {
        return;
    }
    let lo = raw_first.max(req_from);
    let hi = raw_last.min(req_to);
    if lo <= hi {
        gaps.push((lo, hi));
    }
}

/// Each returned line costs its text bytes (UTF-8) plus one (spec §12.8).
fn line_cost(text: &str) -> u64 {
    text.len() as u64 + 1
}

#[allow(clippy::too_many_arguments)]
fn maybe_select(
    out: &mut Vec<SelectedLine>,
    used: &mut u64,
    budget: u64,
    budget_hit: &mut bool,
    truncated: &mut bool,
    n: u64,
    stream: Stream,
    text: &str,
    hit: bool,
) {
    if *budget_hit {
        return;
    }
    let (text, was_shortened) = maybe_shorten(text);
    let cost = line_cost(&text);
    if used.saturating_add(cost) > budget {
        *budget_hit = true;
        *truncated = true;
        return;
    }
    if was_shortened {
        *truncated = true;
    }
    *used += cost;
    out.push(SelectedLine { n, stream, text, hit });
}

struct FirstPass {
    last_n: Option<u64>,
    next_n: u64,
    windows: Vec<(u64, u64)>,
}

#[allow(clippy::too_many_arguments)]
fn first_pass_region(
    region: &Region<'_>,
    re: &Regex,
    req_from: u64,
    req_to_cap: u64,
    ctx: u64,
    max_matches: u64,
    matches: &mut u64,
    truncated: &mut bool,
) -> FirstPass {
    let mut windows: Vec<(u64, u64)> = Vec::new();
    let (last_n, next_n) = scan_region(region, |n, _stream, text| {
        if n < req_from || n > req_to_cap {
            return;
        }
        if re.is_match(&text) {
            *matches += 1;
            if *matches <= max_matches {
                let lo = n.saturating_sub(ctx).max(req_from);
                let hi = n.saturating_add(ctx).min(req_to_cap);
                if let Some(last) = windows.last_mut()
                    && lo <= last.1.saturating_add(1)
                {
                    last.1 = last.1.max(hi);
                } else {
                    windows.push((lo, hi));
                }
            } else {
                *truncated = true;
            }
        }
    });
    FirstPass { last_n, next_n, windows }
}

fn select_grep(
    input: &LogSlice<'_>,
    re: &Regex,
    req_from: u64,
    query: &LineQuery<'_>,
    budget: u64,
    ctx: u64,
    max_matches: u64,
) -> Selected {
    let req_to_cap = query.to.unwrap_or(u64::MAX);
    let mut matches = 0u64;
    let mut truncated = false;
    let head = first_pass_region(&input.head, re, req_from, req_to_cap, ctx, max_matches, &mut matches, &mut truncated);
    let tail = input
        .tail
        .as_ref()
        .map(|tail| first_pass_region(tail, re, req_from, req_to_cap, ctx, max_matches, &mut matches, &mut truncated));

    let tail_first = input.tail.as_ref().map(|r| r.first_line);
    let last_available = match (&tail, tail_first) {
        (Some(t), Some(first)) => t.last_n.unwrap_or_else(|| first.saturating_sub(1)),
        _ => head.last_n.unwrap_or(0),
    };
    let req_to = query.to.unwrap_or(last_available);
    if req_from > req_to {
        return Selected { lines: Vec::new(), matches: 0, truncated: false, gaps: Vec::new() };
    }

    let mut gaps = Vec::new();
    if input.head.first_line > 1 {
        push_gap(&mut gaps, 1, input.head.first_line - 1, req_from, req_to);
    }
    if let (Some(tail_region), Some(_)) = (&input.tail, &tail)
        && head.next_n < tail_region.first_line
    {
        push_gap(&mut gaps, head.next_n, tail_region.first_line - 1, req_from, req_to);
    }

    let mut out = Vec::new();
    let mut used = 0u64;
    let mut budget_hit = false;
    let mut seen_matches = 0u64;

    // Clip first-pass windows to the actual requested end (when `to` was defaulted).
    let clip = |mut windows: Vec<(u64, u64)>| -> Vec<(u64, u64)> {
        windows.retain_mut(|(lo, hi)| {
            *hi = (*hi).min(req_to);
            *lo >= req_from && *lo <= *hi
        });
        windows
    };
    let head_windows = clip(head.windows);
    let tail_windows = tail.as_ref().map(|t| clip(t.windows.clone())).unwrap_or_default();

    let mut emit_region = |region: &Region<'_>, windows: Vec<(u64, u64)>| {
        if windows.is_empty() {
            return;
        }
        let mut w_idx = 0usize;
        scan_region(region, |n, stream, text| {
            if n < req_from || n > req_to {
                return;
            }
            let is_match = re.is_match(&text);
            let hit = if is_match {
                let collected = seen_matches < max_matches;
                seen_matches += 1;
                collected
            } else {
                false
            };
            while w_idx < windows.len() && n > windows[w_idx].1 {
                w_idx += 1;
            }
            if w_idx >= windows.len() || n < windows[w_idx].0 {
                return;
            }
            if budget_hit {
                truncated = true;
                return;
            }
            maybe_select(&mut out, &mut used, budget, &mut budget_hit, &mut truncated, n, stream, &text, hit);
        });
    };
    emit_region(&input.head, head_windows);
    if let Some(tail_region) = input.tail.as_ref() {
        emit_region(tail_region, tail_windows);
    }

    Selected { lines: out, matches, truncated, gaps }
}

fn select_range(input: &LogSlice<'_>, req_from: u64, query: &LineQuery<'_>, budget: u64) -> Selected {
    let to_cap = query.to.unwrap_or(u64::MAX);
    if let Some(to) = query.to
        && req_from > to
    {
        return Selected { lines: Vec::new(), matches: 0, truncated: false, gaps: Vec::new() };
    }
    let mut out = Vec::new();
    let mut used = 0u64;
    let mut truncated = false;
    let mut budget_hit = false;

    let mut select_region = |region: &Region<'_>| -> (Option<u64>, u64) {
        scan_region(region, |n, stream, text| {
            if n < req_from || n > to_cap {
                return;
            }
            maybe_select(&mut out, &mut used, budget, &mut budget_hit, &mut truncated, n, stream, &text, false);
        })
    };
    let (head_last, head_end) = select_region(&input.head);
    let (tail_last, tail_first) = match &input.tail {
        Some(tail) => {
            let (last, _) = select_region(tail);
            (last, Some(tail.first_line))
        }
        None => (None, None),
    };
    let last_available = match tail_first {
        Some(first) => tail_last.unwrap_or_else(|| first.saturating_sub(1)),
        None => head_last.unwrap_or(0),
    };
    let req_to = query.to.unwrap_or(last_available);
    if req_from > req_to {
        return Selected { lines: Vec::new(), matches: 0, truncated: false, gaps: Vec::new() };
    }
    let mut gaps = Vec::new();
    if input.head.first_line > 1 {
        push_gap(&mut gaps, 1, input.head.first_line - 1, req_from, req_to);
    }
    if let Some(first) = tail_first
        && head_end < first
    {
        push_gap(&mut gaps, head_end, first - 1, req_from, req_to);
    }
    Selected { lines: out, matches: 0, truncated, gaps }
}

/// A `grep` pattern compiled with the limits of spec §12.8 (also used by
/// the `file` condition of `wait`, §19).
#[derive(Debug, Clone)]
pub struct Pattern(regex::Regex);

impl Pattern {
    pub fn new(pat: &str) -> Result<Self, PatternError> {
        if pat.chars().count() > ych_proto::MAX_GREP_LEN {
            return Err(PatternError::Invalid(format!("pattern exceeds {} characters", ych_proto::MAX_GREP_LEN)));
        }
        let re = RegexBuilder::new(pat)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|e| PatternError::Invalid(e.to_string()))?;
        Ok(Pattern(re))
    }

    /// Whether this pattern matches one already-masked line of text.
    pub fn is_match(&self, line: &str) -> bool {
        self.0.is_match(line)
    }
}

pub fn select(input: &LogSlice<'_>, query: &LineQuery<'_>, budget: u32) -> Result<Selected, PatternError> {
    let regex = match query.grep {
        Some(pat) => Some(Pattern::new(pat)?.0),
        None => None,
    };

    let req_from = query.from.unwrap_or(1).max(1);
    let budget = u64::from(budget);
    match regex {
        None => Ok(select_range(input, req_from, query, budget)),
        Some(re) => {
            if let Some(to) = query.to
                && req_from > to
            {
                return Ok(Selected { lines: Vec::new(), matches: 0, truncated: false, gaps: Vec::new() });
            }
            let ctx = u64::from(query.context);
            let max_matches = u64::from(query.max_matches);
            Ok(select_grep(input, &re, req_from, query, budget, ctx, max_matches))
        }
    }
}

fn maybe_shorten(text: &str) -> (String, bool) {
    if text.len() > MAX_LINE_BYTES { (shorten(text, MAX_LINE_BYTES), true) } else { (text.to_owned(), false) }
}

#[cfg(test)]
mod pattern_tests {
    use super::{Pattern, PatternError};

    #[test]
    fn pattern_matches_masked_lines() -> Result<(), PatternError> {
        let p = Pattern::new("^ready")?;
        let lines = ["boot", "ready now", "ready again"];
        assert_eq!(lines.iter().filter(|line| p.is_match(line)).count(), 2);
        assert!(!p.is_match("nothing"));
        assert!(Pattern::new("(").is_err());
        assert!(Pattern::new(&"a".repeat(1001)).is_err());
        Ok(())
    }
}
