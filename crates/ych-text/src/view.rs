//! Bounded views (spec §13). Input chunks stay in arrival order.
pub use ych_proto::ViewMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, Copy)]
pub struct Chunk<'a> {
    pub stream: Stream,
    pub bytes: &'a [u8],
}

/// One contiguous region. For a rotated log, supply the pinned head and
/// rolling tail separately so the gap remains visible in the view.
#[derive(Debug, Clone, Copy)]
pub struct Region<'a> {
    /// One-based original line number.
    pub first_line: u64,
    pub chunks: &'a [Chunk<'a>],
}

#[derive(Debug, Clone, Copy)]
pub struct LogSlice<'a> {
    pub head: Region<'a>,
    /// Non-overlapping continuation after rotation, if any.
    pub tail: Option<Region<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmittedRange {
    pub first: u64,
    pub last: u64,
    /// None for a rotated gap whose contents are unavailable.
    pub signals: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    pub text: String,
    pub truncated: bool,
    pub omitted_ranges: Vec<OmittedRange>,
    /// Original one-based line numbers of detected diagnostics.
    pub signal_lines: Vec<u64>,
}

use regex::Regex;
use std::{borrow::Cow, collections::BTreeSet, io::BufRead, sync::LazyLock};

static SIGNAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:error|exception)\b|",
        r"\b(?:fatal|panic|panicked|traceback|fail|failed|failure|denied|refused|cannot|killed)\b|",
        r"err!|not found|segmentation fault|out of memory"
    ))
    .expect("diagnostic pattern")
});

static ESCAPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\|$))").expect("terminal sequences")
});

// Test eight bytes at once for a zero byte (the high bit marks a borrow).
fn has_zero(word: u64) -> bool {
    word.wrapping_sub(0x0101010101010101) & !word & 0x8080808080808080 != 0
}

fn diagnostic(text: &str) -> bool {
    // Every alternative contains A, E or O in either case. Reject lines
    // without even a candidate before running the Unicode word matcher.
    let (words, rest) = text.as_bytes().as_chunks::<8>();
    let candidate = words.iter().any(|w| {
        let lower = u64::from_ne_bytes(*w) | 0x2020202020202020;
        has_zero(lower ^ 0x6161616161616161)
            || has_zero(lower ^ 0x6565656565656565)
            || has_zero(lower ^ 0x6f6f6f6f6f6f6f6f)
    }) || rest.iter().any(|b| matches!(b.to_ascii_lowercase(), b'a' | b'e' | b'o'));
    candidate && SIGNAL.is_match(text)
}

/// One line's normalization of spec §13.3 (UTF-8 with U+FFFD, ANSI CSI/OSC
/// stripped, text before the last CR dropped, backspace applied). Used for
/// the prompt line of spec §12.10.
pub fn normalize_line(raw: &[u8]) -> String {
    normalize(raw).into_owned()
}

pub(crate) fn normalize(raw: &[u8]) -> Cow<'_, str> {
    let text = match str::from_utf8(raw) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => String::from_utf8_lossy(raw),
    };
    let (words, rest) = raw.as_chunks::<8>();
    if !words.iter().any(|w| has_zero(u64::from_ne_bytes(*w) & 0xe0e0e0e0e0e0e0e0)) && !rest.iter().any(|b| *b < 32) {
        return text;
    }
    let stripped = ESCAPE.replace_all(&text, "");
    let mut out = String::new();
    for ch in stripped.rsplit('\r').next().unwrap_or_default().chars() {
        if ch == '\x08' {
            out.pop();
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

struct Line<'a> {
    text: Cow<'a, str>,
    stream: Stream,
    first: u64,
    last: u64,
    newline: bool,
    signal: bool,
}

impl Line<'_> {
    fn len(&self) -> usize {
        self.text.len() + usize::from(self.newline)
    }
}

#[derive(Default)]
struct Log<'a> {
    lines: Vec<Line<'a>>,
    signals: Vec<u64>,
    end: u64,
    start: u64,
    rotation: Option<u64>,
}

impl<'a> Log<'a> {
    // Line numbers are cumulative newline counts plus one (spec §13.2). A
    // half-line cut by a stream switch is still shown separately, but does not
    // consume a line number because no newline ended it.
    fn push(&mut self, stream: Stream, text: Cow<'a, str>, newline: bool, advance: bool) {
        let n = self.end;
        if advance {
            self.end += 1;
        }
        let signal = if let Some(prev) = self.lines.last_mut()
            && prev.last + 1 == n
            && prev.stream == stream
            && prev.text == text
        {
            prev.last = n;
            prev.newline = newline;
            prev.signal
        } else {
            let signal = diagnostic(&text);
            self.lines.push(Line { text, stream, first: n, last: n, newline, signal });
            signal
        };
        if signal {
            self.signals.push(n);
        }
    }

    // Borrow complete lines. Buffer only a partial line across chunk boundaries
    // so even a split code point, CRLF or terminal escape is decoded once.
    fn region(&mut self, region: &Region<'a>) {
        self.end = region.first_line;
        for_each_region_line(region, |stream, text, newline, advance| {
            self.push(stream, text, newline, advance);
        });
    }

    // The neighbors are selected indices. The gap may contain both skipped
    // lines and missing log data, in which case its total count is unknown.
    fn gap(&self, left: Option<usize>, right: Option<usize>) -> Option<OmittedRange> {
        let first = left.map_or(self.start, |i| self.lines[i].last + 1);
        let end = right.map_or(self.end, |i| self.lines[i].first);
        if first >= end {
            return None;
        }
        let known = self.rotation.is_none_or(|n| n < first || n >= end);
        let signals = known.then(|| {
            (self.signals.partition_point(|&n| n < end) - self.signals.partition_point(|&n| n < first)) as u64
        });
        Some(OmittedRange { first, last: end - 1, signals })
    }
}

impl OmittedRange {
    fn marker(&self) -> String {
        let count = self.signals.map_or_else(|| "?".into(), |n| n.to_string());
        format!("⟨L{}–{}; errors={count}⟩\n", self.first, self.last)
    }
}

pub(crate) fn for_each_region_line<'a>(region: &Region<'a>, mut push: impl FnMut(Stream, Cow<'a, str>, bool, bool)) {
    let mut pending = Vec::new();
    let mut stream = Stream::Stdout;
    for (index, chunk) in region.chunks.iter().enumerate() {
        if chunk.bytes.is_empty() {
            continue;
        }
        if chunk.stream != stream && !pending.is_empty() {
            push(stream, Cow::Owned(normalize(&pending).into_owned()), true, false);
            pending.clear();
        }
        stream = chunk.stream;
        let mut rest = chunk.bytes;
        while !rest.is_empty() {
            let before = rest;
            let len = rest.skip_until(b'\n').expect("slice read");
            let bytes = &before[..len];
            if !bytes.ends_with(b"\n") {
                if pending.is_empty() && index + 1 == region.chunks.len() {
                    push(stream, normalize(bytes), false, true);
                    break;
                }
                pending.extend_from_slice(bytes);
                break;
            }
            let raw = &bytes[..len - 1];
            if pending.is_empty() {
                push(stream, normalize(raw.strip_suffix(b"\r").unwrap_or(raw)), true, true);
            } else {
                pending.extend_from_slice(raw);
                let raw = pending.strip_suffix(b"\r").unwrap_or(&pending);
                push(stream, Cow::Owned(normalize(raw).into_owned()), true, true);
                pending.clear();
            }
        }
    }
    if !pending.is_empty() {
        push(stream, Cow::Owned(normalize(&pending).into_owned()), false, true);
    }
}

pub(crate) fn shorten(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.into();
    }
    if limit < 3 {
        return text[..text.floor_char_boundary(limit)].into();
    }
    let side = limit - 3;
    let left = text.floor_char_boundary(side.div_ceil(2));
    let right = text.ceil_char_boundary(text.len() - (side - left));
    format!("{}…{}", &text[..left], &text[right..])
}

// Maintain the exact rendered size. Inserting one line replaces one
// omission marker with at most two, even when context windows overlap.
struct Selection<'a> {
    log: &'a Log<'a>,
    indices: BTreeSet<usize>,
    used: usize,
    shortened: Option<(usize, String)>,
}

impl Selection<'_> {
    fn cost_before_text(&self, i: usize) -> usize {
        let left = self.indices.range(..i).next_back().copied();
        let right = self.indices.range(i..).next().copied();
        let cost = |l, r| self.log.gap(l, r).map_or(0, |g| g.marker().len());
        self.used - cost(left, right) + cost(left, Some(i)) + cost(Some(i), right)
    }

    fn add(&mut self, i: usize, limit: usize) -> bool {
        if self.indices.contains(&i) {
            return true;
        }
        let size = self.cost_before_text(i) + self.log.lines[i].len();
        if size > limit {
            return false;
        }
        self.indices.insert(i);
        self.used = size;
        true
    }

    fn edge(&mut self, indices: impl Iterator<Item = usize>, limit: usize) {
        for i in indices {
            if !self.add(i, limit) {
                break;
            }
        }
    }

    fn fill(&mut self, budget: usize, mode: ViewMode) {
        let n = self.log.lines.len();
        if mode == ViewMode::Head {
            self.edge(0..n, budget);
            return;
        }
        if mode != ViewMode::Auto {
            self.edge((0..n).rev(), budget);
            return;
        }
        let spare = budget - self.used;
        self.edge((0..n).rev(), self.used + spare / 2);
        self.edge(0..n, self.used + spare * 15 / 100);
        let mut chosen = Vec::new();
        let mut oversized = None;
        for (i, line) in self.log.lines.iter().enumerate() {
            if line.signal && self.add(i, budget) {
                chosen.push(i);
            } else if line.signal && line.len() > budget && oversized.is_none() {
                oversized = Some(i);
            }
        }
        // Use leftover signal space for a diagnostic too large to fit even
        // on its own. Never displace a complete diagnostic for its context.
        if let Some(i) = oversized {
            let line = &self.log.lines[i];
            let fixed = self.cost_before_text(i) + usize::from(line.newline);
            if fixed + 5 <= budget {
                let text = shorten(&line.text, budget - fixed);
                self.used = fixed + text.len();
                self.shortened = Some((i, text));
                self.indices.insert(i);
            }
        }
        for delta in 1..=2 {
            for &i in &chosen {
                if i >= delta {
                    self.add(i - delta, budget);
                }
                if i + delta < n {
                    self.add(i + delta, budget);
                }
            }
        }
        self.edge((0..n).rev(), budget);
        self.edge(0..n, budget);
    }

    fn finish(&self, markers: bool, truncated: bool) -> Rendered {
        let mut text = String::new();
        let mut omitted_ranges = Vec::new();
        let mut left = None;
        for right in self.indices.iter().copied().map(Some).chain([None]) {
            if let Some(gap) = self.log.gap(left, right) {
                if markers {
                    text.push_str(&gap.marker());
                }
                omitted_ranges.push(gap);
            }
            if let Some(i) = right {
                let line = &self.log.lines[i];
                match &self.shortened {
                    Some((index, short)) if *index == i => text.push_str(short),
                    _ => text.push_str(&line.text),
                }
                if line.newline {
                    text.push('\n');
                }
            }
            left = right;
        }
        Rendered {
            text,
            truncated: truncated || self.shortened.is_some() || !omitted_ranges.is_empty(),
            omitted_ranges,
            signal_lines: Vec::new(),
        }
    }
}

fn mandatory(lines: &[Line<'_>]) -> Vec<usize> {
    let mut need = [1usize, 3];
    let mut result = Vec::new();
    for (i, line) in lines.iter().enumerate().rev() {
        let count = &mut need[usize::from(line.stream == Stream::Stderr)];
        if *count > 0 {
            result.push(i);
            *count = count.saturating_sub((line.last - line.first + 1) as usize);
        }
        if need == [0, 0] {
            break;
        }
    }
    result
}

fn select(log: &mut Log<'_>, budget: usize, mode: ViewMode) -> Rendered {
    let mut sel = Selection {
        log,
        indices: BTreeSet::new(),
        used: log.gap(None, None).map_or(0, |g| g.marker().len()),
        shortened: None,
    };
    if mode == ViewMode::None || budget == 0 {
        return sel.finish(false, false);
    }
    let total: usize = log.lines.iter().map(Line::len).sum();
    if log.rotation.is_none() && total <= budget {
        let mut text = String::with_capacity(total);
        for line in &log.lines {
            text.push_str(&line.text);
            if line.newline {
                text.push('\n');
            }
        }
        return Rendered { text, truncated: false, omitted_ranges: vec![], signal_lines: vec![] };
    }
    if let Some(first) = log.rotation {
        let split = log.lines.partition_point(|line| line.first < first);
        let gap = log.gap(split.checked_sub(1), (split < log.lines.len()).then_some(split));
        if gap.is_some_and(|g| total + g.marker().len() <= budget) {
            sel.indices.extend(0..log.lines.len());
            return sel.finish(true, false);
        }
    }
    let required = mandatory(&log.lines);
    for &i in &required {
        sel.add(i, usize::MAX);
    }
    if sel.used <= budget {
        sel.fill(budget, mode);
        return sel.finish(true, false);
    }

    // Give short mandatory lines their full size before dividing the
    // remainder between long lines. If even ellipses cannot fit, remove
    // markers, then spend the remaining bytes newest first.
    let marker_cost = sel.used - required.iter().map(|&i| log.lines[i].len()).sum::<usize>();
    let minimum = required
        .iter()
        .map(|&i| {
            let line = &log.lines[i];
            line.text.len().min(3) + usize::from(line.newline)
        })
        .sum::<usize>();
    let markers = marker_cost + minimum <= budget;
    let mut remaining = if markers { budget - marker_cost } else { budget };
    let mut order = required;
    if minimum <= remaining {
        order.sort_by_key(|&i| log.lines[i].len());
    }
    let mut kept = BTreeSet::new();
    let mut reserved = minimum;
    for (pos, &i) in order.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        let line = &mut log.lines[i];
        let cap = if minimum <= budget {
            // Reserve a separator even for the shortest non-final lines.
            let min = line.text.len().min(3) + usize::from(line.newline);
            reserved -= min;
            remaining.div_ceil(order.len() - pos).clamp(min, remaining - reserved)
        } else {
            remaining
        };
        if line.len() > cap {
            if cap <= 3 {
                line.newline = false;
            }
            line.text = Cow::Owned(shorten(&line.text, cap - usize::from(line.newline)));
        }
        if line.len() > 0 {
            remaining -= line.len();
            kept.insert(i);
        }
    }
    Selection { log, indices: kept, used: 0, shortened: None }.finish(markers, true)
}

pub fn render(input: &LogSlice<'_>, budget: u32, mode: ViewMode) -> Rendered {
    let mut log = Log { start: input.head.first_line, ..Log::default() };
    log.region(&input.head);
    if let Some(tail) = &input.tail {
        // The tail starts at cumulative newlines + 1, so it can share the
        // number of an unterminated last line in the head but never precede
        // it. Mark the gap as unknown-signal unconditionally: a rotated or
        // unscanned middle may have contained diagnostics we did not see.
        let rotation_line = log.end.min(tail.first_line);
        log.rotation = Some(rotation_line);
        if let Some(line) = log.lines.last_mut() {
            line.newline = true;
        }
        log.region(tail);
    }
    for line in &mut log.lines {
        if line.last > line.first {
            line.text = Cow::Owned(format!("{} ⟨×{}⟩", line.text, line.last - line.first + 1));
        }
    }
    let mut result = select(&mut log, budget as usize, mode);
    result.signal_lines = log.signals;
    result
}
