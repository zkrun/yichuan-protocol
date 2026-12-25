//! Redaction contracts (spec §14). Never derive Debug over secret material.

mod ids;
mod json;
mod json_scan;
mod patterns;
pub mod region;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;

pub use self::ids::derive_host_key;
use self::ids::{ScopeCache, ScopeTable, hmac_hex};
use self::json::{collect_json_field_spans, json_escape};
pub use self::json_scan::{JSON_STATE_BYTES, JsonScanState};
use self::patterns::{collect_open_value_spans, collect_pattern_spans};

/// Minimum Unicode character length of a registered secret prefix masked at a
/// truncation boundary (spec §14.1).
const MIN_PREFIX_CHARS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    RegisteredOnly,
    Full,
}

/// Text that replaces a masked span whose whole value is not in the masked
/// text (spec §13.2 "Partial values"). It carries no ID.
pub const PARTIAL_PLACEHOLDER: &str = "[REDACTED:partial]";

/// Which edges of a masked text are cut (spec §13.2): the text continues
/// beyond that edge but the rest was not part of the masking input. The
/// default (no cut edges) is a whole text, as in `scrub_text`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cut {
    /// The text starts after byte 0 of its source (P is cut).
    pub start: bool,
    /// More text follows that was not included (the following text is cut,
    /// or the read ends at a rotation gap).
    pub end: bool,
}

/// One masked byte range `start..end` of the input to [`Redactor::mask_spans`].
///
/// When `partial` is false, the span is one whole value: replace it with
/// `[REDACTED:<id>]`, the id coming from [`Redactor::resolve_ids`] over the
/// span's bytes. When true, replace it with [`PARTIAL_PLACEHOLDER`] and do
/// not pass its bytes to `resolve_ids`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaskSpan {
    pub start: usize,
    pub end: usize,
    pub partial: bool,
}

/// Sort `spans` and merge every group that shares at least one byte into
/// one span. A merged group of two or more spans is partial: its bytes are
/// not one known value. Use it to add spans of your own (for example the
/// spec §13.2 rule 4 key-block span) to the result of `mask_spans`. Empty
/// spans are dropped.
pub fn merge_mask_spans(spans: &mut Vec<MaskSpan>) {
    spans.retain(|s| s.start < s.end);
    if spans.len() <= 1 {
        return;
    }
    spans.sort_unstable_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));
    let mut merged: Vec<MaskSpan> = Vec::with_capacity(spans.len());
    for span in spans.drain(..) {
        if let Some(last) = merged.last_mut()
            && span.start < last.end
        {
            last.end = last.end.max(span.end);
            last.partial = true;
            continue;
        }
        merged.push(span);
    }
    *spans = merged;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    /// At least `max_needle_len` bytes follow every position before `limit`, so
    /// no position in `0..limit` can be a proper prefix of a registered needle.
    FullLookahead,
    /// Scan to the end of the slice, stopping once the remaining suffix is a
    /// proper prefix of any registered needle.
    HoldProperPrefix,
    /// Final flush at EOF: also match truncated >= 16-char prefixes reaching EOF.
    Eof,
}

pub struct Redactor {
    needles: Vec<String>,
    max_needle_len: usize,
    host_key: Vec<u8>,
    scopes: ScopeCache,
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redactor").field("needle_count", &self.needles.len()).finish_non_exhaustive()
    }
}

impl Redactor {
    /// Own the configured secrets and key. Callers need not retain the inputs.
    pub fn new(secrets: &[String], host_key: &[u8]) -> Self {
        let mut set = BTreeSet::new();
        for secret in secrets {
            if secret.is_empty() {
                continue;
            }
            set.insert(secret.clone());
            let std_esc = json_escape(secret, false, false);
            if !std_esc.is_empty() {
                set.insert(std_esc);
            }
            let ascii_esc = json_escape(secret, true, false);
            if !ascii_esc.is_empty() {
                set.insert(ascii_esc);
            }
            if secret.contains(['<', '>', '&']) {
                let html_esc = json_escape(secret, false, true);
                if !html_esc.is_empty() {
                    set.insert(html_esc);
                }
            }
        }
        let needles: Vec<String> = set.into_iter().collect();
        let max_needle_len = needles.iter().map(String::len).max().unwrap_or(0);
        Self { needles, max_needle_len, host_key: host_key.to_vec(), scopes: ScopeCache::default() }
    }

    /// Consume one logical stream. Emit only safe bytes, including at EOF.
    pub fn scrub_stream<B: AsRef<[u8]>>(
        &self,
        scope: &str,
        chunks: impl IntoIterator<Item = B>,
        policy: Policy,
        mut emit: impl FnMut(&[u8]),
    ) {
        match policy {
            Policy::RegisteredOnly => self.scrub_stream_registered(scope, chunks, &mut emit),
            Policy::Full => {
                let mut input = Vec::new();
                for chunk in chunks {
                    input.extend_from_slice(chunk.as_ref());
                }
                self.scrub_bytes_batch(scope, &input, Policy::Full, &mut emit);
            }
        }
    }

    pub fn scrub_text(&self, scope: &str, text: &str, policy: Policy) -> String {
        let mut out = Vec::with_capacity(text.len());
        self.scrub_bytes_batch(scope, text.as_bytes(), policy, &mut |slice| {
            out.extend_from_slice(slice);
        });
        String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }

    /// Spans of `input` to mask under `policy`, sorted and non-overlapping
    /// (spec §14.1–§14.2, §13.2 "Partial values").
    ///
    /// `input` is any byte string: invalid UTF-8 and characters split at
    /// either edge are allowed. Credential patterns read each invalid
    /// sequence as one U+FFFD (spec §13.2 "Split characters"); offsets are
    /// always byte offsets into `input`. With `Cut::default()` the spans are
    /// exactly the ones `scrub_text` / `scrub_stream` replace, none partial.
    ///
    /// With cut edges, a span touching a cut edge is partial, and under
    /// `Policy::Full` a cut end also masks values that are still open there
    /// (a quoted assignment, YAML or Bearer value, or a URL password, opened
    /// on the last line without its closing delimiter), as partial spans.
    pub fn mask_spans(&self, input: &[u8], policy: Policy, cut: Cut) -> Vec<MaskSpan> {
        self.mask_spans_from(input, policy, cut, &JsonScanState::new())
    }

    /// [`mask_spans`](Self::mask_spans) for a text that does not start at
    /// byte 0 of its source, resuming the JSON field scan from `json`, its
    /// state at the start of `input` (spec §13.2 "JSON field state").
    ///
    /// JSON field spans are then exactly the ones a scan of the whole source
    /// finds, clipped to `input`: a span whose start (in the whole-source
    /// scan) is at or before the start of `input` starts at 0 and is
    /// partial. A span that starts after it and touches no cut edge is
    /// whole, even if its field name lies before `input`. A span's start is
    /// its first masked byte: for a JSON string the byte after the opening
    /// quote, for a composite or number its first byte. So a resume right
    /// after an opening quote gives a partial span at 0.
    /// When `json.offset()` is not 0 the start counts as cut even if
    /// `cut.start` is false.
    pub fn mask_spans_from(&self, input: &[u8], policy: Policy, cut: Cut, json: &JsonScanState) -> Vec<MaskSpan> {
        let len = input.len();
        let cut_start = cut.start || json.offset() > 0;
        let mut spans: Vec<MaskSpan> = self
            .collect_spans(input, policy, cut.end, json)
            .into_iter()
            .map(|(start, end)| MaskSpan { start, end, partial: (cut_start && start == 0) || (cut.end && end == len) })
            .collect();
        if cut.end && policy == Policy::Full {
            let text = LossyText::new(input);
            let mut open = Vec::new();
            collect_open_value_spans(text.as_bytes(), &mut open);
            if !open.is_empty() {
                spans.extend(open.into_iter().map(|(start, end)| MaskSpan {
                    start: text.raw_offset(start),
                    end: text.raw_offset(end),
                    partial: true,
                }));
                merge_mask_spans(&mut spans);
            }
        }
        spans
    }

    /// Final placeholder IDs (hex digits, without `[REDACTED:` `]`) for
    /// `values` in `scope`, in the same order (spec §14.3). Call it once per
    /// response with every whole value that response shows.
    ///
    /// Registered candidates (registered values, their JSON escapes and their
    /// prefixes of at least 16 characters) keep their fixed per-scope IDs.
    /// Every other value starts at four hex digits and extends by four
    /// together with any value of this call or fixed ID it collides with.
    /// Equal values get equal IDs; duplicates in `values` are allowed. Never
    /// log or serialize the values.
    pub fn resolve_ids(&self, scope: &str, values: &[&[u8]]) -> Vec<String> {
        let distinct: Vec<&[u8]> = values.iter().copied().collect::<BTreeSet<_>>().into_iter().collect();
        let ids = self.resolve_id_map(scope, &distinct);
        values.iter().map(|value| ids.get(value).cloned().unwrap_or_default()).collect()
    }

    /// Private edit-time mapping under Full policy. Never log or serialize it.
    pub fn placeholders(&self, scope: &str, original_text: &str) -> BTreeMap<String, String> {
        self.placeholders_with_policy(scope, original_text, Policy::Full)
    }

    /// Placeholder → value mapping for the spans `scrub_text(scope, text,
    /// policy)` replaces, so callers can align original and scrubbed text
    /// under any policy. Never log or serialize it.
    pub fn placeholders_with_policy(
        &self,
        scope: &str,
        original_text: &str,
        policy: Policy,
    ) -> BTreeMap<String, String> {
        let bytes = original_text.as_bytes();
        let spans = self.collect_spans(bytes, policy, false, &JsonScanState::new());
        let distinct: Vec<&[u8]> = distinct_slices(bytes, &spans);
        let ids = self.resolve_id_map(scope, &distinct);

        let mut map = BTreeMap::new();
        for value in distinct {
            if let (Some(id), Ok(text)) = (ids.get(value), std::str::from_utf8(value)) {
                map.insert(id.clone(), text.to_owned());
            }
        }
        map
    }

    fn scope_table(&self, scope: &str) -> Arc<ScopeTable> {
        self.scopes.get_or_build(&self.needles, &self.host_key, scope)
    }

    fn scrub_bytes_batch(&self, scope: &str, input: &[u8], policy: Policy, emit: &mut impl FnMut(&[u8])) {
        if input.is_empty() {
            return;
        }
        let spans = self.collect_spans(input, policy, false, &JsonScanState::new());
        if spans.is_empty() {
            emit(input);
            return;
        }
        let distinct = distinct_slices(input, &spans);
        let ids = self.resolve_id_map(scope, &distinct);

        let mut cursor = 0;
        for (start, end) in spans {
            if start > cursor {
                emit(&input[cursor..start]);
            }
            if let Some(id) = ids.get(&input[start..end]) {
                let placeholder = format!("[REDACTED:{id}]");
                emit(placeholder.as_bytes());
            }
            cursor = end;
        }
        if cursor < input.len() {
            emit(&input[cursor..]);
        }
    }

    /// Prefix-only sliding-window streaming for Policy::RegisteredOnly.
    ///
    /// Registered candidate IDs for `scope` are resolved up front and cached,
    /// so streaming never defers output until EOF. After each chunk, only the
    /// longest suffix that is a proper prefix of a registered candidate is
    /// retained (at most `max_needle_len - 1` bytes, and empty when no suffix
    /// can begin a match); all other bytes emit immediately (spec §14.1).
    fn scrub_stream_registered<B: AsRef<[u8]>>(
        &self,
        scope: &str,
        chunks: impl IntoIterator<Item = B>,
        emit: &mut impl FnMut(&[u8]),
    ) {
        self.scrub_stream_registered_observed(scope, chunks, emit, &mut |_| {});
    }

    fn scrub_stream_registered_observed<B: AsRef<[u8]>>(
        &self,
        scope: &str,
        chunks: impl IntoIterator<Item = B>,
        emit: &mut impl FnMut(&[u8]),
        observe_buf_len: &mut impl FnMut(usize),
    ) {
        if self.needles.is_empty() {
            for chunk in chunks {
                let bytes = chunk.as_ref();
                if !bytes.is_empty() {
                    emit(bytes);
                    observe_buf_len(0);
                }
            }
            return;
        }

        let table = self.scope_table(scope);
        let keep = self.max_needle_len.saturating_sub(1);
        let mut buf: Vec<u8> = Vec::with_capacity(self.max_needle_len);

        for chunk in chunks {
            let bytes = chunk.as_ref();
            if bytes.is_empty() {
                continue;
            }
            if buf.is_empty() {
                let consumed =
                    self.scan_registered_prefix(scope, &table, bytes, bytes.len(), ScanMode::HoldProperPrefix, emit);
                buf.extend_from_slice(&bytes[consumed..]);
            } else {
                let prev_len = buf.len();
                if bytes.len() >= keep {
                    buf.extend_from_slice(&bytes[..keep]);
                    let consumed =
                        self.scan_registered_prefix(scope, &table, &buf, prev_len, ScanMode::FullLookahead, emit);
                    buf.clear();
                    let rest = &bytes[consumed - prev_len..];
                    let rest_consumed =
                        self.scan_registered_prefix(scope, &table, rest, rest.len(), ScanMode::HoldProperPrefix, emit);
                    buf.extend_from_slice(&rest[rest_consumed..]);
                } else {
                    buf.extend_from_slice(bytes);
                    let len = buf.len();
                    let consumed =
                        self.scan_registered_prefix(scope, &table, &buf, len, ScanMode::HoldProperPrefix, emit);
                    buf.drain(..consumed);
                }
            }
            debug_assert!(buf.len() <= keep, "retained sliding buffer must not exceed max_needle_len - 1");
            debug_assert!(
                buf.is_empty() || self.is_proper_prefix_of_any_needle(&buf),
                "retained sliding buffer must be empty or a proper prefix of a registered candidate"
            );
            observe_buf_len(buf.len());
        }

        if !buf.is_empty() {
            let len = buf.len();
            self.scan_registered_prefix(scope, &table, &buf, len, ScanMode::Eof, emit);
            buf.clear();
        }
    }

    fn scan_registered_prefix(
        &self,
        scope: &str,
        table: &ScopeTable,
        buf: &[u8],
        limit: usize,
        mode: ScanMode,
        emit: &mut impl FnMut(&[u8]),
    ) -> usize {
        let keep = self.max_needle_len.saturating_sub(1);
        let at_eof = mode == ScanMode::Eof;
        let stop_on_prefix = mode == ScanMode::HoldProperPrefix;
        let mut pos = 0;
        let mut plain_start = 0;
        while pos < limit {
            if stop_on_prefix && buf.len() - pos <= keep && self.is_proper_prefix_of_any_needle(&buf[pos..]) {
                break;
            }
            if let Some(match_len) = self.longest_registered_match(&buf[pos..], at_eof) {
                if pos > plain_start {
                    emit(&buf[plain_start..pos]);
                }
                let val = &buf[pos..pos + match_len];
                if let Some(id) = table.lookup(val) {
                    emit(format!("[REDACTED:{id}]").as_bytes());
                } else {
                    debug_assert!(at_eof, "non-EOF registered match must exist in scope table");
                    let hex = hmac_hex(&self.host_key, scope, val);
                    let id = table.resolve_late_id(&hex);
                    emit(format!("[REDACTED:{id}]").as_bytes());
                }
                pos += match_len;
                plain_start = pos;
            } else {
                pos += 1;
            }
        }
        if pos > plain_start {
            emit(&buf[plain_start..pos]);
        }
        pos
    }

    /// Returns true if `slice` is a proper prefix of any registered needle.
    ///
    /// `self.needles` is strictly sorted in ascending byte order (built from a
    /// `BTreeSet<String>`), so the first needle strictly greater than `slice`
    /// starts with `slice` iff some needle has `slice` as a proper prefix.
    fn is_proper_prefix_of_any_needle(&self, slice: &[u8]) -> bool {
        let idx = self.needles.partition_point(|n| n.as_bytes() <= slice);
        self.needles.get(idx).is_some_and(|n| n.as_bytes().starts_with(slice))
    }

    /// Longest Layer 1 match at the start of `slice`.
    /// When `at_eof` is true, `slice` reaches EOF so mid-codepoint trailing
    /// prefix bytes after >= 16 complete Unicode chars are also masked.
    fn longest_registered_match(&self, slice: &[u8], at_eof: bool) -> Option<usize> {
        let mut best: Option<usize> = None;
        for needle in &self.needles {
            let nb = needle.as_bytes();
            let common = common_prefix_len(nb, slice);
            if common == 0 {
                continue;
            }
            if common == nb.len() {
                best = Some(best.map_or(common, |b| b.max(common)));
                continue;
            }
            let char_bound = floor_char_boundary(needle, common);
            if needle[..char_bound].chars().count() >= MIN_PREFIX_CHARS {
                let matched_len = if at_eof && common == slice.len() { common } else { char_bound };
                best = Some(best.map_or(matched_len, |b| b.max(matched_len)));
            }
        }
        best
    }

    fn collect_spans(&self, input: &[u8], policy: Policy, cut_end: bool, json: &JsonScanState) -> Vec<(usize, usize)> {
        let mut spans = Vec::new();
        self.collect_registered_spans(input, &mut spans);
        if policy == Policy::Full {
            let text = LossyText::new(input);
            let mut found = Vec::new();
            collect_pattern_spans(text.as_bytes(), &mut found);
            spans.extend(found.into_iter().map(|(start, end)| (text.raw_offset(start), text.raw_offset(end))));
            // The JSON field scan reads raw bytes: only ASCII bytes take part
            // in its structure, so it agrees with the decoded text.
            collect_json_field_spans(json, input, cut_end, &mut spans);
            merge_overlapping_spans(&mut spans);
        }
        spans
    }

    fn collect_registered_spans(&self, input: &[u8], out: &mut Vec<(usize, usize)>) {
        if self.needles.is_empty() {
            return;
        }
        let mut pos = 0;
        while pos < input.len() {
            if let Some(len) = self.longest_registered_match(&input[pos..], true) {
                out.push((pos, pos + len));
                pos += len;
            } else {
                pos += 1;
            }
        }
    }

    fn resolve_id_map<'a>(&self, scope: &str, distinct: &[&'a [u8]]) -> HashMap<&'a [u8], String> {
        let table = self.scope_table(scope);
        table.resolve_batch(&self.host_key, scope, distinct)
    }
}

/// UTF-8 view of raw bytes for pattern matching: each invalid sequence reads
/// as one U+FFFD, as `String::from_utf8_lossy` does. Valid input is borrowed.
struct LossyText<'a> {
    text: Cow<'a, str>,
    /// `(decoded start of the U+FFFD, raw end of the invalid sequence)`.
    replacements: Vec<(usize, usize)>,
}

impl<'a> LossyText<'a> {
    fn new(input: &'a [u8]) -> Self {
        if let Ok(text) = std::str::from_utf8(input) {
            return Self { text: Cow::Borrowed(text), replacements: Vec::new() };
        }
        let mut text = String::with_capacity(input.len() + 16);
        let mut replacements = Vec::new();
        let mut raw = 0usize;
        for chunk in input.utf8_chunks() {
            text.push_str(chunk.valid());
            raw += chunk.valid().len();
            if !chunk.invalid().is_empty() {
                raw += chunk.invalid().len();
                replacements.push((text.len(), raw));
                text.push(char::REPLACEMENT_CHARACTER);
            }
        }
        Self { text: Cow::Owned(text), replacements }
    }

    fn as_bytes(&self) -> &[u8] {
        self.text.as_bytes()
    }

    /// Raw offset of a decoded character boundary. An offset inside a
    /// U+FFFD (never produced by the scanners) maps to the end of its
    /// invalid sequence.
    fn raw_offset(&self, decoded: usize) -> usize {
        let idx = self.replacements.partition_point(|&(start, _)| start < decoded);
        let Some(&(start, raw_end)) = idx.checked_sub(1).and_then(|i| self.replacements.get(i)) else {
            return decoded;
        };
        let after = start + char::REPLACEMENT_CHARACTER.len_utf8();
        if decoded <= after { raw_end } else { raw_end + (decoded - after) }
    }
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

fn floor_char_boundary(s: &str, mut index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    while index > 0 && !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn distinct_slices<'a>(input: &'a [u8], spans: &[(usize, usize)]) -> Vec<&'a [u8]> {
    let mut set = BTreeSet::new();
    for &(start, end) in spans {
        set.insert(&input[start..end]);
    }
    set.into_iter().collect()
}

fn merge_overlapping_spans(spans: &mut Vec<(usize, usize)>) {
    spans.retain(|(s, e)| s < e);
    if spans.len() <= 1 {
        return;
    }
    spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans.drain(..) {
        if let Some(last) = merged.last_mut()
            && start < last.1
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    *spans = merged;
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::HashMap;

    use super::{Cut, MaskSpan, PARTIAL_PLACEHOLDER, Policy, Redactor, ids::hmac_hex, merge_mask_spans};

    fn find_colliding_pair(host_key: &[u8], scope: &str, prefix: &str) -> (String, String) {
        let mut seen: HashMap<[u8; 4], String> = HashMap::new();
        for i in 0..100_000u32 {
            let cand = format!("{prefix}{i}");
            let hex = hmac_hex(host_key, scope, cand.as_bytes());
            let b = hex.as_bytes();
            let p4 = [b[0], b[1], b[2], b[3]];
            if let Some(prev) = seen.insert(p4, cand.clone()) {
                return (prev, cand);
            }
        }
        panic!("birthday search must find 4-hex colliding pair");
    }

    #[test]
    fn registered_stream_buffer_is_bounded_even_under_4hex_collision() {
        let host_key = b"test-key";
        let scope = "j-bound";
        let (v1, v2) = find_colliding_pair(host_key, scope, "reg_buf_");
        let redactor = Redactor::new(&[v1.clone(), v2.clone()], host_key);

        let id1 = &hmac_hex(host_key, scope, v1.as_bytes())[..8];
        let id2 = &hmac_hex(host_key, scope, v2.as_bytes())[..8];
        let tok1 = format!("[REDACTED:{id1}]");
        let tok2 = format!("[REDACTED:{id2}]");

        // 1-byte chunks: first colliding secret emits before v2 is read and before EOF,
        // and the internal buffer never exceeds max_needle_len.
        let payload = format!("a={v1} {} b={v2} {}", "z".repeat(64), "y".repeat(32));
        let bytes = payload.as_bytes();
        let v2_start = payload.find(&v2).expect("v2 present");
        let mut peak_buf = 0usize;
        let step = Cell::new(0usize);
        let mut out_before_v2 = Vec::new();
        let mut out = Vec::new();

        redactor.scrub_stream_registered_observed(
            scope,
            bytes.chunks(1).inspect(|_| step.set(step.get() + 1)),
            &mut |slice| {
                if step.get() < v2_start {
                    out_before_v2.extend_from_slice(slice);
                }
                out.extend_from_slice(slice);
            },
            &mut |buf_len| {
                peak_buf = peak_buf.max(buf_len);
            },
        );

        let before_v2_str = String::from_utf8(out_before_v2).expect("utf-8");
        assert!(
            before_v2_str.contains(&tok1),
            "first colliding secret placeholder {tok1} must emit before v2/EOF; got {before_v2_str:?}"
        );
        assert!(
            peak_buf <= redactor.max_needle_len,
            "1-byte chunk buffer peak {peak_buf} exceeded max_needle_len {}",
            redactor.max_needle_len
        );
        let out_str = String::from_utf8(out).expect("utf-8");
        assert_eq!(out_str, redactor.scrub_text(scope, &payload, Policy::RegisteredOnly));
        assert!(out_str.contains(&tok1) && out_str.contains(&tok2));
        assert!(!out_str.contains(&v1) && !out_str.contains(&v2));

        // Multi-chunk: output arrives immediately after chunk 1, before chunk 2 or EOF.
        let c1 = format!("first={v1} {}", "p".repeat(64));
        let c2 = format!("second={v2}\n");
        let chunk_idx = Cell::new(0usize);
        let mut emitted_after_c1 = Vec::new();
        redactor.scrub_stream_registered_observed(
            scope,
            [c1.as_bytes(), c2.as_bytes()].into_iter().inspect(|_| chunk_idx.set(chunk_idx.get() + 1)),
            &mut |slice| {
                if chunk_idx.get() == 1 {
                    emitted_after_c1.extend_from_slice(slice);
                }
            },
            &mut |_| {},
        );
        let after_c1_str = String::from_utf8(emitted_after_c1).expect("utf-8");
        assert!(after_c1_str.contains(&tok1), "chunk 1 must already emit {tok1}; got {after_c1_str:?}");
    }

    /// Rebuild `scrub_text` from the public span and ID interface.
    fn scrub_via_spans(redactor: &Redactor, scope: &str, input: &[u8], policy: Policy, cut: Cut) -> Vec<u8> {
        let spans = redactor.mask_spans(input, policy, cut);
        let values: Vec<&[u8]> = spans.iter().filter(|s| !s.partial).map(|s| &input[s.start..s.end]).collect();
        let mut ids = redactor.resolve_ids(scope, &values).into_iter();
        let mut out = Vec::new();
        let mut cursor = 0;
        for span in &spans {
            out.extend_from_slice(&input[cursor..span.start]);
            if span.partial {
                out.extend_from_slice(PARTIAL_PLACEHOLDER.as_bytes());
            } else {
                let id = ids.next().expect("one id per whole value");
                out.extend_from_slice(format!("[REDACTED:{id}]").as_bytes());
            }
            cursor = span.end;
        }
        out.extend_from_slice(&input[cursor..]);
        out
    }

    #[test]
    fn public_spans_and_ids_reproduce_scrub_text() {
        let host_key = b"span-api-key";
        let scope = "j-api";
        let (c1, c2) = find_colliding_pair(host_key, scope, "token=v");
        let registered = "registered-secret-value-0123456789".to_owned();
        let redactor = Redactor::new(std::slice::from_ref(&registered), host_key);
        let inputs = [
            String::new(),
            "plain text only\n".to_owned(),
            format!("{c1}\n{c2}\nagain {c1}\n"),
            format!("pw={registered} and password=\"x {registered} y\"\n"),
            format!("cut prefix {}", &registered[..20]),
            "{\"token\":{\"a\":[1,2]},\"x\":1}\nAuthorization: Bearer abc.def\nhttps://u:pw@h/\n".to_owned(),
            "password=[REDACTED:04c7]\ntoken=pre_[REDACTED:04c7]_value\n{\"token\":\"[REDACTED:04c7]\"}\n".to_owned(),
            concat!("-----BEGIN ", "PRIVATE KEY-----\nQUJD\n-----END ", "PRIVATE KEY-----\n").to_owned(),
        ];
        for policy in [Policy::Full, Policy::RegisteredOnly] {
            for input in &inputs {
                let expected = redactor.scrub_text(scope, input, policy);
                let got = scrub_via_spans(&redactor, scope, input.as_bytes(), policy, Cut::default());
                assert_eq!(String::from_utf8(got).expect("utf-8"), expected, "{policy:?} {input:?}");
                assert!(redactor.mask_spans(input.as_bytes(), policy, Cut::default()).iter().all(|s| !s.partial));
            }
        }
    }

    #[test]
    fn resolve_ids_keeps_registered_ids_and_extends_others_together() {
        let host_key = b"ids-key";
        let scope = "j-ids";
        let (v1, v2) = find_colliding_pair(host_key, scope, "val_");
        let registered = "a-registered-secret-0123456789".to_owned();
        let redactor = Redactor::new(std::slice::from_ref(&registered), host_key);
        let fixed = redactor.resolve_ids(scope, &[registered.as_bytes()]);
        assert_eq!(fixed[0].len(), 4);

        // Separate calls: each colliding value alone keeps four digits.
        assert_eq!(redactor.resolve_ids(scope, &[v1.as_bytes()])[0].len(), 4);
        assert_eq!(redactor.resolve_ids(scope, &[v2.as_bytes()])[0].len(), 4);

        // One call: the pair extends together; duplicates share one ID and
        // the registered value keeps its fixed ID; order follows the input.
        let ids = redactor.resolve_ids(scope, &[v2.as_bytes(), registered.as_bytes(), v1.as_bytes(), v2.as_bytes()]);
        assert_eq!(ids[1], fixed[0]);
        assert_eq!(ids[0], ids[3]);
        assert_ne!(ids[0], ids[2]);
        assert_eq!(ids[0].len(), 8);
        assert_eq!(ids[2], hmac_hex(host_key, scope, v1.as_bytes())[..8]);
        assert!(redactor.resolve_ids(scope, &[]).is_empty());
    }

    #[test]
    fn mask_spans_reads_invalid_utf8_as_replacement_characters() {
        let redactor = Redactor::new(&[], b"k");
        let input = b"token=abc\xffdef end\n\xe4\xb8password=\"p\xc3\" ok\n";
        let spans = redactor.mask_spans(input, Policy::Full, Cut::default());
        let masked: Vec<&[u8]> = spans.iter().map(|s| &input[s.start..s.end]).collect();
        assert_eq!(masked, vec![b"abc\xffdef".as_slice(), b"p\xc3".as_slice()]);
        // Same result as masking the lossily decoded text.
        let lossy = String::from_utf8_lossy(input).into_owned();
        assert_eq!(
            redactor.scrub_text("s", &lossy, Policy::Full).matches("[REDACTED:").count(),
            String::from_utf8_lossy(&scrub_via_spans(&redactor, "s", input, Policy::Full, Cut::default()))
                .matches("[REDACTED:")
                .count()
        );
    }

    #[test]
    fn cut_edges_mark_partial_and_mask_open_values() {
        let redactor = Redactor::new(&[], b"k");
        let both = Cut { start: true, end: true };
        let end_only = Cut { start: false, end: true };
        let open = |input: &str, cut: Cut| -> Vec<(String, bool)> {
            redactor
                .mask_spans(input.as_bytes(), Policy::Full, cut)
                .into_iter()
                .map(|s| (input[s.start..s.end].to_owned(), s.partial))
                .collect()
        };

        // Open quoted values on the last line reach the cut end.
        for (input, value) in [
            ("x\nsecret=\"MARKxxx", "MARKxxx"),
            ("x\nhdr Authorization: Bearer 'MARKxxx", "MARKxxx"),
            ("x\n  - api_key: \"MA\\\"RK\\", "MA\\\"RK\\"),
            ("x\nclone https://user:MARKxxx", "MARKxxx"),
            ("x\ntoken=\"ab\" password='MARK", "MARK"),
            ("x\n\u{b2}Authorization: Bearer \"MARK", "MARK"),
        ] {
            let partial: Vec<String> = open(input, end_only).into_iter().filter(|(_, p)| *p).map(|(v, _)| v).collect();
            assert_eq!(partial, vec![value.to_owned()], "{input:?}");
            assert!(open(input, Cut::default()).iter().all(|(v, _)| v != value), "whole text: {input:?}");
        }
        // Closed, CR-terminated or earlier-line values are not open.
        for input in ["token=\"ab\"\n", "x token=\"ab\rcd", "token=\"ab\ncd", "token=\"", "id=\"MARK"] {
            assert!(open(input, end_only).iter().all(|(_, partial)| !partial), "{input:?}");
        }
        // Pattern matches touching a cut edge are partial; inner ones are not.
        assert_eq!(open("yz\" token=v1 tail token=v2", both), vec![("v1".to_owned(), false), ("v2".to_owned(), true)]);
        assert_eq!(open("{\"token\":[1,\n2", end_only), vec![("[1,\n2".to_owned(), true)]);
        // An open value overlapping a whole match merges into one partial span.
        assert_eq!(
            open("password=\"Authorization: Bearer 'x\" status=ok", end_only),
            vec![("Authorization: Bearer 'x\" status=ok".to_owned(), true)]
        );
        // RegisteredOnly never adds open values.
        assert!(redactor.mask_spans(b"secret=\"MARK", Policy::RegisteredOnly, end_only).is_empty());
    }

    #[test]
    fn merge_mask_spans_marks_merged_groups_partial() {
        let span = |start, end, partial| MaskSpan { start, end, partial };
        let mut spans =
            vec![span(10, 12, false), span(0, 3, false), span(2, 5, false), span(5, 6, false), span(7, 7, true)];
        merge_mask_spans(&mut spans);
        assert_eq!(spans, vec![span(0, 5, true), span(5, 6, false), span(10, 12, false)]);
    }

    fn run_observed_chunks(redactor: &Redactor, scope: &str, chunks: &[&[u8]]) -> (Vec<Vec<u8>>, Vec<usize>, Vec<u8>) {
        let idx = Cell::new(0usize);
        let observed = Cell::new(0usize);
        let mut per_chunk: Vec<Vec<u8>> = vec![Vec::new(); chunks.len()];
        let mut buf_lens = Vec::new();
        let mut total = Vec::new();
        redactor.scrub_stream_registered_observed(
            scope,
            chunks.iter().copied().inspect(|_| idx.set(idx.get() + 1)),
            &mut |slice| {
                let current = idx.get();
                // Distinguish per-chunk emissions from EOF flush by checking observed < current.
                if current > 0 && current <= chunks.len() && observed.get() < current {
                    per_chunk[current - 1].extend_from_slice(slice);
                }
                total.extend_from_slice(slice);
            },
            &mut |len| {
                observed.set(observed.get() + 1);
                buf_lens.push(len);
            },
        );
        (per_chunk, buf_lens, total)
    }

    #[test]
    fn holdback_emits_immediately_without_prefix_and_holds_exact_five_byte_prefix() {
        let secret = "S3cr3t-host-password-0123456789abcde".to_owned();
        assert_eq!(secret.len(), 36);
        let redactor = Redactor::new(std::slice::from_ref(&secret), b"test-key");

        // Chunk ending with no candidate prefix emits completely and leaves buffer empty.
        let (per_chunk, buf_lens, total) = run_observed_chunks(&redactor, "j-prompt", &[b"Continue? [y/N] ", b"y\n"]);
        assert_eq!(buf_lens, vec![0, 0]);
        assert_eq!(per_chunk[0], b"Continue? [y/N] ");
        assert_eq!(per_chunk[1], b"y\n");
        assert_eq!(total, b"Continue? [y/N] y\n");

        // Chunk ending with the secret's first 5 bytes holds back exactly those 5 bytes.
        let prefix5 = &secret.as_bytes()[..5];
        let mut c1 = b"prompt: ".to_vec();
        c1.extend_from_slice(prefix5);
        let (per_chunk, buf_lens, total) = run_observed_chunks(&redactor, "j-prompt", &[&c1, b"x ok\n"]);
        assert_eq!(buf_lens, vec![5, 0]);
        assert_eq!(per_chunk[0], b"prompt: ");
        assert_eq!(per_chunk[1], b"S3cr3x ok\n");
        assert_eq!(total, b"prompt: S3cr3x ok\n");

        // Same 5-byte prefix completed into the full secret masks across chunks and matches batch.
        let mut c2 = secret.as_bytes()[5..].to_vec();
        c2.extend_from_slice(b" done\n");
        let (per_chunk, buf_lens, total) = run_observed_chunks(&redactor, "j-prompt", &[&c1, &c2]);
        assert_eq!(buf_lens, vec![5, 0]);
        assert_eq!(per_chunk[0], b"prompt: ");
        let total_str = String::from_utf8(total).expect("utf-8");
        let whole = format!("prompt: {secret} done\n");
        assert_eq!(total_str, redactor.scrub_text("j-prompt", &whole, Policy::RegisteredOnly));
        assert!(!total_str.contains(&secret));
        assert!(total_str.ends_with(" done\n"));
    }

    #[test]
    fn holdback_handles_nested_overlapping_escaped_and_bridge_chunks() {
        // Nested needles: "abc" is a proper prefix of "abcdef", so "abc" must be held back.
        let nested = Redactor::new(&["abc".to_owned(), "abcdef".to_owned()], b"k");
        let (per_chunk, buf_lens, total) = run_observed_chunks(&nested, "s", &[b"hi abc", b"def!"]);
        assert_eq!(buf_lens, vec![3, 0]);
        assert_eq!(per_chunk[0], b"hi ");
        assert_eq!(total, nested.scrub_text("s", "hi abcdef!", Policy::RegisteredOnly).into_bytes());

        let (per_chunk, buf_lens, total) = run_observed_chunks(&nested, "s", &[b"hi abc", b"!"]);
        assert_eq!(buf_lens, vec![3, 0]);
        assert_eq!(per_chunk[0], b"hi ");
        assert_eq!(total, nested.scrub_text("s", "hi abc!", Policy::RegisteredOnly).into_bytes());

        let (_, buf_lens, total) = run_observed_chunks(&nested, "s", &[b"hi abc"]);
        assert_eq!(buf_lens, vec![3]);
        assert_eq!(total, nested.scrub_text("s", "hi abc", Policy::RegisteredOnly).into_bytes());

        // Self-overlapping needle: shifting prefix retains exact longest proper prefix.
        let overlap = Redactor::new(&["abcabcX".to_owned()], b"k");
        let (per_chunk, buf_lens, total) = run_observed_chunks(&overlap, "s", &[b"abcabc", b"abc", b"X!"]);
        assert_eq!(buf_lens, vec![6, 6, 0]);
        assert_eq!(per_chunk[0], b"");
        assert_eq!(per_chunk[1], b"abc");
        assert_eq!(total, overlap.scrub_text("s", "abcabcabcX!", Policy::RegisteredOnly).into_bytes());

        // 16+ char proper prefix must still be held back so a full match is not split.
        let long_secret = "0123456789abcdef_tail_9999".to_owned();
        let long_r = Redactor::new(std::slice::from_ref(&long_secret), b"k");
        let (per_chunk, buf_lens, total) = run_observed_chunks(&long_r, "s", &[b"v=0123456789abcdef_", b"tail_9999\n"]);
        assert_eq!(buf_lens, vec![17, 0]);
        assert_eq!(per_chunk[0], b"v=");
        assert_eq!(total, long_r.scrub_text("s", &format!("v={long_secret}\n"), Policy::RegisteredOnly).into_bytes());

        let (per_chunk, buf_lens, total) = run_observed_chunks(&long_r, "s", &[b"v=0123456789abcdef_", b"other\n"]);
        assert_eq!(buf_lens, vec![17, 0]);
        assert_eq!(per_chunk[0], b"v=");
        assert_eq!(total, long_r.scrub_text("s", "v=0123456789abcdef_other\n", Policy::RegisteredOnly).into_bytes());

        // JSON-escaped candidate proper prefix is held back and matched across chunks.
        let quoted = r#"pass"word_1234567890"#.to_owned();
        let quoted_r = Redactor::new(std::slice::from_ref(&quoted), b"k");
        let (per_chunk, buf_lens, total) =
            run_observed_chunks(&quoted_r, "s", &[br#"log: pass\""#, b"word_1234567890\n"]);
        assert_eq!(buf_lens, vec![6, 0]);
        assert_eq!(per_chunk[0], b"log: ");
        assert_eq!(
            total,
            quoted_r.scrub_text("s", "log: pass\\\"word_1234567890\n", Policy::RegisteredOnly).into_bytes()
        );

        // Non-empty buffer bridged with a large chunk (`bytes.len() >= keep`) retains only trailing prefix.
        let bridge_secret = "S3cr3t-host-password-0123456789abcde".to_owned();
        let bridge_r = Redactor::new(std::slice::from_ref(&bridge_secret), b"k");
        let big_mid = format!("x{}S3cr3", "z".repeat(80));
        let big_end = format!("y{}", "w".repeat(80));
        let (per_chunk, buf_lens, total) =
            run_observed_chunks(&bridge_r, "s", &[b"S3cr3", big_mid.as_bytes(), big_end.as_bytes()]);
        assert_eq!(buf_lens, vec![5, 5, 0]);
        assert_eq!(per_chunk[0], b"");
        assert_eq!(per_chunk[1], format!("S3cr3x{}", "z".repeat(80)).as_bytes());
        assert_eq!(per_chunk[2], format!("S3cr3y{}", "w".repeat(80)).as_bytes());
        assert_eq!(total, format!("S3cr3{big_mid}{big_end}").into_bytes());

        // 1-byte needle never has a non-empty proper prefix, so buffer stays empty.
        let one = Redactor::new(&["Q".to_owned()], b"k");
        let (per_chunk, buf_lens, total) = run_observed_chunks(&one, "s", &[b"aQb"]);
        assert_eq!(buf_lens, vec![0]);
        assert_eq!(per_chunk[0], total);
        assert_eq!(total, one.scrub_text("s", "aQb", Policy::RegisteredOnly).into_bytes());
    }
}
