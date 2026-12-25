//! Layer 3 JSON credential field scanning and JSON escaping (spec §14.1, §14.2).

use super::json_scan::JsonScanState;

/// Scan JSON objects/embedded JSON for credential fields (`secret`, `token`,
/// `authorization`, `private_key`, plus `api_key`/`password` and sensitive
/// suffixes) and mask their entire values. `state` is the scan state at the
/// start of `input` ([`JsonScanState::new`] for a whole text).
pub(super) fn collect_json_field_spans(
    state: &JsonScanState,
    input: &[u8],
    cut_end: bool,
    out: &mut Vec<(usize, usize)>,
) {
    out.extend(state.spans(input, cut_end));
}

pub(super) fn json_escape(s: &str, escape_non_ascii: bool, escape_html: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                push_unicode_escape(&mut out, c as u16);
            }
            '<' if escape_html => out.push_str("\\u003c"),
            '>' if escape_html => out.push_str("\\u003e"),
            '&' if escape_html => out.push_str("\\u0026"),
            c if escape_non_ascii && !c.is_ascii() => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    push_unicode_escape(&mut out, *unit);
                }
            }
            c => out.push(c),
        }
    }
    out
}

fn push_unicode_escape(out: &mut String, unit: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push_str("\\u");
    out.push(HEX[((unit >> 12) & 0x0f) as usize] as char);
    out.push(HEX[((unit >> 8) & 0x0f) as usize] as char);
    out.push(HEX[((unit >> 4) & 0x0f) as usize] as char);
    out.push(HEX[(unit & 0x0f) as usize] as char);
}

/// The original whole-text scanner, kept as the reference that
/// `json_scan` must match exactly (differential tests).
#[cfg(test)]
pub(super) mod reference {
    use super::super::patterns::is_placeholder;

    /// Scan JSON objects/embedded JSON for credential fields (`secret`, `token`,
    /// `authorization`, `private_key`, plus `api_key`/`password` and sensitive
    /// suffixes) and mask their entire values.
    pub(in crate::redact) fn collect_json_field_spans(input: &[u8], cut_end: bool, out: &mut Vec<(usize, usize)>) {
        let mut i = 0;
        while i < input.len() {
            if input[i] != b'"' || is_escaped_byte(input, i) {
                i += 1;
                continue;
            }
            let Some(key_end) = scan_json_string_end(input, i) else {
                i += 1;
                continue;
            };
            let key_bytes = &input[i + 1..key_end];
            let after_key = skip_ws(input, key_end + 1);
            if after_key >= input.len() || input[after_key] != b':' {
                i = key_end;
                continue;
            }
            let kind = classify_json_key(key_bytes);
            if kind == JsonKeyKind::None {
                i = after_key + 1;
                continue;
            }

            let val_start = skip_ws(input, after_key + 1);
            if val_start >= input.len() {
                break;
            }
            match input[val_start] {
                b'"' => {
                    if let Some(val_end) = scan_json_string_end(input, val_start) {
                        if val_end > val_start + 1 && !is_placeholder(&input[val_start + 1..val_end]) {
                            out.push((val_start + 1, val_end));
                        }
                        i = val_end + 1;
                    } else {
                        // Truncated JSON string before closing quote. At a cut end
                        // the unclosed value is partial even if it looks like one
                        // placeholder (spec §13.2 "Partial values").
                        let trunc_end = scan_truncated_json_string_end(input, val_start + 1);
                        let at_cut_end = cut_end && trunc_end == input.len();
                        if trunc_end > val_start + 1
                            && (at_cut_end || !is_placeholder(&input[val_start + 1..trunc_end]))
                        {
                            out.push((val_start + 1, trunc_end));
                        }
                        i = trunc_end;
                    }
                }
                b'{' | b'[' if kind == JsonKeyKind::Exact => {
                    let val_end = scan_json_composite_end(input, val_start);
                    if val_end > val_start && !is_placeholder(&input[val_start..val_end]) {
                        out.push((val_start, val_end));
                    }
                    i = val_end;
                }
                b'-' | b'0'..=b'9' if kind == JsonKeyKind::Exact => {
                    let val_end = scan_json_number_end(input, val_start);
                    if val_end > val_start {
                        out.push((val_start, val_end));
                    }
                    i = val_end;
                }
                _ => {
                    i = val_start;
                }
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum JsonKeyKind {
        None,
        Exact,
        Suffix,
    }

    fn classify_json_key(raw: &[u8]) -> JsonKeyKind {
        let Ok(s) = std::str::from_utf8(raw) else {
            return JsonKeyKind::None;
        };
        let lower = s.to_ascii_lowercase();
        match lower.as_str() {
            "secret" | "token" | "authorization" | "private_key" | "private-key" | "api_key" | "api-key" | "apikey"
            | "password" => JsonKeyKind::Exact,
            _ => {
                const SUFFIXES: &[&str] = &[
                    "_secret",
                    "-secret",
                    "_token",
                    "-token",
                    "_password",
                    "-password",
                    "_api_key",
                    "-api-key",
                    "_apikey",
                    "-apikey",
                    "_private_key",
                    "-private-key",
                ];
                if SUFFIXES.iter().any(|suf| lower.ends_with(suf)) { JsonKeyKind::Suffix } else { JsonKeyKind::None }
            }
        }
    }

    fn is_escaped_byte(input: &[u8], pos: usize) -> bool {
        let mut backslashes = 0usize;
        let mut idx = pos;
        while idx > 0 && input[idx - 1] == b'\\' {
            backslashes += 1;
            idx -= 1;
        }
        backslashes % 2 == 1
    }

    fn skip_ws(input: &[u8], mut i: usize) -> usize {
        while i < input.len() && matches!(input[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        i
    }

    fn scan_json_string_end(input: &[u8], open_quote: usize) -> Option<usize> {
        let mut i = open_quote + 1;
        while i < input.len() {
            match input[i] {
                b'\\' => i += 2,
                b'"' => return Some(i),
                b'\n' | b'\r' => return None,
                _ => i += 1,
            }
        }
        None
    }

    fn scan_truncated_json_string_end(input: &[u8], start: usize) -> usize {
        let mut i = start;
        while i < input.len() && !matches!(input[i], b'\n' | b'\r') {
            i += 1;
        }
        i
    }

    fn scan_json_composite_end(input: &[u8], start: usize) -> usize {
        let mut depth = 0usize;
        let mut i = start;
        while i < input.len() {
            match input[i] {
                b'"' => {
                    if let Some(end) = scan_json_string_end(input, i) {
                        i = end + 1;
                    } else {
                        return input.len();
                    }
                }
                b'{' | b'[' => {
                    depth += 1;
                    i += 1;
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    i += 1;
                    if depth == 0 {
                        return i;
                    }
                }
                _ => i += 1,
            }
        }
        input.len()
    }

    fn scan_json_number_end(input: &[u8], start: usize) -> usize {
        let mut i = start;
        while i < input.len() && matches!(input[i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
            i += 1;
        }
        i
    }
}

#[cfg(test)]
mod tests {
    use crate::redact::{Cut, JsonScanState, MaskSpan, Policy, Redactor};

    /// Spec §13.2 JSON field state: a sensitive array whose field name is
    /// more than 64 KiB before the read is masked when the scan resumes from
    /// its state at the start of P; a fresh scan of P‖R finds nothing.
    #[test]
    fn mask_spans_from_carries_value_across_cut_start() {
        let redactor = Redactor::new(&[], b"host-key");
        let mut log = b"{\"token\":[".to_vec();
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"\n-123456.78");
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"]}\nend\n");
        let r = log.windows(10).position(|w| w == b"-123456.78").unwrap_or(0);
        let p = r - 64 * 1024;
        let mut state = JsonScanState::new();
        state.feed(&log[..p]);
        let masked = &log[p..r + 10];
        let cut = Cut { start: true, end: true };
        let spans = redactor.mask_spans_from(masked, Policy::Full, cut, &state);
        assert_eq!(spans, vec![MaskSpan { start: 0, end: masked.len(), partial: true }]);
        assert!(redactor.mask_spans(masked, Policy::Full, cut).is_empty());
        assert!(redactor.mask_spans_from(masked, Policy::RegisteredOnly, cut, &state).is_empty());

        // Whole log from byte 0: one value with an ID, as scrub_text.
        let whole = redactor.mask_spans_from(&log, Policy::Full, Cut::default(), &JsonScanState::new());
        assert_eq!(whole.len(), 1);
        assert!(!whole[0].partial);
        assert_eq!(&log[whole[0].start..whole[0].start + 1], b"[");
        assert_eq!(&log[whole[0].end - 1..whole[0].end], b"]");
    }

    /// A field name cut by the start of the input whose value lies wholly
    /// inside it is one whole match: not partial, so it gets an ID.
    #[test]
    fn mask_spans_from_value_after_cut_field_name_is_whole() {
        let redactor = Redactor::new(&[], b"host-key");
        let mut state = JsonScanState::new();
        state.feed(b"{\"tok");
        let input = b"en\": [1,2] x";
        let spans = redactor.mask_spans_from(input, Policy::Full, Cut { start: true, end: false }, &state);
        assert_eq!(spans, vec![MaskSpan { start: 5, end: 10, partial: false }]);
        assert_eq!(&input[5..10], b"[1,2]");
    }

    /// A value that began before the input starts at 0 and is partial even
    /// when the caller passes no cut start (the state's offset is not 0).
    #[test]
    fn mask_spans_from_carried_value_is_partial_without_cut_flag() {
        let redactor = Redactor::new(&[], b"host-key");
        let mut state = JsonScanState::new();
        state.feed(b"{\"token\":[1,");
        let spans = redactor.mask_spans_from(b"2]}", Policy::Full, Cut::default(), &state);
        assert_eq!(spans, vec![MaskSpan { start: 0, end: 2, partial: true }]);
    }

    /// A JSON string span starts after its opening quote (spec §13.2). A
    /// resume right after the quote therefore cuts the span at its start
    /// (partial); a resume right before the quote leaves the span whole.
    #[test]
    fn mask_spans_from_string_span_starts_after_opening_quote() {
        let redactor = Redactor::new(&[], b"host-key");
        let mut after_quote = JsonScanState::new();
        after_quote.feed(b"{\"password\": \"");
        let spans = redactor.mask_spans_from(b"hunter2\"}", Policy::Full, Cut::default(), &after_quote);
        assert_eq!(spans, vec![MaskSpan { start: 0, end: 7, partial: true }]);

        let mut before_quote = JsonScanState::new();
        before_quote.feed(b"{\"password\": ");
        let spans = redactor.mask_spans_from(b"\"hunter2\"}", Policy::Full, Cut::default(), &before_quote);
        assert_eq!(spans, vec![MaskSpan { start: 1, end: 8, partial: false }]);
    }

    #[test]
    fn json_composite_exact_placeholder_is_kept() {
        let redactor = Redactor::new(&[], b"host-key");
        for input in [
            "{\"token\":[REDACTED:04c7]}",
            "{\"secret\":[REDACTED:partial]}",
            "{\"authorization\":[REDACTED:0123456789abcdef]}",
        ] {
            assert_eq!(redactor.scrub_text("j1", input, Policy::Full), input, "{input}");
            assert!(redactor.mask_spans(input.as_bytes(), Policy::Full, Cut::default()).is_empty(), "{input}");
        }
        let longer = "{\"token\":[REDACTED:04c7,1]}";
        let out = redactor.scrub_text("j1", longer, Policy::Full);
        assert_ne!(out, longer);
        assert!(out.contains("[REDACTED:") && !out.contains("04c7,1"), "{out}");
    }

    #[test]
    fn truncated_json_value_at_cut_end_is_partial_even_when_placeholder() {
        let redactor = Redactor::new(&[], b"host-key");
        let input = b"{\"token\":\"[REDACTED:04c7]";
        let spans = redactor.mask_spans(input, Policy::Full, Cut { start: false, end: true });
        assert_eq!(spans.len(), 1, "{spans:?}");
        assert_eq!(&input[spans[0].start..spans[0].end], b"[REDACTED:04c7]");
        assert!(spans[0].partial);
        // At a whole-text end the exact placeholder stays (spec §14.2).
        assert!(redactor.mask_spans(input, Policy::Full, Cut::default()).is_empty());

        let plain = b"{\"token\":\"pre_[REDACTED:04c7]_tail";
        let spans = redactor.mask_spans(plain, Policy::Full, Cut { start: false, end: true });
        assert_eq!(spans.len(), 1, "{spans:?}");
        assert_eq!(&plain[spans[0].start..spans[0].end], b"pre_[REDACTED:04c7]_tail");
        assert!(spans[0].partial);
    }
}
