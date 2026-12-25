//! Layer 2 credential pattern matching (spec §14.2).

use std::borrow::Cow;
use std::sync::OnceLock;

use regex::bytes::Regex;

struct Patterns {
    pem_block: Regex,
    pem_truncated: Regex,
    auth_bearer: Regex,
    assign_eq: Regex,
    assign_yaml: Regex,
    sk_token: Regex,
    ghp_token: Regex,
    akia_token: Regex,
    xox_token: Regex,
    url_password: Regex,
    open_values: [Regex; 4],
}

/// Field names of the assignment patterns.
const ASSIGN_NAME: &str = r"(?:[A-Za-z0-9_-]*(?:api[_-]?key|secret|token|password)[A-Za-z0-9_-]*)";
/// Start of the `name = value` pattern, through the `=` and its spaces.
const ASSIGN_EQ_HEAD: &str = r"(?i)\b{NAME}[ \t]*=[ \t]*";
/// Start of the YAML `name: value` pattern, through the `:` and its spaces.
const ASSIGN_YAML_HEAD: &str = r"(?im)^[ \t]*(?:-[ \t]+)?{NAME}[ \t]*:[ \t]*";
const BEARER_HEAD: &str = r"(?i)\bauthorization[ \t]*:[ \t]*bearer[ \t]+";
const URL_HEAD: &str = r#"[A-Za-z][A-Za-z0-9+.-]*://[^\s/@?#"':<>]*:"#;
/// Quoted assignment value whose closing quote has not appeared: double
/// quotes allow backslash escapes (a final lone backslash included), single
/// quotes do not. Anchored at the end of the input.
const OPEN_QUOTED: &str = r#"(?:"((?:[^"\r\n\\]|\\.)*\\?)|'([^'\r\n]*))\z"#;

fn head(template: &str) -> String {
    template.replace("{NAME}", ASSIGN_NAME)
}

fn compile_regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static redaction regex must compile")
}

fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(|| Patterns {
        pem_block: compile_regex(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----.*?-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----",
        ),
        pem_truncated: compile_regex(
            // Header lines first: leftmost-first alternation would otherwise
            // stop at the base64-looking prefix of `Proc-Type:`. Empty lines
            // separate headers from the body of encrypted keys. Body and
            // header lines may be indented with spaces or tabs (spec §14.2);
            // the masked block starts at `-----BEGIN`, so text before the
            // marker on its line is kept.
            r"(?m)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----(?:\r?\n(?:[ \t]*(?:[A-Za-z0-9_-]+:[^\r\n]*|[A-Za-z0-9+/=]{1,128})|[ \t]*))*",
        ),
        auth_bearer: compile_regex(&format!(
            r#"{BEARER_HEAD}(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"'`,;}}\]\)\r\n]+))"#
        )),
        assign_eq: compile_regex(&format!(
            r#"{}(?:"((?:[^"\r\n\\]|\\.)+)"|'([^'\r\n]+)'|([^\s"'&,;}}\]\)=#\r\n][^\s"'&,;}}\]\)\r\n]*))"#,
            head(ASSIGN_EQ_HEAD)
        )),
        assign_yaml: compile_regex(&format!(
            r#"{}(?:"((?:[^"\r\n\\]|\\.)+)"|'([^'\r\n]+)'|([^\s"'&,;}}\]\)\{{#\r\n][^\s"'&,;}}\]\)\r\n]*))"#,
            head(ASSIGN_YAML_HEAD)
        )),
        sk_token: compile_regex(r"\b(sk-[A-Za-z0-9_-]{8,})"),
        ghp_token: compile_regex(r"\b(ghp_[A-Za-z0-9_]{6,})"),
        akia_token: compile_regex(r"\b(AKIA[0-9A-Z]{12,})\b"),
        xox_token: compile_regex(r"\b(xox[A-Za-z]-[A-Za-z0-9-]{6,})"),
        url_password: compile_regex(&format!(r#"{URL_HEAD}([^\s/@?#"'<>]+)@"#)),
        open_values: [
            compile_regex(&format!(r#"{BEARER_HEAD}(?:"([^"\r\n]*)|'([^'\r\n]*))\z"#)),
            compile_regex(&format!("{}{OPEN_QUOTED}", head(ASSIGN_EQ_HEAD))),
            compile_regex(&format!("{}{OPEN_QUOTED}", head(ASSIGN_YAML_HEAD))),
            compile_regex(&format!(r#"{URL_HEAD}([^\s/@?#"'<>]+)\z"#)),
        ],
    })
}

pub(super) const PLACEHOLDER_PREFIX: &[u8] = b"[REDACTED:";
pub(super) const PLACEHOLDER_PARTIAL: &[u8] = b"partial";
pub(super) const MIN_PLACEHOLDER_ID_LEN: usize = 4;
pub(super) const MAX_PLACEHOLDER_ID_LEN: usize = 64;

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

/// True when `bytes` is exactly one `[REDACTED:<id>]` placeholder (spec §14.2,
/// §14.3, §13.2): `partial`, or a 4..=64 digit (multiple of 4) lowercase hex id.
pub(super) fn is_placeholder(bytes: &[u8]) -> bool {
    let Some(inner) = bytes.strip_prefix(PLACEHOLDER_PREFIX).and_then(|b| b.strip_suffix(b"]")) else {
        return false;
    };
    if inner == PLACEHOLDER_PARTIAL {
        return true;
    }
    (MIN_PLACEHOLDER_ID_LEN..=MAX_PLACEHOLDER_ID_LEN).contains(&inner.len())
        && inner.len() % 4 == 0
        && inner.iter().all(|&b| is_lower_hex(b))
}

/// Length of a placeholder at the start of `input`, if any. Scans at most one
/// bounded id past the prefix and stops at the first invalid byte, so repeated
/// `[REDACTED:` without `]` stays O(N).
fn placeholder_len(input: &[u8]) -> Option<usize> {
    let rest = input.strip_prefix(PLACEHOLDER_PREFIX)?;
    if rest.starts_with(b"partial]") {
        return Some(PLACEHOLDER_PREFIX.len() + PLACEHOLDER_PARTIAL.len() + 1);
    }
    let limit = rest.len().min(MAX_PLACEHOLDER_ID_LEN + 1);
    for (idx, &b) in rest.iter().take(limit).enumerate() {
        match b {
            b']' => {
                let end = PLACEHOLDER_PREFIX.len() + idx + 1;
                return is_placeholder(&input[..end]).then_some(end);
            }
            b if is_lower_hex(b) => {}
            _ => return None,
        }
    }
    None
}

/// Replace every existing placeholder with a same-length run of `X`, a value
/// character every §14.2 pattern accepts, so offsets are unchanged and a
/// placeholder takes part in a match as one value token.
fn value_substitute(input: &[u8]) -> Cow<'_, [u8]> {
    let mut out: Option<Vec<u8>> = None;
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'['
            && let Some(len) = placeholder_len(&input[i..])
        {
            let buf = out.get_or_insert_with(|| input.to_vec());
            buf[i..i + len].fill(b'X');
            i += len;
        } else {
            i += 1;
        }
    }
    out.map_or(Cow::Borrowed(input), Cow::Owned)
}

pub(super) fn collect_pattern_spans(input: &[u8], out: &mut Vec<(usize, usize)>) {
    let pat = patterns();
    let scan = value_substitute(input);
    let scan = scan.as_ref();

    for m in pat.pem_block.find_iter(scan) {
        if !is_placeholder(&input[m.start()..m.end()]) {
            out.push((m.start(), m.end()));
        }
    }
    for m in pat.pem_truncated.find_iter(scan) {
        // Only count truncated PEM if there is actual body after the header.
        if scan[m.start()..m.end()].contains(&b'\n') && !is_placeholder(&input[m.start()..m.end()]) {
            out.push((m.start(), m.end()));
        }
    }

    push_first_capture(&pat.auth_bearer, scan, input, out);
    push_first_capture(&pat.assign_eq, scan, input, out);
    push_first_capture(&pat.assign_yaml, scan, input, out);
    push_first_capture(&pat.sk_token, scan, input, out);
    push_first_capture(&pat.ghp_token, scan, input, out);
    push_first_capture(&pat.akia_token, scan, input, out);
    push_first_capture(&pat.xox_token, scan, input, out);
    push_first_capture(&pat.url_password, scan, input, out);
}

/// Values still open at the end of `input` (spec §13.2 "Open values at a cut
/// end"): a quoted Bearer, assignment or YAML value, or a URL password, that
/// starts on the last line (after the last LF) and has neither its closing
/// delimiter nor a CR or LF before the end. Each such value is masked from
/// its first character to the end. Values the §14.2 patterns already match
/// up to the end (unquoted values, tokens, JSON strings and composites) need
/// no rule here.
pub(super) fn collect_open_value_spans(input: &[u8], out: &mut Vec<(usize, usize)>) {
    let line_start = input.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let line = &input[line_start..];
    let scan = value_substitute(line);
    for re in &patterns().open_values {
        if let Some(caps) = re.captures(scan.as_ref())
            && let Some(m) = (1..caps.len()).find_map(|idx| caps.get(idx))
            && !m.is_empty()
        {
            out.push((line_start + m.start(), input.len()));
        }
    }
}

fn push_first_capture(re: &Regex, scan: &[u8], original: &[u8], out: &mut Vec<(usize, usize)>) {
    for caps in re.captures_iter(scan) {
        for idx in 1..caps.len() {
            if let Some(m) = caps.get(idx) {
                if !m.is_empty() && !is_placeholder(&original[m.start()..m.end()]) {
                    out.push((m.start(), m.end()));
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_placeholder;
    use crate::redact::{Cut, Policy, Redactor};

    #[test]
    fn existing_placeholders_count_as_pattern_value_characters() {
        let redactor = Redactor::new(&[], b"host-key");
        // A match that is exactly one placeholder stays as it is (spec §14.2).
        for input in [
            "password=[REDACTED:04c7]\n",
            "api_key=\"[REDACTED:04c7]\"\n",
            "{\"token\":\"[REDACTED:04c7]\"}\n",
            "https://alice:[REDACTED:04c7]@example.com/v1\n",
            "Authorization: Bearer [REDACTED:04c7]\n",
        ] {
            assert_eq!(redactor.scrub_text("j1", input, Policy::Full), input, "{input:?}");
            assert!(redactor.mask_spans(input.as_bytes(), Policy::Full, Cut::default()).is_empty(), "{input:?}");
        }

        // A longer match containing a placeholder is masked as one whole value.
        for (input, value) in [
            ("password=pre_[REDACTED:04c7]_tail\n", "pre_[REDACTED:04c7]_tail"),
            ("api_key=\"pre_[REDACTED:04c7]_tail\"\n", "pre_[REDACTED:04c7]_tail"),
            ("{\"token\":\"pre_[REDACTED:04c7]_tail\"}\n", "pre_[REDACTED:04c7]_tail"),
            ("https://alice:pre_[REDACTED:04c7]_tail@example.com/v1\n", "pre_[REDACTED:04c7]_tail"),
            ("Authorization: Bearer pre_[REDACTED:04c7]_tail\n", "pre_[REDACTED:04c7]_tail"),
        ] {
            let out = redactor.scrub_text("j1", input, Policy::Full);
            assert!(!out.contains("_tail"), "residue after placeholder in {input:?}: {out:?}");
            assert!(out.contains("[REDACTED:") && !out.contains("[REDACTED:04c7]"), "{input:?}: {out:?}");
            assert_eq!(
                redactor.placeholders("j1", input).values().map(String::as_str).collect::<Vec<_>>(),
                vec![value],
                "{input:?}"
            );
        }

        let multi = "token=[REDACTED:aaaa]_[REDACTED:bbbb]_end\n";
        let out = redactor.scrub_text("j1", multi, Policy::Full);
        assert!(!out.contains("_end") && out.contains("[REDACTED:"), "{out:?}");

        // Open values at a cut end see placeholders as value characters too.
        let open = b"x\ntoken=\"pre_[REDACTED:04c7]_tail";
        let spans = redactor.mask_spans(open, Policy::Full, Cut { start: false, end: true });
        assert_eq!(spans.len(), 1);
        assert_eq!(&open[spans[0].start..spans[0].end], b"pre_[REDACTED:04c7]_tail");
        assert!(spans[0].partial);

        // An unclosed value at a cut end is partial even when its bytes are
        // exactly one placeholder (spec §13.2 "Partial values").
        let open_placeholder = b"password=\"[REDACTED:04c7]";
        let spans = redactor.mask_spans(open_placeholder, Policy::Full, Cut { start: false, end: true });
        assert_eq!(spans.len(), 1, "{spans:?}");
        assert_eq!(&open_placeholder[spans[0].start..spans[0].end], b"[REDACTED:04c7]");
        assert!(spans[0].partial);
    }

    #[test]
    fn placeholder_syntax_accepts_only_spec_ids() {
        let max_id = "a".repeat(64);
        for valid in [
            "[REDACTED:partial]".to_owned(),
            "[REDACTED:04c7]".to_owned(),
            "[REDACTED:0123456789abcdef]".to_owned(),
            format!("[REDACTED:{max_id}]"),
        ] {
            assert!(is_placeholder(valid.as_bytes()), "{valid:?}");
        }
        for invalid in [
            "[REDACTED:]".to_owned(),
            "[REDACTED:x]".to_owned(),
            "[REDACTED:abc]".to_owned(),
            "[REDACTED:abcde]".to_owned(),
            "[REDACTED:04c7_0]".to_owned(),
            "[REDACTED:04-7]".to_owned(),
            "[REDACTED:ABCD]".to_owned(),
            "[REDACTED:partial]x".to_owned(),
            format!("[REDACTED:{}]", "a".repeat(68)),
        ] {
            assert!(!is_placeholder(invalid.as_bytes()), "{invalid:?}");
        }

        // Invalid or too-long placeholder-like values are still masked as values.
        let redactor = Redactor::new(&[], b"host-key");
        for input in [
            "Authorization: Bearer [REDACTED:x]\n",
            "Authorization: Bearer [REDACTED:ABCD]\n",
            &format!("Authorization: Bearer [REDACTED:{}]\n", "a".repeat(68)),
        ] {
            let out = redactor.scrub_text("j1", input, Policy::Full);
            assert_ne!(out, input, "{input:?}");
            assert!(out.starts_with("Authorization: Bearer [REDACTED:"), "{out:?}");
        }
    }

    #[test]
    fn repeated_unclosed_placeholder_prefixes_are_linear() {
        let redactor = Redactor::new(&[], b"host-key");
        let input = "[REDACTED:".repeat(60_000);
        let start = std::time::Instant::now();
        let spans = redactor.mask_spans(input.as_bytes(), Policy::Full, Cut::default());
        let elapsed = start.elapsed();
        assert!(spans.is_empty(), "{spans:?}");
        assert!(elapsed < std::time::Duration::from_secs(5), "mask_spans took {elapsed:?}");
    }

    #[test]
    fn indented_pem_blocks_and_truncated_lines_are_masked() {
        const BEGIN: &str = concat!("-----BEGIN ", "RSA PRIVATE KEY-----", "\n");
        const END: &str = concat!("-----END ", "RSA PRIVATE KEY-----", "\n");
        let redactor = Redactor::new(&[], b"host-key");
        let block = format!("  {BEGIN}  Proc-Type: 4,ENCRYPTED\n  QUJDREVGR0hJSktM\n  {END}");
        let out = redactor.scrub_text("j1", &block, Policy::Full);
        assert!(out.starts_with("  [REDACTED:"), "leading indentation must be kept: {out:?}");
        assert!(!out.contains("QUJDREVGR0hJSktM"));

        let truncated = format!("  {BEGIN}  Proc-Type: 4,ENCRYPTED\n\n  QUJDREVGR0hJSktM\n");
        let out = redactor.scrub_text("j1", &truncated, Policy::Full);
        assert!(out.starts_with("  [REDACTED:"), "indented truncated PEM must be masked: {out:?}");
        assert!(!out.contains("Proc-Type") && !out.contains("QUJDREVGR0hJSktM"));
    }

    #[test]
    fn pem_block_starts_at_marker_and_ids_ignore_preceding_text() {
        const BEGIN: &str = concat!("-----BEGIN ", "RSA PRIVATE KEY-----", "\n");
        const END: &str = concat!("-----END ", "RSA PRIVATE KEY-----", "\n");
        let redactor = Redactor::new(&[], b"host-key");
        let key = format!("{BEGIN}QUJDREVGR0hJSktM\n{END}");
        let plain = redactor.scrub_text("j1", &key, Policy::Full);
        let placeholder = plain.split('\n').next().unwrap_or_default().to_owned();
        assert!(placeholder.starts_with("[REDACTED:"), "plain PEM block not masked: {plain:?}");
        assert!(placeholder.ends_with(']'));

        for prefix in ["   ", "key: "] {
            let out = redactor.scrub_text("j1", &format!("{prefix}{key}"), Policy::Full);
            assert!(out.starts_with(prefix), "text before marker must be kept: {out:?}");
            assert!(out.contains(&placeholder), "same key must share an ID: {out:?}");
        }
    }
}
