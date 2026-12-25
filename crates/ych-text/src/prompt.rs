//! Prompt shapes for `awaiting_input` (spec §12.10, `vectors/prompt/`).
//!
//! Rules 1 and 2 are ASCII case-insensitive only: `A`–`Z` fold to `a`–`z`
//! and no other character is folded, so `paſſword:` is `line`, not
//! `password` (spec §12.10).

use std::sync::LazyLock;

use regex::Regex;
use ych_proto::interact::PromptKind;

/// Longest line, in bytes, that may be a prompt once trailing spaces and tabs
/// are removed (spec §12.10).
const MAX_LINE_BYTES: usize = 300;

/// Rule 2 keyword: `[` or `(`, optional spaces, then `y/n`, `n/y`, `yes/no`
/// or `no/yes` with spaces allowed around `/`. The line is ASCII-lowercased
/// before matching (only `A`–`Z` fold, spec §12.10). The lookahead (end of
/// line or a character that is not an ASCII letter) is checked by hand
/// because the `regex` crate has no lookaround.
static CONFIRM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\[(] *(?:yes */ *no|no */ *yes|y */ *n|n */ *y)").expect("confirm pattern compiles")
});

/// Kind of prompt `line` looks like, or `None`. `line` is one line of
/// normalized, masked text without its line break (spec §12.10). Matching
/// folds ASCII case only (`A`–`Z` to `a`–`z`); no other character is
/// folded. Never returns [`PromptKind::Unknown`]: that kind comes from the
/// probe only.
pub fn detect(line: &str) -> Option<PromptKind> {
    let line = line.trim_end_matches([' ', '\t']);
    if line.is_empty() || line.len() > MAX_LINE_BYTES {
        return None;
    }
    let lower = line.to_ascii_lowercase();

    if is_password(&lower) {
        return Some(PromptKind::Password);
    }
    if is_confirm(&lower) {
        return Some(PromptKind::Confirm);
    }
    if ends_with_any(line, &[":", "?", ">", "$", "#", "：", "？"]) {
        return Some(PromptKind::Line);
    }
    None
}

/// Rule 1: a password keyword and a trailing (ASCII or full-width) colon.
fn is_password(lower: &str) -> bool {
    if !ends_with_any(lower, &[":", "："]) {
        return false;
    }
    ["password", "passphrase", "passcode", "密码", "口令"].iter().any(|keyword| lower.contains(keyword))
        || contains_pin(lower)
}

/// `pin` counts only when no ASCII letter or digit is directly before or
/// after it (spec §12.10 rule 1). Non-ASCII characters are not ASCII letters
/// or digits, so `pin码` counts and `pin2` does not.
fn contains_pin(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    lower.match_indices("pin").any(|(start, _)| {
        let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let end = start + "pin".len();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        before_ok && after_ok
    })
}

/// Rule 2: a confirmation keyword followed by the end of the line or a
/// character that is not an ASCII letter.
fn is_confirm(lower: &str) -> bool {
    CONFIRM.find_iter(lower).any(|m| lower[m.end()..].chars().next().is_none_or(|c| !c.is_ascii_alphabetic()))
}

/// Rule 3: a line prompt ends with one of these characters.
fn ends_with_any(line: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suffix| line.ends_with(suffix))
}
