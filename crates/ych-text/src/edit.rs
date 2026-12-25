//! Pure core of `fs.write`/`fs.edit` (P2-04, spec §15.5–§15.6, ADR-0006).
//!
//! Inputs are the decoded, LF-normalized original text and the placeholder
//! map from [`crate::redact::Redactor::placeholders`] for the same file scope.
//! Never log the map, the restored text or any error's surrounding text.
use std::collections::BTreeMap;

/// One requested replacement, as received (may contain placeholders).
#[derive(Debug, Clone, Copy)]
pub struct EditSpec<'a> {
    pub old: &'a str,
    pub new: &'a str,
    pub all: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    /// `old` is empty.
    EmptyOld { edit: usize },
    /// `old` (after restoring placeholders) does not occur in the current text.
    NoMatch { edit: usize },
    /// `old` occurs `count` > 1 times and `all` is false.
    MultipleMatches { edit: usize, count: usize },
    /// A `[REDACTED:id]` not in this file's map, or a `[SECRET:name]` the store
    /// lacks. `token` is the placeholder text itself, never a value.
    /// `edit` is None for `fs.write` text.
    UnknownPlaceholder { edit: Option<usize>, token: String },
}

/// Lookup of `[SECRET:name]` in the host's secret store.
pub type SecretLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

const REDACTED_PREFIX: &str = "[REDACTED:";
const SECRET_PREFIX: &str = "[SECRET:";

/// Replace `[REDACTED:id]` with its value from `placeholders`. When
/// `secrets` is given (text being written), also replace `[SECRET:name]`;
/// otherwise such tokens are literal text. Names match `[A-Za-z0-9_-]+`.
pub fn restore(
    text: &str,
    placeholders: &BTreeMap<String, String>,
    secrets: Option<SecretLookup<'_>>,
) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find('[') {
        let start = pos + rel;
        out.push_str(&text[pos..start]);
        let rest = &text[start..];
        if let Some(after) = rest.strip_prefix(REDACTED_PREFIX) {
            let id_len = after.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
            if id_len > 0 && after.as_bytes().get(id_len) == Some(&b']') {
                let full_len = REDACTED_PREFIX.len() + id_len + 1;
                let token = &rest[..full_len];
                match placeholders.get(&after[..id_len]) {
                    Some(value) => {
                        out.push_str(value);
                        pos = start + full_len;
                        continue;
                    }
                    None => return Err(token.to_owned()),
                }
            }
        } else if let (Some(after), Some(lookup)) = (rest.strip_prefix(SECRET_PREFIX), secrets) {
            let name_len = after.bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-').count();
            if name_len > 0 && after.as_bytes().get(name_len) == Some(&b']') {
                let full_len = SECRET_PREFIX.len() + name_len + 1;
                let token = &rest[..full_len];
                match lookup(&after[..name_len]) {
                    Some(value) => {
                        out.push_str(&value);
                        pos = start + full_len;
                        continue;
                    }
                    None => return Err(token.to_owned()),
                }
            }
        }
        out.push('[');
        pos = start + 1;
    }
    out.push_str(&text[pos..]);
    Ok(out)
}

/// Apply edits in order, each against the result of the previous ones.
/// `old` is restored without secret references, `new` with them. Returns the
/// new text and the total number of replacements.
pub fn apply(
    original: &str,
    edits: &[EditSpec<'_>],
    placeholders: &BTreeMap<String, String>,
    secrets: SecretLookup<'_>,
) -> Result<(String, u64), EditError> {
    let mut text = original.to_owned();
    let mut total = 0u64;
    for (edit, spec) in edits.iter().enumerate() {
        if spec.old.is_empty() {
            return Err(EditError::EmptyOld { edit });
        }
        let old = restore(spec.old, placeholders, None)
            .map_err(|token| EditError::UnknownPlaceholder { edit: Some(edit), token })?;
        let new = restore(spec.new, placeholders, Some(secrets))
            .map_err(|token| EditError::UnknownPlaceholder { edit: Some(edit), token })?;
        let count = text.matches(old.as_str()).count();
        if count == 0 {
            return Err(EditError::NoMatch { edit });
        }
        if count > 1 && !spec.all {
            return Err(EditError::MultipleMatches { edit, count });
        }
        if spec.all {
            text = text.replace(old.as_str(), &new);
            total += count as u64;
        } else {
            text = text.replacen(old.as_str(), &new, 1);
            total += 1;
        }
    }
    Ok((text, total))
}

// ---------------------------------------------------------------- unified diff

const CONTEXT_LINES: usize = 3;
/// Stop the Myers shortest-edit search past this many edits and emit a
/// delete-all/insert-all diff instead; the output is capped at a few KiB.
const MAX_EDIT_DISTANCE: usize = 2000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Equal,
    Delete,
    Insert,
}

fn myers_ops(old: &[&str], new: &[&str]) -> Vec<Op> {
    let n = old.len();
    let m = new.len();
    if n == 0 {
        return vec![Op::Insert; m];
    }
    if m == 0 {
        return vec![Op::Delete; n];
    }
    let offset = MAX_EDIT_DISTANCE as isize + 1;
    let mut v = vec![0isize; 2 * MAX_EDIT_DISTANCE + 3];
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let limit = (n + m).min(MAX_EDIT_DISTANCE);
    let mut found = None;
    for d in 0..=limit {
        let di = d as isize;
        let mut k = -di;
        while k <= di {
            let idx = (offset + k) as usize;
            let mut x = if k == -di || (k != di && v[idx - 1] < v[idx + 1]) { v[idx + 1] } else { v[idx - 1] + 1 };
            let mut y = x - k;
            while (x as usize) < n && (y as usize) < m && old[x as usize] == new[y as usize] {
                x += 1;
                y += 1;
            }
            v[idx] = x;
            if x as usize >= n && y as usize >= m {
                found = Some(d);
                break;
            }
            k += 2;
        }
        if found.is_some() {
            break;
        }
        let mut snapshot = Vec::with_capacity(d + 1);
        let mut sk = -di;
        while sk <= di {
            snapshot.push(v[(offset + sk) as usize]);
            sk += 2;
        }
        trace.push(snapshot);
    }
    let Some(distance) = found else {
        let mut ops = vec![Op::Delete; n];
        ops.extend(vec![Op::Insert; m]);
        return ops;
    };
    let mut ops_rev = Vec::with_capacity(n + m);
    let mut x = n as isize;
    let mut y = m as isize;
    for d in (1..=distance).rev() {
        let di = d as isize;
        let prev_d = di - 1;
        let prev = &trace[d - 1];
        let get = |k: isize| -> isize { prev[((k + prev_d) / 2) as usize] };
        let k = x - y;
        let prev_k = if k == -di || (k != di && get(k - 1) < get(k + 1)) { k + 1 } else { k - 1 };
        let prev_x = get(prev_k);
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            ops_rev.push(Op::Equal);
            x -= 1;
            y -= 1;
        }
        if x == prev_x {
            ops_rev.push(Op::Insert);
            y -= 1;
        } else {
            ops_rev.push(Op::Delete);
            x -= 1;
        }
    }
    while x > 0 && y > 0 {
        ops_rev.push(Op::Equal);
        x -= 1;
        y -= 1;
    }
    ops_rev.reverse();
    ops_rev
}

fn diff_ops(old: &[&str], new: &[&str]) -> Vec<Op> {
    let mut prefix = 0;
    while prefix < old.len() && prefix < new.len() && old[prefix] == new[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < old.len() - prefix
        && suffix < new.len() - prefix
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let old_mid = &old[prefix..old.len() - suffix];
    let new_mid = &new[prefix..new.len() - suffix];
    let mut ops = vec![Op::Equal; prefix];
    ops.extend(myers_ops(old_mid, new_mid));
    ops.extend(vec![Op::Equal; suffix]);
    ops
}

fn diff_line(kind: u8, text: &str) -> String {
    let mut s = String::with_capacity(text.len() + 4);
    s.push(kind as char);
    s.push_str(text);
    if !text.ends_with('\n') {
        s.push_str("\n\\ No newline at end of file\n");
    }
    s
}

fn range_start(start: usize, count: usize) -> String {
    if count == 1 { start.to_string() } else { format!("{start},{count}") }
}

/// Unified diff (3 lines of context, no file headers) of two already masked
/// texts, cut on a line boundary to at most `max_bytes`. Returns `(diff, truncated)`.
pub fn unified_diff(old_masked: &str, new_masked: &str, max_bytes: usize) -> (String, bool) {
    if old_masked == new_masked {
        return (String::new(), false);
    }
    let old: Vec<&str> = old_masked.split_inclusive('\n').collect();
    let new: Vec<&str> = new_masked.split_inclusive('\n').collect();
    let ops = diff_ops(&old, &new);
    if !ops.iter().any(|&op| op != Op::Equal) {
        return (String::new(), false);
    }
    // Materialize diff lines with their old/new line positions.
    struct Line<'a> {
        kind: u8,
        text: &'a str,
    }
    let mut lines: Vec<Line<'_>> = Vec::with_capacity(ops.len());
    let (mut oi, mut ni) = (0usize, 0usize);
    for op in &ops {
        match op {
            Op::Equal => {
                lines.push(Line { kind: b' ', text: old[oi] });
                oi += 1;
                ni += 1;
            }
            Op::Delete => {
                lines.push(Line { kind: b'-', text: old[oi] });
                oi += 1;
            }
            Op::Insert => {
                lines.push(Line { kind: b'+', text: new[ni] });
                ni += 1;
            }
        }
    }
    // Change indexes and hunk ranges with context.
    let change_idx: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| l.kind != b' ').map(|(i, _)| i).collect();
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0;
    while idx < change_idx.len() {
        let first = change_idx[idx];
        let mut last = first;
        idx += 1;
        while idx < change_idx.len() {
            let next = change_idx[idx];
            if next - last <= 2 * CONTEXT_LINES + 1 {
                last = next;
                idx += 1;
            } else {
                break;
            }
        }
        let start = first.saturating_sub(CONTEXT_LINES);
        let end = (last + CONTEXT_LINES + 1).min(lines.len());
        hunks.push((start, end));
    }
    // Prefix line counts for hunk header line numbers.
    let mut old_before = vec![0usize; lines.len() + 1];
    let mut new_before = vec![0usize; lines.len() + 1];
    for (i, l) in lines.iter().enumerate() {
        old_before[i + 1] = old_before[i] + usize::from(l.kind != b'+');
        new_before[i + 1] = new_before[i] + usize::from(l.kind != b'-');
    }
    let mut out = String::new();
    let mut truncated = false;
    'outer: for (start, end) in hunks {
        let old_count = old_before[end] - old_before[start];
        let new_count = new_before[end] - new_before[start];
        let old_start = old_before[start] + usize::from(old_count > 0);
        let new_start = new_before[start] + usize::from(new_count > 0);
        let header = format!("@@ -{} +{} @@\n", range_start(old_start, old_count), range_start(new_start, new_count));
        if out.len() + header.len() > max_bytes {
            truncated = true;
            break 'outer;
        }
        out.push_str(&header);
        for l in &lines[start..end] {
            let record = diff_line(l.kind, l.text);
            if out.len() + record.len() > max_bytes {
                truncated = true;
                break 'outer;
            }
            out.push_str(&record);
        }
    }
    (out, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    #[test]
    fn restore_tokens_and_errors() {
        let m = map(&[("abcd", "secret-value")]);
        assert_eq!(restore("x=[REDACTED:abcd] [SECRET:api]", &m, None).expect("ok"), "x=secret-value [SECRET:api]");
        let store = |n: &str| (n == "api").then(|| "V".to_owned());
        assert_eq!(restore("x=[REDACTED:abcd] [SECRET:api]", &m, Some(&store)).expect("ok"), "x=secret-value V");
        assert_eq!(restore("[SECRET:bad name]", &m, Some(&store)).expect("ok"), "[SECRET:bad name]");
        assert_eq!(restore("[REDACTED:[x]", &m, None).expect("ok"), "[REDACTED:[x]");
        assert_eq!(restore("[REDACTED:ffff]", &m, None), Err("[REDACTED:ffff]".to_owned()));
        assert_eq!(restore("[SECRET:nope]", &m, Some(&store)), Err("[SECRET:nope]".to_owned()));
        // Restored values are not rescanned for tokens.
        let nested = map(&[("0000", "[SECRET:api]")]);
        assert_eq!(restore("[REDACTED:0000]", &nested, Some(&store)).expect("ok"), "[SECRET:api]");
    }

    #[test]
    fn apply_sequential_and_errors() {
        let m = map(&[("abcd", "pw")]);
        let store = |_: &str| None;
        let edits = [
            EditSpec { old: "a=[REDACTED:abcd]", new: "a=[REDACTED:abcd]\nb=2", all: false },
            EditSpec { old: "b=2", new: "b=3", all: false },
        ];
        assert_eq!(apply("a=pw\n", &edits, &m, &store).expect("ok"), ("a=pw\nb=3\n".to_owned(), 2));
        assert_eq!(
            apply("x", &[EditSpec { old: "", new: "y", all: false }], &m, &store),
            Err(EditError::EmptyOld { edit: 0 })
        );
        assert_eq!(
            apply("a\na", &[EditSpec { old: "a", new: "b", all: false }], &m, &store),
            Err(EditError::MultipleMatches { edit: 0, count: 2 })
        );
        assert_eq!(
            apply("a\na", &[EditSpec { old: "a", new: "b", all: true }], &m, &store).expect("ok"),
            ("b\nb".to_owned(), 2)
        );
        assert_eq!(
            apply("x", &[EditSpec { old: "y", new: "z", all: false }], &m, &store),
            Err(EditError::NoMatch { edit: 0 })
        );
    }

    #[test]
    fn unified_diff_basic_and_truncated() {
        let (d, t) = unified_diff("a\nb\nc\n", "a\nB\nc\n", 4000);
        assert!(!t);
        assert_eq!(d, "@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n");
        let (d, t) = unified_diff("a\nb\n", "a\nb\n", 4000);
        assert!(d.is_empty() && !t);
        let big_old: String = (1..=100).map(|i| format!("line{i}\n")).collect();
        let big_new: String =
            (1..=100).map(|i| if i == 50 { "changed\n".to_owned() } else { format!("line{i}\n") }).collect();
        let (d, t) = unified_diff(&big_old, &big_new, 80);
        assert!(t);
        assert!(d.len() <= 80);
        assert!(d.ends_with('\n'), "cut on line boundary: {d:?}");
        let (full, t) = unified_diff(&big_old, &big_new, 4000);
        assert!(!t);
        assert_eq!(full.lines().next(), Some("@@ -47,7 +47,7 @@"));
    }
}
