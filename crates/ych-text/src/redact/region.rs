//! Private key block state at the start of a read (P2-11, spec §13.2 rule 2).

use std::sync::OnceLock;

use regex::bytes::Regex;

/// `context`: stored bytes before the read (at most 64 KiB, possibly empty).
/// `context_cut`: false only when `context` starts at byte 0 of the log; a
/// cut context's first line is ignored (it may be a partial marker).
/// `read`: the bytes being read. True when the read must be treated as
/// starting inside a private key block. Pure.
pub const MAX_CONTEXT: usize = 64 * 1024;

const BASE64: u8 = 1;
const HEADER_NAME: u8 = 2;

const CLASS: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        let is_alnum = b.is_ascii_alphanumeric();
        if is_alnum || b == b'+' || b == b'/' || b == b'=' {
            table[i] |= BASE64;
        }
        if is_alnum || b == b'_' || b == b'-' {
            table[i] |= HEADER_NAME;
        }
        i += 1;
    }
    table
};

fn marker_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"-----(?:BEGIN|END) [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----").expect("static PEM marker regex")
    })
}

/// Check one line (without `\n`) against spec §13.2 rule 2(c) key-line shapes:
/// empty, base64-only, or PEM header `name:...` (ignoring trailing `\r`).
/// Updates `*has_base64` if any base64 byte is seen.
#[inline]
fn is_key_line(mut line: &[u8], has_base64: &mut bool) -> bool {
    if line.last() == Some(&b'\r') {
        line = &line[..line.len() - 1];
    }
    let first = line.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(line.len());
    line = &line[first..];
    if line.is_empty() {
        return true;
    }
    let mut all_base64 = true;
    let mut all_header_name = true;
    let mut idx = 0;
    while idx < line.len() {
        let b = line[idx];
        let c = CLASS[b as usize];
        if c & BASE64 != 0 {
            *has_base64 = true;
        } else {
            all_base64 = false;
            if b == b':' && idx > 0 && all_header_name {
                // PEM header line: `name:` then anything except `\r`.
                let mut rest = idx + 1;
                while rest < line.len() {
                    let rb = line[rest];
                    if rb == b'\r' {
                        return false;
                    }
                    if CLASS[rb as usize] & BASE64 != 0 {
                        *has_base64 = true;
                    }
                    rest += 1;
                }
                return true;
            }
            if c & HEADER_NAME == 0 {
                return false;
            }
        }
        if c & HEADER_NAME == 0 {
            all_header_name = false;
        }
        idx += 1;
    }
    all_base64
}

/// Check every `\n`-delimited line in `slice` and update `*has_base64`.
fn all_key_lines(slice: &[u8], has_base64: &mut bool) -> bool {
    let mut start = 0;
    let mut i = 0;
    while i < slice.len() {
        if slice[i] == b'\n' {
            if !is_key_line(&slice[start..i], has_base64) {
                return false;
            }
            start = i + 1;
        }
        i += 1;
    }
    is_key_line(&slice[start..], has_base64)
}

/// Prefix of `read` up to the end of its first non-empty line (or all of `read`).
fn read_through_first_non_empty_line(read: &[u8]) -> &[u8] {
    let mut offset = 0;
    while offset < read.len() {
        let rest = &read[offset..];
        let (line, end) = match rest.iter().position(|&b| b == b'\n') {
            Some(nl) => (&rest[..nl], offset + nl + 1),
            None => (rest, read.len()),
        };
        let stripped = line.strip_suffix(b"\r").unwrap_or(line);
        let ignored = stripped.iter().all(|&b| b == b' ' || b == b'\t');
        if !ignored {
            return &read[..end];
        }
        offset = end;
    }
    read
}

pub fn inside_key_block(context: &[u8], context_cut: bool, read: &[u8]) -> bool {
    let p = if context_cut {
        match context.iter().position(|&b| b == b'\n') {
            Some(nl) => &context[nl + 1..],
            None => b"",
        }
    } else {
        context
    };

    // Rule 2(a): last BEGIN/END marker in P decides when any marker is present.
    if let Some(m) = marker_regex().find_iter(p).last() {
        return m.as_bytes().starts_with(b"-----BEGIN ");
    }

    // Rule 2(b): uncut context with no marker means no block was ever opened.
    if !context_cut {
        return false;
    }

    // Rule 2(c): T = P followed by R up to the end of R's first non-empty line.
    let r_prefix = read_through_first_non_empty_line(read);
    let (p_complete, p_tail) = match p.iter().rposition(|&b| b == b'\n') {
        Some(nl) => (&p[..=nl], &p[nl + 1..]),
        None => (&b""[..], p),
    };
    let (r_head, r_rest) = match r_prefix.iter().position(|&b| b == b'\n') {
        Some(nl) => (&r_prefix[..nl], &r_prefix[nl + 1..]),
        None => (r_prefix, &b""[..]),
    };

    let mut has_base64 = false;
    if !all_key_lines(r_rest, &mut has_base64) {
        return false;
    }
    let boundary_ok = if p_tail.is_empty() {
        is_key_line(r_head, &mut has_base64)
    } else if r_head.is_empty() {
        is_key_line(p_tail, &mut has_base64)
    } else {
        let mut joined = Vec::with_capacity(p_tail.len() + r_head.len());
        joined.extend_from_slice(p_tail);
        joined.extend_from_slice(r_head);
        is_key_line(&joined, &mut has_base64)
    };
    boundary_ok && all_key_lines(p_complete, &mut has_base64) && has_base64
}
