//! Resumable JSON credential field scan (spec §14.2 JSON fields, §13.2
//! "JSON field state").
//!
//! [`JsonScanState`] is the state of the JSON field scan after some prefix
//! of a text. Feeding the rest of the text, in chunks of any size, finds
//! exactly the spans that one scan of the whole text finds. The state holds
//! no text: only the scan mode, absolute offsets, a nesting depth, and bit
//! sets of the field-name and placeholder matchers.

use sha2::{Digest, Sha256};

use super::patterns::{MAX_PLACEHOLDER_ID_LEN, MIN_PLACEHOLDER_ID_LEN, PLACEHOLDER_PARTIAL, PLACEHOLDER_PREFIX};

/// Size of [`JsonScanState::encode`] output.
pub const JSON_STATE_BYTES: usize = 64;

/// Encoding version byte (first byte of [`JsonScanState::encode`]).
const VERSION: u8 = 1;

/// The encoding ends with the first 8 bytes of SHA-256 over the bytes
/// before them, so a damaged record is rejected.
const DIGEST_AT: usize = JSON_STATE_BYTES - 8;

fn digest(body: &[u8]) -> [u8; 8] {
    let full = Sha256::digest(body);
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    out
}

/// Field names whose whole value is masked, including composites and numbers.
const EXACT: [&[u8]; 9] = [
    b"secret",
    b"token",
    b"authorization",
    b"private_key",
    b"private-key",
    b"api_key",
    b"api-key",
    b"apikey",
    b"password",
];

/// Field name suffixes whose string values are masked.
const SUFFIXES: [&[u8]; 12] = [
    b"_secret",
    b"-secret",
    b"_token",
    b"-token",
    b"_password",
    b"-password",
    b"_api_key",
    b"-api-key",
    b"_apikey",
    b"-apikey",
    b"_private_key",
    b"-private-key",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    None = 0,
    Suffix = 1,
    Exact = 2,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::None),
            1 => Some(Self::Suffix),
            2 => Some(Self::Exact),
            _ => None,
        }
    }
}

/// Matcher for "these bytes are exactly one `[REDACTED:<id>]` placeholder"
/// (`patterns::is_placeholder`), one byte at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ph {
    /// Matched this many bytes of `[REDACTED:`.
    Prefix(u8),
    /// Inside the id: its length so far, all lowercase hex so far, all a
    /// prefix of `partial` so far.
    Id { len: u8, hex: bool, partial: bool },
    /// Exactly one placeholder so far.
    Closed,
    /// Can no longer be one placeholder.
    Dead,
}

impl Ph {
    const START: Ph = Ph::Prefix(0);

    fn step(self, b: u8) -> Ph {
        match self {
            Ph::Prefix(n) => {
                let n = n as usize;
                if b != PLACEHOLDER_PREFIX[n] {
                    Ph::Dead
                } else if n + 1 == PLACEHOLDER_PREFIX.len() {
                    Ph::Id { len: 0, hex: true, partial: true }
                } else {
                    Ph::Prefix(n as u8 + 1)
                }
            }
            Ph::Id { len, hex, partial } => {
                let l = len as usize;
                if b == b']' {
                    let ok = (partial && l == PLACEHOLDER_PARTIAL.len())
                        || (hex
                            && (MIN_PLACEHOLDER_ID_LEN..=MAX_PLACEHOLDER_ID_LEN).contains(&l)
                            && l.is_multiple_of(4));
                    if ok { Ph::Closed } else { Ph::Dead }
                } else if l >= MAX_PLACEHOLDER_ID_LEN {
                    Ph::Dead
                } else {
                    Ph::Id {
                        len: len + 1,
                        hex: hex && (b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                        partial: partial && l < PLACEHOLDER_PARTIAL.len() && PLACEHOLDER_PARTIAL[l] == b,
                    }
                }
            }
            Ph::Closed | Ph::Dead => Ph::Dead,
        }
    }

    fn encode(self, out: &mut [u8]) {
        match self {
            Ph::Prefix(n) => {
                out[0] = 0;
                out[1] = n;
            }
            Ph::Id { len, hex, partial } => {
                out[0] = 1;
                out[1] = len;
                out[2] = u8::from(hex) | (u8::from(partial) << 1);
            }
            Ph::Closed => out[0] = 2,
            Ph::Dead => out[0] = 3,
        }
    }

    fn decode(b: &[u8]) -> Option<Ph> {
        let ph = match b[0] {
            0 if (b[1] as usize) < PLACEHOLDER_PREFIX.len() && b[2] == 0 => Ph::Prefix(b[1]),
            1 if (b[1] as usize) <= MAX_PLACEHOLDER_ID_LEN && b[2] < 4 => {
                Ph::Id { len: b[1], hex: b[2] & 1 != 0, partial: b[2] & 2 != 0 }
            }
            2 if b[1] == 0 && b[2] == 0 => Ph::Closed,
            3 if b[1] == 0 && b[2] == 0 => Ph::Dead,
            _ => return None,
        };
        Some(ph)
    }
}

/// Multi-pattern shift-and tables: one bit per pattern byte, patterns laid
/// out one after another (case-insensitive for ASCII letters).
struct ShiftAnd {
    mask: [u128; 256],
    /// First bit of every pattern.
    init: u128,
    /// Last bit of every pattern.
    fin: u128,
    /// Every bit in use.
    all: u128,
}

const fn shift_and(patterns: &[&[u8]]) -> ShiftAnd {
    let mut mask = [0u128; 256];
    let (mut init, mut fin, mut bit) = (0u128, 0u128, 0u32);
    let mut i = 0;
    while i < patterns.len() {
        let pat = patterns[i];
        let mut k = 0;
        while k < pat.len() {
            let c = pat[k];
            mask[c as usize] |= 1 << bit;
            if c.is_ascii_lowercase() {
                mask[c.to_ascii_uppercase() as usize] |= 1 << bit;
            }
            if k == 0 {
                init |= 1 << bit;
            }
            if k + 1 == pat.len() {
                fin |= 1 << bit;
            }
            bit += 1;
            k += 1;
        }
        i += 1;
    }
    assert!(bit < 128);
    ShiftAnd { mask, init, fin, all: (1 << bit) - 1 }
}

static EXACT_SA: ShiftAnd = shift_and(&EXACT);
static SUFFIX_SA: ShiftAnd = shift_and(&SUFFIXES);

/// Field name classifier over the raw bytes between the quotes, one byte at
/// a time: anchored shift-and over the exact names (a bit survives only
/// while the name so far equals that name's prefix) and unanchored
/// shift-and over the suffixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeyCls {
    started: bool,
    exact: u128,
    suf: u128,
}

impl KeyCls {
    const START: KeyCls = KeyCls { started: false, exact: 0, suf: 0 };
    /// After one or more spaces or tabs: no exact name can match any more,
    /// and no suffix match is in progress (one can still start later).
    const AFTER_SPACE: KeyCls = KeyCls { started: true, exact: 0, suf: 0 };

    fn step(&mut self, b: u8) {
        let prev = if self.started { (self.exact << 1) & !EXACT_SA.init } else { EXACT_SA.init };
        self.exact = prev & EXACT_SA.mask[b as usize];
        self.started = true;
        self.suf = ((self.suf << 1) | SUFFIX_SA.init) & SUFFIX_SA.mask[b as usize];
    }

    fn kind(&self) -> Kind {
        if self.exact & EXACT_SA.fin != 0 {
            Kind::Exact
        } else if self.suf & SUFFIX_SA.fin != 0 {
            Kind::Suffix
        } else {
            Kind::None
        }
    }

    fn valid(&self) -> bool {
        self.exact & !EXACT_SA.all == 0
            && self.suf & !SUFFIX_SA.all == 0
            && (self.started || (self.exact == 0 && self.suf == 0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Looking for an unescaped `"` that opens a field name.
    Seek,
    /// Inside a candidate field name.
    Key { esc: bool, cls: KeyCls },
    /// After the closing quote of a field name, skipping whitespace before `:`.
    AfterKey { kind: Kind, ws: bool, nl: bool },
    /// After the `:` of a sensitive field, skipping whitespace before its value.
    AfterColon { kind: Kind },
    /// Inside a sensitive string value that opened at `val_start` (the quote).
    Str { val_start: u64, esc: bool, first_nl: Option<u64>, ph: Ph, ph_at_nl: Ph },
    /// Inside a sensitive object or array that opened at `val_start`.
    Composite { val_start: u64, depth: u64, in_str: bool, esc: bool, ph: Ph },
    /// A string inside a sensitive composite ran into a line break: the
    /// value lasts to the end of the text.
    Absorb { val_start: u64 },
    /// Inside a sensitive number that started at `val_start`.
    Number { val_start: u64 },
}

/// State of the spec §14.2 JSON field scan at one offset of a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonScanState {
    /// Absolute offset of the next byte.
    pos: u64,
    /// The bytes just before `pos` end with an odd run of backslashes.
    bs_odd: bool,
    mode: Mode,
}

impl Default for JsonScanState {
    fn default() -> Self {
        Self::new()
    }
}

fn is_nl(b: u8) -> bool {
    b == b'\n' || b == b'\r'
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Parity of the backslash run at the end of `bytes`, continuing a run of
/// parity `prev_odd` that ended just before `bytes`.
fn trailing_backslashes_odd(bytes: &[u8], prev_odd: bool) -> bool {
    let run = bytes.iter().rev().take_while(|&&b| b == b'\\').count();
    if run == bytes.len() { prev_odd ^ (run % 2 == 1) } else { run % 2 == 1 }
}

impl JsonScanState {
    /// The state at byte 0 of a text.
    pub fn new() -> Self {
        Self { pos: 0, bs_odd: false, mode: Mode::Seek }
    }

    /// Absolute offset of the next byte to feed.
    pub fn offset(&self) -> u64 {
        self.pos
    }

    /// Advance over `bytes`, the text at [`offset`](Self::offset).
    pub fn feed(&mut self, bytes: &[u8]) {
        self.run(bytes, &mut |_, _| {});
    }

    /// Fixed-size encoding, for storing next to a log. Contains no text.
    /// The last 8 bytes are a digest of the rest.
    pub fn encode(&self) -> [u8; JSON_STATE_BYTES] {
        let mut out = [0u8; JSON_STATE_BYTES];
        out[0] = VERSION;
        out[1..9].copy_from_slice(&self.pos.to_le_bytes());
        out[9] = u8::from(self.bs_odd);
        let (head, p) = out[..DIGEST_AT].split_at_mut(11);
        match self.mode {
            Mode::Seek => head[10] = 0,
            Mode::Key { esc, cls } => {
                head[10] = 1;
                p[0] = u8::from(esc);
                p[1] = u8::from(cls.started);
                p[2..18].copy_from_slice(&cls.exact.to_le_bytes());
                p[18..34].copy_from_slice(&cls.suf.to_le_bytes());
            }
            Mode::AfterKey { kind, ws, nl } => {
                head[10] = 2;
                p[0] = kind as u8;
                p[1] = u8::from(ws);
                p[2] = u8::from(nl);
            }
            Mode::AfterColon { kind } => {
                head[10] = 3;
                p[0] = kind as u8;
            }
            Mode::Str { val_start, esc, first_nl, ph, ph_at_nl } => {
                head[10] = 4;
                p[0..8].copy_from_slice(&val_start.to_le_bytes());
                p[8] = u8::from(esc);
                p[9] = u8::from(first_nl.is_some());
                p[10..18].copy_from_slice(&first_nl.unwrap_or(0).to_le_bytes());
                ph.encode(&mut p[18..21]);
                ph_at_nl.encode(&mut p[21..24]);
            }
            Mode::Composite { val_start, depth, in_str, esc, ph } => {
                head[10] = 5;
                p[0..8].copy_from_slice(&val_start.to_le_bytes());
                p[8..16].copy_from_slice(&depth.to_le_bytes());
                p[16] = u8::from(in_str);
                p[17] = u8::from(esc);
                ph.encode(&mut p[18..21]);
            }
            Mode::Absorb { val_start } => {
                head[10] = 6;
                p[0..8].copy_from_slice(&val_start.to_le_bytes());
            }
            Mode::Number { val_start } => {
                head[10] = 7;
                p[0..8].copy_from_slice(&val_start.to_le_bytes());
            }
        }
        let sum = digest(&out[..DIGEST_AT]);
        out[DIGEST_AT..].copy_from_slice(&sum);
        out
    }

    /// Inverse of [`encode`](Self::encode). `None` for any other input
    /// (wrong length, version or digest, or a state the scan cannot
    /// reach), so a damaged record is never used.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != JSON_STATE_BYTES || bytes[0] != VERSION || bytes[DIGEST_AT..] != digest(&bytes[..DIGEST_AT]) {
            return None;
        }
        Self::decode_body(bytes)
    }

    /// The fields of an encoding whose digest was checked.
    fn decode_body(bytes: &[u8]) -> Option<Self> {
        let u64_at = |b: &[u8]| u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]));
        let flag = |b: u8| match b {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
        let pos = u64_at(&bytes[1..9]);
        let bs_odd = flag(bytes[9])?;
        let p = &bytes[11..DIGEST_AT];
        let (mode, used) = match bytes[10] {
            0 => (Mode::Seek, 0),
            1 => {
                let u128_at = |b: &[u8]| u128::from_le_bytes(b[..16].try_into().unwrap_or([0; 16]));
                let cls = KeyCls { started: flag(p[1])?, exact: u128_at(&p[2..18]), suf: u128_at(&p[18..34]) };
                if !cls.valid() {
                    return None;
                }
                (Mode::Key { esc: flag(p[0])?, cls }, 34)
            }
            2 => {
                let (ws, nl) = (flag(p[1])?, flag(p[2])?);
                if nl && !ws {
                    return None;
                }
                (Mode::AfterKey { kind: Kind::from_u8(p[0])?, ws, nl }, 3)
            }
            3 => {
                let kind = Kind::from_u8(p[0])?;
                if kind == Kind::None {
                    return None;
                }
                (Mode::AfterColon { kind }, 1)
            }
            4 => {
                let val_start = u64_at(&p[0..8]);
                let first_nl = match flag(p[9])? {
                    true => Some(u64_at(&p[10..18])),
                    false if u64_at(&p[10..18]) == 0 => None,
                    false => return None,
                };
                let ph_at_nl = Ph::decode(&p[21..24])?;
                if val_start >= pos
                    || first_nl.is_some_and(|n| n <= val_start || n >= pos)
                    || (first_nl.is_none() && ph_at_nl != Ph::START)
                {
                    return None;
                }
                let mode = Mode::Str { val_start, esc: flag(p[8])?, first_nl, ph: Ph::decode(&p[18..21])?, ph_at_nl };
                (mode, 24)
            }
            5 => {
                let val_start = u64_at(&p[0..8]);
                let depth = u64_at(&p[8..16]);
                let (in_str, esc) = (flag(p[16])?, flag(p[17])?);
                // Each byte after the opening bracket adds at most one level.
                if val_start >= pos || depth == 0 || depth > pos - val_start || (esc && !in_str) {
                    return None;
                }
                let mode = Mode::Composite { val_start, depth, in_str, esc, ph: Ph::decode(&p[18..21])? };
                (mode, 21)
            }
            6 | 7 => {
                let val_start = u64_at(&p[0..8]);
                if val_start >= pos {
                    return None;
                }
                let mode = if bytes[10] == 6 { Mode::Absorb { val_start } } else { Mode::Number { val_start } };
                (mode, 8)
            }
            _ => return None,
        };
        if p[used..].iter().any(|&b| b != 0) || (pos == 0 && (bs_odd || mode != Mode::Seek)) {
            return None;
        }
        Some(Self { pos, bs_odd, mode })
    }

    /// Advance over `bytes`, calling `emit(start, end)` (absolute offsets)
    /// for every masked value that ends inside `bytes`.
    fn run(&mut self, bytes: &[u8], emit: &mut dyn FnMut(u64, u64)) {
        let base = self.pos;
        let mut i = 0usize;
        while i < bytes.len() {
            // Fast paths: only quotes matter while seeking, nothing while absorbing,
            // only brackets, quotes and escapes inside a composite.
            match self.mode {
                Mode::Seek => {
                    let rest = &bytes[i..];
                    match rest.iter().position(|&b| b == b'"') {
                        None => {
                            self.bs_odd = trailing_backslashes_odd(rest, self.bs_odd);
                            break;
                        }
                        Some(q) => {
                            let escaped = trailing_backslashes_odd(&rest[..q], self.bs_odd);
                            i += q;
                            if !escaped {
                                self.mode = Mode::Key { esc: false, cls: KeyCls::START };
                            }
                            self.bs_odd = false;
                            i += 1;
                            continue;
                        }
                    }
                }
                Mode::Absorb { .. } => {
                    self.bs_odd = trailing_backslashes_odd(&bytes[i..], self.bs_odd);
                    break;
                }
                Mode::Composite { in_str, esc: false, ph: Ph::Dead, .. } => {
                    // Skip bytes that cannot change the composite's state.
                    let rest = &bytes[i..];
                    let skip = if in_str {
                        rest.iter().position(|&b| matches!(b, b'\\' | b'"' | b'\n' | b'\r'))
                    } else {
                        rest.iter().position(|&b| matches!(b, b'"' | b'[' | b']' | b'{' | b'}'))
                    }
                    .unwrap_or(rest.len());
                    if skip > 0 {
                        self.bs_odd = trailing_backslashes_odd(&rest[..skip], self.bs_odd);
                        i += skip;
                        continue;
                    }
                }
                _ => {}
            }
            let b = bytes[i];
            let p = base + i as u64;
            self.step(b, p, emit);
            self.bs_odd = if b == b'\\' { !self.bs_odd } else { false };
            i += 1;
        }
        self.pos = base + bytes.len() as u64;
    }

    /// One byte at absolute offset `p` in any mode but the fast paths.
    /// `self.bs_odd` is still the parity before `b`.
    fn step(&mut self, b: u8, p: u64, emit: &mut dyn FnMut(u64, u64)) {
        match self.mode {
            Mode::Seek => {
                if b == b'"' && !self.bs_odd {
                    self.mode = Mode::Key { esc: false, cls: KeyCls::START };
                }
            }
            Mode::Key { esc, mut cls } => {
                if esc {
                    cls.step(b);
                    self.mode = Mode::Key { esc: false, cls };
                } else if b == b'\\' {
                    cls.step(b);
                    self.mode = Mode::Key { esc: true, cls };
                } else if b == b'"' {
                    self.mode = Mode::AfterKey { kind: cls.kind(), ws: false, nl: false };
                } else if is_nl(b) {
                    // Not a string: resume seeking after its opening quote;
                    // no unescaped quote lies before this line break.
                    self.mode = Mode::Seek;
                } else {
                    cls.step(b);
                    self.mode = Mode::Key { esc: false, cls };
                }
            }
            Mode::AfterKey { kind, ws, nl } => {
                if is_ws(b) {
                    self.mode = Mode::AfterKey { kind, ws: true, nl: nl || is_nl(b) };
                } else if b == b':' {
                    self.mode = if kind == Kind::None { Mode::Seek } else { Mode::AfterColon { kind } };
                } else if nl {
                    // The closing quote opens a candidate that fails at the line break.
                    self.mode = Mode::Seek;
                    self.step(b, p, emit);
                } else {
                    // The closing quote opens a candidate name holding the spaces.
                    let cls = if ws { KeyCls::AFTER_SPACE } else { KeyCls::START };
                    self.mode = Mode::Key { esc: false, cls };
                    self.step(b, p, emit);
                }
            }
            Mode::AfterColon { kind } => {
                if is_ws(b) {
                    return;
                }
                self.mode = match b {
                    b'"' => Mode::Str { val_start: p, esc: false, first_nl: None, ph: Ph::START, ph_at_nl: Ph::START },
                    b'{' | b'[' if kind == Kind::Exact => {
                        Mode::Composite { val_start: p, depth: 1, in_str: false, esc: false, ph: Ph::START.step(b) }
                    }
                    b'-' | b'0'..=b'9' if kind == Kind::Exact => Mode::Number { val_start: p },
                    _ => Mode::Seek,
                };
            }
            Mode::Str { val_start, mut esc, mut first_nl, mut ph, mut ph_at_nl } => {
                if is_nl(b) && first_nl.is_none() {
                    first_nl = Some(p);
                    ph_at_nl = ph;
                }
                if esc {
                    esc = false;
                    ph = ph.step(b);
                } else if b == b'\\' {
                    esc = true;
                    ph = ph.step(b);
                } else if b == b'"' {
                    if p > val_start + 1 && ph != Ph::Closed {
                        emit(val_start + 1, p);
                    }
                    self.mode = Mode::Seek;
                    return;
                } else if is_nl(b) {
                    // Unescaped line break: truncated at the first line break.
                    let end = first_nl.unwrap_or(p);
                    if end > val_start + 1 && ph_at_nl != Ph::Closed {
                        emit(val_start + 1, end);
                    }
                    self.mode = Mode::Seek;
                    return;
                } else {
                    ph = ph.step(b);
                }
                self.mode = Mode::Str { val_start, esc, first_nl, ph, ph_at_nl };
            }
            Mode::Composite { val_start, mut depth, mut in_str, mut esc, ph } => {
                let ph = ph.step(b);
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    } else if is_nl(b) {
                        self.mode = Mode::Absorb { val_start };
                        return;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth = depth.saturating_add(1),
                        b'}' | b']' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                if ph != Ph::Closed {
                                    emit(val_start, p + 1);
                                }
                                self.mode = Mode::Seek;
                                return;
                            }
                        }
                        _ => {}
                    }
                }
                self.mode = Mode::Composite { val_start, depth, in_str, esc, ph };
            }
            Mode::Absorb { .. } => {}
            Mode::Number { val_start } => {
                if !matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                    emit(val_start, p);
                    self.mode = Mode::Seek;
                    self.step(b, p, emit);
                }
            }
        }
    }

    /// Values still open at the end of the text (offset `self.pos`).
    /// `cut_end`: more text follows that is not part of this scan.
    fn finish(&self, cut_end: bool, emit: &mut dyn FnMut(u64, u64)) {
        let end = self.pos;
        match self.mode {
            Mode::Str { val_start, first_nl, ph, ph_at_nl, .. } => {
                let (trunc_end, content_ph) = match first_nl {
                    Some(n) => (n, ph_at_nl),
                    None => (end, ph),
                };
                let at_cut_end = cut_end && trunc_end == end;
                if trunc_end > val_start + 1 && (at_cut_end || content_ph != Ph::Closed) {
                    emit(val_start + 1, trunc_end);
                }
            }
            Mode::Composite { val_start, ph, .. } => {
                if ph != Ph::Closed {
                    emit(val_start, end);
                }
            }
            Mode::Absorb { val_start } | Mode::Number { val_start } => emit(val_start, end),
            Mode::Seek | Mode::Key { .. } | Mode::AfterKey { .. } | Mode::AfterColon { .. } => {}
        }
    }

    /// JSON field spans of `input`, the text at [`offset`](Self::offset) up
    /// to its end (or to a cut end), as byte offsets into `input` (clipped
    /// coordinates). A span's start is its first masked byte: for a string
    /// the byte after the opening quote, for a composite or number its first
    /// byte. A span that starts at or before the start of `input` is clipped
    /// to start at 0; [`Redactor::mask_spans_from`](super::Redactor::mask_spans_from)
    /// marks such a span partial. Spans are in order and do not overlap.
    pub(super) fn spans(&self, input: &[u8], cut_end: bool) -> Vec<(usize, usize)> {
        let base = self.pos;
        let mut out = Vec::new();
        let mut push = |s: u64, e: u64| {
            if e > base {
                out.push(((s.max(base) - base) as usize, (e - base) as usize));
            }
        };
        let mut st = *self;
        st.run(input, &mut push);
        st.finish(cut_end, &mut push);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift for reproducible random texts.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    const PIECES: &[&[u8]] = &[
        b"\"",
        b"\"",
        b"\"",
        b"\\",
        b"\\",
        b":",
        b":",
        b"[",
        b"]",
        b"{",
        b"}",
        b" ",
        b"\t",
        b"\n",
        b"\r",
        b",",
        b"a",
        b"x",
        b"token",
        b"TOKEN",
        b"password",
        b"api-key",
        b"db_token",
        b"my-secret",
        b"x_private_key",
        b"tokens",
        b"12",
        b"-3.5e+2",
        b"[REDACTED:04c7]",
        b"[REDACTED:partial]",
        b"[REDACTED:",
        b"04c7",
        b"\xff",
        b"\xc3\xa9",
        b"\"token\":",
        b"\"password\": \"",
        b"{\"secret\":[",
    ];

    fn random_text(rng: &mut Rng, max_pieces: usize) -> Vec<u8> {
        let n = rng.below(max_pieces + 1);
        let mut out = Vec::new();
        for _ in 0..n {
            out.extend_from_slice(PIECES[rng.below(PIECES.len())]);
        }
        out
    }

    /// The original scanner as `mask_spans` ran it: on the decoded text
    /// (invalid UTF-8 read as U+FFFD), offsets mapped back to raw bytes.
    fn reference(input: &[u8], cut_end: bool) -> Vec<(usize, usize)> {
        let text = super::super::LossyText::new(input);
        let mut out = Vec::new();
        super::super::json::reference::collect_json_field_spans(text.as_bytes(), cut_end, &mut out);
        out.into_iter().map(|(s, e)| (text.raw_offset(s), text.raw_offset(e))).collect()
    }

    /// The scan equals the original whole-text scanner on every input.
    #[test]
    fn matches_reference_scanner() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..200_000 {
            let text = random_text(&mut rng, 40);
            for cut_end in [false, true] {
                let got = JsonScanState::new().spans(&text, cut_end);
                assert_eq!(
                    got,
                    reference(&text, cut_end),
                    "cut_end={cut_end} text={:?}",
                    String::from_utf8_lossy(&text)
                );
            }
        }
    }

    /// Resuming from the state at any offset finds the whole-text spans that
    /// end after it, clipped to start there; chunking and encoding the state
    /// change nothing.
    #[test]
    fn resume_at_any_offset_equals_whole_scan() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        for _ in 0..20_000 {
            let text = random_text(&mut rng, 24);
            let whole_end = JsonScanState::new().spans(&text, false);
            let whole_cut = JsonScanState::new().spans(&text, true);
            for x in 0..=text.len() {
                let mut st = JsonScanState::new();
                let mut fed = 0;
                while fed < x {
                    let take = 1 + rng.below(x - fed);
                    st.feed(&text[fed..fed + take]);
                    fed += take;
                }
                assert_eq!(st.offset(), x as u64);
                let restored = JsonScanState::decode(&st.encode()).expect("decode");
                assert_eq!(restored, st);
                for (cut_end, whole) in [(false, &whole_end), (true, &whole_cut)] {
                    let expect: Vec<(usize, usize)> =
                        whole.iter().filter(|&&(_, e)| e > x).map(|&(s, e)| (s.max(x) - x, e - x)).collect();
                    assert_eq!(
                        restored.spans(&text[x..], cut_end),
                        expect,
                        "x={x} cut_end={cut_end} text={:?}",
                        String::from_utf8_lossy(&text)
                    );
                }
            }
        }
    }

    #[test]
    fn value_beyond_64_kib_is_carried() {
        let mut log = b"{\"token\":[".to_vec();
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"\n{\"x\":\"MARK\"}");
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"]}\nend\n");
        let mark = log.windows(4).position(|w| w == b"MARK").unwrap_or(0);
        let p = mark - 64 * 1024;
        let mut st = JsonScanState::new();
        st.feed(&log[..p]);
        assert!(matches!(st.mode, Mode::Composite { .. }));
        let spans = st.spans(&log[p..], false);
        let close = log.len() - p - b"}\nend\n".len();
        assert_eq!(spans, vec![(0, close)]);
        // A fresh scan at the same offset finds nothing.
        assert!(JsonScanState::new().spans(&log[p..], false).is_empty());
    }

    /// One state per mode (and the Str / Composite variants).
    fn sample_states() -> Vec<JsonScanState> {
        let prefixes: [&[u8]; 11] = [
            b"abc",
            b"x\\",
            b"{\"tok",
            b"{\"token\" ",
            b"{\"token\": ",
            b"{\"password\": \"ab",
            b"{\"password\": \"ab\\\ncd",
            b"{\"token\": [1, \"a",
            b"{\"token\": [\"a\\",
            b"{\"token\": [\"a\nb",
            b"{\"token\": -12",
        ];
        let states: Vec<JsonScanState> = prefixes
            .iter()
            .map(|p| {
                let mut st = JsonScanState::new();
                st.feed(p);
                st
            })
            .collect();
        let tags: std::collections::BTreeSet<u8> = states.iter().map(|st| st.encode()[10]).collect();
        assert_eq!(tags.len(), 8, "every mode is sampled: {states:?}");
        states
    }

    /// Recompute the digest of a hand-made encoding.
    fn signed(mut bytes: [u8; JSON_STATE_BYTES]) -> [u8; JSON_STATE_BYTES] {
        let sum = digest(&bytes[..DIGEST_AT]);
        bytes[DIGEST_AT..].copy_from_slice(&sum);
        bytes
    }

    #[test]
    fn decode_rejects_every_bit_flip() {
        for st in sample_states() {
            let enc = st.encode();
            assert_eq!(JsonScanState::decode(&enc), Some(st));
            assert_eq!(JsonScanState::decode(&signed(enc)), Some(st));
            for len in 0..JSON_STATE_BYTES {
                assert_eq!(JsonScanState::decode(&enc[..len]), None);
            }
            for i in 0..JSON_STATE_BYTES {
                for bit in 0..8 {
                    let mut bad = enc;
                    bad[i] ^= 1 << bit;
                    assert_eq!(JsonScanState::decode(&bad), None, "{st:?} byte {i} bit {bit}");
                }
            }
        }
    }

    /// States the scan cannot reach are rejected even with a valid digest.
    #[test]
    fn decode_rejects_unreachable_states() {
        let composite = sample_states().into_iter().find(|st| st.encode()[10] == 5).expect("composite");
        let enc = composite.encode();
        let mut deep = enc;
        deep[19..27].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(JsonScanState::decode(&signed(deep)), None, "depth beyond bytes read");
        let mut esc_outside = enc;
        esc_outside[27] = 0;
        esc_outside[28] = 1;
        assert_eq!(JsonScanState::decode(&signed(esc_outside)), None, "escape outside a string");

        let after_key = sample_states().into_iter().find(|st| st.encode()[10] == 2).expect("after key");
        let mut nl_without_ws = after_key.encode();
        nl_without_ws[12] = 0;
        nl_without_ws[13] = 1;
        assert_eq!(JsonScanState::decode(&signed(nl_without_ws)), None, "line break without whitespace");

        let mut at_zero = JsonScanState::new().encode();
        at_zero[9] = 1;
        assert_eq!(JsonScanState::decode(&signed(at_zero)), None, "odd backslash run at byte 0");
        let key = sample_states().into_iter().find(|st| st.encode()[10] == 1).expect("key");
        let mut key_at_zero = key.encode();
        key_at_zero[1..9].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(JsonScanState::decode(&signed(key_at_zero)), None, "non-seek state at byte 0");

        // In a string with no line break yet, the placeholder matcher saved at
        // the first line break must still be the initial one.
        let mut st = JsonScanState::new();
        st.feed(b"{\"password\": \"[REDA");
        let enc = st.encode();
        assert_eq!(enc[10], 4, "string mode: {st:?}");
        assert_eq!(enc[20], 0, "no line break yet");
        assert_ne!(enc[29..32], enc[32..35], "placeholder matcher has advanced");
        let mut ph_without_nl = enc;
        ph_without_nl.copy_within(29..32, 32);
        assert_eq!(JsonScanState::decode(&signed(ph_without_nl)), None, "matcher saved at a missing line break");
    }

    #[test]
    fn state_holds_no_text() {
        let mut st = JsonScanState::new();
        st.feed(b"{\"password\": \"hunter2-very-secret");
        let enc = st.encode();
        assert!(!enc.windows(4).any(|w| w == b"hunt" || w == b"secr" || w == b"pass"));
    }
}
