//! Lossless file round trips (P2-02, spec §15.2). Preserve byte order and BOM presence.
use std::borrow::Cow;

use encoding_rs::{Encoding as EncodingRs, GB18030, GBK};
use ych_proto::fs::{Eol, TextEncoding};

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];
const UTF16LE_BOM: &[u8] = &[0xFF, 0xFE];
const UTF16BE_BOM: &[u8] = &[0xFE, 0xFF];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Utf8 { bom: bool },
    Utf16Le { bom: bool },
    Utf16Be { bom: bool },
    Gbk,
    Gb18030,
}

impl Encoding {
    /// Wire name and BOM flag (spec §15.3 `encoding`, `bom`).
    pub fn wire(self) -> (TextEncoding, bool) {
        match self {
            Encoding::Utf8 { bom } => (TextEncoding::Utf8, bom),
            Encoding::Utf16Le { bom } => (TextEncoding::Utf16Le, bom),
            Encoding::Utf16Be { bom } => (TextEncoding::Utf16Be, bom),
            Encoding::Gbk => (TextEncoding::Gbk, false),
            Encoding::Gb18030 => (TextEncoding::Gb18030, false),
        }
    }

    /// `None` for a BOM on an encoding that has none (GBK, GB18030).
    pub fn from_wire(encoding: TextEncoding, bom: bool) -> Option<Self> {
        Some(match encoding {
            TextEncoding::Utf8 => Encoding::Utf8 { bom },
            TextEncoding::Utf16Le => Encoding::Utf16Le { bom },
            TextEncoding::Utf16Be => Encoding::Utf16Be { bom },
            TextEncoding::Gbk if !bom => Encoding::Gbk,
            TextEncoding::Gb18030 if !bom => Encoding::Gb18030,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodingError {
    /// No supported encoding fits (binary data, NUL bytes, unknown legacy code page).
    Unknown,
    /// Decoding and re-encoding does not reproduce the input bytes.
    EncodingMismatch,
    /// The text contains a character the target encoding cannot represent.
    Unrepresentable,
}

/// Detection order of spec §15.2: BOM, then whole-input UTF-8, then GBK,
/// then GB18030, each accepted only if it round-trips. NUL outside UTF-16 is
/// `Unknown`. Empty input is UTF-8 without BOM.
pub fn detect(bytes: &[u8]) -> Result<Encoding, EncodingError> {
    let bom = if bytes.starts_with(UTF8_BOM) {
        Some(Encoding::Utf8 { bom: true })
    } else if bytes.starts_with(UTF16LE_BOM) {
        Some(Encoding::Utf16Le { bom: true })
    } else if bytes.starts_with(UTF16BE_BOM) {
        Some(Encoding::Utf16Be { bom: true })
    } else {
        None
    };
    if let Some(encoding) = bom {
        return if decode_verified(bytes, encoding).is_ok() {
            Ok(encoding)
        } else {
            Err(EncodingError::EncodingMismatch)
        };
    }
    if bytes.contains(&0) {
        return Err(EncodingError::Unknown);
    }
    if std::str::from_utf8(bytes).is_ok() {
        return Ok(Encoding::Utf8 { bom: false });
    }
    for encoding in [Encoding::Gbk, Encoding::Gb18030] {
        if decode_verified(bytes, encoding).is_ok() {
            return Ok(encoding);
        }
    }
    Err(EncodingError::Unknown)
}

/// Decode without the BOM. Reject any decode whose re-encoding differs from
/// the original bytes.
pub fn decode_verified(bytes: &[u8], encoding: Encoding) -> Result<String, EncodingError> {
    let text = decode_raw(bytes, encoding)?;
    match encode_raw(&text, encoding) {
        Some(reencoded) if reencoded == bytes => Ok(text),
        _ => Err(EncodingError::EncodingMismatch),
    }
}

/// Encode, adding the BOM if the encoding has one. Reject lossy substitutions.
pub fn encode_verified(text: &str, encoding: Encoding) -> Result<Vec<u8>, EncodingError> {
    encode_raw(text, encoding).ok_or(EncodingError::Unrepresentable)
}

/// Classify line breaks of decoded text (spec §15.3 `eol`).
pub fn detect_eol(text: &str) -> Eol {
    let mut seen: Option<Eol> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let kind = match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                    Eol::Crlf
                } else {
                    Eol::Cr
                }
            }
            '\n' => Eol::Lf,
            _ => continue,
        };
        match seen {
            None => seen = Some(kind),
            Some(prev) if prev != kind => return Eol::Mixed,
            Some(_) => {}
        }
    }
    seen.unwrap_or(Eol::None)
}

/// Text as returned by `fs.read`: uniform `crlf` or `cr` becomes LF; anything
/// else is returned verbatim.
pub fn to_lf(text: &str, eol: Eol) -> Cow<'_, str> {
    match eol {
        Eol::Crlf if text.contains("\r\n") => Cow::Owned(text.replace("\r\n", "\n")),
        Eol::Cr if text.contains('\r') => Cow::Owned(text.replace('\r', "\n")),
        _ => Cow::Borrowed(text),
    }
}

/// Inverse for writes: for `crlf`/`cr`, first turn CRLF and CR into LF, then
/// every LF into the file's break. Otherwise verbatim.
pub fn from_lf(text: &str, eol: Eol) -> Cow<'_, str> {
    match eol {
        Eol::Crlf | Eol::Cr => {
            let lf = text.replace("\r\n", "\n").replace('\r', "\n");
            Cow::Owned(match eol {
                Eol::Crlf => lf.replace('\n', "\r\n"),
                _ => lf.replace('\n', "\r"),
            })
        }
        _ => Cow::Borrowed(text),
    }
}

fn strip_bom<'a>(bytes: &'a [u8], bom: bool, prefix: &[u8]) -> Result<&'a [u8], EncodingError> {
    if !bom {
        return Ok(bytes);
    }
    bytes.strip_prefix(prefix).ok_or(EncodingError::EncodingMismatch)
}

fn decode_raw(bytes: &[u8], encoding: Encoding) -> Result<String, EncodingError> {
    match encoding {
        Encoding::Utf8 { bom } => {
            let rest = strip_bom(bytes, bom, UTF8_BOM)?;
            std::str::from_utf8(rest).map(str::to_owned).map_err(|_| EncodingError::EncodingMismatch)
        }
        Encoding::Utf16Le { bom } => decode_utf16(strip_bom(bytes, bom, UTF16LE_BOM)?, u16::from_le_bytes),
        Encoding::Utf16Be { bom } => decode_utf16(strip_bom(bytes, bom, UTF16BE_BOM)?, u16::from_be_bytes),
        Encoding::Gbk => decode_legacy(bytes, GBK),
        Encoding::Gb18030 => decode_legacy(bytes, GB18030),
    }
}

fn decode_utf16(bytes: &[u8], to_unit: fn([u8; 2]) -> u16) -> Result<String, EncodingError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(EncodingError::EncodingMismatch);
    }
    let units = bytes.as_chunks::<2>().0.iter().map(|chunk| to_unit(*chunk));
    let mut out = String::with_capacity(bytes.len() / 2);
    for ch in char::decode_utf16(units) {
        out.push(ch.map_err(|_| EncodingError::EncodingMismatch)?);
    }
    Ok(out)
}

fn decode_legacy(bytes: &[u8], encoding: &'static EncodingRs) -> Result<String, EncodingError> {
    let (decoded, had_errors) = encoding.decode_without_bom_handling(bytes);
    if had_errors { Err(EncodingError::EncodingMismatch) } else { Ok(decoded.into_owned()) }
}

fn encode_raw(text: &str, encoding: Encoding) -> Option<Vec<u8>> {
    Some(match encoding {
        Encoding::Utf8 { bom } => {
            let mut out = Vec::with_capacity(text.len() + usize::from(bom) * UTF8_BOM.len());
            if bom {
                out.extend_from_slice(UTF8_BOM);
            }
            out.extend_from_slice(text.as_bytes());
            out
        }
        Encoding::Utf16Le { bom } => encode_utf16(text, bom, UTF16LE_BOM, u16::to_le_bytes),
        Encoding::Utf16Be { bom } => encode_utf16(text, bom, UTF16BE_BOM, u16::to_be_bytes),
        Encoding::Gbk => encode_legacy(text, GBK)?,
        Encoding::Gb18030 => encode_legacy(text, GB18030)?,
    })
}

fn encode_utf16(text: &str, bom: bool, prefix: &[u8], to_bytes: fn(u16) -> [u8; 2]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2 + usize::from(bom) * prefix.len());
    if bom {
        out.extend_from_slice(prefix);
    }
    for unit in text.encode_utf16() {
        out.extend_from_slice(&to_bytes(unit));
    }
    out
}

fn encode_legacy(text: &str, encoding: &'static EncodingRs) -> Option<Vec<u8>> {
    let (encoded, _, had_unmappable) = encoding.encode(text);
    if had_unmappable { None } else { Some(encoded.into_owned()) }
}
