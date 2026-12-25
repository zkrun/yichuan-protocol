//! spec/vectors/encoding (spec §15.2–§15.3). Filled in by P2-02.
//!
//! Vector modes:
//! - `detect`: `input.hex` → `detect` + `decode_verified` give `expected.{encoding,bom,text}`,
//!   `detect_eol(text)` gives `eol`, `to_lf(text, eol)` gives `lf_text` (default: `text`);
//!   or `expected.error` (`unknown` | `encoding_mismatch`).
//! - `encode`: `encode_verified(input.text, input.{encoding,bom})` gives `expected.hex`
//!   or `expected.error` (`unrepresentable`).
//! - `from_lf`: `from_lf(input.text, input.eol)` gives `expected.text`.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use ych_proto::fs::{Eol, TextEncoding};
use ych_text::encoding::{
    Encoding, EncodingError, decode_verified, detect, detect_eol, encode_verified, from_lf, to_lf,
};

fn vectors() -> Vec<(String, Value)> {
    let dir: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/encoding");
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("spec/vectors/encoding exists")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned();
            let v: Value = serde_json::from_str(&fs::read_to_string(&p).expect("readable")).expect("json");
            (name, v)
        })
        .collect()
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd hex length: {hex}");
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex digit")).collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").expect("write");
    }
    s
}

fn parse_encoding(name: &str) -> TextEncoding {
    serde_json::from_value(Value::String(name.to_owned())).unwrap_or_else(|_| panic!("unknown encoding: {name}"))
}

fn parse_eol(name: &str) -> Eol {
    serde_json::from_value(Value::String(name.to_owned())).unwrap_or_else(|_| panic!("unknown eol: {name}"))
}

fn parse_error(name: &str) -> EncodingError {
    match name {
        "unknown" => EncodingError::Unknown,
        "encoding_mismatch" => EncodingError::EncodingMismatch,
        "unrepresentable" => EncodingError::Unrepresentable,
        other => panic!("unknown expected error: {other}"),
    }
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("missing string {key}"))
}

#[test]
fn encoding_vectors() {
    let vectors = vectors();
    let mut count = 0;
    for (name, v) in &vectors {
        let input = &v["input"];
        let expected = &v["expected"];
        match s(v, "mode") {
            "detect" => {
                let bytes = decode_hex(s(input, "hex"));
                let result = detect(&bytes).and_then(|enc| {
                    let text = decode_verified(&bytes, enc)?;
                    Ok((enc, text))
                });
                if let Some(err) = expected["error"].as_str() {
                    let got = result.expect_err("detect and decode must fail");
                    assert_eq!(got, parse_error(err), "{name}");
                    count += 1;
                    continue;
                }
                let (enc, text) = result.unwrap_or_else(|e| panic!("{name}: detect/decode failed: {e:?}"));
                let (wire, bom) = enc.wire();
                assert_eq!(serde_json::to_value(wire).expect("wire"), expected["encoding"], "{name}: encoding");
                assert_eq!(bom, expected["bom"].as_bool().expect("bom"), "{name}: bom");
                assert_eq!(text, s(expected, "text"), "{name}: text");

                // spec §15.2: eol is lf/crlf/cr when every break has that
                // form, none without breaks, else mixed.
                let eol = detect_eol(&text);
                assert_eq!(serde_json::to_value(eol).expect("eol"), expected["eol"], "{name}: eol");

                // spec §15.2: for crlf/cr, text on the wire uses LF; other
                // files are passed verbatim.
                let lf = to_lf(&text, eol);
                let lf_expected = expected["lf_text"].as_str().unwrap_or(expected["text"].as_str().expect("text"));
                assert_eq!(lf.as_ref(), lf_expected, "{name}: lf_text");

                // spec §15.2: writes turn CRLF and CR into LF, then LF into
                // the file's break.
                assert_eq!(from_lf(&lf, eol).as_ref(), text, "{name}: from_lf(to_lf(text))");
            }
            "encode" => {
                let text = s(input, "text");
                let wire = parse_encoding(s(input, "encoding"));
                let bom = input["bom"].as_bool().unwrap_or(false);
                let enc = Encoding::from_wire(wire, bom).unwrap_or_else(|| panic!("{name}: invalid encoding/bom pair"));
                if let Some(err) = expected["error"].as_str() {
                    // spec §15.2: never substitute an unrepresentable character.
                    let got = encode_verified(text, enc).expect_err("encode must fail");
                    assert_eq!(got, parse_error(err), "{name}");
                    count += 1;
                    continue;
                }
                let bytes = encode_verified(text, enc).unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(encode_hex(&bytes), s(expected, "hex"), "{name}: hex");
            }
            "from_lf" => {
                let text = s(input, "text");
                let eol = parse_eol(s(input, "eol"));
                assert_eq!(from_lf(text, eol).as_ref(), s(expected, "text"), "{name}: from_lf");
            }
            other => panic!("{name}: unknown mode {other}"),
        }
        count += 1;
    }
    // 12 vectors from W0-02 plus at least 10 added by P2-02.
    assert!(count >= 22, "expected at least 22 encoding vectors, got {count}");
}

#[test]
fn wire_round_trip_and_gbk_bom_rejected() {
    let all = [
        (Encoding::Utf8 { bom: false }, TextEncoding::Utf8, false),
        (Encoding::Utf8 { bom: true }, TextEncoding::Utf8, true),
        (Encoding::Utf16Le { bom: false }, TextEncoding::Utf16Le, false),
        (Encoding::Utf16Le { bom: true }, TextEncoding::Utf16Le, true),
        (Encoding::Utf16Be { bom: false }, TextEncoding::Utf16Be, false),
        (Encoding::Utf16Be { bom: true }, TextEncoding::Utf16Be, true),
        (Encoding::Gbk, TextEncoding::Gbk, false),
        (Encoding::Gb18030, TextEncoding::Gb18030, false),
    ];
    for (enc, wire, bom) in all {
        assert_eq!(enc.wire(), (wire, bom));
        assert_eq!(Encoding::from_wire(wire, bom), Some(enc));
    }
    assert_eq!(Encoding::from_wire(TextEncoding::Gbk, true), None);
    assert_eq!(Encoding::from_wire(TextEncoding::Gb18030, true), None);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        (self.next() >> 32) as u8
    }
}

const ENCODINGS: [Encoding; 8] = [
    Encoding::Utf8 { bom: false },
    Encoding::Utf8 { bom: true },
    Encoding::Utf16Le { bom: false },
    Encoding::Utf16Le { bom: true },
    Encoding::Utf16Be { bom: false },
    Encoding::Utf16Be { bom: true },
    Encoding::Gbk,
    Encoding::Gb18030,
];

/// For generated inputs (each encoding, random text, random bytes): whenever
/// `decode_verified(x, e)` succeeds, `encode_verified(decoded, e) == x`.
#[test]
fn encoding_round_trip_property() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let pool: Vec<char> = "aZ09 \t\n\r中文字测试€é世界😀𠀀\u{FEFF}．，。！？🌍".chars().collect();

    for enc in ENCODINGS {
        // Random raw bytes: both arbitrary bytes and GBK-shaped / UTF-16-shaped
        // streams so that successful decodes are exercised often.
        for i in 0..400 {
            let len = rng.below(48);
            let bytes: Vec<u8> = match i % 3 {
                0 => (0..len).map(|_| rng.byte()).collect(),
                1 => (0..len)
                    .map(|_| match rng.below(3) {
                        0 => 0x20,
                        1 => 0x0A,
                        _ => rng.byte(),
                    })
                    .collect(),
                _ => {
                    // Mostly valid UTF-16 units, ASCII and CJK.
                    let mut out = Vec::with_capacity(len * 2);
                    for _ in 0..len {
                        let unit: u16 = match rng.below(4) {
                            0 => 0x20,
                            1 => 0x0A,
                            2 => 0x4E00 + rng.below(64) as u16,
                            _ => rng.next() as u16,
                        };
                        if i % 2 == 0 {
                            out.extend_from_slice(&unit.to_le_bytes());
                        } else {
                            out.extend_from_slice(&unit.to_be_bytes());
                        }
                    }
                    out
                }
            };
            if let Ok(text) = decode_verified(&bytes, enc) {
                assert_eq!(
                    encode_verified(&text, enc),
                    Ok(bytes.clone()),
                    "decoded bytes must re-encode identically: {enc:?} {bytes:02x?}"
                );
            }
        }

        // Random text per encoding: whenever it can be represented, encoding
        // and verified decoding preserve both text and bytes.
        for _ in 0..400 {
            let len = rng.below(24);
            let text: String = (0..len).map(|_| pool[rng.below(pool.len())]).collect();
            if let Ok(bytes) = encode_verified(&text, enc) {
                assert_eq!(decode_verified(&bytes, enc), Ok(text.clone()), "decode text: {enc:?}");
                let decoded = decode_verified(&bytes, enc).expect("just verified");
                assert_eq!(encode_verified(&decoded, enc), Ok(bytes), "re-encode: {enc:?}");
            }
        }
    }

    // Spec §15.2 / ADR-0013: WHATWG GBK quirk 0x80 ↔ €, and GBK cannot
    // represent characters outside its repertoire.
    assert_eq!(decode_verified(&[0x80, 0x0A], Encoding::Gbk), Ok("€\n".to_owned()));
    assert_eq!(encode_verified("€\n", Encoding::Gbk), Ok(vec![0x80, 0x0A]));
    assert_eq!(encode_verified("😀", Encoding::Gbk), Err(EncodingError::Unrepresentable));
}
