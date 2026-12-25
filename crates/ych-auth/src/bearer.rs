//! Bearer tokens (P2-01, spec §6.6). Only hashes are stored; compare in
//! constant time. Never log or Debug-print a token.
use anyhow::{Result, anyhow, bail};
use sha2::{Digest, Sha256};

use crate::Role;

/// Lowercase RFC 4648 base32 alphabet (no padding).
const BASE32_LOWER: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// One line of the `tokens` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenEntry {
    /// Lowercase hex SHA-256 of the token.
    pub sha256: String,
    pub name: String,
    pub role: Role,
    /// Unix seconds; expired entries never authenticate.
    pub expires: Option<u64>,
}

fn encode_base32_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_LOWER[((acc >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_LOWER[((acc << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// `ych_` + 52 lowercase base32 characters from 32 random bytes.
pub fn generate() -> Result<String> {
    let mut raw = [0u8; 32];
    crate::provider().secure_random.fill(&mut raw).map_err(|_| anyhow!("secure random generation failed"))?;
    let mut token = String::with_capacity(4 + 52);
    token.push_str("ych_");
    token.push_str(&encode_base32_lower(&raw));
    Ok(token)
}

/// Lowercase hex SHA-256 of a token, as stored in the file.
pub fn hash(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn parse_tokens(text: &str) -> Result<Vec<TokenEntry>> {
    let mut out = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let hash_field = parts.next().unwrap_or_default();
        let Some(hex) = hash_field.strip_prefix("sha256:") else {
            bail!("tokens line {}: expected sha256:<64 hex> hash", n + 1);
        };
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("tokens line {}: expected sha256:<64 hex> hash", n + 1);
        }
        let mut name: Option<String> = None;
        let mut role: Option<Role> = None;
        let mut expires: Option<u64> = None;
        for kv in parts {
            match kv.split_once('=') {
                Some(("name", v)) if !v.is_empty() => {
                    if name.is_some() {
                        bail!("tokens line {}: duplicate name", n + 1);
                    }
                    name = Some(v.to_owned());
                }
                Some(("role", "admin")) => {
                    if role.is_some() {
                        bail!("tokens line {}: duplicate role", n + 1);
                    }
                    role = Some(Role::Admin);
                }
                Some(("role", "ro")) => {
                    if role.is_some() {
                        bail!("tokens line {}: duplicate role", n + 1);
                    }
                    role = Some(Role::Ro);
                }
                Some(("expires", v)) => {
                    if expires.is_some() {
                        bail!("tokens line {}: duplicate expires", n + 1);
                    }
                    let ts: u64 = v.parse().map_err(|_| anyhow!("tokens line {}: invalid expires {v:?}", n + 1))?;
                    expires = Some(ts);
                }
                _ => bail!("tokens line {}: unknown or invalid option {kv:?}", n + 1),
            }
        }
        let Some(name) = name else {
            bail!("tokens line {}: missing name=<name>", n + 1);
        };
        out.push(TokenEntry { sha256: hex.to_ascii_lowercase(), name, role: role.unwrap_or(Role::Admin), expires });
    }
    Ok(out)
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Constant-time comparison of two 32-byte digests.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// The entry matching `presented` (the header value without `Bearer `),
/// checked against every entry in constant time; `now` in Unix seconds.
pub fn verify<'a>(entries: &'a [TokenEntry], presented: &str, now: u64) -> Option<&'a TokenEntry> {
    let got: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
    let nonempty = !presented.is_empty();
    let mut matched_entry: Option<&'a TokenEntry> = None;
    for entry in entries {
        let (expected, valid_hex) = match decode_hex_32(&entry.sha256) {
            Some(bytes) => (bytes, true),
            None => ([0u8; 32], false),
        };
        let eq = ct_eq_32(&got, &expected);
        let active = entry.expires.is_none_or(|exp| now < exp);
        if nonempty && valid_hex && eq && active && matched_entry.is_none() {
            matched_entry = Some(entry);
        }
    }
    matched_entry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_rfc4648_vectors() {
        assert_eq!(encode_base32_lower(b""), "");
        assert_eq!(encode_base32_lower(b"f"), "my");
        assert_eq!(encode_base32_lower(b"fo"), "mzxq");
        assert_eq!(encode_base32_lower(b"foo"), "mzxw6");
        assert_eq!(encode_base32_lower(b"foob"), "mzxw6yq");
        assert_eq!(encode_base32_lower(b"fooba"), "mzxw6ytb");
        assert_eq!(encode_base32_lower(b"foobar"), "mzxw6ytboi");
    }

    #[test]
    fn generate_format_and_uniqueness() -> Result<()> {
        let a = generate()?;
        let b = generate()?;
        assert_ne!(a, b);
        for tok in [&a, &b] {
            let body = tok.strip_prefix("ych_").ok_or_else(|| anyhow!("missing ych_ prefix"))?;
            assert_eq!(body.len(), 52);
            assert!(body.bytes().all(|c| BASE32_LOWER.contains(&c)));
        }
        Ok(())
    }

    #[test]
    fn parse_and_verify_tokens() -> Result<()> {
        let t1 = generate()?;
        let t2 = generate()?;
        let t3 = generate()?;
        let h1 = hash(&t1);
        let h2 = hash(&t2);
        let h3 = hash(&t3);
        let file = format!(
            "# comment\n\n\
             sha256:{h1} name=mini\n\
             sha256:{h2} name=viewer role=ro expires=2000\n\
             sha256:{h3} name=old role=admin expires=1000\n"
        );
        let entries = parse_tokens(&file)?;
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].role, Role::Admin);
        assert_eq!(entries[0].expires, None);
        assert_eq!(entries[1].role, Role::Ro);
        assert_eq!(entries[1].expires, Some(2000));

        assert_eq!(verify(&entries, &t1, 1500).map(|e| e.name.as_str()), Some("mini"));
        assert_eq!(verify(&entries, &t2, 1500).map(|e| e.name.as_str()), Some("viewer"));
        // Exact boundary expires == now is expired.
        assert!(verify(&entries, &t2, 2000).is_none());
        assert!(verify(&entries, &t3, 1500).is_none());
        assert!(verify(&entries, "ych_wrong", 1500).is_none());
        assert!(verify(&entries, "", 1500).is_none());
        Ok(())
    }

    #[test]
    fn parse_tokens_rejects_malformed_and_plaintext() -> Result<()> {
        let tok = generate()?;
        let h = hash(&tok);
        for bad in [
            format!("{tok} name=plain"),
            "sha256:abcd name=short".to_owned(),
            format!("sha256:{h}"),
            format!("sha256:{h} name="),
            format!("sha256:{h} name=a role=super"),
            format!("sha256:{h} name=a expires=never"),
            format!("sha256:{h} name=a extra=1"),
            format!("sha256:{h} name=a name=b"),
        ] {
            assert!(parse_tokens(&bad).is_err(), "expected error for {bad:?}");
        }
        Ok(())
    }
}
