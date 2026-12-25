//! Per-scope HMAC-SHA256 placeholder ID resolution and caching (spec §14.3).

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, OnceLock, RwLock};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use super::MIN_PREFIX_CHARS;

type HmacSha256 = Hmac<Sha256>;

/// Derive the redaction host key from the host private key PEM bytes (spec §14.3).
/// The TLS key is never used directly as an HMAC key.
pub fn derive_host_key(host_private_key_pem: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(host_private_key_pem).expect("HMAC accepts keys of any length");
    mac.update(b"ych/redact/v1");
    let digest = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

/// Bounded cache size for per-scope resolved registered-candidate tables.
/// Eviction is safe because every table is a pure deterministic function of
/// `(needles, host_key, scope)`.
const MAX_CACHED_SCOPES: usize = 128;

/// Pre-resolved ID table for all registered candidates of a single scope.
///
/// Candidates include every registered needle (original value and its JSON
/// escapes) plus every UTF-8 character-boundary prefix of at least 16 Unicode
/// characters. Fixed IDs in this table never change once resolved.
#[derive(Default)]
pub(super) struct ScopeTable {
    by_value: HashMap<Vec<u8>, String>,
    used_ids: HashSet<String>,
}

impl ScopeTable {
    pub(super) fn build(needles: &[String], host_key: &[u8], scope: &str) -> Self {
        if needles.is_empty() {
            return Self::default();
        }
        let mut candidates: BTreeSet<&[u8]> = BTreeSet::new();
        for needle in needles {
            candidates.insert(needle.as_bytes());
            for (char_idx, (byte_idx, ch)) in needle.char_indices().enumerate() {
                if char_idx + 1 >= MIN_PREFIX_CHARS {
                    let end = byte_idx + ch.len_utf8();
                    candidates.insert(&needle.as_bytes()[..end]);
                }
            }
        }
        let hexes: Vec<(&[u8], String)> =
            candidates.into_iter().map(|cand| (cand, hmac_hex(host_key, scope, cand))).collect();
        let resolved = resolve_other_hexes(hexes, &HashSet::new());

        let mut by_value = HashMap::with_capacity(resolved.len());
        let mut used_ids = HashSet::with_capacity(resolved.len());
        for (val, id) in resolved {
            used_ids.insert(id.clone());
            by_value.insert(val.to_vec(), id);
        }
        Self { by_value, used_ids }
    }

    pub(super) fn lookup(&self, value: &[u8]) -> Option<&str> {
        self.by_value.get(value).map(String::as_str)
    }

    /// Resolve a single value not in the registered candidate table (such as a
    /// mid-codepoint raw byte prefix at EOF): start at 4 hex digits and extend
    /// by 4 whenever it matches any fixed ID in this scope table.
    pub(super) fn resolve_late_id(&self, hex: &str) -> String {
        let mut len = 4usize.min(hex.len());
        while self.used_ids.contains(&hex[..len]) && len < hex.len() {
            len = (len + 4).min(hex.len());
        }
        hex[..len].to_owned()
    }

    /// Resolve all distinct values for a single call: registered candidates
    /// keep their pre-resolved fixed IDs; other values extend against both the
    /// fixed IDs and each other.
    pub(super) fn resolve_batch<'a>(
        &self,
        host_key: &[u8],
        scope: &str,
        distinct: &[&'a [u8]],
    ) -> HashMap<&'a [u8], String> {
        let mut out: HashMap<&'a [u8], String> = HashMap::with_capacity(distinct.len());
        let mut others: Vec<(&'a [u8], String)> = Vec::new();
        for &val in distinct {
            if let Some(id) = self.by_value.get(val) {
                out.insert(val, id.clone());
            } else {
                others.push((val, hmac_hex(host_key, scope, val)));
            }
        }
        if !others.is_empty() {
            for (val, id) in resolve_other_hexes(others, &self.used_ids) {
                out.insert(val, id);
            }
        }
        out
    }
}

#[derive(Default)]
struct ScopeCacheInner {
    map: HashMap<String, Arc<ScopeTable>>,
    order: VecDeque<String>,
}

#[derive(Default)]
pub(super) struct ScopeCache {
    inner: RwLock<ScopeCacheInner>,
}

fn empty_scope_table() -> &'static Arc<ScopeTable> {
    static EMPTY: OnceLock<Arc<ScopeTable>> = OnceLock::new();
    EMPTY.get_or_init(|| Arc::new(ScopeTable::default()))
}

impl ScopeCache {
    pub(super) fn get_or_build(&self, needles: &[String], host_key: &[u8], scope: &str) -> Arc<ScopeTable> {
        if needles.is_empty() {
            return Arc::clone(empty_scope_table());
        }
        {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if let Some(table) = guard.map.get(scope) {
                return Arc::clone(table);
            }
        }

        let built = Arc::new(ScopeTable::build(needles, host_key, scope));
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.map.get(scope) {
            return Arc::clone(existing);
        }
        if guard.map.len() >= MAX_CACHED_SCOPES
            && let Some(oldest) = guard.order.pop_front()
        {
            guard.map.remove(&oldest);
        }
        guard.order.push_back(scope.to_owned());
        guard.map.insert(scope.to_owned(), Arc::clone(&built));
        built
    }
}

pub(super) fn hmac_hex(host_key: &[u8], scope: &str, value: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(host_key).expect("HMAC accepts keys of any length");
    mac.update(scope.as_bytes());
    mac.update(&[0x00]);
    mac.update(value);
    let digest = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0x0f) as usize] as char);
    }
    hex
}

fn resolve_other_hexes<'a>(hexes: Vec<(&'a [u8], String)>, reserved: &HashSet<String>) -> HashMap<&'a [u8], String> {
    let mut lens = vec![4usize; hexes.len()];

    loop {
        let mut counts: HashMap<&str, usize> = HashMap::with_capacity(hexes.len());
        for (idx, (_, hex)) in hexes.iter().enumerate() {
            *counts.entry(&hex[..lens[idx]]).or_insert(0) += 1;
        }
        let mut extended = false;
        for (idx, (_, hex)) in hexes.iter().enumerate() {
            let id = &hex[..lens[idx]];
            let collides_peer = counts.get(id).copied().unwrap_or(0) > 1;
            let collides_reserved = reserved.contains(id);
            if (collides_peer || collides_reserved) && lens[idx] < hex.len() {
                lens[idx] = (lens[idx] + 4).min(hex.len());
                extended = true;
            }
        }
        if !extended {
            break;
        }
    }

    hexes.into_iter().zip(lens).map(|((val, hex), len)| (val, hex[..len].to_owned())).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{ScopeTable, resolve_other_hexes};

    #[test]
    fn host_key_derivation_matches_spec_vector() {
        let key = super::derive_host_key(b"pem-bytes-for-redact-test");
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "d745485c51d3358482a282cb799f499a758e1536e197898672ac4e6b95f164b4");
    }

    #[test]
    fn collision_extension_steps_four_eight_twelve() {
        let hexes = vec![
            (b"v1".as_slice(), format!("aaaa1111bbbb{}", "0".repeat(52))),
            (b"v2".as_slice(), format!("aaaa1111cccc{}", "0".repeat(52))),
            (b"v3".as_slice(), format!("aaaa2222dddd{}", "0".repeat(52))),
            (b"v4".as_slice(), format!("eeee3333ffff{}", "0".repeat(52))),
        ];
        let ids = resolve_other_hexes(hexes, &HashSet::new());
        assert_eq!(ids[b"v1".as_slice()], "aaaa1111bbbb");
        assert_eq!(ids[b"v2".as_slice()], "aaaa1111cccc");
        assert_eq!(ids[b"v3".as_slice()], "aaaa2222");
        assert_eq!(ids[b"v4".as_slice()], "eeee");
    }

    #[test]
    fn late_and_pattern_ids_extend_only_on_exact_match_with_fixed_ids() {
        let mut reserved = HashSet::new();
        reserved.insert("abcd".to_owned());
        reserved.insert("ef012345".to_owned());

        let table = ScopeTable { by_value: Default::default(), used_ids: reserved.clone() };
        // Exact 4-hex match against fixed "abcd" extends to 8 hex; fixed "abcd" stays untouched.
        assert_eq!(table.resolve_late_id(&format!("abcd1234{}", "0".repeat(56))), "abcd1234");
        // Prefix of an 8-hex fixed ID is a distinct whole string, so 4-hex "ef01" does not collide.
        assert_eq!(table.resolve_late_id(&format!("ef019999{}", "0".repeat(56))), "ef01");

        // Pattern values extend against both fixed IDs and each other.
        let hexes = vec![
            (b"p1".as_slice(), format!("abcd1111aaaa{}", "0".repeat(52))),
            (b"p2".as_slice(), format!("abcd1111bbbb{}", "0".repeat(52))),
            (b"p3".as_slice(), format!("ef012345cccc{}", "0".repeat(52))),
            (b"p4".as_slice(), format!("ef019999dddd{}", "0".repeat(52))),
        ];
        let ids = resolve_other_hexes(hexes, &reserved);
        assert_eq!(ids[b"p1".as_slice()], "abcd1111aaaa");
        assert_eq!(ids[b"p2".as_slice()], "abcd1111bbbb");
        // p3 and p4 collide with each other at 4-hex "ef01", extend to 8-hex;
        // p3 then matches fixed "ef012345" and extends alone to 12-hex.
        assert_eq!(ids[b"p3".as_slice()], "ef012345cccc");
        assert_eq!(ids[b"p4".as_slice()], "ef019999");
    }
}
