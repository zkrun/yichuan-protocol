//! Spec §14 vector tests, chunk-invariance property tests, and adversarial
//! redaction checks for `ych_text::redact`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ych_text::redact::{Policy, Redactor};

#[derive(Debug)]
struct Vector {
    host_key: String,
    scope: String,
    secrets: Vec<String>,
    policy: Policy,
    chunks: Vec<String>,
    expected_text: String,
    expected_placeholders: BTreeMap<String, String>,
}

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/redact")
}

fn load_vectors() -> Vec<(String, Vector)> {
    let dir = vectors_dir();
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("spec/vectors/redact directory must exist")
        .map(|entry| entry.expect("dir entry readable").path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort();
    assert!(!entries.is_empty(), "expected redaction vectors in {dir:?}");

    entries
        .into_iter()
        .map(|path| {
            let name = path.file_name().and_then(|s| s.to_str()).expect("utf-8 filename").to_owned();
            let raw = fs::read_to_string(&path).expect("vector file readable");
            let vector = parse_vector(&raw, &name);
            (name, vector)
        })
        .collect()
}

fn scrub_chunks(redactor: &Redactor, scope: &str, chunks: &[&[u8]], policy: Policy) -> Vec<u8> {
    let mut out = Vec::new();
    redactor.scrub_stream(scope, chunks.iter().copied(), policy, |slice| {
        out.extend_from_slice(slice);
    });
    out
}

fn restore_placeholders(scrubbed: &str, map: &BTreeMap<String, String>) -> String {
    let mut out = scrubbed.to_owned();
    for (id, value) in map {
        let token = format!("[REDACTED:{id}]");
        out = out.replace(&token, value);
    }
    out
}

#[test]
fn spec_redact_vectors() {
    let vectors = load_vectors();
    for (name, vec) in &vectors {
        let redactor = Redactor::new(&vec.secrets, vec.host_key.as_bytes());
        let chunk_slices: Vec<&[u8]> = vec.chunks.iter().map(String::as_bytes).collect();
        let streamed = scrub_chunks(&redactor, &vec.scope, &chunk_slices, vec.policy);
        let streamed_str = String::from_utf8(streamed).expect("vector stream output must be valid UTF-8");
        assert_eq!(streamed_str, vec.expected_text, "vector {name}: scrub_stream mismatch");

        let full_input: String = vec.chunks.concat();
        let whole = redactor.scrub_text(&vec.scope, &full_input, vec.policy);
        assert_eq!(whole, vec.expected_text, "vector {name}: scrub_text mismatch");

        let placeholders = redactor.placeholders(&vec.scope, &full_input);
        assert_eq!(placeholders, vec.expected_placeholders, "vector {name}: placeholders mismatch");

        // ADR-0006 round-trip invariant under Full policy.
        let full_scrubbed = redactor.scrub_text(&vec.scope, &full_input, Policy::Full);
        assert_eq!(
            restore_placeholders(&full_scrubbed, &placeholders),
            full_input,
            "vector {name}: placeholder round-trip failed"
        );
    }
}

#[test]
fn vector_chunk_invariance_exhaustive() {
    let vectors = load_vectors();
    for (name, vec) in &vectors {
        let redactor = Redactor::new(&vec.secrets, vec.host_key.as_bytes());
        let full = vec.chunks.concat();
        let bytes = full.as_bytes();
        let expected = redactor.scrub_text(&vec.scope, &full, vec.policy).into_bytes();

        // 1-byte chunks
        let single_bytes: Vec<&[u8]> = bytes.chunks(1).collect();
        assert_eq!(
            scrub_chunks(&redactor, &vec.scope, &single_bytes, vec.policy),
            expected,
            "vector {name}: 1-byte chunk invariance failed"
        );

        // Every possible 2-way split (including empty chunks)
        for split in 0..=bytes.len() {
            let parts = [&bytes[..split], &bytes[split..]];
            assert_eq!(
                scrub_chunks(&redactor, &vec.scope, &parts, vec.policy),
                expected,
                "vector {name}: 2-way split at {split} failed"
            );
        }

        // Fixed chunk sizes (2, 3, 5, 7, 13, 17, 31) with empty chunks interspersed
        for size in [2usize, 3, 5, 7, 13, 17, 31] {
            let mut parts: Vec<&[u8]> = Vec::new();
            parts.push(b"");
            for chunk in bytes.chunks(size) {
                parts.push(chunk);
                parts.push(b"");
            }
            assert_eq!(
                scrub_chunks(&redactor, &vec.scope, &parts, vec.policy),
                expected,
                "vector {name}: chunk size {size} invariance failed"
            );
        }
    }
}

#[test]
fn debug_never_leaks_secret_or_host_key() {
    let secret = "super-sensitive-secret-value-987654";
    let key = "ultra-private-host-hmac-key-123456";
    let redactor = Redactor::new(&[secret.to_owned()], key.as_bytes());
    let dbg = format!("{redactor:?}");
    assert!(!dbg.contains(secret), "Debug output leaked secret: {dbg}");
    assert!(!dbg.contains(key), "Debug output leaked host_key: {dbg}");
}

#[test]
fn empty_registered_secrets_are_ignored() {
    let redactor = Redactor::new(&[String::new(), "".to_owned()], b"test-key");
    let text = "hello world\n";
    assert_eq!(redactor.scrub_text("j7", text, Policy::RegisteredOnly), text);
    assert_eq!(redactor.scrub_text("j7", text, Policy::Full), text);
    assert!(redactor.placeholders("j7", text).is_empty());
}

#[test]
fn registered_stream_emits_incrementally_before_eof() {
    let secret = "0123456789abcdef_secret";
    let redactor = Redactor::new(&[secret.to_owned()], b"test-key");
    let mut emitted_during_first_chunk = 0usize;
    let step = std::cell::Cell::new(0usize);

    let chunks =
        ["safe prefix line that is much longer than the secret needle\n", "middle chunk with ", secret, " inside\n"];
    let mut out = Vec::new();
    redactor.scrub_stream(
        "j7",
        chunks.iter().map(|c| {
            step.set(step.get() + 1);
            c.as_bytes()
        }),
        Policy::RegisteredOnly,
        |slice| {
            if step.get() == 1 {
                emitted_during_first_chunk += slice.len();
            }
            out.extend_from_slice(slice);
        },
    );

    assert!(emitted_during_first_chunk > 0, "Policy::RegisteredOnly must emit safe bytes incrementally before EOF");
    let out_str = String::from_utf8(out).expect("valid utf-8");
    assert!(!out_str.contains(secret));
    assert!(out_str.contains("[REDACTED:"));
}

#[test]
fn non_utf8_stream_preserves_binary_and_masks_secret_across_chunks() {
    let secret = "my-binary-stream-secret-42";
    let redactor = Redactor::new(&[secret.to_owned()], b"test-key");
    let mut full = Vec::new();
    full.extend_from_slice(b"\xff\xfe\x00prefix:");
    full.extend_from_slice(secret.as_bytes());
    full.extend_from_slice(b":suffix\x80\x81");

    let expected = scrub_chunks(&redactor, "j7", &[&full], Policy::RegisteredOnly);
    assert!(expected.starts_with(b"\xff\xfe\x00prefix:[REDACTED:"));
    assert!(expected.ends_with(b"]:suffix\x80\x81"));
    assert!(!expected.windows(secret.len()).any(|w| w == secret.as_bytes()));

    for split in 0..=full.len() {
        let got = scrub_chunks(&redactor, "j7", &[&full[..split], &full[split..]], Policy::RegisteredOnly);
        assert_eq!(got, expected, "binary split at {split} diverged");
    }
}

fn extract_placeholder_ids(text: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("[REDACTED:") {
        let after = &rest[start + "[REDACTED:".len()..];
        let end = after.find(']').expect("closing bracket on placeholder");
        ids.push(after[..end].to_owned());
        rest = &after[end + 1..];
    }
    ids
}

fn find_4hex_collision_pair(host_key: &[u8], scope: &str, prefix: &str) -> (String, String, String) {
    let probe = Redactor::new(&[], host_key);
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for i in 0..100_000u32 {
        let cand = format!("{prefix}{i}");
        let map = probe.placeholders(scope, &format!("token={cand}"));
        let id = map.keys().next().expect("one placeholder").clone();
        if let Some(prev) = seen.insert(id.clone(), cand.clone()) {
            return (prev, cand, id);
        }
    }
    panic!("birthday search must find 4-hex collision");
}

#[test]
fn colliding_registered_secrets_extend_together_across_chunks() {
    // Find two distinct values whose 4-hex HMAC prefixes collide under ("test-key", "j7").
    let (v1, v2, _) = find_4hex_collision_pair(b"test-key", "j7", "tok_probe_");
    let v3 = "non_colliding_value_xyz".to_owned();

    let redactor = Redactor::new(&[v1.clone(), v2.clone(), v3.clone()], b"test-key");
    let input = format!("first={v1} middle={} second={v2} third={v3}", "x".repeat(64));

    for policy in [Policy::RegisteredOnly, Policy::Full] {
        let whole = redactor.scrub_text("j7", &input, policy);
        let map = redactor.placeholders("j7", &input);
        assert_eq!(map.len(), 3);

        let mut id_by_val = BTreeMap::new();
        for (id, val) in &map {
            id_by_val.insert(val.as_str(), id.as_str());
        }
        let id1 = id_by_val[v1.as_str()];
        let id2 = id_by_val[v2.as_str()];
        let id3 = id_by_val[v3.as_str()];

        assert!(id1.len() >= 8 && id1.len() % 4 == 0, "id1 not extended: {id1}");
        assert_eq!(id1.len(), id2.len(), "colliding ids must extend together");
        assert_eq!(&id1[..4], &id2[..4], "expected shared 4-hex prefix");
        assert_ne!(id1, id2);
        assert_eq!(id3.len(), 4, "non-colliding id must stay 4 hex digits");

        // Verify chunk invariance under every 2-way split and 1-byte chunks.
        let bytes = input.as_bytes();
        let one_byte: Vec<&[u8]> = bytes.chunks(1).collect();
        assert_eq!(scrub_chunks(&redactor, "j7", &one_byte, policy), whole.as_bytes());
        for split in 0..=bytes.len() {
            assert_eq!(
                scrub_chunks(&redactor, "j7", &[&bytes[..split], &bytes[split..]], policy),
                whole.as_bytes(),
                "collision split at {split} under {policy:?} failed"
            );
        }
    }
}

#[test]
fn colliding_registered_stream_emits_before_eof_with_bounded_lag() {
    let (v1, v2, shared4) = find_4hex_collision_pair(b"test-key", "j-stream", "s_col_");
    let redactor = Redactor::new(&[v1.clone(), v2.clone()], b"test-key");
    let max_candidate = v1.len().max(v2.len());

    // 1-byte chunks: output starts before EOF (as soon as max_candidate bytes arrive),
    // v1's 8-hex placeholder is emitted before v2 starts, and plain-text lag stays <= max_candidate - 1.
    let pad = "a".repeat(64);
    let payload = format!("{v1}{pad}{v2}");
    let bytes = payload.as_bytes();
    let v2_offset = v1.len() + pad.len();
    let step = std::cell::Cell::new(0usize);
    let mut emitted_before_eof = Vec::new();
    let mut emitted_before_v2 = Vec::new();
    let mut out = Vec::new();
    let mut max_plain_lag = 0usize;
    let mut emitted_after_v1 = 0usize;

    redactor.scrub_stream(
        "j-stream",
        bytes.chunks(1).inspect(|_| step.set(step.get() + 1)),
        Policy::RegisteredOnly,
        |slice| {
            let fed = step.get();
            if fed < bytes.len() {
                emitted_before_eof.extend_from_slice(slice);
            }
            if fed < v2_offset {
                emitted_before_v2.extend_from_slice(slice);
            }
            if fed > v1.len() && fed <= v2_offset && slice.iter().all(|&b| b == b'a') {
                emitted_after_v1 += slice.len();
                let fed_plain = fed - v1.len();
                max_plain_lag = max_plain_lag.max(fed_plain.saturating_sub(emitted_after_v1));
            }
            out.extend_from_slice(slice);
        },
    );

    assert!(!emitted_before_eof.is_empty(), "must emit before EOF under 4-hex collision");
    let before_v2_str = String::from_utf8(emitted_before_v2).expect("valid utf-8");
    let early_ids = extract_placeholder_ids(&before_v2_str);
    assert_eq!(early_ids.len(), 1, "first colliding secret must emit before v2 arrives: {before_v2_str:?}");
    assert!(early_ids[0].len() >= 8 && early_ids[0].starts_with(&shared4));
    assert!(
        max_plain_lag <= max_candidate.saturating_sub(1),
        "buffered lag {max_plain_lag} exceeded max_candidate - 1 ({})",
        max_candidate - 1
    );

    // Multi-byte chunks: first chunk emits immediately before second chunk / EOF.
    let c1 = format!("first={v1} {}", "b".repeat(48));
    let c2 = format!("second={v2}\n");
    let chunk_no = std::cell::Cell::new(0usize);
    let mut after_first_chunk = Vec::new();
    redactor.scrub_stream(
        "j-stream",
        [c1.as_bytes(), c2.as_bytes()].into_iter().inspect(|_| chunk_no.set(chunk_no.get() + 1)),
        Policy::RegisteredOnly,
        |slice| {
            if chunk_no.get() == 1 {
                after_first_chunk.extend_from_slice(slice);
            }
        },
    );
    let after_c1_str = String::from_utf8(after_first_chunk).expect("valid utf-8");
    assert_eq!(extract_placeholder_ids(&after_c1_str), vec![early_ids[0].clone()]);

    let whole = redactor.scrub_text("j-stream", &payload, Policy::RegisteredOnly);
    assert_eq!(String::from_utf8(out).expect("utf-8"), whole);
}

#[test]
fn registered_id_is_stable_across_separate_scrub_stream_calls() {
    let (v1, v2, shared4) = find_4hex_collision_pair(b"test-key", "j-stable", "reg_sep_");
    let redactor = Redactor::new(&[v1.clone(), v2.clone()], b"test-key");

    // First call sees only v1; second call sees both v1 and v2; third sees only v2.
    let call1 = String::from_utf8(scrub_chunks(
        &redactor,
        "j-stable",
        &[format!("a={v1}\n").as_bytes()],
        Policy::RegisteredOnly,
    ))
    .expect("utf-8");
    let call2 = String::from_utf8(scrub_chunks(
        &redactor,
        "j-stable",
        &[format!("a={v1} b={v2}\n").as_bytes()],
        Policy::RegisteredOnly,
    ))
    .expect("utf-8");
    let call3 = String::from_utf8(scrub_chunks(
        &redactor,
        "j-stable",
        &[format!("b={v2}\n").as_bytes()],
        Policy::RegisteredOnly,
    ))
    .expect("utf-8");

    let ids1 = extract_placeholder_ids(&call1);
    let ids2 = extract_placeholder_ids(&call2);
    let ids3 = extract_placeholder_ids(&call3);
    assert_eq!(ids1.len(), 1);
    assert_eq!(ids2.len(), 2);
    assert_eq!(ids3.len(), 1);
    assert_eq!(ids1[0], ids2[0], "earlier value ID must not change when colliding peer appears later");
    assert_eq!(ids3[0], ids2[1]);
    assert!(ids1[0].len() >= 8 && ids1[0].starts_with(&shared4));
    assert_ne!(ids1[0], ids3[0]);
}

#[test]
fn eof_mid_codepoint_prefix_extends_to_8_while_fixed_4hex_id_stays_unchanged() {
    let host_key = b"test-key";
    let scope = "j-eof-col";
    // 18 three-byte UTF-8 characters (54 bytes).
    let unicode_secret = "驿传秘密口令测试一二三四五六七八九十".to_owned();
    // 16 complete Unicode characters (48 bytes) + 1 leading byte of the 17th character:
    // a mid-codepoint raw byte prefix that only matches at EOF and is not in the candidate table.
    let eof_prefix = &unicode_secret.as_bytes()[..49];
    assert!(std::str::from_utf8(eof_prefix).is_err());

    // Independently verified HMAC-SHA256("test-key", "j-eof-col\0" || value):
    // - eof_prefix  -> 0c2d66b0...
    // - "fix_111757" -> 0c2dcb6e... (fixed 4-hex ID "0c2d" in the scope table)
    let fixed_secret = "fix_111757".to_owned();
    let target4 = "0c2d";
    let expected_eof8 = "0c2d66b0";

    // Confirm baseline eof_prefix ID is 4-hex `target4` when no table entry holds `target4`.
    let probe_u = Redactor::new(std::slice::from_ref(&unicode_secret), host_key);
    let probe_eof_out = String::from_utf8(scrub_chunks(&probe_u, scope, &[eof_prefix], Policy::RegisteredOnly))
        .expect("placeholder is utf-8");
    assert_eq!(extract_placeholder_ids(&probe_eof_out), vec![target4]);

    let redactor = Redactor::new(&[unicode_secret.clone(), fixed_secret.clone()], host_key);

    // Build binary input containing both `fixed_secret` and the mid-codepoint `eof_prefix` at EOF.
    let mut input = Vec::new();
    input.extend_from_slice(b"fixed=");
    input.extend_from_slice(fixed_secret.as_bytes());
    input.extend_from_slice(b" eof=");
    input.extend_from_slice(eof_prefix);

    for policy in [Policy::RegisteredOnly, Policy::Full] {
        let single = scrub_chunks(&redactor, scope, &[&input], policy);
        let single_str = String::from_utf8(single.clone()).expect("placeholders replace raw bytes");
        assert_eq!(
            extract_placeholder_ids(&single_str),
            vec![target4, expected_eof8],
            "table ID X must stay 4-hex while colliding EOF prefix extends to 8-hex under {policy:?}"
        );
        assert!(!single_str.contains(&fixed_secret));

        // 1-byte chunk invariance on the exact binary input.
        let one_byte: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(scrub_chunks(&redactor, scope, &one_byte, policy), single);
    }

    // Even when `fixed_secret` does not appear in the stream, `eof_prefix` still extends to 8 hex
    // because `target4` is reserved in the scope table.
    let eof_only = String::from_utf8(scrub_chunks(&redactor, scope, &[eof_prefix], Policy::RegisteredOnly))
        .expect("placeholder utf-8");
    assert_eq!(extract_placeholder_ids(&eof_only), vec![expected_eof8]);
}

#[test]
fn registered_stream_emits_short_prompt_immediately_and_preserves_chunk_invariance() {
    let secret = "X-registered-secret-0123456789abcdef".to_owned();
    let redactor = Redactor::new(&[secret.clone(), "abc".to_owned(), "abcdef".to_owned()], b"test-key");

    // A short prompt with no candidate prefix suffix emits completely during chunk 1,
    // before chunk 2 is pulled or EOF arrives.
    let prompt = b"Continue? [y/N] ";
    let step = std::cell::Cell::new(0usize);
    let mut after_chunk1 = Vec::new();
    let mut total = Vec::new();
    redactor.scrub_stream(
        "j-holdback",
        [prompt.as_slice(), b"y\n".as_slice()].into_iter().inspect(|_| step.set(step.get() + 1)),
        Policy::RegisteredOnly,
        |slice| {
            if step.get() == 1 {
                after_chunk1.extend_from_slice(slice);
            }
            total.extend_from_slice(slice);
        },
    );
    assert_eq!(after_chunk1, prompt, "prompt without secret prefix must emit immediately");
    assert_eq!(total, b"Continue? [y/N] y\n");

    // Exhaustive 1-byte and 2-way chunk invariance across nested and long secrets.
    let payload = format!("Continue? [y/N] abc abcdef {secret} {}", &secret[..20]);
    let expected = redactor.scrub_text("j-holdback", &payload, Policy::RegisteredOnly).into_bytes();
    let bytes = payload.as_bytes();
    let one_byte: Vec<&[u8]> = bytes.chunks(1).collect();
    assert_eq!(scrub_chunks(&redactor, "j-holdback", &one_byte, Policy::RegisteredOnly), expected);
    for split in 0..=bytes.len() {
        assert_eq!(
            scrub_chunks(&redactor, "j-holdback", &[&bytes[..split], &bytes[split..]], Policy::RegisteredOnly),
            expected,
            "holdback split at {split} diverged"
        );
    }
}

fn parse_vector(src: &str, name: &str) -> Vector {
    let root: serde_json::Value = serde_json::from_str(src).unwrap_or_else(|e| panic!("{name}: valid JSON: {e}"));
    let input = root.get("input").and_then(|v| v.as_object()).unwrap_or_else(|| panic!("{name}: input object"));
    let expected =
        root.get("expected").and_then(|v| v.as_object()).unwrap_or_else(|| panic!("{name}: expected object"));

    let req_str = |obj: &serde_json::Map<String, serde_json::Value>, key: &str| -> String {
        obj.get(key).and_then(|v| v.as_str()).unwrap_or_else(|| panic!("{name}: missing string field {key}")).to_owned()
    };
    let req_str_vec = |obj: &serde_json::Map<String, serde_json::Value>, key: &str| -> Vec<String> {
        obj.get(key)
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| panic!("{name}: missing array field {key}"))
            .iter()
            .map(|v| v.as_str().unwrap_or_else(|| panic!("{name}: non-string in {key}")).to_owned())
            .collect()
    };

    let host_key = req_str(input, "host_key");
    let scope = req_str(input, "scope");
    let secrets = req_str_vec(input, "secrets");
    let policy = match req_str(input, "policy").as_str() {
        "full" => Policy::Full,
        "registered_only" => Policy::RegisteredOnly,
        other => panic!("{name}: unknown policy {other}"),
    };
    let chunks = req_str_vec(input, "chunks");

    let expected_text = req_str(expected, "text");
    let expected_placeholders = expected
        .get("placeholders")
        .and_then(|v| v.as_object())
        .unwrap_or_else(|| panic!("{name}: expected.placeholders object"))
        .iter()
        .map(|(k, v)| {
            (k.clone(), v.as_str().unwrap_or_else(|| panic!("{name}: placeholder {k} not string")).to_owned())
        })
        .collect();

    Vector { host_key, scope, secrets, policy, chunks, expected_text, expected_placeholders }
}

/// PR #30 review item 4: callers that align original and scrubbed text need
/// the mapping of the policy they scrubbed with. Under `RegisteredOnly` a
/// registered secret inside a longer credential pattern is its own span.
#[test]
fn placeholders_follow_the_scrub_policy() {
    let secret = "reg_value_0123456789";
    let redactor = Redactor::new(&[secret.to_owned()], b"test-key");
    let text = format!("password=pre_{secret}_post\n");
    for policy in [Policy::RegisteredOnly, Policy::Full] {
        let scrubbed = redactor.scrub_text("j7", &text, policy);
        let map = redactor.placeholders_with_policy("j7", &text, policy);
        assert!(!map.is_empty(), "{policy:?}: no placeholders");
        let mut restored = scrubbed.clone();
        for (id, value) in &map {
            restored = restored.replace(&format!("[REDACTED:{id}]"), value);
        }
        assert_eq!(restored, text, "{policy:?}: mapping does not invert {scrubbed:?}");
    }
    let registered = redactor.placeholders_with_policy("j7", &text, Policy::RegisteredOnly);
    assert_eq!(registered.values().collect::<Vec<_>>(), vec![secret]);
    assert_eq!(redactor.placeholders("j7", &text), redactor.placeholders_with_policy("j7", &text, Policy::Full));
}
