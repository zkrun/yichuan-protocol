//! spec/vectors/placeholder (spec §15.6, ADR-0006). The `masked` half checks
//! the vectors against the merged redactor; the edit half is P2-04's.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use ych_text::redact::{Policy, Redactor};

fn vectors() -> Vec<(String, Value)> {
    let dir: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/placeholder");
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("spec/vectors/placeholder exists")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    assert!(paths.len() >= 10, "expected placeholder vectors in {dir:?}");
    paths
        .into_iter()
        .map(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned();
            let v: Value = serde_json::from_str(&fs::read_to_string(&p).expect("readable")).expect("json");
            (name, v)
        })
        .collect()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("missing string {key}"))
}

fn redactor(input: &Value) -> Redactor {
    let secrets: Vec<String> = input["secrets"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    Redactor::new(&secrets, s(input, "host_key").as_bytes())
}

#[test]
fn placeholder_vectors_masked() {
    for (name, v) in vectors() {
        let (input, expected) = (&v["input"], &v["expected"]);
        let r = redactor(input);
        let scope = s(input, "scope");
        assert_eq!(r.scrub_text(scope, s(input, "file"), Policy::Full), s(expected, "masked"), "{name}");
        if let Some(after) = expected["masked_after"].as_str() {
            assert_eq!(r.scrub_text(scope, s(expected, "file"), Policy::Full), after, "{name} masked_after");
        }
    }
}

#[test]
fn placeholder_vectors() {
    use ych_text::edit::{EditError, EditSpec, apply};
    let mut seen = 0usize;
    for (name, v) in vectors() {
        let (input, expected) = (&v["input"], &v["expected"]);
        let r = redactor(input);
        let scope = s(input, "scope");
        let file = s(input, "file");
        let map = r.placeholders(scope, file);
        let store: BTreeMap<String, String> = input["secret_store"]
            .as_object()
            .map(|o| o.iter().map(|(k, val)| (k.clone(), val.as_str().unwrap_or_default().to_owned())).collect())
            .unwrap_or_default();
        let lookup = |name: &str| store.get(name).cloned();
        let edit_values: Vec<_> = input["edits"].as_array().map(Vec::as_slice).unwrap_or_default().to_vec();
        let edits: Vec<EditSpec<'_>> = edit_values
            .iter()
            .map(|e| EditSpec { old: s(e, "old"), new: s(e, "new"), all: e["all"].as_bool().unwrap_or(false) })
            .collect();
        let got = apply(file, &edits, &map, &lookup);
        match (expected.get("error"), got) {
            (None, Ok((out, replaced))) => {
                assert_eq!(out, s(expected, "file"), "{name}: edited file");
                assert_eq!(
                    replaced,
                    expected["replaced"].as_u64().unwrap_or_else(|| panic!("{name}: replaced")),
                    "{name}"
                );
            }
            (Some(err), Err(got_err)) => {
                let code = err["code"].as_str().unwrap_or_else(|| panic!("{name}: error code"));
                match got_err {
                    EditError::UnknownPlaceholder { edit, token } => {
                        assert_eq!(code, "unknown_placeholder", "{name}");
                        assert_eq!(edit, err["edit"].as_u64().map(|n| n as usize), "{name}: edit");
                        assert_eq!(token, err["token"].as_str().unwrap_or_default(), "{name}: token");
                    }
                    EditError::NoMatch { edit } => {
                        assert_eq!(code, "no_match", "{name}");
                        assert_eq!(Some(edit), err["edit"].as_u64().map(|n| n as usize), "{name}: edit");
                    }
                    EditError::MultipleMatches { edit, count } => {
                        assert_eq!(code, "multiple_matches", "{name}");
                        assert_eq!(Some(edit), err["edit"].as_u64().map(|n| n as usize), "{name}: edit");
                        assert_eq!(Some(count), err["count"].as_u64().map(|n| n as usize), "{name}: count");
                    }
                    EditError::EmptyOld { edit } => {
                        assert_eq!(code, "empty_old", "{name}");
                        assert_eq!(Some(edit), err["edit"].as_u64().map(|n| n as usize), "{name}: edit");
                    }
                }
            }
            (Some(err), Ok((out, replaced))) => {
                panic!("{name}: expected error {err:?}, got Ok({out:?}, {replaced})")
            }
            (None, Err(got_err)) => panic!("{name}: unexpected error {got_err:?}"),
        }
        if let Some(masked) = expected["masked"].as_str() {
            assert_eq!(r.scrub_text(scope, file, Policy::Full), masked, "{name}: masked");
        }
        seen += 1;
    }
    assert_eq!(seen, 12, "expected the 12 placeholder vectors");
}
