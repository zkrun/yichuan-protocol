//! spec/vectors/prompt (spec §12.10 `prompt::detect`). Filled in by P3-02:
//! remove the `#[ignore]` once `detect` passes every case.
//!
//! Each file holds `cases`: `{line, kind}` with `kind` one of `password`,
//! `confirm`, `line` or `null` (no prompt).

use std::fs;
use std::path::Path;

use serde_json::Value;
use ych_proto::interact::PromptKind;
use ych_text::prompt::detect;

fn kind_name(kind: Option<PromptKind>) -> Option<&'static str> {
    kind.map(|k| match k {
        PromptKind::Password => "password",
        PromptKind::Confirm => "confirm",
        PromptKind::Line => "line",
        PromptKind::Unknown => "unknown",
    })
}

#[test]
fn prompt_vectors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/prompt");
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .expect("spec/vectors/prompt readable")
        .map(|entry| entry.expect("dir entry readable").path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    paths.sort();
    let mut total = 0;
    for path in paths {
        let v: Value = serde_json::from_slice(&fs::read(&path).expect("vector readable")).expect("valid json");
        for case in v["cases"].as_array().expect("cases") {
            let line = case["line"].as_str().expect("line");
            // Strict: JSON null is "no prompt"; any other non-string, or a
            // string that is not a kind name, is a broken vector.
            let expected = match case.get("kind") {
                Some(Value::Null) => None,
                Some(Value::String(k)) if ["password", "confirm", "line"].contains(&k.as_str()) => Some(k.as_str()),
                other => panic!("{}: {line:?}: bad or missing kind {other:?}", path.display()),
            };
            assert_eq!(kind_name(detect(line)), expected, "{}: {line:?}", path.display());
            total += 1;
        }
    }
    assert!(total >= 41, "expected the 41 contract cases, found {total}");
}
