use std::fs;
use std::path::Path;
use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use ych_proto::fs::{EDIT_UNTRUSTED, MKDIR_UNTRUSTED, MOVE_UNTRUSTED, REMOVE_UNTRUSTED, WRITE_UNTRUSTED};
use ych_text::encoding::{Encoding, encode_verified};

use super::p2_harness::*;

fn pstr(path: &Path) -> Res<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| "path is not UTF-8".into())
}

fn placeholder_from_masked(text: &str) -> Res<String> {
    let start = text.find("[REDACTED:").ok_or("no placeholder in masked text")?;
    let rest = &text[start..];
    let end = rest.find(']').ok_or("unterminated placeholder")?;
    let token = &rest[..=end];
    let id = &token["[REDACTED:".len()..token.len() - 1];
    assert!(id.len() >= 4 && id.bytes().all(|b| b.is_ascii_hexdigit()), "bad placeholder id: {token:?}");
    Ok(token.to_owned())
}

fn parse_child(child: Child) -> Res<Value> {
    let out = child.wait_with_output()?;
    serde_json::from_slice(&out.stdout).map_err(|e| {
        format!("{e}: stdout={} stderr={}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
            .into()
    })
}

fn journal_entries(h: &Harness) -> Res<Vec<Value>> {
    let path = h.state_dir().join("journal/journal.jsonl");
    let text = fs::read_to_string(&path)?;
    Ok(text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}

#[cfg(target_os = "linux")]
fn register_secret(h: &Harness, name: &str, value: &str) -> R {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = h.state_dir().join("secrets");
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let path = dir.join(name);
    let _ = fs::remove_file(&path);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
    file.write_all(value.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Edit the line after `password=[REDACTED:id]` using the placeholder in
/// `old` and `new`: the file on disk keeps the original value byte for byte.
#[test]
fn edit_around_secret_keeps_value() -> R {
    // Spec §15.6: `[REDACTED:<hex>]` in old and new resolves against the
    // current file's map; §14.6: scope = canonical path.
    let h = Harness::start()?;
    let path = h.work("env.txt");
    let value = "pattern_api_key_value_123456";
    let original = format!("api_key={value}\nnote=old\n");
    fs::write(&path, original.as_bytes())?;
    let path_s = pstr(&path)?;
    let read = h.call("fs.read", &json!({"path": path_s}))?;
    assert_eq!(err_code(&read), None, "{read}");
    let masked = read["text"].as_str().ok_or("masked text")?;
    assert!(!masked.contains(value), "value must be masked before editing: {masked}");
    let token = placeholder_from_masked(masked)?;
    let masked_line = masked.lines().next().ok_or("first masked line")?;
    let old = format!("{masked_line}\nnote=old");
    let new = format!("{masked_line}\nnote=new");
    let args = json!({"path": path_s, "edits": [{"old": old, "new": new}]});
    assert!(!args.to_string().contains(value), "request must not carry the value");
    let edit = h.call("fs.edit", &args)?;
    assert_eq!(err_code(&edit), None, "{edit}");
    let expected = format!("api_key={value}\nnote=new\n");
    assert_eq!(edit["path"], path_s);
    assert_eq!(edit["sha256"], sha256_hex(expected.as_bytes()));
    assert_eq!(edit["size"], expected.len() as u64);
    assert_eq!(edit["replaced"], 1);
    assert_eq!(edit["diff_truncated"], false);
    assert_eq!(edit["untrusted"], json!(EDIT_UNTRUSTED));
    let diff = edit["diff"].as_str().ok_or("diff")?;
    assert!(diff.contains(&token), "diff must show the placeholder, not the value: {diff:?}");
    assert!(!diff.contains(value), "diff leaked the value: {diff:?}");
    assert_eq!(fs::read(&path)?, expected.as_bytes(), "value must be kept byte for byte");
    // Spec §14.6: a later read uses the same id for the same value/scope.
    let again = h.call("fs.read", &json!({"path": path_s}))?;
    assert_eq!(err_code(&again), None, "{again}");
    let again_text = again["text"].as_str().ok_or("text")?;
    assert!(again_text.contains(&token), "placeholder id changed: {again_text} vs {token}");
    assert!(!again_text.contains(value));
    // Spec §15.6: fs.write text resolves placeholders against the existing file.
    let wargs = json!({"path": path_s, "text": format!("api_key={token}\nnote=written\n")});
    assert!(!wargs.to_string().contains(value));
    let written = h.call("fs.write", &wargs)?;
    assert_eq!(err_code(&written), None, "{written}");
    assert!(!written.to_string().contains(value));
    assert_eq!(fs::read_to_string(&path)?, format!("api_key={value}\nnote=written\n"));
    Ok(())
}

/// `[SECRET:name]` writes the stored value (registered via `ych secret`);
/// the request and response never contain it; a later read masks it.
#[cfg(target_os = "linux")]
#[test]
fn secret_ref_writes_value() -> R {
    use ych_text::redact::{Policy, Redactor, derive_host_key};
    // Spec §15.6: `[SECRET:name]` in new/text resolves to the host secret
    // store; stored secrets are registered and masked on later reads.
    let h = Harness::start()?;
    let path = h.work("secret.txt");
    fs::write(&path, b"KEY=old\n")?;
    let path_s = pstr(&path)?;
    let value = "Zq7-vK2p-9xLm-4rTe";
    register_secret(&h, "api", value)?;

    let args = json!({"path": path_s, "edits": [{"old": "KEY=old", "new": "KEY=[SECRET:api]"}]});
    assert!(!args.to_string().contains(value), "request must not contain the secret value");
    let edit = h.call("fs.edit", &args)?;
    assert_eq!(err_code(&edit), None, "{edit}");
    assert!(!edit.to_string().contains(value), "response leaked the secret: {edit}");
    let disk = fs::read_to_string(&path)?;
    assert_eq!(disk, format!("KEY={value}\n"));
    assert_eq!(edit["sha256"], sha256_hex(disk.as_bytes()));
    assert_eq!(edit["size"], disk.len() as u64);
    assert_eq!(edit["replaced"], 1);

    let read = h.call("fs.read", &json!({"path": path_s}))?;
    assert_eq!(err_code(&read), None, "{read}");
    let text = read["text"].as_str().ok_or("text")?;
    assert!(!text.contains(value), "later read leaked the registered secret: {text}");
    let host_key = derive_host_key(&fs::read(h.host_dir().join("host.key.pem"))?);
    let scope = fs::canonicalize(&path)?.to_string_lossy().into_owned();
    let redactor = Redactor::new(&[value.to_owned()], &host_key);
    assert_eq!(text, redactor.scrub_text(&scope, &disk, Policy::Full));

    let new_file = h.work("written-secret.txt");
    let new_s = pstr(&new_file)?;
    let wargs = json!({"path": new_s, "text": "API=[SECRET:api]\nTOKEN=[SECRET:api]\n"});
    assert!(!wargs.to_string().contains(value), "request must not contain the secret value");
    let written = h.call("fs.write", &wargs)?;
    assert_eq!(err_code(&written), None, "{written}");
    assert!(!written.to_string().contains(value), "response leaked the secret: {written}");
    assert_eq!(fs::read_to_string(&new_file)?, format!("API={value}\nTOKEN={value}\n"));

    let unknown = h.call(
        "fs.edit",
        &json!({
            "path": path_s, "edits": [{"old": "KEY=", "new": "KEY=[SECRET:nope]"}]
        }),
    )?;
    assert_eq!(err_code(&unknown), Some("unknown_placeholder"), "{unknown}");
    assert_eq!(unknown["error"]["detail"], json!({"edit": 0, "token": "[SECRET:nope]"}));
    assert_eq!(fs::read_to_string(&path)?, format!("KEY={value}\n"));

    let unknown_write = h.call("fs.write", &json!({"path": path_s, "text": "X=[SECRET:nope]\n"}))?;
    assert_eq!(err_code(&unknown_write), Some("unknown_placeholder"), "{unknown_write}");
    assert_eq!(unknown_write["error"]["detail"], json!({"token": "[SECRET:nope]"}));
    Ok(())
}

/// A placeholder read from file A, used in an edit of file B, is 400
/// unknown_placeholder and B is unchanged.
#[test]
fn cross_file_placeholder_rejected() -> R {
    // Spec §15.6: ids resolve only against the current file's own scope;
    // ids from another file or invented ids are 400 unknown_placeholder
    // with detail {edit?, token}, before anything is written.
    let h = Harness::start()?;
    let a = h.work("a.txt");
    let b = h.work("b.txt");
    fs::write(&a, b"api_key=secret_from_file_a_123\n")?;
    fs::write(&b, b"plain=keep\n")?;
    let a_s = pstr(&a)?;
    let b_s = pstr(&b)?;
    let read_a = h.call("fs.read", &json!({"path": a_s}))?;
    assert_eq!(err_code(&read_a), None, "{read_a}");
    let token_a = placeholder_from_masked(read_a["text"].as_str().ok_or("text a")?)?;
    let b_before = fs::read(&b)?;

    let cross = h.call(
        "fs.edit",
        &json!({
            "path": b_s,
            "edits": [{"old": "plain=keep", "new": format!("plain=keep\nCOPY={token_a}")}]
        }),
    )?;
    assert_eq!(err_code(&cross), Some("unknown_placeholder"), "{cross}");
    assert_eq!(cross["error"]["detail"]["edit"], 0);
    assert_eq!(cross["error"]["detail"]["token"], token_a.as_str());
    assert_eq!(fs::read(&b)?, b_before, "file B must be unchanged");

    let invented = if token_a == "[REDACTED:0000]" { "[REDACTED:beef]" } else { "[REDACTED:0000]" };
    let fake = h.call(
        "fs.edit",
        &json!({
            "path": b_s,
            "edits": [{"old": "plain=keep", "new": format!("COPY={invented}")}]
        }),
    )?;
    assert_eq!(err_code(&fake), Some("unknown_placeholder"), "{fake}");
    assert_eq!(fake["error"]["detail"], json!({"edit": 0, "token": invented}));
    assert_eq!(fs::read(&b)?, b_before);

    // fs.write text resolves only against the current (new, empty) map too.
    let write = h.call("fs.write", &json!({"path": b_s, "text": format!("COPY={token_a}\n")}))?;
    assert_eq!(err_code(&write), Some("unknown_placeholder"), "{write}");
    assert_eq!(write["error"]["detail"], json!({"token": token_a}));
    assert_eq!(fs::read(&b)?, b_before);

    // File B containing the same secret value has its own scope, so A's id
    // is still rejected while B's own id resolves.
    let same_secret = "plain=keep\napi_key=secret_from_file_a_123\n";
    fs::write(&b, same_secret)?;
    let b_before = fs::read(&b)?;
    let read_b = h.call("fs.read", &json!({"path": b_s}))?;
    assert_eq!(err_code(&read_b), None, "{read_b}");
    let b_text = read_b["text"].as_str().ok_or("text b")?;
    let token_b = placeholder_from_masked(b_text)?;
    assert_ne!(token_b, token_a, "ids are scoped to the file path");
    let cross_same = h.call(
        "fs.edit",
        &json!({
            "path": b_s,
            "edits": [{"old": "plain=keep", "new": format!("plain=keep\nCOPY={token_a}")}]
        }),
    )?;
    assert_eq!(err_code(&cross_same), Some("unknown_placeholder"), "{cross_same}");
    assert_eq!(cross_same["error"]["detail"], json!({"edit": 0, "token": token_a}));
    assert_eq!(fs::read(&b)?, b_before, "file B must be unchanged");
    let write_same = h.call("fs.write", &json!({"path": b_s, "text": format!("COPY={token_a}\n")}))?;
    assert_eq!(err_code(&write_same), Some("unknown_placeholder"), "{write_same}");
    assert_eq!(write_same["error"]["detail"], json!({"token": token_a}));
    assert_eq!(fs::read(&b)?, b_before, "file B must be unchanged");
    let local = h.call(
        "fs.edit",
        &json!({
            "path": b_s,
            "edits": [{"old": "plain=keep", "new": format!("plain=keep\napi_key={token_b}")}]
        }),
    )?;
    assert_eq!(err_code(&local), None, "{local}");
    assert!(!local.to_string().contains("secret_from_file_a_123"), "{local}");
    assert_eq!(fs::read_to_string(&b)?, "plain=keep\napi_key=secret_from_file_a_123\napi_key=secret_from_file_a_123\n");
    Ok(())
}

/// fs.edit diff is a unified diff cut on a line boundary to at most 4000
/// bytes (spec §15.5, `MAX_DIFF_BYTES`).
#[test]
fn edit_diff_truncates_on_line_boundary() -> R {
    let h = Harness::start()?;
    let path = h.work("big-diff.txt");
    let old: String = (1..=300).map(|i| format!("old line {i:03}\n")).collect();
    fs::write(&path, old.as_bytes())?;
    let long_new = format!("replacement {}", "x".repeat(5000));
    let r = h.call(
        "fs.edit",
        &json!({
            "path": pstr(&path)?,
            "edits": [{"old": "old line 150", "new": long_new}]
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    let expected = old.replacen("old line 150", &long_new, 1);
    assert_eq!(fs::read_to_string(&path)?, expected);
    assert_eq!(r["sha256"], sha256_hex(expected.as_bytes()));
    assert_eq!(r["diff_truncated"], true);
    let diff = r["diff"].as_str().ok_or("diff")?;
    assert!(!diff.is_empty() && diff.len() <= ych_proto::fs::MAX_DIFF_BYTES, "diff len {}", diff.len());
    assert!(diff.ends_with('\n'), "cut on a line boundary: {diff:?}");
    assert!(diff.contains("-old line 150\n"), "complete records only: {diff:?}");
    assert!(!diff.contains(&"x".repeat(100)), "truncated line must not be cut in the middle: {diff:?}");
    Ok(())
}

/// Editing a UTF-8 BOM + CRLF file keeps BOM and CRLF on every line,
/// including lines added by `new` written with LF.
#[test]
fn edit_preserves_crlf_bom() -> R {
    // Spec §15.5, §15.2: keep encoding, BOM and line breaks; writes turn
    // LF into the file's break.
    let h = Harness::start()?;
    let path = h.work("bom-crlf.txt");
    let mut original = vec![0xEF, 0xBB, 0xBF];
    original.extend_from_slice(b"alpha\r\nbeta\r\n");
    fs::write(&path, &original)?;
    let path_s = pstr(&path)?;
    let r = h.call(
        "fs.edit",
        &json!({
            "path": path_s,
            "edits": [{"old": "alpha\nbeta", "new": "alpha\nbeta\ngamma"}]
        }),
    )?;
    assert_eq!(err_code(&r), None, "{r}");
    let mut expected = vec![0xEF, 0xBB, 0xBF];
    expected.extend_from_slice(b"alpha\r\nbeta\r\ngamma\r\n");
    assert_eq!(fs::read(&path)?, expected, "BOM and CRLF must be preserved on added lines");
    assert_eq!(r["sha256"], sha256_hex(&expected));
    assert_eq!(r["size"], expected.len() as u64);
    assert_eq!(r["replaced"], 1);
    assert_eq!(r["diff_truncated"], false);
    let diff = r["diff"].as_str().ok_or("diff")?;
    assert!(diff.contains(" beta\n") && diff.contains("+gamma\n"), "diff written with LF text: {diff:?}");
    let read = h.call("fs.read", &json!({"path": path_s}))?;
    assert_eq!(err_code(&read), None, "{read}");
    assert_eq!(read["encoding"], "utf-8");
    assert_eq!(read["bom"], true);
    assert_eq!(read["eol"], "crlf");
    assert_eq!(read["text"], "alpha\nbeta\ngamma\n");
    assert_eq!(read["sha256"], r["sha256"]);
    Ok(())
}

/// Adding 😀 to a GBK file is 422 encoding_mismatch (reason
/// `unrepresentable`); the file is unchanged.
#[test]
fn edit_unrepresentable_char_fails() -> R {
    // Spec §15.2, §15.5: edits keep the file's encoding and never
    // substitute; unrepresentable characters are 422 unrepresentable.
    let h = Harness::start()?;
    let path = h.work("gbk.txt");
    let bytes = encode_verified("中文内容\n", Encoding::Gbk).map_err(|e| format!("gbk encode: {e:?}"))?;
    fs::write(&path, &bytes)?;
    let path_s = pstr(&path)?;
    let ok = h.call(
        "fs.edit",
        &json!({
            "path": path_s,
            "edits": [{"old": "中文内容", "new": "中文内容二"}]
        }),
    )?;
    assert_eq!(err_code(&ok), None, "{ok}");
    let expected = encode_verified("中文内容二\n", Encoding::Gbk).map_err(|e| format!("gbk encode: {e:?}"))?;
    assert_eq!(fs::read(&path)?, expected, "successful edit must stay GBK");
    assert_eq!(ok["sha256"], sha256_hex(&expected));
    let read = h.call("fs.read", &json!({"path": path_s}))?;
    assert_eq!(err_code(&read), None, "{read}");
    assert_eq!(read["encoding"], "gbk");

    let before = fs::read(&path)?;
    let fail = h.call(
        "fs.edit",
        &json!({
            "path": path_s,
            "edits": [{"old": "中文内容二", "new": "中文内容二😀"}]
        }),
    )?;
    assert_eq!(err_code(&fail), Some("encoding_mismatch"), "{fail}");
    assert_eq!(fail["error"]["detail"]["reason"], "unrepresentable");
    assert_eq!(fs::read(&path)?, before, "failed edit must leave the file unchanged");
    Ok(())
}

/// B3: two concurrent edits of the same `old`: exactly one succeeds, the
/// other gets 409 conflict (reason `no_match`); stale `if_match` is 409.
#[test]
fn concurrent_edit_conflict() -> R {
    // Spec §15.5: the per-file lock serializes edits and if_match is
    // checked under it; §17.1 step order.
    let h = Harness::start()?;
    let path = h.work("race.txt");
    fs::write(&path, b"x=1\n")?;
    let path_s = pstr(&path)?;
    let args_a = json!({"path": path_s, "edits": [{"old": "x=1", "new": "x=2"}]});
    let args_b = json!({"path": path_s, "edits": [{"old": "x=1", "new": "x=3"}]});
    let child_a = h.spawn_call("fs.edit", &args_a)?;
    let child_b = h.spawn_call("fs.edit", &args_b)?;
    let results = [parse_child(child_a)?, parse_child(child_b)?];
    let winners: Vec<&Value> = results.iter().filter(|r| err_code(r).is_none()).collect();
    let losers: Vec<&Value> = results.iter().filter(|r| err_code(r).is_some()).collect();
    assert_eq!(winners.len(), 1, "exactly one concurrent edit must win: {results:?}");
    assert_eq!(losers.len(), 1, "exactly one concurrent edit must conflict: {results:?}");
    let lose = losers[0];
    assert_eq!(err_code(lose), Some("conflict"), "{lose}");
    assert_eq!(lose["error"]["detail"], json!({"edit": 0, "reason": "no_match"}), "{lose}");
    let disk = fs::read_to_string(&path)?;
    assert!(disk == "x=2\n" || disk == "x=3\n", "unexpected final content: {disk:?}");
    assert_eq!(winners[0]["sha256"], sha256_hex(disk.as_bytes()));
    assert_eq!(winners[0]["replaced"], 1);

    let path2 = h.work("ifmatch.txt");
    fs::write(&path2, b"y=1\n")?;
    let p2 = pstr(&path2)?;
    let orig = sha256_hex(b"y=1\n");
    let first = h.call(
        "fs.edit",
        &json!({
            "path": p2, "if_match": orig, "edits": [{"old": "y=1", "new": "y=2"}]
        }),
    )?;
    assert_eq!(err_code(&first), None, "{first}");
    let current = sha256_hex(b"y=2\n");
    let stale = h.call(
        "fs.edit",
        &json!({
            "path": p2, "if_match": orig, "edits": [{"old": "y=2", "new": "y=3"}]
        }),
    )?;
    assert_eq!(err_code(&stale), Some("conflict"), "{stale}");
    assert_eq!(stale["error"]["detail"]["sha256"], current.as_str());
    assert_eq!(fs::read_to_string(&path2)?, "y=2\n");
    let absent = h.call(
        "fs.edit",
        &json!({
            "path": p2, "if_match": "absent", "edits": [{"old": "y=2", "new": "y=3"}]
        }),
    )?;
    assert_eq!(err_code(&absent), Some("exists"), "{absent}");
    assert_eq!(fs::read_to_string(&path2)?, "y=2\n");
    Ok(())
}

/// fs.write keeps mode and owner of the replaced file; a reader never sees
/// a partial file (temp + rename); `if_match: "absent"` on an existing file is 409 exists.
#[test]
fn write_atomic_keeps_mode() -> R {
    // Spec §15.4: atomic replace in the same directory with existing mode
    // and owner; if_match checks; new file defaults.
    let h = Harness::start()?;
    let path = h.work("script.sh");
    fs::write(&path, b"old\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
        fs::set_permissions(&path, fs::Permissions::from_mode(0o751))?;
        if path.metadata()?.uid() == 0 {
            let _ = chown(&path, Some(65534), Some(65534));
        }
    }
    #[cfg(unix)]
    let before = path.metadata()?;
    let path_s = pstr(&path)?;
    let r = h.call("fs.write", &json!({"path": path_s, "text": "new content\n"}))?;
    assert_eq!(err_code(&r), None, "{r}");
    assert_eq!(r["path"], path_s);
    assert_eq!(r["created"], false);
    assert_eq!(r["size"], 12);
    assert_eq!(r["sha256"], sha256_hex(b"new content\n"));
    assert_eq!(r["untrusted"], json!(WRITE_UNTRUSTED));
    assert!(r["seq"].as_u64().is_some(), "journaled write must return seq: {r}");
    assert_eq!(fs::read(&path)?, b"new content\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let after = path.metadata()?;
        assert_eq!(after.mode() & 0o7777, 0o751, "mode must be preserved");
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()), "owner must be preserved");
    }

    let exists = h.call("fs.write", &json!({"path": path_s, "text": "other\n", "if_match": "absent"}))?;
    assert_eq!(err_code(&exists), Some("exists"), "{exists}");
    assert_eq!(fs::read(&path)?, b"new content\n");
    let stale = h.call(
        "fs.write",
        &json!({
            "path": path_s, "text": "other\n", "if_match": "0".repeat(64)
        }),
    )?;
    assert_eq!(err_code(&stale), Some("conflict"), "{stale}");
    assert_eq!(stale["error"]["detail"]["sha256"], sha256_hex(b"new content\n").as_str());
    assert_eq!(fs::read(&path)?, b"new content\n");

    let nested = h.work("nested/deep/file.txt");
    let nested_s = pstr(&nested)?;
    let miss = h.call("fs.write", &json!({"path": nested_s, "text": "hi\n"}))?;
    assert_eq!(err_code(&miss), Some("not_found"), "{miss}");
    assert!(!nested.exists());
    let made = h.call("fs.write", &json!({"path": nested_s, "text": "hi\n", "parents": true}))?;
    assert_eq!(err_code(&made), None, "{made}");
    assert_eq!(made["created"], true);
    assert_eq!(fs::read(&nested)?, b"hi\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let control = h.work("control-default");
        let f = fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&control)?;
        drop(f);
        let expected_mode = control.metadata()?.mode() & 0o7777;
        let plain = h.work("new-default.txt");
        let wp = h.call("fs.write", &json!({"path": pstr(&plain)?, "text": "x\n"}))?;
        assert_eq!(err_code(&wp), None, "{wp}");
        assert_eq!(wp["created"], true);
        assert_eq!(plain.metadata()?.mode() & 0o7777, expected_mode, "default 0644 minus umask");
        let explicit = h.work("new-mode.txt");
        let wm = h.call("fs.write", &json!({"path": pstr(&explicit)?, "text": "x\n", "mode": 0o600}))?;
        assert_eq!(err_code(&wm), None, "{wm}");
        assert_eq!(explicit.metadata()?.mode() & 0o7777, 0o600);
    }

    let fresh = h.work("fresh.txt");
    let wf = h.call("fs.write", &json!({"path": pstr(&fresh)?, "text": "fresh\n", "if_match": "absent"}))?;
    assert_eq!(err_code(&wf), None, "{wf}");
    assert_eq!(wf["created"], true);

    // Temp file + rename: a concurrent reader only ever sees a whole file.
    let atomic = h.work("atomic.txt");
    let a = vec![b'A'; 256 * 1024];
    let b = vec![b'B'; 256 * 1024];
    fs::write(&atomic, &a)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_reader = Arc::clone(&stop);
    let read_path = atomic.clone();
    let reader = std::thread::spawn(move || {
        while !stop_reader.load(Ordering::Relaxed) {
            if let Ok(data) = fs::read(&read_path) {
                let all_a = data.len() == a.len() && data.iter().all(|&x| x == b'A');
                let all_b = data.len() == b.len() && data.iter().all(|&x| x == b'B');
                assert!(all_a || all_b, "reader saw partial/mixed content (len {})", data.len());
            }
        }
    });
    let atomic_s = pstr(&atomic)?;
    for i in 0..6 {
        let ch = if i % 2 == 0 { "B" } else { "A" };
        let text = ch.repeat(256 * 1024);
        let w = h.call("fs.write", &json!({"path": atomic_s, "text": text}))?;
        assert_eq!(err_code(&w), None, "write {i}: {w}");
    }
    stop.store(true, Ordering::Relaxed);
    reader.join().map_err(|_| "reader panicked")?;
    let leftovers: Vec<_> = fs::read_dir(h.dir.path().join("work"))?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".ych-"))
        .collect();
    assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    Ok(())
}

/// fs.move (no overwrite → 409 exists), fs.remove (missing → removed:false),
/// fs.mkdir (existing → created:false).
#[test]
fn move_remove_mkdir() -> R {
    // Spec §15.9 and §17.1 journal fields for file changes.
    let h = Harness::start()?;
    let dir = h.work("made");
    let dir_s = pstr(&dir)?;
    let m1 = h.call("fs.mkdir", &json!({"path": dir_s}))?;
    assert_eq!(err_code(&m1), None, "{m1}");
    assert_eq!(m1["path"], dir_s);
    assert_eq!(m1["created"], true);
    assert_eq!(m1["untrusted"], json!(MKDIR_UNTRUSTED));
    assert!(m1["seq"].as_u64().is_some(), "{m1}");
    assert!(dir.is_dir());
    let m2 = h.call("fs.mkdir", &json!({"path": dir_s}))?;
    assert_eq!(err_code(&m2), None, "{m2}");
    assert_eq!(m2["created"], false);
    assert!(m2.get("seq").is_none(), "unchanged mkdir must not journal: {m2}");
    assert_eq!(m2["untrusted"], json!(MKDIR_UNTRUSTED));
    let plain = h.work("plain-file");
    fs::write(&plain, b"x")?;
    let mf = h.call("fs.mkdir", &json!({"path": pstr(&plain)?}))?;
    assert_eq!(err_code(&mf), Some("exists"), "{mf}");
    let nested = h.work("mk/a/b");
    let mn = h.call("fs.mkdir", &json!({"path": pstr(&nested)?}))?;
    assert_eq!(err_code(&mn), Some("not_found"), "{mn}");
    // `mode` is 501 on Windows (spec §12.3), covered by conformance_win `mode_is_501`.
    let mk_args = if cfg!(windows) {
        json!({"path": pstr(&nested)?, "parents": true})
    } else {
        json!({"path": pstr(&nested)?, "parents": true, "mode": 0o700})
    };
    let mp = h.call("fs.mkdir", &mk_args)?;
    assert_eq!(err_code(&mp), None, "{mp}");
    assert_eq!(mp["created"], true);
    assert!(nested.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(nested.metadata()?.mode() & 0o7777, 0o700);
    }

    let src = h.work("src.txt");
    let dst = h.work("dst.txt");
    fs::write(&src, b"moved\n")?;
    let src_s = pstr(&src)?;
    let dst_s = pstr(&dst)?;
    let mv = h.call("fs.move", &json!({"from": src_s, "to": dst_s}))?;
    assert_eq!(err_code(&mv), None, "{mv}");
    assert_eq!(mv["from"], src_s);
    assert_eq!(mv["to"], dst_s);
    assert_eq!(mv["untrusted"], json!(MOVE_UNTRUSTED));
    assert!(mv["seq"].as_u64().is_some());
    assert!(!src.exists());
    assert_eq!(fs::read(&dst)?, b"moved\n");

    let src2 = h.work("src2.txt");
    let dst2 = h.work("dst2.txt");
    fs::write(&src2, b"new\n")?;
    fs::write(&dst2, b"old\n")?;
    let clash = h.call("fs.move", &json!({"from": pstr(&src2)?, "to": pstr(&dst2)?}))?;
    assert_eq!(err_code(&clash), Some("exists"), "{clash}");
    assert_eq!(fs::read(&src2)?, b"new\n");
    assert_eq!(fs::read(&dst2)?, b"old\n");
    let ow = h.call("fs.move", &json!({"from": pstr(&src2)?, "to": pstr(&dst2)?, "overwrite": true}))?;
    assert_eq!(err_code(&ow), None, "{ow}");
    assert_eq!(fs::read(&dst2)?, b"new\n");
    assert!(!src2.exists());
    let entries = journal_entries(&h)?;
    let move_begin =
        entries.iter().rev().find(|e| e["op"] == "fs.move" && e["phase"] == "begin").ok_or("move begin")?;
    assert_eq!(move_begin["to_cas"], true, "overwrite destination pre-image stored in CAS: {move_begin}");
    let miss = h.call("fs.move", &json!({"from": pstr(&h.work("nope"))?, "to": dst_s}))?;
    assert_eq!(err_code(&miss), Some("not_found"), "{miss}");

    let gone = h.work("not-there");
    let rm0 = h.call("fs.remove", &json!({"path": pstr(&gone)?}))?;
    assert_eq!(err_code(&rm0), None, "{rm0}");
    assert_eq!(rm0["removed"], false);
    assert_eq!(rm0["undoable"], false);
    assert!(rm0.get("seq").is_none(), "{rm0}");
    assert_eq!(rm0["untrusted"], json!(REMOVE_UNTRUSTED));

    let victim = h.work("victim.txt");
    fs::write(&victim, b"bye\n")?;
    let rmv = h.call("fs.remove", &json!({"path": pstr(&victim)?}))?;
    assert_eq!(err_code(&rmv), None, "{rmv}");
    assert_eq!(rmv["removed"], true);
    assert_eq!(rmv["undoable"], true);
    assert!(rmv["seq"].as_u64().is_some());
    assert!(!victim.exists());
    let entries = journal_entries(&h)?;
    let rm_begin =
        entries.iter().rev().find(|e| e["op"] == "fs.remove" && e["phase"] == "begin").ok_or("remove begin")?;
    assert_eq!(rm_begin["cas"], true);
    assert!(rm_begin.get("recursive").is_none());

    let edir = h.work("empty-dir");
    fs::create_dir(&edir)?;
    let rmd = h.call("fs.remove", &json!({"path": pstr(&edir)?}))?;
    assert_eq!(err_code(&rmd), None, "{rmd}");
    assert_eq!(rmd["removed"], true);
    assert_eq!(rmd["undoable"], false);
    assert!(!edir.exists());

    let tree = h.work("tree");
    fs::create_dir_all(tree.join("sub"))?;
    fs::write(tree.join("sub/f"), b"z")?;
    let bad = h.call("fs.remove", &json!({"path": pstr(&tree)?}))?;
    assert_eq!(err_code(&bad), Some("conflict"), "{bad}");
    assert_eq!(bad["error"]["detail"]["reason"], "not_empty");
    assert!(tree.exists());
    let rr = h.call("fs.remove", &json!({"path": pstr(&tree)?, "recursive": true}))?;
    assert_eq!(err_code(&rr), None, "{rr}");
    assert_eq!(rr["removed"], true);
    assert_eq!(rr["undoable"], false);
    assert!(!tree.exists());
    let entries = journal_entries(&h)?;
    let rec_begin = entries
        .iter()
        .rev()
        .find(|e| e["op"] == "fs.remove" && e["phase"] == "begin")
        .ok_or("recursive remove begin")?;
    assert_eq!(rec_begin["recursive"], true);
    assert_eq!(rec_begin["cas"], false);
    Ok(())
}

/// fs.write checks `if_match` before decoding or reading the old body:
/// binary and oversized files still answer 409 exists / 409 conflict with
/// the current sha256 (spec §15.4).
#[test]
fn write_if_match_checked_before_decode_and_size() -> R {
    let h = Harness::start()?;
    let binary = h.work("binary.bin");
    let raw = [0xFFu8, 0x00, 0xFE, 0x01];
    fs::write(&binary, raw)?;
    let binary_s = pstr(&binary)?;
    let binary_sha = sha256_hex(&raw);
    let exists = h.call("fs.write", &json!({"path": binary_s, "text": "x\n", "if_match": "absent"}))?;
    assert_eq!(err_code(&exists), Some("exists"), "{exists}");
    let stale = h.call("fs.write", &json!({"path": binary_s, "text": "x\n", "if_match": "0".repeat(64)}))?;
    assert_eq!(err_code(&stale), Some("conflict"), "{stale}");
    assert_eq!(stale["error"]["detail"]["sha256"], binary_sha.as_str());
    assert_eq!(fs::read(&binary)?, raw);
    let matching = h.call("fs.write", &json!({"path": binary_s, "text": "x\n", "if_match": binary_sha}))?;
    assert_eq!(err_code(&matching), Some("encoding_mismatch"), "{matching}");
    assert_eq!(fs::read(&binary)?, raw);

    let big = h.work("big.txt");
    let file = fs::OpenOptions::new().write(true).create_new(true).open(&big)?;
    file.set_len(ych_proto::fs::MAX_TEXT_FILE + 1)?;
    drop(file);
    let big_s = pstr(&big)?;
    let present = h.call("fs.write", &json!({"path": big_s, "text": "x\n", "if_match": "absent"}))?;
    assert_eq!(err_code(&present), Some("exists"), "{present}");
    let oversized = h.call("fs.write", &json!({"path": big_s, "text": "x\n"}))?;
    assert_eq!(err_code(&oversized), Some("too_large"), "{oversized}");
    let edit_present =
        h.call("fs.edit", &json!({"path": big_s, "if_match": "absent", "edits": [{"old": "a", "new": "b"}]}))?;
    assert_eq!(err_code(&edit_present), Some("exists"), "{edit_present}");
    Ok(())
}

/// A relative symlink target containing `..` resolves relative to the
/// canonical parent, not the lexical parent; writes and edits never
/// replace the link (spec §15.4, §14.6).
#[cfg(unix)]
#[test]
fn write_edit_follow_symlink_relative_to_canonical_parent() -> R {
    use std::os::unix::fs::symlink;
    let h = Harness::start()?;
    let dir = h.work("dir");
    let deep = h.work("other/deep");
    fs::create_dir_all(&dir)?;
    fs::create_dir_all(&deep)?;
    symlink("../other/deep", dir.join("linkdir"))?;
    symlink("../target.txt", deep.join("link"))?;
    let via = dir.join("linkdir/link");
    let expected = h.work("other/target.txt");
    let wrong = dir.join("target.txt");
    let via_s = pstr(&via)?;
    let w = h.call("fs.write", &json!({"path": via_s, "text": "one\n"}))?;
    assert_eq!(err_code(&w), None, "{w}");
    assert_eq!(w["path"], via_s, "result path stays lexical");
    assert_eq!(fs::read_to_string(&expected)?, "one\n", ".. resolves after the canonical parent");
    assert!(!wrong.exists(), "must not write to the lexical parent");
    assert!(fs::symlink_metadata(deep.join("link"))?.file_type().is_symlink(), "write must not replace the link");
    let e = h.call("fs.edit", &json!({"path": via_s, "edits": [{"old": "one", "new": "two"}]}))?;
    assert_eq!(err_code(&e), None, "{e}");
    assert_eq!(fs::read_to_string(&expected)?, "two\n");
    assert!(!wrong.exists());
    assert!(fs::symlink_metadata(deep.join("link"))?.file_type().is_symlink(), "edit must not replace the link");
    let read = h.call("fs.read", &json!({"path": via_s}))?;
    assert_eq!(err_code(&read), None, "{read}");
    assert_eq!(read["text"], "two\n");
    Ok(())
}

/// move/remove/mkdir journal canonical entry paths (canonical parent plus
/// final name), preserve terminal symlinks and treat alias spellings of
/// one path as the same file (spec §14.6, §15.9, §17.1).
#[cfg(unix)]
#[test]
fn move_remove_mkdir_use_canonical_entry_paths() -> R {
    use std::os::unix::fs::symlink;
    let h = Harness::start()?;
    let real = h.work("real");
    fs::create_dir_all(&real)?;
    let real_canon = fs::canonicalize(&real)?;
    let alias = h.work("alias");
    symlink("real", &alias)?;
    let canonical = |name: &str| real_canon.join(name).to_string_lossy().into_owned();

    let via_dir = alias.join("newdir");
    let via_dir_s = pstr(&via_dir)?;
    let mk = h.call("fs.mkdir", &json!({"path": via_dir_s, "mode": 0o700}))?;
    assert_eq!(err_code(&mk), None, "{mk}");
    assert_eq!(mk["path"], via_dir_s);
    assert!(real.join("newdir").is_dir());
    let entries = journal_entries(&h)?;
    let mk_begin = entries.iter().rev().find(|e| e["op"] == "fs.mkdir" && e["phase"] == "begin").ok_or("mkdir")?;
    assert_eq!(mk_begin["path"], canonical("newdir"));

    let victim = real.join("victim.txt");
    fs::write(&victim, b"bye\n")?;
    let rm = h.call("fs.remove", &json!({"path": pstr(&alias.join("victim.txt"))?}))?;
    assert_eq!(err_code(&rm), None, "{rm}");
    assert_eq!(rm["removed"], true);
    assert!(!victim.exists());
    let entries = journal_entries(&h)?;
    let rm_begin = entries.iter().rev().find(|e| e["op"] == "fs.remove" && e["phase"] == "begin").ok_or("remove")?;
    assert_eq!(rm_begin["path"], canonical("victim.txt"));

    let target = real.join("target.txt");
    fs::write(&target, b"keep\n")?;
    let link = real.join("victim_link");
    symlink("target.txt", &link)?;
    let rml = h.call("fs.remove", &json!({"path": pstr(&alias.join("victim_link"))?}))?;
    assert_eq!(err_code(&rml), None, "{rml}");
    assert_eq!(rml["removed"], true);
    assert!(fs::symlink_metadata(&link).is_err(), "the link itself is removed");
    assert_eq!(fs::read_to_string(&target)?, "keep\n", "remove must not follow the terminal link");
    let entries = journal_entries(&h)?;
    let rml_begin =
        entries.iter().rev().find(|e| e["op"] == "fs.remove" && e["phase"] == "begin").ok_or("remove link")?;
    assert_eq!(rml_begin["path"], canonical("victim_link"));

    let same = real.join("same.txt");
    fs::write(&same, b"same\n")?;
    let moves_before = journal_entries(&h)?.iter().filter(|e| e["op"] == "fs.move" && e["phase"] == "begin").count();
    let same_call = h.call("fs.move", &json!({"from": pstr(&alias.join("same.txt"))?, "to": pstr(&same)?}))?;
    assert_eq!(err_code(&same_call), None, "{same_call}");
    assert!(same_call.get("seq").is_none(), "same canonical path is a no-op: {same_call}");
    assert_eq!(fs::read_to_string(&same)?, "same\n");
    let moves_after = journal_entries(&h)?.iter().filter(|e| e["op"] == "fs.move" && e["phase"] == "begin").count();
    assert_eq!(moves_before, moves_after, "same-path move must not journal");

    let src = real.join("src.txt");
    let dst = real.join("dst.txt");
    fs::write(&src, b"src\n")?;
    fs::write(&dst, b"old\n")?;
    let mv = h.call(
        "fs.move",
        &json!({
            "from": pstr(&alias.join("src.txt"))?,
            "to": pstr(&alias.join("dst.txt"))?,
            "overwrite": true
        }),
    )?;
    assert_eq!(err_code(&mv), None, "{mv}");
    assert_eq!(fs::read_to_string(&dst)?, "src\n");
    let entries = journal_entries(&h)?;
    let mv_begin = entries.iter().rev().find(|e| e["op"] == "fs.move" && e["phase"] == "begin").ok_or("move")?;
    assert_eq!(mv_begin["path"], canonical("src.txt"));
    assert_eq!(mv_begin["to"], canonical("dst.txt"));
    assert_eq!(mv_begin["to_cas"], true);

    let move_target = real.join("move_target.txt");
    fs::write(&move_target, b"stay\n")?;
    let move_link = real.join("move_link");
    symlink("move_target.txt", &move_link)?;
    let new_link = real.join("moved_link");
    let mv_link =
        h.call("fs.move", &json!({"from": pstr(&alias.join("move_link"))?, "to": pstr(&alias.join("moved_link"))?}))?;
    assert_eq!(err_code(&mv_link), None, "{mv_link}");
    assert!(fs::symlink_metadata(&new_link)?.file_type().is_symlink(), "move moves the link itself");
    assert!(fs::symlink_metadata(&move_link).is_err());
    assert_eq!(fs::read_to_string(&move_target)?, "stay\n");
    let entries = journal_entries(&h)?;
    let mvl_begin = entries.iter().rev().find(|e| e["op"] == "fs.move" && e["phase"] == "begin").ok_or("move link")?;
    assert_eq!(mvl_begin["path"], canonical("move_link"));
    assert_eq!(mvl_begin["to"], canonical("moved_link"));
    Ok(())
}
