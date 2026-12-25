//! Rev 4 contract checks that pass with the W0-04 scaffolding alone.

use serde_json::json;

use crate::p2_harness::{Harness, R, err_code};

/// §5.4 + §12.9: an unknown key inside `stdin: {text}` is `unknown_field`,
/// not a generic bad request, and nothing is launched.
#[test]
fn exec_stdin_text_unknown_field() -> R {
    let h = Harness::start()?;
    let v = h.call("exec", &json!({"sh": "true", "stdin": {"text": "a", "bogus": 1}}))?;
    assert_eq!(err_code(&v), Some("unknown_field"), "{v}");
    assert_eq!(v["error"]["detail"]["field"], "bogus");
    let v = h.call("exec", &json!({"sh": "true", "pty": {"rowz": 3}}))?;
    assert_eq!(err_code(&v), Some("unknown_field"), "{v}");
    assert_eq!(v["error"]["detail"]["field"], "rowz");
    assert_eq!(h.call("job.list", &json!({}))?["jobs"], json!([]));
    Ok(())
}

/// §12.9, §12.12: `pty` with `stdin` or `keep_background`, and sizes out of
/// range, are `400 bad_request` before any job exists.
#[test]
fn exec_pty_combinations_refused() -> R {
    let h = Harness::start()?;
    for args in [
        json!({"argv": ["true"], "pty": {}, "stdin": "pipe"}),
        json!({"argv": ["true"], "pty": {}, "stdin": "null"}),
        json!({"argv": ["true"], "pty": {}, "keep_background": true}),
        json!({"argv": ["true"], "pty": {"cols": 19}}),
        json!({"argv": ["true"], "pty": {"cols": 501}}),
        json!({"argv": ["true"], "pty": {"rows": 4}}),
        json!({"argv": ["true"], "pty": {"rows": 201}}),
    ] {
        let v = h.call("exec", &args)?;
        assert_eq!(err_code(&v), Some("bad_request"), "{args} → {v}");
    }
    assert_eq!(h.call("job.list", &json!({}))?["jobs"], json!([]));
    Ok(())
}

/// §5.7, §5.10: `job.input` is `mutate`, so a request without
/// `Idempotency-Key` is `400 bad_request` before its body is decoded: a
/// valid body and a body that is not even JSON get the same answer.
#[test]
fn job_input_requires_idempotency_key() -> R {
    let h = Harness::start_with(crate::p2_harness::Opts { bearer: true, ..Default::default() })?;
    let tok_file = h.host_dir().join("p3.token");
    let out = h.ych_local(&["token", "new", "p3c", "--out", tok_file.to_str().ok_or("path")?])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let token = std::fs::read_to_string(&tok_file)?.trim().to_owned();
    let port = h.bearer_port.ok_or("bearer port")?;
    let auth = format!("Bearer {token}");
    let headers = [("Authorization", auth.as_str()), ("Content-Type", "application/json")];
    for body in [&br#"{"job":"j1","items":[{"line":"y"}]}"#[..], &b"{not json"[..]] {
        let resp = crate::p2_harness::http_plain(port, "POST", "/v1/job.input", &headers, body)?;
        assert_eq!(resp.status, 400, "{}", String::from_utf8_lossy(body));
        let v = resp.json()?;
        assert_eq!(err_code(&v), Some("bad_request"), "{v}");
        assert!(v["error"]["msg"].as_str().unwrap_or_default().contains("Idempotency-Key"), "{v}");
    }
    Ok(())
}

/// §8: whoami and hello report the revision (rev 4: W0-04, rev 5: `pair`).
#[test]
fn revision_five() -> R {
    let h = Harness::start()?;
    assert_eq!(h.call("whoami", &json!({}))?["rev"], 5);
    assert_eq!(h.call("hello", &json!({}))?["rev"], 5);
    Ok(())
}
