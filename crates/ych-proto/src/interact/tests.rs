//! Rev 4 contract checks (W0-04).

use serde_json::{from_value, json, to_value};

use super::*;
use crate::{ExecArgs, JobResult, ops};

fn err<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> String {
    from_value::<T>(v).err().map(|e| e.to_string()).unwrap_or_default()
}

#[test]
fn stdin_forms() -> Result<(), serde_json::Error> {
    assert_eq!(from_value::<Stdin>(json!("null"))?, Stdin::Mode(StdinMode::Null));
    assert_eq!(from_value::<Stdin>(json!("pipe"))?, Stdin::Mode(StdinMode::Pipe));
    assert_eq!(from_value::<Stdin>(json!({"text": "a\n"}))?, Stdin::Text(StdinText { text: "a\n".into() }));
    for v in [json!("pipe"), json!({"text": "x"})] {
        assert_eq!(to_value(from_value::<Stdin>(v.clone())?)?, v);
    }
    assert!(from_value::<Stdin>(json!("tty")).is_err());
    assert!(from_value::<Stdin>(json!(1)).is_err());
    // An unknown key inside {text} stays an unknown-field error (spec §5.4).
    assert!(err::<Stdin>(json!({"text": "a", "bogus": 1})).starts_with("unknown field `bogus`"));
    Ok(())
}

#[test]
fn exec_rev4_fields() -> Result<(), serde_json::Error> {
    let v = json!({"sh": "cat", "stdin": "pipe"});
    let args: ExecArgs = from_value(v.clone())?;
    assert_eq!(args.stdin, Some(Stdin::Mode(StdinMode::Pipe)));
    assert_eq!(to_value(&args)?, v);
    let args: ExecArgs = from_value(json!({"argv": ["htop"], "pty": {"cols": 100}}))?;
    assert_eq!(args.pty, Some(PtySize { cols: Some(100), rows: None }));
    assert!(err::<ExecArgs>(json!({"sh": "x", "pty": {"rowz": 1}})).starts_with("unknown field `rowz`"));
    // Older requests are unchanged.
    assert_eq!(to_value(from_value::<ExecArgs>(json!({"sh": "true"}))?)?, json!({"sh": "true"}));
    Ok(())
}

#[test]
fn job_result_rev4_fields() -> Result<(), serde_json::Error> {
    let mut v = json!({
        "job":"j1", "state":"awaiting_input", "t":{"start":1,"dur_ms":0},
        "cwd":"/", "session":"main", "untrusted":["out.view","prompt.text"],
        "out":{"stdout_bytes":0,"stderr_bytes":0,"lines":0,"cursor":0,
               "oldest_cursor":0,"truncated":false,"view":""},
        "input":{"mode":"pipe","open":true,"queued":0},
        "prompt":{"text":"Continue? [y/N]","kind":"confirm","since_ms":1200}
    });
    let r: JobResult = from_value(v.clone())?;
    assert_eq!(r.input, Some(JobInput { mode: InputMode::Pipe, open: true, queued: 0 }));
    assert_eq!(r.prompt.as_ref().map(|p| p.kind), Some(PromptKind::Confirm));
    assert_eq!(to_value(&r)?, v);
    v.as_object_mut().map(|o| (o.remove("input"), o.remove("prompt")));
    assert_eq!(to_value(from_value::<JobResult>(v.clone())?)?, v);
    Ok(())
}

#[test]
fn input_items() -> Result<(), serde_json::Error> {
    let item = |v| from_value::<InputItem>(v);
    assert_eq!(item(json!({"text": "y"}))?.kind(), Ok(InputKind::Text("y")));
    assert_eq!(item(json!({"line": "y"}))?.kind(), Ok(InputKind::Line("y")));
    assert_eq!(item(json!({"secret": "db_pw-1"}))?.kind(), Ok(InputKind::Secret("db_pw-1")));
    assert_eq!(item(json!({"key": "C-c"}))?.kind(), Ok(InputKind::Key("C-c")));
    assert_eq!(item(json!({"eof": true}))?.kind(), Ok(InputKind::Eof));
    for bad in [
        json!({}),
        json!({"text": "a", "line": "b"}),
        json!({"eof": false}),
        json!({"secret": "a/b"}),
        json!({"secret": ""}),
        json!({"key": "Return"}),
    ] {
        assert!(item(bad.clone())?.kind().is_err(), "{bad}");
    }
    assert!(err::<InputItem>(json!({"txt": "a"})).starts_with("unknown field `txt`"));
    // A field given as null is invalid, not absent (spec §12.9).
    for bad in [json!({"text": "a", "eof": null}), json!({"line": null}), json!({"key": "Enter", "secret": null})] {
        assert!(item(bad.clone()).is_err(), "{bad}");
    }
    assert!(err::<JobInputArgs>(json!({"job": "j1", "items": [], "x": 1})).starts_with("unknown field `x`"));
    assert_eq!(InputKind::Secret("s").name(), "secret");
    Ok(())
}

#[test]
fn key_names() {
    for k in ["Enter", "BSpace", "PageDown", "F1", "F9", "F12", "C-a", "C-z"] {
        assert!(is_input_key(k), "{k}");
    }
    for k in ["F0", "F13", "F01", "F+1", "F+12", "F 1", "F1 ", "C-A", "C-", "C-ab", "M-x", "enter", ""] {
        assert!(!is_input_key(k), "{k}");
    }
}

#[test]
fn wait_conditions() -> Result<(), serde_json::Error> {
    let cond = |v| from_value::<WaitCond>(v);
    assert_eq!(cond(json!({"tcp": "127.0.0.1:80"}))?.kind(), Ok(CondKind::Tcp("127.0.0.1:80")));
    assert_eq!(
        cond(json!({"http": "http://x/", "status": [200, 204]}))?.kind(),
        Ok(CondKind::Http { url: "http://x/", status: Some(&[200, 204][..]) })
    );
    assert_eq!(
        cond(json!({"file": "a.log", "grep": "ready"}))?.kind(),
        Ok(CondKind::File { path: "a.log", exists: true, grep: Some("ready") })
    );
    assert_eq!(cond(json!({"job": "j3"}))?.kind(), Ok(CondKind::Job { job: "j3", grep: None }));
    assert_eq!(cond(json!({"pid": 42}))?.kind(), Ok(CondKind::Pid(42)));
    for bad in [
        json!({}),
        json!({"tcp": "a:1", "pid": 1}),
        json!({"tcp": "a:1", "status": [200]}),
        json!({"job": "j1", "exists": true}),
        json!({"pid": 1, "grep": "x"}),
        json!({"file": "a", "exists": false, "grep": "x"}),
        json!({"http": "http://x/", "status": []}),
        json!({"http": "http://x/", "status": [99]}),
    ] {
        assert!(cond(bad.clone())?.kind().is_err(), "{bad}");
    }
    assert!(err::<WaitCond>(json!({"port": 80})).starts_with("unknown field `port`"));
    // A field given as null is invalid, not absent (spec §19).
    for bad in [json!({"tcp": "a:1", "status": null}), json!({"job": "j1", "grep": null}), json!({"pid": null})] {
        assert!(cond(bad.clone()).is_err(), "{bad}");
    }
    let r = WaitResult { met: false, index: None, conditions: vec![], elapsed_ms: 5, untrusted: vec![] };
    assert_eq!(to_value(&r)?, json!({"met": false, "conditions": [], "elapsed_ms": 5, "untrusted": []}));
    Ok(())
}

#[test]
fn screen_result_uses_final() -> Result<(), serde_json::Error> {
    let r = JobScreenResult {
        job: "j1".into(),
        state: JobState::Exited,
        cols: 80,
        rows: 24,
        cursor: Cursor { x: 0, y: 3 },
        alt_screen: false,
        text: "$".into(),
        truncated: false,
        final_: true,
        untrusted: vec!["text".into()],
    };
    let v = to_value(&r)?;
    assert_eq!(v["final"], json!(true));
    assert!(v.get("final_").is_none());
    Ok(())
}

#[test]
fn p3_ops_registered() {
    for (name, effects) in
        [("job.input", ops::Effects::Mutate), ("job.screen", ops::Effects::Read), ("wait", ops::Effects::Read)]
    {
        let op = ops::lookup(name).expect("missing P3 op");
        assert_eq!(op.effects, effects, "{name}");
        assert_eq!(op.since, "P3");
        assert_eq!(op.methods, ["POST"]);
        assert_eq!(op.binary, ops::Binary::No);
    }
    assert_eq!(crate::REV, 4);
}

#[test]
fn screen_context_and_history_limit() {
    // ⌈65536 / 19⌉ + 1, ⌈65536 / 119⌉ + 1, ⌈65536 / 499⌉ + 1 (spec §12.11 "Context").
    assert_eq!(screen_context_rows(20), 3451);
    assert_eq!(screen_context_rows(120), 552);
    assert_eq!(screen_context_rows(500), 133);
    assert_eq!(tmux_history_limit(120), 2552);
    // Every column count of the range gives enough rows for 64 KiB of wrapped text.
    for cols in PTY_COLS {
        assert!(u64::from(screen_context_rows(cols) - 1) * u64::from(cols - 1) >= u64::from(SCREEN_CONTEXT_BYTES));
    }
    assert_eq!(TMUX_MIN_VERSION, (3, 2));
}
