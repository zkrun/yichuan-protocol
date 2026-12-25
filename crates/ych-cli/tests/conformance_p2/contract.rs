/// Every P2 op is registered with the effects spec §15–§17 assigns.
#[test]
fn p2_ops_registered() {
    use ych_proto::{Binary, Effects, ops::lookup};
    for (name, effects, binary) in [
        ("host.info", Effects::Read, Binary::No),
        ("job.lines", Effects::Read, Binary::No),
        ("fs.stat", Effects::Read, Binary::No),
        ("fs.list", Effects::Read, Binary::No),
        ("fs.read", Effects::Read, Binary::No),
        ("fs.read_bytes", Effects::Read, Binary::Response),
        ("fs.hash", Effects::Read, Binary::No),
        ("fs.write", Effects::Mutate, Binary::No),
        ("fs.edit", Effects::Mutate, Binary::No),
        ("fs.move", Effects::Mutate, Binary::No),
        ("fs.remove", Effects::Idempotent, Binary::No),
        ("fs.mkdir", Effects::Idempotent, Binary::No),
        ("put.begin", Effects::Idempotent, Binary::No),
        ("put.chunk", Effects::Idempotent, Binary::Request),
        ("put.commit", Effects::Idempotent, Binary::No),
        ("put.abort", Effects::Idempotent, Binary::No),
        ("hist.list", Effects::Read, Binary::No),
        ("hist.get", Effects::Read, Binary::No),
        ("undo", Effects::Mutate, Binary::No),
        ("op.get", Effects::Read, Binary::No),
        ("journal.verify", Effects::Read, Binary::No),
    ] {
        let op = lookup(name).unwrap_or_else(|| panic!("{name} missing from OP_SPECS"));
        assert_eq!((op.effects, op.binary, op.since), (effects, binary, "P2"), "{name}");
        assert_eq!(op.methods, ["POST"], "{name}");
    }
    // Rev 3 introduced these ops; later revisions only add (rev 4: W0-04).
    const { assert!(ych_proto::REV >= 3) };
}

/// The exported `untrusted` lists match the spec §14.5 table.
#[test]
fn untrusted_constants() {
    use ych_proto::{fs::*, hist::*, machine::INFO_UNTRUSTED, xfer::*};
    assert_eq!(STAT_UNTRUSTED, ["path", "link"]);
    assert_eq!(LIST_UNTRUSTED, ["path", "entries[].name", "next"]);
    assert_eq!(READ_UNTRUSTED, ["path", "text"]);
    assert_eq!(EDIT_UNTRUSTED, ["path", "diff"]);
    assert_eq!(MOVE_UNTRUSTED, ["from", "to"]);
    for one in [
        HASH_UNTRUSTED,
        WRITE_UNTRUSTED,
        REMOVE_UNTRUSTED,
        MKDIR_UNTRUSTED,
        BEGIN_UNTRUSTED,
        COMMIT_UNTRUSTED,
        UNDO_UNTRUSTED,
    ] {
        assert_eq!(one, ["path"]);
    }
    let hist: Vec<String> = ["by", "path", "to", "cmd", "note"].iter().map(|f| format!("entries[].{f}")).collect();
    assert_eq!(HIST_LIST_UNTRUSTED, hist.iter().map(String::as_str).collect::<Vec<_>>());
    let get: Vec<String> =
        ["by", "auth", "path", "to", "cmd", "note"].iter().map(|f| format!("entries[].{f}")).collect();
    assert_eq!(HIST_GET_UNTRUSTED, get.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(
        INFO_UNTRUSTED,
        [
            "host",
            "os.name",
            "os.kernel",
            "os.arch",
            "disks.items[].mount",
            "disks.items[].fs",
            "listeners.items[].addr",
            "listeners.items[].process",
            "failed_units.items[]",
            "errors.items[].text",
            "notes.items[]",
        ]
    );
    assert_eq!(ych_proto::LINES_UNTRUSTED, ["lines[].text"]);
}

/// New error codes map to the statuses in spec §5.5 and are not retryable.
#[test]
fn p2_error_codes() {
    use ych_proto::ErrorCode::*;
    for (code, name, status) in [
        (UnknownPlaceholder, "unknown_placeholder", 400),
        (HostMismatch, "host_mismatch", 409),
        (EncodingMismatch, "encoding_mismatch", 422),
        (Locked, "locked", 423),
    ] {
        assert_eq!(serde_json::to_value(code).ok(), Some(serde_json::json!(name)));
        assert_eq!(code.http_status(), status, "{name}");
        assert!(!code.retry(), "{name}");
    }
}

/// Request types reject unknown fields; results tolerate them (spec §5.4).
#[test]
fn p2_requests_strict() {
    use serde_json::{from_value, json};
    use ych_proto::{fs::*, hist::*, machine::*, xfer::*};
    let x = json!({"path": "a", "bogus": 1});
    assert!(from_value::<FsReadArgs>(x.clone()).is_err());
    assert!(from_value::<FsEditArgs>(json!({"path":"a","edits":[{"old":"a","new":"b","alll":true}]})).is_err());
    assert!(from_value::<FsWriteArgs>(json!({"path":"a","text":"","bogus":1})).is_err());
    assert!(from_value::<PutBeginArgs>(json!({"path":"a","size":1,"sha256":"x","bogus":1})).is_err());
    assert!(from_value::<PutChunkQuery>(json!({"xfer":"x","index":0,"bogus":1})).is_err());
    assert!(from_value::<UndoArgs>(json!({"seq":1,"bogus":1})).is_err());
    assert!(from_value::<OpGetArgs>(json!({"key":"k","bogus":1})).is_err());
    assert!(from_value::<HostInfoArgs>(json!({"bogus":1})).is_err());
    assert!(from_value::<ych_proto::JobLinesArgs>(json!({"job":"j1","grp":"x"})).is_err());
    assert!(from_value::<FsStatArgs>(x).is_err());
    let read: FsReadResult = from_value(json!({
        "path":"/a","encoding":"gbk","bom":false,"eol":"crlf","size":3,"sha256":"00",
        "total_lines":1,"from":1,"to":1,"truncated":false,"text":"x",
        "redactions":[{"id":"3f9a","line":1}],"untrusted":["path","text"],"future":1
    }))
    .map_err(|e| e.to_string())
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((read.encoding, read.eol), (TextEncoding::Gbk, Eol::Crlf));
    let who: ych_proto::WhoamiResult =
        from_value(json!({"host":"t","proto":"ych/1","rev":3,"host_id":"0123456789abcdef0123456789abcdef"}))
            .unwrap_or_else(|e| panic!("{e}"));
    assert!(who.host_id.as_deref().is_some_and(ych_proto::is_host_id));
}
