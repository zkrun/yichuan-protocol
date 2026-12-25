use super::*;

#[test]
fn env_zero_parsing() {
    let map = parse_env_zero(b"A=1\0B=two words\0EMPTY=\0").expect("parse");
    assert_eq!(map.get("A").map(String::as_str), Some("1"));
    assert_eq!(map.get("B").map(String::as_str), Some("two words"));
    assert_eq!(map.get("EMPTY").map(String::as_str), Some(""));
    assert!(parse_env_zero(b"").expect("empty env").is_empty());
    for bad in [&b"A=1"[..], b"A=1\0\0", b"=1\0", b"NOEQUALS\0"] {
        assert!(parse_env_zero(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn shell_managed_vars_are_ignored() {
    let launch = BTreeMap::from([
        ("PATH".to_owned(), "/bin".to_owned()),
        ("PS1".to_owned(), "$ ".to_owned()),
        ("PS2".to_owned(), "> ".to_owned()),
        ("SHLVL".to_owned(), "1".to_owned()),
    ]);
    // bash unsets PS1/PS2 in non-interactive mode; that is not a script change.
    let cap = Capture { cwd: "/tmp".into(), env: BTreeMap::from([("PATH".to_owned(), "/bin".to_owned())]) };
    assert!(env_delta(&cap, &launch).is_empty());
    // A script changing PS1 must not stick either, but PATH still does.
    let cap = Capture {
        cwd: "/tmp".into(),
        env: BTreeMap::from([("PATH".to_owned(), "/venv/bin".to_owned()), ("PS1".to_owned(), "x".to_owned())]),
    };
    assert_eq!(env_delta(&cap, &launch).into_keys().collect::<Vec<_>>(), ["PATH"]);
}

#[test]
fn names_must_not_be_paths() {
    assert!(validate_name("main").is_ok() && validate_name("测试 会话").is_ok());
    for bad in ["", ".", "..", "../x", "a/b", "a\\b", "a\0b"] {
        assert!(validate_name(bad).is_err(), "{bad:?}");
    }
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "ych-session-test-{}-{}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create temp root");
    root
}

fn seed(store: &SessionStore, rec: SessionRecord) {
    store.save(&BTreeMap::from([(rec.name.clone(), rec)])).expect("seed store");
}

fn record(name: &str, generation: &str, cwd: &str, base_env: BTreeMap<String, String>) -> SessionRecord {
    SessionRecord {
        name: name.into(),
        generation: generation.into(),
        cwd: cwd.into(),
        shell: "bash".into(),
        base_env,
        overrides: BTreeMap::new(),
    }
}

fn write_capture(job_dir: &Path, cwd: &str, env: &[(&str, &str)]) {
    std::fs::create_dir_all(job_dir).expect("job dir");
    let mut bytes = cwd.as_bytes().to_vec();
    bytes.push(0);
    for (k, v) in env {
        bytes.extend_from_slice(format!("{k}={v}\0").as_bytes());
    }
    std::fs::write(shellwrap::sticky_path(job_dir), bytes).expect("write capture");
}

fn utf8(p: &Path) -> String {
    p.to_str().expect("utf8").to_owned()
}

#[test]
fn set_patches_atomically_and_normalizes() {
    let root = temp_root();
    let store = SessionStore::new(&root).expect("store");
    let home = root.join("home");
    let sub = home.join("sub");
    std::fs::create_dir_all(&sub).expect("dirs");
    seed(&store, record("s", "g1", &utf8(&home), BTreeMap::from([("PATH".into(), "/bin".into())])));
    assert_eq!(store.get("missing").expect_err("absent").error.code, ErrorCode::NotFound);

    let set = |cwd: Option<&str>, env: Option<BTreeMap<String, Option<String>>>| SessionSetArgs {
        name: "s".into(),
        cwd: cwd.map(str::to_owned),
        env,
    };
    let env = BTreeMap::from([
        ("FOO".to_owned(), Some("one".to_owned())),
        ("BAR".to_owned(), None),
        ("PATH".to_owned(), Some("/bin".to_owned())),
    ]);
    let snap = store.set(&set(Some("sub"), Some(env)), &home).expect("set");
    assert_eq!(snap.cwd, utf8(&sub));
    assert_eq!(snap.env, ["FOO"], "base-equal overrides and removals of absent vars are not deltas");
    assert!(snap.untrusted.contains(&"cwd".to_owned()));

    // Invalid cwd leaves the record untouched.
    let bad = store.set(&set(Some("nope"), None), &home).expect_err("bad cwd");
    assert_eq!(bad.error.code, ErrorCode::BadRequest);
    assert_eq!(store.get("s").expect("get").cwd, utf8(&sub));

    // Null removes a base variable (recorded) and drops plain overrides.
    let remove = BTreeMap::from([("PATH".to_owned(), None), ("FOO".to_owned(), None)]);
    let snap = store.set(&set(None, Some(remove)), &home).expect("remove");
    assert_eq!(snap.env, ["PATH"]);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn sticky_merge_is_generation_checked_and_idempotent() {
    let root = std::fs::canonicalize(temp_root()).expect("canonical temp root");
    let store = SessionStore::new(&root).expect("store");
    let (home, dest, dest2) = (root.join("home"), root.join("dest"), root.join("dest2"));
    for dir in [&home, &dest, &dest2] {
        std::fs::create_dir_all(dir).expect("dirs");
    }
    let base = BTreeMap::from([("PATH".to_owned(), "/bin".to_owned()), ("KEEP".to_owned(), "old".to_owned())]);
    seed(&store, record("s", "g1", &utf8(&home), base.clone()));
    let job_dir = root.join("job");
    let mut launch_env = base.clone();
    launch_env.insert("KEEP".into(), "old".into());
    let ctx = StickyContext {
        session: "s".into(),
        generation: "g1".into(),
        launch_cwd: utf8(&home),
        launch_env,
        job_dir: job_dir.clone(),
    };
    let capture = |cwd: &Path, env: &[(&str, &str)]| write_capture(&job_dir, &utf8(cwd), env);
    capture(&dest, &[("PATH", "/bin"), ("EXPORTED", "value"), ("SHLVL", "2"), ("PS1", "x")]);
    let sticky = store.commit_sticky(&ctx).expect("sticky committed");
    assert_eq!(sticky.cwd, utf8(&dest));
    assert_eq!(sticky.env, ["EXPORTED", "KEEP"]);
    assert!(!shellwrap::sticky_path(&job_dir).exists(), "capture with values must be removed after reading");
    let rec = store.load().expect("load").remove("s").expect("record");
    assert_eq!(rec.cwd, utf8(&dest));
    assert_eq!(rec.overrides.get("EXPORTED"), Some(&Some("value".to_owned())));
    assert_eq!(rec.overrides.get("KEEP"), Some(&None));
    assert!(!rec.overrides.contains_key("SHLVL") && !rec.overrides.contains_key("PS1"));

    // Replaying the job's capture after the session moved on changes nothing.
    let moved = SessionSetArgs {
        name: "s".into(),
        cwd: Some(utf8(&home)),
        env: Some(BTreeMap::from([("EXPORTED".to_owned(), Some("changed".to_owned()))])),
    };
    assert_eq!(store.set(&moved, &home).expect("move").cwd, utf8(&home));
    capture(&dest, &[("PATH", "/bin"), ("EXPORTED", "value")]);
    assert!(store.commit_sticky(&ctx).is_none());
    let rec = store.load().expect("load").remove("s").expect("record");
    assert_eq!(rec.cwd, utf8(&home));
    assert_eq!(rec.overrides.get("EXPORTED"), Some(&Some("changed".to_owned())));

    // Closing the session: a late update must not recreate it.
    assert!(store.close("s").expect("close").closed);
    capture(&dest, &[("PATH", "/bin"), ("EXPORTED", "value")]);
    assert!(store.commit_sticky(&ctx).is_none());
    assert!(store.get("s").is_err(), "late update recreated a closed session");

    // A replacement with the same name has another generation and stays untouched.
    seed(&store, record("s", "g2", &utf8(&home), base));
    capture(&dest2, &[("PATH", "/bin"), ("EXPORTED", "new")]);
    assert!(store.commit_sticky(&ctx).is_none(), "old generation modified replacement");
    let rec = store.load().expect("load").remove("s").expect("record");
    assert_eq!((rec.generation.as_str(), rec.cwd.as_str()), ("g2", home.to_str().expect("utf8")));
    assert!(rec.overrides.is_empty());

    // Malformed capture: no commit, and the file is still removed.
    std::fs::write(shellwrap::sticky_path(&job_dir), b"\0PATH=/bin\0").expect("bad capture");
    assert!(store.commit_sticky(&ctx).is_none());
    assert!(!shellwrap::sticky_path(&job_dir).exists());
    let _ = std::fs::remove_dir_all(&root);
}
