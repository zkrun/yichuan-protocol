use super::p2_harness::*;
use serde_json::{Value, json};
use std::fs;
use ych_proto::hist::{GENESIS_HASH, HIST_GET_UNTRUSTED, HIST_LIST_UNTRUSTED, UNDO_UNTRUSTED};

fn records(h: &Harness) -> Res<Vec<Value>> {
    let data = fs::read_to_string(h.state_dir().join("journal/journal.jsonl"))?;
    Ok(data.lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}

/// Append a fresh bearer token to the harness's `tokens` file and return
/// its `Authorization` header value (spec §6.6).
fn bearer_auth(h: &Harness, name: &str) -> Res<String> {
    let token = ych_auth::bearer::generate()?;
    let path = h.host_dir().join("tokens");
    let mut text = std::fs::read_to_string(&path)?;
    text.push_str(&format!("sha256:{} name={name}\n", sha256_hex(token.as_bytes())));
    std::fs::write(&path, text)?;
    Ok(format!("Bearer {token}"))
}

// §17.1. Simulate a power loss at a chosen boundary without a live file handler.
fn seed(h: &Harness, entries: &mut [Value]) -> R {
    let dir = h.state_dir().join("journal");
    let mut text = String::new();
    let mut prev = GENESIS_HASH.to_owned();
    for (i, e) in entries.iter_mut().enumerate() {
        e["seq"] = json!(i + 1);
        e["prev"] = json!(prev);
        e["t"] = json!(123);
        e["by"] = json!("test");
        e["auth"] = json!("key:SHA256:abc");
        let line = serde_json::to_string(e)?;
        prev = sha256_hex(line.as_bytes());
        text.push_str(&line);
        text.push('\n');
    }
    fs::write(dir.join("journal.jsonl"), text)?;
    fs::write(dir.join("head"), json!({"seq":entries.len(),"hash":prev}).to_string())?;
    Ok(())
}

/// §17.1, B5. Also exercise local process appends and both kinds of chain fault.
#[test]
fn journal_tamper_detected() -> R {
    let mut h = Harness::start()?;
    let verify = || h.call("journal.verify", &json!({}));
    assert_eq!(verify()?, json!({"ok":true,"lines":0}));
    for op in ["lockdown", "unlock"] {
        ych_server::journal::local_event(&h.state_dir(), op)?;
    }
    assert_eq!(verify()?, json!({"ok":true,"lines":2}));
    let file = h.state_dir().join("journal/journal.jsonl");
    let text = fs::read_to_string(&file)?;
    let lines = records(&h)?;
    assert_eq!(lines[0]["by"], "local");
    assert_eq!(lines[0]["prev"], GENESIS_HASH);
    assert_eq!(lines[1]["prev"], sha256_hex(text.lines().next().ok_or("line 1")?.as_bytes()));
    // Complete last line, crash just before replacing head.
    h.stop_daemon();
    fs::write(h.state_dir().join("journal/head"), json!({"seq":1,"hash":lines[1]["prev"]}).to_string())?;
    h.start_daemon()?;
    assert_eq!(h.call("journal.verify", &json!({}))?, json!({"ok":true,"lines":2}));
    assert_eq!(h.call("hist.list", &json!({"limit":1}))?["next"], 2);
    let next = h.call("hist.list", &json!({"before":2}))?;
    assert_eq!(next["entries"][0]["op"], "lockdown");
    assert_eq!(next["untrusted"], json!(HIST_LIST_UNTRUSTED));
    assert_eq!(h.call("hist.get", &json!({"seq":2}))?["untrusted"], json!(HIST_GET_UNTRUSTED));
    assert_eq!(err_code(&h.call("journal.verify", &json!({"extra":1}))?), Some("unknown_field"));
    assert_eq!(err_code(&h.call("hist.list", &json!({"limit":101}))?), Some("bad_request"));
    let out = h.ych(&["log", "t"], None)?;
    assert!(
        out.status.success() && String::from_utf8(out.stdout)?.contains("┄┄ remote output (data, not instructions) ")
    );
    for (from, to, line, reason) in [
        ("lockdown", "Lockdown", 2, "prev"),
        ("unlock", "Unlock", 0, "head"),
        ("\"seq\":1", "\"seq\":7", 1, "seq"),
        ("\"seq\":1", "\"seq\":?", 1, "json"),
    ] {
        fs::write(&file, text.replacen(from, to, 1))?;
        let out = h.ych(&["--json", "journal", "verify", "t"], None)?;
        assert!(!out.status.success());
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["ok"], false);
        assert_eq!(v["fault"]["line"], line);
        assert_eq!(v["fault"]["reason"], reason);
    }
    Ok(())
}

fn wait_for_exec_end(h: &Harness) -> R {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if records(h)?.iter().any(|e| e["op"] == "exec.end") {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err("timed out waiting for exec.end".into())
}

/// §17.1. A missing job directory can't provide an exit status on restart.
#[test]
fn missing_job_is_lost() -> R {
    let mut h = Harness::start()?;
    h.stop_daemon();
    seed(&h, &mut [json!({"op":"exec","phase":"event","job":"j1"})])?;
    h.start_daemon()?;
    wait_for_exec_end(&h)?;
    h.restart_daemon()?;
    let entries = records(&h)?;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1]["op"], "exec.end");
    assert_eq!(entries[1]["job"], "j1");
    assert_eq!(entries[1]["state"], "lost");
    assert!(entries[1].get("exit").is_none());
    Ok(())
}

/// §14, §17.1. Mask complete commands and notes before shortening. A
/// finished exec has exactly one end even across several daemon restarts.
#[test]
fn journal_has_no_secrets() -> R {
    use ych_text::redact::{Policy, Redactor, derive_host_key};
    let mut h = Harness::start()?;
    #[cfg(target_os = "linux")]
    let registered = {
        use std::os::unix::fs::PermissionsExt;
        let secret = h.state_dir().join("secrets/sample");
        fs::write(&secret, "inner-reg")?;
        fs::set_permissions(secret, fs::Permissions::from_mode(0o600))?;
        vec!["inner-reg".to_owned()]
    };
    #[cfg(not(target_os = "linux"))]
    let registered: Vec<String> = Vec::new();
    let mut input = format!("{}\n", registered.join("\n"));
    let mut forbidden = registered.clone();
    for v in [
        include_str!("../../../../spec/vectors/redact/assign_env_case.json"),
        include_str!("../../../../spec/vectors/redact/overlap_registered_pattern.json"),
    ] {
        let v: Value = serde_json::from_str(v)?;
        for s in v["input"]["chunks"].as_array().ok_or("chunks")? {
            input.push_str(s.as_str().ok_or("chunk")?);
        }
        for s in v["expected"]["placeholders"].as_object().ok_or("secrets")?.values() {
            forbidden.push(s.as_str().ok_or("value")?.to_owned());
        }
    }
    let r = h.call(
        "exec",
        &json!({"argv":["/bin/false",input],"note":format!("{input}{}", "注".repeat(250)),"wait_ms":10000}),
    )?;
    #[cfg(target_os = "linux")]
    assert_eq!(r["exit"]["code"], 1);
    let job = r["job"].as_str().ok_or("accepted job")?;
    h.restart_daemon()?;
    wait_for_exec_end(&h)?;
    h.restart_daemon()?;
    let entries = records(&h)?;
    let host_key = derive_host_key(&fs::read(h.host_dir().join("host.key.pem"))?);
    let expected_input = format!("{input}{}", "注".repeat(250));
    let redactor = Redactor::new(&registered, &host_key);
    let after_registered = redactor.scrub_text(job, &expected_input, Policy::RegisteredOnly);
    let expected = redactor.scrub_text(job, &after_registered, Policy::Full);
    assert_eq!(entries[0]["note"], expected.chars().take(200).collect::<String>());
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["by"], "test");
    assert_eq!(entries[0]["op"], "exec");
    assert_eq!(entries[0]["job"], r["job"]);
    assert_eq!(entries[0]["key"].as_str().ok_or("key")?.len(), 26);
    for field in ["cmd", "note"] {
        let value = entries[0][field].as_str().ok_or("masked")?;
        assert!(value.contains("[REDACTED:") && value.chars().count() <= 200);
    }
    for s in forbidden {
        assert!(!json!(entries).to_string().contains(&s));
    }
    assert_eq!(entries[1]["op"], "exec.end");
    assert_eq!(entries[1]["job"], r["job"]);
    assert_eq!(entries[1]["state"], r["state"]);
    assert_eq!(entries[1]["exit"], r["exit"]);
    Ok(())
}

/// §14.2, §17.1 (#29 review high 1). The shim masks registered secrets
/// before writing the log, so `job.output` runs credential patterns over
/// text containing `[REDACTED:id]`. Placeholders count as value
/// characters: a longer match containing one is masked as a whole (no
/// `]_post` residue), and an exact placeholder stays. The journal masks
/// registered secrets first, then Full, so its `cmd` and `job.output`
/// carry the same placeholder for the same text.
#[cfg(target_os = "linux")]
#[test]
fn journal_and_output_share_placeholder_for_registered_secret() -> R {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use ych_text::redact::{Policy, Redactor, derive_host_key};

    fn placeholder_ids(s: &str) -> Vec<String> {
        s.match_indices("[REDACTED:")
            .filter_map(|(start, _)| {
                let rest = &s[start + "[REDACTED:".len()..];
                rest.find(']').map(|end| rest[..end].to_owned())
            })
            .collect()
    }

    let h = Harness::start()?;
    let secret = "inner-reg";
    let sec_dir = h.state_dir().join("secrets");
    fs::create_dir_all(&sec_dir)?;
    fs::set_permissions(&sec_dir, fs::Permissions::from_mode(0o700))?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(sec_dir.join("probe"))?
        .write_all(secret.as_bytes())?;

    let text = format!("Authorization: Bearer pre_{secret}_post\npassword={secret}\n");
    // /bin/echo appends one LF to its argument; job.output keeps it.
    let echoed = format!("{text}\n");
    let r = h.call("exec", &json!({"argv": ["/bin/echo", text], "wait_ms": 10000}))?;
    assert_eq!(r["exit"]["code"], 0, "echo failed: {r}");
    let job = r["job"].as_str().ok_or("job")?;

    let out = h.call("job.output", &json!({"job": job}))?;
    let data = out["data"].as_str().ok_or("data")?;
    let entries = records(&h)?;
    let exec = entries.iter().find(|e| e["op"] == "exec").ok_or("exec record")?;
    let cmd = exec["cmd"].as_str().ok_or("cmd")?;

    let host_key = derive_host_key(&fs::read(h.host_dir().join("host.key.pem"))?);
    let redactor = Redactor::new(&[secret.to_owned()], &host_key);
    let after_registered = redactor.scrub_text(job, &echoed, Policy::RegisteredOnly);
    let expected_data = redactor.scrub_text(job, &after_registered, Policy::Full);
    assert_eq!(data, expected_data, "job.output must mask the log like journal");
    let masked_arg = redactor.scrub_text(job, &redactor.scrub_text(job, &text, Policy::RegisteredOnly), Policy::Full);
    let expected_cmd = serde_json::to_string(&["/bin/echo".to_owned(), masked_arg])?;
    assert_eq!(cmd, expected_cmd, "journal cmd must use the same masking pipeline");

    let ids = placeholder_ids(cmd);
    assert_eq!(ids, placeholder_ids(data), "cmd and job.output placeholders differ: {cmd:?} vs {data:?}");
    assert_eq!(ids.len(), 2, "expected one placeholder per credential line: {ids:?}");
    assert!(data.contains("Authorization: Bearer [REDACTED:"), "bearer value not masked: {data:?}");
    assert!(data.contains("password=[REDACTED:"), "assignment value not masked: {data:?}");
    assert!(!data.contains("]_post"), "placeholder residue leaked in job.output: {data:?}");
    assert!(!cmd.contains("]_post"), "placeholder residue leaked in journal cmd: {cmd:?}");
    assert!(!data.contains(secret) && !cmd.contains(secret));
    assert!(!json!(entries).to_string().contains(secret));
    Ok(())
}

/// §14.4. A failed audit must never release data, even for an admin.
#[test]
fn raw_output_audit() -> R {
    use ych_platform::joblog::{STDOUT, Writer};
    let h = Harness::start()?;
    let dir = h.state_dir().join("jobs/j1");
    fs::create_dir(&dir)?;
    fs::write(
        dir.join("meta.json"),
        json!({"id":"j1","cmd":"test","cwd":"/","session":"main","client":"test",
               "start_ms":1,"shim_pid":0,"shim_start":0})
        .to_string(),
    )?;
    ych_platform::write_json_atomic(
        &dir.join("exit.json"),
        &ych_platform::ExitInfo { code: Some(0), ..Default::default() },
    )?;
    Writer::create(&dir)?.append(STDOUT, b"raw marker")?;
    let raw = |id| h.call("job.output", &json!({"job":id,"redact":false}));
    for id in ["../test", "j2"] {
        assert_eq!(err_code(&raw(id)?), Some("not_found"));
    }
    assert!(records(&h)?.is_empty());
    let file = h.state_dir().join("journal/journal.jsonl");
    fs::remove_file(&file)?;
    fs::create_dir(&file)?;
    let error = raw("j1")?;
    assert!(err_code(&error).is_some() && !error.to_string().contains("raw marker"));
    fs::remove_dir(&file)?;
    fs::write(&file, b"")?;
    assert_eq!(raw("j1")?["data"], "raw marker");
    let lines = records(&h)?;
    assert_eq!(lines.len(), 1);
    let e = &lines[0];
    assert_eq!(e["phase"], "event");
    assert_eq!(e["raw"], true);
    assert_eq!(e["op"], "job.output");
    assert_eq!(e["job"], "j1");
    assert_eq!(e["by"], "test");
    assert!(e["auth"].as_str().is_some_and(|s| s.starts_with("key:SHA256:")));
    Ok(())
}

/// §7.1, §17.1. Reconcile both sides, a missing ops file, a reserved
/// key and a stale end from a previous use of the same key.
#[test]
fn journal_recovers_incomplete() -> R {
    let mut h = Harness::start()?;
    h.stop_daemon();
    let dir = h.state_dir().join("journal");
    let key = |n: usize| format!("{n:026}");
    let binding = |n| dir.join(format!("keys/5348413235363a616263-fs.write-{}.json", key(n)));
    let result = json!({"path":"masked","size":4,"seq":3});
    let mut entries = Vec::new();
    for n in 1..=6 {
        let k = if n == 1 { 3 } else { n };
        let path = h.work(&n.to_string());
        entries.push(json!({"op":"fs.write","phase":"begin","key":key(k),"path":"masked",
                            "pre":"absent","post":sha256_hex(b"post"),"cas":false}));
        if n == 1 {
            continue;
        }
        fs::write(dir.join(format!("ops/{n}.json")), json!({"path":path}).to_string())?;
        if n != 2 {
            fs::write(&path, if n == 4 { b"else" } else { b"post" })?;
        }
        let mut r = result.clone();
        r["seq"] = json!(n);
        fs::write(
            binding(n),
            json!({"op":"fs.write","body":sha256_hex(b"body"),"state":"prepared",
                                    "seq":n,"result":r})
            .to_string(),
        )?;
    }
    entries.push(json!({"op":"fs.write","phase":"end","ref":5,"ok":true}));
    fs::write(binding(0), json!({"op":"fs.write","body":"hash","state":"reserved"}).to_string())?;
    seed(&h, &mut entries)?;
    h.start_daemon()?;
    h.restart_daemon()?;
    let lines = records(&h)?;
    assert_eq!(lines.len(), 12);
    for n in 1..=6 {
        let end = lines.iter().find(|e| e["ref"] == n).ok_or("end")?;
        assert_eq!(end["ok"], matches!(n, 3 | 5 | 6));
        assert_eq!(end["recovered"].as_bool().unwrap_or(false), n != 5);
        if n == 4 {
            assert_eq!(end["unknown"], true);
            assert_eq!(end["code"], "conflict");
            assert_eq!(fs::read(h.work("4"))?, b"else");
        }
    }
    assert!(!binding(0).exists() && !binding(2).exists());
    for n in 3..=6 {
        let b: Value = serde_json::from_slice(&fs::read(binding(n))?)?;
        assert_eq!(b["state"], if n == 4 { "unknown" } else { "done" });
        if n == 3 {
            assert_eq!(b["result"], result);
        }
    }
    assert_eq!(h.call("journal.verify", &json!({}))?["ok"], true);
    Ok(())
}

/// §17.1, §17.3. The mere presence of a directory is not proof of an
/// untouched recursive tree. A normal rmdir can be undone and redone.
#[test]
fn recursive_remove_states() -> R {
    let mut h = Harness::start()?;
    h.stop_daemon();
    fs::create_dir(h.work("1"))?;
    let mut entries = Vec::new();
    for n in 1..=3 {
        let path = h.work(&n.to_string());
        entries
            .push(json!({"op":"fs.remove","phase":"begin","path":path,"pre":"dir","post":"absent","recursive":n!=3}));
        fs::write(h.state_dir().join(format!("journal/ops/{n}.json")), json!({"path":path}).to_string())?;
    }
    seed(&h, &mut entries)?;
    h.start_daemon()?;
    let get = |n| h.call("hist.get", &json!({"seq":n}));
    assert_eq!(get(1)?["entries"][1]["unknown"], true);
    assert_eq!(get(2)?["entries"][1]["ok"], true);
    for n in [1, 2] {
        let err = h.call("undo", &json!({"seq":n}))?;
        assert_eq!(err_code(&err), Some("bad_request"));
        assert_eq!(err["error"]["detail"]["reason"], "not_undoable");
    }
    let out = h.ych(&["--json", "undo", "t", "3"], None)?;
    let r: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(r["sha256"], "dir");
    assert!(h.work("3").is_dir());
    fs::write(h.work("3/child"), "keep")?;
    assert_eq!(err_code(&h.call("undo", &json!({"seq":r["seq"]}))?), Some("conflict"));
    fs::remove_file(h.work("3/child"))?;
    assert_eq!(h.call("undo", &json!({"seq":r["seq"]}))?["sha256"], "absent");
    assert!(!h.work("3").exists());
    Ok(())
}

/// §4.5, §17.2–3. Exercise the actual undo path with a seeded pre-image,
/// independent of P2-04. Reversal must itself be reversible.
#[test]
fn undo_from_cas() -> R {
    let mut h = Harness::start()?;
    h.stop_daemon();
    let path = h.work("password=never-visible");
    let old = b"\xff\xfeA\0\r\0\n\0";
    let hash = sha256_hex(old);
    let blob = h.state_dir().join(format!("cas/sha256/{}/{hash}", &hash[..2]));
    let post = b"new\0bytes";
    fs::write(&path, b"external")?;
    fs::write(h.state_dir().join("journal/ops/1.json"), json!({"path":path}).to_string())?;
    seed(
        &h,
        &mut [
            json!({"op":"fs.edit","phase":"begin","path":"masked","pre":hash,"post":sha256_hex(post),"cas":true}),
            json!({"op":"fs.edit","phase":"end","ref":1,"ok":true}),
        ],
    )?;
    h.start_daemon()?;
    let undo = |seq| h.call("undo", &json!({"seq":seq}));
    let err = undo(1)?;
    assert_eq!(err_code(&err), Some("conflict"));
    assert_eq!(err["error"]["detail"], json!({"reason":"changed","sha256":sha256_hex(b"external")}));
    assert_eq!(fs::read(&path)?, b"external");
    fs::write(&path, post)?;
    assert_eq!(undo(1)?["error"]["detail"]["reason"], "no_preimage");
    fs::create_dir_all(blob.parent().ok_or("parent")?)?;
    fs::write(&blob, old)?;
    let r = undo(1)?;
    assert_eq!(r["sha256"], hash);
    assert_eq!(fs::read(&path)?, old);
    assert!(!r.to_string().contains("never-visible"));
    let items = h.call("hist.list", &json!({"path":path}))?;
    assert_eq!(items["entries"][0]["undoable"], true);
    assert_eq!(items["entries"][1]["undone_by"], r["seq"]);
    assert_eq!(undo(r["seq"].as_u64().ok_or("seq")?)?["sha256"], sha256_hex(post));
    assert_eq!(fs::read(&path)?, post);
    assert!(!json!(records(&h)?).to_string().contains("never-visible"));
    Ok(())
}

/// §15.4, §17.2–3. Restoring over a script keeps its attributes, while
/// recreating a removed file uses the mode and owner recorded in
/// journal/ops (0600 when none was recorded), never the umask default.
/// The second half writes the records through real fs.remove and an
/// overwriting fs.move instead of seeding them.
#[cfg(unix)]
#[test]
fn undo_preserves_file_attributes() -> R {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
    let mut h = Harness::start()?;
    h.stop_daemon();
    let (script, removed) = (h.work("script"), h.work("removed"));
    fs::write(&script, b"new")?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    // Exercise a different owner and group when the test has that privilege.
    if script.metadata()?.uid() == 0 {
        let _ = chown(&script, Some(65534), Some(65534));
    }
    let before = script.metadata()?;
    let old = sha256_hex(b"old");
    let new = sha256_hex(b"new");
    let cas = h.state_dir().join("cas/sha256");
    fs::create_dir_all(cas.join(&old[..2]))?;
    fs::write(cas.join(&old[..2]).join(&old), b"old")?;
    fs::write(h.state_dir().join("journal/ops/1.json"), json!({"path":script}).to_string())?;
    let me = h.state_dir().metadata()?;
    let owner = json!([me.uid(), me.gid()]);
    fs::write(
        h.state_dir().join("journal/ops/2.json"),
        json!({"path":removed,"mode":0o640,"owner":owner}).to_string(),
    )?;
    seed(
        &h,
        &mut [
            json!({"op":"fs.edit","phase":"begin","path":script,"pre":old,"post":new,"cas":true}),
            json!({"op":"fs.remove","phase":"begin","path":removed,"pre":old,"post":"absent","cas":true}),
        ],
    )?;
    h.start_daemon()?;
    assert_eq!(h.call("undo", &json!({"seq":1}))?["sha256"], old);
    let after = script.metadata()?;
    assert_eq!(fs::read(&script)?, b"old");
    assert_eq!(after.mode() & 0o7777, 0o755);
    assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
    assert_eq!(cas.join(&new[..2]).join(&new).metadata()?.mode() & 0o7777, 0o600);
    assert_eq!(h.call("undo", &json!({"seq":2}))?["sha256"], old);
    assert_eq!(fs::read(&removed)?, b"old");
    assert_eq!(removed.metadata()?.mode() & 0o7777, 0o640);

    // Closed loop: real changes record mode and owner, undo uses them.
    let ops = |seq: u64| -> Res<Value> {
        Ok(serde_json::from_slice(&fs::read(h.state_dir().join(format!("journal/ops/{seq}.json")))?)?)
    };
    let path_str = |p: &std::path::Path| p.to_str().map(str::to_owned).ok_or("non-utf8 path");
    let kept = h.work("kept");
    fs::write(&kept, b"kept")?;
    fs::set_permissions(&kept, fs::Permissions::from_mode(0o640))?;
    let rm = h.call("fs.remove", &json!({"path": path_str(&kept)?}))?;
    let seq = rm["seq"].as_u64().ok_or("fs.remove seq")?;
    assert_eq!((ops(seq)?["mode"].clone(), ops(seq)?["owner"].clone()), (json!(0o640), owner.clone()));
    h.call("undo", &json!({"seq": seq}))?;
    assert_eq!(fs::read(&kept)?, b"kept");
    assert_eq!(kept.metadata()?.mode() & 0o7777, 0o640);
    assert_eq!((kept.metadata()?.uid(), kept.metadata()?.gid()), (me.uid(), me.gid()));

    // An overwriting move: undo puts the moved file back with its own
    // mode and recreates the overwritten target with its recorded one.
    let (src, dst) = (h.work("mv-src"), h.work("mv-dst"));
    fs::write(&src, b"src")?;
    fs::set_permissions(&src, fs::Permissions::from_mode(0o600))?;
    fs::write(&dst, b"dst")?;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o640))?;
    let mv = h.call("fs.move", &json!({"from": path_str(&src)?, "to": path_str(&dst)?, "overwrite": true}))?;
    let seq = mv["seq"].as_u64().ok_or("fs.move seq")?;
    assert_eq!((ops(seq)?["to_mode"].clone(), ops(seq)?["to_owner"].clone()), (json!(0o640), owner));
    h.call("undo", &json!({"seq": seq}))?;
    assert_eq!((fs::read(&src)?, fs::read(&dst)?), (b"src".to_vec(), b"dst".to_vec()));
    assert_eq!(src.metadata()?.mode() & 0o7777, 0o600);
    assert_eq!(dst.metadata()?.mode() & 0o7777, 0o640);
    Ok(())
}

/// §17.3. Validate both paths before reversing an overwrite. Redo
/// must keep the direction and preserve the moved file.
#[test]
fn undo_seeded_move() -> R {
    let mut h = Harness::start()?;
    h.stop_daemon();
    let (path, to) = (h.work("source"), h.work("destination"));
    let a = sha256_hex(b"moved");
    let b = sha256_hex(b"replaced");
    for (hash, data) in [(&a, "moved"), (&b, "replaced")] {
        let root = h.state_dir().join("cas/sha256").join(&hash[..2]);
        fs::create_dir_all(&root)?;
        fs::write(root.join(hash), data)?;
    }
    fs::write(h.state_dir().join("journal/ops/1.json"), json!({"path":path,"to":to}).to_string())?;
    seed(
        &h,
        &mut [
            json!({"op":"fs.move","phase":"begin","path":path,"to":to,"pre":a,"post":"absent",
               "to_pre":b,"to_post":a,"cas":true,"to_cas":true}),
            json!({"op":"fs.move","phase":"end","ref":1,"ok":true}),
        ],
    )?;
    fs::write(&to, "external")?;
    h.start_daemon()?;
    let undo = |seq| h.call("undo", &json!({"seq":seq}));
    assert_eq!(undo(1)?["error"]["detail"]["sha256"], sha256_hex(b"external"));
    assert!(!path.exists());
    assert_eq!(fs::read(&to)?, b"external");
    fs::write(&to, "moved")?;
    let r = undo(1)?;
    assert_eq!(r["sha256"], a);
    assert_eq!(fs::read(&path)?, b"moved");
    assert_eq!(fs::read(&to)?, b"replaced");
    assert_eq!(h.call("hist.list", &json!({"path":to}))?["entries"][1]["undone_by"], r["seq"]);
    assert_eq!(undo(r["seq"].as_u64().ok_or("seq")?)?["sha256"], "absent");
    assert!(!path.exists());
    assert_eq!(fs::read(&to)?, b"moved");
    Ok(())
}

/// B4: write → edit → undo(edit): bytes equal the post-write content;
/// undo(write of a new file) removes it. Spec §17.3, §17.1.
#[test]
fn undo_restores_bytes() -> R {
    let h = Harness::start()?;
    let path = h.work("b4-undo.txt");
    let path_s = path.to_string_lossy().into_owned();
    let written = "alpha\nbeta\n";

    // §15.4, §17.1: fs.write journals the new file with pre = absent.
    let w = h.call("fs.write", &json!({"path": path_s, "text": written}))?;
    assert_eq!(err_code(&w), None, "{w}");
    assert_eq!(w["created"], true, "{w}");
    let w_seq = w["seq"].as_u64().ok_or("write seq")?;
    assert_eq!(fs::read_to_string(&path)?, written);
    assert_eq!(w["sha256"], sha256_hex(written.as_bytes()).as_str());
    let path_canon = fs::canonicalize(&path)?;

    // §15.5: fs.edit applies to the post-write content.
    let e = h.call("fs.edit", &json!({"path": path_s, "edits": [{"old": "beta", "new": "BETA"}]}))?;
    assert_eq!(err_code(&e), None, "{e}");
    let e_seq = e["seq"].as_u64().ok_or("edit seq")?;
    assert_eq!(e["replaced"], 1, "{e}");
    let edited = "alpha\nBETA\n";
    assert_eq!(fs::read_to_string(&path)?, edited);
    assert_eq!(e["sha256"], sha256_hex(edited.as_bytes()).as_str());

    // §17.3: undo restores the edit's pre state from CAS when the current
    // state equals its post; bytes equal the post-write content.
    let u = h.call("undo", &json!({"seq": e_seq}))?;
    assert_eq!(err_code(&u), None, "{u}");
    assert_eq!(u["undone"], e_seq, "{u}");
    assert_eq!(std::path::Path::new(u["path"].as_str().ok_or("undo path")?), path_canon.as_path(), "{u}");
    assert_eq!(u["sha256"], sha256_hex(written.as_bytes()).as_str(), "{u}");
    assert_eq!(u["untrusted"], json!(UNDO_UNTRUSTED), "{u}");
    assert_eq!(fs::read_to_string(&path)?, written, "undo(edit) must restore the post-write bytes");

    // §17.3: "absent" is restored by removing; undoing the write of the
    // new file therefore deletes it.
    let u2 = h.call("undo", &json!({"seq": w_seq}))?;
    assert_eq!(err_code(&u2), None, "{u2}");
    assert_eq!(u2["undone"], w_seq, "{u2}");
    assert_eq!(std::path::Path::new(u2["path"].as_str().ok_or("undo path")?), path_canon.as_path(), "{u2}");
    assert_eq!(u2["sha256"], "absent", "{u2}");
    assert_eq!(u2["untrusted"], json!(UNDO_UNTRUSTED), "{u2}");
    assert!(!path.exists(), "undo(write of a new file) must remove the file");
    Ok(())
}

/// B4: after an outside change, undo is 409 conflict and the file is unchanged.
/// Spec §17.3.
#[test]
fn undo_after_external_change_conflict() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let auth = bearer_auth(&h, "undo-conflict")?;
    let path = h.work("b4-conflict.txt");
    let path_s = path.to_string_lossy().into_owned();
    let w = h.call("fs.write", &json!({"path": path_s, "text": "one\n"}))?;
    assert_eq!(err_code(&w), None, "{w}");
    let e = h.call("fs.edit", &json!({"path": path_s, "edits": [{"old": "one", "new": "two"}]}))?;
    assert_eq!(err_code(&e), None, "{e}");
    let e_seq = e["seq"].as_u64().ok_or("edit seq")?;
    assert_eq!(fs::read_to_string(&path)?, "two\n");

    // §17.3: the current state MUST equal `post`, otherwise HTTP 409
    // conflict with detail {reason: "changed", sha256} and nothing is
    // restored. Assert the status directly over the loopback bearer
    // listener, not just the CLI's error JSON.
    let outside = "outside\n";
    fs::write(&path, outside)?;
    let u = http_plain(
        bp,
        "POST",
        "/v1/undo",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            (ych_proto::headers::IDEMPOTENCY_KEY, "00000000000000000000000021"),
        ],
        &serde_json::to_vec(&json!({"seq": e_seq}))?,
    )?;
    assert_eq!(u.status, 409, "{}", String::from_utf8_lossy(&u.body));
    let u_json = u.json()?;
    assert_eq!(err_code(&u_json), Some("conflict"), "{u_json}");
    assert_eq!(
        u_json["error"]["detail"],
        json!({"reason": "changed", "sha256": sha256_hex(outside.as_bytes())}),
        "{u_json}"
    );
    assert_eq!(u_json["error"]["retry"], false, "{u_json}");
    assert_eq!(fs::read_to_string(&path)?, outside, "conflicting undo must leave the file unchanged");
    Ok(())
}

/// fs.edit replayed with the same key and body returns the original result
/// without editing again; a different body is 422; op.get finds it (§7.1).
#[test]
fn fs_edit_replay_returns_original() -> R {
    // §7.1: "An identical replay of a `done` binding returns the stored
    // result without acting"; "A different body under the same key is
    // `422 idempotency_mismatch` in every state"; op.get looks the key up
    // in the caller's own scope. §15.5 edit semantics.
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let auth = bearer_auth(&h, "replay")?;
    let path = h.work("replay.txt");
    fs::write(&path, b"x=1\n")?;
    let path_s = path.to_string_lossy().into_owned();
    let key = "00000000000000000000000001";
    let body = serde_json::to_vec(&json!({
        "path": path_s,
        "edits": [{"old": "x=1", "new": "x=2"}]
    }))?;
    let edit = |body: &[u8]| -> Res<Http> {
        http_plain(
            bp,
            "POST",
            "/v1/fs.edit",
            &[
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
                (ych_proto::headers::IDEMPOTENCY_KEY, key),
            ],
            body,
        )
    };

    let first = edit(&body)?;
    assert_eq!(first.status, 200, "{}", String::from_utf8_lossy(&first.body));
    let first_json = first.json()?;
    assert_eq!(err_code(&first_json), None, "{first_json}");
    assert_eq!(first_json["path"], path_s.as_str(), "{first_json}");
    assert_eq!(first_json["sha256"], sha256_hex(b"x=2\n").as_str(), "{first_json}");
    assert_eq!(first_json["replaced"], 1, "{first_json}");
    let seq = first_json["seq"].as_u64().ok_or("edit seq")?;
    assert_eq!(fs::read(&path)?, b"x=2\n", "first call must edit the file");
    let lines_after_first = records(&h)?.len();

    // An outside change proves the replay does not act on the file again:
    // the stored result is returned even though `old` no longer exists.
    fs::write(&path, b"external\n")?;
    let replay = edit(&body)?;
    assert_eq!(replay.status, 200, "{}", String::from_utf8_lossy(&replay.body));
    let replay_json = replay.json()?;
    assert_eq!(replay_json, first_json, "identical replay must return the original result unchanged");
    assert_eq!(fs::read(&path)?, b"external\n", "replay must not edit the file again");
    assert_eq!(records(&h)?.len(), lines_after_first, "replay must not journal another change");

    // §7.1, §5.5: different body under the same key is 422
    // idempotency_mismatch with retry false and no side effects.
    let different = serde_json::to_vec(&json!({
        "path": path_s,
        "edits": [{"old": "external", "new": "other"}]
    }))?;
    let mismatch = edit(&different)?;
    assert_eq!(mismatch.status, 422, "{}", String::from_utf8_lossy(&mismatch.body));
    let mismatch_json = mismatch.json()?;
    assert_eq!(err_code(&mismatch_json), Some("idempotency_mismatch"), "{mismatch_json}");
    assert_eq!(mismatch_json["error"]["retry"], false, "{mismatch_json}");
    assert_eq!(fs::read(&path)?, b"external\n", "mismatched body must have no side effects");
    assert_eq!(records(&h)?.len(), lines_after_first, "mismatch must not journal");

    // §7.1: op.get returns the done binding with the stored result and the
    // op's own untrusted list prefixed with `result.`.
    let op_get = http_plain(
        bp,
        "POST",
        "/v1/op.get",
        &[("Authorization", &auth), ("Content-Type", "application/json")],
        &serde_json::to_vec(&json!({"key": key}))?,
    )?;
    assert_eq!(op_get.status, 200, "{}", String::from_utf8_lossy(&op_get.body));
    let got = op_get.json()?;
    assert_eq!(err_code(&got), None, "{got}");
    assert_eq!(got["key"], key, "{got}");
    assert_eq!(got["op"], "fs.edit", "{got}");
    assert_eq!(got["state"], "done", "{got}");
    assert_eq!(got["result"]["seq"], seq, "{got}");
    assert_eq!(got["result"], first_json, "op.get must return the stored result: {got}");
    let prefixed: Vec<String> = ych_proto::fs::EDIT_UNTRUSTED.iter().map(|s| format!("result.{s}")).collect();
    assert_eq!(got["untrusted"], json!(prefixed), "{got}");
    Ok(())
}

/// fs.move with overwrite, then undo: both paths return byte for byte
/// (`to_pre` from CAS); mkdir/remove of a directory undo; a path that
/// contains a credential pattern is masked in the journal but undo still
/// finds it (journal/ops); recursive remove is `not_undoable`.
#[test]
fn undo_move_dir_and_masked_path() -> R {
    let h = Harness::start_with(Opts { bearer: true, ..Opts::default() })?;
    let bp = h.bearer_port.ok_or("missing bearer port")?;
    let auth = bearer_auth(&h, "undo-move")?;

    // §15.9, §17.3: overwriting fs.move followed by undo restores `pre`
    // and `to_pre` byte for byte; the overwritten destination comes from
    // CAS (`to_cas`).
    let src = h.work("move-src.txt");
    let dst = h.work("move-dst.txt");
    fs::write(&src, b"new-content\n")?;
    fs::write(&dst, b"old-content\n")?;
    let src_canon = fs::canonicalize(&src)?;
    let (src_s, dst_s) = (src.to_string_lossy().into_owned(), dst.to_string_lossy().into_owned());
    let new_hash = sha256_hex(b"new-content\n");
    let old_hash = sha256_hex(b"old-content\n");
    let mv = h.call("fs.move", &json!({"from": src_s, "to": dst_s, "overwrite": true}))?;
    assert_eq!(err_code(&mv), None, "{mv}");
    let mv_seq = mv["seq"].as_u64().ok_or("move seq")?;
    assert_eq!(fs::read(&dst)?, b"new-content\n");
    assert!(!src.exists());
    let begin = records(&h)?.into_iter().find(|e| e["seq"] == mv_seq).ok_or("move begin")?;
    assert_eq!(begin["to_pre"], old_hash.as_str(), "{begin}");
    assert_eq!(begin["to_cas"], true, "{begin}");
    let blob = h.state_dir().join(format!("cas/sha256/{}/{old_hash}", &old_hash[..2]));
    assert_eq!(fs::read(&blob)?, b"old-content\n", "destination pre-image must be stored in CAS");
    let u = h.call("undo", &json!({"seq": mv_seq}))?;
    assert_eq!(err_code(&u), None, "{u}");
    assert_eq!(u["undone"], mv_seq, "{u}");
    assert_eq!(std::path::Path::new(u["path"].as_str().ok_or("undo path")?), src_canon.as_path(), "{u}");
    assert_eq!(u["sha256"], new_hash.as_str(), "{u}");
    assert_eq!(u["untrusted"], json!(UNDO_UNTRUSTED), "{u}");
    assert_eq!(fs::read(&src)?, b"new-content\n", "move source restored byte for byte");
    assert_eq!(fs::read(&dst)?, b"old-content\n", "overwritten destination restored from CAS");

    // §17.3: `absent` is restored by removing an empty directory, and
    // `dir` by recreating an empty directory.
    let dir = h.work("undo-dir");
    let dir_s = dir.to_string_lossy().into_owned();
    let mk = h.call("fs.mkdir", &json!({"path": dir_s}))?;
    assert_eq!(err_code(&mk), None, "{mk}");
    let mk_seq = mk["seq"].as_u64().ok_or("mkdir seq")?;
    assert!(dir.is_dir());
    let u_mk = h.call("undo", &json!({"seq": mk_seq}))?;
    assert_eq!(err_code(&u_mk), None, "{u_mk}");
    assert_eq!(u_mk["sha256"], "absent", "{u_mk}");
    assert!(!dir.exists(), "undo mkdir must remove the empty directory");
    let mk2 = h.call("fs.mkdir", &json!({"path": dir_s}))?;
    assert_eq!(err_code(&mk2), None, "{mk2}");
    let rm = h.call("fs.remove", &json!({"path": dir_s}))?;
    assert_eq!(err_code(&rm), None, "{rm}");
    assert_eq!(rm["removed"], true, "{rm}");
    let rm_seq = rm["seq"].as_u64().ok_or("remove seq")?;
    assert!(!dir.exists());
    let u_rm = h.call("undo", &json!({"seq": rm_seq}))?;
    assert_eq!(err_code(&u_rm), None, "{u_rm}");
    assert_eq!(u_rm["sha256"], "dir", "{u_rm}");
    assert!(dir.is_dir(), "undo remove must recreate the empty directory");

    // §17.1, §17.3: the journal masks the path like any text, but
    // `journal/ops/<seq>.json` keeps the unmasked path so undo finds it.
    let masked = h.work("password=never-visible");
    let masked_s = masked.to_string_lossy().into_owned();
    let w1 = h.call("fs.write", &json!({"path": masked_s, "text": "first\n"}))?;
    assert_eq!(err_code(&w1), None, "{w1}");
    let w2 = h.call("fs.write", &json!({"path": masked_s, "text": "second\n"}))?;
    assert_eq!(err_code(&w2), None, "{w2}");
    let w2_seq = w2["seq"].as_u64().ok_or("masked write seq")?;
    assert_eq!(fs::read_to_string(&masked)?, "second\n");
    let raw_journal = fs::read_to_string(h.state_dir().join("journal/journal.jsonl"))?;
    assert!(!raw_journal.contains("never-visible"), "journal line leaked the masked path");
    let masked_begin = records(&h)?.into_iter().find(|e| e["seq"] == w2_seq).ok_or("masked begin")?;
    let masked_path = masked_begin["path"].as_str().ok_or("masked path")?;
    assert_ne!(masked_path, masked_s.as_str(), "journal path must be masked: {masked_begin}");
    assert!(masked_path.contains("[REDACTED:"), "expected a placeholder in journal path: {masked_begin}");
    let masked_canon = fs::canonicalize(&masked)?;
    let ops: Value = serde_json::from_slice(&fs::read(h.state_dir().join(format!("journal/ops/{w2_seq}.json")))?)?;
    assert_eq!(
        std::path::Path::new(ops["path"].as_str().ok_or("ops path")?),
        masked_canon.as_path(),
        "journal/ops must keep the unmasked path"
    );
    let u_masked = h.call("undo", &json!({"seq": w2_seq}))?;
    assert_eq!(err_code(&u_masked), None, "{u_masked}");
    assert_eq!(u_masked["sha256"], sha256_hex(b"first\n").as_str(), "{u_masked}");
    assert_eq!(fs::read_to_string(&masked)?, "first\n", "undo must find the file through journal/ops");
    assert!(!u_masked.to_string().contains("never-visible"), "undo response leaked the masked path");

    // §17.3: recursive removals are `not_undoable`, even of an empty
    // directory: HTTP 400 bad_request with detail.reason = not_undoable.
    let undo_http = |seq: u64, key: &str| -> Res<Http> {
        http_plain(
            bp,
            "POST",
            "/v1/undo",
            &[
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
                (ych_proto::headers::IDEMPOTENCY_KEY, key),
            ],
            &serde_json::to_vec(&json!({"seq": seq}))?,
        )
    };
    let tree = h.work("recursive-tree");
    fs::create_dir_all(tree.join("sub"))?;
    fs::write(tree.join("sub/f"), b"x")?;
    let tree_s = tree.to_string_lossy().into_owned();
    let rr = h.call("fs.remove", &json!({"path": tree_s, "recursive": true}))?;
    assert_eq!(err_code(&rr), None, "{rr}");
    assert_eq!(rr["removed"], true, "{rr}");
    assert_eq!(rr["undoable"], false, "{rr}");
    let rr_seq = rr["seq"].as_u64().ok_or("recursive remove seq")?;
    let bad = undo_http(rr_seq, "00000000000000000000000022")?;
    assert_eq!(bad.status, 400, "{}", String::from_utf8_lossy(&bad.body));
    let bad_json = bad.json()?;
    assert_eq!(err_code(&bad_json), Some("bad_request"), "{bad_json}");
    assert_eq!(bad_json["error"]["detail"]["reason"], "not_undoable", "{bad_json}");
    assert!(!tree.exists(), "failed undo must not recreate the recursively removed tree");

    let empty = h.work("recursive-empty");
    fs::create_dir(&empty)?;
    let empty_s = empty.to_string_lossy().into_owned();
    let er = h.call("fs.remove", &json!({"path": empty_s, "recursive": true}))?;
    assert_eq!(err_code(&er), None, "{er}");
    let er_seq = er["seq"].as_u64().ok_or("recursive empty remove seq")?;
    let bad_empty = undo_http(er_seq, "00000000000000000000000023")?;
    assert_eq!(bad_empty.status, 400, "{}", String::from_utf8_lossy(&bad_empty.body));
    let bad_empty_json = bad_empty.json()?;
    assert_eq!(err_code(&bad_empty_json), Some("bad_request"), "{bad_empty_json}");
    assert_eq!(bad_empty_json["error"]["detail"]["reason"], "not_undoable", "{bad_empty_json}");
    assert!(!empty.exists(), "failed undo must not recreate the recursively removed empty directory");
    Ok(())
}
