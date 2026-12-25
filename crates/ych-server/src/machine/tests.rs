use super::*;

/// Spec §18.3: host/os strings made of multi-byte characters, quotes and
/// control characters, with empty lists: the compact JSON stays within a
/// 1024-byte budget and each header's escaped form within 64 bytes.
#[test]
fn budget_with_hostile_headers() {
    let hostile = "系统\"引号\n控制\u{1}\u{7f}😀\\".repeat(40);
    let result = HostInfoResult {
        host: hostile.clone(),
        os: OsInfo { name: hostile.clone(), kernel: hostile.clone(), arch: hostile },
        uptime_s: 1,
        load: [0.0, 0.0, 0.0],
        cpus: 1,
        mem: MemInfo::default(),
        disks: Bounded::default(),
        listeners: Bounded::default(),
        failed_units: Bounded::default(),
        errors: Bounded::default(),
        notes: Bounded::default(),
        untrusted: Vec::new(),
    };
    let result = bound_result(result, MIN_INFO_BUDGET, DEFAULT_INFO_ITEMS);
    let json = serde_json::to_vec(&result).expect("serialize");
    assert!(json.len() <= MIN_INFO_BUDGET as usize, "compact JSON {} > {}", json.len(), MIN_INFO_BUDGET);
    for field in [&result.host, &result.os.name, &result.os.kernel, &result.os.arch] {
        let escaped = serde_json::to_string(field).expect("escape");
        assert!(escaped.len() <= MAX_INFO_HEADER, "escaped {} > {}", escaped.len(), MAX_INFO_HEADER);
    }
    assert_eq!(result.untrusted, INFO_UNTRUSTED.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());

    // Control characters are the widest JSON escapes (\u0000 = 6 bytes).
    let controls = "\u{0}\u{1}\u{1f}\u{7f}\u{85}".repeat(50);
    result_headers_fit(&controls);
}

fn result_headers_fit(hostile: &str) {
    let result = HostInfoResult {
        host: hostile.to_owned(),
        os: OsInfo { name: hostile.to_owned(), kernel: hostile.to_owned(), arch: hostile.to_owned() },
        uptime_s: 0,
        load: [0.0, 0.0, 0.0],
        cpus: 0,
        mem: MemInfo::default(),
        disks: Bounded::default(),
        listeners: Bounded::default(),
        failed_units: Bounded::default(),
        errors: Bounded::default(),
        notes: Bounded::default(),
        untrusted: Vec::new(),
    };
    let result = bound_result(result, MIN_INFO_BUDGET, DEFAULT_INFO_ITEMS);
    assert!(compact_len(&result) <= MIN_INFO_BUDGET as usize);
    for field in [&result.host, &result.os.name, &result.os.kernel, &result.os.arch] {
        assert!(serde_json::to_string(field).expect("escape").len() <= MAX_INFO_HEADER);
    }
}

#[test]
fn list_strings_are_shortened_and_counted_omitted() {
    let long = "x".repeat(500);
    let result = HostInfoResult {
        host: "h".into(),
        os: OsInfo::default(),
        uptime_s: 0,
        load: [0.0, 0.0, 0.0],
        cpus: 0,
        mem: MemInfo::default(),
        disks: Bounded {
            items: (0..25)
                .map(|i| DiskInfo { mount: format!("{long}{i}"), fs: long.clone(), size: 1, avail: 1 })
                .collect(),
            omitted: 0,
        },
        listeners: Bounded::default(),
        failed_units: Bounded { items: (0..3).map(|i| format!("{long}{i}")).collect(), omitted: 0 },
        errors: Bounded {
            items: (0..3).map(|i| LogLine { source: "journal".into(), t: None, text: format!("{long}{i}") }).collect(),
            omitted: 0,
        },
        notes: Bounded::default(),
        untrusted: Vec::new(),
    };
    let result = bound_result(result, MAX_INFO_BUDGET, 20);
    assert_eq!(result.disks.items.len(), 20);
    assert_eq!(result.disks.omitted, 5);
    for item in &result.disks.items {
        assert!(item.mount.chars().count() <= MAX_INFO_LINE);
        assert!(item.fs.chars().count() <= MAX_INFO_LINE);
    }
    for error in &result.errors.items {
        assert!(error.text.chars().count() <= MAX_INFO_LINE);
    }
    for unit in &result.failed_units.items {
        assert!(unit.chars().count() <= MAX_INFO_LINE);
    }
}

#[test]
fn parse_dmesg_default_time_format() {
    assert!(!DMESG_ARGS.iter().any(|arg| arg.starts_with("--time-format")), "util-linux < 2.38 rejects it");
    let now = 1_000_000_000u64;
    let log =
        parse_dmesg_line("[   12.345678] EXT4-fs error (device sda1): bad block", now, Some(100.0), now - HOUR_MS)
            .expect("default dmesg line parses");
    assert_eq!(log.source, "kernel");
    assert_eq!(log.text, "EXT4-fs error (device sda1): bad block");
    assert_eq!(log.t, Some(now - 87_654));
}

#[test]
fn journal_kernel_lines_are_tagged_kernel() {
    let now = 1_000_000_000u64;
    let cutoff = now - HOUR_MS;
    let kernel = format!(
        r#"{{"__REALTIME_TIMESTAMP":"{}","_TRANSPORT":"kernel","MESSAGE":"EXT4-fs error (device sda1): bad block"}}"#,
        now * 1000
    );
    let JournalLine::Show(k) = parse_journal_line(&kernel, cutoff) else { panic!("kernel line parses") };
    assert_eq!((k.source.as_str(), k.t), ("kernel", Some(now)));
    let service = format!(
        r#"{{"__REALTIME_TIMESTAMP":"{}","_TRANSPORT":"journal","MESSAGE":"nginx.service: Failed"}}"#,
        now * 1000
    );
    let JournalLine::Show(log) = parse_journal_line(&service, cutoff) else { panic!("journal entry parses") };
    assert_eq!((log.source.as_str(), log.text.as_str(), log.t), ("journal", "nginx.service: Failed", Some(now)));
}

fn line(source: &str, t: u64, text: &str) -> LogLine {
    LogLine { source: source.into(), t: Some(t), text: text.into() }
}

/// Review of #29 (low): with no registered secrets host.info still masks
/// with the host's §14.3 key, not an unkeyed redactor, so its IDs match
/// job output on the same host.
#[test]
fn host_info_masks_with_host_key_without_registered_secrets() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("ych-hostinfo-key-{}-{}", std::process::id(), ych_platform::now_ms()));
    std::fs::create_dir_all(&dir)?;
    let id = ych_auth::Identity::generate()?;
    let jobs = JobStore::new(&dir, std::env::current_exe()?, id.key_pem.as_bytes())?;
    let text = "password=synthetic-value-123";
    let got = current_redactor(&jobs).map_err(|e| e.error.msg)?.scrub_text(MASK_SCOPE, text, Policy::Full);
    let keyed = Redactor::new(&[], &ych_text::redact::derive_host_key(id.key_pem.as_bytes()));
    let unkeyed = Redactor::new(&[], &[0u8; 32]);
    assert_eq!(got, keyed.scrub_text(MASK_SCOPE, text, Policy::Full));
    assert_ne!(got, unkeyed.scrub_text(MASK_SCOPE, text, Policy::Full));
    assert!(!got.contains("synthetic-value"), "{got}");
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn source(kept: Vec<LogLine>, dropped_kernel: &[(&str, u64)], dropped: u64) -> Source {
    let dropped_kernel = dropped_kernel.iter().map(|(t, n)| (text_key(t), *n)).collect();
    Source { kept, dropped, dropped_kernel, untracked: 0 }
}

fn times(v: &[LogLine]) -> Vec<Option<u64>> {
    v.iter().map(|l| l.t).collect()
}

/// Review of #29 (rounds 1-3, item 4): journald's kernel copies are
/// authoritative; dmesg only adds copies journald lacks, from its oldest;
/// the newest error is never lost; omitted counts each message once.
#[test]
fn merge_errors_keeps_journald_copies_and_adds_dmesg_extras() {
    let none = || source(Vec::new(), &[], 0);
    // dmesg failed or returned nothing: journald's copy stays.
    let (got, omitted) = merge_errors(none(), source(vec![line("kernel", 5, "disk error")], &[], 0));
    assert_eq!((times(&got), omitted), (vec![Some(5)], 0));
    // Round 2 example, journal in its real (newest first) order:
    // dmesg A@5; journal A@9, B@7, A@5 -> 9, 7, 5 (not 7, 5, 5).
    let journal = vec![line("kernel", 9, "A"), line("journal", 7, "B"), line("kernel", 5, "A")];
    let (got, omitted) = merge_errors(source(vec![line("kernel", 5, "A")], &[], 0), source(journal, &[], 0));
    assert_eq!((times(&got), omitted), (vec![Some(9), Some(7), Some(5)], 0));
    // dmesg has copies journald lacks: add the oldest extras only.
    let dmesg = vec![line("kernel", 4, "A"), line("kernel", 8, "A")];
    let (got, _) = merge_errors(source(dmesg, &[], 0), source(vec![line("kernel", 9, "A")], &[], 0));
    assert_eq!(times(&got), [Some(9), Some(4)]);
    // A journald copy the cap left out still pairs with dmesg's copy: the
    // message is shown by neither and counted once.
    let (got, omitted) = merge_errors(
        source(vec![line("kernel", 3, "C")], &[], 0),
        source(vec![line("journal", 7, "B")], &[("C", 1)], 1),
    );
    assert_eq!((times(&got), omitted), (vec![Some(7)], 1));
    // A dmesg line the cap left out whose journald copy is shown: not
    // counted. One without a journald copy: counted.
    let (got, omitted) =
        merge_errors(source(Vec::new(), &[("A", 1), ("D", 1)], 2), source(vec![line("kernel", 9, "A")], &[], 0));
    assert_eq!((times(&got), omitted), (vec![Some(9)], 1));
}

/// Review of #29 item 4: over-long output keeps whole lines from one end
/// and hands every left-out line, whole, to `on_drop`.
#[test]
fn read_capped_keeps_whole_lines_and_reports_the_rest() {
    let collect = |input: &str, cap: usize, keep: Keep| {
        let mut dropped = Vec::new();
        let text = read_capped(input.as_bytes(), cap, keep, &mut |l: &[u8], whole: bool| {
            dropped.push((String::from_utf8_lossy(l).into_owned(), whole))
        });
        let (dropped, whole): (Vec<String>, Vec<bool>) = dropped.into_iter().unzip();
        // Only a line longer than the cap is handed over cut.
        assert!(dropped.iter().zip(&whole).all(|(l, w)| *w == (l.len() < cap || !l.starts_with('x'))));
        (text, dropped)
    };
    let old: String = (0..2200).map(|i| format!("old-{i:04}\n")).collect();
    let new: String = (0..4).map(|i| format!("new-{i}\n")).collect();
    // journalctl --reverse: newest first, keep the head.
    let reversed: String = new.lines().rev().chain(old.lines().rev()).map(|l| format!("{l}\n")).collect();
    let (text, dropped) = collect(&reversed, 100, Keep::Head);
    assert!(text.starts_with("new-3\nnew-2\nnew-1\nnew-0\n"), "{text}");
    assert_eq!(text.lines().count() + dropped.len(), 2204);
    assert!(dropped.iter().all(|l| l.starts_with("old-") && l.ends_with('\n')), "whole lines only");
    // dmesg: oldest first, keep the tail.
    let forward = format!("{old}{new}");
    let (text, dropped) = collect(&forward, 100, Keep::Tail);
    assert!(text.ends_with("new-0\nnew-1\nnew-2\nnew-3\n") && text.starts_with("old-"), "{text}");
    assert_eq!(text.lines().count() + dropped.len(), 2204);
    assert_eq!(dropped.first().map(String::as_str), Some("old-0000\n"));
    // A last line without a newline is still a line.
    let (text, dropped) = collect("a\nb\nccc", 4, Keep::Head);
    assert_eq!((text.as_str(), dropped), ("a\nb\n", vec!["ccc".to_owned()]));
    // An over-long line is dropped (cut to the cap) and reading goes on.
    let long = format!("{}\nnext\n", "x".repeat(50));
    let (text, dropped) = collect(&long, 10, Keep::Head);
    assert_eq!((text.as_str(), dropped.len(), dropped[0].len()), ("next\n", 1, 10));
    // Under the cap nothing is dropped.
    let (text, dropped) = collect(&new, 1 << 20, Keep::Tail);
    assert_eq!((text, dropped.len()), (new.clone(), 0));
}

/// A `journalctl -o json` line, fields in journalctl's order (address
/// fields such as `__REALTIME_TIMESTAMP` first).
fn journal_record(t_ms: u64, message: &str) -> String {
    let field = |k: &str, v: &str| format!("{}:{}", serde_json::json!(k), serde_json::json!(v));
    let t = (t_ms * 1000).to_string();
    format!("{{{},{},{}}}", field("__REALTIME_TIMESTAMP", &t), field("MESSAGE", message), field("_TRANSPORT", "syslog"))
}

/// Review of #29 (review 4, medium 3): a journald record longer than the
/// line cap is neither shown nor lost. Through the same sink and reader
/// as `collect_errors`, it is counted in `omitted` when its start shows
/// a time in the window (or none), and not when it is older.
#[test]
fn cut_journal_records_are_counted_in_omitted() {
    let cutoff = 1_000_000;
    let cap = 4096;
    let huge = "y".repeat(3 * cap);
    let input = [
        journal_record(cutoff + 30, "kept newest"),
        journal_record(cutoff + 20, &huge),
        journal_record(cutoff + 10, &huge),
        journal_record(cutoff - 10, &huge),
        format!("{{\"MESSAGE\":\"{huge}\"}}"),
    ]
    .map(|l| format!("{l}\n"))
    .concat();
    let shared = Arc::new(std::sync::Mutex::new(Source::default()));
    let mut sink = journal_sink(Arc::clone(&shared), cutoff);
    let text = read_capped(input.as_bytes(), cap, Keep::Head, &mut sink);
    let mut journal = std::mem::take(&mut *shared.lock().expect("lock"));
    for l in text.lines() {
        journal.keep_journal_line(parse_journal_line(l, cutoff));
    }
    assert_eq!((journal.dropped, journal.untracked), (3, 0));
    let (got, omitted) = merge_errors(Source::default(), journal);
    assert_eq!((got.len(), omitted), (1, 3));
}

/// Review of #40 item 2: without `--all`, journalctl prints an oversized
/// `MESSAGE` as `null` in a short JSON line (never the cut branch). Such
/// a record in the window still counts in `omitted`; one before the
/// cutoff does not.
#[test]
fn journalctl_elided_message_is_counted_in_omitted() {
    let cutoff = 1_000_000;
    let elided =
        |t_ms: u64| format!(r#"{{"__REALTIME_TIMESTAMP":"{}","MESSAGE":null,"_TRANSPORT":"syslog"}}"#, t_ms * 1000);
    let mut source = Source::default();
    for line in [elided(cutoff + 10), elided(cutoff - 10)].iter() {
        source.keep_journal_line(parse_journal_line(line, cutoff));
    }
    let (got, omitted) = merge_errors(Source::default(), source);
    assert_eq!((got.len(), omitted), (0, 1));
}

/// Review of #40 item 2: systemd v239 prints JSON with spaces around the
/// colon (`"key" : "value"`), so a cut oversized record older than the
/// cutoff is still recognised and not counted. Non-cut spaced records and
/// spaced prefixes cut in the window are handled too.
#[test]
fn cut_journal_prefix_reads_spaced_old_json_timestamp() {
    let cutoff = 1_000_000;
    let cap = 4096;
    let huge = "y".repeat(3 * cap);
    let spaced = |t_ms: u64, message: &str| {
        format!(
            r#"{{ "__REALTIME_TIMESTAMP" : "{}", "MESSAGE" : "{}", "_TRANSPORT" : "syslog" }}"#,
            t_ms * 1000,
            message
        )
    };
    // The reviewer's case: 1 ms before the cutoff, over the cap -> not counted.
    let input = format!("{}\n", spaced(cutoff - 1, &huge));
    let shared = Arc::new(std::sync::Mutex::new(Source::default()));
    let mut sink = journal_sink(Arc::clone(&shared), cutoff);
    let text = read_capped(input.as_bytes(), cap, Keep::Head, &mut sink);
    let mut journal = std::mem::take(&mut *shared.lock().expect("lock"));
    for l in text.lines() {
        journal.keep_journal_line(parse_journal_line(l, cutoff));
    }
    assert_eq!(journal.dropped, 0);
    let (got, omitted) = merge_errors(Source::default(), journal);
    assert_eq!((got.len(), omitted), (0, 0));

    // In the window, over the cap -> counted; spaced normal record shown.
    let input = format!("{}\n{}\n", spaced(cutoff + 10, &huge), spaced(cutoff + 20, "kept"));
    let shared = Arc::new(std::sync::Mutex::new(Source::default()));
    let mut sink = journal_sink(Arc::clone(&shared), cutoff);
    let text = read_capped(input.as_bytes(), cap, Keep::Head, &mut sink);
    let mut journal = std::mem::take(&mut *shared.lock().expect("lock"));
    for l in text.lines() {
        journal.keep_journal_line(parse_journal_line(l, cutoff));
    }
    let (got, omitted) = merge_errors(Source::default(), journal);
    assert_eq!((got.len(), got[0].text.as_str(), omitted), (1, "kept", 1));

    // Only a top-level key counts: a key-looking text inside a value is
    // skipped, and the real field's time decides.
    let nested = format!(
        r#"{{ "MESSAGE" : "text \"__REALTIME_TIMESTAMP\" : \"{cut}\"", "__REALTIME_TIMESTAMP" : "{}" }}"#,
        (cutoff - 1) * 1000,
        cut = cutoff * 1000
    );
    assert_eq!(prefix_timestamp(&nested).map(|micros| micros / 1000), Some(cutoff - 1));
    assert_eq!(prefix_timestamp(r#"{ "MESSAGE":["a",{"k":"v"}],"__REALTIME_TIMESTAMP":"5000000"}"#), Some(5_000_000));
    assert_eq!(prefix_timestamp(r#"{"MESSAGE":"cut in the middle of a string"#), None);
}

/// Review of #29 (review 4, medium 4): pairing state for left-out kernel
/// lines is bounded by `MAX_DROPPED_DISTINCT` digests, not by text; the
/// rest are still counted, so nothing goes missing from `omitted`.
#[test]
fn many_distinct_dropped_kernel_lines_stay_bounded_and_counted() {
    let n = MAX_DROPPED_DISTINCT + 500;
    let mut dmesg = Source::default();
    for i in 0..n {
        dmesg.drop_line(Some(line("kernel", 1, &format!("{i} {}", "z".repeat(150)))));
    }
    assert_eq!(dmesg.dropped_kernel.len(), MAX_DROPPED_DISTINCT);
    assert_eq!(dmesg.untracked, 500);
    // A repeat of a tracked message is still paired, not untracked.
    dmesg.drop_line(Some(line("kernel", 1, &format!("0 {}", "z".repeat(150)))));
    assert_eq!(dmesg.untracked, 500);
    let journal = source(vec![line("kernel", 9, &format!("1 {}", "z".repeat(150)))], &[], 0);
    let (got, omitted) = merge_errors(dmesg, journal);
    // Every dmesg line but the one journald shows is counted once.
    assert_eq!((got.len(), omitted), (1, n as u64));
}
