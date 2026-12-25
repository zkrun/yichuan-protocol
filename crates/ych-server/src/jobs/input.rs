//! stdin and `job.input` (spec §12.9, ADR-0016). Card P3-01.
//!
//! `{text}` is written to `<job>/stdin` before the shim starts; `"pipe"`
//! keeps a pipe fed from `input.jsonl`. Every accepted call is staged in the
//! input log, journaled once, then committed; the shim delivers only
//! committed records.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;
use ych_auth::AuthorizedClient;
use ych_platform::{
    INPUT_ACK, INPUT_COMMIT, INPUT_LOCK, INPUT_LOG, InputAck, InputCommit, InputRecord, SPEC_FILE, ShimSpec, ShimStdin,
};
use ych_proto::interact::{
    FEATURE_STDIN_PIPE, INPUT_DELIVERY_WAIT_MS, INPUT_UNTRUSTED, InputItem, InputKind, InputMode, JobInput,
    JobInputArgs, JobInputResult, MAX_INPUT_ITEMS, Stdin, StdinMode,
};
use ych_proto::{ErrorBody, ErrorCode, ExecArgs, JobState};

use super::{ApiResult, JobStore, internal};
use crate::Resp;
use crate::journal::input::{InputAudit, InputEvent};
use crate::journal::{AppendError, Journal};
use crate::routes::Call;

const POLL: Duration = Duration::from_millis(10);

/// Decide the job's stdin before the job directory exists (no side effects).
pub(super) fn stdin_kind(args: &ExecArgs) -> ApiResult<ShimStdin> {
    match &args.stdin {
        None | Some(Stdin::Mode(StdinMode::Null)) => Ok(ShimStdin::Null),
        Some(Stdin::Text(_)) => Ok(ShimStdin::File),
        Some(Stdin::Mode(StdinMode::Pipe)) => {
            #[cfg(target_os = "linux")]
            {
                Ok(ShimStdin::Pipe)
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err(ErrorBody::new(ErrorCode::UnsupportedFeature, "stdin pipe is not supported on this platform")
                    .with_detail(json!({ "feature": FEATURE_STDIN_PIPE })))
            }
        }
    }
}

/// Write what the shim needs into the new job directory (the `stdin` file
/// for `{text}`), before `pending.json` is published.
pub(super) fn prepare_stdin(dir: &Path, args: &ExecArgs, kind: ShimStdin) -> std::io::Result<()> {
    let Some(Stdin::Text(text)) = &args.stdin else { return Ok(()) };
    if kind != ShimStdin::File {
        return Ok(());
    }
    let path = dir.join(ych_platform::STDIN_FILE);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    file.write_all(text.text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// `hello.features` entry for pipes (spec §12.9).
pub(super) fn feature() -> Option<&'static str> {
    if cfg!(target_os = "linux") { Some(FEATURE_STDIN_PIPE) } else { None }
}

impl JobStore {
    /// `JobResult.input` for jobs with a pipe or terminal (spec §12).
    ///
    /// Reads only the small state files (`input.commit`, `input.ack`,
    /// `spec.json`), never scans the journal or reads logs, and returns
    /// `None` once `deadline` has passed (spec §12.10, PR #48 ruling 4-4).
    pub(super) fn input_state(&self, dir: &Path, state: JobState, deadline: Instant) -> Option<JobInput> {
        let (spec, ack, commit) = read_input_obs(dir, deadline)?;
        input_from(&spec, state, &ack, &commit)
    }
}

/// Read `spec.json`, `input.ack` and `input.commit` once, checking `deadline`
/// before and after each read (only these small files; spec §12.10).
fn read_input_obs(dir: &Path, deadline: Instant) -> Option<(ShimSpec, InputAck, InputCommit)> {
    if Instant::now() >= deadline {
        return None;
    }
    let spec: ShimSpec = ych_platform::read_json(&dir.join(SPEC_FILE))?;
    if Instant::now() >= deadline {
        return None;
    }
    let ack: InputAck = ych_platform::read_json(&dir.join(INPUT_ACK)).unwrap_or_default();
    if Instant::now() >= deadline {
        return None;
    }
    let commit: InputCommit = ych_platform::read_json(&dir.join(INPUT_COMMIT)).unwrap_or_default();
    if Instant::now() >= deadline {
        return None;
    }
    Some((spec, ack, commit))
}

/// Pure `JobResult.input` from one observation of the small state files.
fn input_from(spec: &ShimSpec, state: JobState, ack: &InputAck, commit: &InputCommit) -> Option<JobInput> {
    let mode = if spec.pty.is_some() {
        InputMode::Pty
    } else if spec.stdin == ShimStdin::Pipe {
        InputMode::Pipe
    } else {
        return None;
    };
    let open = !state.is_final() && ack.closed.is_none();
    let queued = commit.n.saturating_sub(ack.n);
    Some(JobInput { mode, open, queued })
}

fn delivered_from(n: u64, ack: &InputAck) -> bool {
    ack.n >= n
}

/// Startup recovery of spec §12.9 step 1 for every non-final job with an
/// input log: journal staged records (at most once) and advance
/// `input.commit`. Called once before the listeners accept.
pub(crate) fn recover_all(jobs: &JobStore, journal: &Journal) -> std::io::Result<()> {
    let entries = match fs::read_dir(&jobs.root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut dirs: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Some(id) = entry.file_name().to_str().map(str::to_owned) else { continue };
        if !id.strip_prefix('j').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        let dir = jobs.root.join(&id);
        if !dir.join("meta.json").is_file() || !dir.join(INPUT_LOG).is_file() {
            continue;
        }
        dirs.push((id, dir));
    }
    dirs.sort();
    for (id, dir) in dirs {
        let Ok(meta) = JobStore::meta(&dir) else { continue };
        if jobs.state(&dir, &meta).0.is_final() {
            continue;
        }
        let result: io::Result<()> = (|| {
            let _lock = lock_input(&dir).map_err(|e| io::Error::other(e.error.msg))?;
            recover_and_load(journal, &dir, &id).map(|_| ())
        })();
        if let Err(e) = result {
            eprintln!("ychd: input recovery {id}: {e}");
        }
    }
    Ok(())
}

/// `job.input` (spec §12.9).
pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    let args: JobInputArgs = match crate::parse(&call.body) {
        Ok(args) => args,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let job = args.job.clone();
    let dir = match call.state.jobs.dir(&job) {
        Ok(dir) => dir,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let body_sha256 = crate::cas::hash(&call.body);
    let auth = auth_identity(call.client);
    let client_name = call.client.name.clone();
    let key = call.key.clone();
    let journal = call.state.journal.clone();
    let state_dir = call.state.state_dir.clone();
    let items = args.items;
    let result = call
        .state
        .jobs
        .blocking(move |jobs| {
            job_input_blocking(jobs, &journal, &state_dir, &dir, &job, &auth, &client_name, &key, &body_sha256, items)
        })
        .await;
    crate::reply(result)
}

#[allow(clippy::too_many_arguments)]
fn job_input_blocking(
    jobs: &JobStore,
    journal: &Journal,
    state_dir: &Path,
    dir: &Path,
    job: &str,
    auth: &str,
    client_name: &str,
    key: &str,
    body_sha256: &str,
    items: Vec<InputItem>,
) -> ApiResult<JobInputResult> {
    let lock = lock_input(dir)?;
    let (records, commit_n) = recover_and_load(journal, dir, job).map_err(internal)?;

    // Step 1: look the key up in this job's input log (identity and job).
    if let Some(rec) = records.iter().find(|r| r.by == auth && r.key == key) {
        if rec.body_sha256 != body_sha256 {
            return Err(ErrorBody::new(ErrorCode::IdempotencyMismatch, "key already bound to another request body"));
        }
        if rec.n > commit_n {
            return Err(audit_pending(rec.n));
        }
        let n = rec.n;
        drop(lock);
        return finish_result(jobs, dir, job, n);
    }
    // A stopped recovery blocks every new key, even a valid one (PR #48 ruling 4-3).
    if let Some(staged) = records.iter().find(|r| r.n > commit_n) {
        return Err(audit_pending(staged.n));
    }

    // Step 2: validate in the spec order; nothing is recorded on refusal.
    let spec: ShimSpec =
        ych_platform::read_json(&dir.join(SPEC_FILE)).ok_or_else(|| internal("spec.json unreadable"))?;
    let terminal = spec.pty.is_some();
    let pipe = spec.stdin == ShimStdin::Pipe;
    let (names, bytes) = validate_items(&items, terminal, pipe, state_dir)?;
    if !pipe && !terminal {
        return Err(conflict_reason("no_input", "job has no input"));
    }
    let meta = JobStore::meta(dir)?;
    let (state, _) = jobs.state(dir, &meta);
    if state.is_final() {
        return Err(ErrorBody::new(ErrorCode::Conflict, "job is final")
            .with_detail(json!({ "reason": "job_final", "state": state })));
    }
    let ack: InputAck = ych_platform::read_json(&dir.join(INPUT_ACK)).unwrap_or_default();
    if ack.closed.is_some() || records.iter().any(record_has_eof) {
        return Err(conflict_reason("input_closed", "job input is closed"));
    }

    // Step 3: stage in input.jsonl, journal once, then commit.
    let after_seq = journal.head_seq().map_err(internal)?;
    let n = commit_n.saturating_add(1);
    let log_path = dir.join(INPUT_LOG);
    let previous_len = match fs::metadata(&log_path) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(internal(e)),
    };
    let record = InputRecord {
        n,
        key: key.to_owned(),
        by: auth.to_owned(),
        client: client_name.to_owned(),
        body_sha256: body_sha256.to_owned(),
        items,
        t: ych_platform::now_ms(),
        after_seq,
    };
    let mut line = serde_json::to_vec(&record).map_err(internal)?;
    line.push(b'\n');
    let mut file = crate::cas::private_file().create(true).append(true).open(&log_path).map_err(internal)?;
    if let Err(e) = file.write_all(&line).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = truncate_log(&log_path, previous_len);
        return Err(internal(e));
    }
    drop(file);
    // The first record in an input log needs its directory entry durable
    // before the journal event can make it proof of acceptance (M1). Keyed on
    // the log length, not on file creation: a failed directory sync leaves an
    // empty input.jsonl behind, and a retry of the same key must sync again.
    #[cfg(unix)]
    if previous_len == 0
        && let Err(e) = File::open(dir).and_then(|d| d.sync_all())
    {
        let _ = truncate_log(&log_path, previous_len);
        return Err(internal(e));
    }
    #[cfg(debug_assertions)]
    if std::env::var("YCH_TEST_CRASH").ok().as_deref() == Some("input.staged") {
        std::process::abort();
    }

    let event = InputEvent {
        client: client_name.to_owned(),
        auth: auth.to_owned(),
        job: job.to_owned(),
        n,
        key: key.to_owned(),
        items: names.iter().map(|name| (*name).to_owned()).collect(),
        bytes,
        recovered: false,
    };
    match journal.input_accepted(&event) {
        Ok(_) => {}
        Err(AppendError::NotWritten(_)) => {
            return if truncate_log(&log_path, previous_len).is_ok() {
                Err(internal("journal append failed"))
            } else {
                Err(audit_pending(n))
            };
        }
        Err(AppendError::Unknown(_)) => return Err(audit_pending(n)),
    }
    #[cfg(debug_assertions)]
    if std::env::var("YCH_TEST_CRASH").ok().as_deref() == Some("input.journaled") {
        std::process::abort();
    }

    write_commit(dir, n).map_err(internal)?;
    drop(lock);
    finish_result(jobs, dir, job, n)
}

/// Result of an `op.get {job}` lookup (spec §7.1).
pub(crate) enum InputOpGet {
    NotFound,
    Pending,
    Done(JobInputResult),
}

/// Look a `job.input` key up in one job's input log under its input lock,
/// after recovery (spec §12.9 step 1, §7.1).
pub(crate) fn op_get(
    jobs: &JobStore,
    journal: &Journal,
    client: &AuthorizedClient,
    key: &str,
    job: &str,
) -> ApiResult<InputOpGet> {
    let dir = jobs.dir(job)?;
    let lock = lock_input(&dir)?;
    let (records, commit_n) = recover_and_load(journal, &dir, job).map_err(internal)?;
    let auth = auth_identity(client);
    let Some(rec) = records.iter().find(|r| r.by == auth && r.key == key) else {
        return Ok(InputOpGet::NotFound);
    };
    if rec.n > commit_n {
        return Ok(InputOpGet::Pending);
    }
    let n = rec.n;
    drop(lock);
    Ok(InputOpGet::Done(finish_result(jobs, &dir, job, n)?))
}

fn finish_result(jobs: &JobStore, dir: &Path, job: &str, n: u64) -> ApiResult<JobInputResult> {
    wait_delivery(dir, n);
    let meta = JobStore::meta(dir)?;
    let (state, _) = jobs.state(dir, &meta);
    let deadline = Instant::now() + Duration::from_millis(ych_proto::interact::AWAIT_EVAL_MS);
    let (spec, ack, commit) = read_input_obs(dir, deadline).ok_or_else(|| internal("job has no input state"))?;
    let input = input_from(&spec, state, &ack, &commit).ok_or_else(|| internal("job has no input state"))?;
    let delivered = delivered_from(n, &ack);
    Ok(JobInputResult {
        job: job.to_owned(),
        n,
        state,
        delivered,
        input,
        untrusted: INPUT_UNTRUSTED.iter().map(|path| (*path).to_owned()).collect(),
    })
}

fn wait_delivery(dir: &Path, n: u64) {
    let deadline = Instant::now() + Duration::from_millis(INPUT_DELIVERY_WAIT_MS);
    loop {
        let ack: InputAck = ych_platform::read_json(&dir.join(INPUT_ACK)).unwrap_or_default();
        if ack.n >= n || ack.closed.is_some() || Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(POLL);
    }
}

fn validate_items(
    items: &[InputItem],
    terminal: bool,
    pipe: bool,
    state_dir: &Path,
) -> ApiResult<(Vec<&'static str>, u64)> {
    if items.is_empty() || items.len() > MAX_INPUT_ITEMS {
        return Err(bad_reason("items", "items must have 1-64 entries"));
    }
    let mut names = Vec::with_capacity(items.len());
    let mut bytes = 0u64;
    let mut secrets = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let kind = item.kind().map_err(|msg| bad_reason("items", msg))?;
        match kind {
            InputKind::Text(text) | InputKind::Line(text) => bytes += text.len() as u64,
            InputKind::Secret(name) => secrets.push(name),
            InputKind::Key(_) => {
                if !terminal {
                    return Err(bad_reason("not_pty", "key items need a terminal job"));
                }
            }
            InputKind::Eof => {
                if i + 1 != items.len() {
                    return Err(bad_reason("items", "eof must be the last item"));
                }
                if !pipe {
                    return Err(bad_reason("not_pipe", "eof needs a pipe job"));
                }
            }
        }
        names.push(kind.name());
    }
    for name in secrets {
        if !secret_exists(state_dir, name) {
            return Err(ErrorBody::new(ErrorCode::BadRequest, format!("unknown secret {name:?}"))
                .with_detail(json!({ "reason": "unknown_secret", "name": name })));
        }
    }
    Ok((names, bytes))
}

fn secret_exists(state_dir: &Path, name: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        use ych_platform::shim::sudo;
        let Ok(_lock) = ych_platform::input::lock_secrets_shared(state_dir) else { return false };
        sudo::read_secret(&state_dir.join("secrets").join(name)).is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state_dir, name);
        false
    }
}

fn record_has_eof(record: &InputRecord) -> bool {
    record.items.iter().any(|item| matches!(item.kind(), Ok(InputKind::Eof)))
}

fn auth_identity(client: &AuthorizedClient) -> String {
    if client.fingerprint.starts_with("bearer:") {
        client.fingerprint.clone()
    } else {
        format!("key:{}", client.fingerprint)
    }
}

fn lock_input(dir: &Path) -> ApiResult<File> {
    let file = crate::cas::private_file()
        .read(true)
        .create(true)
        .truncate(false)
        .open(dir.join(INPUT_LOCK))
        .map_err(internal)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => std::thread::sleep(POLL),
            Err(fs::TryLockError::WouldBlock) => {
                return Err(ErrorBody::new(ErrorCode::Conflict, "job input in progress"));
            }
            Err(fs::TryLockError::Error(e)) => return Err(internal(e)),
        }
    }
}

/// Read the input log (cutting an incomplete trailing line first) and run
/// the spec §12.9 step 1 recovery over records above `input.commit`.
fn recover_and_load(journal: &Journal, dir: &Path, job: &str) -> io::Result<(Vec<InputRecord>, u64)> {
    let log_path = dir.join(INPUT_LOG);
    let mut bytes = match fs::read(&log_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        let cut = bytes.iter().rposition(|&b| b == b'\n').map(|i| i + 1).unwrap_or(0);
        let file = OpenOptions::new().write(true).open(&log_path)?;
        file.set_len(cut as u64)?;
        file.sync_all()?;
        bytes.truncate(cut);
    }
    let mut records = Vec::new();
    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let record: InputRecord = serde_json::from_slice(line).map_err(io::Error::other)?;
        records.push(record);
    }
    records.sort_by_key(|record| record.n);
    let commit: InputCommit = ych_platform::read_json(&dir.join(INPUT_COMMIT)).unwrap_or_default();
    let mut commit_n = commit.n;
    let start = records.partition_point(|record| record.n <= commit.n);
    for record in &records[start..] {
        if record.n != commit_n.saturating_add(1) {
            break;
        }
        let audit = match journal.find_input_event(record.after_seq, job, record.n) {
            Ok(audit) => audit,
            // Unreadable audit evidence is treated like Damaged: stop here
            // and leave this and later records staged (M2).
            Err(_) => break,
        };
        match audit {
            InputAudit::Durable => {
                commit_n = record.n;
                write_commit(dir, commit_n)?;
            }
            InputAudit::Absent => {
                let Some(event) = event_from_record(job, record, true) else { break };
                match journal.input_accepted(&event) {
                    Ok(_) => {
                        commit_n = record.n;
                        write_commit(dir, commit_n)?;
                    }
                    Err(AppendError::NotWritten(_) | AppendError::Unknown(_)) => break,
                }
            }
            InputAudit::Unpublished | InputAudit::Damaged => break,
        }
    }
    Ok((records, commit_n))
}

fn event_from_record(job: &str, record: &InputRecord, recovered: bool) -> Option<InputEvent> {
    let mut items = Vec::with_capacity(record.items.len());
    let mut bytes = 0u64;
    for item in &record.items {
        let kind = item.kind().ok()?;
        if let InputKind::Text(text) | InputKind::Line(text) = kind {
            bytes += text.len() as u64;
        }
        items.push(kind.name().to_owned());
    }
    Some(InputEvent {
        client: record.client.clone(),
        auth: record.by.clone(),
        job: job.to_owned(),
        n: record.n,
        key: record.key.clone(),
        items,
        bytes,
        recovered,
    })
}

fn write_commit(dir: &Path, n: u64) -> io::Result<()> {
    write_json_atomic_named(&dir.join(INPUT_COMMIT), &InputCommit { n })
}

fn truncate_log(path: &Path, len: u64) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(len)?;
    file.sync_all()
}

fn write_json_atomic_named<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut file = crate::cas::private_file().create(true).truncate(true).open(&tmp)?;
    file.write_all(&serde_json::to_vec(value).map_err(io::Error::other)?)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn audit_pending(n: u64) -> ErrorBody {
    ErrorBody::new(ErrorCode::Conflict, "job.input outcome is pending audit")
        .with_detail(json!({ "reason": "audit_pending", "n": n }))
}

fn bad_reason(reason: &str, msg: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::BadRequest, msg.to_owned()).with_detail(json!({ "reason": reason }))
}

fn conflict_reason(reason: &str, msg: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::Conflict, msg.to_owned()).with_detail(json!({ "reason": reason }))
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::File;
    use std::io::Write;
    use std::time::{Duration, Instant};

    use serde_json::json;
    use ych_proto::JobState;
    use ych_proto::interact::{InputMode, JobInput};

    use super::*;
    use crate::jobs::test_util::test_store;

    fn write_spec(dir: &Path) -> std::io::Result<()> {
        ych_platform::write_json_atomic(
            &dir.join(SPEC_FILE),
            &json!({ "program": ["true"], "cwd": "/", "env": [], "stdin": "pipe" }),
        )
    }

    /// Criterion: `input_state` on a status directory with a 64 GiB sparse
    /// log and a 100k-line `input.jsonl` still answers within 50 ms (only the
    /// small state files are read; spec §12.10, PR #48 ruling 4-4).
    #[test]
    fn input_state_ignores_large_log_and_input_log() -> std::io::Result<()> {
        let (store, dir) = test_store("input-state-fast", &[])?;
        write_spec(&dir)?;
        ych_platform::write_json_atomic(&dir.join(INPUT_COMMIT), &InputCommit { n: 3 })?;
        ych_platform::write_json_atomic(&dir.join(INPUT_ACK), &InputAck { n: 2, t: 1, closed: None })?;
        let out = File::create(dir.join(ych_platform::OUT_FILE))?;
        out.set_len(64 * 1024 * 1024 * 1024)?;
        let mut input_log = std::io::BufWriter::new(File::create(dir.join(INPUT_LOG))?);
        for n in 1..=100_000u64 {
            writeln!(input_log, "{{\"n\":{n},\"fill\":\"{}\"}}", "x".repeat(160))?;
        }
        input_log.flush()?;
        drop(input_log);

        let started = Instant::now();
        let state = store.input_state(&dir, JobState::Running, Instant::now() + Duration::from_secs(5));
        let elapsed = started.elapsed();
        let state = state.ok_or_else(|| std::io::Error::other("input_state returned None before the deadline"))?;
        assert_eq!(state, JobInput { mode: InputMode::Pipe, open: true, queued: 1 });
        assert!(elapsed < Duration::from_millis(50), "input_state took {elapsed:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Criterion: once `deadline` has passed, `input_state` returns `None`
    /// without reading any file (here `spec.json` is a FIFO that would block
    /// a reader; spec §12.10, PR #48 ruling 4-4).
    #[test]
    fn input_state_past_deadline_reads_nothing() -> std::io::Result<()> {
        let (store, dir) = test_store("input-state-deadline", &[])?;
        let fifo = dir.join(SPEC_FILE);
        let made = std::process::Command::new("mkfifo").arg(&fifo).status()?;
        assert!(made.success(), "mkfifo failed");
        let deadline = Instant::now() - Duration::from_millis(1);
        let (tx, rx) = std::sync::mpsc::channel();
        let cleanup = store.state_dir.clone();
        std::thread::spawn(move || {
            let value = store.input_state(&dir, JobState::Running, deadline);
            let _ = tx.send(value);
        });
        let value =
            rx.recv_timeout(Duration::from_millis(500)).expect("input_state blocked on a file read past the deadline");
        assert!(value.is_none(), "past the deadline input_state must return None");
        let _ = std::fs::remove_dir_all(cleanup);
        Ok(())
    }

    /// M5: `delivered` and `queued` come from the same ack observation:
    /// ack n=1, commit n=1 → delivered true, queued 0; ack n=0, commit n=1 →
    /// delivered false, queued 1.
    #[test]
    fn input_from_takes_delivered_and_queued_from_one_ack() -> std::io::Result<()> {
        let spec: ShimSpec =
            serde_json::from_value(json!({ "program": ["cat"], "cwd": "/", "env": [], "stdin": "pipe" }))
                .map_err(std::io::Error::other)?;
        let commit = InputCommit { n: 1 };
        let ack = InputAck { n: 1, t: 1, closed: None };
        let input =
            input_from(&spec, JobState::Running, &ack, &commit).ok_or_else(|| std::io::Error::other("pipe input"))?;
        assert_eq!(input, JobInput { mode: InputMode::Pipe, open: true, queued: 0 });
        assert!(delivered_from(1, &ack));
        let ack = InputAck { n: 0, t: 0, closed: None };
        let input =
            input_from(&spec, JobState::Running, &ack, &commit).ok_or_else(|| std::io::Error::other("pipe input"))?;
        assert_eq!(input, JobInput { mode: InputMode::Pipe, open: true, queued: 1 });
        assert!(!delivered_from(1, &ack));
        Ok(())
    }

    fn tmp_root(tag: &str) -> std::io::Result<PathBuf> {
        let root =
            std::env::temp_dir().join(format!("ych-recover-{tag}-{}-{}", std::process::id(), ych_platform::now_ms()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root)?;
        Ok(root)
    }

    fn staged_record(n: u64, key: &str, line: &str, after_seq: u64) -> InputRecord {
        InputRecord {
            n,
            key: key.to_owned(),
            by: "bearer:t".into(),
            client: "t".into(),
            body_sha256: format!("body{n}"),
            items: vec![serde_json::from_value(json!({ "line": line })).expect("line item")],
            t: 1,
            after_seq,
        }
    }

    fn append_record(path: &Path, record: &InputRecord) -> std::io::Result<()> {
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(&serde_json::to_vec(record).map_err(std::io::Error::other)?)?;
        file.write_all(b"\n")?;
        file.sync_all()
    }

    fn audit_event(n: u64) -> InputEvent {
        InputEvent {
            client: "t".into(),
            auth: "bearer:t".into(),
            job: "j1".into(),
            n,
            key: format!("{n:026}"),
            items: vec!["line".into()],
            bytes: 1,
            recovered: false,
        }
    }

    fn journal_accepted(journal: &Journal, n: u64) -> std::io::Result<u64> {
        journal.input_accepted(&audit_event(n)).map_err(|e| match e {
            AppendError::NotWritten(e) | AppendError::Unknown(e) => e,
        })
    }

    fn journal_values(root: &Path) -> Vec<serde_json::Value> {
        fs::read_to_string(root.join("journal/journal.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    /// T2(c): recovery advances `input.commit` only over a contiguous prefix
    /// of Durable/Absent records. Durable, Unpublished, Absent → commit 1 and
    /// n=2/n=3 stay staged with no new journal event; Absent, Absent → commit
    /// 3 with one `recovered: true` event per record.
    #[test]
    fn recovery_advances_contiguous_prefix() -> std::io::Result<()> {
        let root = tmp_root("prefix")?;
        let journal = Journal::open(&root, [7; 32])?;
        let job_dir = root.join("jobs/j1");
        fs::create_dir_all(&job_dir)?;
        let log_path = job_dir.join(INPUT_LOG);
        let h0 = journal.head_seq()?;
        journal_accepted(&journal, 1)?;
        let h1 = journal.head_seq()?;
        append_record(&log_path, &staged_record(1, "k1", "a", h0))?;
        let head_before_n2 = fs::read(root.join("journal/head"))?;
        journal_accepted(&journal, 2)?;
        fs::write(root.join("journal/head"), &head_before_n2)?;
        append_record(&log_path, &staged_record(2, "k2", "b", h1))?;
        append_record(&log_path, &staged_record(3, "k3", "c", h1))?;
        let journal_before = journal_values(&root);
        let (records, commit_n) = recover_and_load(&journal, &job_dir, "j1")?;
        assert_eq!(records.len(), 3);
        assert_eq!(commit_n, 1);
        let commit: InputCommit = ych_platform::read_json(&job_dir.join(INPUT_COMMIT))
            .ok_or_else(|| std::io::Error::other("input.commit missing"))?;
        assert_eq!(commit.n, 1);
        assert_eq!(fs::read_to_string(&log_path)?.lines().count(), 3, "n=2 and n=3 must stay staged");
        let journal_after = journal_values(&root);
        assert_eq!(journal_after.len(), journal_before.len(), "recovery appended an event past the stopped record");
        assert!(
            journal_after.iter().all(|v| !(v["op"] == "job.input" && v["n"] == 3)),
            "n=3 was journaled: {journal_after:?}"
        );

        let root2 = tmp_root("absent")?;
        let journal = Journal::open(&root2, [7; 32])?;
        let job_dir = root2.join("jobs/j1");
        fs::create_dir_all(&job_dir)?;
        let log_path = job_dir.join(INPUT_LOG);
        let h0 = journal.head_seq()?;
        journal_accepted(&journal, 1)?;
        let h1 = journal.head_seq()?;
        append_record(&log_path, &staged_record(1, "k1", "a", h0))?;
        append_record(&log_path, &staged_record(2, "k2", "b", h1))?;
        append_record(&log_path, &staged_record(3, "k3", "c", h1))?;
        let (records, commit_n) = recover_and_load(&journal, &job_dir, "j1")?;
        assert_eq!(records.len(), 3);
        assert_eq!(commit_n, 3);
        let commit: InputCommit = ych_platform::read_json(&job_dir.join(INPUT_COMMIT))
            .ok_or_else(|| std::io::Error::other("input.commit missing"))?;
        assert_eq!(commit.n, 3);
        let lines = journal_values(&root2);
        for n in [2u64, 3] {
            let events: Vec<_> = lines.iter().filter(|v| v["op"] == "job.input" && v["n"] == n).collect();
            assert_eq!(events.len(), 1, "n={n}: {events:?}");
            assert_eq!(events[0]["recovered"], true, "n={n}: {events:?}");
        }
        let n1: Vec<_> = lines.iter().filter(|v| v["op"] == "job.input" && v["n"] == 1).collect();
        assert_eq!(n1.len(), 1, "{n1:?}");
        assert_ne!(n1[0]["recovered"], true, "{n1:?}");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
        Ok(())
    }
}
