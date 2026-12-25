//! Journal, durable mutation keys and undo (spec §7.1, §17, ADR-0012).
//! reserve → path locks → compute → begin → act → end. After begin,
//! failure or dropping the transaction always rechecks the actual paths.
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ych_auth::AuthorizedClient;
use ych_platform::write_json_atomic;
use ych_proto::hist::*;
use ych_proto::{ErrorBody, ErrorCode};
use ych_text::redact::{Policy, Redactor};

pub(crate) use crate::cas::{Change, FileState, KeyGuard, Reservation};
use crate::cas::{hash, private_dir, private_file, read_json};
use crate::jobs::ApiResult;
use crate::routes::Call;
use crate::{Resp, cas, parse, reply};

pub(crate) fn internal<T>(_: T) -> ErrorBody {
    ErrorBody::new(ErrorCode::Internal, "journal operation failed")
}

pub(crate) mod input;

/// Why [`Journal::append_checked`] failed.
#[derive(Debug)]
pub(crate) enum AppendError {
    /// Nothing was written to `journal.jsonl`.
    NotWritten(io::Error),
    /// Writing started: the line may be in the file, complete or torn.
    Unknown(io::Error),
}

impl AppendError {
    fn into_io(self) -> io::Error {
        match self {
            AppendError::NotWritten(e) | AppendError::Unknown(e) => e,
        }
    }
}

type Pending = Arc<std::sync::Mutex<HashMap<String, (String, String)>>>;
#[derive(Debug, Clone)]
pub(crate) struct Journal {
    pub(crate) dir: PathBuf,
    pub(crate) cas: PathBuf,
    mask_key: MaskKey,
    pending: Pending,
}

#[derive(Clone)]
struct MaskKey([u8; 32]);
impl std::fmt::Debug for MaskKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MaskKey(..)")
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Paths {
    pub(crate) path: PathBuf,
    pub(crate) to: Option<PathBuf>,
    /// Private check on the identity/op/key when the public fields need masking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) binding: Option<String>,
    /// Permission bits of `path` / `to` before the change (regular files),
    /// so undo can recreate a removed file without widening access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) to_mode: Option<u32>,
    /// `[uid, gid]` of `path` / `to` before the change, with `mode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) owner: Option<(u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) to_owner: Option<(u32, u32)>,
}

#[derive(Serialize, Deserialize, PartialEq)]
struct Head {
    seq: u64,
    hash: String,
}
impl Head {
    fn empty() -> Self {
        Self { seq: 0, hash: GENESIS_HASH.into() }
    }

    // Don't reuse a sequence number after a failed head update. Read the
    // tail only, expanding the window for unusually long masked paths.
    fn matches(&self, log: &mut File) -> io::Result<bool> {
        let len = log.metadata()?.len();
        if len == 0 {
            return Ok(*self == Self::empty());
        }
        let mut window = 4096;
        let mut buf = Vec::new();
        loop {
            let start = len.saturating_sub(window);
            log.seek(SeekFrom::Start(start))?;
            buf.clear();
            log.read_to_end(&mut buf)?;
            if buf.pop() != Some(b'\n') {
                return Ok(false);
            }
            let offset = buf.iter().rposition(|&b| b == b'\n').map(|i| i + 1);
            if start == 0 || offset.is_some() {
                let line = &buf[offset.unwrap_or(0)..];
                return Ok(hash(line) == self.hash && serde_json::from_slice::<JournalEntry>(line)?.seq == self.seq);
            }
            window = window.saturating_mul(2);
        }
    }
}

fn entry(client: &AuthorizedClient, op: &str) -> JournalEntry {
    let fp = &client.fingerprint;
    let auth = if fp.starts_with("bearer:") { fp.clone() } else { format!("key:{fp}") };
    JournalEntry { op: op.into(), auth, by: client.name.clone(), ..Default::default() }
}

impl Journal {
    fn init(state: &Path) -> io::Result<Self> {
        let dir = state.join("journal");
        let cas = state.join("cas/sha256");
        for d in [&dir, &dir.join("keys"), &dir.join("ops"), &state.join("cas"), &cas] {
            private_dir(d)?;
        }
        Ok(Self { dir, cas, pending: Default::default(), mask_key: MaskKey([0; 32]) })
    }

    /// `host_key` is the §14.3 redaction key (`derive_host_key` of the host's
    /// private key), the same one `JobStore` uses, so journal placeholders
    /// match the ones clients see and stay stable across restarts.
    pub(crate) fn open(state_dir: &Path, host_key: [u8; 32]) -> io::Result<Self> {
        let mut j = Self::init(state_dir)?;
        j.mask_key = MaskKey(host_key);
        let _guard = j.lock()?;
        let file = j.dir.join("journal.jsonl");
        if !file.try_exists()? && !j.dir.join("head").try_exists()? {
            private_file().create_new(true).open(file)?.sync_all()?;
            write_json_atomic(&j.dir.join("head"), &Head::empty())?;
        }
        let mut entries = Vec::new();
        let check = j.scan(true, |e| entries.push(e))?;
        // Keep verification available on damage, but don't act on a broken chain.
        if check.ok {
            let ends: std::collections::HashSet<_> = entries.iter().filter_map(|e| e.r#ref).collect();
            for i in 0..entries.len() {
                let e = &entries[i];
                if e.phase == Phase::Begin && !ends.contains(&e.seq) {
                    let outcome = match j.paths(e.seq) {
                        Err(err) if err.kind() == io::ErrorKind::NotFound => Outcome::Failed,
                        Err(err) => return Err(err),
                        Ok(paths) => inspect(e, &paths),
                    };
                    let code = (outcome == Outcome::Unknown).then_some(ErrorCode::Conflict);
                    entries.push(j.append(end_entry(e, outcome, code, true))?);
                }
            }
            j.recover_keys(&entries)?;
            let mut pending = j.pending.lock().unwrap_or_else(|e| e.into_inner());
            for e in entries {
                if let Some(job) = e.job {
                    if e.op == "exec" {
                        pending.insert(job, (e.by, e.auth));
                    } else if e.op == "exec.end" {
                        pending.remove(&job);
                    }
                }
            }
        }
        Ok(j)
    }

    pub(crate) fn paths(&self, seq: u64) -> io::Result<Paths> {
        read_json(&self.dir.join(format!("ops/{seq}.json")))
    }

    // A stable inode shared by daemon threads and host-local CLI processes.
    pub(crate) fn lock(&self) -> io::Result<File> {
        let f = private_file().create(true).truncate(false).open(self.dir.join("lock"))?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(f),
                Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Caller holds the journal lock. Hash the exact bytes, excluding LF.
    fn append(&self, e: JournalEntry) -> io::Result<JournalEntry> {
        self.append_checked(e).map_err(AppendError::into_io)
    }

    /// [`append`](Self::append) that tells whether a failure may have left
    /// the line in `journal.jsonl` (rev 4, spec §12.9 step 3): every error
    /// before the first byte is written is `NotWritten`; any later error
    /// (write, fsync, head publication) is `Unknown`, because a complete line
    /// may be durable even though `head` was not published.
    pub(crate) fn append_checked(&self, mut e: JournalEntry) -> Result<JournalEntry, AppendError> {
        let not = AppendError::NotWritten;
        let target = self.dir.join("head");
        let head = if target.try_exists().map_err(not)? { read_json(&target).map_err(not)? } else { Head::empty() };
        let mut file = private_file()
            .read(true)
            .create(head.seq == 0)
            .append(true)
            .open(self.dir.join("journal.jsonl"))
            .map_err(not)?;
        if !head.matches(&mut file).map_err(not)? {
            return Err(not(io::Error::other("journal head mismatch")));
        }
        e.seq = head.seq.checked_add(1).ok_or_else(|| not(io::ErrorKind::InvalidData.into()))?;
        e.prev = head.hash;
        e.t = ych_platform::now_ms();
        let mut bytes = serde_json::to_vec(&e).map_err(|err| not(err.into()))?;
        let head = Head { seq: e.seq, hash: hash(&bytes) };
        bytes.push(b'\n');
        let unknown = AppendError::Unknown;
        file.write_all(&bytes).map_err(unknown)?;
        file.sync_all().map_err(unknown)?;
        write_json_atomic(&target, &head).map_err(unknown)?;
        Ok(e)
    }

    fn scan(&self, startup: bool, mut visit: impl FnMut(JournalEntry)) -> io::Result<JournalVerifyResult> {
        let mut result = JournalVerifyResult { ok: true, lines: 0, fault: None };
        let mut head = Head::empty();
        let path = self.dir.join("head");
        let saved = ych_platform::read_json::<Head>(&path);
        let mut lag = false;
        let mut reader = BufReader::new(File::open(self.dir.join("journal.jsonl"))?);
        let mut bytes = Vec::new();
        loop {
            bytes.clear();
            if reader.read_until(b'\n', &mut bytes)? == 0 {
                break;
            }
            result.lines += 1;
            if result.fault.is_some() {
                continue;
            }
            let parsed = bytes.strip_suffix(b"\n").and_then(|s| serde_json::from_slice::<JournalEntry>(s).ok());
            let reason = match &parsed {
                None => "json",
                Some(e) if e.seq != result.lines => "seq",
                Some(e) if e.prev != head.hash => "prev",
                Some(_) => "",
            };
            if let Some(e) = parsed.filter(|_| reason.is_empty()) {
                lag = saved.as_ref() == Some(&head);
                head = Head { seq: e.seq, hash: hash(&bytes[..bytes.len() - 1]) };
                visit(e);
            } else {
                result.fault = Some(JournalFault {
                    line: result.lines,
                    seq: serde_json::from_slice::<Value>(&bytes).ok().and_then(|v| v["seq"].as_u64()),
                    reason: reason.into(),
                });
            }
        }
        if result.fault.is_none() && saved.as_ref() != Some(&head) {
            // Power loss between fsync of a complete line and head publication,
            // or a failed fsync. Publish only what is on disk: fsync the file
            // first (rev 4, spec §17.1; a `job.input` event counts only at or
            // below the published head, §12.9).
            if startup && (lag || (head.seq == 0 && !path.try_exists()?)) {
                private_file().read(true).append(true).open(self.dir.join("journal.jsonl"))?.sync_all()?;
                write_json_atomic(&path, &head)?;
            } else {
                result.fault = Some(JournalFault { line: 0, seq: Some(head.seq), reason: "head".into() });
            }
        }
        result.ok = result.fault.is_none();
        Ok(result)
    }

    fn entries(&self) -> ApiResult<Vec<JournalEntry>> {
        let _guard = self.lock().map_err(internal)?;
        let mut entries = Vec::new();
        let check = self.scan(false, |e| entries.push(e)).map_err(internal)?;
        if !check.ok {
            return Err(internal("broken chain"));
        }
        Ok(entries)
    }

    fn mask(&self) -> ApiResult<Redactor> {
        #[cfg(any(target_os = "linux", windows))]
        let secrets = {
            let state = self.dir.parent().ok_or_else(|| internal("state"))?;
            let _dir = ych_platform::secret_store::private_dir(state).map_err(internal)?;
            ych_platform::secret_store::registered(state).map_err(internal)?
        };
        #[cfg(not(any(target_os = "linux", windows)))]
        let secrets = Vec::new();
        Ok(Redactor::new(&secrets, &self.mask_key.0))
    }

    pub(crate) fn mask_path(&self, path: &Path) -> ApiResult<String> {
        let mask = self.mask()?;
        let s = path.to_string_lossy();
        Ok(mask_journal(&mask, &s, &s))
    }

    /// Steps 2–4. No handler receives a Txn until both private records are durable.
    pub(crate) fn begin(
        &self,
        client: &AuthorizedClient,
        c: &Change,
        key: Option<KeyGuard>,
        result: &Value,
    ) -> ApiResult<Txn> {
        let binding = key.as_ref().map(|k| k.binding(client, c.op)).transpose()?;
        let mask = self.mask()?;
        let scope = c.path.to_string_lossy();
        let wire = |s: &FileState| s.wire().to_owned();
        let mut e = JournalEntry {
            phase: Phase::Begin,
            path: Some(mask_journal(&mask, &scope, &scope)),
            to: c.to.as_deref().map(|p| {
                let s = p.to_string_lossy();
                mask_journal(&mask, &s, &s)
            }),
            pre: Some(wire(&c.pre)),
            post: Some(wire(&c.post)),
            to_pre: c.to_pre.as_ref().map(wire),
            to_post: c.to_post.as_ref().map(wire),
            recursive: c.recursive.then_some(true),
            undo_of: c.undo_of,
            key: key.as_ref().map(|k| k.key.clone()),
            note: c.note.clone(),
            ..entry(client, c.op)
        };
        let auth = e.auth.clone();
        redact(&mut e, &mask, &scope);
        let protected = e.auth != auth || e.key.as_deref() != key.as_ref().map(|k| k.key.as_str());
        let attrs = cas::file_attrs(&c.path, &c.pre);
        let to_attrs = c.to.as_deref().zip(c.to_pre.as_ref()).and_then(|(p, s)| cas::file_attrs(p, s));
        let paths = Paths {
            path: c.path.clone(),
            to: c.to.clone(),
            binding: binding.as_deref().filter(|_| protected).map(cas::binding_id),
            mode: attrs.map(|a| a.mode),
            to_mode: to_attrs.map(|a| a.mode),
            owner: attrs.and_then(|a| a.owner),
            to_owner: to_attrs.and_then(|a| a.owner),
        };
        let _lock = self.lock().map_err(internal)?;
        e.cas = Some(cas::save(&self.cas, &c.path, &c.pre, c.save_pre).map_err(internal)?);
        if let (Some(p), Some(pre)) = (&c.to, &c.to_pre) {
            e.to_cas = Some(cas::save(&self.cas, p, pre, c.save_to_pre).map_err(internal)?);
        }
        let begin = self.append(e).map_err(internal)?;
        let seq = begin.seq;
        let prepare = || -> io::Result<()> {
            write_json_atomic(&self.dir.join(format!("ops/{seq}.json")), &paths)?;
            if let Some(k) = key {
                k.prepare(Some(seq), result)?;
            }
            Ok(())
        };
        if let Err(err) = prepare() {
            self.append(end_entry(&begin, Outcome::Failed, Some(ErrorCode::Internal), false)).map_err(internal)?;
            return Err(internal(err));
        }
        Ok(Txn { seq: Some(seq), journal: self.clone(), begin, paths, binding, finished: false })
    }

    pub(crate) fn exec_accepted(&self, client: &AuthorizedClient, job: &str, args: &ych_proto::ExecArgs, key: &str) {
        let record = || -> ApiResult<()> {
            let mask = self.mask()?;
            let mut e = JournalEntry {
                job: Some(job.into()),
                key: Some(key.into()),
                note: args.note.clone(),
                ..entry(client, "exec")
            };
            redact(&mut e, &mask, job);
            // Mask before JSON escaping and before truncation. Preserve argv
            // boundaries, including embedded whitespace, in the preview.
            let full = |s: &str| mask_journal(&mask, job, s);
            let cmd = if let Some(argv) = &args.argv {
                serde_json::to_string(&argv.iter().map(|s| full(s)).collect::<Vec<_>>()).map_err(internal)?
            } else {
                full(args.sh.as_deref().unwrap_or_default())
            };
            e.cmd = Some(cmd.chars().take(MAX_JOURNAL_TEXT).collect());
            let _guard = self.lock().map_err(internal)?;
            let e = self.append(e).map_err(internal)?;
            self.pending.lock().unwrap_or_else(|e| e.into_inner()).insert(job.into(), (e.by, e.auth));
            Ok(())
        };
        if record().is_err() {
            eprintln!("ychd: cannot journal accepted job");
        }
    }

    pub(crate) fn raw_read(&self, client: &AuthorizedClient, op: &str, target: &str) -> ApiResult<()> {
        let mask = self.mask()?;
        let mut e = entry(client, op);
        e.raw = Some(true);
        if op == "job.output" {
            e.job = Some(target.into());
        } else {
            e.path = Some(mask_journal(&mask, target, target));
        }
        redact(&mut e, &mask, target);
        let _guard = self.lock().map_err(internal)?;
        self.append(e).map_err(internal)?;
        Ok(())
    }
}

/// Mask a journal text field the way job output is masked (spec §17.1,
/// §14.2): registered secrets first (§14 item 1), then policy Full.
fn mask_journal(mask: &Redactor, scope: &str, value: &str) -> String {
    let registered = mask.scrub_text(scope, value, Policy::RegisteredOnly);
    mask.scrub_text(scope, &registered, Policy::Full)
}

fn redact(e: &mut JournalEntry, mask: &Redactor, scope: &str) {
    let full = |v: &str| mask_journal(mask, scope, v);
    e.by = full(&e.by);
    e.auth = full(&e.auth);
    e.key = e.key.as_deref().map(full);
    e.note = e.note.as_deref().map(|s| full(s).chars().take(MAX_JOURNAL_TEXT).collect());
}

#[derive(PartialEq)]
enum Outcome {
    Success,
    Failed,
    Unknown,
}

fn inspect(e: &JournalEntry, paths: &Paths) -> Outcome {
    let mut pre = true;
    let mut post = true;
    for (path, before, after) in [(Some(&paths.path), &e.pre, &e.post), (paths.to.as_ref(), &e.to_pre, &e.to_post)] {
        let Some(path) = path else {
            if before.is_some() || after.is_some() {
                return Outcome::Unknown;
            }
            continue;
        };
        let Ok(now) = FileState::of(path) else {
            return Outcome::Unknown;
        };
        if e.recursive == Some(true) && now == FileState::Dir {
            return Outcome::Unknown;
        }
        pre &= before.as_deref() == Some(now.wire());
        post &= after.as_deref() == Some(now.wire());
    }
    if post {
        Outcome::Success
    } else if pre {
        Outcome::Failed
    } else {
        Outcome::Unknown
    }
}

fn end_entry(e: &JournalEntry, outcome: Outcome, code: Option<ErrorCode>, recovered: bool) -> JournalEntry {
    JournalEntry {
        phase: Phase::End,
        r#ref: Some(e.seq),
        op: e.op.clone(),
        by: e.by.clone(),
        auth: e.auth.clone(),
        ok: Some(outcome == Outcome::Success),
        unknown: (outcome == Outcome::Unknown).then_some(true),
        recovered: recovered.then_some(true),
        code,
        ..Default::default()
    }
}

#[derive(Debug)]
#[must_use = "every begin needs an end (spec §17.1)"]
pub(crate) struct Txn {
    pub seq: Option<u64>,
    journal: Journal,
    begin: JournalEntry,
    paths: Paths,
    binding: Option<PathBuf>,
    finished: bool,
}

impl Txn {
    pub(crate) fn end(mut self, outcome: Result<(), ErrorCode>) -> ApiResult<()> {
        self.finish(outcome).map_err(internal)
    }

    fn finish(&mut self, result: Result<(), ErrorCode>) -> io::Result<()> {
        // After an append starts, only startup recovery can tell if it landed.
        self.finished = true;
        let outcome = if result.is_ok() {
            Outcome::Success
        } else if inspect(&self.begin, &self.paths) == Outcome::Failed {
            Outcome::Failed
        } else {
            Outcome::Unknown
        };
        let _guard = self.journal.lock()?;
        let end = self.journal.append(end_entry(&self.begin, outcome, result.err(), false))?;
        if let Some(path) = &self.binding {
            cas::finish_key(path, &self.begin, &end)?;
        }
        Ok(())
    }
}

impl Drop for Txn {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.finish(Err(ErrorCode::Internal));
        }
    }
}

/// Host-local events serialize with daemon appends, never with startup recovery.
pub fn local_event(state_dir: &Path, op: &str) -> io::Result<()> {
    let j = Journal::init(state_dir)?;
    let _lock = j.lock()?;
    j.append(JournalEntry { op: op.into(), by: "local".into(), auth: "local".into(), ..Default::default() })?;
    Ok(())
}

impl Journal {
    fn list(&self, args: HistListArgs, entries: &[JournalEntry]) -> ApiResult<Value> {
        let limit = args.limit.unwrap_or(DEFAULT_HIST_LIMIT);
        if limit > MAX_HIST_LIMIT {
            return Err(ErrorBody::new(ErrorCode::BadRequest, "invalid limit"));
        }
        let ends: HashMap<_, _> = entries.iter().filter_map(|e| e.r#ref.map(|r| (r, e))).collect();
        let undone: HashMap<_, _> = entries
            .iter()
            .filter(|e| ends.get(&e.seq).is_some_and(|end| end.ok == Some(true)))
            .filter_map(|e| e.undo_of.map(|seq| (seq, e.seq)))
            .collect();
        let mut items: Vec<HistItem> = Vec::new();
        let mut next = None;
        for e in entries.iter().rev() {
            if e.phase == Phase::End || args.before.is_some_and(|b| b <= e.seq) {
                continue;
            }
            if let Some(p) = args.path.as_deref()
                && e.path.as_deref() != Some(p)
                && e.to.as_deref() != Some(p)
                && !(e.phase == Phase::Begin
                    && self
                        .paths(e.seq)
                        .is_ok_and(|paths| paths.path == Path::new(p) || paths.to.as_deref() == Some(Path::new(p))))
            {
                continue;
            }
            if items.len() >= limit as usize {
                next = items.last().map(|item| item.seq);
                break;
            }
            let end = ends.get(&e.seq).copied().unwrap_or(e);
            let ok = end.ok.filter(|_| end.unknown != Some(true));
            items.push(HistItem {
                seq: e.seq,
                t: e.t,
                by: e.by.clone(),
                op: e.op.clone(),
                ok,
                code: end.code,
                path: e.path.clone(),
                to: e.to.clone(),
                job: e.job.clone(),
                cmd: e.cmd.clone(),
                state: e.state,
                exit: e.exit.clone(),
                note: e.note.clone(),
                undoable: ok == Some(true) && cas::available(&self.cas, e) && self.paths(e.seq).is_ok(),
                undone_by: undone.get(&e.seq).copied(),
            });
        }
        serde_json::to_value(HistListResult {
            entries: items,
            next,
            untrusted: HIST_LIST_UNTRUSTED.iter().map(|s| s.to_string()).collect(),
        })
        .map_err(internal)
    }

    fn dispatch(&self, call: &Call<'_>) -> ApiResult<Value> {
        match call.op {
            "journal.verify" => {
                parse::<JournalVerifyArgs>(&call.body)?;
                let _guard = self.lock().map_err(internal)?;
                Ok(json!(self.scan(false, |_| {}).map_err(internal)?))
            }
            "hist.list" => self.list(parse(&call.body)?, &self.entries()?),
            "hist.get" => {
                let HistGetArgs { seq } = parse(&call.body)?;
                let entries = self.entries()?;
                let seq = entries
                    .iter()
                    .find(|e| e.seq == seq)
                    .map(|e| e.r#ref.unwrap_or(seq))
                    .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown sequence"))?;
                let lines: Vec<_> = entries.iter().filter(|e| e.seq == seq || e.r#ref == Some(seq)).collect();
                Ok(json!({"entries":lines,"untrusted":HIST_GET_UNTRUSTED}))
            }
            "undo" => {
                let args = parse(&call.body)?;
                match self.reserve(call.client, call.op, &call.key, &call.body)? {
                    Reservation::Replay(r) => Ok(r),
                    Reservation::Fresh(key) => self.undo(call.client, &call.state.locks, key, args, &self.entries()?),
                }
            }
            _ => Err(ErrorBody::new(ErrorCode::UnsupportedOp, "unknown journal operation")),
        }
    }
}

pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    reply(tokio::task::block_in_place(|| call.state.journal.dispatch(call)))
}

/// Track outstanding *events* only. Always derive job state from disk.
pub(crate) async fn background(state: Arc<crate::State>) {
    loop {
        let j = state.journal.clone();
        let _ = state
            .jobs
            .blocking(move |jobs| {
                let pending = j.pending.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let view = ych_proto::View { budget: Some(0), mode: Some(ych_proto::ViewMode::None) };
                for (job, (by, auth)) in pending {
                    let (state, exit) = match jobs.result(&job, Some(&view)) {
                        Ok(r) if r.state.is_final() => (r.state, r.exit),
                        Err(e) if e.error.code == ErrorCode::NotFound => (ych_proto::JobState::Lost, None),
                        _ => continue,
                    };
                    let _guard = j.lock().map_err(internal)?;
                    j.append(JournalEntry {
                        by,
                        auth,
                        op: "exec.end".into(),
                        job: Some(job.clone()),
                        state: Some(state),
                        exit,
                        ..Default::default()
                    })
                    .map_err(internal)?;
                    j.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&job);
                }
                Ok(())
            })
            .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Spec §17.1 "Failures": with the file already at `post`, `end(Err)`
    /// records `unknown` and keeps the binding; at `pre` it deletes the
    /// binding; dropping an unfinished Txn behaves like `end(Err)`.
    #[test]
    fn end_err_rechecks_states() -> std::io::Result<()> {
        use ych_proto::hist::OpState;
        let root = std::env::temp_dir().join(format!("ych-failure-{}-{}", std::process::id(), ych_platform::now_ms()));
        std::fs::create_dir(&root)?;
        let j = Journal::open(&root, [7; 32])?;
        let c =
            AuthorizedClient { fingerprint: "SHA256:test".into(), name: "test".into(), role: ych_auth::Role::Admin };
        let key = "00000000000000000000000001";
        let path = root.join("file");
        std::fs::write(&path, b"post")?;
        let change = Change {
            op: "fs.write",
            path: path.clone(),
            to: None,
            pre: FileState::Absent,
            post: FileState::of(&path)?,
            to_pre: None,
            to_post: None,
            save_pre: false,
            save_to_pre: false,
            recursive: false,
            note: None,
            undo_of: None,
        };
        std::fs::remove_file(&path)?;
        for (i, (act, abandon)) in [(false, false), (false, true), (true, false), (true, true)].into_iter().enumerate()
        {
            let key = if i == 3 { "00000000000000000000000002" } else { key };
            let reserve = |body: &[u8]| j.reserve(&c, "fs.write", key, body);
            let Reservation::Fresh(k) = reserve(b"body").expect("released key") else { panic!("unexpected replay") };
            assert_eq!(reserve(b"body").expect_err("reserved").error.code, ErrorCode::Conflict);
            assert_eq!(reserve(b"other").expect_err("mismatch").error.code, ErrorCode::IdempotencyMismatch);
            let txn = j.begin(&c, &change, Some(k), &serde_json::json!({"size":4})).expect("begin");
            let seq = txn.seq.expect("begin seq");
            assert_eq!(j.lookup_key(&c, key).expect("prepared")[0].1, OpState::Pending);
            if act {
                std::fs::write(&path, b"post")?;
            }
            if abandon {
                drop(txn);
            } else {
                txn.end(Err(ErrorCode::Internal)).expect("record failure");
            }
            let entries = std::fs::read_to_string(root.join("journal/journal.jsonl"))?;
            let last: serde_json::Value = serde_json::from_str(entries.lines().last().expect("end"))?;
            assert_eq!(last["ref"], seq);
            assert_eq!(last["ok"], false);
            assert_eq!(last["unknown"].as_bool().unwrap_or(false), act);
            let bindings = j.lookup_key(&c, key).expect("lookup");
            if act {
                assert_eq!(bindings, vec![("fs.write".into(), OpState::Unknown, None)]);
                let err = reserve(b"body").expect_err("never retry").error;
                assert_eq!(err.code, ErrorCode::Conflict);
                assert_eq!(err.detail, Some(serde_json::json!({"reason":"outcome_unknown", "seq":seq})));
                std::fs::remove_file(&path)?;
            } else {
                assert!(bindings.is_empty());
            }
        }
        let Reservation::Fresh(k) = j.reserve(&c, "fs.edit", key, b"x").expect("independent operation") else {
            panic!()
        };
        let result = serde_json::json!({"replaced":0, "diff":""});
        j.bind_unchanged(k, &result).expect("no-op");
        let j = Journal::open(&root, [7; 32])?;
        let Reservation::Replay(r) = j.reserve(&c, "fs.edit", key, b"x").expect("no-op replay") else { panic!() };
        assert_eq!(r, result);
        assert_eq!(j.lookup_key(&c, key).expect("two operations").len(), 2);
        assert_eq!(std::fs::read_to_string(root.join("journal/journal.jsonl"))?.lines().count(), 8);

        // A crash at post differs from end(Err): recover as done. Even an
        // identity that needs masking must locate its own prepared binding.
        let c = AuthorizedClient { fingerprint: "bearer:password=unlisted".into(), ..c };
        let Reservation::Fresh(k) = j.reserve(&c, "fs.write", key, b"x").expect("other client") else { panic!() };
        let mut txn = j.begin(&c, &change, Some(k), &json!({"bytes":4})).expect("begin");
        txn.finished = true; // simulate a crash, no Drop record
        std::fs::write(&path, b"post")?;
        let j = Journal::open(&root, [7; 32])?;
        let Reservation::Replay(r) = j.reserve(&c, "fs.write", key, b"x").expect("recovered") else { panic!() };
        assert_eq!(r, json!({"bytes":4,"seq":9}));
        assert_eq!(j.lookup_key(&c, key).expect("done"), vec![("fs.write".into(), OpState::Done, Some(r))]);
        assert_eq!(
            j.reserve(&c, "fs.write", key, b"y").expect_err("mismatch").error.code,
            ErrorCode::IdempotencyMismatch
        );
        assert!(!std::fs::read_to_string(root.join("journal/journal.jsonl"))?.contains("unlisted"));
        std::fs::remove_dir_all(&root)
    }

    /// Spec §17.1, §14.2: journal text runs registered secrets first, then
    /// policy Full, the same pipeline as job output. The registered secret
    /// becomes a placeholder before Full masks the longer credential value,
    /// so no fragment like `]_post` can remain.
    #[test]
    fn mask_journal_masks_registered_secrets_then_patterns() {
        let secret = "journal-registered-secret-01";
        let scope = "job-journal-1";
        let mask = Redactor::new(&[secret.to_owned()], b"journal-host-key");
        let registered_id = mask.resolve_ids(scope, &[secret.as_bytes()])[0].clone();
        let after_registered = format!("pre_[REDACTED:{registered_id}]_post");
        let whole_id = mask.resolve_ids(scope, &[after_registered.as_bytes()])[0].clone();
        let input = format!("Authorization: Bearer pre_{secret}_post\n");
        let masked = mask_journal(&mask, scope, &input);
        assert_eq!(masked, format!("Authorization: Bearer [REDACTED:{whole_id}]\n"));
        assert!(!masked.contains(secret));
        assert!(!masked.contains("]_post"));
        // One Full pass over the raw text hashes a different value.
        assert_ne!(masked, mask.scrub_text(scope, &input, Policy::Full));
    }

    #[test]
    fn file_states() -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(format!("ych-fs-state-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let f = dir.join("f");
        std::fs::write(&f, b"abc")?;
        assert_eq!(FileState::of(&f)?.wire(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(FileState::of(&dir)?, FileState::Dir);
        assert_eq!(FileState::of(&dir.join("missing"))?, FileState::Absent);
        std::fs::remove_dir_all(&dir)
    }
}
