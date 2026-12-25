//! Durable pre-images and restoration of one- and two-path changes (§17.2–3).
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ych_auth::AuthorizedClient;
use ych_proto::hist::*;
use ych_proto::{ErrorBody, ErrorCode};

use crate::fs::lock::PathLocks;
use crate::jobs::ApiResult;
use crate::journal::{Journal, Paths, internal};

/// State of one path (spec §17.1 "States").
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileState {
    Absent,
    Dir,
    Other,
    /// Lowercase hex SHA-256 of a regular file.
    File(String),
}

impl FileState {
    /// lstat-based: a symlink is `Other`.
    pub(crate) fn of(path: &Path) -> std::io::Result<FileState> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FileState::Absent),
            Err(e) => return Err(e),
        };
        if meta.is_dir() {
            return Ok(FileState::Dir);
        }
        if !meta.is_file() {
            return Ok(FileState::Other);
        }
        let mut file = std::fs::File::open(path)?;
        let mut hasher = sha2::Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(FileState::File(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()))
    }

    pub(crate) fn wire(&self) -> &str {
        match self {
            FileState::Absent => HASH_ABSENT,
            FileState::Dir => HASH_DIR,
            FileState::Other => HASH_OTHER,
            FileState::File(h) => h,
        }
    }
}

/// One file change. Paths are canonical and unmasked; `journal` masks what
/// it writes to the chain and keeps the originals in `journal/ops/`.
#[derive(Debug, Clone)]
pub(crate) struct Change {
    pub op: &'static str,
    pub path: PathBuf,
    pub to: Option<PathBuf>,
    pub pre: FileState,
    pub post: FileState,
    pub to_pre: Option<FileState>,
    pub to_post: Option<FileState>,
    /// Store the current content of `path` / `to` in CAS before acting.
    pub save_pre: bool,
    pub save_to_pre: bool,
    /// `fs.remove {recursive: true}`: never undoable, and a `dir` that still
    /// exists does not prove nothing was removed (spec §17.1, §17.3).
    pub recursive: bool,
    pub note: Option<String>,
    pub undo_of: Option<u64>,
}

pub(crate) fn hash(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn sync(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    let builder = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => sync(path.parent().ok_or(io::ErrorKind::InvalidInput)?),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.symlink_metadata()?.is_dir() => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn private_file() -> fs::OpenOptions {
    let mut opts = File::options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.write(true);
    opts
}

/// Mode and owner of a regular file, recorded at a change so undo can
/// recreate it (spec §17.1 step 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Recorded {
    pub(crate) mode: u32,
    /// `(uid, gid)`; `None` in records written before owners were kept.
    pub(crate) owner: Option<(u32, u32)>,
}

enum Destination {
    Blob,
    /// Restoring a pre-image: keep the existing file's mode and owner, or
    /// recreate a missing file from what was recorded at the change, never
    /// wider than before (spec §17.3).
    Restore(Option<Recorded>),
}

/// Mode and owner of a regular file, recorded at a change so undo can
/// recreate it (None for other states and on non-Unix).
pub(crate) fn file_attrs(path: &Path, state: &FileState) -> Option<Recorded> {
    #[cfg(unix)]
    if matches!(state, FileState::File(_)) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        return path
            .symlink_metadata()
            .ok()
            .map(|m| Recorded { mode: m.permissions().mode() & 0o7777, owner: Some((m.uid(), m.gid())) });
    }
    let _ = (path, state);
    None
}

// A sibling created with O_EXCL, never a predictable file opened with truncate.
fn replace(target: &Path, bytes: &[u8], destination: Destination) -> io::Result<()> {
    #[cfg(any(unix, windows))]
    if let Destination::Restore(recorded) = destination {
        use ych_platform::fsx::Attrs;
        let attrs = match target.symlink_metadata() {
            Ok(m) if m.is_file() => Attrs::Keep(m),
            Ok(_) => return Err(io::ErrorKind::InvalidInput.into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let (mode, owner) = recorded.map(|r| (r.mode, r.owner)).unwrap_or((0o600, None));
                Attrs::Recreate { mode, owner }
            }
            Err(e) => return Err(e),
        };
        return ych_platform::fsx::publish(target, bytes, attrs);
    }
    #[cfg(not(any(unix, windows)))]
    if let Destination::Restore(recorded) = destination {
        let _ = recorded;
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = target.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let tmp = dir.join(format!(
        ".ych-{}-{}-{}.tmp",
        std::process::id(),
        ych_platform::now_ms(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut f = private_file().create_new(true).open(&tmp)?;
    let result = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result?;
    sync(dir)
}

fn valid_hash(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn blob(root: &Path, h: &str) -> io::Result<PathBuf> {
    if !valid_hash(h) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(root.join(&h[..2]).join(h))
}

// Explicitly touch on use. atime can be disabled or coarsened by the mount.
fn read_blob(path: &Path, h: &str) -> io::Result<Vec<u8>> {
    let f = File::options().read(true).write(true).open(path)?;
    let mut data = Vec::new();
    (&f).take(CAS_MAX_FILE + 1).read_to_end(&mut data)?;
    if data.len() as u64 > CAS_MAX_FILE || hash(&data) != h {
        return Err(io::ErrorKind::InvalidData.into());
    }
    f.set_modified(SystemTime::now())?;
    Ok(data)
}

fn make_room(root: &Path, limit: u64) -> io::Result<()> {
    let mut files = Vec::new();
    let mut total = 0;
    for dir in fs::read_dir(root)? {
        let dir = dir?;
        if !dir.file_type()?.is_dir() {
            continue;
        }
        for entry in fs::read_dir(dir.path())? {
            let entry = entry?;
            if !entry.file_name().to_str().is_some_and(valid_hash) {
                continue;
            }
            let m = entry.metadata()?;
            total += m.len();
            files.push((m.modified()?, entry.path(), m.len()));
        }
    }
    if total > limit {
        files.sort_unstable();
        for (_, path, size) in files {
            fs::remove_file(&path)?;
            sync(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
            total -= size;
            if total <= limit {
                break;
            }
        }
    }
    Ok(())
}

/// The caller serializes CAS eviction and publication under the journal lock.
pub(crate) fn save(root: &Path, path: &Path, state: &FileState, wanted: bool) -> io::Result<bool> {
    let FileState::File(h) = state else { return Ok(false) };
    if !wanted || path.symlink_metadata()?.len() > CAS_MAX_FILE {
        return Ok(false);
    }
    let dest = blob(root, h)?;
    if dest.try_exists()? {
        read_blob(&dest, h)?;
    } else {
        let mut bytes = Vec::new();
        File::open(path)?.take(CAS_MAX_FILE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > CAS_MAX_FILE || hash(&bytes) != *h {
            return Err(io::Error::other("pre-image changed"));
        }
        private_dir(dest.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        make_room(root, CAS_MAX_TOTAL - bytes.len() as u64)?;
        replace(&dest, &bytes, Destination::Blob)?;
    }
    Ok(true)
}

fn sides(e: &JournalEntry) -> impl Iterator<Item = (&str, bool)> {
    [(e.pre.as_deref(), e.cas), (e.to_pre.as_deref(), e.to_cas)]
        .into_iter()
        .filter_map(|(s, c)| s.map(|value| (value, c == Some(true))))
}

fn eligible(e: &JournalEntry) -> bool {
    e.phase == Phase::Begin
        && e.pre.is_some()
        && e.recursive != Some(true)
        && sides(e).all(|(s, stored)| matches!(s, HASH_DIR | HASH_ABSENT) || stored && valid_hash(s))
}

pub(crate) fn available(root: &Path, e: &JournalEntry) -> bool {
    eligible(e) && sides(e).all(|(s, _)| !valid_hash(s) || blob(root, s).is_ok_and(|p| p.is_file()))
}

fn reason(code: ErrorCode, why: &str) -> ErrorBody {
    ErrorBody::new(code, why).with_detail(json!({"reason":why}))
}

/// Check both sides and load every needed pre-image before starting to restore.
/// The bytes remain usable if another change evicts the blob in the meantime.
struct Restore {
    path: PathBuf,
    current: FileState,
    target: FileState,
    bytes: Option<Vec<u8>>,
    /// Mode and owner of `target` when the change was made (journal/ops).
    recorded: Option<Recorded>,
}

impl Restore {
    fn check(path: PathBuf, pre: Option<&str>, post: Option<&str>, recorded: Option<Recorded>) -> ApiResult<Self> {
        let current = FileState::of(&path).map_err(internal)?;
        if Some(current.wire()) != post {
            return Err(ErrorBody::new(ErrorCode::Conflict, "changed")
                .with_detail(json!({"reason":"changed","sha256":current.wire()})));
        }
        let target = match pre {
            Some(HASH_DIR) => FileState::Dir,
            Some(HASH_ABSENT) => FileState::Absent,
            Some(h) if valid_hash(h) => FileState::File(h.into()),
            _ => return Err(reason(ErrorCode::BadRequest, "not_undoable")),
        };
        Ok(Self { path, current, target, bytes: None, recorded })
    }

    fn load(&mut self, root: &Path) -> ApiResult<()> {
        if let FileState::File(h) = &self.target {
            self.bytes = Some(read_blob(&blob(root, h).map_err(internal)?, h).map_err(|e| match e.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData => reason(ErrorCode::NotFound, "no_preimage"),
                _ => internal(e),
            })?);
        }
        Ok(())
    }

    fn apply(&self) -> io::Result<()> {
        match &self.target {
            FileState::Absent if self.current == FileState::Dir => fs::remove_dir(&self.path)?,
            FileState::Absent => fs::remove_file(&self.path)?,
            FileState::Dir => fs::create_dir(&self.path)?,
            FileState::File(_) => {
                let bytes = self.bytes.as_deref().ok_or(io::ErrorKind::InvalidData)?;
                return replace(&self.path, bytes, Destination::Restore(self.recorded));
            }
            FileState::Other => return Err(io::ErrorKind::InvalidInput.into()),
        }
        sync(self.path.parent().ok_or(io::ErrorKind::InvalidInput)?)
    }
}

fn restore(a: &Restore, b: Option<&Restore>) -> io::Result<()> {
    let Some(b) = b else { return a.apply() };
    // A move and its inverses keep the same path order. Reverse the rename
    // (preserving the entire directory tree), then undo any overwrite.
    let (src, dst) = if a.current == FileState::Absent { (b, a) } else { (a, b) };
    fs::rename(&src.path, &dst.path)?;
    for p in [&src.path, &dst.path] {
        sync(p.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    }
    if src.target != FileState::Absent {
        src.apply()?;
    }
    Ok(())
}

impl Journal {
    pub(crate) fn undo(
        &self,
        client: &AuthorizedClient,
        locks: &Arc<PathLocks>,
        key: KeyGuard,
        args: UndoArgs,
        entries: &[JournalEntry],
    ) -> ApiResult<Value> {
        let e = entries
            .iter()
            .find(|e| e.seq == args.seq)
            .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown sequence"))?;
        if !eligible(e) || !entries.iter().any(|end| end.r#ref == Some(e.seq) && end.ok == Some(true)) {
            return Err(reason(ErrorCode::BadRequest, "not_undoable"));
        }
        let Paths { path, to, mode, to_mode, owner, to_owner, .. } = self.paths(e.seq).map_err(internal)?;
        let recorded = mode.map(|mode| Recorded { mode, owner });
        let to_recorded = to_mode.map(|mode| Recorded { mode, owner: to_owner });
        if to.is_some() != e.to_pre.is_some() || to.is_some() != e.to_post.is_some() {
            return Err(internal("incomplete move paths"));
        }
        let mut paths = vec![path.as_path()];
        paths.extend(to.as_deref());
        let _guard =
            locks.lock(&paths, Duration::from_secs(30)).ok_or_else(|| ErrorBody::new(ErrorCode::Busy, "paths busy"))?;
        let mut a = Restore::check(path, e.pre.as_deref(), e.post.as_deref(), recorded)?;
        let mut b =
            to.map(|p| Restore::check(p, e.to_pre.as_deref(), e.to_post.as_deref(), to_recorded)).transpose()?;
        a.load(&self.cas)?;
        if let Some(other) = &mut b {
            other.load(&self.cas)?;
        }
        let change = Change {
            op: "undo",
            path: a.path.clone(),
            to: b.as_ref().map(|p| p.path.clone()),
            pre: a.current.clone(),
            post: a.target.clone(),
            to_pre: b.as_ref().map(|p| p.current.clone()),
            to_post: b.as_ref().map(|p| p.target.clone()),
            save_pre: true,
            save_to_pre: true,
            recursive: false,
            note: args.note,
            undo_of: Some(e.seq),
        };
        let mut result = json!({
            "undone": e.seq, "path": self.mask_path(&a.path)?,
            "sha256": a.target.wire(), "untrusted": UNDO_UNTRUSTED
        });
        let txn = self.begin(client, &change, Some(key), &result)?;
        result["seq"] = json!(txn.seq);
        if let Err(err) = restore(&a, b.as_ref()) {
            let api_err = crate::fs::write::map_publish_io("undo", &a.path, err, |err| match err.kind() {
                io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::AlreadyExists => {
                    ErrorBody::new(ErrorCode::Conflict, "directory not empty")
                }
                _ => internal(err),
            });
            txn.end(Err(api_err.error.code))?;
            return Err(api_err);
        }
        txn.end(Ok(()))?;
        Ok(result)
    }
}

// ADR-0012. Persist only the digest of the request body. Each binding has
// one owner up to release. The lock serializes reservation with finalization.
#[derive(serde::Serialize, serde::Deserialize)]
struct Binding {
    op: String,
    body: String,
    state: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Status {
    Reserved,
    Prepared,
    Done,
    Unknown,
}

#[derive(Debug)]
pub(crate) enum Reservation {
    Fresh(KeyGuard),
    Replay(Value),
}

#[derive(Debug)]
pub(crate) struct KeyGuard {
    path: PathBuf,
    pub(crate) key: String,
    reserved: bool,
}

fn remove_key(path: &Path) -> io::Result<()> {
    fs::remove_file(path)?;
    sync(path.parent().ok_or(io::ErrorKind::InvalidInput)?)
}

impl Drop for KeyGuard {
    fn drop(&mut self) {
        if self.reserved {
            let _ = remove_key(&self.path);
        }
    }
}

impl KeyGuard {
    pub(crate) fn binding(&self, client: &AuthorizedClient, op: &str) -> ApiResult<PathBuf> {
        let name = key_name(&client.fingerprint, op, &self.key);
        if self.path.file_name() != Some(std::ffi::OsStr::new(&name)) {
            return Err(internal("wrong reservation scope"));
        }
        Ok(self.path.clone())
    }

    pub(crate) fn prepare(mut self, seq: Option<u64>, result: &Value) -> io::Result<()> {
        let mut b: Binding = read_json(&self.path)?;
        let mut result = result.clone();
        if let Some(seq) = seq {
            result["seq"] = json!(seq);
        }
        b.seq = seq;
        b.state = if seq.is_some() { Status::Prepared } else { Status::Done };
        b.result = Some(result);
        ych_platform::write_json_atomic(&self.path, &b)?;
        self.reserved = false;
        Ok(())
    }
}

pub(crate) fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn key_name(fp: &str, op: &str, key: &str) -> String {
    // Use the same case-preserving scope encoding as jobs/exec/.
    let scope: String = fp.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    format!("{scope}-{op}-{key}.json")
}

pub(crate) fn binding_id(path: &Path) -> String {
    hash(path.file_name().unwrap_or_default().as_encoded_bytes())
}

pub(crate) fn finish_key(path: &Path, begin: &JournalEntry, end: &JournalEntry) -> io::Result<()> {
    let mut b: Binding = read_json(path)?;
    if b.state != Status::Prepared
        || b.op != begin.op
        || b.seq != Some(begin.seq)
        || end.phase != Phase::End
        || end.r#ref != b.seq
        || end.op != begin.op
        || end.auth != begin.auth
    {
        return Ok(());
    }
    if end.unknown == Some(true) {
        b.state = Status::Unknown;
        b.result = None;
    } else if end.ok == Some(true) {
        b.state = Status::Done;
    } else {
        return remove_key(path);
    }
    ych_platform::write_json_atomic(path, &b)
}

impl Journal {
    pub(crate) fn recover_keys(&self, entries: &[JournalEntry]) -> io::Result<()> {
        let ends: std::collections::HashMap<_, _> = entries.iter().filter_map(|e| e.r#ref.map(|r| (r, e))).collect();
        for f in fs::read_dir(self.dir.join("keys"))? {
            let path = f?.path();
            if path.extension() != Some(std::ffi::OsStr::new("json")) {
                continue;
            }
            let b: Binding = read_json(&path)?;
            match b.state {
                Status::Reserved => remove_key(&path)?,
                Status::Prepared => {
                    let seq = b.seq.filter(|&n| n > 0).ok_or(io::ErrorKind::InvalidData)?;
                    if let (Some(e), Some(end)) = (entries.get((seq - 1) as usize), ends.get(&seq))
                        && let Some(key) = &e.key
                    {
                        let fp = e.auth.strip_prefix("key:").unwrap_or(&e.auth);
                        let name = key_name(fp, &e.op, key);
                        if path.file_name() == Some(std::ffi::OsStr::new(&name))
                            || self.paths(seq)?.binding == Some(binding_id(&path))
                        {
                            finish_key(&path, e, end)?;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub(crate) fn reserve(
        &self,
        client: &AuthorizedClient,
        op: &str,
        key: &str,
        body: &[u8],
    ) -> ApiResult<Reservation> {
        let _lock = self.lock().map_err(internal)?;
        let path = self.dir.join("keys").join(key_name(&client.fingerprint, op, key));
        let body = hash(body);
        if path.try_exists().map_err(internal)? {
            let b: Binding = read_json(&path).map_err(internal)?;
            if b.body != body {
                return Err(ErrorBody::new(ErrorCode::IdempotencyMismatch, "different request body"));
            }
            return match b.state {
                Status::Done => b.result.map(Reservation::Replay).ok_or_else(|| internal("missing result")),
                Status::Unknown => Err(ErrorBody::new(ErrorCode::Conflict, "outcome unknown")
                    .with_detail(json!({"reason":"outcome_unknown","seq":b.seq}))),
                _ => Err(ErrorBody::new(ErrorCode::Conflict, "mutation in progress")),
            };
        }
        let b = Binding { op: op.into(), body, state: Status::Reserved, seq: None, result: None };
        ych_platform::write_json_atomic(&path, &b).map_err(internal)?;
        Ok(Reservation::Fresh(KeyGuard { path, key: key.into(), reserved: true }))
    }

    #[allow(dead_code)] // Called by P2-04.
    pub(crate) fn bind_unchanged(&self, key: KeyGuard, result: &Value) -> ApiResult<()> {
        key.prepare(None, result).map_err(internal)
    }

    #[allow(dead_code)] // Called by P2-07.
    pub(crate) fn lookup_key(
        &self,
        client: &AuthorizedClient,
        key: &str,
    ) -> ApiResult<Vec<(String, OpState, Option<Value>)>> {
        if !key.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Ok(Vec::new());
        }
        let _lock = self.lock().map_err(internal)?;
        let mut out = Vec::new();
        for op in ych_proto::ops::OP_SPECS {
            if op.effects != ych_proto::Effects::Mutate || op.name == "exec" {
                continue;
            }
            let path = self.dir.join("keys").join(key_name(&client.fingerprint, op.name, key));
            if !path.try_exists().map_err(internal)? {
                continue;
            }
            let b: Binding = read_json(&path).map_err(internal)?;
            let (state, result) = match b.state {
                Status::Done => (OpState::Done, b.result),
                Status::Unknown => (OpState::Unknown, None),
                _ => (OpState::Pending, None),
            };
            out.push((b.op, state, result));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review of #29: a file recreated by undo gets its recorded mode only
    /// with its recorded owner and group; otherwise just the owner bits (no
    /// group/other, no set-ID or sticky). Nothing recorded: 0600. Never
    /// umask-widened. An existing file keeps its own mode (spec §17.3).
    #[cfg(unix)]
    #[test]
    fn restore_modes() -> io::Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir =
            std::env::temp_dir().join(format!("ych-restore-mode-{}-{}", std::process::id(), ych_platform::now_ms()));
        fs::create_dir(&dir)?;
        let mode = |p: &Path| -> io::Result<u32> { Ok(p.symlink_metadata()?.permissions().mode() & 0o7777) };
        let me = dir.metadata()?;
        let (uid, gid) = (me.uid(), me.gid());
        let mine = |mode| Some(Recorded { mode, owner: Some((uid, gid)) });

        // Recorded at the change, e.g. by `fs.remove` of a 0640 file.
        let secret = dir.join("secret");
        fs::write(&secret, b"s")?;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o640))?;
        assert_eq!(file_attrs(&secret, &FileState::of(&secret)?), mine(0o640));
        assert_eq!(file_attrs(&dir, &FileState::Dir), None);
        fs::remove_file(&secret)?;
        replace(&secret, b"s", Destination::Restore(mine(0o640)))?;
        assert_eq!(mode(&secret)?, 0o640);
        let script = dir.join("script");
        replace(&script, b"#!/bin/sh\n", Destination::Restore(mine(0o755)))?;
        assert_eq!(mode(&script)?, 0o755);

        // Nothing recorded, or a record without an owner (older journals).
        let (unknown, legacy) = (dir.join("unknown"), dir.join("legacy"));
        replace(&unknown, b"u", Destination::Restore(None))?;
        assert_eq!(mode(&unknown)?, 0o600);
        replace(&legacy, b"l", Destination::Restore(Some(Recorded { mode: 0o4755, owner: None })))?;
        assert_eq!(mode(&legacy)?, 0o700);

        // A different owner and group that this process cannot give away
        // (skipped as root, where fchown succeeds): owner bits only, so a
        // setuid 4755 or a group-readable 0640 never reaches another identity.
        if uid != 0 {
            for (name, recorded, want) in
                [("setuid", 0o4755, 0o700), ("group", 0o0640, 0o600), ("sticky", 0o1777, 0o700)]
            {
                let p = dir.join(name);
                replace(&p, b"x", Destination::Restore(Some(Recorded { mode: recorded, owner: Some((0, 0)) })))?;
                assert_eq!(mode(&p)?, want, "{name}");
                assert_eq!((p.metadata()?.uid(), p.metadata()?.gid()), (uid, gid), "{name}");
            }
        }

        // Existing target: its current mode wins over the recorded one.
        replace(&script, b"new", Destination::Restore(mine(0o600)))?;
        assert_eq!((mode(&script)?, fs::read(&script)?), (0o755, b"new".to_vec()));
        fs::remove_dir_all(&dir)
    }

    #[test]
    fn eviction_respects_reads_and_file_limit() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("ych-cas-{}-{}", std::process::id(), ych_platform::now_ms()));
        private_dir(&root)?;
        let source = root.join("source");
        let mut files = Vec::new();
        for (i, data) in [b"a", b"b", b"c"].into_iter().enumerate() {
            fs::write(&source, data)?;
            assert!(save(&root, &source, &FileState::of(&source)?, true)?);
            let path = blob(&root, &hash(data))?;
            File::options()
                .write(true)
                .open(&path)?
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(i as u64 + 10))?;
            files.push(path);
        }
        assert_eq!(read_blob(&files[0], &hash(b"a"))?, b"a");
        make_room(&root, 2)?;
        assert!(files[0].exists() && !files[1].exists() && files[2].exists());
        File::options().write(true).open(&source)?.set_len(CAS_MAX_FILE + 1)?;
        assert!(!save(&root, &source, &FileState::of(&source)?, true)?);
        fs::remove_dir_all(root)
    }
}
