//! put.begin, put.chunk, put.commit, put.abort (P2-06, spec §16.1).
//!
//! Owns the per-transfer lock: chunk writes hold it shared, while begin,
//! commit, abort and expiry hold it exclusively. `put.commit` takes the
//! transfer lock before `state.locks` path locks (spec §16.1, §17.1 step 1).
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use ych_auth::AuthorizedClient;
use ych_platform::{disk_free, now_ms};
use ych_proto::fs::IF_MATCH_ABSENT;
use ych_proto::xfer::{
    BEGIN_UNTRUSTED, COMMIT_UNTRUSTED, PUT_CHUNK, PUT_IDLE_EXPIRY_MS, PutAbortArgs, PutAbortResult, PutBeginArgs,
    PutBeginResult, PutChunkQuery, PutChunkResult, PutCommitArgs, PutCommitResult,
};
use ych_proto::{ErrorBody, ErrorCode};

use crate::fs::{canonical, resolve};
use crate::jobs::ApiResult;
use crate::journal::{Change, FileState};
use crate::routes::Call;
use crate::{Resp, parse, reply};

const PATH_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Per-transfer lock: `rw` serializes begin/commit/abort/expiry against
/// concurrent chunk writes; `meta_mu` briefly guards `<xfer>.json` updates.
#[derive(Debug, Default)]
struct XferLock {
    rw: Arc<RwLock<()>>,
    meta_mu: Mutex<()>,
}

type LockMap = Mutex<HashMap<(PathBuf, String), Weak<XferLock>>>;

fn xfer_lock(state_dir: &Path, xfer: &str) -> Arc<XferLock> {
    static LOCKS: OnceLock<LockMap> = OnceLock::new();
    let mut guard = LOCKS.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap_or_else(|e| e.into_inner());
    let key = (state_dir.to_path_buf(), xfer.to_owned());
    if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let entry = Arc::new(XferLock::default());
    guard.insert(key, Arc::downgrade(&entry));
    if guard.len() > 64 {
        guard.retain(|_, v| v.strong_count() > 0);
    }
    entry
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct XferMeta {
    xfer: String,
    identity: String,
    path: String,
    spool_path: PathBuf,
    target_path: PathBuf,
    size: u64,
    sha256: String,
    chunk: u64,
    chunks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<u32>,
    created_ms: u64,
    updated_ms: u64,
    have: Vec<[u64; 2]>,
    #[serde(default)]
    committed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seq: Option<u64>,
}

pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    match call.op {
        "put.begin" => reply(put_begin(call).await),
        "put.chunk" => reply(put_chunk(call).await),
        "put.commit" => reply(put_commit(call).await),
        "put.abort" => reply(put_abort(call).await),
        other => crate::routes::not_implemented(other),
    }
}

// ---------------------------------------------------------------- put.begin

async fn put_begin(call: &Call<'_>) -> ApiResult<PutBeginResult> {
    let args: PutBeginArgs = parse(&call.body)?;
    if !is_sha256_hex(&args.sha256) {
        return Err(bad_req("sha256 must be 64 lowercase hex digits"));
    }
    #[cfg(windows)]
    if args.mode.is_some() {
        return Err(err(ErrorCode::UnsupportedFeature, "mode is not supported on Windows")
            .with_detail(json!({ "feature": "mode" })));
    }
    if args.mode.is_some_and(|m| m > 0o7777) {
        return Err(bad_req("mode out of range (max 07777)"));
    }
    let abs_path = resolve(call.state, args.session.as_deref(), &args.path)?;
    let path_str = abs_path.to_str().ok_or_else(|| bad_req("path is not UTF-8"))?.to_owned();
    let identity = caller_identity(call.client);
    let xfer = compute_xfer_id(&identity, &path_str, args.size, &args.sha256);
    let chunks = args.size.div_ceil(PUT_CHUNK);

    sweep_expired(&call.state.state_dir);

    let lock = xfer_lock(&call.state.state_dir, &xfer);
    let _wg = Arc::clone(&lock.rw).write_owned().await;
    let state_dir = call.state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        put_begin_blocking(&state_dir, &lock, &identity, &xfer, &abs_path, &path_str, &args, chunks)
    })
    .await
    .map_err(|e| err(ErrorCode::Internal, format!("put.begin task failed: {e}")))?
}

#[allow(clippy::too_many_arguments)]
fn put_begin_blocking(
    state_dir: &Path,
    lock: &XferLock,
    identity: &str,
    xfer: &str,
    abs_path: &Path,
    path_str: &str,
    args: &PutBeginArgs,
    chunks: u64,
) -> ApiResult<PutBeginResult> {
    let target_path = resolve_write_target(abs_path).map_err(map_io_err)?;
    let Some(parent) = target_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(bad_req_reason("target path has no parent directory", "is_directory"));
    };
    if target_path.file_name().is_none() {
        return Err(bad_req_reason("target path is a directory", "is_directory"));
    }
    ensure_parent(parent, args.parents == Some(true))?;
    if let Ok(m) = std::fs::metadata(&target_path) {
        if m.is_dir() {
            return Err(bad_req_reason("target path is a directory", "is_directory"));
        }
        if m.is_file() && m.len() == args.size && hash_file(&target_path).ok().as_deref() == Some(&args.sha256) {
            let meta_path = meta_file(state_dir, xfer);
            let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(old) = read_meta(&meta_path)
                && !old.committed
            {
                remove_spool(&old.spool_path);
                let _ = std::fs::remove_file(&meta_path);
            }
            return Ok(begin_result(xfer, path_str, chunks, Vec::new(), true));
        }
    }

    let meta_path = meta_file(state_dir, xfer);
    let now = now_ms();
    let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(mut existing) = load_meta(&meta_path)?
        && !existing.committed
        && !is_expired(&existing, now)
        && existing.identity == identity
        && existing.path == path_str
        && existing.size == args.size
        && existing.sha256 == args.sha256
    {
        match resumable_spool(&existing.spool_path, parent, xfer) {
            Ok(true) => {
                existing.updated_ms = now;
                if args.mode.is_some() {
                    existing.mode = args.mode;
                }
                write_meta_atomic(&meta_path, &existing).map_err(map_io_err)?;
                return Ok(begin_result(xfer, path_str, chunks, existing.have, false));
            }
            Ok(false) => {
                #[cfg(windows)]
                remove_spool(&existing.spool_path);
            }
            Err(e) => return Err(map_io_err(e)),
        }
    }

    check_disk_space(parent, args.size)?;
    let spool_path = fresh_spool_path(state_dir, parent, &target_path, xfer).map_err(map_io_err)?;
    if let Err(e) = ensure_private_dir(&xfer_dir(state_dir)) {
        #[cfg(windows)]
        ych_platform::windows::fsx::remove_empty_spool_dir(&spool_path);
        return Err(map_io_err(e));
    }
    if let Err(e) = create_fresh_spool(&spool_path) {
        #[cfg(windows)]
        ych_platform::windows::fsx::remove_empty_spool_dir(&spool_path);
        return Err(map_io_err(e));
    }
    let meta = XferMeta {
        xfer: xfer.to_owned(),
        identity: identity.to_owned(),
        path: path_str.to_owned(),
        spool_path,
        target_path,
        size: args.size,
        sha256: args.sha256.clone(),
        chunk: PUT_CHUNK,
        chunks,
        mode: args.mode,
        created_ms: now,
        updated_ms: now,
        have: Vec::new(),
        committed: false,
        seq: None,
    };
    write_meta_atomic(&meta_path, &meta).map_err(|e| {
        #[cfg(windows)]
        remove_spool(&meta.spool_path);
        map_io_err(e)
    })?;
    Ok(begin_result(xfer, path_str, chunks, Vec::new(), false))
}

fn begin_result(xfer: &str, path: &str, chunks: u64, have: Vec<[u64; 2]>, done: bool) -> PutBeginResult {
    PutBeginResult {
        xfer: xfer.to_owned(),
        path: path.to_owned(),
        chunk: PUT_CHUNK,
        chunks,
        have,
        done,
        untrusted: untrusted_vec(BEGIN_UNTRUSTED),
    }
}

// ---------------------------------------------------------------- put.chunk

async fn put_chunk(call: &Call<'_>) -> ApiResult<PutChunkResult> {
    let q = parse_chunk_query(call.query.as_deref())?;
    if !is_valid_xfer_id(&q.xfer) {
        return Err(not_found("unknown transfer"));
    }
    let identity = caller_identity(call.client);
    let lock = xfer_lock(&call.state.state_dir, &q.xfer);
    let read_guard = Arc::clone(&lock.rw).read_owned().await;
    let meta_path = meta_file(&call.state.state_dir, &q.xfer);
    let meta = {
        let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
        load_meta(&meta_path)?
    };
    let Some(meta) = meta.filter(|m| m.identity == identity && !m.committed) else {
        return Err(not_found("unknown or expired transfer"));
    };
    if is_expired(&meta, now_ms()) {
        drop(read_guard);
        let _wg = Arc::clone(&lock.rw).write_owned().await;
        let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = read_meta(&meta_path)
            && is_expired(&m, now_ms())
        {
            remove_spool(&m.spool_path);
            let _ = std::fs::remove_file(&meta_path);
        }
        return Err(not_found("transfer expired"));
    }
    let Some(expected_len) = expected_chunk_len(meta.size, meta.chunk, q.index) else {
        return Err(bad_req("chunk index out of range"));
    };
    if call.body.len() as u64 != expected_len {
        return Err(bad_req(format!("chunk {} expected {expected_len} bytes, got {}", q.index, call.body.len())));
    }
    let (offset, spool_path, body, xfer, index) =
        (q.index * meta.chunk, meta.spool_path, call.body.clone(), q.xfer, q.index);

    tokio::task::spawn_blocking(move || {
        let _rg = read_guard;
        if !is_regular_non_symlink(&spool_path) {
            return Err(not_found("transfer spool missing"));
        }
        write_chunk_at(&spool_path, offset, &body).map_err(map_io_err)?;
        // Mark the chunk received ONLY after the write completes (spec §16.1).
        let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut latest) = load_meta(&meta_path)?.filter(|m| !m.committed) else {
            return Err(not_found("transfer disappeared"));
        };
        insert_have(&mut latest.have, index);
        latest.updated_ms = now_ms();
        write_meta_atomic(&meta_path, &latest).map_err(map_io_err)?;
        Ok(PutChunkResult { xfer, index, received: count_have(&latest.have) })
    })
    .await
    .map_err(|e| err(ErrorCode::Internal, format!("put.chunk task failed: {e}")))?
}

// ---------------------------------------------------------------- put.commit

async fn put_commit(call: &Call<'_>) -> ApiResult<PutCommitResult> {
    let args: PutCommitArgs = parse(&call.body)?;
    if !is_valid_xfer_id(&args.xfer) {
        return Err(not_found("unknown transfer"));
    }
    let identity = caller_identity(call.client);
    let lock = xfer_lock(&call.state.state_dir, &args.xfer);
    // Spec §16.1: hold the transfer lock exclusively before any path lock.
    let write_guard = Arc::clone(&lock.rw).write_owned().await;
    let meta_path = meta_file(&call.state.state_dir, &args.xfer);
    let meta = {
        let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
        load_meta(&meta_path)?
    };
    let Some(mut meta) = meta.filter(|m| m.identity == identity) else {
        return Err(not_found("unknown or expired transfer"));
    };

    // Spec §16.1: replay after success answers from target if it still has the sha256, else 404.
    if meta.committed {
        let (target, size, sha) = (meta.target_path.clone(), meta.size, meta.sha256.clone());
        let matches = tokio::task::spawn_blocking(move || target_matches(&target, size, &sha))
            .await
            .map_err(|e| err(ErrorCode::Internal, format!("commit replay failed: {e}")))?;
        if matches {
            return Ok(commit_result(&meta.path, &meta.sha256, meta.size, meta.seq));
        }
        let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _ = std::fs::remove_file(&meta_path);
        return Err(not_found("transfer no longer matches target"));
    }
    if is_expired(&meta, now_ms()) {
        let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
        remove_spool(&meta.spool_path);
        let _ = std::fs::remove_file(&meta_path);
        return Err(not_found("transfer expired"));
    }
    if !is_complete(&meta.have, meta.chunks) {
        return Err(err(ErrorCode::Conflict, "transfer has missing chunks")
            .with_detail(json!({ "reason": "missing", "have": meta.have })));
    }

    let locks = Arc::clone(&call.state.locks);
    let client = call.client.clone();
    let res = tokio::task::block_in_place(|| {
        commit_blocking(&call.state.journal, &locks, &client, &lock, &meta_path, &mut meta, &args)
    });
    drop(write_guard);
    res
}

fn commit_blocking(
    journal: &crate::journal::Journal,
    locks: &Arc<crate::fs::lock::PathLocks>,
    client: &AuthorizedClient,
    lock: &XferLock,
    meta_path: &Path,
    meta: &mut XferMeta,
    args: &PutCommitArgs,
) -> ApiResult<PutCommitResult> {
    use ych_platform::fsx::{SpoolCommit, SpoolError};

    let target_path = resolve_write_target(Path::new(&meta.path)).map_err(map_io_err)?;
    // Canonical target: the path lock and the publication use the same path.
    let canon_target = canonical(&target_path).map_err(map_io_err)?;
    // Spec §17.1 step 1: path lock taken after transfer lock.
    let _path_guard = locks
        .lock(&[canon_target.as_path()], PATH_LOCK_TIMEOUT)
        .ok_or_else(|| err(ErrorCode::Busy, "target path is busy"))?;

    // Same spool name in the canonical recorded spool directory; it may differ
    // from the target directory on the same filesystem.
    let spool_path = canonical_spool_path(&meta.spool_path).map_err(map_io_err)?;
    let spool = match SpoolCommit::open(&spool_path, &canon_target) {
        Ok(spool) => spool,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
            let _ = std::fs::remove_file(meta_path);
            return Err(not_found("transfer spool missing"));
        }
        Err(e) => return Err(map_io_err(e)),
    };

    // Spec §16.1: fsync and hash the spool through the verified descriptor;
    // a mismatch is 409 (reason sha256) and discards the spool.
    let (spool_len, actual_sha) = hash_open_spool(spool.file()).map_err(map_io_err)?;
    if spool_len != meta.size || actual_sha != meta.sha256 {
        drop(spool);
        let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
        remove_spool(&spool_path);
        let _ = std::fs::remove_file(meta_path);
        return Err(err(ErrorCode::Conflict, "spool sha256 mismatch")
            .with_detail(json!({ "reason": "sha256", "expected": meta.sha256, "actual": actual_sha })));
    }

    let pre = FileState::of(&canon_target).map_err(map_io_err)?;
    if pre == FileState::Dir {
        return Err(bad_req_reason("target path is a directory", "is_directory"));
    }
    check_if_match(args.if_match.as_deref(), &pre)?;

    let mut result = commit_result(&meta.path, &meta.sha256, meta.size, None);
    // Spec §17.1: a change whose new state equals its old one is neither journaled nor performed.
    if pre == FileState::File(meta.sha256.clone()) {
        drop(spool);
        let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
        remove_spool(&spool_path);
        mark_committed(meta_path, meta, canon_target, None);
        return Ok(result);
    }

    let change = Change {
        op: "put.commit",
        path: canon_target.clone(),
        to: None,
        pre: pre.clone(),
        post: FileState::File(meta.sha256.clone()),
        to_pre: None,
        to_post: None,
        save_pre: matches!(pre, FileState::File(_)),
        save_to_pre: false,
        recursive: false,
        note: args.note.clone(),
        undo_of: None,
    };
    let result_val = match serde_json::to_value(&result) {
        Ok(value) => value,
        Err(e) => return Err(err(ErrorCode::Internal, e.to_string())),
    };
    // Spec §17.1 steps 2-4: CAS + begin + ops file before touching the target.
    let txn = journal.begin(client, &change, None, &result_val)?;
    result.seq = txn.seq;

    // Attributes are read only now, after journal.begin (spec §16.1). Before
    // publication any failure leaves the target unchanged and keeps the spool.
    let attrs = match target_attrs(&canon_target, meta.mode) {
        Ok(attrs) => attrs,
        Err(e) => {
            let api_err = map_io_err(e);
            let _ = txn.end(Err(api_err.error.code));
            return Err(api_err);
        }
    };

    match spool.publish(attrs) {
        Ok(()) => {
            txn.end(Ok(()))?;
            let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
            mark_committed(meta_path, meta, canon_target, result.seq);
            Ok(result)
        }
        Err(SpoolError::Before { err, spool_kept }) => {
            let api_err = crate::fs::write::map_publish_io("put.commit", &canon_target, err, map_io_err);
            let _ = txn.end(Err(api_err.error.code));
            if !spool_kept {
                let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
                let _ = std::fs::remove_file(meta_path);
            }
            Err(api_err)
        }
        Err(SpoolError::After(err)) => {
            let api_err = crate::fs::write::map_publish_io("put.commit", &canon_target, err, map_io_err);
            let _ = txn.end(Err(api_err.error.code));
            #[cfg(windows)]
            {
                // Post-publish failures end the transfer (no resume): drop the
                // metadata; map_publish_io already logged the named path.
                let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
                let _ = std::fs::remove_file(meta_path);
            }
            Err(api_err)
        }
    }
}

fn commit_result(path: &str, sha256: &str, size: u64, seq: Option<u64>) -> PutCommitResult {
    PutCommitResult {
        path: path.to_owned(),
        sha256: sha256.to_owned(),
        size,
        seq,
        untrusted: untrusted_vec(COMMIT_UNTRUSTED),
    }
}

fn mark_committed(meta_path: &Path, meta: &mut XferMeta, target_path: PathBuf, seq: Option<u64>) {
    meta.committed = true;
    meta.seq = seq;
    meta.target_path = target_path;
    meta.updated_ms = now_ms();
    let _ = write_meta_atomic(meta_path, meta);
}

// ---------------------------------------------------------------- put.abort

async fn put_abort(call: &Call<'_>) -> ApiResult<PutAbortResult> {
    let args: PutAbortArgs = parse(&call.body)?;
    if !is_valid_xfer_id(&args.xfer) {
        return Ok(PutAbortResult { aborted: false });
    }
    let identity = caller_identity(call.client);
    let lock = xfer_lock(&call.state.state_dir, &args.xfer);
    let _wg = Arc::clone(&lock.rw).write_owned().await;
    let meta_path = meta_file(&call.state.state_dir, &args.xfer);
    let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
    let Some(meta) = read_meta(&meta_path).filter(|m| m.identity == identity && !m.committed) else {
        return Ok(PutAbortResult { aborted: false });
    };
    remove_spool(&meta.spool_path);
    let _ = std::fs::remove_file(&meta_path);
    Ok(PutAbortResult { aborted: true })
}

// ---------------------------------------------------------------- helpers

fn err(code: ErrorCode, msg: impl Into<String>) -> ErrorBody {
    ErrorBody::new(code, msg)
}

fn bad_req(msg: impl Into<String>) -> ErrorBody {
    ErrorBody::new(ErrorCode::BadRequest, msg)
}

fn bad_req_reason(msg: &str, reason: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::BadRequest, msg).with_detail(json!({ "reason": reason }))
}

fn not_found(msg: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::NotFound, msg)
}

fn caller_identity(client: &AuthorizedClient) -> String {
    if client.fingerprint.starts_with("bearer:") || client.fingerprint.starts_with("key:") {
        client.fingerprint.clone()
    } else {
        format!("key:{}", client.fingerprint)
    }
}

/// Spec §16.1: `x` + first 32 hex digits of SHA-256(identity || 0x00 || abs_path || 0x00 || size || 0x00 || sha256).
fn compute_xfer_id(identity: &str, abs_path: &str, size: u64, sha256: &str) -> String {
    let mut h = Sha256::new();
    for part in [identity, abs_path, &size.to_string(), sha256] {
        h.update(part.as_bytes());
        if !std::ptr::eq(part, sha256) {
            h.update([0u8]);
        }
    }
    let digest = h.finalize();
    let mut out = String::with_capacity(33);
    out.push('x');
    for b in &digest[..16] {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn is_valid_xfer_id(s: &str) -> bool {
    s.len() == 33 && s.starts_with('x') && s.as_bytes()[1..].iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn untrusted_vec(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn xfer_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("xfer")
}

fn meta_file(state_dir: &Path, xfer: &str) -> PathBuf {
    xfer_dir(state_dir).join(format!("{xfer}.json"))
}

/// Like [`read_meta`], but a record that is there and cannot be read now (on
/// Windows a virus scanner may hold it) is no missing transfer: try again.
fn load_meta(path: &Path) -> ApiResult<Option<XferMeta>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes).ok()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err(ErrorCode::Unavailable, format!("cannot read the transfer record now, try again: {e}"))),
    }
}

fn read_meta(path: &Path) -> Option<XferMeta> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn write_meta_atomic(path: &Path, meta: &XferMeta) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let bytes = serde_json::to_vec(meta).map_err(io::Error::other)?;
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(&bytes)?;
    // Without this a crash can leave an empty <xfer>.json and force a full
    // re-upload although the spool is intact (review of #26).
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn ensure_parent(parent: &Path, create: bool) -> ApiResult<()> {
    match std::fs::metadata(parent) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(bad_req_reason("parent path is not a directory", "not_directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound && create => std::fs::create_dir_all(parent).map_err(map_io_err),
        Err(e) => Err(map_io_err(e)),
    }
}

fn resolve_write_target(abs_path: &Path) -> io::Result<PathBuf> {
    match std::fs::symlink_metadata(abs_path) {
        Ok(m) if m.file_type().is_symlink() => match std::fs::canonicalize(abs_path) {
            Ok(real) => Ok(real),
            Err(e) if e.kind() == io::ErrorKind::NotFound => follow_dangling(abs_path),
            Err(e) => Err(e),
        },
        Ok(_) => Ok(abs_path.to_path_buf()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(abs_path.to_path_buf()),
        Err(e) => Err(e),
    }
}

fn follow_dangling(start: &Path) -> io::Result<PathBuf> {
    let mut cur = start.to_path_buf();
    for _ in 0..40 {
        if std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            let target = std::fs::read_link(&cur)?;
            cur = if target.is_absolute() { target } else { cur.parent().unwrap_or(Path::new("/")).join(target) };
        } else {
            return Ok(crate::fs::normalize(&cur));
        }
    }
    Err(io::Error::other("symlink loop"))
}

/// Canonical parent directory plus the recorded spool file name (the final
/// component is not resolved, so a symlink spool is rejected by the open).
fn canonical_spool_path(spool: &Path) -> io::Result<PathBuf> {
    let parent = spool.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name =
        spool.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "spool path has no file name"))?;
    Ok(canonical(parent)?.join(name))
}

fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
}

fn remove_spool(path: &Path) {
    let _ = std::fs::remove_file(path);
    #[cfg(windows)]
    ych_platform::windows::fsx::remove_empty_spool_dir(path);
}

/// Whether an existing spool can be resumed. On Windows the spool is reopened
/// and validated with the spool-specific DACL check (spec §12.3); an invalid
/// ACL is an error, never silently replaced. A missing spool returns `false`.
fn resumable_spool(spool: &Path, parent: &Path, xfer: &str) -> io::Result<bool> {
    #[cfg(windows)]
    {
        let _ = (parent, xfer);
        match ych_platform::windows::fsx::validate_spool(spool) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(windows))]
    {
        let expected = parent.join(format!(".ych-{xfer}.part"));
        Ok(spool == expected && is_regular_non_symlink(spool))
    }
}

/// Where a fresh spool is created: on Windows in the private spool staging
/// directory under the state root (or on the target's volume when it
/// differs); elsewhere `.ych-<xfer>.part` in the target directory.
fn fresh_spool_path(state_dir: &Path, parent: &Path, target: &Path, xfer: &str) -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        let _ = parent;
        let dir = ych_platform::windows::fsx::create_spool_dir(state_dir, target)?;
        Ok(dir.join(format!(".ych-{xfer}.part")))
    }
    #[cfg(not(windows))]
    {
        let _ = (state_dir, target);
        Ok(parent.join(format!(".ych-{xfer}.part")))
    }
}

#[cfg(windows)]
fn create_fresh_spool(path: &Path) -> io::Result<()> {
    ych_platform::windows::fsx::create_spool_file(path)
}

#[cfg(not(windows))]
fn create_fresh_spool(path: &Path) -> io::Result<()> {
    let _ = std::fs::remove_file(path);
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map(|_| ())
}

fn check_disk_space(dir: &Path, need: u64) -> ApiResult<()> {
    match disk_free(dir) {
        Ok(avail) if avail < need => Err(err(ErrorCode::TooLarge, "insufficient disk space")
            .with_detail(json!({ "reason": "disk_space", "available": avail, "required": need }))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::Unsupported => Ok(()),
        Err(e) => Err(map_io_err(e)),
    }
}

fn is_expired(meta: &XferMeta, now: u64) -> bool {
    now.saturating_sub(meta.updated_ms) > PUT_IDLE_EXPIRY_MS
}

/// Opportunistically remove idle spools older than 24 h (spec §16.1).
/// Acquires each transfer's lock exclusively with `try_write`, never blocking.
fn sweep_expired(state_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(xfer_dir(state_dir)) else { return };
    let now = now_ms();
    for path in entries.flatten().map(|e| e.path()) {
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Some(xfer) = path.file_stem().and_then(|s| s.to_str()).filter(|x| is_valid_xfer_id(x)) else { continue };
        let lock = xfer_lock(state_dir, xfer);
        let Ok(_wg) = lock.rw.try_write() else { continue };
        let _mg = lock.meta_mu.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(meta) = read_meta(&path)
            && is_expired(&meta, now)
        {
            if !meta.committed {
                remove_spool(&meta.spool_path);
            }
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Spec §5.8 strict query decoder for `POST /v1/put.chunk?xfer=<id>&index=<n>`.
fn parse_chunk_query(query: Option<&str>) -> ApiResult<PutChunkQuery> {
    let Some(raw) = query.filter(|q| !q.is_empty()) else {
        return Err(bad_req("put.chunk requires xfer and index query parameters"));
    };
    let (mut xfer, mut index): (Option<String>, Option<u64>) = (None, None);
    for part in raw.split('&') {
        let Some((rk, rv)) = part.split_once('=') else { return Err(bad_req("malformed query parameter")) };
        let (k, v) = (pct_decode(rk)?, pct_decode(rv)?);
        match k.as_str() {
            "xfer" => {
                if xfer.replace(v).is_some() {
                    return Err(bad_req("repeated query parameter: xfer"));
                }
            }
            "index" => {
                if index.is_some() {
                    return Err(bad_req("repeated query parameter: index"));
                }
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad_req("invalid chunk index"));
                }
                index = Some(v.parse::<u64>().map_err(|_| bad_req("invalid chunk index"))?);
            }
            other => {
                return Err(err(ErrorCode::UnknownField, format!("unknown query parameter {other:?}"))
                    .with_detail(json!({ "field": other })));
            }
        }
    }
    match (xfer, index) {
        (Some(x), Some(i)) if !x.is_empty() => Ok(PutChunkQuery { xfer: x, index: i }),
        _ => Err(bad_req("put.chunk requires non-empty xfer and index")),
    }
}

fn pct_decode(s: &str) -> ApiResult<String> {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
    while i < b.len() {
        if b[i] == b'%' {
            let (Some(hi), Some(lo)) = (b.get(i + 1).and_then(hex_val), b.get(i + 2).and_then(hex_val)) else {
                return Err(bad_req("invalid percent-encoding"));
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| bad_req("query parameter is not UTF-8"))
}

fn hex_val(b: &u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn expected_chunk_len(size: u64, chunk: u64, index: u64) -> Option<u64> {
    let start = index.checked_mul(chunk)?;
    (start < size).then(|| (size - start).min(chunk))
}

fn insert_have(have: &mut Vec<[u64; 2]>, idx: u64) {
    let pos = have.partition_point(|r| r[1] < idx);
    if pos < have.len() && have[pos][0] <= idx && idx < have[pos][1] {
        return;
    }
    let merge_prev = pos < have.len() && have[pos][1] == idx;
    let next = usize::from(merge_prev) + pos;
    let merge_next = next < have.len() && have[next][0] == idx + 1;
    match (merge_prev, merge_next) {
        (true, true) => {
            have[pos][1] = have[next][1];
            have.remove(next);
        }
        (true, false) => have[pos][1] = idx + 1,
        (false, true) => have[next][0] = idx,
        (false, false) => have.insert(pos, [idx, idx + 1]),
    }
}

fn count_have(have: &[[u64; 2]]) -> u64 {
    have.iter().map(|r| r[1].saturating_sub(r[0])).sum()
}

fn is_complete(have: &[[u64; 2]], chunks: u64) -> bool {
    chunks == 0 || (have.len() == 1 && have[0] == [0, chunks])
}

fn write_chunk_at(path: &Path, offset: u64, data: &[u8]) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(data, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut written = 0usize;
        while written < data.len() {
            let n = file.seek_write(&data[written..], offset + written as u64)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "failed to write whole chunk"));
            }
            written += n;
        }
        Ok(())
    }
}

fn hash_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    hash_reader(&mut f).map(|(_, h)| h)
}

fn hash_open_spool(file: &File) -> io::Result<(u64, String)> {
    file.sync_all()?;
    let mut reader = file;
    hash_reader(&mut reader)
}

fn ring_sha256() -> Option<&'static dyn rustls::crypto::hash::Hash> {
    static HASH: OnceLock<Option<&'static dyn rustls::crypto::hash::Hash>> = OnceLock::new();
    *HASH.get_or_init(|| {
        ych_auth::provider()
            .cipher_suites
            .iter()
            .filter_map(|cs| cs.tls13())
            .map(|cs| cs.common.hash_provider)
            .find(|h| h.algorithm() == rustls::crypto::hash::HashAlgorithm::SHA256)
    })
}

fn hash_reader<R: Read>(reader: &mut R) -> io::Result<(u64, String)> {
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    if let Some(provider) = ring_sha256() {
        let mut ctx = provider.start();
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            ctx.update(&buf[..n]);
            total += n as u64;
        }
        return Ok((total, ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect()));
    }
    let mut hasher = Sha256::new();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()))
}

fn target_matches(path: &Path, size: u64, sha256: &str) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() == size)
        && hash_file(path).ok().as_deref() == Some(sha256)
}

fn check_if_match(if_match: Option<&str>, pre: &FileState) -> ApiResult<()> {
    let Some(cond) = if_match else { return Ok(()) };
    if cond == IF_MATCH_ABSENT {
        return (*pre == FileState::Absent)
            .then_some(())
            .ok_or_else(|| err(ErrorCode::Exists, "target already exists"));
    }
    matches!(pre, FileState::File(h) if h == cond).then_some(()).ok_or_else(|| {
        err(ErrorCode::Conflict, "if_match sha256 mismatch").with_detail(json!({ "sha256": pre.wire() }))
    })
}

#[cfg(unix)]
fn target_attrs(target: &Path, requested_mode: Option<u32>) -> io::Result<ych_platform::fsx::Attrs> {
    use ych_platform::fsx::Attrs;
    match std::fs::metadata(target) {
        Ok(meta) => Ok(Attrs::Keep(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mode = match requested_mode {
                Some(mode) => mode & 0o7777,
                // The spool already exists, so the kernel cannot apply umask
                // at creation: read it explicitly; if unknown stay at 0600.
                None => match process_umask() {
                    Some(umask) => 0o644 & !(umask & 0o777),
                    None => 0o600,
                },
            };
            Ok(Attrs::Mode(mode))
        }
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn process_umask() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Umask:").and_then(|rest| u32::from_str_radix(rest.trim(), 8).ok()))
}

#[cfg(windows)]
fn target_attrs(target: &Path, _requested_mode: Option<u32>) -> io::Result<ych_platform::fsx::Attrs> {
    use ych_platform::fsx::Attrs;
    match std::fs::metadata(target) {
        Ok(meta) if meta.is_file() => Ok(Attrs::Keep(meta)),
        Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "target is not a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Attrs::New),
        Err(e) => Err(e),
    }
}

#[cfg(not(any(unix, windows)))]
fn target_attrs(_target: &Path, _requested_mode: Option<u32>) -> io::Result<ych_platform::fsx::Attrs> {
    use ych_platform::fsx::Attrs;
    Ok(Attrs::Private)
}

fn map_io_err(e: io::Error) -> ErrorBody {
    match e.kind() {
        io::ErrorKind::NotFound => not_found(&e.to_string()),
        io::ErrorKind::PermissionDenied => {
            err(ErrorCode::Forbidden, e.to_string()).with_detail(json!({ "reason": "permission" }))
        }
        io::ErrorKind::NotADirectory => bad_req_reason(&e.to_string(), "not_directory"),
        io::ErrorKind::IsADirectory => bad_req_reason(&e.to_string(), "is_directory"),
        io::ErrorKind::StorageFull => {
            err(ErrorCode::TooLarge, "insufficient disk space").with_detail(json!({ "reason": "disk_space" }))
        }
        _ => err(ErrorCode::Internal, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn have_ranges_merge_and_dedup() {
        let mut have = Vec::new();
        insert_have(&mut have, 2);
        insert_have(&mut have, 0);
        insert_have(&mut have, 2);
        assert_eq!(have, vec![[0, 1], [2, 3]]);
        insert_have(&mut have, 1);
        assert_eq!(have, vec![[0, 3]]);
        assert_eq!(count_have(&have), 3);
        assert!(is_complete(&have, 3) && !is_complete(&have, 4) && is_complete(&[], 0));
    }

    #[test]
    fn unreadable_record_is_not_a_missing_transfer() -> io::Result<()> {
        let path = std::env::temp_dir().join(format!("ych-record-{}-{}", std::process::id(), now_ms()));
        assert!(matches!(load_meta(&path), Ok(None)));
        // On Windows another program holds the file; elsewhere a directory
        // stands for a file that cannot be read.
        #[cfg(windows)]
        let held = {
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new().create_new(true).write(true).share_mode(0).open(&path)?
        };
        #[cfg(not(windows))]
        std::fs::create_dir(&path)?;
        let read = load_meta(&path);
        #[cfg(windows)]
        {
            drop(held);
            std::fs::remove_file(&path)?;
        }
        #[cfg(not(windows))]
        std::fs::remove_dir(&path)?;
        assert!(matches!(read, Err(e) if e.error.code == ErrorCode::Unavailable));
        Ok(())
    }

    #[test]
    fn strict_chunk_query_decoding() {
        let q = parse_chunk_query(Some("xfer=x0123456789abcdef0123456789abcdef&index=42"));
        assert!(matches!(q, Ok(PutChunkQuery { index: 42, .. })));
        let unk = parse_chunk_query(Some("xfer=x1&index=0&bogus=1"));
        assert!(matches!(
            unk,
            Err(e) if e.error.code == ErrorCode::UnknownField
                && e.error.detail.as_ref().and_then(|d| d["field"].as_str()) == Some("bogus")
        ));
        for bad in [
            None,
            Some(""),
            Some("xfer=x1"),
            Some("index=0"),
            Some("xfer=x1&index=0&index=1"),
            Some("xfer=x1&xfer=x2&index=0"),
            Some("xfer=x1&index=+0"),
            Some("xfer=x1&index=-1"),
            Some("xfer=x1&index=0&"),
            Some("xfer=&index=0"),
        ] {
            assert!(matches!(parse_chunk_query(bad), Err(ref e) if e.error.code == ErrorCode::BadRequest), "{bad:?}");
        }
    }

    #[test]
    fn xfer_id_and_chunk_len_edges() {
        let a = compute_xfer_id("key:SHA256:abc", "/tmp/f", 123, &"a".repeat(64));
        assert_eq!(a, compute_xfer_id("key:SHA256:abc", "/tmp/f", 123, &"a".repeat(64)));
        assert_ne!(a, compute_xfer_id("bearer:bot", "/tmp/f", 123, &"a".repeat(64)));
        assert!(is_valid_xfer_id(&a) && !is_valid_xfer_id("../etc/passwd") && !is_valid_xfer_id("xZZZZ"));
        assert_eq!(expected_chunk_len(0, PUT_CHUNK, 0), None);
        assert_eq!(expected_chunk_len(1, PUT_CHUNK, 0), Some(1));
        assert_eq!(expected_chunk_len(PUT_CHUNK + 5, PUT_CHUNK, 1), Some(5));
        assert_eq!(expected_chunk_len(PUT_CHUNK + 5, PUT_CHUNK, 2), None);
    }

    #[test]
    fn sweep_expired_removes_only_stale_spools() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("ych-xfer-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        ensure_private_dir(&xfer_dir(&dir))?;
        let now = now_ms();
        let (stale_id, fresh_id) = ("x00000000000000000000000000000001", "x00000000000000000000000000000002");
        let (stale_spool, fresh_spool) = (dir.join("stale.part"), dir.join("fresh.part"));
        std::fs::write(&stale_spool, b"old")?;
        std::fs::write(&fresh_spool, b"new")?;
        for (id, spool, ts) in
            [(stale_id, &stale_spool, now.saturating_sub(PUT_IDLE_EXPIRY_MS + 1000)), (fresh_id, &fresh_spool, now)]
        {
            let meta = XferMeta {
                xfer: id.into(),
                identity: "key:t".into(),
                path: "/tmp/x".into(),
                spool_path: spool.clone(),
                target_path: dir.join("x"),
                size: 3,
                sha256: "a".repeat(64),
                chunk: PUT_CHUNK,
                chunks: 1,
                mode: None,
                created_ms: ts,
                updated_ms: ts,
                have: Vec::new(),
                committed: false,
                seq: None,
            };
            write_meta_atomic(&meta_file(&dir, id), &meta)?;
        }
        sweep_expired(&dir);
        assert!(!stale_spool.exists() && !meta_file(&dir, stale_id).exists());
        assert!(fresh_spool.exists() && meta_file(&dir, fresh_id).exists());
        std::fs::remove_dir_all(&dir)
    }

    /// Spec §16.1, §17.1: a failure after attributes were applied (spool mode
    /// 0200) and before the final rename returns the spool through the held
    /// fd, keeps the transfer metadata, and the same xfer can commit again.
    #[test]
    #[cfg(unix)]
    fn put_commit_retries_same_xfer_after_publish_failure() -> io::Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::sync::atomic::{AtomicUsize, Ordering};

        use ych_auth::Role;
        use ych_platform::fsx::{BeforeRenameHook, set_before_rename_hook};

        use crate::journal::Journal;

        struct HookGuard;
        impl Drop for HookGuard {
            fn drop(&mut self) {
                set_before_rename_hook(None);
            }
        }

        let root = std::env::temp_dir().join(format!("ych-xfer-retry-{}-{}", std::process::id(), now_ms()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root)?;
        let state = root.join("state");
        std::fs::create_dir(&state)?;
        let work = root.join("work");
        std::fs::create_dir(&work)?;
        ensure_private_dir(&xfer_dir(&state))?;
        let journal = Journal::open(&state, [7; 32])?;
        let locks = Arc::new(crate::fs::lock::PathLocks::default());
        let client = AuthorizedClient { fingerprint: "SHA256:test".into(), name: "test".into(), role: Role::Admin };
        let lock = XferLock::default();

        let payload = b"retry payload";
        let digest = crate::cas::hash(payload);
        let xfer_id = "x0123456789abcdef0123456789abcdef";
        let target = work.join("file.bin");
        let target_str = target.to_str().ok_or_else(|| io::Error::other("target path is not UTF-8"))?.to_owned();
        let spool_path = work.join(format!(".ych-{xfer_id}.part"));
        std::fs::write(&spool_path, payload)?;
        std::fs::set_permissions(&spool_path, std::fs::Permissions::from_mode(0o600))?;

        let now = now_ms();
        let mut meta = XferMeta {
            xfer: xfer_id.into(),
            identity: caller_identity(&client),
            path: target_str,
            spool_path: spool_path.clone(),
            target_path: target.clone(),
            size: payload.len() as u64,
            sha256: digest,
            chunk: PUT_CHUNK,
            chunks: 1,
            mode: Some(0o200),
            created_ms: now,
            updated_ms: now,
            have: vec![[0, 1]],
            committed: false,
            seq: None,
        };
        let meta_path = meta_file(&state, xfer_id);
        write_meta_atomic(&meta_path, &meta)?;
        let args = PutCommitArgs { xfer: xfer_id.into(), if_match: None, note: None };

        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = Arc::clone(&calls);
        let hook: BeforeRenameHook = Box::new(move |_| {
            if hook_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(io::Error::other("test: injected failure before final rename"))
            } else {
                Ok(())
            }
        });
        set_before_rename_hook(Some(hook));
        let _hook = HookGuard;

        let first = commit_blocking(&journal, &locks, &client, &lock, &meta_path, &mut meta, &args);
        let first_err = match first {
            Ok(_) => return Err(io::Error::other("injected failure must make commit fail")),
            Err(err) => err,
        };
        assert_eq!(first_err.error.code, ErrorCode::Internal, "unexpected error: {first_err:?}");
        let spool_meta = std::fs::metadata(&spool_path)?;
        let work_meta = std::fs::metadata(&work)?;
        assert_eq!(std::fs::read(&spool_path)?, payload, "spool must return to its original name");
        assert_eq!((spool_meta.uid(), spool_meta.gid()), (work_meta.uid(), work_meta.gid()), "spool owner restored");
        assert_eq!(spool_meta.permissions().mode() & 0o7777, 0o600, "spool mode restored");
        assert!(meta_path.exists(), "transfer metadata must remain for retry");
        let mut stored = read_meta(&meta_path).ok_or_else(|| io::Error::other("xfer metadata unreadable"))?;
        assert!(!stored.committed);
        assert!(!target.exists(), "target must be unchanged before the final rename");

        let journal_path = state.join("journal/journal.jsonl");
        let lines: Vec<String> = std::fs::read_to_string(&journal_path)?.lines().map(str::to_owned).collect();
        assert_eq!(lines.len(), 2, "one begin and one end expected");
        let begin: serde_json::Value = serde_json::from_str(&lines[0])?;
        let end: serde_json::Value = serde_json::from_str(&lines[1])?;
        assert_eq!(begin["op"], "put.commit");
        assert_eq!(begin["phase"], "begin");
        assert_eq!(end["phase"], "end");
        assert_eq!(end["ref"], begin["seq"]);
        assert_eq!(end["ok"], false);
        assert!(
            !end["unknown"].as_bool().unwrap_or(false),
            "target unchanged must resolve as failed, not unknown: {end}"
        );
        // Re-opening verifies the chain; no dangling begin or recovery end is added.
        let journal = Journal::open(&state, [7; 32])?;
        assert_eq!(std::fs::read_to_string(&journal_path)?.lines().count(), 2);

        let second = commit_blocking(&journal, &locks, &client, &lock, &meta_path, &mut stored, &args);
        second.map_err(|err| io::Error::other(format!("retry with the same transfer must succeed: {err:?}")))?;
        assert_eq!(calls.load(Ordering::SeqCst), 2, "injection stayed installed for the retry");
        assert_eq!(target.metadata()?.permissions().mode() & 0o7777, 0o200);
        // mode 0200 is write-only; restore read permission only to compare the bytes.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(std::fs::read(&target)?, payload);
        assert!(!spool_path.exists(), "spool must be gone after the retry commits");
        let committed = read_meta(&meta_path).ok_or_else(|| io::Error::other("xfer metadata missing after retry"))?;
        assert!(committed.committed);
        let leftovers: Vec<String> = std::fs::read_dir(&work)?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".ych-stage-"))
            .collect();
        assert!(leftovers.is_empty(), "staging directories must be removed: {leftovers:?}");
        std::fs::remove_dir_all(&root)
    }
}
