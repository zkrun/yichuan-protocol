//! fs.write, fs.move, fs.remove, fs.mkdir; dispatches fs.edit to `edit` (P2-04, spec §15.4–15.6, §15.9).
//! Journal and key hooks: `crate::journal` (spec §17.1 step order).
use std::collections::BTreeMap;
use std::fs::Metadata;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ych_auth::AuthorizedClient;
use ych_proto::fs::{
    Eol, FsMkdirArgs, FsMkdirResult, FsMoveArgs, FsMoveResult, FsRemoveArgs, FsRemoveResult, FsWriteArgs,
    FsWriteResult, MAX_TEXT_FILE, MKDIR_UNTRUSTED, MOVE_UNTRUSTED, REMOVE_UNTRUSTED, TextEncoding, WRITE_UNTRUSTED,
};
use ych_proto::hist::CAS_MAX_FILE;
use ych_proto::{ErrorBody, ErrorCode};
use ych_text::encoding::{self, Encoding, EncodingError};
use ych_text::redact::Redactor;

use crate::Resp;
use crate::fs::lock::PathLocks;
use crate::jobs::ApiResult;
use crate::journal::{Change, FileState, Journal, KeyGuard, Reservation};
use crate::routes::Call;

pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    match call.op {
        "fs.write" => write_response(call).await,
        "fs.edit" => super::edit::handle(call).await,
        "fs.move" => move_response(call).await,
        "fs.remove" => remove_response(call).await,
        "fs.mkdir" => mkdir_response(call).await,
        other => crate::routes::not_implemented(other),
    }
}

#[derive(Clone)]
pub(super) struct FsCtx {
    pub(super) state_dir: PathBuf,
    /// §14.3 redaction key of this host (from `State`, never from argv).
    pub(super) host_key: [u8; 32],
    pub(super) journal: Journal,
    pub(super) locks: Arc<PathLocks>,
    pub(super) client: AuthorizedClient,
    pub(super) key: String,
    pub(super) body: Bytes,
}

impl FsCtx {
    pub(super) fn from_call(call: &Call<'_>) -> Self {
        Self {
            state_dir: call.state.state_dir.clone(),
            host_key: call.state.jobs.host_key(),
            journal: call.state.journal.clone(),
            locks: Arc::clone(&call.state.locks),
            client: call.client.clone(),
            key: call.key.clone(),
            body: call.body.clone(),
        }
    }
}

pub(super) enum FreshOrReplay {
    Fresh(Option<KeyGuard>),
    Replay(Value),
}

pub(super) fn reserve(ctx: &FsCtx, op: &str) -> ApiResult<FreshOrReplay> {
    if ctx.key.is_empty() {
        return Ok(FreshOrReplay::Fresh(None));
    }
    match ctx.journal.reserve(&ctx.client, op, &ctx.key, &ctx.body)? {
        Reservation::Fresh(k) => Ok(FreshOrReplay::Fresh(Some(k))),
        Reservation::Replay(v) => Ok(FreshOrReplay::Replay(v)),
    }
}

pub(super) fn lock_paths(ctx: &FsCtx, paths: &[&Path]) -> ApiResult<crate::fs::lock::PathGuard> {
    ctx.locks.lock(paths, Duration::from_secs(30)).ok_or_else(|| ErrorBody::new(ErrorCode::Busy, "paths busy"))
}

pub(super) async fn run_blocking<T: Send + 'static>(f: impl FnOnce() -> ApiResult<T> + Send + 'static) -> ApiResult<T> {
    tokio::task::spawn_blocking(f).await.map_err(|_| ErrorBody::new(ErrorCode::Internal, "filesystem task failed"))?
}

pub(super) fn run_change(
    ctx: &FsCtx,
    change: &Change,
    key: Option<KeyGuard>,
    mut result: Value,
    action: impl FnOnce() -> ApiResult<()>,
) -> ApiResult<Value> {
    let txn = ctx.journal.begin(&ctx.client, change, key, &result)?;
    let seq = txn.seq;
    match action() {
        Ok(()) => {
            txn.end(Ok(()))?;
            if let Some(seq) = seq {
                result["seq"] = json!(seq);
            }
            Ok(result)
        }
        Err(err) => {
            txn.end(Err(err.error.code))?;
            Err(err)
        }
    }
}

pub(super) fn finish_unchanged(ctx: &FsCtx, key: Option<KeyGuard>, result: Value) -> ApiResult<Value> {
    if let Some(key) = key {
        ctx.journal.bind_unchanged(key, &result)?;
    }
    Ok(result)
}

pub(super) fn to_value<T: Serialize>(value: &T) -> ApiResult<Value> {
    serde_json::to_value(value).map_err(|_| ErrorBody::new(ErrorCode::Internal, "serialization failed"))
}

pub(super) fn strings(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| (*s).to_owned()).collect()
}

pub(super) fn bad_req_reason(msg: &str, reason: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::BadRequest, msg).with_detail(json!({ "reason": reason }))
}

pub(super) fn too_large(msg: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::TooLarge, msg)
}

pub(super) fn map_io(e: std::io::Error) -> ErrorBody {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::NotFound => ErrorBody::new(ErrorCode::NotFound, "no such file or directory"),
        ErrorKind::PermissionDenied => {
            ErrorBody::new(ErrorCode::Forbidden, "permission denied").with_detail(json!({ "reason": "permission" }))
        }
        ErrorKind::NotADirectory => bad_req_reason("not a directory", "not_directory"),
        ErrorKind::IsADirectory => bad_req_reason("is a directory", "is_directory"),
        ErrorKind::AlreadyExists => ErrorBody::new(ErrorCode::Exists, "path exists"),
        ErrorKind::DirectoryNotEmpty => {
            ErrorBody::new(ErrorCode::Conflict, "directory not empty").with_detail(json!({ "reason": "not_empty" }))
        }
        _ => ErrorBody::new(ErrorCode::Internal, "filesystem error"),
    }
}

/// Map an error from publishing a file (spec §12.3 "Files"): on Windows a
/// failure that names a kept backup or the target path becomes `500 internal`
/// with `detail = {reason, backup|path}` and writes one log line here (before
/// `txn.end`); otherwise `other` maps it. Other platforms always use `other`.
pub(crate) fn map_publish_io(
    op: &str,
    target: &Path,
    e: std::io::Error,
    other: impl FnOnce(std::io::Error) -> ErrorBody,
) -> ErrorBody {
    #[cfg(windows)]
    if let Some((key, reason, path)) = ych_platform::windows::fsx::error_path(&e) {
        eprintln!("ychd: {op} {}: {e}", target.display());
        let mut detail = json!({ "reason": reason });
        detail[key] = json!(path);
        return ErrorBody::new(ErrorCode::Internal, e.to_string()).with_detail(detail);
    }
    let _ = (op, target);
    other(e)
}

pub(super) fn encoding_err(e: EncodingError) -> ErrorBody {
    let reason = match e {
        EncodingError::Unknown => "unknown",
        EncodingError::EncodingMismatch => "round_trip",
        EncodingError::Unrepresentable => "unrepresentable",
    };
    ErrorBody::new(ErrorCode::EncodingMismatch, "encoding verification failed").with_detail(json!({ "reason": reason }))
}

pub(super) fn unknown_placeholder(edit: Option<usize>, token: String) -> ErrorBody {
    let detail = match edit {
        Some(edit) => json!({ "edit": edit, "token": token }),
        None => json!({ "token": token }),
    };
    ErrorBody::new(ErrorCode::UnknownPlaceholder, "unknown placeholder").with_detail(detail)
}

pub(super) fn hash_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn resolve_path(call: &Call<'_>, session: Option<&str>, path: &str) -> ApiResult<(PathBuf, String)> {
    let abs = crate::fs::resolve(call.state, session, path)?;
    let s = abs.to_string_lossy().into_owned();
    Ok((abs, s))
}

/// Canonical parent directory plus the final name, without following a
/// terminal symlink. Used for operations on the entry itself (move, remove,
/// mkdir) so locks, journal paths and same-path checks agree (spec §14.6).
pub(super) fn canonical_entry(abs: &Path) -> ApiResult<PathBuf> {
    match (abs.parent(), abs.file_name()) {
        (Some(parent), Some(name)) => Ok(crate::fs::canonical(parent).map_err(map_io)?.join(name)),
        _ => crate::fs::canonical(abs).map_err(map_io),
    }
}

/// Canonical write target: resolve the parent first, then follow symlinks
/// (including dangling ones) one step at a time so `..` in a relative link
/// target resolves against the canonical parent, never renaming over the link
/// itself (spec §15.4, §14.6).
pub(super) fn canonical_target(abs: &Path) -> ApiResult<PathBuf> {
    let mut p = abs.to_path_buf();
    for _ in 0..40 {
        let Some(name) = p.file_name() else {
            return p.canonicalize().map_err(map_io);
        };
        let Some(parent) = p.parent() else {
            return Err(ErrorBody::new(ErrorCode::BadRequest, "invalid path"));
        };
        let canonical_parent = crate::fs::canonical(parent).map_err(map_io)?;
        let entry = canonical_parent.join(name);
        match std::fs::symlink_metadata(&entry) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link = std::fs::read_link(&entry).map_err(map_io)?;
                p = if link.is_absolute() { link } else { canonical_parent.join(link) };
            }
            Ok(_) => return Ok(entry),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(entry),
            Err(e) => return Err(map_io(e)),
        }
    }
    Err(bad_req_reason("too many levels of symbolic links", "symlink_loop"))
}

/// Existing target metadata: `None` if absent, errors for directories and
/// non-regular files before opening (a FIFO must not block, spec §15.1).
pub(super) fn inspect_target(target: &Path) -> ApiResult<Option<Metadata>> {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(bad_req_reason("path is a directory", "is_directory"));
            }
            if !meta.is_file() {
                return Err(bad_req_reason("path is not a regular file", "not_file"));
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(map_io(e)),
    }
}

pub(super) fn read_existing(target: &Path, meta: &Metadata) -> ApiResult<Vec<u8>> {
    if meta.len() > MAX_TEXT_FILE {
        return Err(too_large("file exceeds 16 MiB"));
    }
    let file = std::fs::File::open(target).map_err(map_io)?;
    let opened = file.metadata().map_err(map_io)?;
    if !opened.is_file() {
        return Err(bad_req_reason("path is not a regular file", "not_file"));
    }
    let mut bytes = Vec::new();
    (&file).take(MAX_TEXT_FILE + 1).read_to_end(&mut bytes).map_err(map_io)?;
    if bytes.len() as u64 > MAX_TEXT_FILE {
        return Err(too_large("file exceeds 16 MiB"));
    }
    Ok(bytes)
}

pub(super) fn hash_file(target: &Path) -> ApiResult<String> {
    let mut file = std::fs::File::open(target).map_err(map_io)?;
    let opened = file.metadata().map_err(map_io)?;
    if !opened.is_file() {
        return Err(bad_req_reason("path is not a regular file", "not_file"));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(map_io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub(super) fn decode_text(bytes: &[u8]) -> ApiResult<(Encoding, Eol, String)> {
    let enc = encoding::detect(bytes).map_err(encoding_err)?;
    let decoded = encoding::decode_verified(bytes, enc).map_err(encoding_err)?;
    let eol = encoding::detect_eol(&decoded);
    let lf = encoding::to_lf(&decoded, eol).into_owned();
    Ok((enc, eol, lf))
}

pub(super) fn check_if_match(if_match: Option<&str>, current_sha: Option<&str>) -> ApiResult<()> {
    let Some(want) = if_match else { return Ok(()) };
    match (want, current_sha) {
        ("absent", None) => Ok(()),
        ("absent", Some(_)) => Err(ErrorBody::new(ErrorCode::Exists, "path exists")),
        (want, Some(current)) if want == current => Ok(()),
        (_, Some(current)) => Err(ErrorBody::new(ErrorCode::Conflict, "file changed").with_detail(json!({
            "sha256": current
        }))),
        (_, None) => Err(ErrorBody::new(ErrorCode::Conflict, "file changed").with_detail(json!({
            "sha256": "absent"
        }))),
    }
}

fn load_registered_secrets(state_dir: &Path) -> ApiResult<Vec<String>> {
    #[cfg(any(target_os = "linux", windows))]
    {
        use ych_platform::secret_store;
        let _dir = secret_store::private_dir(state_dir)
            .map_err(|_| ErrorBody::new(ErrorCode::Internal, "cannot load private secrets"))?;
        secret_store::registered(state_dir)
            .map_err(|_| ErrorBody::new(ErrorCode::Internal, "cannot load private secrets"))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = state_dir;
        Ok(Vec::new())
    }
}

pub(super) fn make_redactor(ctx: &FsCtx) -> ApiResult<Redactor> {
    let secrets = load_registered_secrets(&ctx.state_dir)?;
    Ok(Redactor::new(&secrets, &ctx.host_key))
}

pub(super) struct SecretsGuard {
    #[cfg(any(target_os = "linux", windows))]
    _dir: std::fs::File,
}

/// Hold the secrets directory shared lock for the duration of a secret
/// snapshot and its lookups, so `ych secret set` cannot add or change a
/// secret in the middle of an edit (same protocol as the job shim).
pub(super) fn lock_secrets(state_dir: &Path) -> ApiResult<SecretsGuard> {
    #[cfg(any(target_os = "linux", windows))]
    {
        let dir = ych_platform::secret_store::private_dir(state_dir)
            .map_err(|_| ErrorBody::new(ErrorCode::Internal, "cannot load private secrets"))?;
        dir.lock_shared().map_err(|_| ErrorBody::new(ErrorCode::Internal, "cannot load private secrets"))?;
        Ok(SecretsGuard { _dir: dir })
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = state_dir;
        Ok(SecretsGuard {})
    }
}

pub(super) struct SecretStore {
    state_dir: PathBuf,
}

impl SecretStore {
    pub(super) fn new(state_dir: &Path) -> Self {
        Self { state_dir: state_dir.to_owned() }
    }

    pub(super) fn lookup(&self, name: &str) -> Option<String> {
        #[cfg(any(target_os = "linux", windows))]
        {
            let valid = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if !valid {
                return None;
            }
            let _dir = ych_platform::secret_store::private_dir(&self.state_dir).ok()?;
            let path = self.state_dir.join("secrets").join(name);
            ych_platform::secret_store::read_secret(&path).ok()
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = name;
            None
        }
    }
}

/// Publish `bytes` to `target` through a private staging directory with the
/// existing file's mode and owner (or the requested/default mode for a new
/// file), fsynced before one rename and fsynced parent directory (spec §15.4).
pub(super) fn atomic_write(
    target: &Path,
    bytes: &[u8],
    existing: Option<&Metadata>,
    mode: Option<u32>,
) -> std::io::Result<()> {
    use ych_platform::fsx::Attrs;
    let attrs = match (existing, mode) {
        (Some(meta), _) => Attrs::Keep(meta.clone()),
        (None, Some(mode)) => Attrs::Mode(mode & 0o7777),
        // Create with 0644; the kernel applies the process umask (spec §15.4).
        (None, None) => Attrs::New,
    };
    ych_platform::fsx::publish(target, bytes, attrs)
}

fn check_parent(target: &Path, parents: bool) -> ApiResult<()> {
    let Some(parent) = target.parent() else { return Ok(()) };
    match std::fs::metadata(parent) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(bad_req_reason("not a directory", "not_directory")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !parents {
                return Err(ErrorBody::new(ErrorCode::NotFound, "no such file or directory"));
            }
            let mut cur = parent.parent();
            while let Some(dir) = cur {
                match std::fs::metadata(dir) {
                    Ok(meta) if meta.is_dir() => return Ok(()),
                    Ok(_) => return Err(bad_req_reason("not a directory", "not_directory")),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => cur = dir.parent(),
                    Err(e) => return Err(map_io(e)),
                }
            }
            Ok(())
        }
        Err(e) => Err(map_io(e)),
    }
}

// ---------------------------------------------------------------- fs.write

async fn write_response(call: &Call<'_>) -> Resp {
    let args: FsWriteArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<Value>(Err(e)),
    };
    if let Some(eol) = args.eol
        && !matches!(eol, Eol::Lf | Eol::Crlf)
    {
        return crate::reply::<Value>(Err(bad_req_reason("eol must be lf or crlf", "eol")));
    }
    #[cfg(windows)]
    if args.mode.is_some() {
        return crate::reply::<Value>(Err(ErrorBody::new(
            ErrorCode::UnsupportedFeature,
            "mode is not supported on Windows",
        )
        .with_detail(json!({ "feature": "mode" }))));
    }
    if let Some(mode) = args.mode
        && mode > 0o7777
    {
        return crate::reply::<Value>(Err(bad_req_reason("mode out of range", "mode")));
    }
    let (abs, path_s) = match resolve_path(call, args.session.as_deref(), &args.path) {
        Ok(p) => p,
        Err(e) => return crate::reply::<Value>(Err(e)),
    };
    let ctx = FsCtx::from_call(call);
    crate::reply(run_blocking(move || write_flow(&args, &abs, &path_s, &ctx)).await)
}

fn write_flow(args: &FsWriteArgs, abs: &Path, path_s: &str, ctx: &FsCtx) -> ApiResult<Value> {
    let key_guard = match reserve(ctx, "fs.write")? {
        FreshOrReplay::Replay(v) => return Ok(v),
        FreshOrReplay::Fresh(k) => k,
    };
    let target = canonical_target(abs)?;
    let _lock = lock_paths(ctx, &[target.as_path()])?;
    let existing_meta = inspect_target(&target)?;

    let mut placeholders = BTreeMap::new();
    let mut existing_kind = None;
    let mut existing_bom = false;
    let mut existing_eol = None;
    let mut existing_sha = None;
    let mut existing_bytes = Vec::new();
    match &existing_meta {
        Some(meta) => {
            // Check `if_match` before decoding or rejecting the old body's
            // size/encoding, so existing binary or >16 MiB files still answer
            // 409 exists / 409 conflict with the current sha256 (spec §15.4).
            if args.if_match.as_deref() == Some("absent") {
                return Err(ErrorBody::new(ErrorCode::Exists, "path exists"));
            }
            if meta.len() > MAX_TEXT_FILE {
                if let Some(want) = args.if_match.as_deref() {
                    let current = hash_file(&target)?;
                    check_if_match(Some(want), Some(&current))?;
                }
                return Err(too_large("file exceeds 16 MiB"));
            }
            let data = read_existing(&target, meta)?;
            let sha = hash_hex(&data);
            check_if_match(args.if_match.as_deref(), Some(&sha))?;
            existing_sha = Some(sha);
            let (enc, eol, lf) = decode_text(&data)?;
            let (kind, bom) = enc.wire();
            existing_kind = Some(kind);
            existing_bom = bom;
            existing_eol = Some(eol);
            let redactor = make_redactor(ctx)?;
            let scope = target.to_string_lossy().into_owned();
            placeholders = redactor.placeholders(&scope, &lf);
            existing_bytes = data;
        }
        None => check_if_match(args.if_match.as_deref(), None)?,
    }

    let target_kind = args.encoding.unwrap_or(existing_kind.unwrap_or(TextEncoding::Utf8));
    let target_bom = match args.bom {
        Some(bom) => bom,
        None => existing_kind.is_some_and(|kind| kind == target_kind) && existing_bom,
    };
    let target_enc = Encoding::from_wire(target_kind, target_bom)
        .ok_or_else(|| bad_req_reason("BOM is not supported by this encoding", "bom"))?;
    let target_eol = match args.eol {
        Some(Eol::Lf) => Eol::Lf,
        Some(Eol::Crlf) => Eol::Crlf,
        Some(_) => return Err(bad_req_reason("eol must be lf or crlf", "eol")),
        None => existing_eol.unwrap_or(Eol::Lf),
    };

    let store = SecretStore::new(&ctx.state_dir);
    let lookup = |name: &str| store.lookup(name);
    let restored = ych_text::edit::restore(&args.text, &placeholders, Some(&lookup))
        .map_err(|token| unknown_placeholder(None, token))?;
    let wire_text = encoding::from_lf(&restored, target_eol);
    let bytes = encoding::encode_verified(&wire_text, target_enc).map_err(encoding_err)?;
    if bytes.len() as u64 > MAX_TEXT_FILE {
        return Err(too_large("file exceeds 16 MiB"));
    }
    let sha = hash_hex(&bytes);
    let size = bytes.len() as u64;
    let created = existing_meta.is_none();
    let result = FsWriteResult {
        path: path_s.to_owned(),
        sha256: sha.clone(),
        size,
        created,
        seq: None,
        untrusted: strings(WRITE_UNTRUSTED),
    };
    let result = to_value(&result)?;
    if !created && bytes.as_slice() == existing_bytes.as_slice() {
        return finish_unchanged(ctx, key_guard, result);
    }
    check_parent(&target, args.parents.unwrap_or(false))?;

    let pre = existing_sha.map(FileState::File).unwrap_or(FileState::Absent);
    let change = Change {
        op: "fs.write",
        path: target.clone(),
        to: None,
        pre,
        post: FileState::File(sha),
        to_pre: None,
        to_post: None,
        save_pre: true,
        save_to_pre: false,
        recursive: false,
        note: args.note.clone(),
        undo_of: None,
    };
    let parents = args.parents.unwrap_or(false);
    let mode = args.mode;
    run_change(ctx, &change, key_guard, result, move || {
        if parents && let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(map_io)?;
        }
        atomic_write(&target, &bytes, existing_meta.as_ref(), mode)
            .map_err(|e| map_publish_io("fs.write", &target, e, map_io))
    })
}

// ---------------------------------------------------------------- fs.move

fn map_move_io(e: std::io::Error) -> ErrorBody {
    #[cfg(unix)]
    if e.raw_os_error() == Some(18) {
        return bad_req_reason("cross-device move", "cross_device");
    }
    #[cfg(windows)]
    if e.raw_os_error() == Some(17) {
        return bad_req_reason("cross-device move", "cross_device");
    }
    map_io(e)
}

async fn move_response(call: &Call<'_>) -> Resp {
    let args: FsMoveArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<Value>(Err(e)),
    };
    let (from_abs, from_s) = match resolve_path(call, args.session.as_deref(), &args.from) {
        Ok(p) => p,
        Err(e) => return crate::reply::<Value>(Err(e)),
    };
    let (to_abs, to_s) = match resolve_path(call, args.session.as_deref(), &args.to) {
        Ok(p) => p,
        Err(e) => return crate::reply::<Value>(Err(e)),
    };
    let ctx = FsCtx::from_call(call);
    crate::reply(run_blocking(move || move_flow(&args, &from_abs, &from_s, &to_abs, &to_s, &ctx)).await)
}

fn move_flow(
    args: &FsMoveArgs,
    from_abs: &Path,
    from_s: &str,
    to_abs: &Path,
    to_s: &str,
    ctx: &FsCtx,
) -> ApiResult<Value> {
    let key_guard = match reserve(ctx, "fs.move")? {
        FreshOrReplay::Replay(v) => return Ok(v),
        FreshOrReplay::Fresh(k) => k,
    };
    let from_canon = canonical_entry(from_abs)?;
    let to_canon = canonical_entry(to_abs)?;
    let _lock = lock_paths(ctx, &[from_canon.as_path(), to_canon.as_path()])?;
    match std::fs::symlink_metadata(&from_canon) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ErrorBody::new(ErrorCode::NotFound, "no such file or directory"));
        }
        Err(e) => return Err(map_io(e)),
    }
    let result = to_value(&FsMoveResult {
        from: from_s.to_owned(),
        to: to_s.to_owned(),
        seq: None,
        untrusted: strings(MOVE_UNTRUSTED),
    })?;
    let overwrite = args.overwrite.unwrap_or(false);
    let same_path = from_canon == to_canon;
    if same_path {
        return finish_unchanged(ctx, key_guard, result);
    }
    let dest_meta = match std::fs::symlink_metadata(&to_canon) {
        Ok(meta) => Some(meta),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(map_io(e)),
    };
    if let Some(meta) = &dest_meta {
        if meta.is_dir() {
            return Err(ErrorBody::new(ErrorCode::Exists, "destination is a directory"));
        }
        if !overwrite {
            return Err(ErrorBody::new(ErrorCode::Exists, "destination exists"));
        }
    }
    if dest_meta.is_none() {
        check_parent(&to_canon, false)?;
    }
    let pre = FileState::of(&from_canon).map_err(map_io)?;
    let to_pre = match &dest_meta {
        Some(_) => FileState::of(&to_canon).map_err(map_io)?,
        None => FileState::Absent,
    };
    let change = Change {
        op: "fs.move",
        path: from_canon.clone(),
        to: Some(to_canon.clone()),
        pre: pre.clone(),
        post: FileState::Absent,
        to_pre: Some(to_pre),
        to_post: Some(pre),
        save_pre: true,
        save_to_pre: true,
        recursive: false,
        note: args.note.clone(),
        undo_of: None,
    };
    let (from_path, to_path) = (from_canon, to_canon);
    run_change(ctx, &change, key_guard, result, move || {
        std::fs::rename(&from_path, &to_path).map_err(map_move_io)?;
        for path in [&from_path, &to_path] {
            if let Some(parent) = path.parent() {
                crate::cas::sync(parent).map_err(map_io)?;
            }
        }
        Ok(())
    })
}

// ---------------------------------------------------------------- fs.remove

async fn remove_response(call: &Call<'_>) -> Resp {
    let args: FsRemoveArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<Value>(Err(e)),
    };
    let (abs, path_s) = match resolve_path(call, args.session.as_deref(), &args.path) {
        Ok(p) => p,
        Err(e) => return crate::reply::<Value>(Err(e)),
    };
    let ctx = FsCtx::from_call(call);
    crate::reply(run_blocking(move || remove_flow(&args, &abs, &path_s, &ctx)).await)
}

fn remove_flow(args: &FsRemoveArgs, abs: &Path, path_s: &str, ctx: &FsCtx) -> ApiResult<Value> {
    let key_guard = match reserve(ctx, "fs.remove")? {
        FreshOrReplay::Replay(v) => return Ok(v),
        FreshOrReplay::Fresh(k) => k,
    };
    let canon = canonical_entry(abs)?;
    let _lock = lock_paths(ctx, &[canon.as_path()])?;
    let meta = match std::fs::symlink_metadata(&canon) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            check_if_match(args.if_match.as_deref(), None)?;
            let result = to_value(&FsRemoveResult {
                path: path_s.to_owned(),
                removed: false,
                undoable: false,
                seq: None,
                untrusted: strings(REMOVE_UNTRUSTED),
            })?;
            return finish_unchanged(ctx, key_guard, result);
        }
        Err(e) => return Err(map_io(e)),
    };
    let pre = FileState::of(&canon).map_err(map_io)?;
    check_if_match(args.if_match.as_deref(), Some(pre.wire()))?;
    let recursive_arg = args.recursive.unwrap_or(false);
    let is_dir = meta.is_dir();
    let mut recursive_flag = false;
    let mut save_pre = false;
    let mut undoable = false;
    if is_dir {
        let mut rd = std::fs::read_dir(&canon).map_err(map_io)?;
        let non_empty = match rd.next() {
            None => false,
            Some(Ok(_)) => true,
            Some(Err(e)) => return Err(map_io(e)),
        };
        if non_empty && !recursive_arg {
            return Err(ErrorBody::new(ErrorCode::Conflict, "directory not empty")
                .with_detail(json!({ "reason": "not_empty" })));
        }
        recursive_flag = recursive_arg;
    } else if matches!(pre, FileState::File(_)) && meta.len() <= CAS_MAX_FILE {
        save_pre = true;
        undoable = true;
    }
    let result = to_value(&FsRemoveResult {
        path: path_s.to_owned(),
        removed: true,
        undoable,
        seq: None,
        untrusted: strings(REMOVE_UNTRUSTED),
    })?;
    let change = Change {
        op: "fs.remove",
        path: canon.clone(),
        to: None,
        pre,
        post: FileState::Absent,
        to_pre: None,
        to_post: None,
        save_pre,
        save_to_pre: false,
        recursive: recursive_flag,
        note: args.note.clone(),
        undo_of: None,
    };
    let path = canon;
    run_change(ctx, &change, key_guard, result, move || {
        if is_dir {
            if recursive_flag {
                std::fs::remove_dir_all(&path).map_err(map_io)?;
            } else {
                std::fs::remove_dir(&path).map_err(map_io)?;
            }
        } else {
            std::fs::remove_file(&path).map_err(map_io)?;
        }
        if let Some(parent) = path.parent() {
            crate::cas::sync(parent).map_err(map_io)?;
        }
        Ok(())
    })
}

// ---------------------------------------------------------------- fs.mkdir

async fn mkdir_response(call: &Call<'_>) -> Resp {
    let args: FsMkdirArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<Value>(Err(e)),
    };
    #[cfg(windows)]
    if args.mode.is_some() {
        return crate::reply::<Value>(Err(ErrorBody::new(
            ErrorCode::UnsupportedFeature,
            "mode is not supported on Windows",
        )
        .with_detail(json!({ "feature": "mode" }))));
    }
    if let Some(mode) = args.mode
        && mode > 0o7777
    {
        return crate::reply::<Value>(Err(bad_req_reason("mode out of range", "mode")));
    }
    let (abs, path_s) = match resolve_path(call, args.session.as_deref(), &args.path) {
        Ok(p) => p,
        Err(e) => return crate::reply::<Value>(Err(e)),
    };
    let ctx = FsCtx::from_call(call);
    crate::reply(run_blocking(move || mkdir_flow(&args, &abs, &path_s, &ctx)).await)
}

fn mkdir_flow(args: &FsMkdirArgs, abs: &Path, path_s: &str, ctx: &FsCtx) -> ApiResult<Value> {
    let key_guard = match reserve(ctx, "fs.mkdir")? {
        FreshOrReplay::Replay(v) => return Ok(v),
        FreshOrReplay::Fresh(k) => k,
    };
    let canon = canonical_entry(abs)?;
    let _lock = lock_paths(ctx, &[canon.as_path()])?;
    match std::fs::symlink_metadata(&canon) {
        Ok(meta) if meta.is_dir() => {
            let result = to_value(&FsMkdirResult {
                path: path_s.to_owned(),
                created: false,
                seq: None,
                untrusted: strings(MKDIR_UNTRUSTED),
            })?;
            return finish_unchanged(ctx, key_guard, result);
        }
        Ok(_) => return Err(ErrorBody::new(ErrorCode::Exists, "path exists")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(map_io(e)),
    }
    let parents = args.parents.unwrap_or(false);
    let Some(parent) = canon.parent() else { return Err(bad_req_reason("not a directory", "not_directory")) };
    match std::fs::metadata(parent) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(bad_req_reason("not a directory", "not_directory")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !parents {
                return Err(ErrorBody::new(ErrorCode::NotFound, "no such file or directory"));
            }
            let mut cur = parent.parent();
            while let Some(dir) = cur {
                match std::fs::metadata(dir) {
                    Ok(meta) if meta.is_dir() => break,
                    Ok(_) => return Err(bad_req_reason("not a directory", "not_directory")),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => cur = dir.parent(),
                    Err(e) => return Err(map_io(e)),
                }
            }
        }
        Err(e) => return Err(map_io(e)),
    }
    let result = to_value(&FsMkdirResult {
        path: path_s.to_owned(),
        created: true,
        seq: None,
        untrusted: strings(MKDIR_UNTRUSTED),
    })?;
    let change = Change {
        op: "fs.mkdir",
        path: canon.clone(),
        to: None,
        pre: FileState::Absent,
        post: FileState::Dir,
        to_pre: None,
        to_post: None,
        save_pre: false,
        save_to_pre: false,
        recursive: false,
        note: None,
        undo_of: None,
    };
    let path = canon;
    let mode = args.mode;
    run_change(ctx, &change, key_guard, result, move || {
        create_dir_final(&path, parents, mode).map_err(map_io)?;
        if let Some(parent) = path.parent() {
            crate::cas::sync(parent).map_err(map_io)?;
        }
        Ok(())
    })
}

fn create_dir_final(path: &Path, parents: bool, mode: Option<u32>) -> std::io::Result<()> {
    if parents
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        // With an explicit mode start at 0700 and widen after creation, never
        // exposing broader permissions first; otherwise 0777 minus umask.
        builder.mode(if mode.is_some() { 0o700 } else { 0o777 });
    }
    builder.create(path)?;
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o7777))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}
