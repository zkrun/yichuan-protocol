//! fs.stat, fs.list, fs.read, fs.read_bytes, fs.hash (P2-03, spec §15.2–15.3, §15.7–15.8, §14.6).
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs::{File, Metadata};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::HeaderValue;
use hyper::{Response, StatusCode};
use serde_json::json;
use sha2::{Digest, Sha256};
use ych_auth::{AuthorizedClient, Role};
use ych_proto::fs::{
    DEFAULT_LIST_LIMIT, DEFAULT_RANGE_BYTES, DEFAULT_READ_BYTES, Eol, FileType, FsEntry, FsHashArgs, FsHashResult,
    FsListArgs, FsListResult, FsReadArgs, FsReadBytesArgs, FsReadResult, FsStatArgs, FsStatResult, HASH_UNTRUSTED,
    LIST_UNTRUSTED, MAX_HASH_BYTES, MAX_HASH_CHUNK, MAX_HASH_CHUNKS, MAX_LIST_LIMIT, MAX_RANGE_BYTES, MAX_READ_BYTES,
    MAX_TEXT_FILE, MIN_HASH_CHUNK, READ_UNTRUSTED, Redaction, STAT_UNTRUSTED, TextEncoding,
};
use ych_proto::{ErrorBody, ErrorCode};
use ych_text::encoding::{self, Encoding, EncodingError};
use ych_text::redact::{Cut, Policy, Redactor};

use crate::Resp;
use crate::jobs::ApiResult;
use crate::journal::Journal;
use crate::routes::Call;

const MIN_SECRET_PREFIX_CHARS: usize = 16;

pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    match call.op {
        "fs.stat" => stat_response(call).await,
        "fs.list" => list_response(call).await,
        "fs.read" => read_response(call).await,
        "fs.read_bytes" => read_bytes_response(call).await,
        "fs.hash" => hash_response(call).await,
        other => crate::routes::not_implemented(other),
    }
}

async fn run_blocking<T: Send + 'static>(f: impl FnOnce() -> ApiResult<T> + Send + 'static) -> ApiResult<T> {
    tokio::task::spawn_blocking(f).await.map_err(|_| ErrorBody::new(ErrorCode::Internal, "filesystem task failed"))?
}

fn resolve_path(call: &Call<'_>, session: Option<&str>, path: &str) -> ApiResult<(PathBuf, String)> {
    let abs = crate::fs::resolve(call.state, session, path)?;
    let s = abs.to_string_lossy().into_owned();
    Ok((abs, s))
}

fn strings(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| (*s).to_owned()).collect()
}

fn bad_req_reason(msg: &str, reason: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::BadRequest, msg).with_detail(json!({ "reason": reason }))
}

fn too_large(msg: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::TooLarge, msg)
}

fn changed() -> ErrorBody {
    ErrorBody::new(ErrorCode::Conflict, "file changed while reading").with_detail(json!({ "reason": "changed" }))
}

fn map_io(e: std::io::Error) -> ErrorBody {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::NotFound => ErrorBody::new(ErrorCode::NotFound, "no such file or directory"),
        ErrorKind::PermissionDenied => {
            ErrorBody::new(ErrorCode::Forbidden, "permission denied").with_detail(json!({ "reason": "permission" }))
        }
        ErrorKind::NotADirectory => bad_req_reason("not a directory", "not_directory"),
        ErrorKind::IsADirectory => bad_req_reason("is a directory", "is_directory"),
        _ => ErrorBody::new(ErrorCode::Internal, "filesystem error"),
    }
}

fn mtime_ms(meta: &Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn reject_non_regular(meta: &Metadata) -> ApiResult<()> {
    if meta.is_dir() {
        return Err(bad_req_reason("path is a directory", "is_directory"));
    }
    if !meta.is_file() {
        return Err(bad_req_reason("path is not a regular file", "not_file"));
    }
    Ok(())
}

/// Refuse directories and non-regular files before opening: `File::open` on
/// a FIFO without a writer blocks forever (AGENTS.md invariant, spec §15.1).
fn precheck_regular(abs: &Path) -> ApiResult<()> {
    let meta = std::fs::metadata(abs).map_err(map_io)?;
    reject_non_regular(&meta)
}

/// Open a regular file for reading without ever blocking on a FIFO. On
/// Linux the type check is done on the opened descriptor: `O_PATH` follows
/// symlinks and does not open a FIFO for reading or writing (so it neither
/// blocks nor wakes a blocked writer); a regular file is then reopened by
/// inode through `/proc/self/fd/<n>` with `O_RDONLY | O_CLOEXEC`.
#[cfg(target_os = "linux")]
fn open_regular(abs: &Path) -> ApiResult<File> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    const O_CLOEXEC: i32 = 0x8_0000;

    let path_file = ych_platform::fsx::open_path(abs).map_err(map_io)?;
    let meta = path_file.metadata().map_err(map_io)?;
    reject_non_regular(&meta)?;
    let reopened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", path_file.as_raw_fd()))
        .map_err(map_io)?;
    let meta = reopened.metadata().map_err(map_io)?;
    reject_non_regular(&meta)?;
    Ok(reopened)
}

#[cfg(not(target_os = "linux"))]
fn open_regular(abs: &Path) -> ApiResult<File> {
    // No O_PATH here: look at the type first, and open without blocking in
    // case a FIFO took the file's place in between.
    #[cfg(target_os = "macos")]
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        const O_NONBLOCK: i32 = 0x4;
        reject_non_regular(&std::fs::metadata(abs).map_err(map_io)?)?;
        std::fs::OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(abs).map_err(map_io)?
    };
    #[cfg(not(target_os = "macos"))]
    let file = File::open(abs).map_err(map_io)?;
    let meta = file.metadata().map_err(map_io)?;
    reject_non_regular(&meta)?;
    Ok(file)
}

fn dangling_link_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) {
        return true;
    }
    // ELOOP is unstable as an ErrorKind; check the raw errno on the platforms
    // this project targets so a link loop stays `type: "symlink"` (§15.7).
    #[cfg(target_os = "linux")]
    if e.raw_os_error() == Some(40) {
        return true;
    }
    #[cfg(target_os = "macos")]
    if e.raw_os_error() == Some(62) {
        return true;
    }
    false
}

#[cfg(unix)]
fn mode_of(meta: &Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn mode_of(_meta: &Metadata) -> Option<u32> {
    None
}

fn file_type_of(meta: &Metadata) -> FileType {
    let ft = meta.file_type();
    if ft.is_symlink() {
        FileType::Symlink
    } else if ft.is_dir() {
        FileType::Dir
    } else if ft.is_file() {
        FileType::File
    } else {
        FileType::Other
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

// ---------------------------------------------------------------- fs.stat

async fn stat_response(call: &Call<'_>) -> Resp {
    let args: FsStatArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let (abs, path_s) = match resolve_path(call, args.session.as_deref(), &args.path) {
        Ok(p) => p,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    crate::reply(run_blocking(move || stat_blocking(&abs, &path_s)).await)
}

fn stat_blocking(abs: &Path, path_s: &str) -> ApiResult<FsStatResult> {
    let untrusted = strings(STAT_UNTRUSTED);
    let lmeta = match std::fs::symlink_metadata(abs) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FsStatResult {
                path: path_s.to_owned(),
                exists: false,
                r#type: None,
                size: None,
                mtime: None,
                mode: None,
                link: None,
                untrusted,
            });
        }
        Err(e) => return Err(map_io(e)),
    };
    let mut res = FsStatResult {
        path: path_s.to_owned(),
        exists: true,
        r#type: None,
        size: None,
        mtime: None,
        mode: None,
        link: None,
        untrusted,
    };
    if lmeta.file_type().is_symlink() {
        res.link = Some(std::fs::read_link(abs).map_err(map_io)?.to_string_lossy().into_owned());
        match std::fs::metadata(abs) {
            Ok(tmeta) => {
                res.r#type = Some(file_type_of(&tmeta));
                res.size = Some(tmeta.len());
                res.mtime = Some(mtime_ms(&tmeta));
                res.mode = mode_of(&tmeta);
            }
            Err(e) if dangling_link_error(&e) => res.r#type = Some(FileType::Symlink),
            Err(e) => return Err(map_io(e)),
        }
    } else {
        res.r#type = Some(file_type_of(&lmeta));
        res.size = Some(lmeta.len());
        res.mtime = Some(mtime_ms(&lmeta));
        res.mode = mode_of(&lmeta);
    }
    Ok(res)
}

// ---------------------------------------------------------------- fs.list

async fn list_response(call: &Call<'_>) -> Resp {
    let args: FsListArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let (abs, path_s) = match resolve_path(call, args.session.as_deref(), &args.path) {
        Ok(p) => p,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    crate::reply(run_blocking(move || list_blocking(&abs, &path_s, args)).await)
}

fn list_blocking(abs: &Path, path_s: &str, args: FsListArgs) -> ApiResult<FsListResult> {
    let limit = args.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if limit == 0 || limit > MAX_LIST_LIMIT {
        return Err(bad_req_reason("limit must be between 1 and 1000", "limit"));
    }
    let rd = std::fs::read_dir(abs).map_err(map_io)?;
    let mut all: Vec<FsEntry> = Vec::new();
    for ent in rd {
        let ent = ent.map_err(map_io)?;
        let os_name = ent.file_name();
        let (name, lossy) = match os_name.to_str() {
            Some(s) => (s.to_owned(), None),
            None => (os_name.to_string_lossy().into_owned(), Some(true)),
        };
        let meta = match std::fs::symlink_metadata(ent.path()) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(map_io(e)),
        };
        all.push(FsEntry { name, r#type: file_type_of(&meta), size: meta.len(), mtime: mtime_ms(&meta), lossy });
    }
    all.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    let total = all.len() as u64;
    if let Some(after) = args.after.as_deref() {
        all.retain(|e| e.name.as_bytes() > after.as_bytes());
    }
    let more = all.len() > limit as usize;
    let entries: Vec<FsEntry> = all.into_iter().take(limit as usize).collect();
    let next = if more { entries.last().map(|e| e.name.clone()) } else { None };
    Ok(FsListResult { path: path_s.to_owned(), entries, total, next, untrusted: strings(LIST_UNTRUSTED) })
}

// ---------------------------------------------------------------- fs.hash

async fn hash_response(call: &Call<'_>) -> Resp {
    let args: FsHashArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let (abs, path_s) = match resolve_path(call, args.session.as_deref(), &args.path) {
        Ok(p) => p,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    crate::reply(run_blocking(move || hash_blocking(&abs, &path_s, args)).await)
}

fn check_unchanged(file: &File, abs: &Path, size: u64, mtime: Option<SystemTime>) -> ApiResult<()> {
    let after = file.metadata().map_err(map_io)?;
    let path_after = std::fs::metadata(abs).map_err(|_| changed())?;
    if after.len() != size
        || after.modified().ok() != mtime
        || path_after.len() != size
        || path_after.modified().ok() != mtime
    {
        return Err(changed());
    }
    Ok(())
}

fn hash_blocking(abs: &Path, path_s: &str, args: FsHashArgs) -> ApiResult<FsHashResult> {
    let chunk = args.chunk;
    let raw_offset = args.offset.unwrap_or(0);
    if let Some(c) = chunk {
        if !(MIN_HASH_CHUNK..=MAX_HASH_CHUNK).contains(&c) {
            return Err(bad_req_reason("chunk out of range", "chunk"));
        }
        if !raw_offset.is_multiple_of(c) {
            return Err(bad_req_reason("offset must be a multiple of chunk", "offset"));
        }
    }
    precheck_regular(abs)?;
    let mut file = File::open(abs).map_err(map_io)?;
    let before = file.metadata().map_err(map_io)?;
    reject_non_regular(&before)?;
    let size = before.len();
    let mtime_sys = before.modified().ok();
    let mtime = mtime_ms(&before);
    let offset = raw_offset.min(size);
    let requested_len = args.len.unwrap_or(size - offset);
    let len = requested_len.min(size - offset);
    if len > MAX_HASH_BYTES {
        return Err(too_large("range exceeds 8 GiB"));
    }
    if let Some(c) = chunk
        && len.div_ceil(c) > MAX_HASH_CHUNKS
    {
        return Err(too_large("too many chunks"));
    }

    file.seek(SeekFrom::Start(offset)).map_err(map_io)?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut remaining = len;
    let mut whole = Sha256::new();
    let mut chunk_hasher = chunk.map(|_| Sha256::new());
    let mut chunk_filled = 0u64;
    let mut chunk_hashes: Vec<String> = Vec::new();
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = file.read(&mut buf[..want]).map_err(map_io)?;
        if n == 0 {
            return Err(changed());
        }
        let slice = &buf[..n];
        whole.update(slice);
        if let Some(c) = chunk {
            let mut at = 0usize;
            while at < n {
                let room = usize::try_from((c - chunk_filled).min((n - at) as u64)).unwrap_or(0);
                if let Some(h) = chunk_hasher.as_mut() {
                    h.update(&slice[at..at + room]);
                }
                at += room;
                chunk_filled += room as u64;
                if chunk_filled == c {
                    if let Some(h) = chunk_hasher.as_mut() {
                        let done = std::mem::replace(h, Sha256::new()).finalize();
                        chunk_hashes.push(hex(&done));
                    }
                    chunk_filled = 0;
                }
            }
        }
        remaining -= n as u64;
    }
    if chunk.is_some()
        && chunk_filled > 0
        && let Some(h) = chunk_hasher.take()
    {
        chunk_hashes.push(hex(&h.finalize()));
    }
    check_unchanged(&file, abs, size, mtime_sys)?;
    Ok(FsHashResult {
        path: path_s.to_owned(),
        size,
        mtime,
        offset,
        len,
        sha256: hex(&whole.finalize()),
        chunk,
        chunks: chunk.map(|_| chunk_hashes),
        untrusted: strings(HASH_UNTRUSTED),
    })
}

// ---------------------------------------------------------------- fs.read

struct ReadCtx {
    state_dir: PathBuf,
    host_key: [u8; 32],
    journal: Journal,
    client: AuthorizedClient,
    is_admin: bool,
}

async fn read_response(call: &Call<'_>) -> Resp {
    let args: FsReadArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let (abs, path_s) = match resolve_path(call, args.session.as_deref(), &args.path) {
        Ok(p) => p,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let ctx = ReadCtx {
        state_dir: call.state.state_dir.clone(),
        host_key: call.state.jobs.host_key(),
        journal: call.state.journal.clone(),
        client: call.client.clone(),
        is_admin: call.client.role == Role::Admin,
    };
    crate::reply(run_blocking(move || read_blocking(&abs, &path_s, args, &ctx)).await)
}

fn encoding_err(e: EncodingError) -> ErrorBody {
    let reason = match e {
        EncodingError::Unknown => "unknown",
        EncodingError::EncodingMismatch => "round_trip",
        EncodingError::Unrepresentable => "unrepresentable",
    };
    ErrorBody::new(ErrorCode::EncodingMismatch, "encoding verification failed").with_detail(json!({ "reason": reason }))
}

fn resolve_encoding(bytes: &[u8], requested: Option<TextEncoding>) -> ApiResult<Encoding> {
    match requested {
        Some(wire) => {
            let bom = match wire {
                TextEncoding::Utf8 => bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
                TextEncoding::Utf16Le => bytes.starts_with(&[0xFF, 0xFE]),
                TextEncoding::Utf16Be => bytes.starts_with(&[0xFE, 0xFF]),
                TextEncoding::Gbk | TextEncoding::Gb18030 => false,
            };
            Encoding::from_wire(wire, bom).ok_or_else(|| encoding_err(EncodingError::Unknown))
        }
        None => encoding::detect(bytes).map_err(encoding_err),
    }
}

fn load_secrets(state_dir: &Path) -> ApiResult<Vec<String>> {
    #[cfg(any(unix, windows))]
    {
        use ych_platform::secret_store;
        let _dir = secret_store::private_dir(state_dir)
            .map_err(|_| ErrorBody::new(ErrorCode::Internal, "cannot load private secrets"))?;
        secret_store::registered(state_dir)
            .map_err(|_| ErrorBody::new(ErrorCode::Internal, "cannot load private secrets"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = state_dir;
        Ok(Vec::new())
    }
}

struct OrigLine {
    num: u64,
    start: usize,
}

fn build_orig_lines(lf: &str) -> Vec<OrigLine> {
    if lf.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut num = 1u64;
    let mut start = 0usize;
    for (i, b) in lf.bytes().enumerate() {
        if b == b'\n' {
            out.push(OrigLine { num, start });
            num += 1;
            start = i + 1;
        }
    }
    if start < lf.len() {
        out.push(OrigLine { num, start });
    }
    out
}

fn line_num_at(lines: &[OrigLine], pos: usize) -> u64 {
    if lines.is_empty() {
        return 1;
    }
    let idx = lines.partition_point(|l| l.start <= pos);
    lines[idx.saturating_sub(1)].num
}

struct Pending {
    token: String,
    id: String,
    line: u64,
}

struct MaskedLine {
    num: u64,
    /// Last original line covered by this output line (greater than `num`
    /// for a multi-line masked value).
    end_num: u64,
    text: String,
    terminated: bool,
    placeholders: Vec<Pending>,
}

struct LineBuilder {
    lines: Vec<MaskedLine>,
    buf: String,
    pending: Vec<Pending>,
    out_num: u64,
    end_num: u64,
    line_open: bool,
}

impl LineBuilder {
    fn new() -> Self {
        Self { lines: Vec::new(), buf: String::new(), pending: Vec::new(), out_num: 1, end_num: 1, line_open: false }
    }

    fn start_line(&mut self, orig: &[OrigLine], pos: usize) {
        if !self.line_open {
            self.out_num = line_num_at(orig, pos);
            self.end_num = self.out_num;
            self.line_open = true;
        }
    }

    fn finish(&mut self, terminated: bool) {
        self.lines.push(MaskedLine {
            num: self.out_num,
            end_num: self.end_num,
            text: std::mem::take(&mut self.buf),
            terminated,
            placeholders: std::mem::take(&mut self.pending),
        });
        self.line_open = false;
    }

    fn plain(&mut self, lf: &str, start: usize, end: usize, orig: &[OrigLine]) {
        let mut seg = start;
        while let Some(rel) = lf[seg..end].find('\n') {
            let nl = seg + rel;
            self.start_line(orig, seg);
            self.buf.push_str(&lf[seg..nl]);
            self.finish(true);
            seg = nl + 1;
        }
        if seg < end {
            self.start_line(orig, seg);
            self.buf.push_str(&lf[seg..end]);
        }
    }

    fn placeholder(&mut self, orig: &[OrigLine], start: usize, end: usize, token: &str, id: &str) {
        self.start_line(orig, start);
        let end_num = line_num_at(orig, end.saturating_sub(1).max(start));
        self.end_num = self.end_num.max(end_num);
        self.buf.push_str(token);
        self.pending.push(Pending { token: token.to_owned(), id: id.to_owned(), line: line_num_at(orig, start) });
    }

    fn into_lines(mut self) -> Vec<MaskedLine> {
        if self.line_open {
            self.finish(false);
        }
        self.lines
    }
}

fn mask_lines(lf: &str, redactor: &Redactor, scope: &str, policy: Policy, orig: &[OrigLine]) -> Vec<MaskedLine> {
    let bytes = lf.as_bytes();
    let spans = redactor.mask_spans(bytes, policy, Cut::default());
    let whole: Vec<&[u8]> = spans.iter().map(|s| &bytes[s.start..s.end]).collect();
    let ids = redactor.resolve_ids(scope, &whole);
    let masks: Vec<(usize, usize, String, String)> = spans
        .iter()
        .zip(ids)
        .map(|(s, id)| {
            let token = format!("[REDACTED:{id}]");
            (s.start, s.end, id, token)
        })
        .collect();
    let mut builder = LineBuilder::new();
    let mut pos = 0usize;
    for (s, e, id, token) in masks {
        if s < pos {
            continue;
        }
        if s > pos {
            builder.plain(lf, pos, s, orig);
        }
        builder.placeholder(orig, s, e, &token, &id);
        pos = e;
    }
    if pos < lf.len() {
        builder.plain(lf, pos, lf.len(), orig);
    }
    builder.into_lines()
}

fn shorten_middle(text: &str, budget: usize) -> String {
    if text.len() <= budget {
        return text.to_owned();
    }
    let keep = budget.saturating_sub(3);
    let front_budget = keep / 2;
    let back_budget = keep - front_budget;
    let mut front_end = front_budget.min(text.len());
    while front_end > 0 && !text.is_char_boundary(front_end) {
        front_end -= 1;
    }
    let mut back_start = text.len().saturating_sub(back_budget);
    while back_start < text.len() && !text.is_char_boundary(back_start) {
        back_start += 1;
    }
    let mut out = String::with_capacity(text.len().min(budget) + 3);
    out.push_str(&text[..front_end]);
    out.push('…');
    out.push_str(&text[back_start..]);
    out
}

fn collect_redactions(line: &MaskedLine, final_text: &str, out: &mut Vec<Redaction>) {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for p in &line.placeholders {
        let token = p.token.as_str();
        let remaining = *counts.entry(token).or_insert_with(|| final_text.matches(token).count());
        if remaining > 0 {
            counts.insert(token, remaining - 1);
            out.push(Redaction { id: p.id.clone(), line: p.line });
        }
    }
}

fn select_lines(
    lines: &[MaskedLine],
    from: u64,
    to: Option<u64>,
    max_bytes: u64,
    total_lines: u64,
) -> (String, u64, u64, bool, Vec<Redaction>) {
    let max = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let mut text = String::new();
    let mut redactions = Vec::new();
    let mut first = None;
    let mut last = None;
    let mut last_end = 0u64;
    let mut shortened = false;
    for line in lines {
        if line.num < from || to.is_some_and(|t| line.num > t) {
            continue;
        }
        let term_bytes = usize::from(line.terminated);
        let cost = line.text.len() + term_bytes;
        if text.len() + cost <= max {
            text.push_str(&line.text);
            if line.terminated {
                text.push('\n');
            }
            first.get_or_insert(line.num);
            last = Some(line.num);
            last_end = last_end.max(line.end_num);
            collect_redactions(line, &line.text, &mut redactions);
        } else if text.is_empty() {
            let budget_text = max.saturating_sub(term_bytes);
            let shortened_text = shorten_middle(&line.text, budget_text);
            let mut stored = shortened_text.clone();
            if line.terminated && shortened_text.len() < max {
                stored.push('\n');
            }
            text.push_str(&stored);
            first = Some(line.num);
            last = Some(line.num);
            last_end = line.end_num;
            shortened = true;
            collect_redactions(line, &stored, &mut redactions);
            break;
        } else {
            break;
        }
    }
    let (from_out, to_out) = match (first, last) {
        (Some(f), Some(l)) => (f, l),
        _ => (from, from.saturating_sub(1)),
    };
    // Covered lines of a multi-line masked block travel with the block at its
    // start; only lines past its `end_num` are still unreturned (§15.3).
    let truncated = shortened || (first.is_some() && total_lines > last_end);
    (text, from_out, to_out, truncated, redactions)
}

/// The whole masked file as `fs.read` sees it: decoded (§15.2), converted to
/// LF and masked (§14.6) before any line selection. Shared by `fs.read` and
/// the `file` condition of `wait` (spec §19) so both use one implementation.
pub(crate) struct FullText {
    encoding: TextEncoding,
    bom: bool,
    eol: Eol,
    size: u64,
    sha256: String,
    total_lines: u64,
    lines: Vec<MaskedLine>,
}

impl FullText {
    /// Every masked line with its original line number (the same lines and
    /// numbering `fs.read` returns).
    pub(crate) fn lines(&self) -> impl Iterator<Item = (u64, &str)> {
        self.lines.iter().map(|line| (line.num, line.text.as_str()))
    }
}

/// Read, decode, convert to LF and mask `abs` as `fs.read` does. `redact`
/// selects the `Full` policy (true) or `RegisteredOnly` (false); with `false`
/// the optional `raw_audit` records the raw read in the journal. Errors are
/// the `fs.read` errors (`too_large`, `encoding`, `not_found`, `permission`,
/// and the regular-file precheck).
pub(crate) fn read_full(
    abs: &Path,
    state_dir: &Path,
    host_key: &[u8; 32],
    requested: Option<TextEncoding>,
    redact: bool,
    raw_audit: Option<(&Journal, &AuthorizedClient, &str)>,
) -> ApiResult<FullText> {
    precheck_regular(abs)?;
    let file = open_regular(abs)?;
    let meta = file.metadata().map_err(map_io)?;
    reject_non_regular(&meta)?;
    if meta.len() > MAX_TEXT_FILE {
        return Err(too_large("file exceeds 16 MiB"));
    }
    let scope = crate::fs::canonical(abs).map_err(map_io)?.to_string_lossy().into_owned();
    if let Some((journal, client, path_s)) = raw_audit {
        journal.raw_read(client, "fs.read", path_s)?;
    }
    let mut bytes = Vec::new();
    (&file).take(MAX_TEXT_FILE + 1).read_to_end(&mut bytes).map_err(map_io)?;
    if bytes.len() as u64 > MAX_TEXT_FILE {
        return Err(too_large("file exceeds 16 MiB"));
    }
    let size = bytes.len() as u64;
    let sha256 = hex(&Sha256::digest(&bytes));
    let enc = resolve_encoding(&bytes, requested)?;
    let (encoding, bom) = enc.wire();
    let decoded = encoding::decode_verified(&bytes, enc).map_err(encoding_err)?;
    let eol = encoding::detect_eol(&decoded);
    let lf = encoding::to_lf(&decoded, eol);
    let orig = build_orig_lines(&lf);
    let total_lines = orig.len() as u64;
    let secrets = load_secrets(state_dir)?;
    let redactor = Redactor::new(&secrets, host_key);
    let policy = if redact { Policy::Full } else { Policy::RegisteredOnly };
    let lines = mask_lines(&lf, &redactor, &scope, policy, &orig);
    Ok(FullText { encoding, bom, eol, size, sha256, total_lines, lines })
}

fn read_blocking(abs: &Path, path_s: &str, args: FsReadArgs, ctx: &ReadCtx) -> ApiResult<FsReadResult> {
    let redact = args.redact.unwrap_or(true);
    if !redact && !ctx.is_admin {
        return Err(ErrorBody::new(ErrorCode::Forbidden, "redact:false requires admin role"));
    }
    let max_bytes = args.max_bytes.unwrap_or(DEFAULT_READ_BYTES);
    if max_bytes == 0 || max_bytes > MAX_READ_BYTES {
        return Err(bad_req_reason("max_bytes out of range", "max_bytes"));
    }
    let from = args.from.unwrap_or(1);
    if from == 0 {
        return Err(bad_req_reason("from must be at least 1", "from"));
    }
    if args.to.is_some_and(|to| to < from) {
        return Err(bad_req_reason("to must be >= from", "to"));
    }
    let audit = if redact { None } else { Some((&ctx.journal, &ctx.client, path_s)) };
    let full = read_full(abs, &ctx.state_dir, &ctx.host_key, args.encoding, redact, audit)?;
    let (text, from_out, to_out, truncated, redactions) =
        select_lines(&full.lines, from, args.to, max_bytes, full.total_lines);
    Ok(FsReadResult {
        path: path_s.to_owned(),
        encoding: full.encoding,
        bom: full.bom,
        eol: full.eol,
        size: full.size,
        sha256: full.sha256,
        total_lines: full.total_lines,
        from: from_out,
        to: to_out,
        truncated,
        text,
        redactions,
        untrusted: strings(READ_UNTRUSTED),
    })
}

// ---------------------------------------------------------------- fs.read_bytes

struct BinaryPayload {
    data: Vec<u8>,
    size: u64,
    offset: u64,
    mtime: u64,
}

async fn read_bytes_response(call: &Call<'_>) -> Resp {
    let args: FsReadBytesArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let (abs, _path_s) = match resolve_path(call, args.session.as_deref(), &args.path) {
        Ok(p) => p,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let state_dir = call.state.state_dir.clone();
    let payload = match run_blocking(move || read_bytes_blocking(&abs, &args, &state_dir)).await {
        Ok(p) => p,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let mut resp = Response::new(Full::new(Bytes::from(payload.data)));
    *resp.status_mut() = StatusCode::OK;
    let header_num = |v: u64| HeaderValue::from_str(&v.to_string()).unwrap_or_else(|_| HeaderValue::from_static("0"));
    let h = resp.headers_mut();
    h.insert("content-type", HeaderValue::from_static("application/octet-stream"));
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("ych-size", header_num(payload.size));
    h.insert("ych-offset", header_num(payload.offset));
    h.insert("ych-mtime", header_num(payload.mtime));
    resp
}

fn read_bytes_blocking(abs: &Path, args: &FsReadBytesArgs, state_dir: &Path) -> ApiResult<BinaryPayload> {
    let len = args.len.unwrap_or(DEFAULT_RANGE_BYTES);
    if len > MAX_RANGE_BYTES {
        return Err(bad_req_reason("len exceeds 4 MiB", "len"));
    }
    precheck_regular(abs)?;
    let mut file = File::open(abs).map_err(map_io)?;
    let meta = file.metadata().map_err(map_io)?;
    reject_non_regular(&meta)?;
    let size = meta.len();
    let mtime_sys = meta.modified().ok();
    let mtime = mtime_ms(&meta);
    let raw_offset = args.offset.unwrap_or(0);
    let a = raw_offset.min(size);
    let b = raw_offset.saturating_add(len).min(size).max(a);
    if a == b {
        return Ok(BinaryPayload { data: Vec::new(), size, offset: a, mtime });
    }
    let secrets = load_secrets(state_dir)?;
    let needles = registered_needles(&secrets);
    let max_len = needles.iter().map(Vec::len).max().unwrap_or(0);
    let pad = if needles.is_empty() { 0 } else { (max_len - 1) as u64 };
    let ext_start = a.saturating_sub(pad);
    let ext_end = b.saturating_add(pad).min(size);
    let ext_len =
        usize::try_from(ext_end - ext_start).map_err(|_| ErrorBody::new(ErrorCode::Internal, "range too large"))?;
    let mut buf = vec![0u8; ext_len];
    file.seek(SeekFrom::Start(ext_start)).map_err(map_io)?;
    let mut got = 0usize;
    while got < ext_len {
        let n = file.read(&mut buf[got..]).map_err(map_io)?;
        if n == 0 {
            return Err(changed());
        }
        got += n;
    }
    check_unchanged(&file, abs, size, mtime_sys)?;
    if !needles.is_empty() && intersects_secret(&buf, ext_start, ext_end, size, a, b, &needles) {
        return Err(ErrorBody::new(ErrorCode::Forbidden, "range contains a registered secret")
            .with_detail(json!({ "reason": "registered_secret" })));
    }
    let slice_start = usize::try_from(a - ext_start).unwrap_or(0);
    let slice_end = usize::try_from(b - ext_start).unwrap_or(ext_len);
    Ok(BinaryPayload { data: buf[slice_start..slice_end].to_vec(), size, offset: a, mtime })
}

fn registered_needles(secrets: &[String]) -> Vec<Vec<u8>> {
    let mut set: BTreeSet<Vec<u8>> = BTreeSet::new();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        set.insert(secret.as_bytes().to_vec());
        for escaped in [json_escape(secret, false, false), json_escape(secret, true, false)] {
            if !escaped.is_empty() {
                set.insert(escaped.into_bytes());
            }
        }
        if secret.contains(['<', '>', '&']) {
            let html = json_escape(secret, false, true);
            if !html.is_empty() {
                set.insert(html.into_bytes());
            }
        }
    }
    set.into_iter().collect()
}

fn json_escape(s: &str, escape_non_ascii: bool, escape_html: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => push_unicode_escape(&mut out, c as u16),
            '<' if escape_html => out.push_str("\\u003c"),
            '>' if escape_html => out.push_str("\\u003e"),
            '&' if escape_html => out.push_str("\\u0026"),
            c if escape_non_ascii && !c.is_ascii() => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    push_unicode_escape(&mut out, *unit);
                }
            }
            c => out.push(c),
        }
    }
    out
}

fn push_unicode_escape(out: &mut String, unit: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push_str("\\u");
    out.push(HEX[((unit >> 12) & 0x0f) as usize] as char);
    out.push(HEX[((unit >> 8) & 0x0f) as usize] as char);
    out.push(HEX[((unit >> 4) & 0x0f) as usize] as char);
    out.push(HEX[(unit & 0x0f) as usize] as char);
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn prefix16_bytes(needle: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(needle).ok()?;
    let mut count = 0usize;
    for (idx, ch) in s.char_indices() {
        count += 1;
        if count == MIN_SECRET_PREFIX_CHARS {
            return Some(idx + ch.len_utf8());
        }
    }
    None
}

fn intersects_secret(buf: &[u8], ext_start: u64, ext_end: u64, size: u64, a: u64, b: u64, needles: &[Vec<u8>]) -> bool {
    for needle in needles {
        if needle.is_empty() {
            continue;
        }
        let mut from = 0usize;
        while from + needle.len() <= buf.len() {
            let Some(rel) = find_subslice(&buf[from..], needle) else { break };
            let match_start = ext_start + (from + rel) as u64;
            if match_start >= b {
                break;
            }
            let match_end = match_start + needle.len() as u64;
            if match_end > a {
                return true;
            }
            from += rel + 1;
        }
    }
    if ext_end == size {
        for needle in needles {
            if needle.is_empty() {
                continue;
            }
            let max_k = buf.len().min(needle.len());
            let prefix16 = prefix16_bytes(needle);
            for k in 1..=max_k {
                if k != needle.len() && prefix16.is_none_or(|p| k < p) {
                    continue;
                }
                if size - (k as u64) >= b {
                    continue;
                }
                if buf[buf.len() - k..] == needle[..k] {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix16_requires_unicode_characters() {
        assert_eq!(prefix16_bytes(b"0123456789abcdef"), Some(16));
        assert_eq!(prefix16_bytes(b"0123456789abcde"), None);
        let chinese = "一二三四五六七八九十一二三四五六";
        assert_eq!(chinese.chars().count(), 16);
        assert_eq!(prefix16_bytes(chinese.as_bytes()), Some(chinese.len()));
        assert_eq!(prefix16_bytes("一二三四五六七八九十一二三四五".as_bytes()), None);
    }

    #[test]
    fn shorten_keeps_char_boundaries_and_budget() {
        let s = "ab中文ef";
        for budget in 3..s.len() {
            let out = shorten_middle(s, budget);
            assert!(out.len() <= budget.max(3), "budget {budget}: {out:?}");
            assert!(out.contains('…'));
        }
    }

    #[test]
    fn secret_intersection_handles_edges_and_eof_prefixes() {
        let long = [&b"0123456789abcdef"[..], &b"ghijklmnop"[..]].concat();
        let needles = vec![b"SECRET".to_vec(), long];
        let buf = b"headSECRETtail";
        let total = buf.len() as u64;
        assert!(!intersects_secret(buf, 0, total, total, 0, 4, &needles));
        assert!(intersects_secret(buf, 0, total, total, 4, 5, &needles));
        assert!(!intersects_secret(buf, 0, total, total, 10, 14, &needles));
        assert!(intersects_secret(buf, 0, total, total, 3, 14, &needles));

        let at_eof = b"xxxxxxxx0123456789abcdef";
        let total = at_eof.len() as u64;
        assert!(intersects_secret(at_eof, 0, total, total, total - 16, total, &needles));
        assert!(!intersects_secret(at_eof, 0, total, total, 0, total - 16, &needles));

        let middle = b"0123456789abcdef-yyy";
        let total = middle.len() as u64;
        assert!(!intersects_secret(middle, 0, total, total, 0, total, &needles));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_regular_rejects_fifo_without_holding_a_reader() {
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::sync::atomic::{AtomicU64, Ordering};

        const O_NONBLOCK: i32 = 0x800;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ych-fifo-open-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let fifo = dir.join("fifo");
        let status = std::process::Command::new("mkfifo").arg(&fifo).status().expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed: {status}");

        let (tx, rx) = std::sync::mpsc::channel();
        let thread_fifo = fifo.clone();
        let handle = std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let res = open_regular(&thread_fifo);
            let _ = tx.send((started.elapsed(), res));
        });
        let (elapsed, res) = match rx.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(done) => done,
            Err(_) => {
                // Open the write end once so a blocked reader returns, then
                // fail the test instead of hanging here.
                let _unblock = std::fs::OpenOptions::new().write(true).custom_flags(O_NONBLOCK).open(&fifo);
                let _ = handle.join();
                panic!("open_regular blocked on a FIFO");
            }
        };
        handle.join().expect("open_regular thread panicked");
        assert!(elapsed < std::time::Duration::from_millis(100), "took {elapsed:?}");
        let err = match res {
            Ok(_) => panic!("open_regular must reject a FIFO"),
            Err(e) => e,
        };
        assert_eq!(err.error.code, ErrorCode::BadRequest);
        let reason = err.error.detail.as_ref().and_then(|d| d.get("reason")).and_then(|v| v.as_str());
        assert_eq!(reason, Some("not_file"));

        // No read end may be left open, so a non-blocking writer gets ENXIO.
        let write = std::fs::OpenOptions::new().write(true).custom_flags(O_NONBLOCK).open(&fifo);
        let werr = match write {
            Ok(_) => panic!("FIFO opened for writing: a reader was left open"),
            Err(e) => e,
        };
        assert_eq!(werr.raw_os_error(), Some(6), "expected ENXIO: {werr:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
