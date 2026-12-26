use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use ych_platform::joblog;
use ych_proto::{
    ErrorBody, ErrorCode, JobExit, JobLine, JobLinesArgs, JobLinesResult, JobOut, JobOutputArgs, JobOutputResult,
    JobResult, JobState, JobSummary, JobTimes, LineRange, OutStream, View, ViewMode,
};
use ych_text::lines::{self as text_lines, LineQuery, PatternError};
use ych_text::redact::{Policy, Redactor, derive_host_key, region as region_ctx};
use ych_text::view::{self, Chunk, LogSlice, Region, Stream};

use super::mask::MaskedRegion;
use super::{ApiResult, internal};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Binding {
    pub(super) key: String,
    pub(super) fingerprint: String,
    pub(super) body_sha256: String,
}

/// Context read before and after a job.output page so pattern matches that
/// span page boundaries are masked (spec §13.1, §14.2).
const PAGE_CONTEXT_BYTES: u64 = 64 * 1024;

/// One evaluation of a job's state (W0-04; see [`JobStore::snapshot`]).
pub(super) struct Snapshot {
    pub(super) state: JobState,
    pub(super) exit: Option<ych_platform::ExitInfo>,
    pub(super) input: Option<ych_proto::interact::JobInput>,
    pub(super) prompt: Option<ych_proto::interact::Prompt>,
}

/// Daemon-side record, written once at spawn.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Meta {
    pub(super) id: String,
    pub(super) cmd: String,
    pub(super) cwd: String,
    pub(super) session: String,
    pub(super) client: String,
    pub(super) start_ms: u64,
    pub(super) shim_pid: u32,
    pub(super) shim_start: u64,
    #[serde(default)]
    pub(super) note: Option<String>,
    #[serde(default)]
    pub(super) binding: Option<Binding>,
}

pub(super) struct HostKey(pub(super) [u8; 32]);
impl std::fmt::Debug for HostKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostKey(..)")
    }
}

#[derive(Debug)]
pub struct JobStore {
    pub(super) root: PathBuf,
    pub(super) state_dir: PathBuf,
    pub(super) shim_exe: PathBuf,
    pub(super) shell: String,
    pub(super) host_key: HostKey,
    pub(super) redactor: Mutex<Arc<Redactor>>,
    pub(super) admission: Mutex<()>,
}

impl JobStore {
    pub(crate) async fn blocking<T: Send + 'static>(
        self: &std::sync::Arc<Self>,
        work: impl FnOnce(&Self) -> ApiResult<T> + Send + 'static,
    ) -> ApiResult<T> {
        let jobs = self.clone();
        tokio::task::spawn_blocking(move || work(&jobs)).await.map_err(internal)?
    }

    pub fn new(state_dir: &Path, shim_exe: PathBuf, host_private_key_pem: &[u8]) -> std::io::Result<Self> {
        let root = state_dir.join("jobs");
        let mut dirs = std::fs::DirBuilder::new();
        dirs.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            dirs.mode(0o700);
            for dir in [state_dir, &root, &root.join("exec")] {
                dirs.create(dir)?;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        #[cfg(not(unix))]
        dirs.create(root.join("exec"))?;
        sync_dir(&root)?;
        sync_dir(state_dir)?;
        let shell = ych_platform::os::default_shell();
        let host_key = derive_host_key(host_private_key_pem);
        #[cfg(target_os = "linux")]
        {
            use ych_platform::shim::sudo;
            sudo::install(&state_dir.canonicalize()?, &shim_exe.canonicalize()?)?;
        }
        #[cfg(any(target_os = "linux", windows))]
        ych_platform::secret_store::private_dir(state_dir)?;
        Ok(JobStore {
            root,
            state_dir: state_dir.to_path_buf(),
            shim_exe,
            shell,
            host_key: HostKey(host_key),
            redactor: Mutex::new(Arc::new(Redactor::new(&[], &host_key))),
            admission: Mutex::new(()),
        })
    }

    /// The §14.3 redaction key derived from this host's identity.
    pub(crate) fn host_key(&self) -> [u8; 32] {
        self.host_key.0
    }

    pub(crate) fn redactor(&self) -> Arc<Redactor> {
        self.redactor.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Pick up atomic local provisioning without restarting the daemon.
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn refresh_secrets(&self) -> ApiResult<Option<Arc<Redactor>>> {
        let (snapshot, any) = self.refresh_redactor()?;
        Ok(any.then_some(snapshot))
    }

    /// Reload registered secrets and return the new host-keyed snapshot (also
    /// when none are registered). Reading and replacing happen under one lock,
    /// so a slower concurrent refresh can never put back an older set.
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn refresh_redactor(&self) -> ApiResult<(Arc<Redactor>, bool)> {
        use ych_platform::secret_store;
        let mut current = self.redactor.lock().unwrap_or_else(|e| e.into_inner());
        let _dir = secret_store::private_dir(&self.state_dir).map_err(internal)?;
        let values = secret_store::registered(&self.state_dir).map_err(internal)?;
        let snapshot = Arc::new(Redactor::new(&values, &self.host_key.0));
        *current = snapshot.clone();
        Ok((snapshot, !values.is_empty()))
    }

    pub fn shell(&self) -> &str {
        &self.shell
    }

    fn job_path(&self, id: &str) -> ApiResult<PathBuf> {
        if id.strip_prefix('j').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
            Ok(self.root.join(id))
        } else {
            Err(ErrorBody::new(ErrorCode::NotFound, format!("unknown job {id:?}")))
        }
    }

    pub(super) fn dir(&self, id: &str) -> ApiResult<PathBuf> {
        let dir = self.job_path(id)?;
        if dir.join("meta.json").exists() {
            Ok(dir)
        } else {
            Err(ErrorBody::new(ErrorCode::NotFound, format!("unknown job {id:?}")))
        }
    }

    pub(super) fn check_capacity(&self) -> ApiResult<()> {
        let mut running = 0;
        for entry in std::fs::read_dir(&self.root).map_err(internal)? {
            let entry = entry.map_err(internal)?;
            let name = entry.file_name();
            let Some(id) = name.to_str() else { continue };
            let Ok(dir) = self.dir(id) else { continue };
            if dir.join(ych_platform::EXIT_FILE).is_file() {
                continue;
            }
            let Ok(meta) = Self::meta(&dir) else { continue };
            if !self.state(&dir, &meta).0.is_final() {
                running += 1;
                if running >= super::MAX_JOBS {
                    return Err(ErrorBody::new(ErrorCode::Busy, "too many running jobs"));
                }
            }
        }
        Ok(())
    }

    pub(super) fn next_id(&self) -> std::io::Result<String> {
        let path = self.root.join("next");
        let mut n: u64 = match std::fs::read_to_string(&path) {
            Ok(s) => s.trim().parse().map_err(std::io::Error::other)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 1,
            Err(e) => return Err(e),
        };
        let builder = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        // A torn counter must never cause reuse of an existing job directory.
        loop {
            let id = format!("j{n}");
            n = n.checked_add(1).ok_or_else(|| io::Error::other("job counter exhausted"))?;
            match builder.create(self.root.join(&id)) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                result => result?,
            }
            ych_platform::write_json_atomic(&path, &n)?;
            return Ok(id);
        }
    }

    pub(super) fn meta(dir: &Path) -> ApiResult<Meta> {
        ych_platform::read_json(&dir.join("meta.json")).ok_or_else(|| internal("job meta.json unreadable"))
    }

    /// The job's output rendered and masked as `view {mode, budget}` shows it
    /// (spec §13.4, §14). P3-03 takes the last line of `ViewMode::Tail`
    /// at budget 1024 for the prompt rule of spec §12.10 3(a).
    pub(super) fn render_masked(
        &self,
        scope: &str,
        dir: &Path,
        mode: ViewMode,
        budget: u32,
    ) -> ApiResult<(String, bool, joblog::Stats)> {
        let stats_fallback = joblog::stats(dir);
        let regions = match joblog::read_view_bounded(dir) {
            Ok(regions) => regions,
            Err(_) => return Ok((String::new(), stats_fallback.total > 0, stats_fallback)),
        };
        let (head, tail, stats) = self.redact_regions(scope, regions, Policy::Full);
        let rendered = render_masked_regions(&head, tail.as_ref(), mode, budget);
        Ok((rendered.text, rendered.truncated, stats))
    }

    pub fn result(&self, id: &str, view: Option<&View>) -> ApiResult<JobResult> {
        let dir = self.dir(id)?;
        let meta = Self::meta(&dir)?;
        let eval_deadline = Instant::now() + Duration::from_millis(ych_proto::interact::AWAIT_EVAL_MS);
        let snap = self.snapshot(&dir, &meta, eval_deadline);
        self.result_from(&dir, meta, snap, view)
    }

    /// State, input and prompt of a job, evaluated once (spec §12.10). The
    /// prompt evaluation returns by `eval_deadline` (P3-03, P3-05); it is not
    /// started at all once the deadline has passed (spec §12.10: a step that
    /// cannot finish in time counts as not matching). `input_state` gets the
    /// same deadline (PR #48 ruling 4-4).
    pub(super) fn snapshot(&self, dir: &Path, meta: &Meta, eval_deadline: Instant) -> Snapshot {
        let (state, exit) = self.state(dir, meta);
        // Rev 4 (spec §12, §12.10): input state (P3-01) and prompt detection (P3-03).
        let input = self.input_state(dir, state, eval_deadline);
        let prompt = if Instant::now() < eval_deadline {
            self.awaiting(dir, meta, state, input.as_ref(), eval_deadline)
        } else {
            None
        };
        Snapshot { state, exit, input, prompt }
    }

    /// The JobResult of a snapshot: the reported state is the snapshot's,
    /// never re-derived (the output view may have grown since).
    pub(super) fn result_from(
        &self,
        dir: &Path,
        meta: Meta,
        snap: Snapshot,
        view: Option<&View>,
    ) -> ApiResult<JobResult> {
        let Snapshot { state, exit, input, prompt } = snap;
        let budget = view.and_then(|v| v.budget).unwrap_or(ych_proto::DEFAULT_VIEW_BUDGET);
        let mode = view.and_then(|v| v.mode).unwrap_or_default();
        let (text, truncated, stats) = if mode == ViewMode::None {
            let stats = joblog::stats(dir);
            (String::new(), stats.total > 0, stats)
        } else {
            self.render_masked(&meta.id, dir, mode, budget)?
        };
        let end = exit.as_ref().map(|e| e.end_ms);
        let stopped = exit.as_ref().and_then(|e| e.stopped);
        let output_incomplete = exit.as_ref().is_some_and(|e| e.output_incomplete);
        let dur_ms = end.unwrap_or_else(ych_platform::now_ms).saturating_sub(meta.start_ms);
        let mut untrusted = vec!["out.view".into(), "cwd".into(), "session".into()];
        let state = if prompt.is_some() { JobState::AwaitingInput } else { state };
        if prompt.is_some() {
            untrusted.push(ych_proto::interact::PROMPT_UNTRUSTED.into());
        }
        Ok(JobResult {
            job: meta.id,
            state,
            exit: exit.map(|e| JobExit { code: e.code, signal: e.signal }),
            t: JobTimes { start: meta.start_ms, end, dur_ms },
            cwd: meta.cwd,
            session: meta.session,
            sticky: None,
            stopped,
            out: JobOut {
                stdout_bytes: stats.stdout,
                stderr_bytes: stats.stderr,
                lines: stats.lines,
                cursor: stats.total,
                oldest_cursor: stats.oldest_cursor,
                dropped: (stats.dropped > 0).then_some(stats.dropped),
                truncated,
                view: text,
                incomplete: output_incomplete.then_some(true),
            },
            input,
            prompt,
            untrusted,
        })
    }

    fn audit_raw(&self, caller: &str, job: &str, args: &JobOutputArgs) -> ApiResult<()> {
        let line = serde_json::json!({
            "time": ych_platform::now_ms(),
            "caller": caller,
            "job": job,
            "op": "job.output",
            "redact": false,
            "since": args.since,
            "max_bytes": args.max_bytes,
        });
        let path = self.state_dir.join("audit.log");
        let mut file = OpenOptions::new().create(true).append(true).open(&path).map_err(internal)?;
        writeln!(file, "{line}").map_err(internal)?;
        Ok(())
    }

    /// Select line ranges or regex hits over masked job output (spec §12.8).
    pub fn lines(&self, args: &JobLinesArgs) -> ApiResult<JobLinesResult> {
        let dir = self.dir(&args.job)?;
        let meta = Self::meta(&dir)?;
        let (state, _) = self.state(&dir, &meta);
        let query = LineQuery {
            from: args.from,
            to: args.to,
            grep: args.grep.as_deref(),
            context: args.context.unwrap_or(ych_proto::DEFAULT_LINES_CONTEXT).min(ych_proto::MAX_LINES_CONTEXT),
            max_matches: args.max_matches.unwrap_or(ych_proto::DEFAULT_LINES_MATCHES).min(ych_proto::MAX_LINES_MATCHES),
        };
        let budget = args.budget.unwrap_or(ych_proto::DEFAULT_VIEW_BUDGET).min(ych_proto::MAX_LINES_BUDGET);
        // Validate grep before loading up to 32 MiB of log windows.
        let empty = LogSlice { head: Region { first_line: 1, chunks: &[] }, tail: None };
        if let Err(PatternError::Invalid(msg)) = text_lines::select(&empty, &query, 0) {
            return Err(
                ErrorBody::new(ErrorCode::BadRequest, msg).with_detail(serde_json::json!({ "reason": "pattern" }))
            );
        }
        let regions = match joblog::read_view_bounded(&dir) {
            Ok(regions) => regions,
            Err(_) => {
                return Ok(JobLinesResult {
                    job: meta.id,
                    state,
                    lines: Vec::new(),
                    matches: 0,
                    truncated: false,
                    gaps: Vec::new(),
                    untrusted: ych_proto::LINES_UNTRUSTED.iter().map(|s| (*s).to_owned()).collect(),
                });
            }
        };
        let (head, tail, _) = self.redact_regions(&meta.id, regions, Policy::Full);
        let head_refs = to_view_chunks(&head);
        let tail_refs = tail.as_ref().map(to_view_chunks);
        let no_chunks: Vec<Chunk<'_>> = Vec::new();
        let head_chunks: &[Chunk<'_>] = if head.blanked.is_some() { &no_chunks } else { &head_refs };
        let tail_region = match (&tail, &tail_refs) {
            (Some(tail), Some(refs)) => Some(Region {
                first_line: tail.blanked.map_or(tail.first_line, |last| last.saturating_add(1)),
                chunks: if tail.blanked.is_some() { &no_chunks } else { refs },
            }),
            (None, _) => head.blanked.map(|last| Region { first_line: last.saturating_add(1), chunks: &no_chunks }),
            _ => None,
        };
        let slice = LogSlice { head: Region { first_line: head.first_line, chunks: head_chunks }, tail: tail_region };
        let selected = text_lines::select(&slice, &query, budget).map_err(|PatternError::Invalid(msg)| {
            ErrorBody::new(ErrorCode::BadRequest, msg).with_detail(serde_json::json!({ "reason": "pattern" }))
        })?;
        let lines = selected
            .lines
            .into_iter()
            .map(|l| JobLine {
                n: l.n,
                stream: match l.stream {
                    Stream::Stdout => OutStream::Stdout,
                    Stream::Stderr => OutStream::Stderr,
                },
                text: l.text,
                hit: l.hit.then_some(true),
            })
            .collect();
        let gaps = selected.gaps.into_iter().map(|(first, last)| LineRange { first, last }).collect();
        Ok(JobLinesResult {
            job: meta.id,
            state,
            lines,
            matches: selected.matches,
            truncated: selected.truncated,
            gaps,
            untrusted: ych_proto::LINES_UNTRUSTED.iter().map(|s| (*s).to_owned()).collect(),
        })
    }

    pub fn output(&self, args: &JobOutputArgs, caller: &str, admin: bool) -> ApiResult<JobOutputResult> {
        let dir = self.dir(&args.job)?;
        let meta = Self::meta(&dir)?;
        let (state, _) = self.state(&dir, &meta);
        let raw = args.redact == Some(false);
        if raw && !admin {
            return Err(ErrorBody::new(ErrorCode::Forbidden, "redact:false requires admin role"));
        }
        if raw {
            // Audit before releasing any bytes (spec §14.4, ADR-0006).
            self.audit_raw(caller, &meta.id, args)?;
        }
        let since = args.since.unwrap_or(0);
        // At least one whole UTF-8 sequence, or a page could make no progress (§13.1).
        let max = args.max_bytes.unwrap_or(64 * 1024).clamp(4, 1024 * 1024);
        let policy = if raw { Policy::RegisteredOnly } else { Policy::Full };
        let ctx_limit =
            if policy == Policy::Full { region_ctx::MAX_CONTEXT as u64 } else { max.max(PAGE_CONTEXT_BYTES) };
        let (page, context) = joblog::read_output_with_context(&dir, since, max, ctx_limit).map_err(internal)?;
        let data = match context {
            Some(context) => self.redact_page(&meta.id, &page, context, policy),
            None => String::new(),
        };
        Ok(JobOutputResult {
            job: meta.id,
            state,
            cursor: page.cursor,
            next: page.next,
            oldest_cursor: page.oldest_cursor,
            dropped: page.dropped,
            eof: state.is_final() && page.next >= page.total,
            data,
            untrusted: vec!["data".into()],
        })
    }

    pub fn list(&self) -> ApiResult<Vec<JobSummary>> {
        let mut ids: Vec<u64> = std::fs::read_dir(&self.root)
            .map_err(internal)?
            .filter_map(|e| e.ok()?.file_name().to_str()?.strip_prefix('j')?.parse().ok())
            .collect();
        ids.sort_unstable_by(|a, b| b.cmp(a));
        let mut out = Vec::new();
        for n in ids {
            if out.len() == 50 {
                break;
            }
            let id = format!("j{n}");
            let Ok(dir) = self.dir(&id) else { continue };
            let Ok(meta) = Self::meta(&dir) else { continue };
            let (state, exit) = self.state(&dir, &meta);
            out.push(JobSummary {
                job: id,
                state,
                end: exit.as_ref().map(|e| e.end_ms),
                exit: exit.map(|e| JobExit { code: e.code, signal: e.signal }),
                start: meta.start_ms,
                cmd: meta.cmd,
            });
        }
        Ok(out)
    }
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

pub(super) fn publish(path: &Path, value: &impl Serialize) -> io::Result<()> {
    ych_platform::write_json_atomic(path, value)
}

/// The lock is held only through acceptance, never during job.wait. Its inode
/// stays in place so two processes can never lock different generations.
pub(super) struct Reservation {
    pub(super) index: PathBuf,
    pub(super) binding: Binding,
}

impl Reservation {
    pub(super) fn new(store: &JobStore, fingerprint: &str, key: &str, body: &[u8]) -> Self {
        // ych_auth::fingerprint computes SHA-256 over the supplied bytes (spec 6.2).
        let body_sha256 = ych_auth::fingerprint(&rustls::pki_types::CertificateDer::from(body));
        let binding = Binding { key: key.into(), fingerprint: fingerprint.into(), body_sha256 };
        // Hex preserves case distinctions even on case-insensitive filesystems.
        let scope = fingerprint.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        let index = store.root.join("exec").join(format!("{scope}-{key}.json"));
        Self { index, binding }
    }

    pub(super) fn lock(&self) -> ApiResult<File> {
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.index.with_extension("lock"))
            .map_err(internal)?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(fs::TryLockError::WouldBlock) => {
                Err(ErrorBody::new(ErrorCode::Conflict, "exec acceptance in progress"))
            }
            Err(fs::TryLockError::Error(e)) => Err(internal(e)),
        }
    }

    /// Fast path for accepted jobs. Under the lock, an unpublished indexed
    /// job means the previous owner died during spawn. Keep its original ID
    /// even without pid.json: the shim might still be starting (spec 7).
    pub(super) fn lookup(&self, store: &JobStore, locked: bool) -> ApiResult<Option<String>> {
        let bytes = match fs::read(&self.index) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(internal(e)),
        };
        let id: String = serde_json::from_slice(&bytes).map_err(internal)?;
        let dir = store.job_path(&id)?;
        let meta = dir.join("meta.json");
        if !meta.try_exists().map_err(internal)? {
            let _guard = if locked { None } else { Some(self.lock()?) };
            if !meta.try_exists().map_err(internal)? {
                fs::rename(dir.join("pending.json"), &meta).map_err(internal)?;
                sync_dir(&dir).map_err(internal)?;
            }
        }
        let saved = JobStore::meta(&dir)?;
        if saved.id != id || saved.binding.is_none() {
            return Err(internal("invalid exec index"));
        }
        if saved.binding.as_ref() != Some(&self.binding) {
            return Err(ErrorBody::new(ErrorCode::IdempotencyMismatch, "key already bound to another request"));
        }
        Ok(Some(id))
    }
}

fn to_view_chunks(region: &MaskedRegion) -> Vec<Chunk<'_>> {
    let bytes = region.data.as_bytes();
    region
        .pieces
        .iter()
        .map(|piece| Chunk {
            stream: if piece.stream == joblog::STDERR { Stream::Stderr } else { Stream::Stdout },
            bytes: &bytes[piece.start..piece.end],
        })
        .collect()
}

/// One-based line number immediately after `region`'s lines. A blanked
/// region has no output bytes but still occupies lines up to `blanked`.
fn region_next_line(region: &MaskedRegion) -> u64 {
    if let Some(last) = region.blanked {
        return last.saturating_add(1);
    }
    let data = region.data.as_bytes();
    if data.is_empty() {
        return region.first_line;
    }
    let newlines = data.iter().filter(|&&b| b == b'\n').count() as u64;
    let lines = newlines + u64::from(!data.ends_with(b"\n"));
    region.first_line.saturating_add(lines)
}

/// Render masked view regions in the requested mode. Blanked regions (missing
/// masking context) still report their whole line range as an omission
/// (spec §13.2 Consistency, §13.5).
fn render_masked_regions(
    head: &MaskedRegion,
    tail: Option<&MaskedRegion>,
    mode: ViewMode,
    budget: u32,
) -> view::Rendered {
    let head_refs = to_view_chunks(head);
    let tail_refs = tail.map(to_view_chunks);
    let no_chunks: Vec<Chunk<'_>> = Vec::new();
    let tail_present = tail.is_some();
    let head_next_line = region_next_line(head);
    match mode {
        ViewMode::None => {
            let slice = LogSlice { head: Region { first_line: head.first_line, chunks: &head_refs }, tail: None };
            view::render(&slice, budget, ViewMode::None)
        }
        ViewMode::Head => {
            if let Some(last) = head.blanked {
                // Report the blanked head region (and any gap up to the tail)
                // as an omitted range.
                let omitted_end =
                    tail.map_or(last, |tail| tail.blanked.unwrap_or_else(|| tail.first_line.saturating_sub(1)));
                let slice = LogSlice {
                    head: Region { first_line: head.first_line, chunks: &no_chunks },
                    tail: Some(Region { first_line: omitted_end.saturating_add(1), chunks: &no_chunks }),
                };
                view::render(&slice, budget, ViewMode::Head)
            } else {
                match tail {
                    Some(tail) if tail.blanked.is_some() => {
                        // The head is visible, but the tail's context is
                        // unavailable: mark every line omitted after the head.
                        let last = tail.blanked.unwrap_or(tail.first_line);
                        let slice = LogSlice {
                            head: Region { first_line: head.first_line, chunks: &head_refs },
                            tail: Some(Region { first_line: last.saturating_add(1), chunks: &no_chunks }),
                        };
                        view::render(&slice, budget, ViewMode::Head)
                    }
                    _ => {
                        let slice =
                            LogSlice { head: Region { first_line: head.first_line, chunks: &head_refs }, tail: None };
                        let mut r = view::render(&slice, budget, ViewMode::Head);
                        if tail_present {
                            r.truncated = true;
                        }
                        r
                    }
                }
            }
        }
        ViewMode::Tail => match tail {
            Some(tail) if tail.blanked.is_some() => {
                let last = tail.blanked.unwrap_or(tail.first_line);
                let start = if head.blanked.is_some() { head.first_line } else { head_next_line };
                let slice = LogSlice {
                    head: Region { first_line: start, chunks: &no_chunks },
                    tail: Some(Region { first_line: last.saturating_add(1), chunks: &no_chunks }),
                };
                let mut r = view::render(&slice, budget, ViewMode::Tail);
                r.truncated = true;
                r
            }
            Some(tail) => {
                let refs = tail_refs.as_deref().unwrap_or(&[]);
                if head.blanked.is_some() {
                    // The head is blanked but the tail is intact: report the
                    // blanked range (and any gap) before the tail lines.
                    let slice = LogSlice {
                        head: Region { first_line: head.first_line, chunks: &no_chunks },
                        tail: Some(Region { first_line: tail.first_line, chunks: refs }),
                    };
                    let mut r = view::render(&slice, budget, ViewMode::Tail);
                    r.truncated = true;
                    r
                } else {
                    let slice = LogSlice { head: Region { first_line: tail.first_line, chunks: refs }, tail: None };
                    let mut r = view::render(&slice, budget, ViewMode::Tail);
                    r.truncated = true;
                    r
                }
            }
            None => match head.blanked {
                Some(last) => {
                    let slice = LogSlice {
                        head: Region { first_line: head.first_line, chunks: &no_chunks },
                        tail: Some(Region { first_line: last.saturating_add(1), chunks: &no_chunks }),
                    };
                    let mut r = view::render(&slice, budget, ViewMode::Tail);
                    r.truncated = true;
                    r
                }
                None => {
                    let slice =
                        LogSlice { head: Region { first_line: head.first_line, chunks: &head_refs }, tail: None };
                    view::render(&slice, budget, ViewMode::Tail)
                }
            },
        },
        ViewMode::Auto | ViewMode::All => {
            let head_chunks: &[Chunk<'_>] = if head.blanked.is_some() { &no_chunks } else { &head_refs };
            let tail_region = match (tail, &tail_refs) {
                (Some(tail), Some(refs)) => Some(Region {
                    first_line: tail.blanked.map_or(tail.first_line, |last| last.saturating_add(1)),
                    chunks: if tail.blanked.is_some() { &no_chunks } else { refs },
                }),
                (None, _) => head.blanked.map(|last| Region { first_line: last.saturating_add(1), chunks: &no_chunks }),
                _ => None,
            };
            let slice =
                LogSlice { head: Region { first_line: head.first_line, chunks: head_chunks }, tail: tail_region };
            view::render(&slice, budget, mode)
        }
    }
}

impl JobStore {
    /// Look up an `exec` key in the caller's durable index (spec §7.1, P2-07).
    /// Only the owner (fingerprint) can see a key because the index path is
    /// scoped by identity. Returns the job id while its metadata, or its
    /// pre-publication `pending.json`, still carries the matching binding.
    pub(crate) fn lookup_exec_key(&self, fingerprint: &str, key: &str) -> ApiResult<Option<String>> {
        if key.len() != 26
            || key.as_bytes()[0] > b'7'
            || !key.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
        {
            return Ok(None);
        }
        let scope = fingerprint.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        let path = self.root.join("exec").join(format!("{scope}-{key}.json"));
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(internal(e)),
        };
        let id: String = serde_json::from_slice(&bytes).map_err(internal)?;
        let dir = self.job_path(&id)?;
        let meta_path = if dir.join("meta.json").is_file() { dir.join("meta.json") } else { dir.join("pending.json") };
        let Some(meta) = ych_platform::read_json::<Meta>(&meta_path) else { return Ok(None) };
        if meta.id != id {
            return Err(internal("invalid exec index"));
        }
        let Some(binding) = &meta.binding else { return Ok(None) };
        if binding.key != key || binding.fingerprint != fingerprint {
            return Ok(None);
        }
        Ok(Some(id))
    }
}

#[cfg(test)]
mod tests {
    use super::super::mask::Piece;
    use super::super::test_util::*;
    use super::*;
    use ych_text::redact::PARTIAL_PLACEHOLDER;

    /// Spec §14.4 / §13.2: redact:false pages still mask registered secrets
    /// and stay non-empty when a secret is embedded in a longer pattern value.
    #[test]
    fn registered_only_alignment_keeps_page_nonempty() -> std::io::Result<()> {
        let secret = "REG_SECRET_0123456789abcdef";
        let (store, dir) = test_store("registered-only", &[secret.to_owned()])?;
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, format!("password=pre_{secret}_post\n").as_bytes())?;
        drop(w);
        let args = JobOutputArgs { job: "j1".into(), since: None, max_bytes: None, redact: Some(false) };
        let res = store.output(&args, "admin", true).map_err(|e| io::Error::other(format!("{e:?}")))?;
        assert!(!res.data.is_empty(), "redact:false page must not be blank");
        assert!(res.data.contains("[REDACTED:"), "registered secret must be masked: {:?}", res.data);
        assert!(res.data.contains("password=pre_") && res.data.contains("_post"), "context lost: {:?}", res.data);
        assert!(!res.data.contains(secret), "registered secret leaked: {:?}", res.data);
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Split characters: a 16 MiB view head window ending in the
    /// middle of a Chinese character is not blanked through the real
    /// `job.get`/`job.lines` (`Policy::Full`, `read_view_bounded`) paths.
    #[test]
    fn split_utf8_at_16mib_head_window_end_is_not_empty() -> std::io::Result<()> {
        let (store, dir) = test_store("split-16mib", &[])?;
        let edge = joblog::VIEW_EDGE_BYTES as usize;
        let line = b"pad log line with spaces 01234567890123456789012345678901234567\n";
        let total = edge * 2 + 64;
        let mut w = joblog::Writer::create(&dir)?;
        let block = line.repeat(16 * 1024);
        let mut written = 0usize;
        let before_char = edge - 1;
        while written + block.len() <= before_char {
            w.append(joblog::STDOUT, &block)?;
            written += block.len();
        }
        let mut pad = vec![b' '; before_char - written];
        if let Some(last) = pad.last_mut() {
            *last = b'\n';
        }
        w.append(joblog::STDOUT, &pad)?;
        // Byte `edge - 1` is the first byte of a 3-byte UTF-8 character, so
        // the head region ends inside it.
        w.append(joblog::STDOUT, "中".as_bytes())?;
        w.append(joblog::STDOUT, b"tail_marker\n")?;
        let mut left = total - (edge + 2 + b"tail_marker\n".len());
        while left > 0 {
            let n = left.min(block.len());
            w.append(joblog::STDOUT, &block[..n])?;
            left -= n;
        }
        drop(w);
        let st = joblog::stats(&dir);
        assert_eq!(st.total, total as u64);
        assert_eq!(st.dropped, 0);

        let view = store
            .result("j1", Some(&View { budget: Some(4000), mode: Some(ViewMode::Head) }))
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        assert!(!view.out.view.is_empty(), "16 MiB head window was blanked");
        assert!(view.out.view.contains("pad log line"), "head content missing: {:?}", view.out.view);

        let args = JobLinesArgs {
            job: "j1".into(),
            from: None,
            to: None,
            grep: Some("\u{FFFD}".into()),
            context: Some(0),
            max_matches: Some(10),
            budget: Some(2000),
        };
        let res = store.lines(&args).map_err(|e| io::Error::other(format!("{e:?}")))?;
        assert_eq!(res.matches, 1, "head window split character missing: {res:?}");
        assert_eq!(res.lines.len(), 1, "split character line missing: {res:?}");
        assert_eq!(res.lines[0].text, "\u{FFFD}", "split character line must be U+FFFD");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Consistency / region ends: when one region's context cannot
    /// be read, only that region is blank, the other region is still returned
    /// and the missing lines are reported as a gap.
    #[test]
    fn missing_gap_context_keeps_other_region_and_reports_gap() -> std::io::Result<()> {
        let (store, dir) = test_store("missing-gap-region", &[])?;
        let limits = joblog::RotationLimits { head_bytes: 8, segment_bytes: 16 };
        let mut w = joblog::Writer::create_with_limits(&dir, limits)?;
        w.append(joblog::STDOUT, b"head000\nbody001\ntail002\ntail003\nx")?;
        drop(w);
        let st = joblog::stats(&dir);
        assert_eq!((st.oldest_cursor, st.dropped, st.total), (16, 8, 33));
        let meta = ych_platform::read_json::<serde_json::Value>(&dir.join("log.json"))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "log.json"))?;
        let gap_seq = meta["gap_seq"].as_u64().unwrap_or(0);
        assert!(gap_seq > 0, "rotation must have a gap context file");
        std::fs::remove_file(dir.join(format!("gap-{gap_seq}.log")))?;

        let args = JobLinesArgs {
            job: "j1".into(),
            from: None,
            to: None,
            grep: None,
            context: None,
            max_matches: None,
            budget: None,
        };
        let res = store.lines(&args).map_err(|e| io::Error::other(format!("{e:?}")))?;
        let texts: Vec<&str> = res.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, vec!["head000"], "head region must survive: {:?}", res);
        assert_eq!(
            res.gaps.iter().map(|g| (g.first, g.last)).collect::<Vec<_>>(),
            vec![(2, 5)],
            "blanked tail lines must be reported as a gap: {:?}",
            res
        );

        let tail_only = JobLinesArgs { from: Some(3), to: Some(5), ..args.clone() };
        let res = store.lines(&tail_only).map_err(|e| io::Error::other(format!("{e:?}")))?;
        assert!(res.lines.is_empty(), "blanked tail must not return lines: {:?}", res);
        assert_eq!(
            res.gaps.iter().map(|g| (g.first, g.last)).collect::<Vec<_>>(),
            vec![(3, 5)],
            "requested blanked tail range must be reported as a gap: {:?}",
            res
        );

        let job = store
            .result("j1", Some(&View { budget: Some(8000), mode: Some(ViewMode::Auto) }))
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        assert!(job.out.view.contains("head000"), "head line missing from view: {:?}", job.out.view);
        assert!(
            job.out.view.contains("⟨L2–5; errors=?⟩"),
            "view omitted marker must cover the blanked tail lines: {:?}",
            job.out.view
        );
        let head = store
            .result("j1", Some(&View { budget: Some(8000), mode: Some(ViewMode::Head) }))
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert!(head.out.view.contains("head000"), "head view lost visible head line: {:?}", head.out.view);
        assert!(
            head.out.view.contains("⟨L2–5; errors=?⟩"),
            "head view must mark the blanked tail lines: {:?}",
            head.out.view
        );
        assert!(head.out.truncated);
        let tail = store
            .result("j1", Some(&View { budget: Some(8000), mode: Some(ViewMode::Tail) }))
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert!(
            tail.out.view.contains("⟨L2–5; errors=?⟩"),
            "tail view marker must include the rotation gap line: {:?}",
            tail.out.view
        );
        assert!(!tail.out.view.contains("⟨L3–5; errors=?⟩"), "tail view missed line 2: {:?}", tail.out.view);
        assert!(tail.out.truncated);
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Consistency / §13.5: when only the head region lacks
    /// masking context, the tail survives and every mode reports the blanked
    /// head range (plus the rotation gap) as omitted.
    #[test]
    fn missing_head_context_keeps_tail_region_and_reports_gap() -> std::io::Result<()> {
        let (store, dir) = test_store("missing-head-region", &[])?;
        let limits = joblog::RotationLimits { head_bytes: 8, segment_bytes: 16 };
        let mut w = joblog::Writer::create_with_limits(&dir, limits)?;
        w.append(joblog::STDOUT, b"head000\nbody001\ntail-002!\ntail-003!\nx!")?;
        drop(w);
        // Make the pinned head's suffix context unreadable: head_len says 12
        // bytes while head.log holds only 8, so head context computation fails
        // while its 8 bytes (line 1) are still read as a region.
        let path = dir.join("log.json");
        let mut meta = ych_platform::read_json::<serde_json::Value>(&path)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "log.json"))?;
        meta["head_len"] = serde_json::json!(12);
        ych_platform::write_json_atomic(&path, &meta)?;

        let args = JobLinesArgs {
            job: "j1".into(),
            from: None,
            to: None,
            grep: None,
            context: None,
            max_matches: None,
            budget: None,
        };
        let res = store.lines(&args).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        let texts: Vec<&str> = res.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, vec!["tail-002!", "tail-003!", "x!"], "tail region must survive: {:?}", res);
        assert_eq!(
            res.gaps.iter().map(|g| (g.first, g.last)).collect::<Vec<_>>(),
            vec![(1, 2)],
            "blanked head lines and gap must be reported: {:?}",
            res
        );
        let head_only = JobLinesArgs { from: Some(1), to: Some(1), ..args.clone() };
        let res = store.lines(&head_only).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert!(res.lines.is_empty(), "blanked head must not return lines: {:?}", res);
        assert_eq!(
            res.gaps.iter().map(|g| (g.first, g.last)).collect::<Vec<_>>(),
            vec![(1, 1)],
            "requested blanked head range must be reported as a gap: {:?}",
            res
        );

        let auto = store
            .result("j1", Some(&View { budget: Some(8000), mode: Some(ViewMode::Auto) }))
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert!(auto.out.view.contains("⟨L1–2; errors=?⟩"), "auto marker: {:?}", auto.out.view);
        assert!(auto.out.view.contains("tail-002!"), "tail line missing from view: {:?}", auto.out.view);
        let head = store
            .result("j1", Some(&View { budget: Some(8000), mode: Some(ViewMode::Head) }))
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert!(head.out.view.contains("⟨L1–2; errors=?⟩"), "head marker: {:?}", head.out.view);
        let tail = store
            .result("j1", Some(&View { budget: Some(8000), mode: Some(ViewMode::Tail) }))
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert!(tail.out.view.contains("⟨L1–2; errors=?⟩"), "tail marker: {:?}", tail.out.view);
        assert!(tail.out.view.contains("tail-002!"), "tail lines lost in tail view: {:?}", tail.out.view);
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Consistency / §13.5: the symmetric case where only the head
    /// region lacks masking context reports its blanked range in every mode.
    #[test]
    fn blanked_head_reports_omissions_in_view_modes() {
        let head = MaskedRegion::empty(1, Some(1));
        let tail_text = "tail002\ntail003\nx";
        let tail = MaskedRegion {
            first_line: 3,
            blanked: None,
            data: tail_text.to_owned(),
            pieces: vec![Piece { stream: STDOUT_STREAM, start: 0, end: tail_text.len() }],
        };
        let auto = render_masked_regions(&head, Some(&tail), ViewMode::Auto, 8000);
        assert!(auto.text.contains("⟨L1–2; errors=?⟩"), "auto marker: {:?}", auto.text);
        assert!(auto.text.contains("tail002") && auto.text.contains("tail003"), "auto tail lost: {:?}", auto.text);
        assert!(auto.text.contains('x'), "auto tail last line lost: {:?}", auto.text);

        let head_view = render_masked_regions(&head, Some(&tail), ViewMode::Head, 8000);
        assert!(head_view.text.contains("⟨L1–2; errors=?⟩"), "head marker: {:?}", head_view.text);
        assert!(head_view.truncated);

        let tail_view = render_masked_regions(&head, Some(&tail), ViewMode::Tail, 8000);
        assert!(tail_view.text.contains("⟨L1–2; errors=?⟩"), "tail marker: {:?}", tail_view.text);
        assert!(
            tail_view.text.contains("tail002") && tail_view.text.contains("tail003"),
            "tail lines lost: {:?}",
            tail_view.text
        );
        assert!(tail_view.truncated);
    }

    /// Spec §13.2 region ends + split context: a quoted assignment whose
    /// closing quote lies beyond the 64 KiB suffix context must not leak its
    /// visible fragment through job.output, job.lines, or views.
    #[test]
    fn truncated_quoted_value_does_not_leak_via_all_paths() -> std::io::Result<()> {
        let (store, dir) = test_store("edge-quoted-value", &[])?;
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, b"password=\"DEMO")?;
        w.append(joblog::STDOUT, &vec![b'x'; 66_000])?;
        w.append(joblog::STDOUT, b"\"\nend\n")?;
        drop(w);

        let page = output_page(&store, 10, 4)?;
        assert_eq!(page.cursor, 10);
        assert_eq!(page.next, 14);
        assert!(!page.data.contains("DEMO"), "page leaked truncated quoted value: {:?}", page.data);
        assert!(is_partial_placeholder(&page.data), "pure value page must be a partial placeholder: {:?}", page.data);

        let wide = output_page(&store, 0, 1024)?;
        assert_eq!(wide.cursor, 0);
        assert_eq!(wide.next, 1024);
        assert!(!wide.data.contains("DEMO"), "wide page leaked quoted value: {:?}", wide.data);
        assert!(!wide.data.contains("xxxx"), "wide page leaked value bytes: {:?}", wide.data);
        let prefix = "password=\"";
        assert!(
            wide.data.strip_prefix(prefix).is_some_and(is_single_placeholder),
            "wide page must keep the prefix and emit one complete placeholder: {:?}",
            wide.data
        );

        let lines = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("DEMO".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(lines.matches, 0, "job.lines probed truncated quoted value: {lines:?}");
        assert!(lines.lines.is_empty());

        for mode in [ViewMode::Auto, ViewMode::Tail, ViewMode::Head, ViewMode::All] {
            let view = store
                .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(!view.out.view.contains("DEMO"), "view({mode:?}) leaked quoted value: {:?}", view.out.view);
            assert!(!view.out.view.contains("xxxx"), "view({mode:?}) leaked value bytes: {:?}", view.out.view);
            assert!(view.out.view.contains("[REDACTED:"), "view({mode:?}) must mask value: {:?}", view.out.view);
            assert!(view.out.view.contains("end"), "view({mode:?}) lost following line: {:?}", view.out.view);
        }
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Same quoted-value truncation when the 16 MiB head window ends inside
    /// the value and its closing quote is beyond the 64 KiB suffix context.
    #[test]
    fn quoted_value_beyond_head_window_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("edge-head-window", &[])?;
        let edge = joblog::VIEW_EDGE_BYTES as usize;
        let token = b"password=\"DEMO";
        let mut w = joblog::Writer::create(&dir)?;
        append_pad(&mut w, edge - token.len())?;
        w.append(joblog::STDOUT, token)?;
        w.append(joblog::STDOUT, &vec![b'x'; 66_000])?;
        let tail = b"\"\nafter_secret\n";
        w.append(joblog::STDOUT, tail)?;
        let written = edge + 66_000 + tail.len();
        let target = edge * 2 + 64 * 1024;
        append_pad(&mut w, target - written)?;
        drop(w);
        let st = joblog::stats(&dir);
        assert_eq!(st.dropped, 0);
        assert!(st.total > 2 * edge as u64);

        for mode in [ViewMode::Head, ViewMode::Auto] {
            let view = store
                .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(!view.out.view.contains("DEMO"), "view({mode:?}) leaked head window value: {:?}", view.out.view);
            assert!(
                view.out.view.contains(PARTIAL_PLACEHOLDER),
                "view({mode:?}) should emit a partial placeholder for the cut head line: {:?}",
                view.out.view
            );
        }
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("DEMO".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed head window value: {probe:?}");
        let masked = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("password=\"".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(masked.matches, 1, "masked head line should remain visible: {masked:?}");
        assert!(masked.lines[0].text.contains("[REDACTED:"), "head line not masked: {masked:?}");
        assert!(!masked.lines[0].text.contains("DEMO"));
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts + §14.2 JSON secret fields: a multiline JSON
    /// sensitive value whose field name lies beyond the 64 KiB prefix context
    /// must stay masked in job.output, job.lines and views.
    #[test]
    fn multiline_json_secret_beyond_prefix_does_not_leak() -> std::io::Result<()> {
        let (store, dir) = test_store("edge-json-prefix", &[])?;
        let prefix = format!("{{\"token\":[\n{}", "\"0\",\n".repeat(22_000));
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, prefix.as_bytes())?;
        w.append(joblog::STDOUT, b"\"DEMO_SECRET\"]}\nend\n")?;
        drop(w);

        let demo_start = prefix.len() as u64 + 1;
        let page = output_page(&store, demo_start, 4)?;
        assert_eq!(page.cursor, demo_start);
        assert_eq!(page.next, demo_start + 4);
        assert!(!page.data.contains("DEMO"), "job.output leaked JSON secret: {:?}", page.data);
        assert!(
            is_partial_placeholder(&page.data),
            "pure JSON value page must be one complete placeholder: {:?}",
            page.data
        );

        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("DEMO".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed JSON secret: {probe:?}");
        let after = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^end$".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(after.matches, 1, "lines after the masked field must remain visible: {after:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// A multiline JSON secret whose closing brace is on the following line
    /// is masked too when the field name is beyond the cut prefix.
    #[test]
    fn multiline_json_secret_closer_on_next_line_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("edge-json-next-line", &[])?;
        let prefix = format!("{{\"token\":[\n{}", "0,\n".repeat(22_000));
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, prefix.as_bytes())?;
        w.append(joblog::STDOUT, b"\"DEMO_SECRET\"\n]}\nend\n")?;
        drop(w);
        let demo_start = prefix.len() as u64 + 1;
        let page = output_page(&store, demo_start, 4)?;
        assert_eq!(page.cursor, demo_start);
        assert_eq!(page.next, demo_start + 4);
        assert!(!page.data.contains("DEMO"), "job.output leaked JSON secret: {:?}", page.data);
        assert!(
            is_partial_placeholder(&page.data),
            "pure JSON value page must be one complete placeholder: {:?}",
            page.data
        );
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("DEMO".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed JSON secret: {probe:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Same multiline JSON field when the 16 MiB tail view window starts at
    /// the sensitive value and its field name is beyond the cut prefix.
    #[test]
    fn multiline_json_secret_beyond_tail_window_prefix_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("edge-json-tail", &[])?;
        let edge = joblog::VIEW_EDGE_BYTES as usize;
        let array_prefix = format!("{{\"token\":[\n{}", "\"0\",\n".repeat(22_000));
        let secret_line = "\"DEMO_SECRET\"]}\n";
        let tail_start = edge + 64 * 1024;
        let total = tail_start + edge;
        let before = tail_start - array_prefix.len();
        let mut w = joblog::Writer::create(&dir)?;
        append_pad(&mut w, before)?;
        w.append(joblog::STDOUT, array_prefix.as_bytes())?;
        w.append(joblog::STDOUT, secret_line.as_bytes())?;
        append_pad(&mut w, edge - secret_line.len())?;
        drop(w);
        let st = joblog::stats(&dir);
        assert_eq!(st.total, total as u64);
        assert_eq!(st.dropped, 0);

        let page = output_page(&store, tail_start as u64 + 1, 4)?;
        assert_eq!(page.cursor, tail_start as u64 + 1);
        assert_eq!(page.next, tail_start as u64 + 5);
        assert!(!page.data.contains("DEMO"), "job.output leaked tail-window JSON secret: {:?}", page.data);
        assert!(
            is_partial_placeholder(&page.data),
            "pure tail-window JSON page must be one complete placeholder: {:?}",
            page.data
        );

        for mode in [ViewMode::Tail, ViewMode::Auto, ViewMode::All] {
            let view = store
                .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(!view.out.view.contains("DEMO"), "view({mode:?}) leaked JSON secret: {:?}", view.out.view);
            assert!(view.out.view.contains("[REDACTED:"), "view({mode:?}) must mask JSON secret: {:?}", view.out.view);
        }
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("DEMO".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed tail-window JSON secret: {probe:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §14.2–§14.3: conservative edge masking is merged over the normal
    /// pattern result and must never break a complete match or change its
    /// placeholder id.
    #[test]
    fn conservative_masking_preserves_complete_pattern_matches() -> std::io::Result<()> {
        let cases = [("double", "password=\"DEMO token='x\"\nend\n"), ("single", "password='DEMO secret=\"x'\nend\n")];
        for (label, input) in cases {
            let (store, dir) = test_store(&format!("round5-complete-{label}"), &[])?;
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, input.as_bytes())?;
            drop(w);
            let redactor = Redactor::new(&[], &[9u8; 32]);
            let expected = redactor.scrub_text("j1", input, Policy::Full);
            assert!(!expected.contains("DEMO"), "{label}: fixture must be masked: {expected:?}");
            let expected_ids = placeholders_in(&expected);
            assert_eq!(expected_ids.len(), 1, "{label}: fixture match: {expected:?}");

            let full = output_page(&store, 0, 1024)?;
            assert_eq!(full.cursor, 0);
            assert_eq!(full.next, input.len() as u64);
            assert_eq!(full.data, expected, "{label}: complete pattern match must be preserved");

            let demo = find_bytes(input.as_bytes(), b"DEMO");
            let paged = output_page(&store, demo, 4)?;
            assert_eq!(paged.cursor, demo);
            assert_eq!(paged.next, demo + 4);
            assert!(
                is_single_placeholder(&paged.data),
                "{label}: value page must be one placeholder, got {:?}",
                paged.data
            );

            for mode in [ViewMode::Head, ViewMode::Tail, ViewMode::Auto, ViewMode::All] {
                let view = store
                    .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                    .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
                assert!(!view.out.view.contains("DEMO"), "{label} view({mode:?}) leaked: {:?}", view.out.view);
                assert!(
                    view.out.view.contains(&expected_ids[0]),
                    "{label} view({mode:?}) changed placeholder id: {:?}",
                    view.out.view
                );
                assert!(
                    view.out.view.contains("end"),
                    "{label} view({mode:?}) lost following line: {:?}",
                    view.out.view
                );
            }
            let probe = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("DEMO".into()),
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(probe.matches, 0, "{label}: job.lines probed secret: {probe:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §13.2 region starts / §13.3 normalization: bare CR starts a fresh
    /// segment, and a hyphen before Authorization is still a word boundary.
    #[test]
    fn bare_cr_and_hyphenated_bearer_unclosed_values_do_not_leak() -> std::io::Result<()> {
        let cases: [(&str, &str, char); 6] = [
            ("cr-assign", "progress\rpassword=\"DEMO", '"'),
            ("cr-bearer", "progress\rAuthorization: Bearer \"DEMO", '"'),
            ("x-bearer", "X-Authorization: Bearer \"DEMO", '"'),
            ("single-bearer", "Authorization: Bearer 'DEMO", '\''),
            ("yaml-single", "  - token: 'DEMO", '\''),
            ("single-assign", "password='DEMO", '\''),
        ];
        for (label, prefix, quote) in cases {
            let (store, dir) = test_store(&format!("round5-{label}"), &[])?;
            let mut log = prefix.as_bytes().to_vec();
            let demo = find_bytes(&log, b"DEMO");
            log.extend(std::iter::repeat_n(b'x', 66_000));
            log.push(quote as u8);
            log.extend_from_slice(b"\nend\n");
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, &log)?;
            drop(w);

            let page = output_page(&store, demo, 4)?;
            assert_eq!(page.cursor, demo);
            assert_eq!(page.next, demo + 4);
            assert!(!page.data.contains("DEMO"), "{label}: page leaked value: {:?}", page.data);
            assert!(
                is_partial_placeholder(&page.data),
                "{label}: value page must be one placeholder, got {:?}",
                page.data
            );

            let wide = output_page(&store, 0, 1024)?;
            assert!(!wide.data.contains("DEMO"), "{label}: wide page leaked value: {:?}", wide.data);
            assert!(!wide.data.contains("xxxx"), "{label}: wide page leaked value bytes: {:?}", wide.data);
            assert!(wide.data.contains("[REDACTED:"), "{label}: wide page not masked: {:?}", wide.data);

            for mode in [ViewMode::Head, ViewMode::Tail, ViewMode::Auto, ViewMode::All] {
                let view = store
                    .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                    .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
                assert!(!view.out.view.contains("DEMO"), "{label} view({mode:?}) leaked: {:?}", view.out.view);
                assert!(
                    !view.out.view.contains("xxxxxxxx"),
                    "{label} view({mode:?}) leaked value: {:?}",
                    view.out.view
                );
                assert!(
                    view.out.view.contains("[REDACTED:"),
                    "{label} view({mode:?}) must mask the value: {:?}",
                    view.out.view
                );
                assert!(
                    view.out.view.contains("end"),
                    "{label} view({mode:?}) lost following line: {:?}",
                    view.out.view
                );
            }
            let probe = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("DEMO".into()),
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(probe.matches, 0, "{label}: job.lines probed value: {probe:?}");
            let after = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("^end$".into()),
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(after.matches, 1, "{label}: following line lost: {after:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 JSON fields: valid JSON booleans and
    /// whitespace-only lines after the 64 KiB prefix still keep the truncated
    /// sensitive composite masked.
    #[test]
    fn json_continuation_accepts_booleans_and_blank_lines() -> std::io::Result<()> {
        let (store, dir) = test_store("round5-json-bool", &[])?;
        let prefix = format!("{{\"token\":[\n{}", "\"0\",\n".repeat(14_000));
        let mut log = prefix.into_bytes();
        log.extend_from_slice(b"\"DEMO_SECRET\",\ntrue\n]}\nend\n");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);
        let demo = find_bytes(&log, b"DEMO");
        let page = output_page(&store, demo, 4)?;
        assert_eq!(page.cursor, demo);
        assert_eq!(page.next, demo + 4);
        assert!(!page.data.contains("DEMO"), "boolean JSON page leaked: {:?}", page.data);
        assert!(is_partial_placeholder(&page.data), "boolean JSON page must be one placeholder: {:?}", page.data);
        let lines = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("DEMO".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(lines.matches, 0, "job.lines probed boolean JSON secret: {lines:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);

        let (store, dir) = test_store("round5-json-blank", &[])?;
        let prefix = format!("{{\"token\":[\n{}", "\"0\",\n".repeat(14_000));
        let mut log = prefix.into_bytes();
        log.extend_from_slice(b"\"DEMO_SECRET\"\n  \n]}\nend\n");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);
        let demo = find_bytes(&log, b"DEMO");
        let page = output_page(&store, demo, 4)?;
        assert_eq!(page.cursor, demo);
        assert_eq!(page.next, demo + 4);
        assert!(!page.data.contains("DEMO"), "blank-line JSON page leaked: {:?}", page.data);
        assert!(is_partial_placeholder(&page.data), "blank-line JSON page must be one placeholder: {:?}", page.data);
        let after = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^end$".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(after.matches, 1, "following line lost after blank-line JSON: {after:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 JSON fields: nested arrays whose
    /// openers both lie beyond the prefix stay masked through the outermost
    /// unmatched closer, including the next element line.
    #[test]
    fn json_continuation_nested_arrays_mask_through_outer_closer() -> std::io::Result<()> {
        let (store, dir) = test_store("round5-json-nested", &[])?;
        let prefix = format!("{{\"token\":[\n{}[\n{}", "\"0\",\n".repeat(14_000), "0,\n".repeat(22_000));
        let mut log = prefix.into_bytes();
        log.extend_from_slice(b"\"DEMO\"],\n\"DEMO2\"\n]}\nend\n");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);

        let demo = find_bytes(&log, b"DEMO");
        let page = output_page(&store, demo, 4)?;
        assert_eq!(page.cursor, demo);
        assert_eq!(page.next, demo + 4);
        assert!(!page.data.contains("DEMO"), "nested JSON first line leaked: {:?}", page.data);
        assert!(is_partial_placeholder(&page.data), "nested JSON first line must be masked: {:?}", page.data);

        let tail_len = log.len() as u64 - demo;
        let tail_page = output_page(&store, demo, tail_len)?;
        assert_eq!(tail_page.cursor, demo);
        assert_eq!(tail_page.next, log.len() as u64);
        assert!(!tail_page.data.contains("DEMO"), "nested JSON tail page leaked: {:?}", tail_page.data);
        assert!(tail_page.data.contains("[REDACTED:"), "nested JSON tail page must be masked: {:?}", tail_page.data);
        assert!(tail_page.data.contains("end"), "nested JSON tail page lost following line: {:?}", tail_page.data);

        let demo2 = log.windows(5).rposition(|window| window == b"DEMO2").expect("DEMO2 fixture") as u64;
        let page2 = output_page(&store, demo2, 5)?;
        assert_eq!(page2.cursor, demo2);
        assert_eq!(page2.next, demo2 + 5);
        assert!(!page2.data.contains("DEMO"), "nested JSON second element leaked: {:?}", page2.data);
        assert!(is_partial_placeholder(&page2.data), "nested JSON second element must be masked: {:?}", page2.data);

        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("DEMO".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed nested JSON secrets: {probe:?}");
        let after = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^end$".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(after.matches, 1, "following line lost after nested JSON: {after:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 JSON fields: when both the key and
    /// the closing bracket lie beyond the 64 KiB context window, the visible
    /// value bytes are still masked.
    #[test]
    fn json_continuation_both_ends_beyond_window_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round5-json-two-edges", &[])?;
        let prefix = format!("{{\"token\":[\n{}\"DEMO_SECRET\",\n{}", "\"0\",\n".repeat(14_000), "0,\n".repeat(22_000));
        let mut log = prefix.into_bytes();
        log.extend_from_slice(b"0]}\nend\n");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);
        let demo = find_bytes(&log, b"DEMO");
        let page = output_page(&store, demo, 4)?;
        assert_eq!(page.cursor, demo);
        assert_eq!(page.next, demo + 4);
        assert!(!page.data.contains("DEMO"), "both-ends JSON page leaked: {:?}", page.data);
        assert!(is_partial_placeholder(&page.data), "both-ends JSON page must be masked: {:?}", page.data);

        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("DEMO".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed both-ends JSON secret: {probe:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Strict JSON validation must not treat ordinary log lines containing a
    /// stray bracket as a truncated JSON composite.
    #[test]
    fn ordinary_date_log_with_bracket_is_not_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round5-json-false-positive", &[])?;
        let pad = "normal log.\n".repeat(6000);
        let tail = "2026-12-16 message [ok]}\nend\n";
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, pad.as_bytes())?;
        w.append(joblog::STDOUT, tail.as_bytes())?;
        drop(w);
        let pad_len = pad.len() as u64;
        let page = output_page(&store, pad_len, 1024)?;
        assert_eq!(page.cursor, pad_len);
        assert_eq!(page.data, tail, "ordinary log line was masked: {:?}", page.data);
        let lines = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("2026-12-16".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(lines.matches, 1, "ordinary date line must stay searchable: {lines:?}");
        assert_eq!(lines.lines[0].text, "2026-12-16 message [ok]}", "ordinary date line was altered");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 / §14.3: many complete quoted lines are masked linearly and
    /// equal values share ids.
    #[test]
    fn many_quoted_lines_scale_linearly() -> std::io::Result<()> {
        let (store, dir) = test_store("round5-many-unclosed", &[])?;
        let count = 16_000usize;
        let log: String = (0..count).map(|i| if i % 2 == 0 { "token='x'\n" } else { "token='y'\n" }).collect();
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, log.as_bytes())?;
        drop(w);
        let started = std::time::Instant::now();
        let page = output_page(&store, 0, log.len() as u64)?;
        let elapsed = started.elapsed();
        assert_eq!(page.cursor, 0);
        assert_eq!(page.next, log.len() as u64);
        let redactor = Redactor::new(&[], &[9u8; 32]);
        assert_eq!(page.data, redactor.scrub_text("j1", &log, Policy::Full));
        let lines: Vec<&str> = page.data.lines().collect();
        assert_eq!(lines.len(), count, "every line must be returned");
        let ids0 = placeholders_in(lines[0]);
        let ids1 = placeholders_in(lines[1]);
        assert_eq!(ids0.len(), 1, "line not masked once: {:?}", lines[0]);
        assert_eq!(ids1.len(), 1, "line not masked once: {:?}", lines[1]);
        assert_ne!(ids0[0], ids1[0], "different values must not share an id: {ids0:?} {ids1:?}");
        let expected0 = format!("token='{}'", ids0[0]);
        let expected1 = format!("token='{}'", ids1[0]);
        for (i, line) in lines.iter().enumerate() {
            let expected = if i % 2 == 0 { &expected0 } else { &expected1 };
            assert_eq!(line, expected, "unexpected masked line at {i}: {line:?}");
        }
        assert!(elapsed < std::time::Duration::from_secs(5), "many quoted lines took {elapsed:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 JSON field state: P cuts the field name `"token"` (it
    /// starts 3 bytes before P) and the next line begins with a colon. The
    /// scan resumed from the state at P's start finds the whole value inside
    /// P‖R‖F, touching no cut edge, so a short page shows the same
    /// `[REDACTED:id]` as a full read.
    #[test]
    fn json_continuation_leading_colon_after_cut_prefix_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round6-json-colon", &[])?;
        let spaces = " ".repeat(65_517);
        let log = format!("{{\"token\":{{\"a\"\n:{spaces}0,\n\"x\":\"MARK\"}}}}\nend\n");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, log.as_bytes())?;
        drop(w);
        let marked = find_bytes(log.as_bytes(), b"MARK");
        assert_eq!(marked, 65_540);
        let page = output_page(&store, marked, 4)?;
        assert_eq!(page.cursor, marked);
        assert_eq!(page.next, marked + 4);
        assert!(!page.data.contains("MARK"), "leading-colon JSON page leaked: {:?}", page.data);
        assert!(
            is_single_placeholder(&page.data),
            "leading-colon JSON value page must be one placeholder with an ID: {:?}",
            page.data
        );
        let full = output_page(&store, 0, log.len() as u64)?;
        assert_eq!(full.cursor, 0);
        assert_eq!(full.next, log.len() as u64);
        assert!(!full.data.contains("MARK"), "full page leaked JSON value: {:?}", full.data);
        assert_eq!(
            placeholders_in(&full.data),
            vec![page.data.clone()],
            "full read must mask the same value with the same ID: {:?}",
            full.data
        );
        assert!(full.data.contains("end"), "following line lost in full page: {:?}", full.data);
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed leading-colon JSON value: {probe:?}");
        let after = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^end$".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(after.matches, 1, "following line must remain searchable: {after:?}");

        let (store, dir) = test_store("round6-json-colon-array", &[])?;
        let prefix = format!("{{\"token\":{{\"abc\"\n:[\n{}", "0,\n".repeat(21_843));
        let log = format!("{prefix}\"MARK\"]}}}}\nend\n");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, log.as_bytes())?;
        drop(w);
        let marked = find_bytes(log.as_bytes(), b"MARK");
        let page = output_page(&store, marked, 4)?;
        assert_eq!(page.cursor, marked);
        assert_eq!(page.next, marked + 4);
        assert!(!page.data.contains("MARK"), "leading-colon JSON array page leaked: {:?}", page.data);
        assert!(is_partial_placeholder(&page.data), "leading-colon JSON array page must be masked: {:?}", page.data);
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed leading-colon JSON array: {probe:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 JSON fields: when an inner array
    /// closes inside the page but the sensitive outer array continues beyond
    /// the suffix context, valid tokens after that closer prove the outer
    /// container is still open, so the whole page is masked.
    #[test]
    fn json_continuation_inner_closer_with_outer_continuation_masks_page() -> std::io::Result<()> {
        let (store, dir) = test_store("round6-json-inner-closer", &[])?;
        let p0 = "0,\n".repeat(22_000);
        let log = format!("{{\"token\":[\n{p0}[\n{p0}\"DEMO\"],\n\"DEMO2\",\n{p0}0]}}\nend\n");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, log.as_bytes())?;
        drop(w);
        let page = output_page(&store, 132_014, 16)?;
        assert_eq!(page.cursor, 132_014);
        assert_eq!(page.next, 132_030);
        assert!(!page.data.contains("DEMO"), "inner-closer page leaked first value: {:?}", page.data);
        assert!(page.data.starts_with("[REDACTED:"), "inner-closer page not masked: {:?}", page.data);
        assert!(
            is_partial_placeholder(page.data.trim_end_matches('\n')),
            "inner-closer page must be one placeholder plus its line breaks: {:?}",
            page.data
        );
        let page2 = output_page(&store, 132_023, 4)?;
        assert_eq!(page2.cursor, 132_023);
        assert_eq!(page2.next, 132_027);
        assert!(!page2.data.contains("DEMO"), "inner-closer second element leaked: {:?}", page2.data);
        assert!(is_partial_placeholder(&page2.data), "second element page must be one placeholder: {:?}", page2.data);
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("DEMO".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed outer JSON array values: {probe:?}");
        let after = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^end$".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(after.matches, 1, "following line lost after inner-closer JSON: {after:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §14.2 Bearer word boundary: non-ASCII punctuation before
    /// `Authorization` is a Unicode word boundary just as in the full regex,
    /// so an unclosed Bearer value beyond the suffix stays masked.
    #[test]
    fn unicode_word_boundary_bearer_beyond_suffix_is_masked() -> std::io::Result<()> {
        for (label, lead) in [("ideographic", "\u{3002}"), ("fullwidth-colon", "\u{ff1a}"), ("superscript", "\u{00b2}")]
        {
            let (store, dir) = test_store(&format!("round6-bearer-unicode-{label}"), &[])?;
            let mut log = format!("{lead}Authorization: Bearer \"MARK").into_bytes();
            let marker = find_bytes(&log, b"MARK");
            log.extend(std::iter::repeat_n(b'x', 66_000));
            log.push(b'"');
            log.extend_from_slice(b"\nend\n");
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, &log)?;
            drop(w);

            let page = output_page(&store, marker, 4)?;
            assert_eq!(page.cursor, marker);
            assert_eq!(page.next, marker + 4);
            assert!(!page.data.contains("MARK"), "{label}: page leaked bearer value: {:?}", page.data);
            assert!(
                is_partial_placeholder(&page.data),
                "{label}: bearer value page must be one placeholder: {:?}",
                page.data
            );
            let whole = output_page(&store, 0, 70_000)?;
            assert_eq!(whole.cursor, 0);
            assert_eq!(whole.next, log.len() as u64);
            assert!(
                !whole.data.contains("MARK") && !whole.data.contains("xxxx"),
                "{label}: wide page leaked bearer value: {:?}",
                whole.data
            );
            assert!(whole.data.contains("[REDACTED:"), "{label}: wide page not masked: {:?}", whole.data);
            assert!(whole.data.contains("end"), "{label}: wide page lost following line: {:?}", whole.data);
            for mode in [ViewMode::Head, ViewMode::Tail, ViewMode::Auto, ViewMode::All] {
                let view = store
                    .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                    .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
                assert!(!view.out.view.contains("MARK"), "{label} view({mode:?}) leaked: {:?}", view.out.view);
                assert!(
                    !view.out.view.contains("xxxxxxxx"),
                    "{label} view({mode:?}) leaked value bytes: {:?}",
                    view.out.view
                );
                assert!(
                    view.out.view.contains("[REDACTED:"),
                    "{label} view({mode:?}) must mask the value: {:?}",
                    view.out.view
                );
                assert!(
                    view.out.view.contains("end"),
                    "{label} view({mode:?}) lost following line: {:?}",
                    view.out.view
                );
            }
            let probe = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("MARK".into()),
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(probe.matches, 0, "{label}: job.lines probed bearer value: {probe:?}");
            let after = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("^end$".into()),
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(after.matches, 1, "{label}: following line lost: {after:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §13.2 region ends / §14.2 URL user-info passwords: when the `@`
    /// terminator lies beyond the suffix context the visible password prefix
    /// must be masked, while an ordinary host:port URL stays unchanged even
    /// when the suffix is cut.
    #[test]
    fn url_userinfo_password_beyond_suffix_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round6-url-password", &[])?;
        let mut log = b"https://user:MARK".to_vec();
        let marker = find_bytes(&log, b"MARK");
        assert_eq!(marker, 13);
        log.extend(std::iter::repeat_n(b'x', 66_000));
        log.extend_from_slice(b"@example.test/\nend\n");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);

        let page = output_page(&store, marker, 4)?;
        assert_eq!(page.cursor, marker);
        assert_eq!(page.next, marker + 4);
        assert!(!page.data.contains("MARK"), "URL password page leaked: {:?}", page.data);
        assert!(is_partial_placeholder(&page.data), "URL password page must be one placeholder: {:?}", page.data);
        let whole = output_page(&store, 0, 70_000)?;
        assert_eq!(whole.cursor, 0);
        assert_eq!(whole.next, log.len() as u64);
        assert!(
            !whole.data.contains("MARK") && !whole.data.contains("xxxx"),
            "wide URL page leaked password: {:?}",
            whole.data
        );
        assert!(whole.data.starts_with("https://user:"), "URL prefix lost: {:?}", whole.data);
        assert!(
            whole.data.contains("[REDACTED:") && whole.data.contains("end"),
            "wide URL page incomplete: {:?}",
            whole.data
        );
        for mode in [ViewMode::Head, ViewMode::Tail, ViewMode::Auto, ViewMode::All] {
            let view = store
                .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(!view.out.view.contains("MARK"), "view({mode:?}) leaked URL password: {:?}", view.out.view);
            assert!(view.out.view.contains("[REDACTED:"), "view({mode:?}) must mask URL password: {:?}", view.out.view);
        }
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed URL password: {probe:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);

        let (store, dir) = test_store("round6-url-ordinary", &[])?;
        let mut log = b"http://example.com:8080/path\n".to_vec();
        log.extend(std::iter::repeat_n(b"ordinary log line\n".as_slice(), 4_000).flat_map(|s| s.iter().copied()));
        let port = find_bytes(&log, b"8080");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);
        let page = output_page(&store, port, 4)?;
        assert_eq!(page.data, "8080", "ordinary host:port URL was masked: {:?}", page.data);
        let whole = output_page(&store, 0, 1024)?;
        assert!(whole.data.starts_with("http://example.com:8080/path\n"), "ordinary URL changed: {:?}", whole.data);
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 / §14.3: complete normal and quoted values in a short log
    /// resolve in one batch, 4-hex collisions extend together, equal escaped
    /// values share an id, and the page matches `scrub_text` exactly.
    #[test]
    fn short_log_collision_and_equal_values_match_scrub_text() -> std::io::Result<()> {
        let (store, dir) = test_store("round6-id-collision", &[])?;
        let input = "token=v116\nsecret=\"v416\"\nend\n";
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, input.as_bytes())?;
        drop(w);
        let redactor = Redactor::new(&[], &[9u8; 32]);
        let expected = redactor.scrub_text("j1", input, Policy::Full);
        let page = output_page(&store, 0, 1024)?;
        assert_eq!(page.data, expected, "short log page must match scrub_text");
        assert!(!page.data.contains("v116") && !page.data.contains("v416"));
        let ids = placeholders_in(&page.data);
        assert_eq!(ids.len(), 2, "expected two placeholders: {:?}", page.data);
        assert_ne!(ids[0], ids[1], "colliding values must resolve together: {ids:?}");
        assert!(page.data.contains("end\n"), "following line lost: {:?}", page.data);
        let _ = std::fs::remove_dir_all(&store.state_dir);

        let (store, dir) = test_store("round6-id-same-value", &[])?;
        let input = "token='a\\b'\ntoken: 'a\\b'\nend\n";
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, input.as_bytes())?;
        drop(w);
        let expected = redactor.scrub_text("j1", input, Policy::Full);
        let page = output_page(&store, 0, 1024)?;
        assert_eq!(page.data, expected, "escaped-value page must match scrub_text");
        assert!(!page.data.contains("a\\b"), "escaped value leaked: {:?}", page.data);
        let ids = placeholders_in(&page.data);
        assert_eq!(ids.len(), 2, "expected two placeholders: {:?}", page.data);
        assert_eq!(ids[0], ids[1], "same complete escaped value must share an id: {:?}", page.data);
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 JSON fields: a complete ordinary
    /// (non-sensitive) JSON object visible in the window must not be masked
    /// just because a short page starts inside it.
    #[test]
    fn complete_ordinary_json_object_is_not_conservatively_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round6-json-ordinary-object", &[])?;
        let log = format!("{}\n{{\"x\":\"MARK\"}}\nend\n", " ".repeat(66_000));
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, log.as_bytes())?;
        drop(w);
        let marked = find_bytes(log.as_bytes(), b"MARK");
        assert_eq!(marked, 66_007);
        let page = output_page(&store, marked, 4)?;
        assert_eq!(page.cursor, marked);
        assert_eq!(page.next, marked + 4);
        assert_eq!(page.data, "MARK", "complete ordinary object was masked: {:?}", page.data);
        let wide = output_page(&store, marked - 8, 18)?;
        assert_eq!(wide.cursor, marked - 8);
        assert_eq!(wide.next, marked + 10);
        assert!(
            wide.data.contains("\"MARK\"") && !wide.data.contains("[REDACTED:"),
            "wide page must show ordinary object unchanged: {:?}",
            wide.data
        );
        let lines = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(lines.matches, 1, "ordinary field must remain searchable: {lines:?}");
        assert!(lines.lines[0].text.contains("\"MARK\""), "ordinary field altered: {lines:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §12.8 / §13.2: multi-segment views keep stream tags and masking
    /// many alternating stream chunks stays linear.
    #[test]
    fn multi_segment_masking_preserves_streams_and_scales_linearly() -> std::io::Result<()> {
        let (store, dir) = test_store("round6-multi-stream", &[])?;
        let entries: [(u8, &[u8]); 4] = [
            (joblog::STDOUT, b"token='a'\n"),
            (joblog::STDERR, b"token='b'\n"),
            (joblog::STDOUT, b"plain stdout line\n"),
            (joblog::STDERR, b"token='c'\n"),
        ];
        let mut w = joblog::Writer::create(&dir)?;
        for (stream, line) in entries {
            w.append(stream, line)?;
        }
        drop(w);
        let res = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: None,
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(res.lines.len(), 4, "lines: {res:?}");
        let streams: Vec<OutStream> = res.lines.iter().map(|line| line.stream).collect();
        assert_eq!(
            streams,
            vec![OutStream::Stdout, OutStream::Stderr, OutStream::Stdout, OutStream::Stderr],
            "stream tags must survive multi-segment rendering"
        );
        assert_eq!(res.lines[2].text, "plain stdout line");
        for idx in [0usize, 1, 3] {
            let ids = placeholders_in(&res.lines[idx].text);
            assert_eq!(ids.len(), 1, "line {idx} not masked once: {:?}", res.lines[idx].text);
            assert_eq!(res.lines[idx].text, format!("token='{}'", ids[0]));
        }
        let view = store
            .result("j1", Some(&View { budget: Some(8000), mode: Some(ViewMode::Auto) }))
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert!(view.out.view.contains("plain stdout line"), "view lost plain line: {:?}", view.out.view);
        assert!(view.out.view.contains("[REDACTED:"), "view must mask quoted values: {:?}", view.out.view);
        let _ = std::fs::remove_dir_all(&store.state_dir);

        let (store, dir) = test_store("round6-multi-stream-perf", &[])?;
        let count = 60_000usize;
        let mut w = joblog::Writer::create(&dir)?;
        for i in 0..count {
            let (stream, line): (u8, &[u8]) =
                if i % 2 == 0 { (joblog::STDOUT, b"token='x'\n") } else { (joblog::STDERR, b"token='y'\n") };
            w.append(stream, line)?;
        }
        drop(w);
        let res = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: Some(1),
                to: Some(10),
                grep: None,
                context: None,
                max_matches: None,
                budget: Some(8000),
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(res.lines.len(), 10, "requested lines missing: {res:?}");
        assert_eq!(res.lines[0].stream, OutStream::Stdout);
        assert_eq!(res.lines[1].stream, OutStream::Stderr);
        assert_eq!(res.lines[9].n, 10);
        let ids0 = placeholders_in(&res.lines[0].text);
        let ids1 = placeholders_in(&res.lines[1].text);
        assert_eq!(ids0.len(), 1, "line not masked once: {:?}", res.lines[0].text);
        assert_eq!(ids1.len(), 1, "line not masked once: {:?}", res.lines[1].text);
        assert_ne!(ids0[0], ids1[0], "different values must not share an id");
        assert_eq!(res.lines[0].text, format!("token='{}'", ids0[0]));
        assert_eq!(res.lines[1].text, format!("token='{}'", ids1[0]));
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 Bearer: a 16 MiB head window ending
    /// inside a Bearer value after non-ASCII punctuation keeps the value masked
    /// in job.lines even when the closing quote is beyond the suffix.
    #[test]
    fn unicode_bearer_beyond_head_window_is_masked() -> std::io::Result<()> {
        for (label, lead) in [("ideographic", "\u{3002}"), ("superscript", "\u{00b2}")] {
            let (store, dir) = test_store(&format!("round6-bearer-unicode-head-{label}"), &[])?;
            let edge = joblog::VIEW_EDGE_BYTES as usize;
            let token = format!("{lead}Authorization: Bearer \"MARK");
            let mut w = joblog::Writer::create(&dir)?;
            append_pad(&mut w, edge - token.len())?;
            w.append(joblog::STDOUT, token.as_bytes())?;
            w.append(joblog::STDOUT, &vec![b'x'; 66_000])?;
            let tail = b"\"\nafter_secret\n";
            w.append(joblog::STDOUT, tail)?;
            let written = edge + 66_000 + tail.len();
            let target = edge * 2 + 64 * 1024;
            append_pad(&mut w, target - written)?;
            drop(w);
            let st = joblog::stats(&dir);
            assert_eq!(st.dropped, 0);
            assert!(st.total > 2 * edge as u64);

            let probe = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("MARK".into()),
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(probe.matches, 0, "{label}: job.lines probed head-window bearer: {probe:?}");
            let visible = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("^after_secret$".into()),
                    context: Some(0),
                    max_matches: Some(5),
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(visible.matches, 1, "{label}: visible tail line lost after head-window masking: {visible:?}");
            assert!(
                visible.lines.iter().any(|line| line.text == "after_secret"),
                "{label}: visible tail line not returned: {visible:?}"
            );
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 JSON fields: the 16 MiB tail window
    /// can start at a continuation line whose first surviving complete line is
    /// a field's colon (the key was beyond the cut prefix); job.lines and
    /// views must not expose the array value.
    #[test]
    fn leading_colon_json_beyond_tail_window_prefix_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round6-json-colon-tail", &[])?;
        let edge = joblog::VIEW_EDGE_BYTES as usize;
        let front = format!("{{\"token\":{{\"abc\"\n:[\n{}", "0,\n".repeat(21_843));
        let secret_line = "\"MARK\"]}}\nend\n";
        let tail_start = edge + 64 * 1024;
        let pad_before = tail_start - front.len();
        let total = tail_start + edge;
        let mut w = joblog::Writer::create(&dir)?;
        append_pad(&mut w, pad_before)?;
        w.append(joblog::STDOUT, front.as_bytes())?;
        w.append(joblog::STDOUT, secret_line.as_bytes())?;
        let written = tail_start + secret_line.len();
        append_pad(&mut w, total - written)?;
        drop(w);
        let st = joblog::stats(&dir);
        assert_eq!(st.total, total as u64);
        assert_eq!(st.dropped, 0);

        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed tail-window leading-colon JSON: {probe:?}");
        let after = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^end$".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(after.matches, 1, "following line lost after tail-window JSON: {after:?}");

        for mode in [ViewMode::Tail, ViewMode::Auto, ViewMode::All] {
            let view = store
                .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(!view.out.view.contains("MARK"), "view({mode:?}) leaked tail-window JSON: {:?}", view.out.view);
            assert!(
                view.out.view.contains("[REDACTED:"),
                "view({mode:?}) must mask tail-window JSON: {:?}",
                view.out.view
            );
        }
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region ends / §14.2 URL user-info passwords: a password
    /// whose prefix is already covered by another pattern (ghp_ token) must
    /// still have the remaining bytes masked when the `@` lies beyond suffix.
    #[test]
    fn url_userinfo_with_overlapping_prefix_is_fully_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round7-url-overlap", &[])?;
        let mut log = b"https://user:ghp_abcdef:MARK".to_vec();
        let marker = find_bytes(&log, b"MARK");
        assert_eq!(marker, 24);
        log.extend(std::iter::repeat_n(b'x', 66_000));
        log.extend_from_slice(b"@example.test/\nend\n");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);

        let page = output_page(&store, marker, 4)?;
        assert_eq!(page.cursor, marker);
        assert_eq!(page.next, marker + 4);
        assert!(!page.data.contains("MARK"), "overlapping URL password page leaked: {:?}", page.data);
        assert!(
            is_partial_placeholder(&page.data),
            "overlapping URL password page must be one placeholder: {:?}",
            page.data
        );
        let whole = output_page(&store, 0, 70_000)?;
        assert_eq!(whole.cursor, 0);
        assert_eq!(whole.next, log.len() as u64);
        assert!(
            !whole.data.contains("MARK") && !whole.data.contains("xxxx"),
            "overlapping URL password wide page leaked: {:?}",
            whole.data
        );
        assert!(whole.data.starts_with("https://user:"), "URL prefix lost: {:?}", whole.data);
        assert!(
            whole.data.contains("[REDACTED:") && whole.data.contains("end"),
            "overlapping URL password wide page incomplete: {:?}",
            whole.data
        );
        for mode in [ViewMode::Head, ViewMode::Tail, ViewMode::Auto, ViewMode::All] {
            let view = store
                .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(
                !view.out.view.contains("MARK"),
                "view({mode:?}) leaked overlapping URL password: {:?}",
                view.out.view
            );
            assert!(
                view.out.view.contains("[REDACTED:"),
                "view({mode:?}) must mask overlapping URL password: {:?}",
                view.out.view
            );
        }
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed overlapping URL password: {probe:?}");
        let after = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^end$".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(after.matches, 1, "following line lost after overlapping URL password: {after:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 Bearer: when `Authorization` itself is
    /// inside an earlier assignment match, the Bearer value beyond it must
    /// still be masked (normal and forced matches overlap, not replace).
    #[test]
    fn bearer_after_assignment_match_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round7-bearer-assignment", &[])?;
        let mut log = b"token=Authorization: Bearer \"MARK".to_vec();
        let marker = find_bytes(&log, b"MARK");
        log.extend(std::iter::repeat_n(b'x', 66_000));
        log.extend_from_slice(b"\"\nend\n");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);

        let page = output_page(&store, marker, 4)?;
        assert_eq!(page.cursor, marker);
        assert_eq!(page.next, marker + 4);
        assert!(!page.data.contains("MARK"), "Bearer after assignment page leaked: {:?}", page.data);
        assert!(
            is_partial_placeholder(&page.data),
            "Bearer after assignment page must be one placeholder: {:?}",
            page.data
        );
        let whole = output_page(&store, 0, 70_000)?;
        assert_eq!(whole.cursor, 0);
        assert_eq!(whole.next, log.len() as u64);
        assert!(
            !whole.data.contains("MARK") && !whole.data.contains("xxxx"),
            "Bearer after assignment wide page leaked: {:?}",
            whole.data
        );
        assert!(whole.data.starts_with("token="), "assignment prefix lost: {:?}", whole.data);
        assert!(
            whole.data.contains("[REDACTED:") && whole.data.contains("end"),
            "Bearer after assignment wide page incomplete: {:?}",
            whole.data
        );
        for mode in [ViewMode::Head, ViewMode::Tail, ViewMode::Auto, ViewMode::All] {
            let view = store
                .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(
                !view.out.view.contains("MARK"),
                "view({mode:?}) leaked Bearer after assignment: {:?}",
                view.out.view
            );
            assert!(
                !view.out.view.contains("xxxxxxxx"),
                "view({mode:?}) leaked Bearer value bytes: {:?}",
                view.out.view
            );
            assert!(
                view.out.view.contains("[REDACTED:"),
                "view({mode:?}) must mask Bearer after assignment: {:?}",
                view.out.view
            );
        }
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed Bearer after assignment: {probe:?}");
        let after = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^end$".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(after.matches, 1, "following line lost after Bearer assignment: {after:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 JSON fields: a complete ordinary JSON
    /// object followed by a comma and non-JSON log text is not an outer
    /// sensitive container and must stay visible.
    #[test]
    fn ordinary_json_followed_by_log_text_is_not_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round7-json-trailing-log", &[])?;
        let log = format!("{}\n{{\"x\":\"MARK\"}}, status=ok\n", " ".repeat(66_000));
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, log.as_bytes())?;
        drop(w);
        let marked = find_bytes(log.as_bytes(), b"MARK");
        assert_eq!(marked, 66_007);
        let page = output_page(&store, marked, 4)?;
        assert_eq!(page.cursor, marked);
        assert_eq!(page.next, marked + 4);
        assert_eq!(page.data, "MARK", "ordinary JSON followed by log text was masked: {:?}", page.data);
        let object_start = marked - 6;
        let wide = output_page(&store, object_start, 30)?;
        assert_eq!(wide.cursor, object_start);
        assert!(
            wide.data.starts_with("{\"x\":\"MARK\"}, status=ok"),
            "ordinary JSON followed by log text altered: {:?}",
            wide.data
        );
        assert!(!wide.data.contains("[REDACTED:"), "ordinary JSON was masked: {:?}", wide.data);
        let lines = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(lines.matches, 1, "ordinary JSON field must remain searchable: {lines:?}");
        assert!(lines.lines[0].text.contains("\"MARK\""), "ordinary JSON field altered: {lines:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §14.3: colliding placeholder ids in the head and tail regions of
    /// one response must extend together in one resolution call.
    #[test]
    fn cross_region_placeholder_ids_resolve_together() -> std::io::Result<()> {
        let host_key = derive_host_key(b"test");
        let (store, dir) = test_store_with_host_key("round7-cross-region-ids", &[], host_key)?;
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, b"token=v37\n")?;
        let chunk = "plain log line.\n".repeat(100_000);
        for _ in 0..21 {
            w.append(joblog::STDOUT, chunk.as_bytes())?;
        }
        w.append(joblog::STDOUT, "plain log line.\n".repeat(5_000).as_bytes())?;
        w.append(joblog::STDOUT, b"padding.\nsecret: 'v85'\nend\n")?;
        drop(w);
        let st = joblog::stats(&dir);
        assert_eq!(st.dropped, 0);
        assert!(st.total > 2 * joblog::VIEW_EDGE_BYTES, "fixture must split head and tail regions");

        let res = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("REDACTED".into()),
                context: Some(0),
                max_matches: Some(10),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        let ids: Vec<String> = res.lines.iter().flat_map(|line| placeholders_in(&line.text)).collect();
        assert!(ids.len() >= 2, "expected head and tail placeholders in one response: {res:?}");
        assert!(
            ids.contains(&"[REDACTED:4d606a38]".to_owned()),
            "head value v37 must extend its colliding id: {ids:?} {res:?}"
        );
        assert!(
            ids.contains(&"[REDACTED:4d606d4f]".to_owned()),
            "tail value v85 must extend its colliding id: {ids:?} {res:?}"
        );
        let view = store
            .result("j1", Some(&View { budget: Some(8000), mode: Some(ViewMode::Auto) }))
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert!(
            view.out.view.contains("4d606a38") && view.out.view.contains("4d606d4f"),
            "view must resolve head/tail colliding ids together: {:?}",
            view.out.view
        );
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 URL user-info passwords: a 16 MiB
    /// head window ending in MARK of a URL password whose prefix overlaps a
    /// ghp_ match must not expose MARK to job.lines.
    #[test]
    fn overlapping_url_password_beyond_head_window_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round7-url-overlap-head", &[])?;
        let edge = joblog::VIEW_EDGE_BYTES as usize;
        let token = b"https://user:ghp_abcdef:MARK";
        let mut w = joblog::Writer::create(&dir)?;
        append_pad(&mut w, edge - token.len())?;
        w.append(joblog::STDOUT, token)?;
        w.append(joblog::STDOUT, &vec![b'x'; 66_000])?;
        let tail = b"@example.test/\nafter_secret\n";
        w.append(joblog::STDOUT, tail)?;
        let written = edge + 66_000 + tail.len();
        let target = edge * 2 + 64 * 1024;
        append_pad(&mut w, target - written)?;
        drop(w);
        let st = joblog::stats(&dir);
        assert_eq!(st.dropped, 0);
        assert!(st.total > 2 * edge as u64);

        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed head-window overlapping URL password: {probe:?}");
        let visible = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^after_secret$".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(visible.matches, 1, "visible tail line lost after head-window masking: {visible:?}");
        assert!(
            visible.lines.iter().any(|line| line.text == "after_secret"),
            "visible tail line not returned: {visible:?}"
        );
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 JSON fields: a complete ordinary JSON
    /// object followed by a trailing comma and whitespace up to a cut suffix
    /// can be a separator inside an outer sensitive container and must mask
    /// the page (round 7 regression).
    #[test]
    fn json_trailing_comma_whitespace_beyond_suffix_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round8-json-comma-gap", &[])?;
        let mut log = b"{\"token\":[".to_vec();
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"\n{\"x\":\"MARK\"},");
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"\"DEMO2\"]}\nend\n");
        let marker = find_bytes(&log, b"MARK");
        assert_eq!(marker, 66_017);
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);

        let page = output_page(&store, marker, 4)?;
        assert_eq!(page.cursor, marker);
        assert_eq!(page.next, marker + 4);
        assert!(!page.data.contains("MARK"), "comma-gap JSON page leaked: {:?}", page.data);
        assert!(is_partial_placeholder(&page.data), "comma-gap JSON page must be one placeholder: {:?}", page.data);
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed comma-gap JSON: {probe:?}");
        let after = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^end$".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(after.matches, 1, "following line lost after comma-gap JSON: {after:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 assignments: a sensitive field name
    /// that overlaps a preceding token pattern (`sk-`, `ghp_`) must still
    /// trigger masking of its quoted value beyond the 64 KiB suffix.
    #[test]
    fn assign_eq_and_yaml_field_names_inside_prior_matches_are_masked() -> std::io::Result<()> {
        let cases: [(&str, &[u8]); 3] = [
            ("eq-secret", b"sk-12345678secret=\""),
            ("eq-token", b"ghp_abcdef_token=\""),
            ("yaml-token", b"sk-12345678_token: \""),
        ];
        for (label, prefix) in cases {
            let (store, dir) = test_store(&format!("round8-assign-overlap-{label}"), &[])?;
            let mut log = prefix.to_vec();
            let marker = log.len() as u64;
            log.extend_from_slice(b"MARK");
            log.extend(std::iter::repeat_n(b'x', 66_000));
            log.extend_from_slice(b"\"\nend\n");
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, &log)?;
            drop(w);

            let page = output_page(&store, marker, 4)?;
            assert_eq!(page.cursor, marker, "{label}: cursor");
            assert_eq!(page.next, marker + 4, "{label}: next");
            assert!(!page.data.contains("MARK"), "{label}: page leaked value: {:?}", page.data);
            assert!(is_partial_placeholder(&page.data), "{label}: value page must be one placeholder: {:?}", page.data);
            let probe = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("MARK".into()),
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(probe.matches, 0, "{label}: job.lines probed value: {probe:?}");
            let after = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("^end$".into()),
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(after.matches, 1, "{label}: following line lost: {after:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 assignments: the overlapping field
    /// name case at the end of the 16 MiB head window must not expose MARK.
    #[test]
    fn assign_eq_field_inside_prior_match_beyond_head_window_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round8-assign-overlap-head", &[])?;
        let edge = joblog::VIEW_EDGE_BYTES as usize;
        let token = b"sk-12345678secret=\"MARK";
        let mut w = joblog::Writer::create(&dir)?;
        append_pad(&mut w, edge - token.len())?;
        w.append(joblog::STDOUT, token)?;
        w.append(joblog::STDOUT, &vec![b'x'; 66_000])?;
        let tail = b"\"\nafter_secret\n";
        w.append(joblog::STDOUT, tail)?;
        let written = edge + 66_000 + tail.len();
        let target = edge * 2 + 64 * 1024;
        append_pad(&mut w, target - written)?;
        drop(w);
        let st = joblog::stats(&dir);
        assert_eq!(st.dropped, 0);
        assert!(st.total > 2 * edge as u64);

        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed head-window assignment overlap: {probe:?}");
        let visible = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^after_secret$".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(visible.matches, 1, "visible tail line lost after head-window masking: {visible:?}");
        assert!(
            visible.lines.iter().any(|line| line.text == "after_secret"),
            "visible tail line not returned: {visible:?}"
        );
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 / §14.2: an incomplete Bearer trigger inside a complete
    /// pattern match must not force-mask the rest of the line; short logs must
    /// match `Redactor::scrub_text`.
    #[test]
    fn short_log_incomplete_bearer_inside_normal_match_matches_scrub_text() -> std::io::Result<()> {
        let (store, dir) = test_store("round8-short-bearer-inside-match", &[])?;
        let log = b"password=\"Authorization: Bearer 'x\" status=ok\nend\n";
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, log)?;
        drop(w);
        let redactor = Redactor::new(&[], &[9u8; 32]);
        let expected = redactor.scrub_text("j1", std::str::from_utf8(log).unwrap_or_default(), Policy::Full);
        assert!(expected.contains("\" status=ok"), "fixture scrub_text changed: {expected:?}");

        let page = output_page(&store, 0, 100)?;
        assert_eq!(page.data, expected, "job.output mismatch with scrub_text");
        assert!(page.data.contains(" status=ok"), "status text swallowed: {:?}", page.data);
        let full = store
            .output(&JobOutputArgs { job: "j1".into(), since: None, max_bytes: None, redact: None }, "admin", true)
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(full.data, expected, "unbounded job.output mismatch with scrub_text");
        let view = store
            .result("j1", Some(&View { budget: Some(4000), mode: Some(ViewMode::Auto) }))
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(view.out.view, expected, "job.get Auto mismatch with scrub_text");
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("status=ok".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 1, "status=ok line lost: {probe:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §14.3: cross-region id unification must not silently give up when
    /// an unusual legitimate value (truncated PEM, backslash-quoted Bearer,
    /// unclosed JSON composite, or single-line PEM marker values) is present.
    #[test]
    fn unified_placeholder_ids_survive_unusual_tail_values() -> std::io::Result<()> {
        let host_key = derive_host_key(b"test");
        // (label, head extra line, tail extra bytes)
        let cases: [(&str, &[u8], &[u8]); 10] = [
            ("single-line-json-quotes", b"{\"token\":{\"note\":\"it's secret\"}}\n", b""),
            (
                "pem-end-begin-and-end",
                b"token=\"-----END PRIVATE KEY----- -----BEGIN PRIVATE KEY-----\"\n",
                b"token=\"-----END PRIVATE KEY-----\"\n",
            ),
            (
                "pem-bare-cr-truncated-head",
                b"-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\rnext\n",
                b"token=\"-----BEGIN PRIVATE KEY-----\"\n",
            ),
            ("truncated-pem-tail", b"", b"-----BEGIN PRIVATE KEY-----\nQUJD"),
            ("escaped-bearer-head", b"Authorization: Bearer \"a'b\\\"\n", b""),
            ("unclosed-json-tail", b"", b"{\"token\":{\"a\":1\n"),
            ("pem-markers", b"token=\"-----BEGIN PRIVATE KEY-----\"\n", b"token=\"-----END PRIVATE KEY-----\"\n"),
            (
                "single-line-bracket-and-brace-json-quotes",
                b"token=\"[abc\"\ntoken=\"{abc\"\n",
                b"token=\"[def\"\ntoken=\"{def\"\n",
            ),
            (
                "begin-head-and-end-begin-tail",
                b"token=\"-----BEGIN PRIVATE KEY-----\"\n",
                b"token=\"-----END PRIVATE KEY----- -----BEGIN PRIVATE KEY-----\"\n",
            ),
            (
                "begin-head-and-terminal-unclosed-json-end-tail",
                b"token=\"-----BEGIN PRIVATE KEY-----\"\n",
                b"{\"token\":{\"k\":\"-----END PRIVATE KEY-----\n",
            ),
        ];
        for (label, head_extra, tail_extra) in cases {
            let (store, dir) = test_store_with_host_key(&format!("round8-unify-{label}"), &[], host_key)?;
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, b"token=v37\n")?;
            if !head_extra.is_empty() {
                w.append(joblog::STDOUT, head_extra)?;
            }
            let middle = "plain log line.\n".repeat(2_200_000);
            w.append(joblog::STDOUT, middle.as_bytes())?;
            w.append(joblog::STDOUT, b"padding.\nsecret: 'v85'\n")?;
            if !tail_extra.is_empty() {
                w.append(joblog::STDOUT, tail_extra)?;
            }
            drop(w);
            let st = joblog::stats(&dir);
            assert_eq!(st.dropped, 0, "{label}: dropped");
            assert!(st.total > 2 * joblog::VIEW_EDGE_BYTES, "{label}: fixture must split head and tail regions");

            let res = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("REDACTED".into()),
                    context: Some(0),
                    max_matches: Some(20),
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            let ids: Vec<String> = res.lines.iter().flat_map(|line| placeholders_in(&line.text)).collect();
            assert!(
                ids.contains(&"[REDACTED:4d606a38]".to_owned()),
                "{label}: head value v37 must extend its colliding id: {ids:?} {res:?}"
            );
            assert!(
                ids.contains(&"[REDACTED:4d606d4f]".to_owned()),
                "{label}: tail value v85 must extend its colliding id: {ids:?} {res:?}"
            );
            let view = store
                .result("j1", Some(&View { budget: Some(8000), mode: Some(ViewMode::Auto) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(
                view.out.view.contains("4d606a38") && view.out.view.contains("4d606d4f"),
                "{label}: view must resolve head/tail colliding ids together: {:?}",
                view.out.view
            );
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §13.2 / §14.2: an ordinary JSON object followed by numeric log text
    /// (`200 OK`) is not an outer JSON continuation and must stay visible.
    #[test]
    fn ordinary_json_followed_by_numeric_log_text_is_not_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round8-json-trailing-number", &[])?;
        let log = format!("{}\n{{\"x\":\"MARK\"}}, 200 OK\n", " ".repeat(66_000));
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, log.as_bytes())?;
        drop(w);
        let marked = find_bytes(log.as_bytes(), b"MARK");
        assert_eq!(marked, 66_007);
        let page = output_page(&store, marked, 4)?;
        assert_eq!(page.cursor, marked);
        assert_eq!(page.next, marked + 4);
        assert_eq!(page.data, "MARK", "numeric log after ordinary JSON was masked: {:?}", page.data);
        let object_start = marked - 6;
        let wide = output_page(&store, object_start, 30)?;
        assert!(
            wide.data.starts_with("{\"x\":\"MARK\"}, 200 OK"),
            "ordinary JSON followed by numeric log altered: {:?}",
            wide.data
        );
        let lines = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("200 OK".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(lines.matches, 1, "numeric log line must remain searchable: {lines:?}");
        assert!(!lines.lines[0].text.contains("[REDACTED:"), "numeric log line was masked: {lines:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §14.2 Bearer word boundary: registered secrets that happen to
    /// occur in the fixed probe text must not make a non-boundary look like a
    /// Bearer field (and over-mask following ordinary text).
    #[test]
    fn registered_secret_does_not_change_bearer_word_boundary() -> std::io::Result<()> {
        let (store, dir) = test_store("round8-bearer-probe-secret", &["x".to_owned()])?;
        let log = "中Authorization: Bearer \"MARK\nend\n";
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, log.as_bytes())?;
        drop(w);
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 1, "word-adjacent Authorization must not be treated as Bearer: {probe:?}");
        assert!(probe.lines[0].text.contains("MARK"), "ordinary text was over-masked: {probe:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 JSON fields: a trailing comma after a
    /// complete root container is an outer-container continuation when followed
    /// by a valid JSON token cut by the 64 KiB suffix or by EOF.
    #[test]
    fn json_trailing_comma_truncated_token_and_eof_are_masked() -> std::io::Result<()> {
        let cases: [(&str, &[u8], usize); 6] = [
            ("true", b"true]}\nend\n", 65_531),
            ("false", b"false]}\nend\n", 65_531),
            ("null", b"null]}\nend\n", 65_531),
            ("number-decimal", b"1.5]}\nend\n", 65_531),
            ("number-exponent", b"1e3]}\nend\n", 65_531),
            ("number-minus", b"-1]}\nend\n", 65_532),
        ];
        for (label, token, spaces) in cases {
            let (store, dir) = test_store(&format!("round9-json-cutfork-{label}"), &[])?;
            let mut log = b"{\"token\":[".to_vec();
            log.extend(std::iter::repeat_n(b' ', 66_000));
            log.extend_from_slice(b"\n{\"x\":\"MARK\"},");
            log.extend(std::iter::repeat_n(b' ', spaces));
            log.extend_from_slice(token);
            let marker = find_bytes(&log, b"MARK");
            assert_eq!(marker, 66_017, "{label}: fixture marker");
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, &log)?;
            drop(w);

            let page = output_page(&store, marker, 4)?;
            assert_eq!(page.cursor, marker, "{label}: cursor");
            assert_eq!(page.next, marker + 4, "{label}: next");
            assert!(!page.data.contains("MARK"), "{label}: truncated-token JSON page leaked: {:?}", page.data);
            assert!(
                is_partial_placeholder(&page.data),
                "{label}: truncated-token JSON page must be one placeholder: {:?}",
                page.data
            );
            let probe = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("MARK".into()),
                    context: Some(0),
                    max_matches: Some(5),
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(probe.matches, 0, "{label}: job.lines probed truncated-token JSON: {probe:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }

        let (store, dir) = test_store("round9-json-comma-eof", &[])?;
        let mut log = b"{\"token\":[".to_vec();
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"\n{\"x\":\"MARK\"},\n");
        let marker = find_bytes(&log, b"MARK");
        assert_eq!(marker, 66_017);
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);
        let page = output_page(&store, marker, 4)?;
        assert_eq!(page.cursor, marker);
        assert_eq!(page.next, marker + 4);
        assert!(!page.data.contains("MARK"), "EOF trailing-comma JSON page leaked: {:?}", page.data);
        assert!(
            is_partial_placeholder(&page.data),
            "EOF trailing-comma JSON page must be one placeholder: {:?}",
            page.data
        );
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed EOF trailing-comma JSON: {probe:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Line breaks / §14.3: a forced unclosed JSON composite value
    /// must not make unified id resolution blank the page or lose newlines.
    #[test]
    fn forced_unclosed_json_composite_page_keeps_placeholder_and_newline() -> std::io::Result<()> {
        let (store, dir) = test_store("round9-forced-json-page", &[])?;
        let mut log = b"{\"token\":[".to_vec();
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"\n\"prev\",\n{\"a\":1,\n\"x\":\"MARK\"");
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"}]}\nend\n");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);

        let page = output_page(&store, 66_019, 25)?;
        assert_eq!(page.cursor, 66_019);
        assert_eq!(page.next, 66_044);
        assert!(!page.data.is_empty(), "forced unclosed JSON page was blanked");
        assert!(!page.data.contains("MARK"), "forced unclosed JSON page leaked: {:?}", page.data);
        let ids = placeholders_in(&page.data);
        assert_eq!(ids.len(), 1, "forced unclosed JSON page must emit one placeholder: {:?}", page.data);
        assert!(page.data.ends_with('\n'), "forced unclosed JSON page lost its line break: {:?}", page.data);
        assert_eq!(page.data, format!("{}\n", ids[0]), "unexpected newline layout: {:?}", page.data);
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed forced unclosed JSON page: {probe:?}");
        let after = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^end$".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(after.matches, 1, "following line lost after forced unclosed JSON page: {after:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Consistency / Line breaks: a forced unclosed JSON composite
    /// at the start of the 16 MiB tail window must not blank the tail region or
    /// drop its lines from `job.lines`.
    #[test]
    fn forced_unclosed_json_composite_keeps_tail_window_and_lines() -> std::io::Result<()> {
        let (store, dir) = test_store("round9-forced-json-tail", &[])?;
        let edge = joblog::VIEW_EDGE_BYTES as usize;
        let mut middle = b"{\"token\":[".to_vec();
        middle.extend(std::iter::repeat_n(b' ', 66_000));
        middle.extend_from_slice(b"\n\"prev\",\n");
        let tail_prefix = b"{\"a\":1,\n\"x\":\"MARK\",\n\"tail_visible\":\"HELLO\",\n";
        let tail_start = edge + middle.len();
        let total = tail_start + edge;
        let mut w = joblog::Writer::create(&dir)?;
        append_pad(&mut w, edge)?;
        w.append(joblog::STDOUT, &middle)?;
        w.append(joblog::STDOUT, tail_prefix)?;
        w.append(joblog::STDOUT, &vec![b' '; edge - tail_prefix.len()])?;
        drop(w);
        let st = joblog::stats(&dir);
        assert_eq!(st.total, total as u64);
        assert_eq!(st.dropped, 0);
        let regions = joblog::read_view_bounded(&dir).map_err(std::io::Error::other)?;
        let tail = regions.tail.expect("fixture must have a tail region");
        let tail_first_line = tail.first_line;

        for mode in [ViewMode::Tail, ViewMode::Auto, ViewMode::All] {
            let view = store
                .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(!view.out.view.is_empty(), "view({mode:?}) tail window was blanked");
            assert!(
                view.out.view.contains("[REDACTED:"),
                "view({mode:?}) must keep a placeholder for the forced JSON tail: {:?}",
                view.out.view
            );
            assert!(!view.out.view.contains("MARK"), "view({mode:?}) leaked MARK: {:?}", view.out.view);
        }
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed forced JSON tail: {probe:?}");
        let tail_lines = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: Some(tail_first_line),
                to: Some(tail_first_line + 10),
                grep: None,
                context: Some(0),
                max_matches: None,
                budget: Some(4000),
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert!(
            tail_lines.lines.iter().any(|line| line.text.contains("[REDACTED:")),
            "forced JSON tail lines missing from job.lines: {tail_lines:?}"
        );
        for gap in &tail_lines.gaps {
            assert!(
                gap.last < tail_first_line || gap.first > tail_first_line + 3,
                "forced JSON tail lines reported as a gap: {tail_lines:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 / §14.2: a sensitive key and separator inside an already
    /// matched value (with only the closing quote at normal.end) must not start
    /// a forced span that swallows the rest of the line.
    #[test]
    fn short_log_sensitive_separator_inside_normal_match_matches_scrub_text() -> std::io::Result<()> {
        let cases: [(&str, &str); 2] = [
            ("eq-close-quote", "password=\"foo secret=\" status=ok\nend\n"),
            ("bearer-close-quote", "password=\"Authorization: Bearer \" status=ok\nend\n"),
        ];
        for (label, log) in cases {
            let (store, dir) = test_store(&format!("round9-short-sep-{label}"), &[])?;
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, log.as_bytes())?;
            drop(w);
            let redactor = Redactor::new(&[], &[9u8; 32]);
            let expected = redactor.scrub_text("j1", log, Policy::Full);
            assert!(expected.contains("\" status=ok"), "{label}: fixture scrub_text changed: {expected:?}");

            let page = output_page(&store, 0, 200)?;
            assert_eq!(page.data, expected, "{label}: job.output mismatch with scrub_text");
            let full = store
                .output(&JobOutputArgs { job: "j1".into(), since: None, max_bytes: None, redact: None }, "admin", true)
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(full.data, expected, "{label}: unbounded job.output mismatch with scrub_text");
            let view = store
                .result("j1", Some(&View { budget: Some(4000), mode: Some(ViewMode::Auto) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(view.out.view, expected, "{label}: job.get Auto mismatch with scrub_text");
            let probe = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("status=ok".into()),
                    context: Some(0),
                    max_matches: Some(5),
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(probe.matches, 1, "{label}: status=ok line lost: {probe:?}");
            let after = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("^end$".into()),
                    context: Some(0),
                    max_matches: Some(5),
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(after.matches, 1, "{label}: following line lost: {after:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §13.2 region starts / §14.2 JSON fields: a JSON token cut by EOF
    /// (literal or number prefix) inside R must conservatively mask R through
    /// EOF rather than leaking plaintext (round 10 high 1).
    #[test]
    fn json_truncated_token_in_r_at_eof_is_masked() -> std::io::Result<()> {
        let suffixes: [(&str, &[u8]); 8] = [
            ("literal-tr", b"{\"x\":\"MARK\"}, tr"),
            ("literal-tru", b"{\"x\":\"MARK\"}, tru"),
            ("literal-fa", b"{\"x\":\"MARK\"}, fa"),
            ("literal-nu", b"{\"x\":\"MARK\"}, nu"),
            ("number-point", b"{\"x\":\"MARK\"}, 1."),
            ("number-exponent", b"{\"x\":\"MARK\"}, 1e"),
            ("number-minus", b"{\"x\":\"MARK\"}, -"),
            ("nested-object", b"{\"x\":\"MARK\", \"y\": tr"),
        ];
        for (label, suffix) in suffixes {
            let (store, dir) = test_store(&format!("round10-json-eof-{label}"), &[])?;
            let mut log = b"{\"token\":[".to_vec();
            log.extend(std::iter::repeat_n(b' ', 66_000));
            log.extend_from_slice(b"\n");
            log.extend_from_slice(suffix);
            let marker = find_bytes(&log, b"MARK");
            assert_eq!(marker, 66_017, "{label}: fixture marker");
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, &log)?;
            drop(w);

            let page = output_page(&store, marker, 100)?;
            assert_eq!(page.cursor, marker, "{label}: cursor");
            assert!(page.next > marker, "{label}: next must advance: {}", page.next);
            assert!(!page.data.contains("MARK"), "{label}: EOF truncated token leaked: {:?}", page.data);
            assert!(page.data.contains("[REDACTED:"), "{label}: JSON page must be masked: {:?}", page.data);
            let probe = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("MARK".into()),
                    context: Some(0),
                    max_matches: Some(5),
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(probe.matches, 0, "{label}: job.lines probed EOF truncated JSON: {probe:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §13.2 Consistency / region starts: a truncated JSON token at EOF
    /// inside the 16 MiB tail window must not leak that tail to views or
    /// job.lines (round 10 high 1).
    #[test]
    fn json_truncated_token_in_tail_window_at_eof_is_masked() -> std::io::Result<()> {
        let edge = joblog::VIEW_EDGE_BYTES as usize;
        let repeat_line = b"{\"a\":1},\n";
        let block = repeat_line.repeat(4096);
        let (store, dir) = test_store("round10-json-tail-eof", &[])?;
        let mut w = joblog::Writer::create(&dir)?;
        append_pad(&mut w, edge)?;
        let mut prefix = b"{\"token\":[".to_vec();
        prefix.extend(std::iter::repeat_n(b' ', 66_000));
        prefix.push(b'\n');
        w.append(joblog::STDOUT, &prefix)?;
        let mut repeat_bytes = edge + 64 * 1024;
        while repeat_bytes >= block.len() {
            w.append(joblog::STDOUT, &block)?;
            repeat_bytes -= block.len();
        }
        if repeat_bytes > 0 {
            let tail = repeat_line.repeat(repeat_bytes / repeat_line.len());
            w.append(joblog::STDOUT, &tail)?;
        }
        w.append(joblog::STDOUT, b"{\"x\":\"MARK\"}, tr")?;
        drop(w);

        for mode in [ViewMode::Tail, ViewMode::Auto, ViewMode::All] {
            let view = store
                .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(!view.out.view.is_empty(), "view({mode:?}) tail window was blanked");
            assert!(
                view.out.view.contains("[REDACTED:"),
                "view({mode:?}) must mask the truncated JSON tail: {:?}",
                view.out.view
            );
            assert!(!view.out.view.contains("MARK"), "view({mode:?}) leaked MARK: {:?}", view.out.view);
        }
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed truncated JSON tail: {probe:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Line breaks / Consistency: short logs containing PEM markers
    /// are not blanked, keep their line count and agree across read paths
    /// (round 10 high 2).
    #[test]
    fn short_log_pem_markers_do_not_blank_output() -> std::io::Result<()> {
        const BEGIN: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");
        const END: &str = concat!("-----END ", "PRIVATE KEY-----");
        let cases = [
            ("forced-wrapper-open-begin-window-end", format!("token=\"x{BEGIN}\n{END}\nvisible_after\n")),
            ("end-begin-and-open-begin", format!("token=\"{END} {BEGIN}\ntoken=\"{BEGIN}\nvisible_after\n")),
        ];
        for (label, log) in cases {
            let (store, dir) = test_store(&format!("round10-short-pem-{label}"), &[])?;
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, log.as_bytes())?;
            drop(w);
            let page = output_page(&store, 0, 1024)?;
            assert_eq!(page.cursor, 0, "{label}: cursor");
            assert_eq!(page.next, log.len() as u64, "{label}: next must advance");
            assert!(!page.data.is_empty(), "{label}: output was silently blanked");
            assert_eq!(
                page.data.matches('\n').count(),
                log.matches('\n').count(),
                "{label}: line breaks must be preserved: {:?}",
                page.data
            );
            let full = store
                .output(&JobOutputArgs { job: "j1".into(), since: None, max_bytes: None, redact: None }, "admin", true)
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(full.data, page.data, "{label}: pages must agree");
            let view = store
                .result("j1", Some(&View { budget: Some(4000), mode: Some(ViewMode::Auto) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(!view.out.view.is_empty(), "{label}: Auto view was blanked");
            let all = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: None,
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert!(!all.lines.is_empty(), "{label}: job.lines returned no lines: {all:?}");
            assert!(all.gaps.is_empty(), "{label}: job.lines reported gaps: {all:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §14.3: one ID resolution call per response; two different values
    /// colliding in four hex digits across the head and tail regions of a
    /// 33 MiB view get distinct eight-digit IDs (round 10 medium 4).
    #[test]
    fn cross_region_v42429_collision_resolves_distinct_ids() -> std::io::Result<()> {
        let host_key = derive_host_key(b"test");
        let (store, dir) = test_store_with_host_key("round10-v42429", &[], host_key)?;
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, b"token=v48070\n")?;
        let middle = "plain log line.\n".repeat(2_200_000);
        w.append(joblog::STDOUT, middle.as_bytes())?;
        w.append(joblog::STDOUT, b"padding.\nsecret: 'v42429'\nend\n")?;
        drop(w);
        let st = joblog::stats(&dir);
        assert_eq!(st.dropped, 0);
        assert!(st.total > 2 * joblog::VIEW_EDGE_BYTES, "fixture must split head and tail regions");

        let res = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("REDACTED".into()),
                context: Some(0),
                max_matches: Some(10),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        let ids: Vec<String> = res.lines.iter().flat_map(|line| placeholders_in(&line.text)).collect();
        assert!(
            ids.contains(&"[REDACTED:0a7bdfff]".to_owned()),
            "head value v48070 must extend its colliding id: {ids:?} {res:?}"
        );
        assert!(
            ids.contains(&"[REDACTED:0a7bce19]".to_owned()),
            "tail value v42429 must extend its colliding id: {ids:?} {res:?}"
        );
        let view = store
            .result("j1", Some(&View { budget: Some(8000), mode: Some(ViewMode::Auto) }))
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert!(
            view.out.view.contains("0a7bdfff") && view.out.view.contains("0a7bce19"),
            "view must resolve head/tail colliding ids together: {:?}",
            view.out.view
        );
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Cut edges / Partial values: open values at a cut end emit
    /// only `[REDACTED:partial]` with no value ID; following lines stay visible
    /// (round 6 cases, including the `bddc` URL password example).
    #[test]
    fn cut_edge_open_values_emit_partial_placeholder() -> std::io::Result<()> {
        let cases: [(&str, &[u8], &[u8]); 3] = [
            ("assign", b"token=\"MARK", b"\"\nend\n"),
            ("bearer", b"Authorization: Bearer \"MARK", b"\"\nend\n"),
            ("url-bddc", b"https://user:MARK", b"@example.test/\nend\n"),
        ];
        for (label, prefix, close) in cases {
            let (store, dir) = test_store(&format!("round6-cut-{label}"), &[])?;
            let mut log = prefix.to_vec();
            let marker = find_bytes(&log, b"MARK");
            log.extend(std::iter::repeat_n(b'x', 66_000));
            log.extend_from_slice(close);
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, &log)?;
            drop(w);

            let page = output_page(&store, marker, 4)?;
            assert_eq!(page.cursor, marker, "{label}: cursor");
            assert_eq!(page.next, marker + 4, "{label}: next");
            assert_eq!(page.data, PARTIAL_PLACEHOLDER, "{label}: cut-edge page must be one partial placeholder");
            assert!(!page.data.contains("bddc"), "{label}: truncated fragment must not masquerade as a value id");
            let after = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("^end$".into()),
                    context: Some(0),
                    max_matches: Some(5),
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(after.matches, 1, "{label}: following line lost: {after:?}");

            let whole = output_page(&store, 0, log.len() as u64)?;
            assert!(!whole.data.contains("MARK"), "{label}: wide page leaked value: {:?}", whole.data);
            assert!(!whole.data.contains("xxxxxxxx"), "{label}: wide page leaked x bytes: {:?}", whole.data);
            assert!(whole.data.contains("end\n"), "{label}: wide page lost following line: {:?}", whole.data);
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §13.2 Cut edges: a 16 MiB head window ending inside an open value
    /// whose closing delimiter is beyond the suffix emits `[REDACTED:partial]`
    /// and keeps following lines visible.
    #[test]
    fn cut_edge_open_values_in_head_window_emit_partial_placeholder() -> std::io::Result<()> {
        let edge = joblog::VIEW_EDGE_BYTES as usize;
        let cases: [(&str, &[u8], &[u8]); 3] = [
            ("assign", b"token=\"MARK", b"\"\nafter_secret\n"),
            ("bearer", b"Authorization: Bearer \"MARK", b"\"\nafter_secret\n"),
            ("url", b"https://user:MARK", b"@example.test/\nafter_secret\n"),
        ];
        for (label, prefix, close) in cases {
            let (store, dir) = test_store(&format!("round6-cut-head-{label}"), &[])?;
            let token = prefix.to_vec();
            let mut w = joblog::Writer::create(&dir)?;
            append_pad(&mut w, edge - token.len())?;
            w.append(joblog::STDOUT, &token)?;
            w.append(joblog::STDOUT, &vec![b'x'; 66_000])?;
            w.append(joblog::STDOUT, close)?;
            let written = edge + 66_000 + close.len();
            let target = edge * 2 + 64 * 1024;
            append_pad(&mut w, target - written)?;
            drop(w);
            let st = joblog::stats(&dir);
            assert_eq!(st.dropped, 0);
            assert!(st.total > 2 * edge as u64);

            for mode in [ViewMode::Head, ViewMode::Auto] {
                let view = store
                    .result("j1", Some(&View { budget: Some(8000), mode: Some(mode) }))
                    .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
                assert!(!view.out.view.contains("MARK"), "{label} view({mode:?}) leaked MARK: {:?}", view.out.view);
                assert!(
                    view.out.view.contains(PARTIAL_PLACEHOLDER),
                    "{label} view({mode:?}) must show a partial placeholder: {:?}",
                    view.out.view
                );
            }
            let probe = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("MARK".into()),
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(probe.matches, 0, "{label}: job.lines probed cut-edge value: {probe:?}");
            let after = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: Some("^after_secret$".into()),
                    context: Some(0),
                    max_matches: Some(5),
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(after.matches, 1, "{label}: following line lost: {after:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §13.2 rule 4 / Partial values: a `job.output` page starting inside
    /// a private key block masks through its END line with `[REDACTED:partial]`
    /// and keeps the following line visible.
    #[test]
    fn rule4_store_page_inside_key_block_is_partial_with_newlines() -> std::io::Result<()> {
        let (store, dir) = test_store("round10-rule4", &[])?;
        let begin = "-----BEGIN RSA PRIVATE KEY-----\n";
        let body = "QUJD\nREVG\n";
        let end = "-----END RSA PRIVATE KEY-----\n";
        let after = "after_secret\n";
        let log = format!("{begin}{body}{end}{after}");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, log.as_bytes())?;
        drop(w);
        let since = begin.len() as u64;
        let page = output_page(&store, since, 1024)?;
        assert_eq!(page.cursor, since);
        assert_eq!(page.next, log.len() as u64);
        assert!(page.data.starts_with(PARTIAL_PLACEHOLDER), "rule 4 page not partial: {:?}", page.data);
        assert!(!page.data.contains("QUJD") && !page.data.contains("REVG"));
        assert!(!page.data.contains("PRIVATE KEY"), "END marker leaked: {:?}", page.data);
        assert!(page.data.contains("after_secret\n"), "following line lost: {:?}", page.data);
        let raw = &log.as_bytes()[since as usize..];
        assert_eq!(
            page.data.matches('\n').count(),
            raw.iter().filter(|&&b| b == b'\n').count(),
            "line break count changed: {:?}",
            page.data
        );
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Lines/Cut edges + §14.4: batch consistency check: short logs
    /// read whole have no cut edges, so every store output path equals
    /// `Redactor::scrub_text`, for Full and RegisteredOnly (`redact:false`).
    #[test]
    fn short_logs_match_scrub_text_including_redact_false() -> std::io::Result<()> {
        let inputs = [
            "",
            "plain text only\nsecond line\n",
            "token=DEMO_SECRET\nend\n",
            "secret=\"quoted value\"\n",
            "Authorization: Bearer abc.def.ghi\n",
            "token=\"DEMO token='x\"\nend\n",
            "token='DEMO secret=\"x'\nend\n",
            "token=\"Authorization: Bearer 'x\" status=ok\nend\n",
            "token=\"foo secret=\" status=ok\nend\n",
            "https://user:demo-pass@example.test/\n",
            "{\"token\":{\"a\":[1,2]},\"x\":1}\n",
            "{\"token\":\"DEMO_SECRET\"}\nend\n",
            "token=v116\nsecret=\"v416\"\nend\n",
            "token='a\\\\b'\ntoken: 'a\\\\b'\nend\n",
        ];
        let redactor = Redactor::new(&[], &[9u8; 32]);
        for (idx, input) in inputs.iter().enumerate() {
            let (store, dir) = test_store(&format!("round10-batch-{idx}"), &[])?;
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, input.as_bytes())?;
            drop(w);
            let expected = redactor.scrub_text("j1", input, Policy::Full);
            let page = output_page(&store, 0, 1024)?;
            assert_eq!(page.data, expected, "input {idx}: job.output mismatch: {input:?}");
            let full = store
                .output(&JobOutputArgs { job: "j1".into(), since: None, max_bytes: None, redact: None }, "admin", true)
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(full.data, expected, "input {idx}: unbounded job.output mismatch: {input:?}");
            let view = store
                .result("j1", Some(&View { budget: Some(100_000), mode: Some(ViewMode::Auto) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(view.out.view, expected, "input {idx}: job.get Auto mismatch: {input:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }

        let secret = "REG_SECRET_0123456789abcdef";
        let registered_inputs =
            [format!("token={secret}\n"), format!("token=pre_{secret}_post\n"), "token=plain\n".to_owned()];
        let redactor = Redactor::new(&[secret.to_owned()], &[9u8; 32]);
        for (idx, input) in registered_inputs.iter().enumerate() {
            let (store, dir) = test_store(&format!("round10-batch-reg-{idx}"), &[secret.to_owned()])?;
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, input.as_bytes())?;
            drop(w);
            let expected_reg = redactor.scrub_text("j1", input, Policy::RegisteredOnly);
            let expected_full = redactor.scrub_text("j1", input, Policy::Full);
            let page = store
                .output(
                    &JobOutputArgs { job: "j1".into(), since: None, max_bytes: None, redact: Some(false) },
                    "admin",
                    true,
                )
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(page.data, expected_reg, "redact:false input {idx} mismatch: {input:?}");
            let full_page = output_page(&store, 0, 1024)?;
            assert_eq!(full_page.data, expected_full, "full input {idx} mismatch: {input:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Spec §13.2 Consistency / Line breaks: the round 10 high-2 five-line
    /// short log keeps every line and matches `scrub_text` byte for byte; the
    /// v70012 control does too.
    #[test]
    fn round10_short_log_collision_keeps_all_lines() -> std::io::Result<()> {
        for (label, first_line) in [("collision", "token=v70011"), ("control", "token=v70012")] {
            let log = format!(
                "{first_line}\ntoken=\"x-----BEGIN PRIVATE KEY-----\"\n{{\"token\":{{\"k\":1}}}}\nvisible_after\nplain_tail\n"
            );
            let (store, dir) = test_store(&format!("round10-short-{label}"), &[])?;
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, log.as_bytes())?;
            drop(w);
            let redactor = Redactor::new(&[], &[9u8; 32]);
            let expected = redactor.scrub_text("j1", &log, Policy::Full);
            assert!(expected.matches('\n').count() == 5, "fixture scrub_text lines: {expected:?}");
            let page = output_page(&store, 0, 200)?;
            assert_eq!(page.cursor, 0);
            assert_eq!(page.next, log.len() as u64);
            assert_eq!(page.data, expected, "{label}: job.output must equal scrub_text");
            assert_eq!(page.data.matches('\n').count(), 5, "{label}: all five lines must remain: {:?}", page.data);
            assert!(page.data.contains("visible_after"), "{label}: visible line lost: {:?}", page.data);
            assert!(page.data.contains("plain_tail"), "{label}: fifth line lost: {:?}", page.data);
            let full = store
                .output(&JobOutputArgs { job: "j1".into(), since: None, max_bytes: None, redact: None }, "admin", true)
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(full.data, expected, "{label}: unbounded job.output must equal scrub_text");
            let view = store
                .result("j1", Some(&View { budget: Some(4000), mode: Some(ViewMode::Auto) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(view.out.view, expected, "{label}: job.get Auto must equal scrub_text");
            let all = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: None,
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(all.lines.len(), 5, "{label}: job.lines must return all five lines: {all:?}");
            assert!(all.gaps.is_empty(), "{label}: job.lines reported spurious gaps: {all:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }
        Ok(())
    }

    /// Round 10 review inputs verbatim (high 2 and medium 4), kept next to the
    /// rewritten fixtures above so the original reproductions stay covered.
    #[test]
    fn round10_original_inputs() -> std::io::Result<()> {
        // High 2: five LF-terminated lines; the v70011 / v70012 pair differs
        // only in whether its 4-hex id collides.
        for (label, first_line) in [("collision", "token=v70011"), ("control", "token=v70012")] {
            let log = format!(
                "{first_line}\ntoken=\"x-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\nvisible_after\n{{\"token\":{{\"k\":1\n"
            );
            let (store, dir) = test_store(&format!("round10-orig-{label}"), &[])?;
            let mut w = joblog::Writer::create(&dir)?;
            w.append(joblog::STDOUT, log.as_bytes())?;
            drop(w);
            let expected = Redactor::new(&[], &[9u8; 32]).scrub_text("j1", &log, Policy::Full);
            let page = output_page(&store, 0, 200)?;
            assert_eq!(page.next, log.len() as u64, "{label}");
            // Same spans and IDs as scrub_text; multi-line spans keep their
            // LFs after the placeholder (spec §13.2 Line breaks).
            assert_eq!(placeholders_in(&page.data), placeholders_in(&expected), "{label}: {:?}", page.data);
            assert_eq!(page.data.matches('\n').count(), 5, "{label}: {:?}", page.data);
            assert!(page.data.contains("\nvisible_after\n"), "{label}: {:?}", page.data);
            assert!(!page.data.contains("PRIVATE") && !page.data.contains("\"k\""), "{label}: {:?}", page.data);
            let view = store
                .result("j1", Some(&View { budget: Some(4000), mode: Some(ViewMode::Auto) }))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(view.out.view, page.data, "{label}: job.get Auto must equal the page");
            let lines = store
                .lines(&JobLinesArgs {
                    job: "j1".into(),
                    from: None,
                    to: None,
                    grep: None,
                    context: None,
                    max_matches: None,
                    budget: None,
                })
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            assert_eq!(lines.lines.len(), 5, "{label}: {lines:?}");
            assert!(lines.lines.iter().any(|l| l.text == "visible_after"), "{label}: {lines:?}");
            assert!(lines.gaps.is_empty(), "{label}: {lines:?}");
            let _ = std::fs::remove_dir_all(&store.state_dir);
        }

        // Medium 4: head BEGIN line, 2.2M filler lines, tail v42429 plus an
        // unclosed JSON END line; no `token=v37`.
        let (store, dir) = test_store_with_host_key("round10-orig-v42429", &[], derive_host_key(b"test"))?;
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, b"token=\"-----BEGIN PRIVATE KEY-----\"\n")?;
        w.append(joblog::STDOUT, "plain log line.\n".repeat(2_200_000).as_bytes())?;
        w.append(joblog::STDOUT, b"padding.\nsecret: 'v42429'\n")?;
        w.append(joblog::STDOUT, b"{\"token\":{\"k\":\"-----END PRIVATE KEY-----\n")?;
        drop(w);
        assert!(joblog::stats(&dir).total > 2 * joblog::VIEW_EDGE_BYTES);
        let res = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("REDACTED".into()),
                context: Some(0),
                max_matches: Some(10),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        let first = res.lines.iter().find(|l| l.n == 1).map(|l| placeholders_in(&l.text));
        let second = res.lines.iter().find(|l| l.n == 2_200_003).map(|l| placeholders_in(&l.text));
        assert_eq!(first, Some(vec!["[REDACTED:0a7bc0fb]".to_owned()]), "{res:?}");
        assert_eq!(second, Some(vec!["[REDACTED:0a7bce19]".to_owned()]), "{res:?}");
        let view = store
            .result("j1", Some(&View { budget: Some(8000), mode: Some(ViewMode::Auto) }))
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert!(view.out.view.contains("0a7bc0fb") && view.out.view.contains("0a7bce19"), "{:?}", view.out.view);
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Known limit counterpart: a multi-line JSON sensitive field
    /// whose name is inside the 64 KiB prefix context is still masked.
    #[test]
    fn multiline_json_field_within_context_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("round10-json-within-context", &[])?;
        let pad = "pad log line 0123456789\n".repeat(4_000);
        let log = format!("{pad}{{\"token\":[\n{}\"DEMO_SECRET\"\n]}}\nend\n", "\"0\",\n".repeat(100));
        let marker = find_bytes(log.as_bytes(), b"DEMO");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, log.as_bytes())?;
        drop(w);
        let page = output_page(&store, marker, 4)?;
        assert_eq!(page.cursor, marker);
        assert_eq!(page.next, marker + 4);
        assert!(!page.data.contains("DEMO"), "JSON value leaked: {:?}", page.data);
        assert!(
            is_single_placeholder(&page.data),
            "in-context JSON value page must be one complete placeholder: {:?}",
            page.data
        );
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("DEMO".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed in-context JSON secret: {probe:?}");
        let after = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("^end$".into()),
                context: Some(0),
                max_matches: Some(5),
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(after.matches, 1, "following line lost: {after:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Known limit: a nested JSON root sub-object whose sensitive
    /// field name is beyond the 64 KiB context is masked once P2-12 carries
    /// non-plaintext structure state with the log snapshot.
    #[test]
    fn known_limit_nested_json_root_subobject_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("known-limit-nested-root", &[])?;
        let mut log = b"{\"token\":[".to_vec();
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"\n{\"x\":\"MARK\"}");
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"]}\nend\n");
        let marker = find_bytes(&log, b"MARK");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);
        let page = output_page(&store, marker, 4)?;
        assert_eq!(page.cursor, marker);
        assert_eq!(page.next, marker + 4);
        assert!(!page.data.contains("MARK"), "nested root value leaked: {:?}", page.data);
        assert!(is_partial_placeholder(&page.data), "nested root page must be partial: {:?}", page.data);
        let probe = store
            .lines(&JobLinesArgs {
                job: "j1".into(),
                from: None,
                to: None,
                grep: Some("MARK".into()),
                context: None,
                max_matches: None,
                budget: None,
            })
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(probe.matches, 0, "job.lines probed nested root value: {probe:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §13.2 Known limit (round 10 high 1): a window containing only a
    /// numeric token of a sensitive JSON array is masked once P2-12 carries
    /// non-plaintext structure state with the log snapshot.
    #[test]
    fn known_limit_numeric_window_in_sensitive_array_is_masked() -> std::io::Result<()> {
        let (store, dir) = test_store("known-limit-numeric-window", &[])?;
        let mut log = b"{\"token\":[".to_vec();
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"\n-123456.78");
        log.extend(std::iter::repeat_n(b' ', 66_000));
        log.extend_from_slice(b"]}\nend\n");
        let marker = find_bytes(&log, b"-123456.78");
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);
        let page = output_page(&store, marker, 10)?;
        assert_eq!(page.cursor, marker);
        assert_eq!(page.next, marker + 10);
        assert!(!page.data.contains("123456"), "numeric JSON value leaked: {:?}", page.data);
        assert!(is_partial_placeholder(&page.data), "numeric JSON page must be partial: {:?}", page.data);
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    #[test]
    fn normal_job_output_incomplete_propagates_to_result() -> std::io::Result<()> {
        let (store, dir) = test_store("normal-job-output-incomplete", &[])?;
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, b"partial output\n")?;
        drop(w);

        let incomplete_exit = ych_platform::ExitInfo {
            code: Some(0),
            signal: None,
            timed_out: false,
            end_ms: 2_000,
            error: None,
            stopped: None,
            output_incomplete: true,
        };
        ych_platform::write_json_atomic(&dir.join(ych_platform::EXIT_FILE), &incomplete_exit)?;
        let res = store.result("j1", None).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(res.state, JobState::Exited);
        assert_eq!(res.out.incomplete, Some(true));

        let complete_exit = ych_platform::ExitInfo { output_incomplete: false, ..incomplete_exit };
        ych_platform::write_json_atomic(&dir.join(ych_platform::EXIT_FILE), &complete_exit)?;
        let res = store.result("j1", None).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        assert_eq!(res.out.incomplete, None);

        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }
}
