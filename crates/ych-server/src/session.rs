//! Durable sessions and sticky state (spec §10).
//!
//! A session is a small JSON record in `state_dir/sessions/sessions.json`:
//! name, generation, cwd, shell, captured base environment and the environment
//! overrides/removals against that base. Every operation re-reads the file
//! under one lock and writes atomically, so sessions survive daemon restarts
//! and concurrent patches apply in last-writer-wins order. State is only ever
//! derived from the durable file (ADR-0005).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use ych_platform::shellwrap::{self, Capture};
use ych_proto::{ErrorBody, ErrorCode, SessionCloseResult, SessionListResult, SessionResult, SessionSetArgs, Sticky};

type ApiResult<T> = Result<T, ErrorBody>;

/// Bound on the one-time login environment capture (spec §10).
const LOGIN_CAPTURE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ENV_CAPTURE: usize = 4 * 1024 * 1024;

/// The user's home directory, with the same fallback as `exec` (spec §12).
pub fn home_dir() -> PathBuf {
    home::home_dir().unwrap_or_else(|| PathBuf::from("/"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionRecord {
    name: String,
    /// Identifies this session instance. A pending sticky update from a job
    /// launched against another instance (closed, or replaced by the same
    /// name) MUST NOT modify the current record.
    generation: String,
    cwd: String,
    shell: String,
    base_env: BTreeMap<String, String>,
    #[serde(default)]
    overrides: BTreeMap<String, Option<String>>,
}

/// What an exec needs from a session at launch time.
#[derive(Debug, Clone)]
pub struct ExecSession {
    pub name: String,
    pub generation: String,
    pub shell: String,
    pub cwd: String,
    pub base_env: BTreeMap<String, String>,
    pub overrides: BTreeMap<String, Option<String>>,
}

/// Launch state needed to merge an `sh` job's capture back into its session.
#[derive(Debug, Clone)]
pub struct StickyContext {
    pub session: String,
    pub generation: String,
    pub launch_cwd: String,
    pub launch_env: BTreeMap<String, String>,
    pub job_dir: PathBuf,
}

/// Result of spawning a job: its id and, for `sh`, the launch context used by
/// the original exec wait to commit sticky changes.
#[derive(Debug, Clone)]
pub struct ExecStart {
    pub job: String,
    pub sticky: Option<StickyContext>,
}

#[derive(Debug)]
pub struct SessionStore {
    file: PathBuf,
    lock: Mutex<()>,
    seq: AtomicU64,
}

impl SessionStore {
    pub fn new(state_dir: &Path) -> std::io::Result<Self> {
        let dir = state_dir.join("sessions");
        std::fs::create_dir_all(&dir)?;
        Ok(SessionStore { file: dir.join("sessions.json"), lock: Mutex::new(()), seq: AtomicU64::new(0) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn load(&self) -> ApiResult<BTreeMap<String, SessionRecord>> {
        match std::fs::read(&self.file) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| internal(format!("session store is unreadable: {e}")))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(internal(format!("cannot read session store: {e}"))),
        }
    }

    fn save(&self, sessions: &BTreeMap<String, SessionRecord>) -> ApiResult<()> {
        let bytes = serde_json::to_vec(sessions).map_err(|e| internal(e.to_string()))?;
        let tmp = self.file.with_extension("tmp");
        write_private(&tmp, &bytes).map_err(|e| internal(format!("cannot write session store: {e}")))?;
        std::fs::rename(&tmp, &self.file).map_err(|e| internal(format!("cannot replace session store: {e}")))?;
        Ok(())
    }

    fn next_generation(&self) -> String {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        format!("{nanos:x}-{:x}-{seq:x}", std::process::id())
    }

    /// `session.open`: create if absent, otherwise return the existing snapshot.
    pub async fn open(&self, name: &str, shell: &str, home: &Path) -> ApiResult<SessionResult> {
        Ok(snapshot(&self.open_record(name, shell, home).await?))
    }

    /// Open the session used by an exec (auto-creating it if absent).
    pub async fn session_for_exec(&self, name: &str, shell: &str, home: &Path) -> ApiResult<ExecSession> {
        let rec = self.open_record(name, shell, home).await?;
        Ok(ExecSession {
            name: rec.name,
            generation: rec.generation,
            shell: rec.shell,
            cwd: rec.cwd,
            base_env: rec.base_env,
            overrides: rec.overrides,
        })
    }

    async fn open_record(&self, name: &str, shell: &str, home: &Path) -> ApiResult<SessionRecord> {
        validate_name(name)?;
        {
            let _guard = self.lock();
            let map = self.load()?;
            if let Some(rec) = map.get(name) {
                return Ok(rec.clone());
            }
        }
        // Capture outside the lock: a concurrent open may win, and the winner's
        // record (and base environment) is kept.
        let captured = if ych_platform::os::login_environment() { capture_login_env(home).await } else { None };
        let base_env = fold_base_env(captured.unwrap_or_else(|| std::env::vars().collect()));
        let _guard = self.lock();
        let mut map = self.load()?;
        if let Some(rec) = map.get(name) {
            return Ok(rec.clone());
        }
        let record = SessionRecord {
            name: name.to_owned(),
            generation: self.next_generation(),
            cwd: home.display().to_string(),
            shell: shell.to_owned(),
            base_env,
            overrides: BTreeMap::new(),
        };
        map.insert(name.to_owned(), record.clone());
        self.save(&map)?;
        Ok(record)
    }

    pub fn get(&self, name: &str) -> ApiResult<SessionResult> {
        validate_name(name)?;
        let _guard = self.lock();
        let map = self.load()?;
        map.get(name).map(snapshot).ok_or_else(|| not_found(name))
    }

    pub fn set(&self, args: &SessionSetArgs, home: &Path) -> ApiResult<SessionResult> {
        validate_name(&args.name)?;
        let _guard = self.lock();
        let mut map = self.load()?;
        if !map.contains_key(&args.name) {
            return Err(not_found(&args.name));
        }
        // Validate the whole patch before touching the record: set is atomic.
        let new_cwd = match &args.cwd {
            Some(cwd) => Some(resolve_cwd(cwd, home)?.display().to_string()),
            None => None,
        };
        if let Some(env) = &args.env {
            for (k, v) in env {
                validate_env_key(k)?;
                if let Some(v) = v
                    && v.contains('\0')
                {
                    return Err(bad_request(format!("environment value for {k:?} contains NUL")));
                }
            }
        }
        let Some(rec) = map.get_mut(&args.name) else {
            return Err(not_found(&args.name));
        };
        if let Some(cwd) = new_cwd {
            rec.cwd = cwd;
        }
        if let Some(env) = &args.env {
            for (k, v) in env {
                let name = ych_platform::hostenv::name(k);
                apply_override(&mut rec.overrides, &rec.base_env, &name, v.clone());
            }
        }
        let result = snapshot(rec);
        self.save(&map)?;
        Ok(result)
    }

    pub fn list(&self) -> ApiResult<SessionListResult> {
        let _guard = self.lock();
        let map = self.load()?;
        Ok(SessionListResult {
            sessions: map.values().map(snapshot).collect(),
            untrusted: vec!["sessions[].cwd".into(), "sessions[].env".into()],
        })
    }

    pub fn close(&self, name: &str) -> ApiResult<SessionCloseResult> {
        validate_name(name)?;
        let _guard = self.lock();
        let mut map = self.load()?;
        let closed = map.remove(name).is_some();
        if closed {
            self.save(&map)?;
        }
        Ok(SessionCloseResult { closed })
    }

    /// Merge a completed `sh` job's capture into its session (spec §10).
    ///
    /// Must only be called for the job's original exec wait. Returns `None`
    /// when the capture is missing/invalid, when nothing changed, or when the
    /// session was closed or replaced since launch.
    pub fn commit_sticky(&self, ctx: &StickyContext) -> Option<Sticky> {
        let capture = shellwrap::read_capture(&ctx.job_dir);
        // The capture holds full environment values; remove it once read,
        // whether or not a sticky update is committed (spec §14.1).
        let _ = std::fs::remove_file(shellwrap::sticky_path(&ctx.job_dir));
        let capture = capture?;
        let cwd_update = sticky_cwd(&capture, &ctx.launch_cwd);
        let env_updates = env_delta(&capture, &ctx.launch_env);
        if cwd_update.is_none() && env_updates.is_empty() {
            return None;
        }
        let _guard = self.lock();
        let mut map = self.load().ok()?;
        let rec = map.get_mut(&ctx.session)?;
        // A late update MUST NOT recreate a closed session or modify a
        // replacement with the same name (spec §10).
        if rec.generation != ctx.generation {
            return None;
        }
        // The first wait consumes the job's capture once, so an idempotency
        // replay can never reapply stale changes over a later session state.
        match std::fs::OpenOptions::new().write(true).create_new(true).open(ctx.job_dir.join("sticky.applied")) {
            Ok(_) => {}
            Err(_) => return None,
        }
        let mut changed = false;
        if let Some(cwd) = cwd_update
            && rec.cwd != cwd
        {
            rec.cwd = cwd;
            changed = true;
        }
        let mut changed_env = Vec::new();
        {
            let SessionRecord { base_env, overrides, .. } = &mut *rec;
            for (name, patch) in env_updates {
                let desired = normalize_patch(base_env, &name, patch);
                if overrides.get(&name).cloned() != desired {
                    match desired {
                        None => {
                            overrides.remove(&name);
                        }
                        Some(delta) => {
                            overrides.insert(name.clone(), delta);
                        }
                    }
                    changed_env.push(name);
                    changed = true;
                }
            }
        }
        if !changed {
            return None;
        }
        let sticky = Sticky { cwd: rec.cwd.clone(), env: changed_env };
        self.save(&map).ok()?;
        Some(sticky)
    }
}

fn snapshot(rec: &SessionRecord) -> SessionResult {
    SessionResult {
        name: rec.name.clone(),
        cwd: rec.cwd.clone(),
        shell: rec.shell.clone(),
        env: rec.overrides.keys().cloned().collect(),
        untrusted: vec!["cwd".into(), "env".into()],
    }
}

fn validate_name(name: &str) -> ApiResult<()> {
    if name.is_empty() {
        return Err(bad_request("session name must not be empty"));
    }
    if name.contains(['/', '\\', '\0']) || name == "." || name == ".." {
        return Err(bad_request("session name is an opaque name, not a path"));
    }
    Ok(())
}

fn validate_env_key(k: &str) -> ApiResult<()> {
    if k.is_empty() || k.contains(['=', '\0']) {
        return Err(bad_request(format!("invalid environment variable name {k:?}")));
    }
    Ok(())
}

fn resolve_cwd(cwd: &str, home: &Path) -> ApiResult<PathBuf> {
    let path = home.join(cwd); // absolute paths replace `home`
    if !path.is_dir() {
        return Err(bad_request(format!("cwd is not a directory: {}", path.display())));
    }
    Ok(path)
}

/// Store a delta entry for `k` relative to the captured base environment, or
/// drop it when the resulting value matches the base. Listing only names
/// overridden or removed is then exact.
fn normalize_patch(base: &BTreeMap<String, String>, k: &str, patch: Option<String>) -> Option<Option<String>> {
    match patch {
        Some(v) if base.get(k) == Some(&v) => None,
        None if !base.contains_key(k) => None,
        other => Some(other),
    }
}

fn apply_override(
    overrides: &mut BTreeMap<String, Option<String>>,
    base: &BTreeMap<String, String>,
    k: &str,
    patch: Option<String>,
) {
    match normalize_patch(base, k, patch) {
        None => {
            overrides.remove(k);
        }
        Some(delta) => {
            overrides.insert(k.to_owned(), delta);
        }
    }
}

/// Fold the base environment the way sessions store it: variable names
/// through `hostenv::name`, hidden `=` entries dropped (spec §12.3).
fn fold_base_env(env: BTreeMap<String, String>) -> BTreeMap<String, String> {
    env.into_iter()
        .filter(|(k, _)| !ych_platform::hostenv::hidden(k))
        .map(|(k, v)| (ych_platform::hostenv::name(&k).into_owned(), v))
        .collect()
}

/// Shell-managed variables that are not user environment changes.
fn ignored_env_var(name: &str) -> bool {
    matches!(name, "" | "_" | "PWD" | "OLDPWD" | "SHLVL" | "PS1" | "PS2")
        || name.starts_with("BASH_FUNC_")
        || ych_platform::hostenv::ignored(name)
}

fn sticky_cwd(capture: &Capture, launch_cwd: &str) -> Option<String> {
    if capture.cwd.contains('\0') {
        return None;
    }
    let cwd = ych_platform::hostenv::capture_cwd(&capture.cwd);
    if cwd == launch_cwd {
        return None;
    }
    Path::new(&cwd).is_dir().then_some(cwd)
}

fn env_delta(capture: &Capture, launch: &BTreeMap<String, String>) -> BTreeMap<String, Option<String>> {
    let captured: BTreeMap<String, String> =
        capture.env.iter().map(|(k, v)| (ych_platform::hostenv::name(k).into_owned(), v.clone())).collect();
    let mut delta = BTreeMap::new();
    for (k, v) in &captured {
        if ignored_env_var(k) || validate_env_key(k).is_err() || v.contains('\0') {
            continue;
        }
        if launch.get(k) != Some(v) {
            delta.insert(k.clone(), Some(v.clone()));
        }
    }
    for k in launch.keys() {
        let name = ych_platform::hostenv::name(k);
        if ignored_env_var(&name) || validate_env_key(&name).is_err() {
            continue;
        }
        if !captured.contains_key(name.as_ref()) {
            delta.insert(name.into_owned(), None);
        }
    }
    delta
}

/// The shell whose login files set up the account's environment.
#[cfg(not(target_os = "macos"))]
fn login_shell() -> String {
    "bash".into()
}

/// On macOS accounts use zsh unless told otherwise; Homebrew and others put
/// their PATH into `~/.zprofile`, which bash does not read.
#[cfg(target_os = "macos")]
fn login_shell() -> String {
    std::env::var("SHELL").ok().filter(|s| s.ends_with("/bash")).unwrap_or_else(|| "/bin/zsh".into())
}

/// Capture the login environment once with `bash -lc 'env -0'`, bounded by
/// `LOGIN_CAPTURE_TIMEOUT`. Returns `None` on any failure so the caller can
/// fall back to the daemon environment.
async fn capture_login_env(home: &Path) -> Option<BTreeMap<String, String>> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;

    let mut cmd = tokio::process::Command::new(login_shell());
    cmd.arg("-lc").arg("env -0").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
    if home.is_dir() {
        cmd.current_dir(home);
    }
    ych_platform::os::own_group(cmd.as_std_mut());
    let mut child = cmd.spawn().ok()?;
    let pid = child.id();
    let mut stdout = child.stdout.take()?;
    let reaped = std::sync::atomic::AtomicBool::new(false);
    let work = async {
        let mut buf = Vec::new();
        let mut limited = (&mut stdout).take(MAX_ENV_CAPTURE as u64 + 1);
        let read = limited.read_to_end(&mut buf);
        let wait = async {
            let status = child.wait().await;
            reaped.store(true, Ordering::SeqCst);
            status
        };
        let (read, status) = tokio::join!(read, wait);
        match (read, status) {
            (Ok(_), Ok(status)) => Some((buf, status)),
            _ => None,
        }
    };
    match tokio::time::timeout(LOGIN_CAPTURE_TIMEOUT, work).await {
        Ok(Some((buf, status))) if status.success() && buf.len() <= MAX_ENV_CAPTURE => parse_env_zero(&buf),
        Ok(_) => None,
        Err(_) => {
            if let Some(pid) = pid
                && !reaped.load(Ordering::SeqCst)
            {
                // Kill the group while the child is still unreaped, so the
                // group cannot have been reused; then make sure the child dies.
                let _ = ych_platform::os::kill_group(pid);
                let _ = child.start_kill();
            }
            None
        }
    }
}

fn parse_env_zero(bytes: &[u8]) -> Option<BTreeMap<String, String>> {
    let mut env = BTreeMap::new();
    if bytes.is_empty() {
        return Some(env);
    }
    if bytes.last() != Some(&0) {
        return None;
    }
    for entry in bytes[..bytes.len() - 1].split(|&b| b == 0) {
        if entry.is_empty() {
            return None;
        }
        let eq = entry.iter().position(|&b| b == b'=')?;
        let name = std::str::from_utf8(&entry[..eq]).ok()?;
        if name.is_empty() {
            return None;
        }
        let value = std::str::from_utf8(&entry[eq + 1..]).ok()?;
        env.insert(name.to_owned(), value.to_owned());
    }
    Some(env)
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(bytes)?;
        f.sync_all()
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
    }
}

fn bad_request(msg: impl Into<String>) -> ErrorBody {
    ErrorBody::new(ErrorCode::BadRequest, msg)
}

fn not_found(name: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::NotFound, format!("unknown session {name:?}"))
}

fn internal(msg: impl Into<String>) -> ErrorBody {
    ErrorBody::new(ErrorCode::Internal, msg)
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
