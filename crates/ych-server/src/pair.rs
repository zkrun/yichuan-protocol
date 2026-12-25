//! Pairing (spec §6.7, ADR-0020): an unknown client registers the credential
//! it calls with, once, using a code that the owner made on this host.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request};
use ych_auth::{AuthorizedClient, Role, bearer};
use ych_proto::{ErrorBody, ErrorCode, PairArgs};

use crate::jobs::ApiResult;
use crate::{Resp, State, hostid, lockdown, parse, reply};

const MAX_BODY: usize = 4 * 1024;
const BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// What an unknown client authenticated its request with.
pub(crate) enum Credential {
    /// Certificate fingerprint; TLS has proven possession of the key.
    Key(String),
    Token(String),
}

/// The files `pair` changes, and the last valid list of key clients.
#[derive(Debug)]
pub(crate) struct Pairing {
    clients_file: PathBuf,
    tokens_file: PathBuf,
    clients: RwLock<Vec<AuthorizedClient>>,
}

impl Pairing {
    pub(crate) fn new(clients_file: PathBuf, tokens_file: PathBuf, clients: Vec<AuthorizedClient>) -> Self {
        Self { clients_file, tokens_file, clients: RwLock::new(clients) }
    }

    /// The client with this key (spec §6.5). Read from the file at each
    /// request, so that a new or revoked entry counts at once. While the file
    /// is unreadable or invalid the last valid list stays in force: a slip in
    /// an editor must not lock everyone out.
    pub(crate) async fn identify(&self, fingerprint: &str) -> Option<AuthorizedClient> {
        let read = match tokio::fs::read_to_string(&self.clients_file).await {
            Ok(text) => crate::authorized_clients(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        };
        match read {
            Ok(clients) => *self.clients.write().unwrap_or_else(|e| e.into_inner()) = clients,
            Err(e) => eprintln!("ychd: {}: {e:#}; the last valid list stays in force", self.clients_file.display()),
        }
        let clients = self.clients.read().unwrap_or_else(|e| e.into_inner());
        clients.iter().find(|c| c.fingerprint == fingerprint).cloned()
    }

    /// Work out the change while the code is still unused, so that a broken
    /// file or a known credential does not cost one.
    fn plan(&self, credential: &Credential, name: &str, role: Role) -> Result<Plan> {
        let role_name = if role == Role::Admin { "admin" } else { "ro" };
        Ok(match credential {
            Credential::Key(fingerprint) => {
                let text = read_or_empty(&self.clients_file)?;
                let listed = ych_auth::parse_authorized_clients(&text)?;
                if listed.iter().any(|c| c.fingerprint == *fingerprint) {
                    Plan::Listed
                } else {
                    let line = format!("{fingerprint} name={name} role={role_name}");
                    Plan::Add { file: self.clients_file.clone(), text: with_line(text, &line) }
                }
            }
            Credential::Token(token) => {
                let text = read_or_empty(&self.tokens_file)?;
                bearer::parse_tokens(&text)?;
                let line = format!("sha256:{} name={name} role={role_name}", bearer::hash(token));
                Plan::Add { file: self.tokens_file.clone(), text: with_line(text, &line) }
            }
        })
    }
}

enum Plan {
    /// The key was added to the file since this request was authenticated.
    Listed,
    /// Write `text` to `file`.
    Add { file: PathBuf, text: String },
}

fn read_or_empty(path: &Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn with_line(mut text: String, line: &str) -> String {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(line);
    text.push('\n');
    text
}

fn codes_file(state_dir: &Path) -> PathBuf {
    state_dir.join("pairings")
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `ych_` + 52 base32 characters (spec §6.6), for tokens and pairing secrets.
pub fn is_token(s: &str) -> bool {
    s.strip_prefix("ych_").is_some_and(|b| b.len() == 52 && b.bytes().all(|c| matches!(c, b'a'..=b'z' | b'2'..=b'7')))
}

/// Replace `path` with `contents`, readable by this account only. A symbolic
/// link stays one; its target is replaced.
pub fn write_atomic_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    let target = if path.is_symlink() { std::fs::canonicalize(path)? } else { path.to_owned() };
    let path = target.as_path();
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let tmp = dir.join(format!(".ych-tmp-{}-{nanos}", std::process::id()));
    let res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.write(true).create_new(true).open(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        // The removal of a used code must survive a power loss (spec §6.7).
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.with_context(|| format!("write {}", path.display()))
}

/// Held while the codes, tokens or client list change, by the daemon and by
/// the host-local commands. Released on drop; waits at most one second.
#[derive(Debug)]
pub struct Lock(#[allow(dead_code)] File);

pub fn lock(state_dir: &Path) -> Result<Lock> {
    std::fs::create_dir_all(state_dir)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state_dir.join("pairings.lock"))
        .context("open pairings.lock")?;
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Lock(file)),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(std::fs::TryLockError::WouldBlock) => bail!("another change to the credentials is in progress"),
            Err(std::fs::TryLockError::Error(e)) => return Err(e).context("lock pairings.lock"),
        }
    }
}

/// Entries that can still be used, as file text without the hash `except`.
fn live_codes(entries: &[bearer::TokenEntry], now: u64, except: Option<&str>) -> String {
    let mut text = String::new();
    for e in entries {
        let Some(expires) = e.expires.filter(|t| now < *t) else { continue };
        if except == Some(e.sha256.as_str()) {
            continue;
        }
        let role = if e.role == Role::Admin { "admin" } else { "ro" };
        text.push_str(&format!("sha256:{} name={} role={role} expires={expires}\n", e.sha256, e.name));
    }
    text
}

/// Host-local (`ych pair`): make a code for one new client; returns its secret.
pub fn issue(state_dir: &Path, name: &str, role: Role, valid: Duration) -> Result<String> {
    ensure!(
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "invalid client name {name:?}"
    );
    let secret = bearer::generate()?;
    let _lock = lock(state_dir)?;
    let file = codes_file(state_dir);
    let mut entries = bearer::parse_tokens(&read_or_empty(&file)?)?;
    let now = now();
    entries.push(bearer::TokenEntry {
        sha256: bearer::hash(&secret),
        name: name.to_owned(),
        role,
        expires: Some(now.saturating_add(valid.as_secs())),
    });
    write_atomic_private(&file, &live_codes(&entries, now, None))?;
    Ok(secret)
}

/// Who can use this host, or could with an unused code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// `key`, `token` or `code`.
    pub kind: &'static str,
    /// Fingerprint, or hash of the token or code, as in the file.
    pub id: String,
    pub name: String,
    pub role: Role,
    pub expires: Option<u64>,
}

impl Access {
    fn key(c: AuthorizedClient) -> Self {
        Self { kind: "key", id: c.fingerprint, name: c.name, role: c.role, expires: None }
    }

    fn hashed(kind: &'static str, e: bearer::TokenEntry) -> Self {
        Self { kind, id: format!("sha256:{}", e.sha256), name: e.name, role: e.role, expires: e.expires }
    }

    /// By name, or by the first characters of the id: `SHA256:` or `sha256:`
    /// and at least eight more.
    fn is(&self, who: &str) -> bool {
        self.name == who || (who.len() >= 15 && self.id.starts_with(who))
    }
}

/// `authorized_clients`, `tokens` and the unused codes, each with its parser.
type AccessFile = (PathBuf, fn(&str) -> Result<Vec<Access>>);

fn access_files(cfg: &crate::DaemonConfig) -> [AccessFile; 3] {
    [
        (cfg.authorized_clients.clone(), |t| {
            Ok(ych_auth::parse_authorized_clients(t)?.into_iter().map(Access::key).collect())
        }),
        (cfg.tokens_path(), |t| Ok(bearer::parse_tokens(t)?.into_iter().map(|e| Access::hashed("token", e)).collect())),
        (codes_file(&cfg.state_dir), |t| {
            Ok(bearer::parse_tokens(t)?.into_iter().map(|e| Access::hashed("code", e)).collect())
        }),
    ]
}

/// Host-local (`ych clients`). Expired codes are left out.
pub fn list(cfg: &crate::DaemonConfig) -> Result<Vec<Access>> {
    let mut all = Vec::new();
    for (path, parse) in access_files(cfg) {
        all.extend(parse(&read_or_empty(&path)?).with_context(|| path.display().to_string())?);
    }
    all.retain(|a| a.kind != "code" || a.expires.is_some_and(|t| now() < t));
    Ok(all)
}

/// Host-local (`ych revoke`): remove every entry of `who`; returns them. The
/// daemon refuses them from the next request on (spec §6.5, §6.6).
pub fn revoke(cfg: &crate::DaemonConfig, who: &str) -> Result<Vec<Access>> {
    let _lock = lock(&cfg.state_dir)?;
    // Codes first: whoever holds one could otherwise come back in between.
    let mut files = access_files(cfg);
    files.reverse();
    let mut removed = Vec::new();
    for (path, parse) in files {
        let text = read_or_empty(&path)?;
        parse(&text).with_context(|| path.display().to_string())?;
        let mut kept = String::new();
        let before = removed.len();
        for line in text.lines() {
            // One entry per line at most; none in comments and blank lines.
            match parse(line)?.pop() {
                Some(entry) if entry.is(who) => removed.push(entry),
                _ => kept = with_line(kept, line),
            }
        }
        if removed.len() > before {
            write_atomic_private(&path, &kept)?;
        }
    }
    Ok(removed)
}

/// This host's id, for the code (spec §8). Absent before the first start.
pub fn host_id(state_dir: &Path) -> Option<String> {
    hostid::get(state_dir)
}

fn find(state_dir: &Path, secret: &str) -> ApiResult<(Vec<bearer::TokenEntry>, bearer::TokenEntry)> {
    let entries = read_or_empty(&codes_file(state_dir)).and_then(|t| bearer::parse_tokens(&t)).map_err(|e| {
        eprintln!("ychd: cannot read pairing codes: {e:#}");
        ErrorBody::new(ErrorCode::Internal, "cannot read pairing codes")
    })?;
    // An entry without an expiry is not one of ours; never accept it.
    match bearer::verify(&entries, secret, now()).filter(|e| e.expires.is_some()).cloned() {
        Some(entry) => Ok((entries, entry)),
        None => Err(ErrorBody::new(ErrorCode::Unauthorized, "invalid, used or expired pairing code")),
    }
}

fn redeem(state: &State, headers: &hyper::HeaderMap, credential: &Credential, secret: &str) -> ApiResult<()> {
    // Without the lock first, so that guesses cannot hold it.
    find(&state.state_dir, secret)?;
    if let Credential::Token(token) = credential
        && !is_token(token)
    {
        return Err(ErrorBody::new(ErrorCode::BadRequest, "the bearer token to register is malformed"));
    }
    let _lock = lock(&state.state_dir).map_err(|e| ErrorBody::new(ErrorCode::Unavailable, format!("{e:#}")))?;
    let (entries, entry) = find(&state.state_dir, secret)?;
    hostid::check(&state.state_dir, headers)?;
    if lockdown::is_locked(&state.state_dir) {
        return Err(ErrorBody::new(ErrorCode::Locked, "host is in lockdown; unlock on the host"));
    }
    let internal = |what: &str, e: anyhow::Error| {
        eprintln!("ychd: pairing: {what}: {e:#}");
        ErrorBody::new(ErrorCode::Internal, what)
    };
    let plan = state
        .pairing
        .plan(credential, &entry.name, entry.role)
        .map_err(|e| internal("cannot read the registered clients", e))?;
    let Plan::Add { file, text } = plan else {
        return Err(ErrorBody::new(ErrorCode::Exists, "this credential is already registered"));
    };
    // Used up before it has any effect: a crash here costs a new code.
    write_atomic_private(&codes_file(&state.state_dir), &live_codes(&entries, now(), Some(&entry.sha256)))
        .map_err(|e| internal("cannot use up the pairing code", e))?;
    write_atomic_private(&file, &text).map_err(|e| internal("cannot store the new credential; make a new code", e))?;
    match credential {
        Credential::Key(fingerprint) => eprintln!("ychd: paired client {} ({fingerprint})", entry.name),
        Credential::Token(_) => eprintln!("ychd: paired client {} (bearer token)", entry.name),
    }
    Ok(())
}

pub(crate) fn is_pair(req: &Request<Incoming>) -> bool {
    req.method() == Method::POST && req.uri().path() == "/v1/pair" && req.uri().query().is_none()
}

/// `pair` from an unknown client. The caller closes the connection after it.
pub(crate) async fn handle(state: &std::sync::Arc<State>, credential: Credential, req: Request<Incoming>) -> Resp {
    let (head, body) = req.into_parts();
    let body = match tokio::time::timeout(BODY_TIMEOUT, Limited::new(body, MAX_BODY).collect()).await {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
            return reply::<()>(Err(ErrorBody::new(ErrorCode::TooLarge, "request body too large")));
        }
        _ => return reply::<()>(Err(ErrorBody::new(ErrorCode::BadRequest, "unreadable request body"))),
    };
    let args: PairArgs = match parse(&body) {
        Ok(args) => args,
        // serde's message may quote the body; the code must not come back.
        Err(_) => return reply::<()>(Err(ErrorBody::new(ErrorCode::BadRequest, "expected {\"code\": \"…\"}"))),
    };
    let shared = std::sync::Arc::clone(state);
    let done = tokio::task::spawn_blocking(move || redeem(&shared, &head.headers, &credential, &args.code)).await;
    match done {
        Ok(Ok(())) => reply(Ok(crate::whoami(state))),
        Ok(Err(e)) => reply::<()>(Err(e)),
        Err(_) => reply::<()>(Err(ErrorBody::new(ErrorCode::Internal, "pairing failed"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn clients_follow_the_file() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ych-clients-{}-{}", std::process::id(), now()));
        std::fs::create_dir_all(&dir)?;
        let file = dir.join("authorized_clients");
        let (a, b) = (ych_auth::Identity::generate()?.fingerprint()?, ych_auth::Identity::generate()?.fingerprint()?);
        let pairing = Pairing::new(file.clone(), dir.join("tokens"), Vec::new());
        assert!(pairing.identify(&a).await.is_none(), "no file, no client");
        std::fs::write(&file, format!("{a} name=a role=ro\n"))?;
        assert_eq!(pairing.identify(&a).await.map(|c| (c.name, c.role)), Some(("a".into(), Role::Ro)));
        assert!(pairing.identify(&b).await.is_none());
        std::fs::write(&file, format!("{b} name=b\nSHA256:broken\n"))?;
        assert!(pairing.identify(&a).await.is_some() && pairing.identify(&b).await.is_none(), "last valid list");
        std::fs::write(&file, format!("{b} name=b\n"))?;
        assert!(pairing.identify(&a).await.is_none() && pairing.identify(&b).await.is_some());
        std::fs::remove_file(&file)?;
        assert!(pairing.identify(&b).await.is_none(), "no file, no client");
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
