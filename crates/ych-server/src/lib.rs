//! The Yichuan daemon (ychd): HTTPS listener and op dispatch.
//!
//! Routing is `/v1/<op>`; the op table lives in `ych_proto::ops`.

use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use ych_auth::{AuthorizedClient, Identity, Role};
use ych_proto::{
    ErrorBody, ErrorCode, ExecArgs, HelloResult, HostInfo, JobGetArgs, JobListArgs, JobListResult, JobOutputArgs,
    JobSignalArgs, JobSignalResult, JobWaitArgs, Limits, SessionCloseArgs, SessionGetArgs, SessionListArgs,
    SessionOpenArgs, SessionSetArgs, WhoamiResult,
};

mod cas;
pub mod config;
// W0-02 scaffolding for wave 2: drop these allows once P2-03/04/05/06 use them.
#[allow(dead_code)]
mod fs;
mod hostid;
pub mod jobs;
#[allow(dead_code)]
pub mod journal;
pub mod lockdown;
mod machine;
mod opget;
pub mod pair;
#[allow(dead_code)]
mod routes;
#[cfg(any(target_os = "linux", windows))]
pub mod secrets;
pub mod session;
mod wait;
mod xfer;

pub use config::DaemonConfig;
use jobs::{ApiResult, JobStore};
use session::SessionStore;

/// Maximum JSON request body.
const MAX_BODY: usize = 1024 * 1024;
/// Connections at once: this many for key mode (relay included), and as many
/// for each bearer listener.
const MAX_CONNECTIONS: usize = 64;

#[derive(Debug)]
pub(crate) struct State {
    name: String,
    pub(crate) state_dir: std::path::PathBuf,
    pub(crate) jobs: Arc<JobStore>,
    pub(crate) sessions: Arc<SessionStore>,
    pub(crate) journal: journal::Journal,
    /// Per-path locks for file changes (spec §17.1).
    #[allow(dead_code)]
    pub(crate) locks: Arc<fs::lock::PathLocks>,
    /// Places for key mode; a bearer listener has its own.
    connections: Arc<tokio::sync::Semaphore>,
    pub(crate) pairing: pair::Pairing,
}

fn authorized_clients(text: &str) -> Result<Vec<AuthorizedClient>> {
    let clients = ych_auth::parse_authorized_clients(text)?;
    let mut seen = std::collections::HashSet::new();
    for client in &clients {
        let hash = client.fingerprint.strip_prefix("SHA256:").unwrap_or_default();
        // 32 bytes in unpadded base64. The last sextet has two zero pad bits.
        anyhow::ensure!(
            hash.len() == 43
                && hash.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
                && b"AEIMQUYcgkosw048".contains(&hash.as_bytes()[42]),
            "authorized_clients: invalid SHA256 fingerprint"
        );
        anyhow::ensure!(seen.insert(&client.fingerprint), "authorized_clients: duplicate fingerprint");
    }
    Ok(clients)
}

#[test]
fn validate_authorized_clients() -> Result<()> {
    let fp = Identity::generate()?.fingerprint()?;
    assert_eq!(authorized_clients(&fp)?[0].role, Role::Admin);
    assert!(authorized_clients("SHA256:abc").is_err());
    assert!(authorized_clients(&format!("{fp} role=ro\n{fp}")).is_err());
    Ok(())
}

/// TLS 1.3 server config for bearer listeners: no client certificate requested (spec §6.6).
fn bearer_tls_config(identity: &Identity) -> Result<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let cert = CertificateDer::from_pem_slice(identity.cert_pem.as_bytes())
        .map_err(|e| anyhow::anyhow!("bad certificate PEM: {e}"))?;
    let key =
        PrivateKeyDer::from_pem_slice(identity.key_pem.as_bytes()).map_err(|e| anyhow::anyhow!("bad key PEM: {e}"))?;
    let mut config = rustls::ServerConfig::builder_with_provider(ych_auth::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    config.alpn_protocols = ych_auth::ALPN.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

/// Run the daemon until Ctrl-C / SIGTERM.
pub async fn run(config_path: &Path) -> Result<()> {
    run_with_ready(config_path, || {}, |_| {}).await
}

/// Windows service stop channel (W-06): the `Sender` lives in this static so
/// `terminate` can subscribe at any time; the callback registered by
/// [`run_with_ready`] sends `true` on it from the SCM control thread.
#[cfg(windows)]
static SERVICE_STOP: std::sync::OnceLock<tokio::sync::watch::Sender<bool>> = std::sync::OnceLock::new();

/// Run the daemon like [`run`], calling `on_ready` after every listener is
/// bound and serving tasks are spawned (before waiting for a stop), and
/// registering a non-blocking stop callback `register_on_stop` whose send is
/// kept in a watch channel: a stop arriving before `on_ready` (or before
/// `register_on_stop`) is not lost (spec §12.3 "Accounts", ADR-0015).
pub async fn run_with_ready<F, R>(config_path: &Path, on_ready: F, register_on_stop: R) -> Result<()>
where
    F: FnOnce(),
    R: FnOnce(Box<dyn Fn() + Send>),
{
    // Subscribe first, mark ready later: `send_replace` stores the current
    // value, so `terminate` reads a stop that arrived at the ready boundary.
    let (tx, _rx) = tokio::sync::watch::channel(false);
    #[cfg(windows)]
    let _ = SERVICE_STOP.set(tx.clone());
    register_on_stop(Box::new(move || {
        let _ = tx.send_replace(true);
    }));
    let cfg = DaemonConfig::load(config_path)?;
    // W-05 (spec §12.3 "Private files and secrets"): the first startup step
    // on Windows, before host_id, any subdirectory, log or install record.
    #[cfg(windows)]
    ych_platform::windows::acl::prepare_private_root(&cfg.state_dir)?;
    hostid::init(&cfg.state_dir, &cfg.name)?;
    let identity = Identity::load(&cfg.cert, &cfg.key)?;
    let has_key = cfg.listen.iter().any(|l| l.auth == config::AuthMode::Key) || !cfg.relay.is_empty();
    let clients = if has_key {
        let clients_text = std::fs::read_to_string(&cfg.authorized_clients)
            .with_context(|| format!("read {}", cfg.authorized_clients.display()))?;
        authorized_clients(&clients_text)?
    } else {
        Vec::new()
    };
    let key_tls = if has_key { Some(Arc::new(ych_auth::server_config(&identity)?)) } else { None };
    let bearer_tls = if cfg.listen.iter().any(|l| l.auth == config::AuthMode::Bearer && l.use_tls()) {
        Some(Arc::new(bearer_tls_config(&identity)?))
    } else {
        None
    };
    let tokens_path = Arc::new(cfg.tokens_path());
    let shim_exe = match &cfg.shim_exe {
        Some(p) => p.clone(),
        None => std::env::current_exe()?,
    };
    let state = Arc::new(State {
        connections: Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS)),
        pairing: pair::Pairing::new(cfg.authorized_clients.clone(), cfg.tokens_path(), clients),
        name: cfg.name.clone(),
        jobs: Arc::new(JobStore::new(&cfg.state_dir, shim_exe, identity.key_pem.as_bytes())?),
        sessions: Arc::new(SessionStore::new(&cfg.state_dir)?),
        // Recovery (spec §17.1) runs here, before any listener accepts.
        journal: journal::Journal::open(
            &cfg.state_dir,
            ych_text::redact::derive_host_key(identity.key_pem.as_bytes()),
        )?,
        locks: Arc::default(),
        state_dir: cfg.state_dir.clone(),
    });

    // Rev 4 (spec §12.9 step 1): staged job.input records of non-final jobs,
    // before any listener accepts.
    jobs::input::recover_all(&state.jobs, &state.journal)?;
    // Prune old finished jobs and their expired exec idempotency bindings once
    // on startup before accepting requests (spec §7).
    match jobs::prune_finished_jobs(&cfg.state_dir, cfg.job_retention()) {
        Ok(report) if report.jobs > 0 || report.exec_keys > 0 || report.failed > 0 => {
            eprintln!(
                "ychd: pruned {} finished job(s) and {} expired exec key(s); {} deletion(s) failed",
                report.jobs, report.exec_keys, report.failed
            );
        }
        Ok(_) => {}
        Err(e) => eprintln!("ychd: job prune warning: {e}"),
    }
    tokio::spawn(journal::background(Arc::clone(&state)));
    let mut tasks = tokio::task::JoinSet::new();
    for listen in &cfg.listen {
        let listener = TcpListener::bind(listen.addr).await.with_context(|| format!("bind {}", listen.addr))?;
        let local = listener.local_addr()?;
        match listen.auth {
            config::AuthMode::Key => {
                let tls = Arc::clone(key_tls.as_ref().ok_or_else(|| anyhow::anyhow!("missing key TLS config"))?);
                eprintln!(
                    "ychd {}: listening on {local} (key mode), fingerprint {}",
                    cfg.name,
                    identity.fingerprint()?
                );
                tasks.spawn(serve(listener, TlsAcceptor::from(tls), Arc::clone(&state)));
            }
            config::AuthMode::Bearer => {
                let acceptor = if listen.use_tls() {
                    let tls =
                        Arc::clone(bearer_tls.as_ref().ok_or_else(|| anyhow::anyhow!("missing bearer TLS config"))?);
                    eprintln!("ychd {}: listening on {local} (bearer mode, TLS)", cfg.name);
                    Some(TlsAcceptor::from(tls))
                } else {
                    eprintln!("ychd {}: listening on {local} (bearer mode, plain loopback)", cfg.name);
                    None
                };
                tasks.spawn(serve_bearer(listener, acceptor, Arc::clone(&tokens_path), Arc::clone(&state)));
            }
        }
    }
    for relay in &cfg.relay {
        let token = relay.resolve_token()?;
        let tls = Arc::clone(key_tls.as_ref().ok_or_else(|| anyhow::anyhow!("missing key TLS config"))?);
        eprintln!(
            "ychd {}: connecting to relay {} (key mode, standby {}), fingerprint {}",
            cfg.name,
            relay.url,
            relay.standby,
            identity.fingerprint()?
        );
        tasks.spawn(serve_relay(relay.clone(), token, TlsAcceptor::from(tls), Arc::clone(&state)));
    }
    on_ready();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate() => {}
        Some(res) = tasks.join_next() => { res??; }
    }
    eprintln!("ychd: shutting down (running jobs keep running)");
    Ok(())
}

#[cfg(unix)]
async fn terminate() {
    if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        s.recv().await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(windows)]
async fn terminate() {
    let Some(tx) = SERVICE_STOP.get() else {
        std::future::pending::<()>().await;
        return;
    };
    let mut rx = tx.subscribe();
    // Read the current value first (a stop before this point is already in
    // the watch), then wait for a change and read again; never await
    // `changed()` alone.
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(not(any(unix, windows)))]
async fn terminate() {
    std::future::pending::<()>().await;
}

// Keep the idle deadline disarmed across overlapping HTTP/2 requests.
// Dropping a cancelled stream must also release its activity count.
//
// `closes` is set for an unknown client: the connection ends with its first
// request, however that ends. A request whose stream is reset drops its
// future, perhaps before the first poll, so the flag is stored on drop.
struct ActiveRequest {
    active: tokio::sync::watch::Sender<usize>,
    closes: Option<Arc<AtomicBool>>,
}

impl ActiveRequest {
    fn start(active: &tokio::sync::watch::Sender<usize>, closes: Option<Arc<AtomicBool>>) -> Self {
        active.send_modify(|n| *n += 1);
        Self { active: active.clone(), closes }
    }
}

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        // Before the count: serve_io reads the flag when the count changes.
        if let Some(close) = &self.closes {
            close.store(true, Ordering::Release);
        }
        self.active.send_modify(|n| *n -= 1);
    }
}

async fn handle_authorized(state: &State, client: &AuthorizedClient, req: Request<Incoming>) -> Resp {
    let started = Instant::now();
    // Spec §5.10, §14: right after authentication, before the other checks,
    // reload the registered secrets (bounded by 1 s). Every later answer,
    // check failures included, leaves through the single masked exit below.
    #[cfg(any(target_os = "linux", windows))]
    {
        const REFRESH_LIMIT: Duration = Duration::from_secs(1);
        #[cfg(debug_assertions)]
        let slow_ms: Option<u64> =
            std::env::var("YCH_TEST_SLOW_REFRESH_MS").ok().and_then(|v| v.trim().parse::<u64>().ok());
        #[cfg(not(debug_assertions))]
        let slow_ms: Option<u64> = None;
        let refresh = state.jobs.blocking(move |jobs| {
            if let Some(ms) = slow_ms {
                std::thread::sleep(Duration::from_millis(ms));
            }
            jobs.refresh_secrets()
        });
        let mask = match tokio::time::timeout(REFRESH_LIMIT, refresh).await {
            Ok(Ok(mask)) => mask,
            Ok(Err(_)) => return reply::<()>(Err(ErrorBody::new(ErrorCode::Internal, "cannot load private secrets"))),
            Err(_) => return reply::<()>(Err(ErrorBody::new(ErrorCode::Unavailable, "secret refresh timed out"))),
        };
        let response = handle(state, client, req, started).await;
        match mask {
            Some(mask) => secrets::mask_response(response, &mask).await,
            None => response,
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    handle(state, client, req, started).await
}

async fn serve_io<I, S>(
    io: I,
    service: S,
    mut activity: tokio::sync::watch::Receiver<usize>,
    close_on_activity: Arc<AtomicBool>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: hyper::service::Service<Request<Incoming>, Response = Resp, Error = Infallible> + 'static,
    S::Future: Send + 'static,
{
    const TIMEOUT: Duration = Duration::from_secs(10);
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder.http1().timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(TIMEOUT);
    // Cover protocol detection and HTTP/2 as well. Once headers arrive,
    // job.wait has its own (potentially longer) deadline.
    let conn = builder.serve_connection(TokioIo::new(io), service);
    tokio::pin!(conn);
    let mut idle = TIMEOUT;
    loop {
        let between_requests = *activity.borrow() == 0;
        tokio::select! {
            biased;
            _ = &mut conn => break,
            changed = activity.changed() => {
                if changed.is_err() {
                    break;
                }
                if close_on_activity.load(Ordering::Acquire) {
                    // Flush the 401 error, but never wait indefinitely for
                    // an HTTP/2 peer to acknowledge graceful shutdown.
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(Duration::from_secs(2), &mut conn).await;
                    break;
                }
                idle = Duration::from_secs(60);
            }
            _ = tokio::time::sleep(idle), if between_requests => break,
        }
    }
}

async fn serve(listener: TcpListener, acceptor: TlsAcceptor, state: Arc<State>) -> Result<()> {
    loop {
        let (tcp, _peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("ychd: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = state.connections.clone().try_acquire_owned() else { continue };
        let acceptor = acceptor.clone();
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            serve_key_stream(tcp, acceptor, state, permit).await;
        });
    }
}

/// Maintain `relay.standby` outbound host connections to a WSS pairing relay.
/// Each paired stream is fed directly into the standard key-mode mTLS pipeline.
async fn serve_relay(
    relay: config::RelayConfig,
    token: String,
    acceptor: TlsAcceptor,
    state: Arc<State>,
) -> Result<()> {
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..relay.standby {
        let dial_cfg = {
            let mut dial =
                ych_relay::RelayDialConfig::new(relay.url.clone(), token.clone(), ych_relay::RelayRole::Host)
                    .with_room(relay.room.clone());
            dial.proxy = ych_relay::ambient_proxy(&relay.url);
            dial
        };
        let acceptor = acceptor.clone();
        let state = Arc::clone(&state);
        workers.spawn(async move {
            let mut backoff = Duration::from_millis(200);
            const MAX_BACKOFF: Duration = Duration::from_secs(5);
            loop {
                let started = std::time::Instant::now();
                match ych_relay::connect(&dial_cfg).await {
                    Ok(stream) => {
                        backoff = Duration::from_millis(200);
                        let Ok(permit) = state.connections.clone().try_acquire_owned() else {
                            drop(stream);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        };
                        let acceptor = acceptor.clone();
                        let state = Arc::clone(&state);
                        tokio::spawn(async move {
                            serve_key_stream(stream, acceptor, state, permit).await;
                        });
                    }
                    // The end of a normal wait without a client: connect again now.
                    Err(_) if started.elapsed() >= Duration::from_secs(60) => backoff = Duration::from_millis(200),
                    Err(e) => {
                        eprintln!("ychd: relay {} reconnect in {}ms: {e:#}", dial_cfg.url, backoff.as_millis());
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                    }
                }
            }
        });
    }
    while let Some(res) = workers.join_next().await {
        let _ = res;
    }
    Ok(())
}

async fn serve_key_stream<I>(io: I, acceptor: TlsAcceptor, state: Arc<State>, permit: tokio::sync::OwnedSemaphorePermit)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let _permit = permit;
    const TIMEOUT: Duration = Duration::from_secs(10);
    let Ok(Ok(tls)) = tokio::time::timeout(TIMEOUT, acceptor.accept(io)).await else { return };
    let (active, activity) = tokio::sync::watch::channel(0);
    let peer = tls.get_ref().1.peer_certificates().and_then(|certs| certs.first());
    let fingerprint = peer.map(ych_auth::fingerprint).unwrap_or_default();
    let close = Arc::new(AtomicBool::new(false));
    let close_on_unauth = Arc::clone(&close);
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let request = ActiveRequest::start(&active, Some(Arc::clone(&close_on_unauth)));
        let state = Arc::clone(&state);
        let fingerprint = fingerprint.clone();
        async move {
            let mut request = request;
            Ok::<_, Infallible>(match state.pairing.identify(&fingerprint).await {
                Some(c) => {
                    request.closes = None;
                    handle_authorized(&state, &c, req).await
                }
                None => {
                    let version = req.version();
                    let response = if pair::is_pair(&req) && !fingerprint.is_empty() {
                        pair::handle(&state, pair::Credential::Key(fingerprint), req).await
                    } else {
                        reply::<()>(Err(ErrorBody::new(
                            ErrorCode::Unauthorized,
                            format!("client key {fingerprint} is not in authorized_clients"),
                        )
                        .with_detail(serde_json::json!({ "fingerprint": fingerprint }))))
                    };
                    closing(response, version)
                }
            })
        }
    });
    serve_io(tls, service, activity, close).await;
}

/// Announce the end of an HTTP/1 connection after an unknown credential.
fn closing(mut response: Resp, version: hyper::Version) -> Resp {
    if version != hyper::Version::HTTP_2 {
        response.headers_mut().insert(hyper::header::CONNECTION, hyper::header::HeaderValue::from_static("close"));
    }
    response
}

fn extract_bearer(headers: &hyper::HeaderMap) -> Option<&str> {
    let mut vals = headers.get_all(hyper::header::AUTHORIZATION).iter();
    let raw = vals.next()?.to_str().ok()?;
    if vals.next().is_some() {
        return None;
    }
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(token)
}

/// Authenticate a bearer request against `tokens_path` on disk (spec §6.6).
/// Re-reads the file on each request so edits and revocations apply immediately.
async fn authenticate_bearer(tokens_path: &Path, headers: &hyper::HeaderMap) -> Option<AuthorizedClient> {
    let presented = extract_bearer(headers)?;
    let text = match tokio::fs::read_to_string(tokens_path).await {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            eprintln!("ychd: cannot read tokens file: {e}");
            return None;
        }
    };
    let entries = match ych_auth::bearer::parse_tokens(&text) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("ychd: invalid tokens file: {e}");
            return None;
        }
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let entry = ych_auth::bearer::verify(&entries, presented, now)?;
    Some(AuthorizedClient { fingerprint: format!("bearer:{}", entry.name), name: entry.name.clone(), role: entry.role })
}

async fn serve_bearer(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    tokens_path: Arc<std::path::PathBuf>,
    state: Arc<State>,
) -> Result<()> {
    // Its own places: this listener is often open to the internet (Funnel,
    // tunnel), and a flood there must not lock out key mode.
    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (tcp, _peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("ychd: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else { continue };
        let acceptor = acceptor.clone();
        let tokens_path = Arc::clone(&tokens_path);
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = permit;
            const TIMEOUT: Duration = Duration::from_secs(10);
            let (active, activity) = tokio::sync::watch::channel(0);
            let close = Arc::new(AtomicBool::new(false));
            let close_on_unauth = Arc::clone(&close);
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                let request = ActiveRequest::start(&active, Some(Arc::clone(&close_on_unauth)));
                let state = Arc::clone(&state);
                let tokens_path = Arc::clone(&tokens_path);
                async move {
                    let mut request = request;
                    Ok::<_, Infallible>(match authenticate_bearer(&tokens_path, req.headers()).await {
                        Some(c) => {
                            request.closes = None;
                            handle_authorized(&state, &c, req).await
                        }
                        None => {
                            let version = req.version();
                            let token = extract_bearer(req.headers()).map(str::to_owned);
                            let response = match token {
                                Some(token) if pair::is_pair(&req) => {
                                    pair::handle(&state, pair::Credential::Token(token), req).await
                                }
                                _ => reply::<()>(Err(ErrorBody::new(
                                    ErrorCode::Unauthorized,
                                    "invalid or missing bearer token",
                                ))),
                            };
                            closing(response, version)
                        }
                    })
                }
            });
            match acceptor {
                Some(acc) => {
                    let Ok(Ok(tls)) = tokio::time::timeout(TIMEOUT, acc.accept(tcp)).await else { return };
                    serve_io(tls, service, activity, close).await;
                }
                None => serve_io(tcp, service, activity, close).await,
            }
        });
    }
}

pub(crate) type Resp = Response<Full<Bytes>>;

fn json<T: Serialize>(status: u16, value: &T) -> Resp {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = resp.headers_mut();
    h.insert("content-type", hyper::header::HeaderValue::from_static("application/json"));
    h.insert("cache-control", hyper::header::HeaderValue::from_static("no-store"));
    resp
}

pub(crate) fn reply<T: Serialize>(result: ApiResult<T>) -> Resp {
    match result {
        Ok(v) => json(200, &v),
        Err(e) => json(e.error.code.http_status(), &e),
    }
}

// serde_json points to the closing quote of the rejected key. Decode
// that JSON token directly, including any escapes or delimiter characters.
fn unknown_key(body: &[u8], e: &serde_json::Error) -> Option<String> {
    if !e.is_data() || !e.to_string().starts_with("unknown field ") {
        return None;
    }
    let line = body.split(|&b| b == b'\n').nth(e.line().checked_sub(1)?)?;
    let token = line.get(..e.column())?;
    let prefix = token.strip_suffix(b"\"")?;
    let start = prefix
        .iter()
        .enumerate()
        .rev()
        .find(|&(i, &b)| b == b'"' && prefix[..i].iter().rev().take_while(|&&c| c == b'\\').count().is_multiple_of(2))?
        .0;
    serde_json::from_slice(&token[start..]).ok()
}

/// Parse a request body; empty means `{}`. Maps serde's unknown-field error
/// to `unknown_field` with `detail.field` (spec §5.4).
pub(crate) fn parse<T: DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    let body: &[u8] = if body.iter().all(u8::is_ascii_whitespace) { b"{}" } else { body };
    serde_json::from_slice(body).map_err(|e| {
        let msg = e.to_string();
        match unknown_key(body, &e) {
            Some(field) => {
                ErrorBody::new(ErrorCode::UnknownField, msg.clone()).with_detail(serde_json::json!({ "field": field }))
            }
            None => ErrorBody::new(ErrorCode::BadRequest, msg),
        }
    })
}

async fn handle(state: &State, client: &AuthorizedClient, req: Request<Incoming>, started: Instant) -> Resp {
    let path = req.uri().path().to_owned();
    let Some(op_name) = path.strip_prefix("/v1/") else {
        return reply::<()>(Err(ErrorBody::new(ErrorCode::NotFound, "not a /v1/ path")));
    };
    // Spec §5.10: expected host, then lockdown, before the op is even looked up.
    if let Err(e) = hostid::check(&state.state_dir, req.headers()) {
        return reply::<()>(Err(e));
    }
    if !matches!(op_name, "whoami" | "hello") && lockdown::is_locked(&state.state_dir) {
        return reply::<()>(Err(ErrorBody::new(ErrorCode::Locked, "host is in lockdown; unlock on the host")));
    }
    let Some(op) = ych_proto::ops::lookup(op_name) else {
        return reply::<()>(Err(ErrorBody::new(ErrorCode::UnsupportedOp, format!("unknown op {op_name:?}"))));
    };
    if !op.methods.contains(&req.method().as_str()) {
        return reply::<()>(Err(ErrorBody::new(
            ErrorCode::BadRequest,
            format!("{} not allowed for {op_name}", req.method()),
        )));
    }
    if client.role == Role::Ro && op.effects != ych_proto::Effects::Read {
        return reply::<()>(Err(ErrorBody::new(ErrorCode::Forbidden, "role ro may only use read ops")));
    }
    let key = if op.effects == ych_proto::Effects::Mutate {
        let mut keys = req.headers().get_all("idempotency-key").iter();
        let key = keys.next().and_then(|h| h.to_str().ok()).unwrap_or_default().to_ascii_uppercase();
        if keys.next().is_some()
            || key.len() != 26
            || key.as_bytes()[0] > b'7'
            || !key.bytes().all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
        {
            return reply::<()>(Err(ErrorBody::new(ErrorCode::BadRequest, "expected one ULID Idempotency-Key")));
        }
        key
    } else {
        String::new()
    };
    let query = req.uri().query().map(str::to_owned);
    if query.is_some() && op.binary != ych_proto::Binary::Request {
        return reply::<()>(Err(ErrorBody::new(ErrorCode::BadRequest, "only put.chunk takes a query string")));
    }
    let body = if req.method() == Method::GET {
        Bytes::new()
    } else {
        match Limited::new(req.into_body(), MAX_BODY).collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) if e.is::<http_body_util::LengthLimitError>() => {
                return reply::<()>(Err(ErrorBody::new(ErrorCode::TooLarge, "request body too large")));
            }
            Err(_) => return reply::<()>(Err(ErrorBody::new(ErrorCode::BadRequest, "unreadable request body"))),
        }
    };
    dispatch(state, client, op.name, key, query, body, started).await
}

pub(crate) fn whoami(state: &State) -> WhoamiResult {
    WhoamiResult {
        host: state.name.clone(),
        proto: ych_proto::PROTO.into(),
        rev: ych_proto::REV,
        host_id: hostid::get(&state.state_dir),
    }
}

/// Shortest wait an exec keeps after a slow start, unless it asked for less.
const EXEC_MIN_WAIT_MS: u64 = 500;

/// What is left of an exec's `wait_ms` once its job has started (spec §11):
/// opening the session may have run a slow login profile, and the client's
/// HTTP timeout allows only a little more than `wait_ms`.
fn exec_wait_left(wait_ms: u64, spent: Duration) -> u64 {
    let wait = wait_ms.min(ych_proto::MAX_WAIT_MS);
    let spent = u64::try_from(spent.as_millis()).unwrap_or(u64::MAX);
    wait.saturating_sub(spent).max(wait.min(EXEC_MIN_WAIT_MS))
}

async fn dispatch(
    state: &State,
    client: &AuthorizedClient,
    op: &str,
    key: String,
    query: Option<String>,
    body: Bytes,
    started: Instant,
) -> Resp {
    match op {
        "whoami" => {
            if let Err(e) = parse::<JobListArgs>(&body) {
                return reply::<()>(Err(e));
            }
            reply(Ok(whoami(state)))
        }
        "pair" => reply::<()>(Err(ErrorBody::new(ErrorCode::Exists, "this credential is already registered"))),
        "hello" => reply(Ok(hello(state))),
        "exec" => {
            let args: ExecArgs = match parse(&body) {
                Ok(a) => a,
                Err(e) => return reply::<()>(Err(e)),
            };
            let received = started;
            let wait = args.wait_ms.unwrap_or(ych_proto::DEFAULT_WAIT_MS);
            let view = args.view.clone();
            let args = Arc::new(args);
            let client = Arc::new(client.clone());
            // Phase 1 decides replay/mismatch/conflict before any session is
            // opened, so those outcomes have no side effects (spec §7).
            let begun = {
                let (args, client, key) = (Arc::clone(&args), Arc::clone(&client), key.clone());
                state.jobs.blocking(move |jobs| jobs.begin_exec(&args, &client, &key, &body)).await
            };
            let pending = match begun {
                Ok(jobs::Begin::Replay(id)) => return reply(state.jobs.wait(&id, wait, view.as_ref()).await),
                Ok(jobs::Begin::Fresh(pending)) => pending,
                Err(e) => return reply::<()>(Err(e)),
            };
            // Opening a session may capture the login environment (async,
            // bounded); the launch itself is blocking I/O (spec §10, R-00 #14).
            let name = args.session.clone().unwrap_or_else(|| "main".into());
            let sess = match state.sessions.session_for_exec(&name, state.jobs.shell(), &session::home_dir()).await {
                Ok(s) => s,
                Err(e) => return reply::<()>(Err(e)),
            };
            let started = {
                let (args, client) = (Arc::clone(&args), Arc::clone(&client));
                match state.jobs.blocking(move |jobs| jobs.launch(&args, &client, pending, sess)).await {
                    Ok(s) => s,
                    Err(e) => return reply::<()>(Err(e)),
                }
            };
            state.journal.exec_accepted(&client, &started.job, &args, &key);
            let wait = exec_wait_left(wait, received.elapsed());
            let wait_until_ms = ych_platform::now_ms().saturating_add(wait);
            let mut result = state.jobs.wait(&started.job, wait, view.as_ref()).await;
            if let Ok(res) = &mut result {
                // Sticky changes commit only when the job finishes within the
                // original exec wait (spec §10); later waits and replays never
                // apply them (replays carry no sticky context).
                if wait > 0
                    && res.state == ych_proto::JobState::Exited
                    && res.t.end.is_some_and(|end| end <= wait_until_ms)
                    && let Some(ctx) = &started.sticky
                    && let Some(sticky) = state.sessions.commit_sticky(ctx)
                {
                    res.sticky = Some(sticky);
                    res.untrusted.push("sticky.cwd".into());
                    res.untrusted.push("sticky.env".into());
                }
            }
            reply(result)
        }
        "session.open" => match parse::<SessionOpenArgs>(&body) {
            Ok(a) => reply(state.sessions.open(&a.name, state.jobs.shell(), &session::home_dir()).await),
            Err(e) => reply::<()>(Err(e)),
        },
        "session.get" => match parse::<SessionGetArgs>(&body) {
            Ok(a) => reply(state.sessions.get(&a.name)),
            Err(e) => reply::<()>(Err(e)),
        },
        "session.set" => match parse::<SessionSetArgs>(&body) {
            Ok(a) => reply(state.sessions.set(&a, &session::home_dir())),
            Err(e) => reply::<()>(Err(e)),
        },
        "session.list" => match parse::<SessionListArgs>(&body) {
            Ok(_) => reply(state.sessions.list()),
            Err(e) => reply::<()>(Err(e)),
        },
        "session.close" => match parse::<SessionCloseArgs>(&body) {
            Ok(a) => reply(state.sessions.close(&a.name)),
            Err(e) => reply::<()>(Err(e)),
        },
        "job.wait" => match parse::<JobWaitArgs>(&body) {
            Ok(a) => {
                reply(state.jobs.wait(&a.job, a.wait_ms.unwrap_or(ych_proto::DEFAULT_WAIT_MS), a.view.as_ref()).await)
            }
            Err(e) => reply::<()>(Err(e)),
        },
        "job.get" => match parse::<JobGetArgs>(&body) {
            Ok(a) => reply(state.jobs.blocking(move |jobs| jobs.result(&a.job, a.view.as_ref())).await),
            Err(e) => reply::<()>(Err(e)),
        },
        "job.output" => match parse::<JobOutputArgs>(&body) {
            Ok(a) => {
                let (caller, admin) = (client.name.clone(), client.role == Role::Admin);
                // Spec §14.4: journal the raw read before releasing anything,
                // with the job id the store resolved (never request text).
                if admin && a.redact == Some(false) {
                    let id = a.job.clone();
                    let none = ych_proto::View { budget: Some(0), mode: Some(ych_proto::ViewMode::None) };
                    let job = match state.jobs.blocking(move |jobs| jobs.result(&id, Some(&none))).await {
                        Ok(r) => r.job,
                        Err(e) => return reply::<()>(Err(e)),
                    };
                    if let Err(e) = state.journal.raw_read(client, "job.output", &job) {
                        return reply::<()>(Err(e));
                    }
                }
                reply(state.jobs.blocking(move |jobs| jobs.output(&a, &caller, admin)).await)
            }
            Err(e) => reply::<()>(Err(e)),
        },
        "job.list" => match parse::<JobListArgs>(&body) {
            Ok(_) => reply(state.jobs.blocking(JobStore::list).await.map(|jobs| JobListResult { jobs })),
            Err(e) => reply::<()>(Err(e)),
        },
        "job.signal" => match parse::<JobSignalArgs>(&body) {
            Ok(a) => reply(state.jobs.signal(&a.job, a.signal).await.map(|(state, delivered)| JobSignalResult {
                job: a.job.clone(),
                state,
                delivered,
            })),
            Err(e) => reply::<()>(Err(e)),
        },
        other => routes::p2(routes::Call { state, client, op: other, key, query, body, started }).await,
    }
}

fn hello(state: &State) -> HelloResult {
    HelloResult {
        rev: ych_proto::REV,
        host_id: hostid::get(&state.state_dir),
        server: format!("ych/{}", env!("CARGO_PKG_VERSION")),
        features: state.jobs.features(),
        locked: lockdown::is_locked(&state.state_dir),
        limits: Limits { max_wait_ms: ych_proto::MAX_WAIT_MS, max_body: MAX_BODY as u64, max_jobs: jobs::MAX_JOBS },
        host: HostInfo {
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            name: state.name.clone(),
            shell: state.jobs.shell().into(),
            now: ych_platform::now_ms(),
        },
    }
}

#[test]
fn malformed_empty_args_are_bad_requests() {
    assert!(matches!(parse::<JobListArgs>(b"{"), Err(e) if e.error.code == ErrorCode::BadRequest));
}

#[cfg(test)]
mod tests {
    use super::{Duration, exec_wait_left};

    #[test]
    fn exec_wait_counts_the_time_before_the_job_started() {
        let left = |wait, spent| exec_wait_left(wait, Duration::from_millis(spent));
        assert_eq!(left(3_000, 0), 3_000);
        assert_eq!(left(3_000, 1_000), 2_000);
        assert_eq!(left(3_000, 5_000), 500);
        assert_eq!(left(200, 1_000), 200);
        assert_eq!(left(0, 1_000), 0);
        assert_eq!(left(u64::MAX, 0), ych_proto::MAX_WAIT_MS);
    }
}
