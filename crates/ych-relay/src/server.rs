//! WebSocket pairing relay server (`ych relay`).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::config::{AuthTable, RelayRole, RelayServerConfig};
use crate::{DEFAULT_PATH, HEADER_ROLE, HEADER_ROOM, READY_FRAME};

/// Underlying transport stream for a relay WebSocket connection.
enum RelayStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for RelayStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

type WsStream = WebSocketStream<RelayStream>;

struct WaitingPeer {
    id: u64,
    tx: oneshot::Sender<(WsStream, OwnedSemaphorePermit)>,
}

#[derive(Default)]
struct RoomQueue {
    waiting_hosts: VecDeque<WaitingPeer>,
    waiting_clients: VecDeque<WaitingPeer>,
}

struct RelayState {
    auth: AuthTable,
    rooms: Mutex<HashMap<String, RoomQueue>>,
    connections: Arc<Semaphore>,
    next_id: AtomicU64,
    max_waiting_hosts: usize,
    max_waiting_clients: usize,
    ping_interval: Duration,
    host_wait_timeout: Duration,
    client_wait_timeout: Duration,
    idle_timeout: Duration,
}

/// Snapshot handle for waiting-queue sizes.
#[derive(Clone)]
pub struct RelayStats {
    state: Arc<RelayState>,
}

impl std::fmt::Debug for RelayStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayStats").finish_non_exhaustive()
    }
}

impl RelayStats {
    /// Waiting host and client counts for `room`.
    pub async fn waiting_len(&self, room: &str) -> (usize, usize) {
        let rooms = self.state.rooms.lock().await;
        match rooms.get(room) {
            Some(q) => (q.waiting_hosts.len(), q.waiting_clients.len()),
            None => (0, 0),
        }
    }
}

/// Running WSS/WS pairing relay server.
pub struct RelayServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    tls: Option<TlsAcceptor>,
    state: Arc<RelayState>,
}

impl std::fmt::Debug for RelayServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayServer").field("local_addr", &self.local_addr).field("tls", &self.tls.is_some()).finish()
    }
}

impl RelayServer {
    /// Validate configuration, bind the listener, and prepare TLS if configured.
    pub async fn bind(config: RelayServerConfig) -> Result<Self> {
        config.validate()?;
        let auth = AuthTable::from_rooms(&config.rooms)?;
        let tls = match (&config.cert, &config.key) {
            (Some(cert), Some(key)) => Some(TlsAcceptor::from(Arc::new(build_tls_config(cert, key)?))),
            (None, None) => None,
            _ => unreachable!("validated above"),
        };
        let listener = TcpListener::bind(config.listen).await.with_context(|| format!("bind {}", config.listen))?;
        let local_addr = listener.local_addr()?;
        let state = Arc::new(RelayState {
            auth,
            rooms: Mutex::new(HashMap::new()),
            connections: Arc::new(Semaphore::new(config.max_connections)),
            next_id: AtomicU64::new(1),
            max_waiting_hosts: config.max_waiting_hosts_per_room,
            max_waiting_clients: config.max_waiting_clients_per_room,
            ping_interval: config.ping_interval(),
            host_wait_timeout: config.host_wait_timeout(),
            client_wait_timeout: config.client_wait_timeout(),
            idle_timeout: config.idle_timeout(),
        });
        Ok(Self { listener, local_addr, tls, state })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Cloneable view of waiting-queue sizes (tests / diagnostics).
    pub fn stats(&self) -> RelayStats {
        RelayStats { state: Arc::clone(&self.state) }
    }

    /// Run until Ctrl-C or SIGTERM.
    pub async fn run(self) -> Result<()> {
        let mode = if self.tls.is_some() { "wss" } else { "ws" };
        eprintln!("ych relay: listening on {} ({mode})", self.local_addr);
        self.run_until(shutdown_signal()).await
    }

    /// Run the accept loop until `shutdown` resolves, closing active connections on exit.
    pub async fn run_until<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()>,
    {
        tokio::pin!(shutdown);
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            while tasks.try_join_next().is_some() {}
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = self.listener.accept() => {
                    let (tcp, _peer) = match accepted {
                        Ok(pair) => pair,
                        Err(e) => {
                            eprintln!("ych relay: accept failed: {e}");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let _ = tcp.set_nodelay(true);
                    let Ok(permit) = self.state.connections.clone().try_acquire_owned() else {
                        drop(tcp);
                        continue;
                    };
                    let tls = self.tls.clone();
                    let state = Arc::clone(&self.state);
                    tasks.spawn(async move {
                        handle_connection(tcp, tls, state, permit).await;
                    });
                }
            }
        }
        drop(self.listener);
        tasks.shutdown().await;
        Ok(())
    }
}

fn build_tls_config(cert_path: &std::path::Path, key_path: &std::path::Path) -> Result<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let cert_pem = std::fs::read(cert_path).with_context(|| format!("read {}", cert_path.display()))?;
    let key_pem = std::fs::read(key_path).with_context(|| format!("read {}", key_path.display()))?;
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&cert_pem).collect::<std::result::Result<_, _>>()?;
    anyhow::ensure!(!certs.is_empty(), "no certificates found in {}", cert_path.display());
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| anyhow!("bad private key PEM {}: {e}", key_path.display()))?;
    let config = rustls::ServerConfig::builder_with_provider(ych_auth::provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(config)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut sigterm) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn reject(status: StatusCode, msg: &str) -> ErrorResponse {
    let mut resp = ErrorResponse::new(Some(msg.to_owned()));
    *resp.status_mut() = status;
    resp
}

fn extract_bearer(req: &Request) -> Option<&str> {
    let mut vals = req.headers().get_all(tokio_tungstenite::tungstenite::http::header::AUTHORIZATION).iter();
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

async fn handle_connection(
    tcp: TcpStream,
    tls: Option<TlsAcceptor>,
    state: Arc<RelayState>,
    permit: OwnedSemaphorePermit,
) {
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    let stream = match tls {
        Some(acceptor) => match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
            Ok(Ok(tls_stream)) => RelayStream::Tls(Box::new(tls_stream)),
            _ => return,
        },
        None => RelayStream::Plain(tcp),
    };

    let mut authed: Option<(String, RelayRole)> = None;
    let auth_ref = &state.auth;
    let ws = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        tokio_tungstenite::accept_hdr_async(stream, |req: &Request, resp: Response| {
            let path = req.uri().path();
            if path != DEFAULT_PATH && path != "/" {
                return Err(reject(StatusCode::NOT_FOUND, "not found"));
            }
            let Some(token) = extract_bearer(req) else {
                return Err(reject(StatusCode::UNAUTHORIZED, "missing or invalid bearer token"));
            };
            let Some((room, token_role)) = auth_ref.authenticate(token) else {
                return Err(reject(StatusCode::UNAUTHORIZED, "unauthorized"));
            };
            let Some(role_hdr) = req.headers().get(HEADER_ROLE).and_then(|v| v.to_str().ok()) else {
                return Err(reject(StatusCode::BAD_REQUEST, "missing x-ych-role header"));
            };
            let Some(claimed_role) = RelayRole::parse(role_hdr.trim()) else {
                return Err(reject(StatusCode::BAD_REQUEST, "invalid x-ych-role header"));
            };
            if claimed_role != token_role {
                return Err(reject(StatusCode::FORBIDDEN, "role does not match token"));
            }
            if let Some(room_hdr) = req.headers().get(HEADER_ROOM).and_then(|v| v.to_str().ok())
                && room_hdr.trim() != room
            {
                return Err(reject(StatusCode::FORBIDDEN, "room does not match token"));
            }
            authed = Some((room, token_role));
            Ok(resp)
        }),
    )
    .await
    {
        Ok(Ok(ws)) => ws,
        _ => return,
    };

    let Some((room, role)) = authed else { return };
    pair_and_serve(ws, room, role, state, permit).await;
}

async fn pair_and_serve(
    mut ws: WsStream,
    room: String,
    role: RelayRole,
    state: Arc<RelayState>,
    permit: OwnedSemaphorePermit,
) {
    // 1. Try to pair immediately with a waiting peer of the opposite role (FIFO).
    let wait_rx = {
        let mut rooms = state.rooms.lock().await;
        let queue = rooms.entry(room.clone()).or_default();
        let opposite = match role {
            RelayRole::Host => &mut queue.waiting_clients,
            RelayRole::Client => &mut queue.waiting_hosts,
        };
        let mut pending_ws = Some((ws, permit));
        while let Some(entry) = opposite.pop_front() {
            if let Some(pair) = pending_ws.take() {
                match entry.tx.send(pair) {
                    Ok(()) => {
                        // The waiting peer task now owns both streams and will bridge them.
                        return;
                    }
                    Err(returned) => {
                        pending_ws = Some(returned);
                    }
                }
            }
        }
        let Some((ws_back, permit_back)) = pending_ws else { return };
        ws = ws_back;

        // 2. No opposite peer waiting: enqueue ourselves if under room cap.
        let (own_queue, cap) = match role {
            RelayRole::Host => (&mut queue.waiting_hosts, state.max_waiting_hosts),
            RelayRole::Client => (&mut queue.waiting_clients, state.max_waiting_clients),
        };
        if own_queue.len() >= cap {
            drop(rooms);
            let _ =
                ws.close(Some(CloseFrame { code: CloseCode::Again, reason: "room waiting queue full".into() })).await;
            drop(permit_back);
            return;
        }
        let id = state.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        own_queue.push_back(WaitingPeer { id, tx });
        (id, rx, permit_back)
    };

    let (id, mut rx, permit) = wait_rx;
    let wait_timeout = match role {
        RelayRole::Host => state.host_wait_timeout,
        RelayRole::Client => state.client_wait_timeout,
    };

    // 3. Wait for pairing while sending keepalive pings and checking liveness.
    // Three quiet ping periods with no received frame => drop the dead waiting peer.
    // Liveness is based on receive time so a peer that stops reading cannot stall us on send.
    let deadline = tokio::time::sleep(wait_timeout);
    tokio::pin!(deadline);
    // Before the ticker starts, so that its third tick is never just short of the limit.
    let mut last_frame = std::time::Instant::now();
    let mut ping = tokio::time::interval(state.ping_interval);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await; // skip immediate tick
    let liveness_limit = state.ping_interval.saturating_mul(3);

    let paired = loop {
        tokio::select! {
            biased;
            res = &mut rx => {
                match res {
                    Ok(peer) => break Some(peer),
                    Err(_) => break None,
                }
            }
            frame = ws.next() => {
                last_frame = std::time::Instant::now();
                match frame {
                    Some(Ok(Message::Ping(p))) => {
                        if ws.send(Message::Pong(p)).await.is_err() {
                            break None;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break None,
                    Some(Ok(_)) => {}
                }
            }
            _ = ping.tick() => {
                if last_frame.elapsed() >= liveness_limit {
                    let _ = ws
                        .close(Some(CloseFrame { code: CloseCode::Normal, reason: "liveness timeout".into() }))
                        .await;
                    break None;
                }
                let _ = tokio::time::timeout(state.ping_interval, ws.send(Message::Ping(Bytes::new()))).await;
            }
            _ = &mut deadline => {
                let _ = ws
                    .close(Some(CloseFrame { code: CloseCode::Normal, reason: "wait timeout".into() }))
                    .await;
                break None;
            }
        }
    };

    if let Some((peer_ws, peer_permit)) = paired {
        bridge(ws, peer_ws, state.ping_interval, state.idle_timeout).await;
        drop(peer_permit);
        drop(permit);
        return;
    }

    // Remove ourselves from the waiting queue if still present.
    {
        let mut rooms = state.rooms.lock().await;
        if let Some(queue) = rooms.get_mut(&room) {
            let own = match role {
                RelayRole::Host => &mut queue.waiting_hosts,
                RelayRole::Client => &mut queue.waiting_clients,
            };
            own.retain(|e| e.id != id);
            if queue.waiting_hosts.is_empty() && queue.waiting_clients.is_empty() {
                rooms.remove(&room);
            }
        }
    }
    // If a peer sent itself right as we exited the loop, close it cleanly.
    if let Ok((mut stray_ws, stray_permit)) = rx.try_recv() {
        let _ = stray_ws.close(None).await;
        drop(stray_permit);
    }
    drop(permit);
}

/// Signal `{"ready":true}` to both peers and bidirectionally forward binary frames.
async fn bridge(mut a: WsStream, mut b: WsStream, ping_interval: Duration, idle_timeout: Duration) {
    let ready_a = a.send(Message::Text(READY_FRAME.into()));
    let ready_b = b.send(Message::Text(READY_FRAME.into()));
    let (ra, rb) = tokio::join!(ready_a, ready_b);
    if ra.is_err() || rb.is_err() {
        let _ = a.close(None).await;
        let _ = b.close(None).await;
        return;
    }

    let (mut a_sink, mut a_stream) = a.split();
    let (mut b_sink, mut b_stream) = b.split();
    let (to_a_tx, mut to_a_rx) = mpsc::channel::<Message>(64);
    let (to_b_tx, mut to_b_rx) = mpsc::channel::<Message>(64);

    let write_a = async move {
        while let Some(msg) = to_a_rx.recv().await {
            if a_sink.send(msg).await.is_err() {
                break;
            }
        }
        let _ = a_sink.close().await;
    };

    let write_b = async move {
        while let Some(msg) = to_b_rx.recv().await {
            if b_sink.send(msg).await.is_err() {
                break;
            }
        }
        let _ = b_sink.close().await;
    };

    let pump_ab = {
        let to_a = to_a_tx.clone();
        let to_b = to_b_tx.clone();
        async move {
            loop {
                match tokio::time::timeout(idle_timeout, a_stream.next()).await {
                    Ok(Some(Ok(Message::Binary(data)))) => {
                        if to_b.send(Message::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(Ok(Message::Ping(p)))) => {
                        if to_a.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(Ok(Message::Pong(_)))) => {}
                    Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Err(_))) | Ok(None) | Err(_) => break,
                    Ok(Some(Ok(_))) => {}
                }
            }
        }
    };

    let pump_ba = {
        let to_a = to_a_tx.clone();
        let to_b = to_b_tx.clone();
        async move {
            loop {
                match tokio::time::timeout(idle_timeout, b_stream.next()).await {
                    Ok(Some(Ok(Message::Binary(data)))) => {
                        if to_a.send(Message::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(Ok(Message::Ping(p)))) => {
                        if to_b.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(Ok(Message::Pong(_)))) => {}
                    Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Err(_))) | Ok(None) | Err(_) => break,
                    Ok(Some(Ok(_))) => {}
                }
            }
        }
    };

    let pinger = {
        let to_a = to_a_tx.clone();
        let to_b = to_b_tx.clone();
        async move {
            let mut ticker = tokio::time::interval(ping_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if to_a.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
                if to_b.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
            }
        }
    };

    let write_a_task = tokio::spawn(write_a);
    let write_b_task = tokio::spawn(write_b);

    tokio::select! {
        _ = pump_ab => {}
        _ = pump_ba => {}
        _ = pinger => {}
    }

    drop(to_a_tx);
    drop(to_b_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = write_a_task.await;
        let _ = write_b_task.await;
    })
    .await;
}
