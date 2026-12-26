//! Outbound relay dialer used by both `ychd` (host) and `ych` (client).

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use crate::config::RelayRole;
use crate::{HEADER_ROLE, HEADER_ROOM, validate_relay_url};

/// Parameters for dialing a relay server and waiting to be paired.
#[derive(Clone)]
pub struct RelayDialConfig {
    pub url: String,
    pub token: String,
    pub role: RelayRole,
    pub room: Option<String>,
    pub connect_timeout: Duration,
    pub ready_timeout: Duration,
    pub ping_interval: Duration,
    /// Optional custom TLS config (for tests); `None` uses system root CAs with `ring`.
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
    /// Optional HTTP CONNECT proxy URL (`http://host:port`, optional userinfo).
    /// Used for `wss://` dials. Loopback `ws://` never uses a proxy.
    pub proxy: Option<String>,
}

impl fmt::Debug for RelayDialConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayDialConfig")
            .field("url", &self.url)
            .field("role", &self.role)
            .field("room", &self.room)
            .field("ready_timeout", &self.ready_timeout)
            .finish_non_exhaustive()
    }
}

impl RelayDialConfig {
    pub fn new(url: impl Into<String>, token: impl Into<String>, role: RelayRole) -> Self {
        let ready_timeout = match role {
            RelayRole::Host => Duration::from_secs(300),
            RelayRole::Client => Duration::from_secs(30),
        };
        Self {
            url: url.into(),
            token: token.into(),
            role,
            room: None,
            connect_timeout: Duration::from_secs(10),
            ready_timeout,
            ping_interval: Duration::from_secs(20),
            tls_config: None,
            proxy: None,
        }
    }

    pub fn with_room(mut self, room: Option<String>) -> Self {
        self.room = room;
        self
    }

    pub fn with_proxy(mut self, proxy: Option<String>) -> Self {
        self.proxy = proxy;
        self
    }
}

enum ClientStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for ClientStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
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

async fn dial_tcp(cfg: &RelayDialConfig, host: &str, port: u16, use_tls: bool) -> Result<TcpStream> {
    let use_proxy = use_tls && cfg.proxy.as_ref().is_some_and(|p| !p.trim().is_empty());
    if use_proxy {
        let proxy = cfg.proxy.as_deref().unwrap_or_default();
        http_connect_proxy(proxy, host, port, cfg.connect_timeout).await
    } else {
        tokio::time::timeout(cfg.connect_timeout, TcpStream::connect((host, port)))
            .await
            .map_err(|_| anyhow!("timed out connecting to relay"))?
            .context("connect to relay")
    }
}

fn annotate_proxy_failure(err: anyhow::Error, cfg: &RelayDialConfig) -> anyhow::Error {
    if cfg.proxy.is_none() && cfg.url.starts_with("wss") && PROXY_VARS.iter().any(|name| env_var(name).is_some()) {
        return err.context("the proxy in the environment is not used for this relay (NO_PROXY, or not http://)");
    }
    err
}

const PROXY_VARS: [&str; 6] = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"];

fn env_var(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// The HTTP proxy that the environment names for a `wss://` relay, unless
/// `NO_PROXY` lists the relay's host. Other kinds, such as SOCKS, are skipped.
pub fn ambient_proxy(relay_url: &str) -> Option<String> {
    pick_proxy(relay_url, env_var)
}

fn pick_proxy(relay_url: &str, var: impl Fn(&str) -> Option<String>) -> Option<String> {
    let relay = url::Url::parse(relay_url).ok()?;
    let host = relay.host_str()?.to_ascii_lowercase();
    let excluded = var("NO_PROXY").or_else(|| var("no_proxy")).is_some_and(|list| {
        list.split(',').map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase()).any(|e| {
            e == "*" || (!e.is_empty() && (host == e || host.strip_suffix(&e).is_some_and(|rest| rest.ends_with('.'))))
        })
    });
    if excluded {
        return None;
    }
    PROXY_VARS
        .iter()
        .filter_map(|name| var(name))
        .map(|v| if v.contains("://") { v } else { format!("http://{v}") })
        .find(|v| v.get(..7).is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://")))
}

async fn http_connect_proxy(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream> {
    let proxy = url::Url::parse(proxy_url).map_err(|e| anyhow!("invalid proxy url ({e})"))?;
    anyhow::ensure!(proxy.scheme() == "http", "relay proxy must be http:// (HTTP CONNECT); got {}://", proxy.scheme());
    let phost = proxy.host_str().ok_or_else(|| anyhow!("proxy url missing host"))?.to_owned();
    let pport = proxy.port_or_known_default().ok_or_else(|| anyhow!("proxy url missing port"))?;
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect((phost.as_str(), pport)))
        .await
        .map_err(|_| anyhow!("timed out connecting to proxy"))?
        .context("connect to proxy")?;
    let _ = stream.set_nodelay(true);

    let authority = format!("{target_host}:{target_port}");
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n");
    if !proxy.username().is_empty() {
        let pass = proxy.password().unwrap_or("");
        let mut login = percent_decode(proxy.username());
        login.push(b':');
        login.extend(percent_decode(pass));
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", base64_encode(&login)));
    }
    req.push_str("\r\n");
    tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| anyhow!("timed out writing CONNECT to proxy"))?
        .context("write CONNECT to proxy")?;

    let mut buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 256];
    let header = loop {
        let n = tokio::time::timeout(timeout, stream.read(&mut tmp))
            .await
            .map_err(|_| anyhow!("timed out reading CONNECT response"))?
            .context("read CONNECT response")?;
        if n == 0 {
            bail!("proxy closed during CONNECT");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break buf[..pos].to_vec();
        }
        anyhow::ensure!(buf.len() < 8192, "proxy CONNECT response too large");
    };
    let status_line = std::str::from_utf8(&header).map_err(|_| anyhow!("proxy CONNECT response is not UTF-8"))?;
    let code = status_line
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("proxy CONNECT response missing status"))?;
    anyhow::ensure!(code == 200, "proxy CONNECT failed ({code})");
    Ok(stream)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// User and password as they are, not as the URL writes them (`%40` is `@`).
fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|b| char::from(*b).to_digit(16));
        if let (b'%', Some(high), Some(low)) = (bytes[i], hex(i + 1), hex(i + 2)) {
            out.push((high * 16 + low) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn default_wss_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    for cert in loaded.certs {
        let _ = roots.add(cert);
    }
    anyhow::ensure!(!roots.is_empty(), "no system root CA certificates available for wss://");
    let config = rustls::ClientConfig::builder_with_provider(ych_auth::provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

fn format_ws_error(err: WsError) -> anyhow::Error {
    match err {
        WsError::Http(resp) => {
            let status = resp.status();
            let reason =
                resp.body().as_ref().and_then(|b| std::str::from_utf8(b).ok()).map(str::trim).filter(|s| !s.is_empty());
            match reason {
                Some(msg) => anyhow!("relay rejected connection ({status}: {msg})"),
                None => anyhow!("relay rejected connection ({status})"),
            }
        }
        other => anyhow!("relay websocket handshake failed: {other}"),
    }
}

#[derive(serde::Deserialize)]
struct ReadySignal {
    ready: bool,
}

/// Dial the relay, authenticate, wait for `{"ready":true}`, and return a
/// bidirectional byte stream backed by WebSocket binary frames.
pub async fn connect(cfg: &RelayDialConfig) -> Result<DuplexStream> {
    let parsed = validate_relay_url(&cfg.url)?;
    let host = parsed.host_str().ok_or_else(|| anyhow!("relay url missing host"))?.to_owned();
    let port = parsed.port_or_known_default().ok_or_else(|| anyhow!("relay url missing port"))?;
    let use_tls = parsed.scheme() == "wss";

    let tcp = dial_tcp(cfg, &host, port, use_tls).await.map_err(|e| annotate_proxy_failure(e, cfg))?;
    let _ = tcp.set_nodelay(true);

    let transport = if use_tls {
        let tls_cfg = match &cfg.tls_config {
            Some(c) => Arc::clone(c),
            None => default_wss_tls_config()?,
        };
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let server_name =
            rustls::pki_types::ServerName::try_from(host).map_err(|_| anyhow!("invalid relay host name for TLS"))?;
        let tls = tokio::time::timeout(cfg.connect_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow!("timed out during relay TLS handshake"))?
            .context("relay TLS handshake")?;
        ClientStream::Tls(Box::new(tls))
    } else {
        ClientStream::Plain(tcp)
    };

    let mut req = cfg.url.as_str().into_client_request().context("build relay websocket request")?;
    let mut auth_val = HeaderValue::from_str(&format!("Bearer {}", cfg.token.trim()))
        .map_err(|_| anyhow!("invalid characters in relay token"))?;
    auth_val.set_sensitive(true);
    req.headers_mut().insert(tokio_tungstenite::tungstenite::http::header::AUTHORIZATION, auth_val);
    req.headers_mut().insert(HEADER_ROLE, HeaderValue::from_static(cfg.role.as_str()));
    if let Some(room) = &cfg.room {
        let room_val = HeaderValue::from_str(room.trim()).map_err(|_| anyhow!("invalid characters in relay room"))?;
        req.headers_mut().insert(HEADER_ROOM, room_val);
    }

    let (mut ws, _resp) = tokio::time::timeout(cfg.connect_timeout, tokio_tungstenite::client_async(req, transport))
        .await
        .map_err(|_| anyhow!("timed out during relay websocket handshake"))?
        .map_err(format_ws_error)?;

    // Wait for {"ready":true} while answering keepalive pings and checking liveness.
    // Three quiet ping periods with no received frame => dead peer / path.
    // Liveness is based on receive time so a stalled send cannot hide a dead path.
    let deadline = tokio::time::sleep(cfg.ready_timeout);
    tokio::pin!(deadline);
    // Before the ticker starts, so that its third tick is never just short of the limit.
    let mut last_frame = std::time::Instant::now();
    let mut ping = tokio::time::interval(cfg.ping_interval);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    let liveness_limit = cfg.ping_interval.saturating_mul(3);
    loop {
        tokio::select! {
            _ = &mut deadline => {
                let _ = ws.close(None).await;
                bail!("timed out waiting for relay peer");
            }
            frame = ws.next() => {
                last_frame = std::time::Instant::now();
                match frame {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(sig) = serde_json::from_str::<ReadySignal>(text.as_str())
                            && sig.ready
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        ws.send(Message::Pong(p)).await.context("reply to relay ping")?;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        let reason = frame.map(|f| f.reason.to_string()).unwrap_or_default();
                        if reason.is_empty() {
                            bail!("relay closed connection before pairing");
                        } else {
                            bail!("relay closed connection before pairing: {reason}");
                        }
                    }
                    Some(Err(e)) => bail!("relay error while waiting for peer: {e}"),
                    None => bail!("relay disconnected before pairing"),
                    Some(Ok(_)) => {}
                }
            }
            _ = ping.tick() => {
                if last_frame.elapsed() >= liveness_limit {
                    let _ = ws.close(None).await;
                    bail!("relay liveness timeout while waiting for peer");
                }
                let _ = tokio::time::timeout(cfg.ping_interval, ws.send(Message::Ping(Bytes::new()))).await;
            }
        }
    }

    // Bridge the paired WebSocket stream to a Tokio DuplexStream.
    const DUPLEX_BUF: usize = 64 * 1024;
    const CHUNK_SIZE: usize = 32 * 1024;
    let (app_io, bridge_io) = tokio::io::duplex(DUPLEX_BUF);
    let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_io);
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (to_ws_tx, mut to_ws_rx) = mpsc::channel::<Message>(64);
    let ping_interval = cfg.ping_interval;

    tokio::spawn(async move {
        let writer = tokio::spawn(async move {
            while let Some(msg) = to_ws_rx.recv().await {
                if ws_sink.send(msg).await.is_err() {
                    break;
                }
            }
            let _ = ws_sink.close().await;
        });

        let to_ws = {
            let tx = to_ws_tx.clone();
            async move {
                let mut buf = vec![0u8; CHUNK_SIZE];
                loop {
                    match bridge_read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(Message::Binary(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        };

        let from_ws = {
            let tx = to_ws_tx.clone();
            async move {
                while let Some(frame) = ws_stream.next().await {
                    match frame {
                        Ok(Message::Binary(data)) => {
                            if bridge_write.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        Ok(Message::Ping(p)) => {
                            if tx.send(Message::Pong(p)).await.is_err() {
                                break;
                            }
                        }
                        Ok(Message::Pong(_)) => {}
                        Ok(Message::Close(_)) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                let _ = bridge_write.shutdown().await;
            }
        };

        let pinger = {
            let tx = to_ws_tx.clone();
            async move {
                let mut ticker = tokio::time::interval(ping_interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    if tx.send(Message::Ping(Bytes::new())).await.is_err() {
                        break;
                    }
                }
            }
        };

        tokio::select! {
            _ = to_ws => {}
            _ = from_ws => {}
            _ = pinger => {}
        }

        drop(to_ws_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    });

    Ok(app_io)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::config::{RelayServerConfig, RoomConfig};
    use crate::server::RelayServer;

    async fn start_relay(
        host_tok: &str,
        client_tok: &str,
        client_wait_s: u64,
    ) -> Result<(String, tokio::sync::oneshot::Sender<()>, crate::RelayStats)> {
        start_relay_with_ping(host_tok, client_tok, client_wait_s, 5).await
    }

    async fn start_relay_with_ping(
        host_tok: &str,
        client_tok: &str,
        client_wait_s: u64,
        ping_interval_s: u64,
    ) -> Result<(String, tokio::sync::oneshot::Sender<()>, crate::RelayStats)> {
        let cfg = RelayServerConfig {
            listen: "127.0.0.1:0".parse()?,
            cert: None,
            key: None,
            rooms: vec![RoomConfig {
                name: "default".to_owned(),
                host_token: Some(host_tok.to_owned()),
                host_token_sha256: None,
                client_token: Some(client_tok.to_owned()),
                client_token_sha256: None,
            }],
            max_connections: 32,
            max_waiting_hosts_per_room: 8,
            max_waiting_clients_per_room: 8,
            ping_interval_s,
            host_wait_timeout_s: 30,
            client_wait_timeout_s: client_wait_s,
            idle_timeout_s: 30,
        };
        let server = RelayServer::bind(cfg).await?;
        let stats = server.stats();
        let url = format!("ws://{}/v1/relay", server.local_addr());
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = server
                .run_until(async {
                    let _ = stop_rx.await;
                })
                .await;
        });
        Ok((url, stop_tx, stats))
    }

    #[test]
    fn proxy_from_the_environment() {
        let pick = |vars: &[(&str, &str)]| {
            pick_proxy("wss://relay.example.com/v1/relay", |name| {
                vars.iter().find(|(n, _)| *n == name).map(|(_, v)| (*v).to_owned())
            })
        };
        assert_eq!(pick(&[]), None);
        assert_eq!(pick(&[("HTTPS_PROXY", "http://p:3128")]).as_deref(), Some("http://p:3128"));
        assert_eq!(pick(&[("https_proxy", "p:3128")]).as_deref(), Some("http://p:3128"));
        assert_eq!(pick(&[("ALL_PROXY", "socks5://p:1080")]), None);
        for listed in ["relay.example.com", "a.test, .example.com", "example.com", "*"] {
            assert_eq!(pick(&[("HTTPS_PROXY", "http://p:3128"), ("NO_PROXY", listed)]), None, "{listed}");
        }
        for other in ["ample.com", "relay.example.org", ""] {
            assert!(pick(&[("HTTPS_PROXY", "http://p:3128"), ("NO_PROXY", other)]).is_some(), "{other}");
        }
    }

    /// The tunnel goes through CONNECT, with the login decoded from the URL.
    #[tokio::test]
    async fn dials_through_an_http_proxy() -> Result<()> {
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://me:a%40b@{}", proxy.local_addr()?);
        let dial =
            tokio::spawn(
                async move { http_connect_proxy(&url, "relay.example.com", 443, Duration::from_secs(5)).await },
            );
        let (mut conn, _) = proxy.accept().await?;
        let mut head = Vec::new();
        while find_header_end(&head).is_none() {
            let mut buf = [0u8; 256];
            let n = conn.read(&mut buf).await?;
            anyhow::ensure!(n > 0, "proxy request cut off");
            head.extend_from_slice(&buf[..n]);
        }
        let head = String::from_utf8(head)?;
        assert!(head.starts_with("CONNECT relay.example.com:443 HTTP/1.1\r\n"), "{head}");
        // base64("me:a@b")
        assert!(head.contains("Proxy-Authorization: Basic bWU6YUBi\r\n"), "{head}");
        conn.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
        let mut tunnel = dial.await??;
        conn.write_all(b"through").await?;
        let mut buf = [0u8; 7];
        tunnel.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"through");
        Ok(())
    }

    #[tokio::test]
    async fn pairs_host_and_client_and_forwards_bytes() -> Result<()> {
        let (url, _stop, _stats) = start_relay("host-secret", "client-secret", 5).await?;
        let host_cfg = RelayDialConfig::new(url.clone(), "host-secret", RelayRole::Host);
        let client_cfg = RelayDialConfig::new(url, "client-secret", RelayRole::Client);

        let (host_res, client_res) = tokio::join!(connect(&host_cfg), connect(&client_cfg));
        let (mut host_io, mut client_io) = (host_res?, client_res?);

        client_io.write_all(b"ping from client").await?;
        let mut buf = [0u8; 32];
        let n = host_io.read(&mut buf).await?;
        assert_eq!(&buf[..n], b"ping from client");

        host_io.write_all(b"pong from host").await?;
        let n = client_io.read(&mut buf).await?;
        assert_eq!(&buf[..n], b"pong from host");
        Ok(())
    }

    #[tokio::test]
    async fn rejects_unauthorized_wrong_role_and_wrong_room() -> Result<()> {
        let (url, _stop, _stats) = start_relay("host-secret", "client-secret", 2).await?;

        // Bad token -> 401
        let bad_tok = RelayDialConfig::new(url.clone(), "nope", RelayRole::Client);
        let err = connect(&bad_tok).await.expect_err("bad token must fail").to_string();
        assert!(err.contains("401"), "expected 401, got: {err}");

        // Host token used as Client -> 403
        let wrong_role = RelayDialConfig::new(url.clone(), "host-secret", RelayRole::Client);
        let err = connect(&wrong_role).await.expect_err("wrong role must fail").to_string();
        assert!(err.contains("403"), "expected 403, got: {err}");

        // Valid token with wrong room -> 403
        let wrong_room =
            RelayDialConfig::new(url, "client-secret", RelayRole::Client).with_room(Some("other".to_owned()));
        let err = connect(&wrong_room).await.expect_err("wrong room must fail").to_string();
        assert!(err.contains("403"), "expected 403, got: {err}");
        Ok(())
    }

    #[tokio::test]
    async fn client_times_out_when_no_host_is_waiting() -> Result<()> {
        let (url, _stop, _stats) = start_relay("host-secret", "client-secret", 1).await?;
        let client_cfg = RelayDialConfig::new(url, "client-secret", RelayRole::Client);
        let err = connect(&client_cfg).await.expect_err("should time out").to_string();
        assert!(err.contains("closed") || err.contains("timeout"), "got: {err}");
        Ok(())
    }

    #[test]
    fn validates_relay_urls() {
        assert!(crate::validate_relay_url("wss://relay.example.com/v1/relay").is_ok());
        assert!(crate::validate_relay_url("ws://127.0.0.1:7024/v1/relay").is_ok());
        assert!(crate::validate_relay_url("ws://localhost:7024/v1/relay").is_ok());
        assert!(crate::validate_relay_url("ws://relay.example.com/v1/relay").is_err());
        assert!(crate::validate_relay_url("https://relay.example.com/v1/relay").is_err());
        assert!(crate::validate_relay_url("wss://user:pass@relay.example.com/v1/relay").is_err());
    }

    #[tokio::test]
    async fn fifo_pairing_and_dead_waiting_host_skipped() -> Result<()> {
        let (url, _stop, _stats) = start_relay("host-secret", "client-secret", 5).await?;
        let host_cfg = RelayDialConfig::new(url.clone(), "host-secret", RelayRole::Host);
        let client_cfg = RelayDialConfig::new(url.clone(), "client-secret", RelayRole::Client);

        // Connect host 1 and host 2 in order, then wait briefly so host 1 is queued first.
        let h1 = tokio::spawn({
            let cfg = host_cfg.clone();
            async move { connect(&cfg).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let h2 = tokio::spawn({
            let cfg = host_cfg.clone();
            async move { connect(&cfg).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Client 1 must pair with host 1 (FIFO).
        let mut c1 = connect(&client_cfg).await?;
        let mut h1_io = h1.await??;
        c1.write_all(b"first").await?;
        let mut buf = [0u8; 16];
        let n = h1_io.read(&mut buf).await?;
        assert_eq!(&buf[..n], b"first");

        // Client 2 pairs with host 2.
        let mut c2 = connect(&client_cfg).await?;
        let mut h2_io = h2.await??;
        c2.write_all(b"second").await?;
        let n = h2_io.read(&mut buf).await?;
        assert_eq!(&buf[..n], b"second");

        // Dead waiting host: start a host, abort it, start a healthy host, verify client pairs with healthy host.
        let dead = tokio::spawn({
            let cfg = host_cfg.clone();
            async move { connect(&cfg).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        dead.abort();
        let _ = dead.await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let alive = tokio::spawn({
            let cfg = host_cfg;
            async move { connect(&cfg).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut c3 = connect(&client_cfg).await?;
        let mut alive_io = alive.await??;
        c3.write_all(b"alive").await?;
        let n = alive_io.read(&mut buf).await?;
        assert_eq!(&buf[..n], b"alive");
        Ok(())
    }

    #[tokio::test]
    async fn silent_waiting_host_is_dropped_so_client_pairs_healthy_host() -> Result<()> {
        // Host connects, then stops reading/writing without closing the socket.
        // After three quiet ping periods the relay must drop it so a later
        // client pairs with a healthy host.
        let (url, _stop, _stats) = start_relay_with_ping("host-secret", "client-secret", 10, 1).await?;

        let zombie = {
            let url = url.clone();
            tokio::spawn(async move {
                use tokio_tungstenite::tungstenite::client::IntoClientRequest;
                use tokio_tungstenite::tungstenite::http::HeaderValue;
                let parsed = url::Url::parse(&url).expect("zombie url");
                let host = parsed.host_str().expect("host").to_owned();
                let port = parsed.port_or_known_default().expect("port");
                let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await.expect("tcp");
                let _ = tcp.set_nodelay(true);
                let mut req = url.as_str().into_client_request().expect("request");
                req.headers_mut().insert(
                    tokio_tungstenite::tungstenite::http::header::AUTHORIZATION,
                    HeaderValue::from_static("Bearer host-secret"),
                );
                req.headers_mut().insert(crate::HEADER_ROLE, HeaderValue::from_static("host"));
                let (ws, _) = tokio_tungstenite::client_async(req, tcp).await.expect("zombie handshake");
                // Keep the socket open but do not poll it (no reads, no pongs).
                let _ws = ws;
                tokio::time::sleep(Duration::from_secs(60)).await;
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Wait past three 1s ping periods.
        tokio::time::sleep(Duration::from_millis(3500)).await;

        let healthy_cfg = {
            let mut c = RelayDialConfig::new(url.clone(), "host-secret", RelayRole::Host);
            c.ping_interval = Duration::from_secs(1);
            c.ready_timeout = Duration::from_secs(5);
            c
        };
        let client_cfg = {
            let mut c = RelayDialConfig::new(url, "client-secret", RelayRole::Client);
            c.ping_interval = Duration::from_secs(1);
            c.ready_timeout = Duration::from_secs(5);
            c
        };
        let healthy = tokio::spawn(async move { connect(&healthy_cfg).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut client_io = connect(&client_cfg).await?;
        let mut host_io = healthy.await??;
        client_io.write_all(b"healthy").await?;
        let mut buf = [0u8; 16];
        let n = host_io.read(&mut buf).await?;
        assert_eq!(&buf[..n], b"healthy");
        zombie.abort();
        Ok(())
    }

    #[tokio::test]
    async fn client_abandon_clears_waiting_queue() -> Result<()> {
        let (url, _stop, stats) = start_relay("host-secret", "client-secret", 5).await?;
        let mut client_cfg = RelayDialConfig::new(url, "client-secret", RelayRole::Client);
        client_cfg.ready_timeout = Duration::from_millis(400);
        client_cfg.ping_interval = Duration::from_millis(200);

        let err = connect(&client_cfg).await.expect_err("client must give up without a host");
        let msg = err.to_string();
        assert!(
            msg.contains("timeout") || msg.contains("timed out") || msg.contains("closed") || msg.contains("liveness"),
            "unexpected error: {msg}"
        );

        // The waiting-client placeholder must be gone promptly.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let (_hosts, clients) = stats.waiting_len("default").await;
            if clients == 0 {
                break;
            }
            anyhow::ensure!(tokio::time::Instant::now() < deadline, "waiting client queue not cleared");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }
}
