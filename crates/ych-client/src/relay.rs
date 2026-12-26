//! Local loopback bridge adapting a paired WSS relay stream for `reqwest`.
//!
//! `reqwest` connects over `https://127.0.0.1:<ephemeral>` with the pinned
//! Ed25519 mTLS `rustls::ClientConfig`; each accepted loopback socket dials a
//! paired relay tunnel and forwards raw TLS ciphertext bidirectionally.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use ych_relay::RelayDialConfig;

pub(crate) struct RelayBridge {
    local_base: String,
    last_error: Arc<Mutex<Option<String>>>,
    task: JoinHandle<()>,
}

impl Drop for RelayBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RelayBridge {
    pub(crate) fn start(dial_cfg: RelayDialConfig) -> Result<Self> {
        let handle = tokio::runtime::Handle::try_current().context("relay client requires an active Tokio runtime")?;
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").context("bind local loopback relay bridge")?;
        std_listener.set_nonblocking(true)?;
        let local_addr = std_listener.local_addr()?;
        let listener = TcpListener::from_std(std_listener)?;
        let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let err_sink = Arc::clone(&last_error);

        let task = handle.spawn(async move {
            loop {
                let Ok((mut tcp, _peer)) = listener.accept().await else {
                    break;
                };
                let _ = tcp.set_nodelay(true);
                let cfg = dial_cfg.clone();
                let err_sink = Arc::clone(&err_sink);
                tokio::spawn(async move {
                    // Dial the relay while watching the local socket. If reqwest
                    // (or any peer) closes first, cancel the dial so the relay
                    // waiting queue does not keep a placeholder connection.
                    let dial = ych_relay::connect(&cfg);
                    tokio::pin!(dial);
                    let outcome = tokio::select! {
                        biased;
                        res = &mut dial => res,
                        closed = wait_local_closed(&mut tcp) => Err(anyhow::anyhow!(closed)),
                    };
                    match outcome {
                        Ok(mut relay_io) => {
                            if let Ok(mut guard) = err_sink.lock() {
                                *guard = None;
                            }
                            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut relay_io).await;
                        }
                        Err(e) => {
                            let _ = tcp.shutdown().await;
                            if let Ok(mut guard) = err_sink.lock() {
                                *guard = Some(format!("{e:#}"));
                            }
                        }
                    }
                });
            }
        });

        Ok(Self { local_base: format!("https://127.0.0.1:{}", local_addr.port()), last_error, task })
    }

    pub(crate) fn local_base(&self) -> &str {
        &self.local_base
    }

    pub(crate) fn take_last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|mut g| g.take())
    }
}

/// Resolves when the local peer half-closes or the socket errors.
/// Uses `peek` so a TLS ClientHello already written by reqwest is not consumed.
async fn wait_local_closed(tcp: &mut tokio::net::TcpStream) -> &'static str {
    loop {
        if tcp.readable().await.is_err() {
            return "local relay bridge peer closed during dial";
        }
        let mut buf = [0u8; 1];
        match tcp.peek(&mut buf).await {
            Ok(0) => return "local relay bridge peer closed during dial",
            Ok(_) => {
                // Buffered bytes (usually the TLS ClientHello). Wait for FIN only.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(_) => return "local relay bridge peer closed during dial",
        }
    }
}
