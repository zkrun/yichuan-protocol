//! Local loopback bridge adapting a paired WSS relay stream for `reqwest`.
//!
//! `reqwest` connects over `https://127.0.0.1:<ephemeral>` with the pinned
//! Ed25519 mTLS `rustls::ClientConfig`; each accepted loopback socket dials a
//! paired relay tunnel and forwards raw TLS ciphertext bidirectionally.

use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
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
                    match ych_relay::connect(&cfg).await {
                        Ok(mut relay_io) => {
                            if let Ok(mut guard) = err_sink.lock() {
                                *guard = None;
                            }
                            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut relay_io).await;
                        }
                        Err(e) => {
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
