//! Local loopback bridge adapting a paired WSS relay stream for `reqwest`.
//!
//! `reqwest` connects over `https://127.0.0.1:<ephemeral>` with the pinned
//! Ed25519 mTLS `rustls::ClientConfig`; each accepted loopback socket dials a
//! paired relay tunnel and forwards raw TLS ciphertext bidirectionally.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use ych_relay::RelayDialConfig;

/// How long a paired host may take to answer the TLS ClientHello.
const HOST_ANSWER: Duration = Duration::from_secs(10);
/// Far more than a client sends before it has the answer.
const MAX_EARLY: usize = 64 * 1024;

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
        Self::start_with(dial_cfg, HOST_ANSWER)
    }

    fn start_with(dial_cfg: RelayDialConfig, host_answer: Duration) -> Result<Self> {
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
                    if let Err(e) = serve(&cfg, &mut tcp, host_answer).await {
                        // Before the close, so that the caller finds the reason.
                        if let Ok(mut guard) = err_sink.lock() {
                            *guard = Some(format!("{e:#}"));
                        }
                        let _ = tcp.shutdown().await;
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

/// Dial the relay for one local connection and forward it. An error means that
/// no host answered; the caller may connect again.
async fn serve(cfg: &RelayDialConfig, tcp: &mut TcpStream, host_answer: Duration) -> Result<()> {
    let mut buf = [0u8; 4096];
    // `reqwest` sends its TLS ClientHello at once. Take it while dialing: a close
    // behind unread bytes would stay invisible, and an abandoned dial would keep
    // its place in the relay's queue and later use up a waiting host.
    let mut early = Vec::new();
    let mut relay = {
        let dial = ych_relay::connect(cfg);
        tokio::pin!(dial);
        loop {
            tokio::select! {
                dialed = &mut dial => break dialed?,
                read = tcp.read(&mut buf), if early.len() < MAX_EARLY => match read {
                    Ok(n) if n > 0 => early.extend_from_slice(&buf[..n]),
                    _ => return Ok(()),
                },
            }
        }
    };
    relay.write_all(&early).await?;
    // The relay can pair us with a host whose network has just gone. A live one
    // answers the ClientHello at once; do not spend the whole budget on another.
    let deadline = tokio::time::sleep(host_answer);
    tokio::pin!(deadline);
    let mut down = [0u8; 4096];
    loop {
        tokio::select! {
            _ = &mut deadline => bail!("the host paired by the relay did not answer"),
            read = relay.read(&mut down) => {
                let n = read?;
                ensure!(n > 0, "the relay closed the connection before the host answered");
                tcp.write_all(&down[..n]).await?;
                break;
            }
            read = tcp.read(&mut buf) => match read {
                Ok(n) if n > 0 => relay.write_all(&buf[..n]).await?,
                _ => return Ok(()),
            },
        }
    }
    let _ = tokio::io::copy_bidirectional(tcp, &mut relay).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use ych_relay::{RelayRole, RelayServer, RelayServerConfig, RelayStats};

    use super::*;

    async fn relay() -> Result<(String, RelayStats)> {
        let server = RelayServer::bind(RelayServerConfig::parse(
            "listen = \"127.0.0.1:0\"\n[[rooms]]\nname = \"r\"\nhost_token = \"host\"\nclient_token = \"client\"\n",
        )?)
        .await?;
        let (url, stats) = (format!("ws://{}/v1/relay", server.local_addr()), server.stats());
        tokio::spawn(server.run_until(std::future::pending()));
        Ok((url, stats))
    }

    async fn connect_local(bridge: &RelayBridge) -> Result<TcpStream> {
        let addr = bridge.local_base().strip_prefix("https://").context("local base")?;
        let mut local = TcpStream::connect(addr).await?;
        local.write_all(b"client hello").await?;
        Ok(local)
    }

    async fn wait_for_clients(stats: &RelayStats, want: usize) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(5);
        while stats.waiting_len("r").await.1 != want {
            ensure!(Instant::now() < end, "the relay never had {want} waiting client(s)");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    }

    /// The local side has sent bytes and then gives up: its place in the relay's
    /// queue is free long before the ready timeout (30 s).
    #[tokio::test]
    async fn abandoned_connection_leaves_the_relay_queue() -> Result<()> {
        let (url, stats) = relay().await?;
        let bridge = RelayBridge::start(RelayDialConfig::new(url, "client", RelayRole::Client))?;
        let local = connect_local(&bridge).await?;
        wait_for_clients(&stats, 1).await?;
        drop(local);
        wait_for_clients(&stats, 0).await
    }

    /// A paired host that stays silent is given up, with the reason.
    #[tokio::test]
    async fn silent_host_is_given_up() -> Result<()> {
        let (url, _stats) = relay().await?;
        let host_cfg = RelayDialConfig::new(url.clone(), "host", RelayRole::Host);
        let host = tokio::spawn(async move { ych_relay::connect(&host_cfg).await });
        let dial = RelayDialConfig::new(url, "client", RelayRole::Client);
        let bridge = RelayBridge::start_with(dial, Duration::from_millis(500))?;
        let mut local = connect_local(&bridge).await?;
        let _silent = host.await??;
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(10), local.read(&mut buf)).await??;
        assert_eq!(n, 0);
        let reason = bridge.take_last_error().unwrap_or_default();
        assert!(reason.contains("did not answer"), "{reason}");
        Ok(())
    }
}
