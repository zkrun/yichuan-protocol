//! Client-side MCP (Model Context Protocol) facade: `ych mcp` (design §5.5, P7).
//!
//! Exposes a focused set of remote-execution and file tools backed by
//! `ych-client` over either stdio (default) or Streamable HTTP (`/mcp`).
//! Never modifies or couples into `ychd`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use clap::Args;

pub mod protocol;
pub mod tools;
pub mod transport;

use protocol::Dispatcher;

#[derive(Args, Debug)]
pub struct McpArgs {
    /// Serve MCP over stdio (line-delimited JSON-RPC; default when --http is not set)
    #[arg(long, conflicts_with = "http")]
    pub stdio: bool,
    /// Serve MCP over Streamable HTTP on ADDR (POST /mcp), e.g. 127.0.0.1:8787
    #[arg(long, value_name = "ADDR")]
    pub http: Option<String>,
    /// Bearer token required on HTTP requests (or set YCH_MCP_TOKEN)
    #[arg(long, env = "YCH_MCP_TOKEN", hide_env_values = true)]
    pub token: Option<String>,
    /// Allow binding --http to a non-loopback address (requires --token)
    #[arg(long)]
    pub allow_remote: bool,
}

pub async fn run(config_path: PathBuf, args: &McpArgs) -> Result<u8> {
    let dispatcher = Arc::new(Dispatcher::new(config_path));

    if let Some(addr_str) = &args.http {
        let addr: SocketAddr = addr_str
            .parse()
            .with_context(|| format!("invalid --http address {addr_str:?}; expected IP:PORT such as 127.0.0.1:8787"))?;
        let token = args.token.clone().filter(|t| !t.is_empty());
        if !addr.ip().is_loopback() {
            ensure!(args.allow_remote, "refusing to bind --http to non-loopback address {addr} without --allow-remote");
            ensure!(
                token.is_some(),
                "binding --http to non-loopback address {addr} requires --token (or YCH_MCP_TOKEN)"
            );
        }
        transport::run_http(dispatcher, addr, token).await?;
    } else {
        transport::run_stdio(dispatcher).await?;
    }
    Ok(0)
}
