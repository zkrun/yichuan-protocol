//! MCP transports: stdio (line-delimited JSON-RPC) and Streamable HTTP (`/mcp`).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use crate::mcp::protocol::{Dispatcher, ERR_PARSE, JsonRpcResponse};

/// Maximum HTTP request body size for `POST /mcp` (2 MiB).
const MAX_HTTP_BODY: usize = 2 * 1024 * 1024;

/// Serve MCP over stdio: one JSON-RPC message per line on stdin, responses on stdout.
/// Diagnostics go to stderr only so stdout remains a clean JSON-RPC stream.
pub async fn run_stdio(dispatcher: Arc<Dispatcher>) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(64);
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = rx.recv().await {
            stdout.write_all(line.as_bytes()).await.context("write stdout")?;
            stdout.flush().await.context("flush stdout")?;
        }
        Ok::<(), anyhow::Error>(())
    });
    let mut tasks = tokio::task::JoinSet::new();

    while let Some(line) = lines.next_line().await.context("read stdin")? {
        let trimmed = line.trim().to_owned();
        if trimmed.is_empty() {
            continue;
        }
        let disp = Arc::clone(&dispatcher);
        let tx = tx.clone();
        tasks.spawn(async move {
            let reply = match disp.handle_raw(&trimmed).await {
                Ok(Some(val)) => Some(val),
                Ok(None) => None,
                Err(err_resp) => serde_json::to_value(err_resp).ok(),
            };
            if let Some(val) = reply {
                let mut out = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_owned());
                out.push('\n');
                let _ = tx.send(out).await;
            }
        });
    }
    drop(tx);
    while let Some(joined) = tasks.join_next().await {
        joined.context("stdio request task")?;
    }
    writer.await.context("stdout writer")??;
    Ok(())
}

/// Serve MCP over Streamable HTTP (`POST /mcp`).
pub async fn run_http(dispatcher: Arc<Dispatcher>, addr: SocketAddr, token: Option<String>) -> Result<()> {
    let listener = TcpListener::bind(addr).await.with_context(|| format!("bind {addr}"))?;
    let local_addr = listener.local_addr().context("read local bind address")?;
    eprintln!("ych mcp: listening on http://{local_addr}/mcp");

    let expected_hash = token.map(|t| sha256_bytes(t.as_bytes()));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("ych mcp: shutting down");
                break;
            }
            accepted = listener.accept() => {
                let (stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("ych mcp: accept error: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let disp = Arc::clone(&dispatcher);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req| {
                        let disp = Arc::clone(&disp);
                        async move { Ok::<_, Infallible>(handle_http_request(req, disp, expected_hash).await) }
                    });
                    if let Err(e) = Builder::new(TokioExecutor::new()).serve_connection(io, service).await {
                        eprintln!("ych mcp: connection error: {e}");
                    }
                });
            }
        }
    }
    Ok(())
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Constant-time 32-byte equality check (same pattern as `ych-auth::bearer`).
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Verify an HTTP `Authorization: Bearer <token>` header against the expected
/// SHA-256 hash in constant time. Never logs the token.
pub fn verify_bearer(expected_hash: &[u8; 32], auth_header: Option<&str>) -> bool {
    let Some(raw) = auth_header else {
        return false;
    };
    let mut parts = raw.split_whitespace();
    let Some(scheme) = parts.next() else {
        return false;
    };
    let Some(token) = parts.next() else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") || parts.next().is_some() || token.is_empty() {
        return false;
    }
    let got = sha256_bytes(token.as_bytes());
    ct_eq_32(&got, expected_hash)
}

async fn handle_http_request(
    req: Request<Incoming>,
    dispatcher: Arc<Dispatcher>,
    expected_hash: Option<[u8; 32]>,
) -> Response<Full<Bytes>> {
    if req.uri().path() != "/mcp" {
        return text_response(StatusCode::NOT_FOUND, "not found");
    }

    if req.headers().contains_key(header::ORIGIN) {
        return text_response(StatusCode::FORBIDDEN, "origin not allowed");
    }

    if req.method() == Method::OPTIONS {
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(header::ALLOW, "POST, GET, OPTIONS")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }

    if let Some(expected) = &expected_hash {
        let auth = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        if !verify_bearer(expected, auth) {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(header::WWW_AUTHENTICATE, "Bearer")
                .header(header::CACHE_CONTROL, "no-store")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"error":"unauthorized"}"#)))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
        }
    }

    match *req.method() {
        Method::GET => {
            // Streamable HTTP servers that do not expose an SSE stream on GET
            // MUST return 405 Method Not Allowed.
            Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(header::ALLOW, "POST, OPTIONS")
                .header(header::CACHE_CONTROL, "no-store")
                .body(Full::new(Bytes::new()))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
        }
        Method::POST => handle_post(req, dispatcher).await,
        _ => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, "POST, GET, OPTIONS")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
    }
}

fn is_json_content_type(value: Option<&hyper::header::HeaderValue>) -> bool {
    let Some(value) = value.and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let media = value.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("application/json")
}

async fn handle_post(req: Request<Incoming>, dispatcher: Arc<Dispatcher>) -> Response<Full<Bytes>> {
    if !is_json_content_type(req.headers().get(header::CONTENT_TYPE)) {
        return text_response(StatusCode::UNSUPPORTED_MEDIA_TYPE, "content-type must be application/json");
    }
    let limited = Limited::new(req.into_body(), MAX_HTTP_BODY);
    let collected = match limited.collect().await {
        Ok(c) => c,
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("length limit exceeded") {
                return text_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            }
            return text_response(StatusCode::BAD_REQUEST, "failed to read request body");
        }
    };
    let bytes = collected.to_bytes();
    let Ok(raw) = std::str::from_utf8(&bytes) else {
        let err = JsonRpcResponse::err(serde_json::Value::Null, ERR_PARSE, "request body must be valid UTF-8");
        return json_response(StatusCode::BAD_REQUEST, &err);
    };

    match dispatcher.handle_raw(raw).await {
        Ok(Some(val)) => json_response(StatusCode::OK, &val),
        Ok(None) => Response::builder()
            .status(StatusCode::ACCEPTED)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
        Err(err_resp) => json_response(StatusCode::BAD_REQUEST, &err_resp),
    }
}

fn json_response<T: serde::Serialize>(status: StatusCode, payload: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn text_response(status: StatusCode, msg: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from_static(msg.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_verification_is_exact_and_case_insensitive_scheme() {
        let hash = sha256_bytes(b"s3cr3t-token");
        assert!(verify_bearer(&hash, Some("Bearer s3cr3t-token")));
        assert!(verify_bearer(&hash, Some("bearer s3cr3t-token")));
        assert!(!verify_bearer(&hash, Some("Bearer wrong-token")));
        assert!(!verify_bearer(&hash, Some("Basic s3cr3t-token")));
        assert!(!verify_bearer(&hash, Some("Bearer s3cr3t-token extra")));
        assert!(!verify_bearer(&hash, Some("Bearer ")));
        assert!(!verify_bearer(&hash, None));
    }
}
