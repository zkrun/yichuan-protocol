//! P2/P3 op routing (W0-02, W0-04). Only the integrator edits this table;
//! each card fills in its own module's `handle`, so card PRs do not touch lib.rs.
use std::time::Instant;

use bytes::Bytes;
use ych_auth::AuthorizedClient;
use ych_proto::{ErrorBody, ErrorCode};

use crate::{Resp, State};

/// One authorized, admitted request (spec §5.10 checks already passed).
pub(crate) struct Call<'a> {
    pub state: &'a State,
    pub client: &'a AuthorizedClient,
    pub op: &'a str,
    /// Validated ULID for `mutate` ops, empty otherwise.
    pub key: String,
    /// Raw query string; only `put.chunk` may have one (spec §5.8).
    pub query: Option<String>,
    pub body: Bytes,
    /// When `handle_authorized` received the request (P2-21).
    pub started: Instant,
}

pub(crate) async fn p2(call: Call<'_>) -> Resp {
    match call.op {
        // P2-03
        "fs.stat" | "fs.list" | "fs.read" | "fs.read_bytes" | "fs.hash" => crate::fs::read::handle(&call).await,
        // P2-04
        "fs.write" | "fs.edit" | "fs.move" | "fs.remove" | "fs.mkdir" => crate::fs::write::handle(&call).await,
        // P2-06
        "put.begin" | "put.chunk" | "put.commit" | "put.abort" => crate::xfer::handle(&call).await,
        // P2-05
        "hist.list" | "hist.get" | "undo" | "journal.verify" => crate::journal::handle(&call).await,
        // P2-07
        "op.get" => crate::opget::handle(&call).await,
        // P2-09
        "host.info" => crate::machine::handle(&call).await,
        // P2-11
        "job.lines" => crate::jobs::lines::handle(&call).await,
        // P3-01
        "job.input" => crate::jobs::input::handle(&call).await,
        // P3-05
        "job.screen" => crate::jobs::screen::handle(&call).await,
        // P3-06
        "wait" => crate::wait::handle(&call).await,
        other => not_implemented(other),
    }
}

/// Answer for an op whose card has not landed yet.
pub(crate) fn not_implemented(op: &str) -> Resp {
    crate::reply::<()>(Err(ErrorBody::new(ErrorCode::UnsupportedOp, format!("op {op:?} not implemented"))))
}
