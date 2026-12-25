//! `ych schema [OP]`: machine-readable operation specs from `OP_SPECS`
//! (design §2.5, §5.5). P7 uses the `effects` field to derive MCP tool hints.

use anyhow::{Result, bail};
use serde::Serialize;
use ych_proto::{OP_SPECS, OpSpec};

use crate::out::outln;

#[derive(Serialize)]
struct Schema {
    proto: &'static str,
    rev: u32,
    ops: &'static [OpSpec],
}

pub fn run(op: Option<&str>) -> Result<()> {
    match op {
        Some(name) => {
            let Some(spec) = ych_proto::ops::lookup(name) else {
                bail!("unknown op {name:?}");
            };
            outln!("{}", serde_json::to_string_pretty(spec)?);
        }
        None => {
            let schema = Schema { proto: ych_proto::PROTO, rev: ych_proto::REV, ops: OP_SPECS };
            outln!("{}", serde_json::to_string_pretty(&schema)?);
        }
    }
    Ok(())
}
