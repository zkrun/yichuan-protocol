//! Persistent session contracts (spec §10).
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionOpenArgs {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionGetArgs {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSetArgs {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// A null value unsets the variable, including one inherited from base_env.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, Option<String>>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionListArgs {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCloseArgs {
    pub name: String,
}

/// Open, get and set share the same public snapshot. Never expose base_env.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionResult {
    pub name: String,
    pub cwd: String,
    pub shell: String,
    /// Names with overrides or removals, never their values.
    pub env: Vec<String>,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionListResult {
    pub sessions: Vec<SessionResult>,
    pub untrusted: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionCloseResult {
    pub closed: bool,
}

/// Changes committed by the initial exec wait. Only variable names are returned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sticky {
    pub cwd: String,
    pub env: Vec<String>,
}
