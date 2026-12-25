//! `host.info` machine state (spec §18.3). Every list is bounded and says how
//! much it left out; unreadable parts become notes, not errors.
use serde::{Deserialize, Serialize};

pub const DEFAULT_INFO_BUDGET: u32 = 4000;
pub const MIN_INFO_BUDGET: u32 = 1024;
pub const MAX_INFO_BUDGET: u32 = 65_536;
pub const DEFAULT_INFO_ITEMS: u32 = 20;
pub const MAX_INFO_ITEMS: u32 = 200;
/// Log lines and list strings are shortened to this many Unicode characters (with `…`).
pub const MAX_INFO_LINE: usize = 200;
/// `host` and `os.*` are shortened until their JSON-escaped form is at most
/// this many bytes, so the result with empty lists fits `MIN_INFO_BUDGET`
/// (worst case 974 bytes, spec §18.3).
pub const MAX_INFO_HEADER: usize = 64;

/// `untrusted` of `host.info` (spec §14.5, §18.3).
pub const INFO_UNTRUSTED: &[&str] = &[
    "host",
    "os.name",
    "os.kernel",
    "os.arch",
    "disks.items[].mount",
    "disks.items[].fs",
    "listeners.items[].addr",
    "listeners.items[].process",
    "failed_units.items[]",
    "errors.items[].text",
    "notes.items[]",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInfoArgs {
    /// Upper bound for the compact JSON result, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<u32>,
    /// Upper bound for each list before the budget is applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u32>,
}

/// A list cut to fit: `omitted` counts items known but not returned.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Bounded<T> {
    pub items: Vec<T>,
    pub omitted: u32,
}

impl<T> Default for Bounded<T> {
    fn default() -> Self {
        Bounded { items: Vec::new(), omitted: 0 }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OsInfo {
    /// e.g. `Debian GNU/Linux 13 (trixie)` (PRETTY_NAME).
    pub name: String,
    pub kernel: String,
    pub arch: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemInfo {
    pub total: u64,
    pub available: u64,
    pub swap_total: u64,
    pub swap_free: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskInfo {
    pub mount: String,
    pub fs: String,
    pub size: u64,
    pub avail: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Listener {
    /// `tcp`, `tcp6`, `udp` or `udp6`.
    pub proto: String,
    pub addr: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Process name (comm), when visible to the daemon's user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLine {
    /// `kernel` or `journal`.
    pub source: String,
    /// Unix milliseconds, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t: Option<u64>,
    /// Masked and shortened (spec §14.2).
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostInfoResult {
    pub host: String,
    pub os: OsInfo,
    pub uptime_s: u64,
    /// 1, 5 and 15 minute load averages.
    pub load: [f64; 3],
    pub cpus: u32,
    pub mem: MemInfo,
    pub disks: Bounded<DiskInfo>,
    pub listeners: Bounded<Listener>,
    pub failed_units: Bounded<String>,
    /// Errors from the last hour, newest first (spec §18.3).
    pub errors: Bounded<LogLine>,
    /// One line per part that could not be read; trimmed last.
    pub notes: Bounded<String>,
    pub untrusted: Vec<String>,
}
