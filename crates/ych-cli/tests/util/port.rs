//! Ports for test daemons and for "nothing listens here" checks.

use std::net::TcpListener;
use std::sync::atomic::{AtomicU32, Ordering};

/// Below the ephemeral ranges of Linux (32768+) and Windows (49152+).
const FIRST: u32 = 20_000;
const COUNT: u32 = 12_000;
static NEXT: AtomicU32 = AtomicU32::new(0);

/// A free loopback port, handed out once per test process. Not `bind(":0")`:
/// the kernel may give such a port to any parallel connection or listener
/// between its release here and the daemon's own bind. Nothing gets a port
/// of this range unless it asks for it; the process id spreads concurrent
/// test runs over the range.
pub fn free_port() -> std::io::Result<u16> {
    let start = std::process::id().wrapping_mul(97);
    for _ in 0..COUNT {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = (FIRST + start.wrapping_add(n) % COUNT) as u16;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    Err(std::io::Error::other("no free port between 20000 and 31999"))
}
