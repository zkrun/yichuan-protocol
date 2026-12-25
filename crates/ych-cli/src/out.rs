//! stdout helpers for the CLI (card P2-24).
//!
//! `println!` panics with `failed printing to stdout: Broken pipe` when the
//! reader of `ych ... | head` closes the pipe. `outln!` / `out!` and
//! [`write_all`] write to the locked stdout instead: a closed pipe
//! (`ErrorKind::BrokenPipe`, including Windows `ERROR_NO_DATA`) exits
//! silently with 141 (128 + SIGPIPE, what the shell sees for a process killed
//! by SIGPIPE); any other stdout error is reported on stderr and exits 74.
//!
//! stderr (`eprintln!`) is unchanged. The same binary's daemon, shim,
//! `pty-gate` and `pty-pipe` paths do not write through these helpers, and
//! SIGPIPE keeps its default Rust disposition (ignored) — never
//! `signal(SIGPIPE, SIG_DFL)`.

use std::io::{self, ErrorKind, Write};

/// Write `bytes` to the locked stdout and flush it.
///
/// On a closed pipe: no output to stderr, `exit(141)`. On any other stdout
/// error: `ych: stdout: <error>` on stderr and `exit(74)`.
pub fn write_all(bytes: &[u8]) {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    if let Err(e) = lock.write_all(bytes).and_then(|()| lock.flush()) {
        fail(&e);
    }
}

fn is_broken_pipe(e: &io::Error) -> bool {
    if e.kind() == ErrorKind::BrokenPipe {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_NO_DATA (232): writing to a pipe whose read end closed. std
        // maps it to BrokenPipe on current toolchains; keep the raw Win32
        // code explicit so the mapping cannot regress.
        if e.raw_os_error() == Some(232) {
            return true;
        }
    }
    false
}

fn fail(e: &io::Error) -> ! {
    if is_broken_pipe(e) {
        std::process::exit(141);
    }
    eprintln!("ych: stdout: {e}");
    std::process::exit(74);
}

/// Like `println!`, but through [`write_all`] (quiet exit 141 on a closed pipe).
macro_rules! outln {
    () => {
        $crate::out::write_all(b"\n")
    };
    ($($arg:tt)*) => {{
        let mut line = format!($($arg)*);
        line.push('\n');
        $crate::out::write_all(line.as_bytes());
    }};
}

/// Like `print!`, but through [`write_all`] (quiet exit 141 on a closed pipe).
macro_rules! out {
    ($($arg:tt)*) => {{
        let text = format!($($arg)*);
        $crate::out::write_all(text.as_bytes());
    }};
}

pub(crate) use {out, outln};
