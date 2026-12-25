//! `ych pty-pipe`: the pane output forwarder started by `tmux pipe-pane -O`
//! (spec §12.12, PR #70 ruling M2).

use std::path::Path;

/// Forward stdin verbatim into the job's FIFO, then report that everything
/// up to the end of stdin was passed on.
///
/// Blocks opening `<dir>/pty.fifo` for writing (the shim opens the read end
/// first). After stdin reaches EOF it creates `<dir>/pty.piped` and only then
/// closes the FIFO and exits 0. Any error creates no `pty.piped` and returns
/// an error (the caller exits non-zero).
#[cfg(unix)]
pub fn pipe(dir: &Path) -> anyhow::Result<()> {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};

    use super::PIPED_FILE;

    let mut out = OpenOptions::new().write(true).open(dir.join("pty.fifo"))?;
    let mut input = io::stdin().lock();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.write_all(&buf[..n])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    File::create(dir.join(PIPED_FILE))?;
    drop(out);
    Ok(())
}

#[cfg(not(unix))]
pub fn pipe(_dir: &Path) -> anyhow::Result<()> {
    anyhow::bail!("terminal jobs are not supported on this platform")
}
