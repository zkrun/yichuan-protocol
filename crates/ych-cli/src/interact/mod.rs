//! P3 CLI (spec rev 4): exec flags for stdin and terminals, `ych in`,
//! `ych screen`, and the condition forms of `ych wait`. main.rs only parses
//! and dispatches; each card fills in its own file here.

pub mod input; // P3-07
pub mod screen; // P3-05
pub mod wait; // P3-07

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Args;
use ych_proto::ExecArgs;
use ych_proto::interact::{PtySize, Stdin, StdinMode, StdinText};

/// `ych x` / `ych sh` flags for interactive jobs (spec §12.9, §12.12).
#[derive(Args, Debug, Default)]
pub struct ExecInteract {
    /// Keep the job's stdin open as a pipe; answer prompts with `ych in`
    #[arg(long, conflicts_with_all = ["stdin", "pty"])]
    pub pipe: bool,
    /// Use this local UTF-8 file as the job's stdin (`ych sh` still reads its script from stdin)
    #[arg(long, value_name = "FILE", conflicts_with = "pty")]
    pub stdin: Option<PathBuf>,
    /// Run in a terminal on the host (needs tmux there); optional size COLSxROWS
    #[arg(long, value_name = "COLSxROWS", num_args = 0..=1, default_missing_value = "")]
    pub pty: Option<String>,
}

impl ExecInteract {
    pub fn apply(&self, args: &mut ExecArgs) -> Result<()> {
        if self.pipe {
            args.stdin = Some(Stdin::Mode(StdinMode::Pipe));
        }
        if let Some(path) = &self.stdin {
            if path.as_os_str() == "-" {
                bail!("--stdin takes a file, not -; to run a script from stdin use ych sh HOST");
            }
            let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
            let text = String::from_utf8(bytes).map_err(|_| {
                anyhow::anyhow!("{} is not UTF-8; upload it with ych put and redirect it in ych sh", path.display())
            })?;
            if text.is_empty() {
                bail!("{} is empty; no job was started. Without --stdin the job gets an empty stdin", path.display());
            }
            args.stdin = Some(Stdin::Text(StdinText { text }));
        }
        if let Some(size) = &self.pty {
            args.pty = Some(parse_pty(size)?);
        }
        Ok(())
    }
}

/// `""` → server defaults; `COLSxROWS` → both.
fn parse_pty(size: &str) -> Result<PtySize> {
    if size.is_empty() {
        return Ok(PtySize::default());
    }
    let Some((c, r)) = size.split_once(['x', 'X']) else { bail!("--pty takes COLSxROWS, e.g. 120x40") };
    Ok(PtySize { cols: Some(c.parse().context("--pty columns")?), rows: Some(r.parse().context("--pty rows")?) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_sizes() -> Result<()> {
        assert_eq!(parse_pty("")?, PtySize::default());
        assert_eq!(parse_pty("100x30")?, PtySize { cols: Some(100), rows: Some(30) });
        assert!(parse_pty("100").is_err());
        assert!(parse_pty("ax3").is_err());
        Ok(())
    }

    #[test]
    fn pipe_sets_stdin() -> Result<()> {
        let mut args = ExecArgs::default();
        ExecInteract { pipe: true, ..Default::default() }.apply(&mut args)?;
        assert_eq!(args.stdin, Some(Stdin::Mode(StdinMode::Pipe)));
        assert!(args.pty.is_none());
        Ok(())
    }
}
