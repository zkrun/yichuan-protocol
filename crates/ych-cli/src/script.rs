//! The script of `ych sh`, read from this process's stdin, and line ends of
//! what is sent to a host.

use std::io::{IsTerminal, Read};

use anyhow::{Context, Result, bail};
use ych_client::{CallError, Client};
use ych_proto::ExecArgs;
use ych_proto::interact::Stdin;

/// Read the script. An empty one is an error: the host would run it at once,
/// with exit 0 and no output, which looks like a job that lost its script.
/// `with_input`: the call also has `--stdin FILE`, easily mistaken for the
/// way to pass the script (T-02).
pub fn read(with_input: bool) -> Result<String> {
    let mut stdin = std::io::stdin();
    if stdin.is_terminal() {
        bail!("ych sh reads the script from stdin, e.g. ych sh HOST <<'EOF' ... EOF{}", input_hint(with_input));
    }
    let mut script = String::new();
    stdin.read_to_string(&mut script).context("read the script from stdin")?;
    if is_blank(&script) {
        bail!(
            "the script on stdin is empty; no job was started. Send a script file with: ych sh HOST < FILE \
             (in PowerShell: cmd /c \"ych sh HOST < FILE\"){}",
            input_hint(with_input)
        );
    }
    // Windows PowerShell 5.1 writes UTF-8 files with a byte order mark, which
    // a shell takes as part of the first command.
    Ok(script.strip_prefix('\u{feff}').map(str::to_owned).unwrap_or(script))
}

/// Turn CRLF into LF in a script for a host that is not Windows: PowerShell
/// ends what it pipes with CRLF, and a POSIX shell reads the CR as part of
/// the command. `--stdin` content is data, so it is sent as it is, with a
/// note. The host's system comes from `hello` (cached for a day), and only
/// text with a CRLF needs it. A CR that no LF follows is kept.
pub async fn line_ends(client: &Client, args: &mut ExecArgs) -> Result<(), CallError> {
    let in_script = args.sh.as_deref().is_some_and(has_crlf);
    let in_input = matches!(&args.stdin, Some(Stdin::Text(input)) if has_crlf(&input.text));
    if !(in_script || in_input) || client.hello().await?.host.os == "windows" {
        return Ok(());
    }
    if in_script {
        args.sh = args.sh.take().map(|script| script.replace("\r\n", "\n"));
    }
    if in_input {
        eprintln!(
            "ych: note: the --stdin file has Windows line ends (CRLF) and is sent unchanged; \
             a shell that reads it as a script will fail on them"
        );
    }
    Ok(())
}

fn has_crlf(text: &str) -> bool {
    text.contains("\r\n")
}

fn input_hint(with_input: bool) -> &'static str {
    if with_input { ". --stdin FILE is the input of the script, not the script itself" } else { "" }
}

/// Nothing but white space, or a byte order mark (PowerShell adds a line end
/// even to an empty string).
fn is_blank(script: &str) -> bool {
    script.trim_start_matches('\u{feff}').trim().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blank_scripts() {
        for blank in ["", "\n", "\r\n", " \t\r\n\r\n", "\u{feff}", "\u{feff}\r\n"] {
            assert!(is_blank(blank), "{blank:?}");
        }
        for script in [":", "# comment\n", "\u{feff}echo hi\r\n"] {
            assert!(!is_blank(script), "{script:?}");
        }
    }
}
