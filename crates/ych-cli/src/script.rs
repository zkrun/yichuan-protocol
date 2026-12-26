//! The script of `ych sh`, read from this process's stdin.

use std::io::{IsTerminal, Read};

use anyhow::{Context, Result, bail};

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
    Ok(script)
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
