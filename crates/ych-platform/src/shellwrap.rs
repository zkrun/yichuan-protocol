//! POSIX `sh` wrapper used for sticky state capture (spec §10).
//!
//! The user's script is embedded verbatim in a single `-c` argument after a
//! prelude that installs an `EXIT` trap. The trap writes the current working
//! directory and `env -0` output (NUL-delimited) to a job-local file, using a
//! temporary file and `mv` so the daemon never sees a partial capture. The
//! trap preserves the script's exit status. Functions and aliases are never
//! captured; only exported environment entries are.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Name of the capture file inside a job directory.
pub const STICKY_FILE: &str = "sticky.raw";

/// Upper bound on a capture file read by the daemon.
pub const MAX_CAPTURE_BYTES: u64 = 4 * 1024 * 1024;

/// Location of the sticky capture file for a job directory.
pub fn sticky_path(job_dir: &Path) -> PathBuf {
    job_dir.join(STICKY_FILE)
}

/// Quote one word for a POSIX shell (single quotes, `'\''` for embedded quotes).
fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Wrap `script` for the host shell. `script` is placed into the returned
/// single argument unchanged (never re-quoted). `capture_path` should be
/// absolute; the trap writes there only on shell exit.
pub fn wrap(script: &str, capture_path: &Path) -> String {
    let path = capture_path.to_string_lossy();
    let quoted = shell_quote(&path);
    let mut out = String::with_capacity(script.len() + 600);
    out.push_str("__ych_sticky_path=");
    out.push_str(&quoted);
    out.push('\n');
    // Resolve helper binaries before the user's PATH can change.
    out.push_str("__ych_sticky_env=$(command -v env 2>/dev/null) || __ych_sticky_env=env\n");
    out.push_str("__ych_sticky_mv=$(command -v mv 2>/dev/null) || __ych_sticky_mv=mv\n");
    out.push_str("__ych_sticky_rm=$(command -v rm 2>/dev/null) || __ych_sticky_rm=rm\n");
    out.push_str(
        "__ych_sticky_exit() {\n\
         \x20   __ych_sticky_status=$?\n\
         \x20   trap - EXIT\n\
         \x20   umask 077\n\
         \x20   __ych_sticky_cwd=$(command pwd -P 2>/dev/null) || __ych_sticky_cwd=''\n\
         \x20   __ych_sticky_tmp=\"${__ych_sticky_path}.tmp.$$\"\n\
         \x20   if { command printf '%s\\0' \"$__ych_sticky_cwd\"; \"${__ych_sticky_env:-env}\" -0; } >\"$__ych_sticky_tmp\" 2>/dev/null; then\n\
         \x20       \"${__ych_sticky_mv:-mv}\" -f \"$__ych_sticky_tmp\" \"$__ych_sticky_path\" 2>/dev/null || \"${__ych_sticky_rm:-rm}\" -f \"$__ych_sticky_tmp\" 2>/dev/null || true\n\
         \x20   else\n\
         \x20       \"${__ych_sticky_rm:-rm}\" -f \"$__ych_sticky_tmp\" 2>/dev/null || true\n\
         \x20   fi\n\
         \x20   exit \"$__ych_sticky_status\"\n\
         }\n\
         trap __ych_sticky_exit EXIT\n",
    );
    out.push_str(script);
    out
}

/// Parsed contents of a sticky capture file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    pub cwd: String,
    pub env: BTreeMap<String, String>,
}

/// Parse the NUL-delimited capture: `cwd\0NAME=VALUE\0...`.
pub fn parse_capture(bytes: &[u8]) -> Option<Capture> {
    let sep = bytes.iter().position(|&b| b == 0)?;
    let cwd_bytes = &bytes[..sep];
    if cwd_bytes.is_empty() {
        return None;
    }
    let cwd = std::str::from_utf8(cwd_bytes).ok()?.to_owned();
    let rest = &bytes[sep + 1..];
    let mut env = BTreeMap::new();
    if !rest.is_empty() {
        // `env -0` terminates every entry with NUL; anything else is a
        // truncated or tampered file.
        if rest.last() != Some(&0) {
            return None;
        }
        for entry in rest[..rest.len() - 1].split(|&b| b == 0) {
            if entry.is_empty() {
                return None;
            }
            let eq = entry.iter().position(|&b| b == b'=')?;
            let name = std::str::from_utf8(&entry[..eq]).ok()?;
            if name.is_empty() {
                return None;
            }
            let value = std::str::from_utf8(&entry[eq + 1..]).ok()?;
            env.insert(name.to_owned(), value.to_owned());
        }
    }
    Some(Capture { cwd, env })
}

/// Read and parse a job's sticky capture file, rejecting non-regular files
/// and oversized captures. Any failure simply means no sticky update.
pub fn read_capture(job_dir: &Path) -> Option<Capture> {
    let path = sticky_path(job_dir);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_CAPTURE_BYTES {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    parse_capture(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nul_delimited_capture() {
        let raw = b"/tmp/a b\0PATH=/usr/bin:/bin\0EMPTY=\0";
        let cap = parse_capture(raw).expect("valid capture");
        assert_eq!(cap.cwd, "/tmp/a b");
        assert_eq!(cap.env.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
        assert_eq!(cap.env.get("EMPTY").map(String::as_str), Some(""));
        assert!(parse_capture(b"/tmp\0").is_some(), "empty env is valid");
        assert!(parse_capture(b"").is_none());
        assert!(parse_capture(b"\0PATH=/bin\0").is_none(), "empty cwd");
        assert!(parse_capture(b"/tmp\0PATH=/bin").is_none(), "missing NUL terminator");
        assert!(parse_capture(b"/tmp\0NOEQUALS\0").is_none());
        assert!(parse_capture(b"/tmp\0\0").is_none(), "empty env entry");
    }

    #[test]
    fn wrap_embeds_script_verbatim_and_quotes_path() {
        let script = "cd '/tmp/测试 目录'\nexit 3\n";
        let wrapper = wrap(script, Path::new("/state/it's/jobs/j1/sticky.raw"));
        assert!(wrapper.ends_with(script), "the script must stay one unquoted argument");
        assert!(wrapper.contains("__ych_sticky_path='/state/it'\\''s/jobs/j1/sticky.raw'"));
        assert!(wrapper.contains("trap __ych_sticky_exit EXIT"));
        assert!(wrapper.contains("command pwd -P"));
        assert!(wrapper.contains("exit \"$__ych_sticky_status\""));
    }

    #[test]
    #[cfg(unix)]
    fn trap_records_cwd_env_and_keeps_exit_code() -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(format!("ych-shellwrap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let capture_path = sticky_path(&dir);
        let script = "printf 'out:%s\\n' \"$1\"\ncd /tmp\nexport YCH_TEST_STICKY='a b'\nunset YCH_TEST_GONE\nexit 7\n";
        let wrapper = wrap(script, &capture_path);
        let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&wrapper)
            .arg("sh")
            .arg("arg-1")
            .env_clear()
            .env("PATH", &path)
            .env("YCH_TEST_GONE", "x")
            .output()?;
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "out:arg-1\n");
        assert!(out.stderr.is_empty(), "wrapper wrote to stderr: {}", String::from_utf8_lossy(&out.stderr));
        let cap = read_capture(&dir).expect("capture written");
        assert_eq!(cap.cwd, if cfg!(target_os = "macos") { "/private/tmp" } else { "/tmp" });
        assert_eq!(cap.env.get("YCH_TEST_STICKY").map(String::as_str), Some("a b"));
        assert!(!cap.env.contains_key("YCH_TEST_GONE"));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
