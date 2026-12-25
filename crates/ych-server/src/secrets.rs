//! Host-only provisioning and askpass. No network operation exposes these helpers.
use anyhow::{Context, Result, ensure};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(target_os = "linux")]
use std::io::{BufRead, IsTerminal, Read};
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use ych_platform::secret_store;

fn state_dir(state: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = state {
        return Ok(path.to_owned());
    }
    let home = home::home_dir().context("missing home")?;
    Ok(crate::DaemonConfig::load(&home.join(".config/ych/daemon.toml"))?.state_dir)
}

#[cfg(target_os = "linux")]
pub fn askpass(state: Option<&Path>) -> Result<()> {
    ensure!(!io::stdout().is_terminal(), "askpass requires a pipe");
    let state = state_dir(state)?;
    let _dir = secret_store::private_dir(&state)?;
    let secret = secret_store::read_secret(&state.join("secrets/sudo"))?;
    writeln!(io::stdout().lock(), "{secret}")?;
    Ok(())
}

#[cfg(target_os = "linux")]
struct Terminal(String);
#[cfg(target_os = "linux")]
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/stty").arg(&self.0).status();
    }
}

#[cfg(target_os = "linux")]
fn prompt() -> Result<String> {
    ensure!(io::stdin().is_terminal() && io::stderr().is_terminal(), "secret set requires a local terminal");
    let saved = Command::new("/usr/bin/stty").arg("-g").stdin(std::process::Stdio::inherit()).output()?;
    ensure!(saved.status.success(), "cannot read terminal settings");
    let guard = Terminal(String::from_utf8(saved.stdout)?.trim().into());
    ensure!(
        Command::new("/usr/bin/stty").args(["-echo", "-echonl", "-isig"]).status()?.success(),
        "cannot disable echo"
    );
    eprint!("Secret: ");
    let mut input = String::new();
    let result = io::stdin().lock().take(4097).read_line(&mut input);
    drop(guard);
    eprintln!();
    result?;
    ensure!(
        input.pop() == Some('\n') && !input.is_empty() && input.len() <= 4095 && !input.contains(['\0', '\r', '\x03']),
        "invalid or cancelled input"
    );
    Ok(input)
}

#[cfg(windows)]
fn prompt() -> Result<String> {
    Ok(ych_platform::windows::console::read_hidden_line("Secret: ")?)
}

pub fn set(name: &str, state: Option<&Path>) -> Result<()> {
    ensure!(
        !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
        "invalid secret name"
    );
    let state = state_dir(state)?;
    let value = prompt()?;
    let dir = secret_store::private_dir(&state)?;
    // Keep askpass and the shim's registered snapshot in sync throughout a job.
    dir.try_lock().context("secrets in use by running jobs")?;
    let base = state.join("secrets");
    let tmp = base.join(format!(".set-{}", std::process::id()));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(target_os = "linux")]
    options.mode(0o600);
    let mut file = options.open(&tmp)?;
    let result = (|| -> io::Result<()> {
        file.write_all(value.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, base.join(name))?;
        #[cfg(target_os = "linux")]
        dir.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result?;
    Ok(())
}

/// Cover diagnostics and metadata (including sticky state), not just log bytes.
/// Work on decoded strings so an escaped quote cannot corrupt the JSON envelope.
pub(crate) async fn mask_response(response: crate::Resp, mask: &ych_text::redact::Redactor) -> crate::Resp {
    use http_body_util::BodyExt;
    use serde_json::Value;
    use ych_text::redact::{Policy, Redactor};

    fn visit(value: &mut Value, scope: &str, mask: &Redactor) {
        match value {
            Value::Object(map) => {
                let job = map.get("job").and_then(Value::as_str).unwrap_or(scope).to_owned();
                for (key, field) in map {
                    // Keep protocol enums, ids and field paths machine-readable.
                    if !matches!(key.as_str(), "job" | "state" | "code" | "signal" | "untrusted" | "proto" | "role") {
                        visit(field, &job, mask);
                    }
                }
            }
            Value::Array(items) => {
                for field in items {
                    visit(field, scope, mask);
                }
            }
            Value::String(text) => *text = mask.scrub_text(scope, text, Policy::RegisteredOnly),
            _ => (),
        }
    }
    // Binary results (fs.read_bytes) are exact by contract; their handler
    // refuses ranges with registered secrets instead (spec §14.6, ADR-0014).
    if response.headers().get("content-type").is_some_and(|v| v.as_bytes() != b"application/json") {
        return response;
    }
    let status = response.status();
    let body = response.into_body().collect().await.unwrap_or_else(|never| match never {}).to_bytes();
    let Ok(mut value) = serde_json::from_slice(&body) else {
        return crate::json(500, &serde_json::json!({}));
    };
    visit(&mut value, "", mask);
    crate::json(status.as_u16(), &value)
}
