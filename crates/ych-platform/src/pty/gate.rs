//! `ych pty-gate <dir>`: the pane's process of a terminal job (spec §12.12).

use std::path::Path;

#[cfg(unix)]
pub fn gate(dir: &Path) -> anyhow::Result<()> {
    use std::time::{Duration, Instant};

    use anyhow::Context;

    use crate::{ExitInfo, PTY_EXIT, PTY_GO, SPEC_FILE, ShimSpec};

    let go = dir.join(PTY_GO);
    let until = Instant::now() + Duration::from_secs(10);
    while !go.exists() {
        if Instant::now() >= until {
            anyhow::bail!("pty-gate: pty.go did not appear");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // Program, environment and working directory come from spec.json, not
    // through tmux's command line or pane environment (spec §12.12, PR #70
    // ruling M3). Only TERM comes from the pane (tmux's value).
    let spec: ShimSpec = crate::read_json(&dir.join(SPEC_FILE)).context("pty-gate: read spec.json")?;
    let Some(program) = spec.program.first().cloned() else {
        let info = ExitInfo {
            code: Some(126),
            error: Some("pty-gate: empty program".to_owned()),
            end_ms: crate::now_ms(),
            ..Default::default()
        };
        let _ = crate::write_json_atomic(&dir.join(PTY_EXIT), &info);
        wait_release(dir, Duration::from_secs(30));
        std::process::exit(126);
    };
    let term = std::env::var_os("TERM");
    let mut command = std::process::Command::new(&program);
    command.args(&spec.program[1..]);
    command.env_clear();
    command.envs(spec.env.iter().map(|(k, v)| (k, v)));
    match term {
        Some(term) => {
            command.env("TERM", term);
        }
        None => {
            command.env_remove("TERM");
        }
    }
    command.current_dir(&spec.cwd);
    let spawned = command.spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            let code = if e.kind() == std::io::ErrorKind::NotFound { 127 } else { 126 };
            let info = ExitInfo {
                code: Some(code),
                error: Some(format!("cannot execute {program:?}: {e}")),
                end_ms: crate::now_ms(),
                ..Default::default()
            };
            let _ = crate::write_json_atomic(&dir.join(PTY_EXIT), &info);
            wait_release(dir, Duration::from_secs(30));
            std::process::exit(code);
        }
    };
    // Ignore terminal signals in the gate itself *after* spawning the
    // program, so the program keeps the default dispositions. The gate must
    // survive to record the program's status (spec §12.12).
    use nix::sys::signal::{SigHandler, Signal};
    #[allow(unsafe_code)]
    // SAFETY: `signal(2)` sets one constant signal number to `SIG_IGN`; no
    // memory is passed or shared and all signal numbers are valid constants.
    unsafe {
        for sig in [Signal::SIGINT, Signal::SIGQUIT, Signal::SIGTSTP, Signal::SIGHUP, Signal::SIGTERM] {
            let _ = nix::sys::signal::signal(sig, SigHandler::SigIgn);
        }
    }
    use std::os::unix::process::ExitStatusExt;
    let status = child.wait().context("pty-gate: wait for program")?;
    let signal = status.signal();
    let code = status.code();
    let info = ExitInfo {
        code,
        signal: signal.map(crate::proc::ych_signal::name),
        end_ms: crate::now_ms(),
        ..Default::default()
    };
    crate::write_json_atomic(&dir.join(PTY_EXIT), &info).context("pty-gate: write pty.exit")?;
    // Hold the session id until the shim releases the gate after cleanup
    // and screen capture (spec §12.12 "Session identity"); at the latest
    // 30 s after the program ended. No extra grace period: the shim saves
    // the screen before creating pty.release (PR #70 ruling M1).
    wait_release(dir, Duration::from_secs(30));
    let exit_code = code.unwrap_or_else(|| signal.map(|s| 128 + s).unwrap_or(0));
    std::process::exit(exit_code);
}

#[cfg(unix)]
fn wait_release(dir: &Path, limit: std::time::Duration) {
    use std::time::Instant;

    let release = dir.join(crate::PTY_RELEASE);
    let until = Instant::now() + limit;
    while !release.exists() {
        if Instant::now() >= until {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(not(unix))]
pub fn gate(_dir: &Path) -> anyhow::Result<()> {
    anyhow::bail!("terminal jobs are not supported on this platform")
}
