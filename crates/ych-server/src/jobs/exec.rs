use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use ych_platform::{SPEC_FILE, ShimSpec, os};
use ych_proto::{ErrorBody, ErrorCode, ExecArgs};

use super::{
    ApiResult, JobStore, internal,
    store::{Meta, Reservation, publish},
};
use crate::session::{ExecSession, ExecStart, StickyContext, home_dir};

/// Defaults that stop common tools from waiting for a human (spec §12.5).
const NONINTERACTIVE_ENV: &[(&str, &str)] = &[
    ("PAGER", "cat"),
    ("GIT_PAGER", "cat"),
    ("SYSTEMD_PAGER", ""),
    ("MANPAGER", "cat"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GCM_INTERACTIVE", "never"),
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("PIP_NO_INPUT", "1"),
    ("PYTHONUNBUFFERED", "1"),
    ("NO_COLOR", "1"),
    ("TERM", "dumb"),
];

enum LaunchKind {
    Argv(Vec<String>),
    /// The original script; wrapped for sticky capture once the job dir exists.
    Sh(String),
}

/// Outcome of the first exec phase.
pub(crate) enum Begin {
    /// The key is already bound to this request: return that job, no sticky.
    Replay(String),
    /// A new launch; holds the per-key lock until `launch` finishes.
    Fresh(Pending),
}

pub(crate) struct Pending {
    reservation: Reservation,
    _guard: std::fs::File,
}

fn validate(args: &ExecArgs) -> ApiResult<LaunchKind> {
    if args.timeout_ms == Some(0) {
        return Err(ErrorBody::new(ErrorCode::BadRequest, "timeout_ms must be positive"));
    }
    // Rev 4 combinations and ranges (spec §12.9, §12.12).
    if let Some(pty) = &args.pty {
        use ych_proto::interact::{PTY_COLS, PTY_ROWS};
        let bad = |msg: &str| Err(ErrorBody::new(ErrorCode::BadRequest, msg.to_owned()));
        if args.stdin.is_some() {
            return bad("stdin cannot be combined with pty");
        }
        if args.keep_background == Some(true) {
            return bad("keep_background cannot be combined with pty");
        }
        if pty.cols.is_some_and(|c| !PTY_COLS.contains(&c)) || pty.rows.is_some_and(|r| !PTY_ROWS.contains(&r)) {
            return bad("pty needs cols 20-500 and rows 5-200");
        }
    }
    match (&args.argv, &args.sh) {
        (Some(argv), None) if !argv.is_empty() => Ok(LaunchKind::Argv(argv.clone())),
        (None, Some(script)) => Ok(LaunchKind::Sh(script.clone())),
        _ => Err(ErrorBody::new(ErrorCode::BadRequest, "exactly one of argv (non-empty) or sh is required")),
    }
}

impl JobStore {
    /// First phase of exec, before any session is touched (spec §7): look the
    /// key up, validate, take the per-key lock (409 while another request
    /// holds it) and look again. A replay or mismatch ends here, so a 422 or
    /// a replay after `session.close` has no side effects.
    pub(crate) fn begin_exec(
        &self,
        args: &ExecArgs,
        client: &ych_auth::AuthorizedClient,
        key: &str,
        body: &[u8],
    ) -> ApiResult<Begin> {
        let reservation = Reservation::new(self, &client.fingerprint, key, body);
        if let Some(id) = reservation.lookup(self, false)? {
            return Ok(Begin::Replay(id));
        }
        validate(args)?;
        let guard = reservation.lock()?;
        if let Some(id) = reservation.lookup(self, true)? {
            return Ok(Begin::Replay(id));
        }
        Ok(Begin::Fresh(Pending { reservation, _guard: guard }))
    }

    /// Second phase: launch in the opened session. The caller still holds the
    /// key lock from `begin_exec`, so no competing request can bind the key.
    pub(crate) fn launch(
        &self,
        args: &ExecArgs,
        client: &ych_auth::AuthorizedClient,
        pending: Pending,
        sess: ExecSession,
    ) -> ApiResult<ExecStart> {
        let Pending { reservation, _guard } = pending;
        let kind = validate(args)?;
        let home = home_dir();
        let cwd = match &args.cwd {
            Some(c) => home.join(c), // absolute paths replace `home`
            None => PathBuf::from(&sess.cwd),
        };
        if !cwd.is_dir() {
            return Err(ErrorBody::new(ErrorCode::BadRequest, format!("cwd is not a directory: {}", cwd.display())));
        }
        // Base environment, then session overrides, then noninteractive
        // defaults, then per-call overrides (spec §10).
        let mut env: BTreeMap<String, String> = sess.base_env.clone();
        for (k, v) in &sess.overrides {
            match v {
                Some(v) => {
                    env.insert(k.clone(), v.clone());
                }
                None => {
                    env.remove(k);
                }
            }
        }
        for (k, v) in NONINTERACTIVE_ENV {
            env.insert((*k).into(), (*v).into());
        }
        #[cfg(target_os = "linux")]
        ych_platform::shim::sudo::environment(&self.state_dir.canonicalize().map_err(internal)?, &mut env)
            .map_err(internal)?;
        for (k, v) in args.env.iter().flatten() {
            let name = ych_platform::hostenv::name(k);
            match v {
                Some(v) => {
                    env.insert(name.into_owned(), v.clone());
                }
                None => {
                    env.remove(name.as_ref());
                }
            }
        }
        let launch_env = env.clone();
        let stdin = super::input::stdin_kind(args)?;
        // Every 501 of spec §12.9/§12.12 is decided here, before an id or a
        // job directory exists.
        let pty_check = self.pty_check(args)?;

        // Serialize admission through publication of meta.json (ADR-0005).
        let _admission = self.admission.lock().map_err(|_| internal("admission lock poisoned"))?;
        self.check_capacity()?;
        let id = self.next_id().map_err(internal)?; // creates the job directory (0700)
        let dir = self.root.join(&id);
        let dir_abs = std::fs::canonicalize(&dir).map_err(internal)?;
        let (program, cmd) = match &kind {
            LaunchKind::Argv(argv) => (argv.clone(), argv.join(" ")),
            LaunchKind::Sh(script) => (
                os::shell_argv(&sess.shell, script, &dir_abs).map_err(internal)?,
                script.lines().next().unwrap_or_default().to_owned(),
            ),
        };
        let pty = self.pty_spec(pty_check, &id).map_err(internal)?;
        super::input::prepare_stdin(&dir, args, stdin).map_err(internal)?;
        let spec = ShimSpec {
            program,
            cwd: cwd.clone(),
            env: env.into_iter().collect(),
            timeout_ms: args.timeout_ms,
            keep_background: args.keep_background.unwrap_or(false),
            stdin,
            pty,
        };
        ych_platform::write_json_atomic(&dir.join(SPEC_FILE), &spec).map_err(internal)?;

        let redactor = self.redactor();
        let mask = |s: &str| redactor.scrub_text(&id, s, ych_text::redact::Policy::RegisteredOnly);
        let mut meta = Meta {
            id: id.clone(),
            cmd: truncate(&mask(&cmd), 200),
            cwd: cwd.display().to_string(),
            session: sess.name.clone(),
            client: client.name.clone(),
            start_ms: ych_platform::now_ms(),
            shim_pid: 0,
            shim_start: 0,
            binding: Some(reservation.binding),
            note: args.note.as_deref().map(mask),
        };
        // The index is the point of no return. Before it, no shim could
        // have started. Afterwards even an uncertain spawn is never retried.
        let pending = dir.join("pending.json");
        publish(&pending, &meta).map_err(internal)?;
        publish(&reservation.index, &id).map_err(internal)?;

        let mut command = Command::new(&self.shim_exe);
        command.arg("shim").arg(&dir).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
        let mut child = os::spawn_detached(&mut command).map_err(|e| internal(format!("cannot start shim: {e}")))?;
        // A single small pipe write. No key in argv, environment or the job directory.
        use std::io::Write;
        if let Some(mut pipe) = child.stdin.take() {
            // On a broken pipe the shim cannot launch. Still reap it and publish its status.
            let _ = pipe.write_all(&self.host_key.0);
        }
        let shim_pid = child.id();
        meta.shim_pid = shim_pid;
        meta.shim_start = os::process_start(shim_pid).unwrap_or(0);
        // Reap the shim when it exits so it does not linger as a zombie.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        publish(&dir.join("meta.json"), &meta).map_err(internal)?;
        let _ = std::fs::remove_file(pending);

        let sticky = if matches!(&kind, LaunchKind::Sh(_)) {
            // `pwd -P` in the shell reports the physical directory obtained by
            // getcwd, which matches the canonical launch cwd.
            let launch_cwd = std::fs::canonicalize(&cwd).unwrap_or_else(|_| cwd.clone());
            Some(StickyContext {
                session: sess.name,
                generation: sess.generation,
                launch_cwd: launch_cwd.display().to_string(),
                launch_env,
                job_dir: dir_abs,
            })
        } else {
            None
        };
        Ok(ExecStart { job: id, sticky })
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}
