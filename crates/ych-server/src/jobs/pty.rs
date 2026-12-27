//! Terminal jobs at exec time (spec §12.12, ADR-0016). Card P3-04.

use std::path::PathBuf;

#[cfg(target_os = "linux")]
use std::sync::OnceLock;

use ych_platform::ShimPty;
use ych_proto::interact::FEATURE_PTY;
use ych_proto::{ErrorBody, ErrorCode, ExecArgs};

use super::{ApiResult, JobStore};

/// What [`JobStore::pty_check`] found: the size and tmux binary of a new
/// terminal job.
#[derive(Debug, Clone)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) struct PtyPlan {
    pub(super) cols: u32,
    pub(super) rows: u32,
    pub(super) tmux: PathBuf,
    pub(super) tmux_version: (u32, u32),
}

#[cfg(target_os = "linux")]
fn tmux_info() -> Option<&'static (PathBuf, (u32, u32))> {
    static TMUX: OnceLock<Option<(PathBuf, (u32, u32))>> = OnceLock::new();
    TMUX.get_or_init(ych_platform::pty::find_tmux).as_ref()
}

fn unsupported(reason: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::UnsupportedFeature, "terminal jobs are not supported")
        .with_detail(serde_json::json!({ "feature": FEATURE_PTY, "reason": reason }))
}

impl JobStore {
    /// `hello.features` entry for terminals (spec §12.9): `pty` when tmux
    /// ≥ 3.2 was found (looked up once, then cached), on Linux only.
    pub(super) fn pty_feature(&self) -> Option<&'static str> {
        #[cfg(target_os = "linux")]
        {
            tmux_info().map(|_| FEATURE_PTY)
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    /// Called before a job id is allocated; no side effects. `Ok(None)`
    /// without `pty`. Errors: `501 unsupported_feature` (`feature: "pty"`,
    /// `reason` `tmux`, `pidfd` or `socket_path` when
    /// `ych_platform::pty::longest_socket_path` exceeds `PTY_SOCKET_MAX`).
    /// Range and combination checks are done by `validate`.
    pub(super) fn pty_check(&self, args: &ExecArgs) -> ApiResult<Option<PtyPlan>> {
        let Some(size) = args.pty else { return Ok(None) };
        #[cfg(target_os = "linux")]
        {
            use ych_proto::interact::{PTY_DEFAULT_COLS, PTY_DEFAULT_ROWS, PTY_SOCKET_MAX};
            let Some((tmux, tmux_version)) = tmux_info() else { return Err(unsupported("tmux")) };
            if !ych_platform::proc::pidfd_supported() {
                return Err(unsupported("pidfd"));
            }
            if ych_platform::pty::longest_socket_path(&self.state_dir).as_os_str().len() > PTY_SOCKET_MAX {
                return Err(unsupported("socket_path"));
            }
            Ok(Some(PtyPlan {
                cols: size.cols.unwrap_or(PTY_DEFAULT_COLS),
                rows: size.rows.unwrap_or(PTY_DEFAULT_ROWS),
                tmux: tmux.to_path_buf(),
                tmux_version: *tmux_version,
            }))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = size;
            // Installing tmux would not help on macOS (spec §12.13).
            Err(unsupported(if cfg!(target_os = "macos") { "platform" } else { "tmux" }))
        }
    }

    /// The terminal of new job `id` from a successful check: creates
    /// `<state>/pty` (0700) if needed. Only I/O errors remain (→ 500).
    pub(super) fn pty_spec(&self, plan: Option<PtyPlan>, id: &str) -> std::io::Result<Option<ShimPty>> {
        let Some(plan) = plan else { return Ok(None) };
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let dir = self.state_dir.join(ych_platform::pty::SOCKET_DIR);
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(&dir)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            Ok(Some(ShimPty {
                cols: plan.cols,
                rows: plan.rows,
                socket: ych_platform::pty::socket_path(&self.state_dir, id),
                tmux: plan.tmux,
                tmux_version: plan.tmux_version,
            }))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (plan, id);
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "terminal jobs need Linux"))
        }
    }
}
