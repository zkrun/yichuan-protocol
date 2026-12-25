//! File operations (spec §15). Shared helpers live here and are owned by
//! the integrator; `read` is P2-03's, `write`/`edit` are P2-04's.
use std::path::{Component, Path, PathBuf};

use ych_proto::{ErrorBody, ErrorCode};

use crate::State;
use crate::jobs::ApiResult;

pub(crate) mod edit;
pub(crate) mod lock;
pub(crate) mod read;
pub(crate) mod write;

/// Absolute path for a request (spec §15.1): relative paths resolve against
/// the session's cwd, or home if the session does not exist. Normalized
/// lexically; symlinks are not resolved.
pub(crate) fn resolve(state: &State, session: Option<&str>, path: &str) -> ApiResult<PathBuf> {
    if path.is_empty() || path.contains('\0') {
        return Err(ErrorBody::new(ErrorCode::BadRequest, "path must be non-empty and contain no NUL"));
    }
    let p = Path::new(path);
    let base = if p.is_absolute() {
        PathBuf::new()
    } else {
        match state.sessions.get(session.unwrap_or("main")) {
            Ok(s) => PathBuf::from(s.cwd),
            Err(e) if e.error.code == ErrorCode::NotFound => crate::session::home_dir(),
            Err(e) => return Err(e),
        }
    };
    Ok(normalize(&base.join(p)))
}

/// Lexical normalization: drop `.`, apply `..` (never above `/`).
pub(crate) fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Canonical form used for redaction scopes and path locks (spec §14.6):
/// symlinks resolved; for a missing path, the canonical parent plus the name.
pub(crate) fn canonical(path: &Path) -> std::io::Result<PathBuf> {
    match path.canonicalize() {
        Ok(p) => Ok(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { return Err(e) };
            Ok(canonical(parent)?.join(name))
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_is_lexical() {
        assert_eq!(normalize(Path::new("/a/./b/../c")), PathBuf::from("/a/c"));
        assert_eq!(normalize(Path::new("/../x")), PathBuf::from("/x"));
    }

    #[test]
    fn canonical_of_missing_file_uses_parent() -> std::io::Result<()> {
        let dir = std::env::temp_dir().canonicalize()?;
        assert_eq!(canonical(&dir.join("ych-no-such-file"))?, dir.join("ych-no-such-file"));
        Ok(())
    }
}
