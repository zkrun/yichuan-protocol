//! host_id and the `Ych-Expected-Host` check (P2-01, spec §5.9, §8, ADR-0010).
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result, anyhow, ensure};
use ych_proto::{ErrorBody, ErrorCode};

use crate::jobs::ApiResult;

fn host_names() -> &'static Mutex<HashMap<PathBuf, String>> {
    static NAMES: OnceLock<Mutex<HashMap<PathBuf, String>>> = OnceLock::new();
    NAMES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn host_name(state_dir: &Path) -> Option<String> {
    host_names().lock().ok()?.get(state_dir).cloned()
}

fn generate_id() -> Result<String> {
    let mut raw = [0u8; 16];
    ych_auth::provider().secure_random.fill(&mut raw).map_err(|_| anyhow!("secure random generation failed"))?;
    let mut out = String::with_capacity(32);
    for b in raw {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// Ensure `<state_dir>/host_id` exists and is valid (spec §8, ADR-0010),
/// and record the host name so `check` can report `detail.host` (§5.9).
pub(crate) fn init(state_dir: &Path, name: &str) -> Result<String> {
    fs::create_dir_all(state_dir).with_context(|| format!("create {}", state_dir.display()))?;
    let path = state_dir.join("host_id");
    let id = match fs::read_to_string(&path) {
        Ok(text) => {
            let trimmed = text.trim().to_owned();
            ensure!(ych_proto::is_host_id(&trimmed), "invalid host_id in {}", path.display());
            trimmed
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let id = generate_id()?;
            let tmp = state_dir.join(format!(".host_id.tmp.{}", std::process::id()));
            let write_res = (|| -> Result<()> {
                let mut f = OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?;
                f.write_all(format!("{id}\n").as_bytes())?;
                f.sync_all()?;
                fs::rename(&tmp, &path)?;
                Ok(())
            })();
            if write_res.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            write_res.with_context(|| format!("write {}", path.display()))?;
            id
        }
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    if let Ok(mut map) = host_names().lock() {
        map.insert(state_dir.to_path_buf(), name.to_owned());
    }
    Ok(id)
}

/// The daemon's host_id (`<state_dir>/host_id`).
pub(crate) fn get(state_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(state_dir.join("host_id")).ok()?;
    let id = text.trim().to_owned();
    ych_proto::is_host_id(&id).then_some(id)
}

/// Spec §5.9: `409 host_mismatch` if the header is present and differs.
/// Called before the lockdown check (§5.10).
pub(crate) fn check(state_dir: &Path, headers: &hyper::HeaderMap) -> ApiResult<()> {
    let mut vals = headers.get_all(ych_proto::headers::EXPECTED_HOST).iter();
    let Some(first) = vals.next() else {
        return Ok(());
    };
    if vals.next().is_some() {
        return Err(ErrorBody::new(ErrorCode::BadRequest, "expected at most one Ych-Expected-Host header"));
    }
    let expected =
        first.to_str().map_err(|_| ErrorBody::new(ErrorCode::BadRequest, "invalid Ych-Expected-Host header"))?.trim();
    let Some(actual) = get(state_dir) else {
        return Err(ErrorBody::new(ErrorCode::Internal, "host_id unavailable"));
    };
    if expected == actual {
        return Ok(());
    }
    let host = host_name(state_dir).unwrap_or_default();
    Err(ErrorBody::new(ErrorCode::HostMismatch, format!("expected host_id {expected:?}, got {actual:?}"))
        .with_detail(serde_json::json!({ "host": host, "host_id": actual })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{HeaderName, HeaderValue};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        std::env::temp_dir().join(format!("ych-hostid-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn init_persists_and_check_enforces_header() -> Result<()> {
        let dir = unique_temp_dir("check");
        let id = init(&dir, "mini")?;
        assert!(ych_proto::is_host_id(&id));
        assert_eq!(get(&dir).as_deref(), Some(id.as_str()));
        assert_eq!(init(&dir, "mini")?, id);

        let name = HeaderName::from_static("ych-expected-host");
        let mut headers = hyper::HeaderMap::new();
        assert!(check(&dir, &headers).is_ok());

        headers.insert(name.clone(), HeaderValue::from_str(&id)?);
        assert!(check(&dir, &headers).is_ok());

        headers.insert(name.clone(), HeaderValue::from_static("00000000000000000000000000000000"));
        let err = check(&dir, &headers).err().ok_or_else(|| anyhow!("expected mismatch"))?;
        assert_eq!(err.error.code, ErrorCode::HostMismatch);
        let detail = err.error.detail.ok_or_else(|| anyhow!("missing detail"))?;
        assert_eq!(detail["host"], "mini");
        assert_eq!(detail["host_id"], id);

        headers.append(name, HeaderValue::from_str(&id)?);
        let err = check(&dir, &headers).err().ok_or_else(|| anyhow!("expected bad_request"))?;
        assert_eq!(err.error.code, ErrorCode::BadRequest);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
