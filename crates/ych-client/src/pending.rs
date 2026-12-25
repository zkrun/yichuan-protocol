//! `.ych/pending/<key>.json` records and `ych pending` (P2-07, spec §7.1,
//! design §3.11). Never store request bodies.
//!
//! A mutating request writes its record before the request is sent and removes
//! it once the server answered (except for a `409 conflict` while the server
//! is still accepting it). If the CLI dies first, `ych pending` asks `op.get`
//! on the recorded host for each remaining key and clears the records that are
//! resolved. The record is only a convenience: correctness never depends on it.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Directory holding pending records: `./.ych/pending`, or `pending` next to
/// the user's client config.
pub fn dir() -> PathBuf {
    crate::state_dir().join("pending")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingRecord {
    pub op: String,
    pub key: String,
    pub body_sha256: String,
    pub time_ms: u64,
    /// Host the request was sent to. Missing in records written before host
    /// routing was added; those fall back to querying every configured host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Job whose input log holds the key, for `job.input` records. `op.get`
    /// needs it (spec §7.1 rev 4); missing in records written before P3-07.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
}

/// Hosts `ych pending` should ask about `record`: an explicit `--host` wins,
/// then the host stored in the record. Old records without a host fall back to
/// every configured host.
pub fn candidate_hosts(record: &PendingRecord, only_host: Option<&str>, configured: &[String]) -> Vec<String> {
    if let Some(host) = only_host {
        // A record for another host is not this host's to resolve (or delete).
        if record.host.as_deref().is_some_and(|h| h != host) {
            return Vec::new();
        }
        return vec![host.to_owned()];
    }
    match &record.host {
        Some(host) => vec![host.clone()],
        None => configured.to_vec(),
    }
}

/// Opaque keys are normally ULIDs; encode anything else so a key can never
/// escape the pending directory.
fn file_name(key: &str) -> String {
    let mut out = String::new();
    for b in key.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
            out.push(b as char);
        } else {
            out.push_str(&format!("_{b:02x}"));
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

fn record_path(dir: &Path, key: &str) -> PathBuf {
    dir.join(format!("{}.json", file_name(key)))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        std::fs::rename(&tmp, path)
    }
    #[cfg(not(unix))]
    {
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        std::fs::rename(&tmp, path)
    }
}

/// Whether `404 not_found` from every host in `asked` settles `record`: true
/// for a record that names its host, or when every configured host was asked.
/// Otherwise the request may have been accepted elsewhere (spec §7.1).
pub fn not_found_is_final(record: &PendingRecord, asked: &[String], configured: &[String]) -> bool {
    record.host.as_ref().is_some_and(|h| asked.contains(h)) || configured.iter().all(|h| asked.contains(h))
}

/// Record a mutating request before it is sent. Only the op, key, host, body
/// hash, time and (for `job.input`) the job are kept; the body itself (which
/// may contain secrets) is not.
pub fn record(dir: &Path, host: &str, op: &str, key: &str, body: &[u8], job: Option<&str>) -> io::Result<PathBuf> {
    let body_sha256 = ych_auth::fingerprint(&rustls::pki_types::CertificateDer::from(body));
    let record = PendingRecord {
        op: op.to_owned(),
        key: key.to_owned(),
        body_sha256,
        time_ms: crate::now_ms(),
        host: Some(host.to_owned()),
        job: job.map(str::to_owned),
    };
    std::fs::create_dir_all(dir)?;
    let path = record_path(dir, key);
    let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
    write_atomic(&path, &bytes)?;
    Ok(path)
}

/// Remove the record after the server answered for `key`.
pub fn clear(dir: &Path, key: &str) {
    let _ = std::fs::remove_file(record_path(dir, key));
}

/// Read all pending records in `dir`, oldest first. Unreadable or corrupt
/// files are ignored; a missing directory means no pending requests.
pub fn list(dir: &Path) -> io::Result<Vec<(PathBuf, PendingRecord)>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Ok(record) = serde_json::from_slice::<PendingRecord>(&bytes) else { continue };
        out.push((path, record));
    }
    out.sort_by(|(a_path, a), (b_path, b)| a.time_ms.cmp(&b.time_ms).then_with(|| a_path.cmp(b_path)));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        std::env::temp_dir().join(format!("ych-pending-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn records_hash_not_body_and_clears() -> io::Result<()> {
        let base = temp_dir("rt");
        let dir = base.join("pending");
        let body = br#"{"sh":"echo super-secret-value"}"#;
        let path = record(&dir, "t", "exec", "01ARZ3NDEKTSV4RRFFQ69G5FAV", body, None)?;
        assert!(path.starts_with(&dir));
        let text = std::fs::read_to_string(&path)?;
        assert!(!text.contains("super-secret-value"), "{text}");
        assert!(!text.contains("echo"), "{text}");
        let records = list(&dir)?;
        assert_eq!(records.len(), 1);
        let (path, rec) = &records[0];
        assert_eq!(rec.op, "exec");
        assert_eq!(rec.key, "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(rec.host.as_deref(), Some("t"));
        assert_eq!(rec.body_sha256, ych_auth::fingerprint(&rustls::pki_types::CertificateDer::from(&body[..])));
        clear(&dir, "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert!(!path.exists());
        assert!(list(&dir)?.is_empty());
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn missing_dir_is_empty_and_odd_keys_stay_inside() -> io::Result<()> {
        let dir = temp_dir("missing");
        assert!(list(&dir)?.is_empty());
        let path = record(&dir, "t", "exec", "../escape/key", b"{}", None)?;
        assert_eq!(path.parent(), Some(dir.as_path()));
        assert!(path.starts_with(&dir));
        clear(&dir, "../escape/key");
        assert!(!path.exists());
        // `dir` sits directly in the system temp dir: remove only `dir`.
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn legacy_record_without_host_falls_back_to_configured_hosts() -> io::Result<()> {
        let dir = temp_dir("legacy");
        std::fs::create_dir_all(&dir)?;
        let legacy = br#"{"op":"exec","key":"01J00000000000000000000000","body_sha256":"SHA256:00","time_ms":1}"#;
        let path = dir.join("legacy.json");
        std::fs::write(&path, legacy)?;
        let records = list(&dir)?;
        assert_eq!(records.len(), 1, "{records:?}");
        let rec = &records[0].1;
        assert_eq!(rec.host, None);
        let configured = vec!["a".to_owned(), "b".to_owned()];
        assert_eq!(candidate_hosts(rec, None, &configured), configured);
        assert_eq!(candidate_hosts(rec, Some("c"), &configured), ["c"]);
        let routed = PendingRecord { host: Some("b".into()), ..rec.clone() };
        assert_eq!(candidate_hosts(&routed, None, &configured), ["b"]);
        assert!(candidate_hosts(&routed, Some("c"), &configured).is_empty(), "b's record is not c's");
        assert_eq!(candidate_hosts(&routed, Some("b"), &configured), ["b"]);
        // Review of #29 item 5: a host-less record checked on one of two
        // hosts is not settled by that host's 404; asking all of them is.
        assert!(!not_found_is_final(rec, &["b".into()], &configured));
        assert!(not_found_is_final(rec, &configured, &configured));
        assert!(not_found_is_final(&routed, &["b".into()], &configured));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// P3-07, spec §7.1 rev 4: a record written before the `job` field (no
    /// `job` in its JSON) still loads with `job: None`; a `job.input` record
    /// carries the job so `ych pending` can pass it to `op.get`.
    #[test]
    fn legacy_record_without_job_and_job_input_record_with_job() -> io::Result<()> {
        let dir = temp_dir("job");
        std::fs::create_dir_all(&dir)?;
        let old = br#"{"op":"exec","key":"OLDKEY01","body_sha256":"SHA256:00","time_ms":1,"host":"t"}"#;
        std::fs::write(dir.join("old.json"), old)?;
        let body = br#"{"job":"j7","items":[{"line":"hi"}]}"#;
        record(&dir, "t", "job.input", "NEWKEY02", body, Some("j7"))?;
        let records = list(&dir)?;
        assert_eq!(records.len(), 2, "{records:?}");
        let old_rec = records
            .iter()
            .find(|(_, r)| r.key == "OLDKEY01")
            .map(|(_, r)| r)
            .ok_or_else(|| io::Error::other("old record"))?;
        assert_eq!(old_rec.op, "exec");
        assert_eq!(old_rec.job, None);
        assert_eq!(old_rec.host.as_deref(), Some("t"));
        let new_rec = records
            .iter()
            .find(|(_, r)| r.key == "NEWKEY02")
            .map(|(_, r)| r)
            .ok_or_else(|| io::Error::other("job.input record"))?;
        assert_eq!(new_rec.op, "job.input");
        assert_eq!(new_rec.job.as_deref(), Some("j7"));
        assert_eq!(new_rec.host.as_deref(), Some("t"));
        // Non-job records do not write a `job` field (the format stays as before).
        let exec_path = record(&dir, "t", "exec", "EXECKEY3", b"{}", None)?;
        let exec_text = std::fs::read_to_string(&exec_path)?;
        assert!(!exec_text.contains("\"job\""), "{exec_text}");
        assert!(!String::from_utf8_lossy(old).contains("\"job\""));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
