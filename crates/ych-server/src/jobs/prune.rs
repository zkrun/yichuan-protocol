//! Lightweight retention and pruning for finished jobs and expired exec
//! idempotency bindings (spec §7).
//!
//! Only finished jobs (those with both `meta.json` and a valid `exit.json`)
//! are eligible for removal. Running, pending and lost jobs (no `exit.json`)
//! are never touched, and the `jobs/next` counter is preserved so job IDs
//! remain strictly monotonic.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;
use ych_platform::{EXIT_FILE, ExitInfo};

use super::store::{Binding, Meta};
use crate::config::JobRetention;

const MS_PER_DAY: u64 = 86_400_000;

/// Summary returned by [`prune_finished_jobs`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct PruneReport {
    /// Number of finished job directories removed.
    pub jobs: usize,
    /// Number of expired or orphaned `jobs/exec/*.json` index files removed.
    pub exec_keys: usize,
}

struct FinishedJob {
    num: u64,
    id: String,
    dir: PathBuf,
    end_ms: u64,
    binding: Option<Binding>,
}

fn parse_job_num(name: &str) -> Option<u64> {
    let digits = name.strip_prefix('j')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn exec_index_path(exec_dir: &Path, binding: &Binding) -> PathBuf {
    let scope = binding.fingerprint.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
    exec_dir.join(format!("{scope}-{}.json", binding.key))
}

fn try_lock_if_exists(lock_path: &Path) -> io::Result<Option<File>> {
    match File::options().write(true).open(lock_path) {
        Ok(file) => match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(fs::TryLockError::WouldBlock) => Err(io::Error::new(io::ErrorKind::WouldBlock, "lock held")),
            Err(fs::TryLockError::Error(e)) => Err(e),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn remove_file_if_exists(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Prune finished jobs and their `jobs/exec/` idempotency bindings according
/// to `retention`, using the current wall clock.
pub fn prune_finished_jobs(state_dir: &Path, retention: JobRetention) -> io::Result<PruneReport> {
    prune_finished_jobs_at(state_dir, retention, ych_platform::now_ms())
}

/// Deterministic variant of [`prune_finished_jobs`] with an explicit `now_ms`.
pub fn prune_finished_jobs_at(state_dir: &Path, retention: JobRetention, now_ms: u64) -> io::Result<PruneReport> {
    let jobs_root = state_dir.join("jobs");
    if !jobs_root.is_dir() {
        return Ok(PruneReport::default());
    }
    let exec_dir = jobs_root.join("exec");
    let mut report = PruneReport::default();

    if retention.max_age_days > 0 || retention.max_finished > 0 {
        let mut finished = Vec::new();
        for entry in fs::read_dir(&jobs_root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name.to_str() else { continue };
            let Some(num) = parse_job_num(id) else { continue };
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let exit_path = dir.join(EXIT_FILE);
            if !exit_path.is_file() {
                continue;
            }
            let Some(exit) = ych_platform::read_json::<ExitInfo>(&exit_path) else {
                continue;
            };
            let meta_path = dir.join("meta.json");
            if !meta_path.is_file() {
                continue;
            }
            let Some(meta) = ych_platform::read_json::<Meta>(&meta_path) else {
                continue;
            };
            if meta.id != id {
                continue;
            }
            finished.push(FinishedJob { num, id: id.to_owned(), dir, end_ms: exit.end_ms, binding: meta.binding });
        }

        // Newest finished jobs first; break ties by job number.
        finished.sort_unstable_by(|a, b| b.end_ms.cmp(&a.end_ms).then_with(|| b.num.cmp(&a.num)));

        let max_age_ms =
            (retention.max_age_days > 0).then(|| u64::from(retention.max_age_days).saturating_mul(MS_PER_DAY));

        for (rank, job) in finished.into_iter().enumerate() {
            let over_count = retention.max_finished > 0 && rank >= retention.max_finished;
            let over_age = max_age_ms.is_some_and(|limit| now_ms.saturating_sub(job.end_ms) > limit);
            if !(over_count || over_age) {
                continue;
            }

            if let Some(binding) = &job.binding {
                let index_path = exec_index_path(&exec_dir, binding);
                let lock_path = index_path.with_extension("lock");
                let guard = match try_lock_if_exists(&lock_path) {
                    Ok(g) => g,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => continue,
                };
                // Remove the exec index BEFORE the job directory so a crash
                // never leaves a dangling index pointing to a deleted job.
                if let Ok(bytes) = fs::read(&index_path)
                    && serde_json::from_slice::<String>(&bytes).ok().as_deref() == Some(job.id.as_str())
                    && remove_file_if_exists(&index_path).unwrap_or(false)
                {
                    report.exec_keys += 1;
                }
                if fs::remove_dir_all(&job.dir).is_ok() {
                    report.jobs += 1;
                }
                drop(guard);
                let _ = remove_file_if_exists(&lock_path);
            } else if fs::remove_dir_all(&job.dir).is_ok() {
                report.jobs += 1;
            }
        }
    }

    // Sweep any orphaned exec index files whose job directory no longer exists.
    if exec_dir.is_dir() {
        for entry in fs::read_dir(&exec_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else { continue };
            let Ok(id) = serde_json::from_slice::<String>(&bytes) else { continue };
            if parse_job_num(&id).is_none() {
                continue;
            }
            if jobs_root.join(&id).exists() {
                continue;
            }
            let lock_path = path.with_extension("lock");
            let guard = match try_lock_if_exists(&lock_path) {
                Ok(g) => g,
                Err(_) => continue,
            };
            if remove_file_if_exists(&path).unwrap_or(false) {
                report.exec_keys += 1;
            }
            drop(guard);
            let _ = remove_file_if_exists(&lock_path);
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::JobStore;

    fn temp_state(tag: &str) -> io::Result<PathBuf> {
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("ych-prune-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(dir.join("jobs").join("exec"))?;
        Ok(dir)
    }

    fn ulid_key(n: u32) -> String {
        format!("01JABCDEFGHJKMNPQRSTV{:05}", n)
    }

    fn seed_job(state_dir: &Path, id: &str, key: &str, end_ms: Option<u64>, pending_only: bool) -> io::Result<PathBuf> {
        let dir = state_dir.join("jobs").join(id);
        fs::create_dir_all(&dir)?;
        let binding = Binding {
            key: key.to_owned(),
            fingerprint: "SHA256:testclient".to_owned(),
            body_sha256: "SHA256:body".to_owned(),
        };
        let meta = Meta {
            id: id.to_owned(),
            cmd: format!("echo {id}"),
            cwd: "/tmp".to_owned(),
            session: "default".to_owned(),
            client: "test".to_owned(),
            start_ms: 1_000,
            shim_pid: 1,
            shim_start: 1,
            note: None,
            binding: Some(binding.clone()),
        };
        let meta_name = if pending_only { "pending.json" } else { "meta.json" };
        ych_platform::write_json_atomic(&dir.join(meta_name), &meta)?;
        if let Some(end_ms) = end_ms {
            let exit = ExitInfo { code: Some(0), end_ms, ..Default::default() };
            ych_platform::write_json_atomic(&dir.join(EXIT_FILE), &exit)?;
        }
        let exec_dir = state_dir.join("jobs").join("exec");
        let index_path = exec_index_path(&exec_dir, &binding);
        ych_platform::write_json_atomic(&index_path, &id.to_owned())?;
        File::create(index_path.with_extension("lock"))?;
        Ok(index_path)
    }

    #[test]
    fn prune_respects_age_and_count_and_preserves_running_and_pending() -> io::Result<()> {
        let state_dir = temp_state("age-count")?;
        ych_platform::write_json_atomic(&state_dir.join("jobs").join("next"), &7u64)?;

        let now_ms = 100 * MS_PER_DAY;
        let idx1 = seed_job(&state_dir, "j1", &ulid_key(1), Some(now_ms - 40 * MS_PER_DAY), false)?;
        let idx2 = seed_job(&state_dir, "j2", &ulid_key(2), Some(now_ms - 10 * MS_PER_DAY), false)?;
        let idx3 = seed_job(&state_dir, "j3", &ulid_key(3), Some(now_ms - 3 * MS_PER_DAY), false)?;
        let idx4 = seed_job(&state_dir, "j4", &ulid_key(4), Some(now_ms - MS_PER_DAY), false)?;
        let idx5 = seed_job(&state_dir, "j5", &ulid_key(5), None, false)?;
        let idx6 = seed_job(&state_dir, "j6", &ulid_key(6), None, true)?;

        let report = prune_finished_jobs_at(&state_dir, JobRetention { max_age_days: 7, max_finished: 2 }, now_ms)?;
        assert_eq!(report, PruneReport { jobs: 2, exec_keys: 2 });

        assert!(!state_dir.join("jobs/j1").exists());
        assert!(!state_dir.join("jobs/j2").exists());
        assert!(!idx1.exists());
        assert!(!idx2.exists());
        assert!(!idx1.with_extension("lock").exists());
        assert!(!idx2.with_extension("lock").exists());

        assert!(state_dir.join("jobs/j3").is_dir());
        assert!(state_dir.join("jobs/j4").is_dir());
        assert!(state_dir.join("jobs/j5").is_dir());
        assert!(state_dir.join("jobs/j6").is_dir());
        assert!(idx3.is_file());
        assert!(idx4.is_file());
        assert!(idx5.is_file());
        assert!(idx6.is_file());
        assert!(state_dir.join("jobs/next").is_file());

        let store = JobStore::new(&state_dir, PathBuf::from("/bin/true"), b"test-key")?;
        assert_eq!(store.lookup_exec_key("SHA256:testclient", &ulid_key(1)).expect("lookup j1"), None);
        assert_eq!(store.lookup_exec_key("SHA256:testclient", &ulid_key(2)).expect("lookup j2"), None);
        assert_eq!(store.lookup_exec_key("SHA256:testclient", &ulid_key(3)).expect("lookup j3"), Some("j3".into()));
        assert_eq!(store.lookup_exec_key("SHA256:testclient", &ulid_key(5)).expect("lookup j5"), Some("j5".into()));

        let report2 = prune_finished_jobs_at(&state_dir, JobRetention { max_age_days: 0, max_finished: 1 }, now_ms)?;
        assert_eq!(report2, PruneReport { jobs: 1, exec_keys: 1 });
        assert!(!state_dir.join("jobs/j3").exists());
        assert!(!idx3.exists());
        assert!(state_dir.join("jobs/j4").is_dir());
        assert!(state_dir.join("jobs/j5").is_dir());
        assert!(state_dir.join("jobs/j6").is_dir());

        let _ = fs::remove_dir_all(&state_dir);
        Ok(())
    }

    #[test]
    fn prune_sweeps_orphaned_exec_index_and_respects_zero_limits() -> io::Result<()> {
        let state_dir = temp_state("orphan-zero")?;
        let now_ms = 200 * MS_PER_DAY;
        let idx1 = seed_job(&state_dir, "j1", &ulid_key(1), Some(1_000), false)?;
        let orphan_binding = Binding {
            key: ulid_key(99),
            fingerprint: "SHA256:testclient".to_owned(),
            body_sha256: "SHA256:body".to_owned(),
        };
        let orphan_idx = exec_index_path(&state_dir.join("jobs/exec"), &orphan_binding);
        ych_platform::write_json_atomic(&orphan_idx, &"j999".to_owned())?;

        let report = prune_finished_jobs_at(&state_dir, JobRetention { max_age_days: 0, max_finished: 0 }, now_ms)?;
        assert_eq!(report, PruneReport { jobs: 0, exec_keys: 1 });
        assert!(state_dir.join("jobs/j1").is_dir());
        assert!(idx1.is_file());
        assert!(!orphan_idx.exists());

        let _ = fs::remove_dir_all(&state_dir);
        Ok(())
    }

    #[test]
    fn prune_skips_job_when_exec_lock_is_held() -> io::Result<()> {
        let state_dir = temp_state("locked")?;
        let now_ms = 100 * MS_PER_DAY;
        let idx1 = seed_job(&state_dir, "j1", &ulid_key(1), Some(1_000), false)?;
        let lock_file = File::options().write(true).open(idx1.with_extension("lock"))?;
        lock_file.try_lock().expect("acquire test lock");

        let report = prune_finished_jobs_at(&state_dir, JobRetention { max_age_days: 1, max_finished: 1 }, now_ms)?;
        assert_eq!(report, PruneReport { jobs: 0, exec_keys: 0 });
        assert!(state_dir.join("jobs/j1").is_dir());
        assert!(idx1.is_file());

        drop(lock_file);
        let report2 = prune_finished_jobs_at(&state_dir, JobRetention { max_age_days: 1, max_finished: 1 }, now_ms)?;
        assert_eq!(report2, PruneReport { jobs: 1, exec_keys: 1 });
        assert!(!state_dir.join("jobs/j1").exists());
        assert!(!idx1.exists());

        let _ = fs::remove_dir_all(&state_dir);
        Ok(())
    }
}
