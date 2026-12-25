//! Per-path locks for file changes (spec §15.5, §17.1). Acquires all paths
//! of one operation at once, so lock order can never deadlock. Use canonical
//! paths (`fs::canonical`). Blocking: call from blocking tasks.
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub(crate) struct PathLocks {
    held: Mutex<HashSet<PathBuf>>,
    freed: Condvar,
}

#[derive(Debug)]
pub(crate) struct PathGuard {
    locks: Arc<PathLocks>,
    paths: Vec<PathBuf>,
}

impl PathLocks {
    /// Wait until every path is free, then hold them all. `None` on timeout
    /// (answer `429 busy`).
    pub(crate) fn lock(self: &Arc<Self>, paths: &[&Path], timeout: Duration) -> Option<PathGuard> {
        let mut want: Vec<PathBuf> = paths.iter().map(|p| p.to_path_buf()).collect();
        want.sort();
        want.dedup();
        let deadline = Instant::now() + timeout;
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        while want.iter().any(|p| held.contains(p)) {
            let left = deadline.checked_duration_since(Instant::now())?;
            held = self.freed.wait_timeout(held, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        held.extend(want.iter().cloned());
        Some(PathGuard { locks: Arc::clone(self), paths: want })
    }
}

impl Drop for PathGuard {
    fn drop(&mut self) {
        let mut held = self.locks.held.lock().unwrap_or_else(|e| e.into_inner());
        for p in &self.paths {
            held.remove(p);
        }
        drop(held);
        self.locks.freed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_sets_exclude_each_other() {
        let locks = Arc::new(PathLocks::default());
        let (a, b) = (Path::new("/a"), Path::new("/b"));
        let g = locks.lock(&[b, a], Duration::from_millis(10));
        assert!(g.is_some());
        assert!(locks.lock(&[a], Duration::from_millis(20)).is_none());
        assert!(locks.lock(&[Path::new("/c")], Duration::from_millis(10)).is_some());
        drop(g);
        assert!(locks.lock(&[a, b], Duration::from_millis(10)).is_some());
    }

    #[test]
    fn waiter_wakes_on_release() {
        let locks = Arc::new(PathLocks::default());
        let g = locks.lock(&[Path::new("/x")], Duration::from_millis(10));
        let l2 = Arc::clone(&locks);
        let t = std::thread::spawn(move || l2.lock(&[Path::new("/x")], Duration::from_secs(5)).is_some());
        std::thread::sleep(Duration::from_millis(50));
        drop(g);
        assert!(t.join().unwrap_or(false));
    }
}
