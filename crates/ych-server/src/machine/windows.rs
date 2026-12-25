//! W-05c: `host.info` on Windows (spec §12.3 "Machine state", §18.3).
//!
//! The whole request shares one 5 s deadline counted from `call.started`
//! (P2-21): the secret reload/redactor, the field reads, the disk query and
//! `bound_result` all draw from the same remaining time. The disk query runs
//! on a finite, lazily created pool of at most two reused workers; a timed-out
//! task keeps its worker until it finishes and its result is discarded.

use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use ych_proto::machine::{
    Bounded, DEFAULT_INFO_BUDGET, DEFAULT_INFO_ITEMS, DiskInfo, HostInfoArgs, HostInfoResult, INFO_UNTRUSTED, MemInfo,
    OsInfo,
};
use ych_proto::{ErrorBody, ErrorCode};
use ych_text::redact::Redactor;

use crate::Resp;
use crate::jobs::ApiResult;
use crate::routes::Call;

use super::{CALL_TIMEOUT, bound_result, current_redactor};

/// Time kept for the remaining fields, notes and `bound_result` after the
/// disk query's own 4 s budget (inside the 5 s total).
const QUERY_MARGIN: Duration = Duration::from_secs(1);
const MAX_DISK_WORKERS: usize = 2;
const LOAD_NOTE: &str = "load: not available on Windows";
const LISTENERS_NOTE: &str = "listeners: not collected on Windows (P4)";
const FAILED_UNITS_NOTE: &str = "failed_units: no systemd on Windows";
const ERRORS_NOTE: &str = "errors: Windows event logs are not read (P4)";

type TaskResult = Result<(Vec<DiskInfo>, Vec<String>), String>;
type Task = Box<dyn FnOnce() -> TaskResult + Send + 'static>;
type Job = (Task, mpsc::Sender<TaskResult>);

pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    let args: HostInfoArgs = match crate::parse(&call.body) {
        Ok(args) => args,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let budget = args.budget.unwrap_or(DEFAULT_INFO_BUDGET);
    let max_items = args.max_items.unwrap_or(DEFAULT_INFO_ITEMS);
    let fallback_host = call.state.name.clone();
    let deadline = call.started + CALL_TIMEOUT;
    if Instant::now() >= deadline {
        return crate::reply::<()>(Err(ErrorBody::new(ErrorCode::Unavailable, "host.info timed out")));
    }
    let (slow_redactor_ms, slow_query_ms) = hook_values();
    let drives_fn = move || {
        if let Some(ms) = slow_query_ms {
            std::thread::sleep(Duration::from_millis(ms));
        }
        ych_platform::windows::sysinfo::fixed_drives_with_errors().map_err(|e| e.to_string())
    };
    let work = call.state.jobs.blocking(move |jobs| {
        let info = collect_with(
            deadline,
            &fallback_host,
            move || {
                if let Some(ms) = slow_redactor_ms {
                    std::thread::sleep(Duration::from_millis(ms));
                }
                current_redactor(jobs)
            },
            drives_fn,
        )?;
        Ok(bound_result(info, budget, max_items))
    });
    let result = match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), work).await {
        Ok(result) => result,
        Err(_) => return crate::reply::<()>(Err(ErrorBody::new(ErrorCode::Unavailable, "host.info timed out"))),
    };
    crate::reply(result)
}

#[cfg(test)]
#[derive(Default, Clone, Copy)]
struct TestHooks {
    slow_redactor_ms: Option<u64>,
    slow_query_ms: Option<u64>,
}

#[cfg(test)]
thread_local! {
    static TEST_HOOKS: std::cell::RefCell<TestHooks> = std::cell::RefCell::new(TestHooks::default());
}

#[cfg(test)]
fn hook_values() -> (Option<u64>, Option<u64>) {
    TEST_HOOKS.with(|cell| {
        let hooks = *cell.borrow();
        (hooks.slow_redactor_ms, hooks.slow_query_ms)
    })
}

#[cfg(all(not(test), debug_assertions))]
fn hook_values() -> (Option<u64>, Option<u64>) {
    let read = |name: &str| std::env::var(name).ok().and_then(|v| v.trim().parse::<u64>().ok());
    (read("YCH_TEST_MACHINE_SLOW_REDACTOR_MS"), read("YCH_TEST_MACHINE_SLOW_QUERY_MS"))
}

#[cfg(all(not(test), not(debug_assertions)))]
fn hook_values() -> (Option<u64>, Option<u64>) {
    (None, None)
}

fn collect_with<R, D>(
    deadline: Instant,
    fallback_host: &str,
    redactor_fn: R,
    fixed_drives_fn: D,
) -> ApiResult<HostInfoResult>
where
    R: FnOnce() -> ApiResult<Arc<Redactor>>,
    D: FnOnce() -> TaskResult + Send + 'static,
{
    // The secret reload/redactor belongs to this blocking task and the same
    // deadline; a slow one is cut off by the caller's `timeout_at`.
    let _redactor = redactor_fn()?;
    let mut notes: Vec<String> = Vec::new();

    let host = match ych_platform::windows::sysinfo::hostname() {
        Ok(host) => host,
        Err(e) => {
            notes.push(format!("host: {e}"));
            fallback_host.to_owned()
        }
    };
    let arch = std::env::consts::ARCH.to_owned();
    let os = match ych_platform::windows::sysinfo::os_version() {
        Ok((name, kernel)) => OsInfo { name, kernel, arch },
        Err(e) => {
            notes.push(format!("os: {e}"));
            OsInfo { name: "Windows".to_owned(), kernel: String::new(), arch }
        }
    };
    let uptime_s = ych_platform::windows::sysinfo::uptime_ms() / 1000;
    let cpus = match std::thread::available_parallelism() {
        Ok(count) => u32::try_from(count.get()).unwrap_or(u32::MAX),
        Err(e) => {
            notes.push(format!("cpus: {e}"));
            1
        }
    };
    let mem = match ych_platform::windows::sysinfo::memory() {
        Ok(mem) => mem,
        Err(e) => {
            notes.push(format!("mem: {e}"));
            MemInfo::default()
        }
    };
    notes.push(LOAD_NOTE.to_owned());
    notes.push(LISTENERS_NOTE.to_owned());
    notes.push(FAILED_UNITS_NOTE.to_owned());
    notes.push(ERRORS_NOTE.to_owned());

    // 4 s query budget from the request's 5 s deadline, further limited by
    // whatever the redactor and fields already used.
    let query_deadline = deadline.checked_sub(QUERY_MARGIN).unwrap_or(deadline);
    let (disks, drive_errors) = match query_drives(fixed_drives_fn, query_deadline) {
        Ok(result) => result,
        Err(reason) => {
            notes.push(format!("disks: unknown ({reason})"));
            (Vec::new(), Vec::new())
        }
    };
    for error in drive_errors {
        notes.push(format!("disks: {error}"));
    }

    Ok(HostInfoResult {
        host,
        os,
        uptime_s,
        load: [0.0, 0.0, 0.0],
        cpus,
        mem,
        disks: Bounded { items: disks, omitted: 0 },
        listeners: Bounded::default(),
        failed_units: Bounded::default(),
        errors: Bounded::default(),
        notes: Bounded { items: notes, omitted: 0 },
        untrusted: INFO_UNTRUSTED.iter().map(|field| (*field).to_owned()).collect(),
    })
}

fn query_drives<D>(task: D, query_deadline: Instant) -> Result<(Vec<DiskInfo>, Vec<String>), String>
where
    D: FnOnce() -> TaskResult + Send + 'static,
{
    if query_deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Err("timed out".to_owned());
    }
    let rx = pool().submit(Box::new(task), query_deadline)?;
    let wait = query_deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(wait) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Err("timed out".to_owned()),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err("worker stopped".to_owned()),
    }
}

// ------------------------------------------------------------- worker pool

struct PoolState {
    workers: Vec<WorkerSlot>,
}

struct WorkerSlot {
    tx: mpsc::Sender<Job>,
    busy: bool,
}

struct DiskPool {
    state: Mutex<PoolState>,
    ready: Condvar,
}

static POOL: OnceLock<Arc<DiskPool>> = OnceLock::new();

fn pool() -> &'static Arc<DiskPool> {
    POOL.get_or_init(|| {
        Arc::new(DiskPool { state: Mutex::new(PoolState { workers: Vec::new() }), ready: Condvar::new() })
    })
}

impl DiskPool {
    /// Hand `task` to an idle worker, lazily creating a worker while fewer
    /// than `MAX_DISK_WORKERS` exist. With both workers busy, wait for one to
    /// become idle until `deadline`; never create a third thread.
    fn submit(self: &Arc<Self>, task: Task, deadline: Instant) -> Result<mpsc::Receiver<TaskResult>, String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let idle = state.workers.iter().position(|worker| !worker.busy);
            let index = match idle {
                Some(index) => index,
                None if state.workers.len() < MAX_DISK_WORKERS => self.spawn_worker(&mut state)?,
                None => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err("timed out".to_owned());
                    }
                    let (guard, wait) = self.ready.wait_timeout(state, remaining).unwrap_or_else(|e| e.into_inner());
                    state = guard;
                    if wait.timed_out() {
                        return Err("timed out".to_owned());
                    }
                    continue;
                }
            };
            let (result_tx, result_rx) = mpsc::channel();
            state.workers[index].tx.send((task, result_tx)).map_err(|_| "worker unavailable".to_owned())?;
            state.workers[index].busy = true;
            return Ok(result_rx);
        }
    }

    fn spawn_worker(self: &Arc<Self>, state: &mut PoolState) -> Result<usize, String> {
        let (tx, rx) = mpsc::channel::<Job>();
        let index = state.workers.len();
        let pool = Arc::clone(self);
        std::thread::Builder::new()
            .name(format!("ych-disks-{index}"))
            .spawn(move || worker_loop(pool, index, rx))
            .map_err(|e| format!("worker: {e}"))?;
        state.workers.push(WorkerSlot { tx, busy: false });
        Ok(index)
    }
}

fn worker_loop(pool: Arc<DiskPool>, index: usize, rx: mpsc::Receiver<Job>) {
    while let Ok((task, result_tx)) = rx.recv() {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(task))
            .unwrap_or_else(|_| Err("worker panicked".to_owned()));
        let _ = result_tx.send(result);
        let mut state = pool.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = state.workers.get_mut(index) {
            slot.busy = false;
        }
        pool.ready.notify_one();
    }
}

#[cfg(test)]
fn pool_worker_count() -> usize {
    pool().state.lock().unwrap_or_else(|e| e.into_inner()).workers.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use bytes::Bytes;
    use http_body_util::BodyExt;
    use ych_auth::{AuthorizedClient, Role};

    use crate::State;
    use crate::jobs::JobStore;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Tests that drive the real entry share the static worker pool.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    struct Hooks;

    impl Hooks {
        fn set(slow_redactor_ms: Option<u64>, slow_query_ms: Option<u64>) -> Self {
            TEST_HOOKS.with(|cell| {
                *cell.borrow_mut() = TestHooks { slow_redactor_ms, slow_query_ms };
            });
            Hooks
        }
    }

    impl Drop for Hooks {
        fn drop(&mut self) {
            TEST_HOOKS.with(|cell| {
                *cell.borrow_mut() = TestHooks::default();
            });
        }
    }

    struct Cleanup(PathBuf);

    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn test_state(label: &str) -> Result<(Arc<State>, Cleanup), Box<dyn std::error::Error>> {
        let unique =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("ych-win-machine-{label}-{}-{unique}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let jobs = Arc::new(JobStore::new(&dir, std::env::current_exe()?, &[9u8; 32])?);
        let sessions = Arc::new(crate::session::SessionStore::new(&dir)?);
        let journal = crate::journal::Journal::open(&dir, [7u8; 32])?;
        let state = Arc::new(State {
            name: "t".to_owned(),
            state_dir: dir.clone(),
            jobs,
            sessions,
            journal,
            locks: Arc::default(),
            connections: Arc::new(tokio::sync::Semaphore::new(64)),
            pairing: crate::pair::Pairing::new(dir.join("authorized_clients"), dir.join("tokens"), Vec::new()),
        });
        Ok((state, Cleanup(dir)))
    }

    fn call_entry(
        state: &Arc<State>,
        body: &'static [u8],
    ) -> Result<(u16, Vec<u8>, Duration), Box<dyn std::error::Error>> {
        let client =
            AuthorizedClient { fingerprint: "SHA256:test".to_owned(), name: "test".to_owned(), role: Role::Admin };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let started = Instant::now();
        let call = Call {
            state,
            client: &client,
            op: "host.info",
            key: String::new(),
            query: None,
            body: Bytes::from_static(body),
            started,
        };
        let begin = Instant::now();
        let resp = rt.block_on(crate::machine::handle(&call));
        let elapsed = begin.elapsed();
        let status = resp.status().as_u16();
        let body = match rt.block_on(resp.into_body().collect()) {
            Ok(collected) => collected.to_bytes().to_vec(),
            Err(never) => match never {},
        };
        // Do not wait for still-running slow blocking tasks.
        rt.shutdown_background();
        Ok((status, body, elapsed))
    }

    fn notes_of(value: &serde_json::Value) -> Vec<String> {
        value["notes"]["items"]
            .as_array()
            .map(|items| items.iter().filter_map(|n| n.as_str().map(str::to_owned)).collect())
            .unwrap_or_default()
    }

    fn assert_fixed_notes(notes: &[String]) {
        for expected in [LOAD_NOTE, LISTENERS_NOTE, FAILED_UNITS_NOTE, ERRORS_NOTE] {
            assert!(notes.iter().any(|note| note == expected), "missing note {expected:?}: {notes:?}");
        }
    }

    fn assert_within_total(elapsed: Duration) {
        assert!(elapsed <= CALL_TIMEOUT + Duration::from_millis(300), "handle took {elapsed:?}");
    }

    /// Spec §18.3: the whole call is bounded by 5 s from `call.started`, with
    /// the secret reload/redactor, field reads, the disk query, `notes` and
    /// `bound_result` all in that bound. A 3 s redactor plus a 10 s disk query
    /// returns within 5 s with the other fields filled, an empty disk list,
    /// `disks: unknown (timed out)`, and the result bounded to the budget.
    #[test]
    fn slow_redactor_plus_slow_query_fits_total_deadline() -> TestResult {
        let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (state, _cleanup) = test_state("slow-query")?;
        let _hooks = Hooks::set(Some(3000), Some(10_000));
        let (status, body, elapsed) = call_entry(&state, b"{}")?;
        assert_within_total(elapsed);
        let text = String::from_utf8_lossy(&body);
        assert_eq!(status, 200, "{text}");
        assert!(body.len() <= DEFAULT_INFO_BUDGET as usize, "compact JSON {} > budget", body.len());
        let value: serde_json::Value = serde_json::from_slice(&body)?;
        assert!(value.get("error").is_none(), "{value}");
        assert_eq!(value["disks"]["items"], serde_json::json!([]), "{value}");
        let notes = notes_of(&value);
        assert!(notes.iter().any(|n| n == "disks: unknown (timed out)"), "missing timeout note: {notes:?}");
        assert_fixed_notes(&notes);
        assert!(value["host"].as_str().is_some_and(|h| !h.is_empty()), "{value}");
        assert!(value["os"]["name"].as_str().is_some_and(|n| n.starts_with("Windows")), "{value}");
        assert!(value["cpus"].as_u64().is_some_and(|n| n >= 1), "{value}");
        assert!(value["mem"]["total"].as_u64().is_some_and(|n| n > 0), "{value}");
        assert_eq!(value["untrusted"], serde_json::json!(INFO_UNTRUSTED), "{value}");
        Ok(())
    }

    /// Spec §18.3: if no result is ready by the 5 s bound the answer is
    /// `503 unavailable` ("host.info timed out"), never a late result. A 10 s
    /// slow redactor is cut off at the entry deadline and does not push the
    /// response past 5 s.
    #[test]
    fn slow_redactor_past_deadline_answers_503() -> TestResult {
        let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (state, _cleanup) = test_state("slow-redactor")?;
        let _hooks = Hooks::set(Some(10_000), None);
        let (status, body, elapsed) = call_entry(&state, b"{}")?;
        assert_within_total(elapsed);
        assert!(elapsed >= Duration::from_millis(4500), "returned too early: {elapsed:?}");
        let text = String::from_utf8_lossy(&body);
        assert_eq!(status, 503, "{text}");
        let value: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(value["error"]["code"], "unavailable", "{value}");
        assert_eq!(value["error"]["msg"], "host.info timed out", "{value}");
        Ok(())
    }

    /// Spec §18.3, §12.3: consecutive timed-out disk queries leave at most
    /// two reused workers (one thread per worker, never a thread per
    /// request); each request still returns within 5 s with `disks` empty and
    /// the same `disks: unknown (timed out)` note.
    #[test]
    fn consecutive_timeouts_reuse_a_bounded_worker_pool() -> TestResult {
        let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (state, _cleanup) = test_state("consecutive")?;
        let _hooks = Hooks::set(None, Some(10_000));
        let baseline = pool_worker_count();
        let mut counts = Vec::new();
        for attempt in 0..3 {
            let (status, body, elapsed) = call_entry(&state, b"{}")?;
            assert_within_total(elapsed);
            let text = String::from_utf8_lossy(&body);
            assert_eq!(status, 200, "attempt {attempt}: {text}");
            let value: serde_json::Value = serde_json::from_slice(&body)?;
            assert!(value.get("error").is_none(), "attempt {attempt}: {value}");
            assert_eq!(value["disks"]["items"], serde_json::json!([]), "attempt {attempt}: {value}");
            let notes = notes_of(&value);
            assert!(
                notes.iter().any(|n| n == "disks: unknown (timed out)"),
                "attempt {attempt}: missing timeout note: {notes:?}"
            );
            assert_fixed_notes(&notes);
            let after = pool_worker_count();
            assert!(after <= MAX_DISK_WORKERS, "attempt {attempt}: {after} workers > {MAX_DISK_WORKERS}");
            assert!(
                after <= baseline + MAX_DISK_WORKERS,
                "attempt {attempt}: {after} workers > baseline {baseline} + 2"
            );
            counts.push(after);
        }
        assert_eq!(counts[2], counts[1], "the third timeout must not add a worker: {counts:?}");
        Ok(())
    }
}
