//! Machine-side `wait` (spec §19). Card P3-06.
//!
//! Job conditions use `JobStore::status` (existence, state without prompt
//! detection, end cursor; small files only) for the pre-check and for
//! "final?", and `JobStore::lines` only for `grep`.

mod probe;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use ych_auth::Role;
use ych_proto::interact::{
    CondKind, CondNote, CondResult, CondState, MAX_WAIT_CONDS, WAIT_HTTP_MS, WAIT_LOCAL_MS, WAIT_ROUND_MS, WAIT_TCP_MS,
    WAIT_UNTRUSTED, WaitArgs, WaitResult,
};
use ych_proto::{DEFAULT_WAIT_MS, ErrorBody, ErrorCode, JobState, MAX_WAIT_MS};
use ych_text::lines::{Pattern, PatternError};

use crate::Resp;
use crate::jobs::{ApiResult, JobStore};
use crate::routes::Call;

use probe::{DnsActivity, HttpTarget, Resolver, SystemResolver, parse_http_url};

/// One validated condition, ready to be probed.
#[derive(Clone)]
enum ProbeCond {
    Tcp { addr: String },
    Http(HttpTarget),
    File { abs: PathBuf, state_dir: PathBuf, host_key: [u8; 32], exists: bool, grep: Option<Pattern> },
    Job { jobs: Arc<JobStore>, id: String, grep: Option<String>, cache: Arc<Mutex<Option<JobCache>>> },
    Pid(u32),
}

struct JobCache {
    state: JobState,
    cursor: u64,
    result: CondResult,
}

struct Prepared {
    cond: ProbeCond,
    /// `WAIT_TCP_MS`, `WAIT_HTTP_MS` or `WAIT_LOCAL_MS` (spec §19).
    limit: Duration,
}

struct Inflight {
    generation: u64,
    deadline: Instant,
    total_deadline: Option<Instant>,
    /// The probe task/result is finished; a blocking DNS lookup it started
    /// may still be running.
    probe_done: bool,
    dns: Option<DnsActivity>,
}

impl Inflight {
    fn finished(&self) -> bool {
        self.probe_done && self.dns.as_ref().is_none_or(|dns| !dns.is_active())
    }
}

struct CondRuntime {
    last: CondResult,
    has_last: bool,
    inflight: Option<Inflight>,
    last_status: Option<u16>,
    last_job_state: Option<JobState>,
}

impl CondRuntime {
    fn new() -> Self {
        Self {
            last: result(CondState::NotMet),
            has_last: false,
            inflight: None,
            last_status: None,
            last_job_state: None,
        }
    }

    /// Drop the inflight marker only when the probe finished and, if it
    /// started a blocking DNS lookup, that lookup really ended.
    fn clear_finished(&mut self) {
        if self.inflight.as_ref().is_some_and(Inflight::finished) {
            self.inflight = None;
        }
    }

    fn can_start(&mut self) -> bool {
        self.clear_finished();
        self.inflight.is_none()
    }

    fn on_result(&mut self, generation: u64) {
        if let Some(inflight) = self.inflight.as_mut()
            && inflight.generation == generation
        {
            inflight.probe_done = true;
        }
        self.clear_finished();
    }
}

struct PendingProbe {
    idx: usize,
    generation: u64,
    deadline: Instant,
    /// Only blocking local probes need a handler-side timer; network probes
    /// time themselves out inside their task and always report back.
    timer: bool,
}

type ProbeMsg = (usize, u64, Instant, CondResult);

fn result(state: CondState) -> CondResult {
    CondResult { state, note: None, status: None, line: None, job_state: None }
}

fn not_met_note(note: Option<CondNote>) -> CondResult {
    CondResult { state: CondState::NotMet, note, status: None, line: None, job_state: None }
}

fn not_met(note: CondNote) -> CondResult {
    not_met_note(Some(note))
}

/// Whether a probe result counts as observed in time (spec §19): judged by
/// its completion instant against its own deadline and, in later rounds,
/// against the overall wait deadline — never by when the message was read.
fn judge_result(
    completed: Instant,
    result: CondResult,
    probe_deadline: Instant,
    total_deadline: Option<Instant>,
) -> CondResult {
    let in_time = completed <= probe_deadline && total_deadline.is_none_or(|deadline| completed <= deadline);
    if in_time { result } else { not_met(CondNote::Timeout) }
}

fn deliver_probe_result(
    msg: ProbeMsg,
    pending: &mut Vec<PendingProbe>,
    runtimes: &mut [CondRuntime],
    round_results: &mut [Option<CondResult>],
    total_deadline: Option<Instant>,
) {
    let (idx, generation, completed, result) = msg;
    if let Some(pos) = pending.iter().position(|p| p.idx == idx && p.generation == generation) {
        let p = pending.remove(pos);
        round_results[idx] = Some(judge_result(completed, result, p.deadline, total_deadline));
    } else if let Some(inflight) =
        runtimes.get(idx).and_then(|rt| rt.inflight.as_ref()).filter(|f| f.generation == generation)
    {
        // A result from an earlier probe whose round had already timed out:
        // keep it only if it really finished in time, however late it was read.
        let in_time =
            completed <= inflight.deadline && inflight.total_deadline.is_none_or(|deadline| completed <= deadline);
        if in_time {
            round_results[idx] = Some(result.clone());
            if let Some(rt) = runtimes.get_mut(idx) {
                rt.last = result;
                rt.has_last = true;
            }
        }
    }
    if let Some(rt) = runtimes.get_mut(idx) {
        rt.on_result(generation);
    }
}

/// Report a probe result: take the gate, record the completion instant and
/// send the message, then release the gate. The handler takes the same gate
/// before draining and expiring timers, so a result either lands in the
/// channel with a completion instant the handler will see, or captures its
/// instant after the handler's expiry decision.
fn report(gate: &Mutex<()>, tx: &mpsc::UnboundedSender<ProbeMsg>, idx: usize, generation: u64, result: CondResult) {
    let _guard = gate.lock().unwrap_or_else(|e| e.into_inner());
    let completed = Instant::now();
    let _ = tx.send((idx, generation, completed, result));
}

/// Expire due local timers under `gate`: take the lock, read the clock,
/// drain every message already in the channel into `deliver_probe_result`,
/// then time out the still-pending timer entries with `deadline <= now`, and
/// release the lock. Never awaits while holding the lock. `clock` is
/// injectable for unit tests.
fn drain_and_expire(
    gate: &Mutex<()>,
    clock: impl FnOnce() -> Instant,
    done_rx: &mut mpsc::UnboundedReceiver<ProbeMsg>,
    pending: &mut Vec<PendingProbe>,
    runtimes: &mut [CondRuntime],
    round_results: &mut [Option<CondResult>],
    total_deadline: Option<Instant>,
) {
    let _guard = gate.lock().unwrap_or_else(|e| e.into_inner());
    let now = clock();
    while let Ok(msg) = done_rx.try_recv() {
        deliver_probe_result(msg, pending, runtimes, round_results, total_deadline);
    }
    if pending.is_empty() {
        return;
    }
    let mut still = Vec::with_capacity(pending.len());
    for p in pending.drain(..) {
        if p.timer && p.deadline <= now {
            // The blocking probe keeps running; leave its inflight marker so
            // the next round carries the last result instead of starting
            // another probe.
            round_results[p.idx] = Some(not_met(CondNote::Timeout));
        } else {
            still.push(p);
        }
    }
    *pending = still;
}

/// Resolve one request's `file` condition paths (spec §15.1, §19). This is
/// a pre-check and not part of `wait_ms`.
///
/// With no relative path, the paths are resolved on the async worker using
/// `fs::resolve`'s own checks (its absolute branch reads no session). With
/// at least one relative path, one blocking task reads the session cwd once
/// from the daemon's shared `SessionStore` (under its own lock) and resolves
/// every relative path against it. Nothing here creates or writes a file or
/// directory (spec §19 "no writes").
async fn resolve_file_paths(
    state: &crate::State,
    session: Option<String>,
    paths: Vec<Option<String>>,
) -> ApiResult<Vec<Option<PathBuf>>> {
    if !paths.iter().any(|p| p.as_deref().is_some_and(|p| !Path::new(p).is_absolute())) {
        return paths
            .iter()
            .map(|path| match path {
                Some(p) => crate::fs::resolve(state, session.as_deref(), p).map(Some),
                None => Ok(None),
            })
            .collect();
    }
    let sessions = Arc::clone(&state.sessions);
    tokio::task::spawn_blocking(move || {
        resolve_paths_with(&paths, session.as_deref(), &crate::session::home_dir(), |name| {
            Ok(PathBuf::from(sessions.get(name)?.cwd))
        })
    })
    .await
    .map_err(|_| ErrorBody::new(ErrorCode::Internal, "file path resolution failed"))?
}

/// Resolve `paths` with a session cwd lookup that runs at most once and only
/// when some path is relative (spec §15.1). A missing session falls back to
/// `home`; other errors are returned as the pre-check error. Empty paths and
/// NUL bytes get the same `400` as `fs::resolve`.
fn resolve_paths_with<F>(
    paths: &[Option<String>],
    session: Option<&str>,
    home: &Path,
    lookup: F,
) -> ApiResult<Vec<Option<PathBuf>>>
where
    F: FnOnce(&str) -> ApiResult<PathBuf>,
{
    let mut cwd: Option<PathBuf> = None;
    let mut lookup = Some(lookup);
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let abs = match path {
            Some(p) => {
                if p.is_empty() || p.contains('\0') {
                    return Err(ErrorBody::new(ErrorCode::BadRequest, "path must be non-empty and contain no NUL"));
                }
                let p = Path::new(p);
                let joined = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    let base = match &cwd {
                        Some(cwd) => cwd.clone(),
                        None => {
                            let fetched = match lookup.take().expect("lookup runs once")(session.unwrap_or("main")) {
                                Ok(cwd) => cwd,
                                Err(e) if e.error.code == ErrorCode::NotFound => home.to_path_buf(),
                                Err(e) => return Err(e),
                            };
                            cwd = Some(fetched.clone());
                            fetched
                        }
                    };
                    base.join(p)
                };
                Some(crate::fs::normalize(&joined))
            }
            None => None,
        };
        out.push(abs);
    }
    Ok(out)
}

fn finish(met: bool, index: Option<u32>, conditions: Vec<CondResult>, started: Instant) -> WaitResult {
    WaitResult {
        met,
        index,
        conditions,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        untrusted: WAIT_UNTRUSTED.iter().map(|s| (*s).to_owned()).collect(),
    }
}

pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    // 1. Decode the whole request first (spec §19; explicit null is rejected
    //    by the proto types).
    let args: WaitArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    // 2. Role: any tcp/http condition from a non-admin fails the whole
    //    request with nothing probed (spec §5.10, §19).
    if call.client.role != Role::Admin && args.any.iter().any(|c| c.tcp.is_some() || c.http.is_some()) {
        return crate::reply::<()>(Err(ErrorBody::new(
            ErrorCode::Forbidden,
            "tcp and http conditions require admin role",
        )));
    }
    // 3. Count and condition kinds.
    if args.any.is_empty() || args.any.len() > MAX_WAIT_CONDS {
        return crate::reply::<()>(Err(ErrorBody::new(
            ErrorCode::BadRequest,
            format!("any must have 1-{MAX_WAIT_CONDS} conditions"),
        )));
    }
    let mut kinds = Vec::with_capacity(args.any.len());
    for cond in &args.any {
        match cond.kind() {
            Ok(kind) => kinds.push(kind),
            Err(msg) => return crate::reply::<()>(Err(ErrorBody::new(ErrorCode::BadRequest, msg))),
        }
    }
    // 4. grep patterns, in request order.
    let mut patterns: Vec<Option<Pattern>> = Vec::with_capacity(kinds.len());
    for (i, kind) in kinds.iter().enumerate() {
        let grep = match kind {
            CondKind::File { grep, .. } | CondKind::Job { grep, .. } => *grep,
            _ => None,
        };
        let compiled = match grep {
            Some(p) => match Pattern::new(p) {
                Ok(pat) => Some(pat),
                Err(PatternError::Invalid(msg)) => {
                    return crate::reply::<()>(Err(ErrorBody::new(ErrorCode::BadRequest, msg)
                        .with_detail(json!({ "reason": "pattern", "index": i }))));
                }
            },
            None => None,
        };
        patterns.push(compiled);
    }
    // 5. http URLs: http:// or https:// only, no user info, valid host/port.
    let mut urls: Vec<Option<HttpTarget>> = Vec::with_capacity(kinds.len());
    for (i, kind) in kinds.iter().enumerate() {
        let target = match kind {
            CondKind::Http { url, status } => match parse_http_url(url) {
                Ok(mut t) => {
                    t.statuses = status.map(|s| s.to_vec());
                    Some(t)
                }
                Err(()) => {
                    return crate::reply::<()>(Err(ErrorBody::new(
                        ErrorCode::BadRequest,
                        "http URL must be http:// or https:// without user info",
                    )
                    .with_detail(json!({ "reason": "url", "index": i }))));
                }
            },
            _ => None,
        };
        urls.push(target);
    }
    // 6. Job conditions: the job must exist (`JobStore::status`, no output
    //    read). Not part of `wait_ms`.
    for (i, kind) in kinds.iter().enumerate() {
        if let CondKind::Job { job, .. } = kind {
            let id = (*job).to_owned();
            match call.state.jobs.blocking(move |jobs| jobs.status(&id)).await {
                Ok(_) => {}
                Err(e) if e.error.code == ErrorCode::NotFound => {
                    return crate::reply::<()>(Err(
                        ErrorBody::new(ErrorCode::NotFound, e.error.msg).with_detail(json!({ "index": i }))
                    ));
                }
                Err(e) => return crate::reply::<()>(Err(e)),
            }
        }
    }
    // 7. Resolve all file paths against the session cwd (spec §15.1) off the
    //    async workers, before any probe.
    let file_inputs: Vec<Option<String>> = kinds
        .iter()
        .map(|kind| match kind {
            CondKind::File { path, .. } => Some((*path).to_owned()),
            _ => None,
        })
        .collect();
    let file_paths = match resolve_file_paths(call.state, args.session.clone(), file_inputs).await {
        Ok(paths) => paths,
        Err(e) => return crate::reply::<()>(Err(e)),
    };

    let state_dir = call.state.state_dir.clone();
    let host_key = call.state.jobs.host_key();
    let mut prepared = Vec::with_capacity(kinds.len());
    for (i, kind) in kinds.iter().enumerate() {
        let (cond, limit_ms) = match kind {
            CondKind::Tcp(addr) => (ProbeCond::Tcp { addr: (*addr).to_owned() }, WAIT_TCP_MS),
            CondKind::Http { .. } => (ProbeCond::Http(urls[i].clone().expect("validated URL")), WAIT_HTTP_MS),
            CondKind::File { exists, .. } => (
                ProbeCond::File {
                    abs: file_paths[i].clone().expect("resolved path"),
                    state_dir: state_dir.clone(),
                    host_key,
                    exists: *exists,
                    grep: patterns[i].clone(),
                },
                WAIT_LOCAL_MS,
            ),
            CondKind::Job { job, grep } => (
                ProbeCond::Job {
                    jobs: call.state.jobs.clone(),
                    id: (*job).to_owned(),
                    grep: grep.map(str::to_owned),
                    cache: Arc::new(Mutex::new(None)),
                },
                WAIT_LOCAL_MS,
            ),
            CondKind::Pid(pid) => (ProbeCond::Pid(*pid), WAIT_LOCAL_MS),
        };
        prepared.push(Prepared { cond, limit: Duration::from_millis(limit_ms) });
    }

    // Pre-checks are done; the wait budget starts with the first round.
    let wait_ms = args.wait_ms.unwrap_or(DEFAULT_WAIT_MS).min(MAX_WAIT_MS);
    let started = Instant::now();
    let deadline = started + Duration::from_millis(wait_ms);
    let resolver: Arc<dyn Resolver> = Arc::new(SystemResolver);
    let n = prepared.len();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<ProbeMsg>();
    // Serializes "completion time + send" in probe tasks with "now + drain +
    // expire" in the handler (spec §19 deadline judging).
    let gate = Arc::new(Mutex::new(()));
    let mut runtimes: Vec<CondRuntime> = (0..n).map(|_| CondRuntime::new()).collect();
    let mut generation = 0u64;
    let mut round_no: u64 = 0;
    // Dropping this set on cancellation aborts every network probe task (and
    // closes its connection).
    let mut join_set: JoinSet<()> = JoinSet::new();

    let outcome = loop {
        // Later rounds are cut at `wait_ms`; the first round always runs to
        // its end (spec §19).
        if round_no > 0 && Instant::now() >= deadline {
            let conditions = runtimes.iter().map(|r| r.last.clone()).collect();
            break finish(false, None, conditions, started);
        }
        let round_start = Instant::now();
        let total_deadline = (round_no > 0).then_some(deadline);
        let mut round_results: Vec<Option<CondResult>> = vec![None; n];
        let mut pending: Vec<PendingProbe> = Vec::new();

        // A probe that finished after its round timed out is stale: drop its
        // result (and its inflight slot, unless its DNS lookup still runs) so
        // a fresh probe may start. A result that actually finished in time,
        // collected only now, still counts.
        while let Ok(msg) = done_rx.try_recv() {
            deliver_probe_result(msg, &mut pending, &mut runtimes, &mut round_results, total_deadline);
        }

        for i in 0..n {
            if round_results[i].is_some() {
                continue;
            }
            if runtimes[i].has_last && runtimes[i].last.state == CondState::Failed {
                round_results[i] = Some(runtimes[i].last.clone());
                continue;
            }
            if !runtimes[i].can_start() {
                // The previous probe of this condition is still running (or
                // its DNS lookup is): do not start another one, carry the
                // last result.
                round_results[i] = Some(runtimes[i].last.clone());
                continue;
            }
            let now = Instant::now();
            let limit = if round_no == 0 {
                prepared[i].limit
            } else {
                prepared[i].limit.min(deadline.saturating_duration_since(now))
            };
            if limit.is_zero() {
                round_results[i] = Some(not_met(CondNote::Timeout));
                continue;
            }
            generation += 1;
            let gen_id = generation;
            let sender = done_tx.clone();
            let cond = prepared[i].cond.clone();
            let probe_deadline = now + limit;
            if probe::is_async(&cond) {
                let dns = DnsActivity::new();
                let task_resolver = resolver.clone();
                let task_dns = dns.clone();
                let task_gate = Arc::clone(&gate);
                let _abort = join_set.spawn(async move {
                    let remaining = probe_deadline.saturating_duration_since(Instant::now());
                    let res =
                        match tokio::time::timeout(remaining, probe::run_async(cond, task_resolver, task_dns)).await {
                            Ok(res) => res,
                            Err(_) => not_met(CondNote::Timeout),
                        };
                    report(&task_gate, &sender, i, gen_id, res);
                });
                runtimes[i].inflight = Some(Inflight {
                    generation: gen_id,
                    deadline: probe_deadline,
                    total_deadline,
                    probe_done: false,
                    dns: Some(dns),
                });
                pending.push(PendingProbe { idx: i, generation: gen_id, deadline: probe_deadline, timer: false });
            } else {
                // Blocking probes cannot be stopped once running; they stay
                // in the JoinSet and finish in the background after a timeout.
                let task_gate = Arc::clone(&gate);
                let _abort = join_set.spawn_blocking(move || {
                    let res = probe::run_local(cond);
                    report(&task_gate, &sender, i, gen_id, res);
                });
                runtimes[i].inflight = Some(Inflight {
                    generation: gen_id,
                    deadline: probe_deadline,
                    total_deadline,
                    probe_done: false,
                    dns: None,
                });
                pending.push(PendingProbe { idx: i, generation: gen_id, deadline: probe_deadline, timer: true });
            }
        }

        while !pending.is_empty() {
            // Prefer results already delivered over expiring a timer.
            while let Ok(msg) = done_rx.try_recv() {
                deliver_probe_result(msg, &mut pending, &mut runtimes, &mut round_results, total_deadline);
            }
            if pending.is_empty() {
                break;
            }
            let now = Instant::now();
            let earliest_timer = pending.iter().filter(|p| p.timer).map(|p| p.deadline).min();
            if let Some(earliest) = earliest_timer {
                if now >= earliest {
                    drain_and_expire(
                        &gate,
                        Instant::now,
                        &mut done_rx,
                        &mut pending,
                        &mut runtimes,
                        &mut round_results,
                        total_deadline,
                    );
                    continue;
                }
                tokio::select! {
                    msg = done_rx.recv() => {
                        if let Some(msg) = msg {
                            deliver_probe_result(msg, &mut pending, &mut runtimes, &mut round_results, total_deadline);
                        }
                    }
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(earliest)) => {}
                }
            } else {
                // Only network probes are pending; each times itself out in
                // its task and reports back, so wait for its completion time.
                if let Some(msg) = done_rx.recv().await {
                    deliver_probe_result(msg, &mut pending, &mut runtimes, &mut round_results, total_deadline);
                }
            }
        }
        while join_set.try_join_next().is_some() {}
        let round_end = Instant::now();

        let mut results: Vec<CondResult> = Vec::with_capacity(n);
        for i in 0..n {
            let mut res = round_results[i].take().unwrap_or_else(|| runtimes[i].last.clone());
            // Keep the last observed HTTP status and job state across rounds.
            if res.status.is_some() {
                runtimes[i].last_status = res.status;
            } else if matches!(prepared[i].cond, ProbeCond::Http(_)) {
                res.status = runtimes[i].last_status;
            }
            if res.job_state.is_some() {
                runtimes[i].last_job_state = res.job_state;
            } else if matches!(prepared[i].cond, ProbeCond::Job { .. }) {
                res.job_state = runtimes[i].last_job_state;
            }
            runtimes[i].last = res.clone();
            runtimes[i].has_last = true;
            results.push(res);
        }

        if let Some(idx) = results.iter().position(|r| r.state == CondState::Met) {
            break finish(true, Some(idx as u32), results, started);
        }
        if results.iter().all(|r| r.state == CondState::Failed) {
            break finish(false, None, results, started);
        }

        round_no += 1;
        let next_start = (round_start + Duration::from_millis(WAIT_ROUND_MS)).max(round_end);
        let now = Instant::now();
        if next_start >= deadline {
            if now < deadline {
                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
            }
            break finish(false, None, results, started);
        }
        if now < next_start {
            tokio::time::sleep_until(tokio::time::Instant::from_std(next_start)).await;
        }
    };
    drop(join_set);
    crate::reply(Ok(outcome))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Condvar;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn http_url_validation() {
        assert!(parse_http_url("http://127.0.0.1:8080/v1/whoami").is_ok());
        assert!(parse_http_url("https://example.com/x?y=1#f").is_ok());
        assert!(parse_http_url("http://[::1]:80/").is_ok());
        assert!(parse_http_url("http://[::1]/").is_ok());
        assert!(parse_http_url("ftp://example.com/").is_err());
        assert!(parse_http_url("http://user:pw@example.com/").is_err());
        assert!(parse_http_url("http://example.com@127.0.0.1/").is_err());
        assert!(parse_http_url("http:///path").is_err());
        assert!(parse_http_url("http://[zz]/").is_err());
        assert!(parse_http_url("http://[]/").is_err());
        assert!(parse_http_url("http://host:1:2/").is_err());
        assert!(parse_http_url("http://example.com:0/").is_err());
        assert!(parse_http_url("http://example.com:70000/").is_err());
        assert!(parse_http_url("http://example.com/a b").is_err());
    }

    #[test]
    fn judge_result_uses_completion_time_not_receive_time() {
        let res = CondResult { state: CondState::Met, note: None, status: Some(200), line: None, job_state: None };
        let completed = Instant::now();
        let probe_deadline = completed + Duration::from_millis(100);
        // Read/processed only after the deadline, but completed before it: met.
        std::thread::sleep(Duration::from_millis(150));
        let judged = judge_result(completed, res.clone(), probe_deadline, None);
        assert_eq!(judged.state, CondState::Met);
        // Completed after its own deadline: timeout.
        let late = probe_deadline + Duration::from_millis(1);
        let judged = judge_result(late, res.clone(), probe_deadline, None);
        assert_eq!(judged.state, CondState::NotMet);
        assert_eq!(judged.note, Some(CondNote::Timeout));
        // Later rounds also require completion by the overall deadline.
        let total = completed + Duration::from_millis(50);
        let judged = judge_result(completed + Duration::from_millis(60), res.clone(), probe_deadline, Some(total));
        assert_eq!(judged.note, Some(CondNote::Timeout));
        let judged = judge_result(completed + Duration::from_millis(40), res, probe_deadline, Some(total));
        assert_eq!(judged.state, CondState::Met);
    }

    #[test]
    fn report_takes_completion_time_under_the_gate() {
        let gate = Arc::new(Mutex::new(()));
        let (tx, mut rx) = mpsc::unbounded_channel::<ProbeMsg>();
        let guard = gate.lock().expect("gate lock");
        let thread_gate = Arc::clone(&gate);
        let handle = std::thread::spawn(move || {
            report(&thread_gate, &tx, 3, 7, result(CondState::Met));
        });
        std::thread::sleep(Duration::from_millis(50));
        let now = Instant::now();
        drop(guard);
        handle.join().expect("report thread");
        let (idx, generation, completed, _) = rx.try_recv().expect("report message");
        assert_eq!((idx, generation), (3, 7));
        assert!(completed >= now, "completed {completed:?} must not predate {now:?}");
    }

    #[test]
    fn result_sent_before_expiry_is_judged_by_completion() {
        let gate = Mutex::new(());
        let base = Instant::now();
        let deadline = base + Duration::from_millis(100);
        let now = base + Duration::from_millis(200);
        let met = result(CondState::Met);

        // The round-start try_recv sees nothing; the message lands in the
        // channel between that drain and the expiry function, with a
        // completion instant before the deadline.
        let (tx, mut rx) = mpsc::unbounded_channel::<ProbeMsg>();
        while rx.try_recv().is_ok() {}
        tx.send((0, 1, base + Duration::from_millis(50), met.clone())).expect("send in-time message");
        let mut pending = vec![PendingProbe { idx: 0, generation: 1, deadline, timer: true }];
        let mut runtimes = vec![CondRuntime::new()];
        let mut round_results = vec![None];
        drain_and_expire(&gate, || now, &mut rx, &mut pending, &mut runtimes, &mut round_results, None);
        assert!(pending.is_empty(), "the message must resolve the timer");
        let judged = round_results[0].as_ref().expect("judged from the message");
        assert_eq!(judged.state, CondState::Met, "{judged:?}");
        assert!(judged.note.is_none(), "{judged:?}");

        // A message whose completion instant is after the deadline is judged
        // timeout, not met.
        let (tx, mut rx) = mpsc::unbounded_channel::<ProbeMsg>();
        while rx.try_recv().is_ok() {}
        tx.send((0, 2, base + Duration::from_millis(150), met)).expect("send late message");
        let mut pending = vec![PendingProbe { idx: 0, generation: 2, deadline, timer: true }];
        let mut runtimes = vec![CondRuntime::new()];
        let mut round_results = vec![None];
        drain_and_expire(&gate, || now, &mut rx, &mut pending, &mut runtimes, &mut round_results, None);
        assert!(pending.is_empty(), "the late message must resolve the timer");
        let judged = round_results[0].as_ref().expect("judged from the message");
        assert_eq!(judged.state, CondState::NotMet, "{judged:?}");
        assert_eq!(judged.note, Some(CondNote::Timeout), "{judged:?}");
    }

    #[test]
    fn relative_paths_use_the_shared_session_store() {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "ych-wait-resolve-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("temp root");
        // Fixture setup only: wait production code must not construct one (M8).
        let store = crate::session::SessionStore::new(&root).expect("session store");
        let cwd_s = root.join("cwd-s");
        let cwd_main = root.join("cwd-main");
        std::fs::create_dir_all(&cwd_s).expect("cwd s");
        std::fs::create_dir_all(&cwd_main).expect("cwd main");
        let records = serde_json::json!({
            "s": {
                "name": "s",
                "generation": "g1",
                "cwd": cwd_s.to_str().expect("utf8 cwd"),
                "shell": "sh",
                "base_env": {},
            },
            "main": {
                "name": "main",
                "generation": "g1",
                "cwd": cwd_main.to_str().expect("utf8 cwd"),
                "shell": "sh",
                "base_env": {},
            },
        });
        std::fs::write(root.join("sessions/sessions.json"), serde_json::to_vec(&records).expect("json"))
            .expect("seed sessions");
        let home = root.join("home");
        std::fs::create_dir_all(&home).expect("home");

        let calls = AtomicUsize::new(0);
        let out = resolve_paths_with(&[Some("sub/../file.txt".to_owned())], Some("s"), &home, |name| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(PathBuf::from(store.get(name)?.cwd))
        })
        .expect("resolve named session");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one session read per request");
        assert_eq!(out, vec![Some(crate::fs::normalize(&cwd_s.join("sub/../file.txt")))]);
        assert_eq!(out[0].as_ref().expect("path"), &crate::fs::normalize(&cwd_s.join("file.txt")));

        let out = resolve_paths_with(&[Some("main-file.txt".to_owned())], None, &home, |name| {
            Ok(PathBuf::from(store.get(name)?.cwd))
        })
        .expect("resolve default session");
        assert_eq!(out, vec![Some(crate::fs::normalize(&cwd_main.join("main-file.txt")))]);

        let out = resolve_paths_with(&[Some("absent.txt".to_owned())], Some("missing"), &home, |name| {
            Ok(PathBuf::from(store.get(name)?.cwd))
        })
        .expect("resolve missing session");
        assert_eq!(out, vec![Some(crate::fs::normalize(&home.join("absent.txt")))]);

        // Without a relative path the resolution function never reads sessions.
        let calls = AtomicUsize::new(0);
        let abs = std::env::temp_dir().join("ych-wait-abs-file");
        let out = resolve_paths_with(&[Some(abs.display().to_string()), None], Some("s"), &home, |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(ErrorBody::new(ErrorCode::Internal, "sessions.get must not be called"))
        })
        .expect("resolve absolute path");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "absolute-only paths must not read sessions");
        assert_eq!(out, vec![Some(crate::fs::normalize(&abs)), None]);

        let _ = std::fs::remove_dir_all(&root);
    }

    struct HangingResolver {
        calls: Arc<AtomicUsize>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }

    impl probe::Resolver for HangingResolver {
        fn resolve(&self, _query: &str) -> std::io::Result<Vec<SocketAddr>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let (lock, cond) = &*self.release;
            let mut released = lock.lock().expect("release lock");
            while !*released {
                released = cond.wait(released).expect("release wait");
            }
            Ok(Vec::new())
        }
    }

    struct ReleaseOnDrop(Arc<(Mutex<bool>, Condvar)>);

    impl ReleaseOnDrop {
        fn release(&self) {
            let (lock, cond) = &*self.0;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cond.notify_all();
        }
    }

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.release();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hanging_dns_is_not_restarted_between_rounds() {
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let release_guard = ReleaseOnDrop(release.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver: Arc<dyn Resolver> = Arc::new(HangingResolver { calls: calls.clone(), release: release.clone() });
        let mut rt = CondRuntime::new();
        let dns = DnsActivity::new();
        rt.inflight = Some(Inflight {
            generation: 1,
            deadline: Instant::now() + Duration::from_secs(1),
            total_deadline: None,
            probe_done: false,
            dns: Some(dns.clone()),
        });

        let cond = ProbeCond::Tcp { addr: "example.invalid:80".to_owned() };
        let future = probe::run_async(cond, resolver, dns.clone());
        let outcome = tokio::time::timeout(Duration::from_millis(50), future).await;
        assert!(outcome.is_err(), "the probe must hit the outer timeout");

        let until = Instant::now() + Duration::from_secs(1);
        while calls.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < until, "resolver was never called");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(dns.is_active(), "outer timeout/abort must not clear the DNS running marker");
        // The probe task is done (it timed out), but its blocking lookup is not.
        rt.inflight.as_mut().expect("inflight").probe_done = true;
        // Round 2 must not start another lookup while round 1's is running.
        assert!(!rt.can_start());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        release_guard.release();
        let until = Instant::now() + Duration::from_secs(2);
        while dns.is_active() {
            assert!(Instant::now() < until, "resolver never finished");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(rt.can_start(), "the inflight marker clears once DNS ended");
        drop(rt);
    }
}
