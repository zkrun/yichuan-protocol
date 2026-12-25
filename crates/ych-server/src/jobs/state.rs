use std::path::Path;
use std::time::{Duration, Instant};

use ych_platform::{EXIT_FILE, ExitInfo, PID_FILE, PidInfo, os};
use ych_proto::{JobResult, JobState, View};

use super::{ApiResult, JobStore, store::Meta};

impl JobStore {
    pub(super) fn state(&self, dir: &Path, meta: &Meta) -> (JobState, Option<ExitInfo>) {
        let read_exit = || ych_platform::read_json::<ExitInfo>(&dir.join(EXIT_FILE));
        if let Some(exit) = read_exit() {
            return (final_state(&exit), Some(exit));
        }
        let (pid, start) = match ych_platform::read_json::<PidInfo>(&dir.join(PID_FILE)) {
            Some(p) => (p.shim_pid, p.shim_start),
            None => (meta.shim_pid, meta.shim_start),
        };
        if os::same_process_alive(pid, start) {
            return (JobState::Running, None);
        }
        // The shim may have finished between the two reads.
        match read_exit() {
            Some(exit) => (final_state(&exit), Some(exit)),
            None => (JobState::Lost, None),
        }
    }

    /// For `wait` (spec §19, P3-06): whether job `id` exists, its state
    /// **without** prompt detection (never `awaiting_input`), and the end
    /// cursor of its log. Reads only small files; no `/proc` probe, no
    /// capture, no log scan. `404 not_found` for an unknown job.
    pub(crate) fn status(&self, id: &str) -> ApiResult<(JobState, u64)> {
        let dir = self.dir(id)?;
        let meta = Self::meta(&dir)?;
        Ok((self.state(&dir, &meta).0, ych_platform::joblog::end_cursor(&dir)))
    }

    /// Spec §11, §12.10: return when the job is final or `awaiting_input`,
    /// or at `wait_ms`. Checks start every `AWAIT_CHECK_MS` (measured from
    /// the start of the previous one, never sleeping past the deadline), run
    /// on a blocking thread, and each takes one [`JobStore::snapshot`] with
    /// a full `AWAIT_EVAL_MS` (also the first check and `wait_ms: 0`, so a job
    /// already awaiting input is reported). The answer is built from that
    /// same snapshot; rendering its `out.view` is not part of the bound.
    pub async fn wait(
        self: &std::sync::Arc<Self>,
        id: &str,
        wait_ms: u64,
        view: Option<&View>,
    ) -> ApiResult<JobResult> {
        use ych_proto::interact::{AWAIT_CHECK_MS, AWAIT_EVAL_MS};
        let deadline = Instant::now() + Duration::from_millis(wait_ms.min(ych_proto::MAX_WAIT_MS));
        loop {
            let started = Instant::now();
            let (id, view) = (id.to_owned(), view.cloned());
            let found = self
                .blocking(move |jobs| {
                    let dir = jobs.dir(&id)?;
                    let meta = Self::meta(&dir)?;
                    let snap = jobs.snapshot(&dir, &meta, Instant::now() + Duration::from_millis(AWAIT_EVAL_MS));
                    if snap.state.is_final() || snap.prompt.is_some() || Instant::now() >= deadline {
                        return jobs.result_from(&dir, meta, snap, view.as_ref()).map(Some);
                    }
                    Ok(None)
                })
                .await?;
            if let Some(result) = found {
                return Ok(result);
            }
            let next = (started + Duration::from_millis(AWAIT_CHECK_MS)).min(deadline);
            tokio::time::sleep_until(next.into()).await;
        }
    }
}

fn final_state(exit: &ExitInfo) -> JobState {
    if exit.timed_out {
        JobState::TimedOut
    } else if exit.signal.is_some() {
        JobState::Killed
    } else {
        JobState::Exited
    }
}
