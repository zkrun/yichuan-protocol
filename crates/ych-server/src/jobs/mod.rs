//! Job store: spawn shims, derive job state from the job directory.
//!
//! State is never cached in memory: every query re-reads the directory, so a
//! restarted daemon sees exactly what the shims recorded (spec §12.4).

pub const MAX_JOBS: u32 = 32;

mod awaiting;
mod exec;
pub(crate) mod input;
mod lastline;
pub(crate) mod lines;
mod mask;
mod prune;
mod pty;
pub(crate) mod screen;
mod signal;
mod state;
mod store;
#[cfg(test)]
mod test_util;

use ych_proto::{ErrorBody, ErrorCode};

pub(crate) use exec::Begin;
pub use prune::{PruneReport, prune_finished_jobs, prune_finished_jobs_at};
pub use store::JobStore;

pub type ApiResult<T> = Result<T, ErrorBody>;

impl JobStore {
    /// `hello.features` (spec §8, §12.9).
    pub fn features(&self) -> Vec<String> {
        [input::feature(), self.pty_feature()].into_iter().flatten().map(str::to_owned).collect()
    }
}

fn internal(e: impl std::fmt::Display) -> ErrorBody {
    ErrorBody::new(ErrorCode::Internal, e.to_string())
}
