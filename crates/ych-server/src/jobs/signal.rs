use std::time::Duration;

use ych_platform::{PID_FILE, PidInfo, os};
use ych_proto::{JobState, Signal};

use super::{ApiResult, JobStore};

impl JobStore {
    pub async fn signal(&self, id: &str, signal: Signal) -> ApiResult<(JobState, bool)> {
        let dir = self.dir(id)?;
        let meta = Self::meta(&dir)?;
        // The shim writes pid.json right after spawning; allow a short race.
        let mut pid = None;
        for _ in 0..20 {
            if self.state(&dir, &meta).0.is_final() {
                break;
            }
            pid = ych_platform::read_json::<PidInfo>(&dir.join(PID_FILE));
            if pid.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (state, _) = self.state(&dir, &meta);
        let Some(pid) = pid.filter(|_| !state.is_final()) else {
            return Ok((state, false));
        };
        let sig = match signal {
            Signal::Int => os::Sig::Int,
            Signal::Term => os::Sig::Term,
            Signal::Kill => os::Sig::Kill,
            Signal::Hup => os::Sig::Hup,
        };
        let delivered = os::signal_job(&pid, sig) == os::Delivery::Delivered;
        Ok((state, delivered))
    }
}
