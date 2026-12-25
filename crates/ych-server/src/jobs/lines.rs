//! job.lines (P2-11, spec §12.8). Pure selection: `ych_text::lines::select`.
use ych_proto::JobLinesArgs;

use crate::Resp;
use crate::routes::Call;

pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    let args: JobLinesArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    crate::reply(call.state.jobs.blocking(move |jobs| jobs.lines(&args)).await)
}
