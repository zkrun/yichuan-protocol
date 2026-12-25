//! op.get (P2-07, spec §7.1): exec index via `jobs::JobStore`, other ops via `crate::journal`.
use serde_json::Value;
use ych_proto::hist::{OpGetArgs, OpGetResult, OpState};
use ych_proto::{ErrorBody, ErrorCode};

use crate::Resp;
use crate::jobs::ApiResult;
use crate::routes::Call;

fn internal(e: impl std::fmt::Display) -> ErrorBody {
    ErrorBody::new(ErrorCode::Internal, e.to_string())
}

fn is_key(key: &str) -> bool {
    key.len() == 26 && key.as_bytes()[0] <= b'7' && key.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
}

/// The op's own `untrusted` list, each path prefixed with `result.` (spec §14.5).
fn prefixed_untrusted(result: &Value) -> Vec<String> {
    result
        .get("untrusted")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).map(|path| format!("result.{path}")).collect::<Vec<_>>())
        .unwrap_or_default()
}

fn not_found(key: &str) -> Resp {
    crate::reply::<()>(Err(ErrorBody::new(ErrorCode::NotFound, format!("unknown key {key}"))))
}

pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    let args: OpGetArgs = match crate::parse(&call.body) {
        Ok(args) => args,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let key = args.key.to_ascii_uppercase();
    if !is_key(&key) {
        return not_found(&args.key);
    }
    // Rev 4 (spec §7.1, §12.9): with `job`, search only that job's input log,
    // under its input lock and after recovery; the exec index and
    // `journal/keys/` are not consulted, so `job.input` keys never make an
    // exec key ambiguous.
    if let Some(job) = args.job.clone() {
        if let Some(op) = args.op.as_deref()
            && op != "job.input"
        {
            return crate::reply::<()>(Err(ErrorBody::new(ErrorCode::BadRequest, "op with job must be job.input")));
        }
        let journal = call.state.journal.clone();
        let client = call.client.clone();
        let lookup_key = key.clone();
        let outcome = match call
            .state
            .jobs
            .blocking(move |jobs| crate::jobs::input::op_get(jobs, &journal, &client, &lookup_key, &job))
            .await
        {
            Ok(outcome) => outcome,
            Err(e) => return crate::reply::<()>(Err(e)),
        };
        return match outcome {
            crate::jobs::input::InputOpGet::NotFound => not_found(&args.key),
            crate::jobs::input::InputOpGet::Pending => crate::reply(Ok(OpGetResult {
                key: args.key,
                op: "job.input".into(),
                state: OpState::Pending,
                result: None,
                untrusted: Vec::new(),
            })),
            crate::jobs::input::InputOpGet::Done(result) => {
                let value = match serde_json::to_value(&result) {
                    Ok(value) => value,
                    Err(e) => return crate::reply::<()>(Err(internal(e))),
                };
                crate::reply(Ok(OpGetResult {
                    key: args.key,
                    op: "job.input".into(),
                    state: OpState::Done,
                    result: Some(value),
                    untrusted: Vec::new(),
                }))
            }
        };
    }
    let fingerprint = call.client.fingerprint.clone();
    let lookup_key = key.clone();
    let exec_job = match call.state.jobs.blocking(move |jobs| jobs.lookup_exec_key(&fingerprint, &lookup_key)).await {
        Ok(job) => job,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let journal_hits = match call.state.journal.lookup_key(call.client, &key) {
        Ok(hits) => hits,
        Err(e) => return crate::reply::<()>(Err(e)),
    };

    let mut ops: Vec<String> = Vec::new();
    if exec_job.is_some() {
        ops.push("exec".into());
    }
    for (op, _, _) in &journal_hits {
        if !ops.iter().any(|known| known == op) {
            ops.push(op.clone());
        }
    }
    let chosen_op = match &args.op {
        Some(op) => {
            if !ops.iter().any(|known| known == op) {
                return not_found(&args.key);
            }
            op.clone()
        }
        None => {
            if ops.is_empty() {
                return not_found(&args.key);
            }
            if ops.len() > 1 {
                ops.sort();
                return crate::reply::<()>(Err(ErrorBody::new(
                    ErrorCode::BadRequest,
                    "key was used for more than one op; pass op",
                )
                .with_detail(serde_json::json!({ "reason": "ambiguous_key", "ops": ops }))));
            }
            ops.remove(0)
        }
    };

    if chosen_op == "exec" {
        let Some(job) = exec_job else { return not_found(&args.key) };
        let view = args.view.clone();
        let result: ApiResult<ych_proto::JobResult> =
            call.state.jobs.blocking(move |jobs| jobs.result(&job, view.as_ref())).await;
        return match result {
            Ok(job_result) => {
                let value = match serde_json::to_value(&job_result) {
                    Ok(value) => value,
                    Err(e) => return crate::reply::<()>(Err(internal(e))),
                };
                let untrusted = prefixed_untrusted(&value);
                crate::reply(Ok(OpGetResult {
                    key: args.key,
                    op: chosen_op,
                    state: OpState::Done,
                    result: Some(value),
                    untrusted,
                }))
            }
            // The index exists but the job metadata is not published yet:
            // acceptance is still incomplete, so ask again and never resend.
            Err(e) if e.error.code == ErrorCode::NotFound => crate::reply(Ok(OpGetResult {
                key: args.key,
                op: chosen_op,
                state: OpState::Pending,
                result: None,
                untrusted: Vec::new(),
            })),
            Err(e) => crate::reply::<()>(Err(e)),
        };
    }

    let Some((op, state, result)) = journal_hits.into_iter().find(|(op, _, _)| *op == chosen_op) else {
        return not_found(&args.key);
    };
    let untrusted = result.as_ref().map(prefixed_untrusted).unwrap_or_default();
    crate::reply(Ok(OpGetResult { key: args.key, op, state, result, untrusted }))
}
