//! fs.edit (P2-04, spec §15.5–§15.6). Pure parts live in `ych_text::edit`.
use std::path::Path;

use serde_json::Value;
use ych_proto::fs::{EDIT_UNTRUSTED, FsEditArgs, FsEditResult, MAX_DIFF_BYTES, MAX_TEXT_FILE};
use ych_proto::{ErrorBody, ErrorCode};
use ych_text::edit::{EditError, EditSpec};
use ych_text::encoding;
use ych_text::redact::Policy;

use crate::Resp;
use crate::jobs::ApiResult;
use crate::journal::{Change, FileState};
use crate::routes::Call;

use super::write::{
    FreshOrReplay, FsCtx, SecretStore, atomic_write, canonical_target, check_if_match, decode_text, encoding_err,
    finish_unchanged, hash_file, hash_hex, inspect_target, lock_paths, lock_secrets, make_redactor, map_io,
    map_publish_io, read_existing, reserve, run_blocking, run_change, strings, to_value, too_large,
    unknown_placeholder,
};

pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    let args: FsEditArgs = match crate::parse(&call.body) {
        Ok(a) => a,
        Err(e) => return crate::reply::<Value>(Err(e)),
    };
    let abs = match crate::fs::resolve(call.state, args.session.as_deref(), &args.path) {
        Ok(p) => p,
        Err(e) => return crate::reply::<Value>(Err(e)),
    };
    let path_s = abs.to_string_lossy().into_owned();
    let ctx = FsCtx::from_call(call);
    crate::reply(run_blocking(move || edit_flow(&args, &abs, &path_s, &ctx)).await)
}

fn edit_error(err: EditError) -> ErrorBody {
    match err {
        EditError::EmptyOld { edit } => ErrorBody::new(ErrorCode::BadRequest, "old must not be empty")
            .with_detail(serde_json::json!({ "edit": edit, "reason": "empty_old" })),
        EditError::NoMatch { edit } => ErrorBody::new(ErrorCode::Conflict, "old text not found")
            .with_detail(serde_json::json!({ "edit": edit, "reason": "no_match" })),
        EditError::MultipleMatches { edit, count } => {
            ErrorBody::new(ErrorCode::Conflict, "old text matches more than once")
                .with_detail(serde_json::json!({ "edit": edit, "reason": "multiple_matches", "count": count }))
        }
        EditError::UnknownPlaceholder { edit, token } => unknown_placeholder(edit, token),
    }
}

fn edit_flow(args: &FsEditArgs, abs: &Path, path_s: &str, ctx: &FsCtx) -> ApiResult<Value> {
    let key_guard = match reserve(ctx, "fs.edit")? {
        FreshOrReplay::Replay(v) => return Ok(v),
        FreshOrReplay::Fresh(k) => k,
    };
    let target = canonical_target(abs)?;
    let _lock = lock_paths(ctx, &[target.as_path()])?;
    let Some(meta) = inspect_target(&target)? else {
        return Err(ErrorBody::new(ErrorCode::NotFound, "no such file or directory"));
    };
    if args.if_match.as_deref() == Some("absent") {
        return Err(ErrorBody::new(ErrorCode::Exists, "path exists"));
    }
    if meta.len() > MAX_TEXT_FILE {
        if let Some(want) = args.if_match.as_deref() {
            let current = hash_file(&target)?;
            check_if_match(Some(want), Some(&current))?;
        }
        return Err(too_large("file exceeds 16 MiB"));
    }
    let existing_bytes = read_existing(&target, &meta)?;
    let existing_sha = hash_hex(&existing_bytes);
    check_if_match(args.if_match.as_deref(), Some(&existing_sha))?;
    let (enc, eol, old_lf) = decode_text(&existing_bytes)?;
    // Keep the secret snapshot and `[SECRET:name]` lookups consistent with the
    // masking of the diff: provisioning cannot add a secret mid-edit.
    let _secrets_guard = lock_secrets(&ctx.state_dir)?;
    let redactor = make_redactor(ctx)?;
    let scope = target.to_string_lossy().into_owned();
    let placeholders = redactor.placeholders(&scope, &old_lf);

    let store = SecretStore::new(&ctx.state_dir);
    let lookup = |name: &str| store.lookup(name);
    let specs: Vec<EditSpec<'_>> = args
        .edits
        .iter()
        .map(|edit| EditSpec { old: &edit.old, new: &edit.new, all: edit.all.unwrap_or(false) })
        .collect();
    let (new_lf, replaced) = ych_text::edit::apply(&old_lf, &specs, &placeholders, &lookup).map_err(edit_error)?;
    let wire_text = encoding::from_lf(&new_lf, eol);
    let new_bytes = encoding::encode_verified(&wire_text, enc).map_err(encoding_err)?;
    if new_bytes.len() as u64 > MAX_TEXT_FILE {
        return Err(too_large("file exceeds 16 MiB"));
    }
    let new_sha = hash_hex(&new_bytes);
    let size = new_bytes.len() as u64;
    let old_masked = redactor.scrub_text(&scope, &old_lf, Policy::Full);
    let new_masked = redactor.scrub_text(&scope, &new_lf, Policy::Full);
    let (diff, diff_truncated) = ych_text::edit::unified_diff(&old_masked, &new_masked, MAX_DIFF_BYTES);
    let result = to_value(&FsEditResult {
        path: path_s.to_owned(),
        sha256: new_sha.clone(),
        size,
        replaced,
        diff,
        diff_truncated,
        seq: None,
        untrusted: strings(EDIT_UNTRUSTED),
    })?;
    if new_bytes == existing_bytes {
        return finish_unchanged(ctx, key_guard, result);
    }
    let change = Change {
        op: "fs.edit",
        path: target.clone(),
        to: None,
        pre: FileState::File(existing_sha),
        post: FileState::File(new_sha),
        to_pre: None,
        to_post: None,
        save_pre: true,
        save_to_pre: false,
        recursive: false,
        note: args.note.clone(),
        undo_of: None,
    };
    run_change(ctx, &change, key_guard, result, move || {
        atomic_write(&target, &new_bytes, Some(&meta), None).map_err(|e| map_publish_io("fs.edit", &target, e, map_io))
    })
}
