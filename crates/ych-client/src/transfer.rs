//! `ych put` / `ych get` (P2-06, spec §16): server-held upload progress,
//! client part files for downloads, exit 75 on budget.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;
use ych_proto::fs::{DEFAULT_RANGE_BYTES, FsHashArgs, FsHashResult, FsReadBytesArgs};
use ych_proto::xfer::{PutBeginArgs, PutBeginResult, PutChunkResult, PutCommitArgs, PutCommitResult};
use ych_proto::{ErrorBody, ErrorCode};

use crate::{CallError, Client, RESERVE, cache_dir, decode, is_pin_failure};

/// Concurrent chunks in flight (spec §16.1, design §3.9).
const MAX_INFLIGHT: usize = 8;
/// Connections that share them.
const MAX_LANES: usize = 4;
const GET_CHUNK: u64 = DEFAULT_RANGE_BYTES;
const MAX_HASH_CACHE_ENTRIES: usize = 256;
const MAX_GET_RESTARTS: usize = 2;

#[derive(Debug, Clone, Default)]
pub struct PutOptions {
    pub session: Option<String>,
    pub mode: Option<u32>,
    pub parents: Option<bool>,
    pub if_match: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PutOutcome {
    Done {
        path: String,
        sha256: String,
        size: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        seq: Option<u64>,
        already_synced: bool,
        uploaded_chunks: u64,
        total_chunks: u64,
    },
    Paused {
        xfer: String,
        path: String,
        sha256: String,
        size: u64,
        received_chunks: u64,
        total_chunks: u64,
    },
}

#[derive(Debug, Clone, Default)]
pub struct GetOptions {
    pub session: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GetOutcome {
    Done {
        path: String,
        local: PathBuf,
        sha256: String,
        size: u64,
        already_synced: bool,
        downloaded_chunks: u64,
        total_chunks: u64,
    },
    Paused {
        path: String,
        local: PathBuf,
        sha256: String,
        size: u64,
        done_chunks: u64,
        total_chunks: u64,
    },
}

#[derive(Debug, Clone)]
pub struct ReadBytesResponse {
    pub data: Vec<u8>,
    pub size: u64,
    pub offset: u64,
    pub mtime: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GetPartState {
    path: String,
    size: u64,
    mtime: u64,
    sha256: String,
    chunk: u64,
    chunks: Vec<String>,
    done: Vec<[u64; 2]>,
}

/// Path of the download part file `LOCAL.ych-part` (spec §16.2).
pub fn part_path(local: &Path) -> PathBuf {
    let mut s = local.as_os_str().to_os_string();
    s.push(".ych-part");
    PathBuf::from(s)
}

/// Path of the download progress file `LOCAL.ych-part.json` (spec §16.2).
pub fn part_state_path(local: &Path) -> PathBuf {
    let mut s = local.as_os_str().to_os_string();
    s.push(".ych-part.json");
    PathBuf::from(s)
}

impl Client {
    /// Upload a single chunk (spec §5.8, §16.1).
    pub async fn put_chunk(&self, xfer: &str, index: u64, data: Vec<u8>) -> Result<PutChunkResult, CallError> {
        self.put_chunk_query(&format!("xfer={xfer}&index={index}"), data).await
    }

    /// Upload a raw `put.chunk` request with a custom query string (used by conformance tests).
    pub async fn put_chunk_query(&self, query: &str, data: Vec<u8>) -> Result<PutChunkResult, CallError> {
        let url = if query.is_empty() {
            format!("{}/v1/put.chunk", self.base)
        } else {
            format!("{}/v1/put.chunk?{query}", self.base)
        };
        send_put_chunk_once(&self.http, &url, data, self.deadline).await
    }

    /// Call `fs.read_bytes` and decode binary body + `Ych-*` headers (spec §5.8, §15.8).
    pub async fn read_bytes(&self, args: &FsReadBytesArgs) -> Result<ReadBytesResponse, CallError> {
        send_read_bytes_once(&self.http, &self.base, args, self.deadline).await
    }

    /// Resumable upload with up to 8 chunks in flight (spec §16.1, §16.3).
    pub async fn put(&self, local: &Path, remote: &str, opts: PutOptions) -> Result<PutOutcome> {
        let stop_at = compute_stop_at(self.deadline);
        let meta = std::fs::metadata(local).with_context(|| format!("stat {}", local.display()))?;
        if !meta.is_file() {
            bail!("{}: not a regular file", local.display());
        }
        let size = meta.len();
        let local_owned = local.to_path_buf();
        let sha256 = tokio::task::spawn_blocking(move || cached_file_sha256(&local_owned))
            .await
            .context("hash task failed")??;

        let args = PutBeginArgs {
            path: remote.to_owned(),
            session: opts.session.clone(),
            size,
            sha256: sha256.clone(),
            mode: opts.mode,
            parents: opts.parents,
        };
        let mut first = true;
        loop {
            let begin: PutBeginResult = self.call("put.begin", &args).await?;
            if begin.done {
                return Ok(PutOutcome::Done {
                    path: begin.path,
                    sha256,
                    size,
                    seq: None,
                    already_synced: first,
                    uploaded_chunks: 0,
                    total_chunks: begin.chunks,
                });
            }
            match self.send_file(local, &begin, &sha256, size, &opts, stop_at).await {
                // The host no longer has this transfer. It may have ended
                // without our knowledge, e.g. while this machine was suspended:
                // ask once more; `done` means that the file is there.
                Err(e) if first && Instant::now() < stop_at && transfer_unknown(&e) => first = false,
                outcome => return outcome,
            }
        }
    }

    /// Send the chunks the host does not have yet, then commit.
    async fn send_file(
        &self,
        local: &Path,
        begin: &PutBeginResult,
        sha256: &str,
        size: u64,
        opts: &PutOptions,
        stop_at: Instant,
    ) -> Result<PutOutcome> {
        let (mut received_chunks, mut uploaded_chunks, mut next) = (count_ranges(&begin.have), 0u64, 0usize);
        let missing = missing_indices(begin.chunks, &begin.have);
        let lanes = self.lanes(missing.len().min(MAX_LANES));
        let mut in_flight: JoinSet<Result<PutChunkResult, CallError>> = JoinSet::new();
        let mut pace = Pace::new(stop_at);
        let paused = |received: u64| PutOutcome::Paused {
            xfer: begin.xfer.clone(),
            path: begin.path.clone(),
            sha256: sha256.to_owned(),
            size,
            received_chunks: received,
            total_chunks: begin.chunks,
        };

        loop {
            while in_flight.len() < pace.room() && next < missing.len() && Instant::now() < stop_at {
                let index = missing[next];
                next += 1;
                let (offset, len) = (index * begin.chunk, expected_chunk_len(size, begin.chunk, index) as usize);
                let (http, spare, url, path) = (
                    lanes[next % lanes.len()].clone(),
                    self.http.clone(),
                    format!("{}/v1/put.chunk?xfer={}&index={index}", self.base, begin.xfer),
                    local.to_path_buf(),
                );
                pace.started(in_flight.spawn(async move {
                    send_put_chunk_retry(&http, &spare, &url, &path, offset, len, stop_at).await
                }));
            }
            if in_flight.is_empty() {
                if next < missing.len() {
                    return Ok(paused(received_chunks));
                }
                break;
            }
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(stop_at) => {
                    in_flight.abort_all();
                    return Ok(paused(received_chunks));
                }
                Some(joined) = in_flight.join_next() => {
                    if joined.as_ref().is_err_and(tokio::task::JoinError::is_cancelled) {
                        continue;
                    }
                    match joined.map_err(|e| anyhow!("chunk task panicked: {e}"))? {
                        Ok(r) => {
                            pace.done += 1;
                            uploaded_chunks += 1;
                            received_chunks = r.received.max(received_chunks + 1);
                        }
                        Err(e) if Instant::now() >= stop_at && is_transient(&e) => {
                            in_flight.abort_all();
                            return Ok(paused(received_chunks));
                        }
                        Err(e) => {
                            in_flight.abort_all();
                            return Err(e.into());
                        }
                    }
                }
                _ = tokio::time::sleep_until(pace.check_at()), if pace.is_stuck() => next = pace.narrow(),
            }
        }

        let args = PutCommitArgs { xfer: begin.xfer.clone(), if_match: opts.if_match.clone(), note: opts.note.clone() };
        let mut attempt = 0;
        let commit: PutCommitResult = loop {
            match self.call("put.commit", &args).await {
                Ok(r) => break r,
                Err(e) if Instant::now() >= stop_at && is_transient(&e) => return Ok(paused(received_chunks)),
                // `call` itself repeats after transport errors.
                Err(e @ CallError::Api { .. }) if attempt < 2 && is_transient(&e) => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(e) => return Err(e.into()),
            }
        };

        Ok(PutOutcome::Done {
            path: commit.path,
            sha256: commit.sha256,
            size: commit.size,
            seq: commit.seq,
            already_synced: false,
            uploaded_chunks,
            total_chunks: begin.chunks,
        })
    }

    /// Resumable download via `fs.hash {chunk}` and `fs.read_bytes` (spec §16.2, §16.3).
    pub async fn get(&self, remote: &str, local: &Path, opts: GetOptions) -> Result<GetOutcome> {
        let stop_at = compute_stop_at(self.deadline);
        let (p_file, p_meta) = (part_path(local), part_state_path(local));

        for attempt in 0..=MAX_GET_RESTARTS {
            let hash: FsHashResult = self
                .call(
                    "fs.hash",
                    &FsHashArgs {
                        path: remote.to_owned(),
                        session: opts.session.clone(),
                        chunk: Some(GET_CHUNK),
                        offset: None,
                        len: None,
                    },
                )
                .await?;
            let chunk_size = hash.chunk.unwrap_or(GET_CHUNK);
            let chunk_hashes = hash.chunks.as_deref().ok_or_else(|| anyhow!("fs.hash omitted chunk hashes"))?.to_vec();
            let total_chunks = chunk_hashes.len() as u64;

            if local_matches(local, hash.size, &hash.sha256).await {
                let _ = std::fs::remove_file(&p_file);
                let _ = std::fs::remove_file(&p_meta);
                return Ok(GetOutcome::Done {
                    path: hash.path,
                    local: local.to_path_buf(),
                    sha256: hash.sha256,
                    size: hash.size,
                    already_synced: true,
                    downloaded_chunks: 0,
                    total_chunks,
                });
            }

            let mut state = load_or_reset_part(&p_file, &p_meta, &hash, chunk_size, &chunk_hashes)?;
            let missing = missing_indices(total_chunks, &state.done);
            let lanes = self.lanes(missing.len().min(MAX_LANES));
            let (mut next, mut downloaded_chunks, mut restart) = (0usize, 0u64, false);
            let mut in_flight: JoinSet<Result<(u64, Vec<u8>), GetChunkError>> = JoinSet::new();
            let mut pace = Pace::new(stop_at);
            let paused = |done: u64| GetOutcome::Paused {
                path: hash.path.clone(),
                local: local.to_path_buf(),
                sha256: hash.sha256.clone(),
                size: hash.size,
                done_chunks: done,
                total_chunks,
            };

            loop {
                while in_flight.len() < pace.room() && next < missing.len() && Instant::now() < stop_at {
                    let index = missing[next];
                    next += 1;
                    let (offset, len) = (index * chunk_size, expected_chunk_len(hash.size, chunk_size, index));
                    let expected_hash = chunk_hashes[index as usize].clone();
                    let args = FsReadBytesArgs {
                        path: remote.to_owned(),
                        session: opts.session.clone(),
                        offset: Some(offset),
                        len: Some(len),
                    };
                    let (http, spare) = (lanes[next % lanes.len()].clone(), self.http.clone());
                    let (base, exp_size, exp_mtime) = (self.base.clone(), hash.size, hash.mtime);
                    pace.started(in_flight.spawn(async move {
                        let resp = send_read_bytes_retry(&http, &spare, &base, &args, stop_at)
                            .await
                            .map_err(GetChunkError::Call)?;
                        if resp.size != exp_size || resp.mtime != exp_mtime {
                            return Err(GetChunkError::RemoteChanged);
                        }
                        if resp.data.len() as u64 != len || sha256_hex(&resp.data) != expected_hash {
                            return Err(GetChunkError::HashMismatch);
                        }
                        Ok((index, resp.data))
                    }));
                }
                if in_flight.is_empty() {
                    if next < missing.len() {
                        save_part_state(&p_meta, &state)?;
                        return Ok(paused(count_ranges(&state.done)));
                    }
                    break;
                }
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(stop_at) => {
                        in_flight.abort_all();
                        save_part_state(&p_meta, &state)?;
                        return Ok(paused(count_ranges(&state.done)));
                    }
                    Some(joined) = in_flight.join_next() => {
                        if joined.as_ref().is_err_and(tokio::task::JoinError::is_cancelled) {
                            continue;
                        }
                        match joined.map_err(|e| anyhow!("download task panicked: {e}"))? {
                            Ok((index, bytes)) => {
                                pace.done += 1;
                                let (part_clone, offset) = (p_file.clone(), index * chunk_size);
                                tokio::task::spawn_blocking(move || write_chunk_at(&part_clone, offset, &bytes))
                                    .await
                                    .context("write part chunk failed")??;
                                insert_range(&mut state.done, index);
                                downloaded_chunks += 1;
                                save_part_state(&p_meta, &state)?;
                            }
                            Err(GetChunkError::RemoteChanged | GetChunkError::HashMismatch) => {
                                in_flight.abort_all();
                                restart = true;
                                break;
                            }
                            Err(GetChunkError::Call(e)) if Instant::now() >= stop_at && is_transient(&e) => {
                                in_flight.abort_all();
                                save_part_state(&p_meta, &state)?;
                                return Ok(paused(count_ranges(&state.done)));
                            }
                            Err(GetChunkError::Call(e)) => {
                                in_flight.abort_all();
                                return Err(e.into());
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(pace.check_at()), if pace.is_stuck() => next = pace.narrow(),
                }
            }

            if restart {
                let _ = std::fs::remove_file(&p_file);
                let _ = std::fs::remove_file(&p_meta);
                if attempt < MAX_GET_RESTARTS && Instant::now() < stop_at {
                    continue;
                }
                bail!("remote file changed or chunk hash mismatch while downloading {}", hash.path);
            }

            let (pf, lc, exp_size, exp_sha) = (p_file.clone(), local.to_path_buf(), hash.size, hash.sha256.clone());
            tokio::task::spawn_blocking(move || finalize_download(&pf, &lc, exp_size, &exp_sha))
                .await
                .context("finalize download task failed")??;
            let _ = std::fs::remove_file(&p_meta);

            return Ok(GetOutcome::Done {
                path: hash.path,
                local: local.to_path_buf(),
                sha256: hash.sha256,
                size: hash.size,
                already_synced: false,
                downloaded_chunks,
                total_chunks,
            });
        }
        unreachable!("loop returns or bails on last attempt")
    }
}

enum GetChunkError {
    Call(CallError),
    RemoteChanged,
    HashMismatch,
}

fn finalize_download(part: &Path, local: &Path, expect_size: u64, expect_sha: &str) -> Result<()> {
    let mut f = OpenOptions::new().read(true).write(true).open(part)?;
    f.sync_all()?;
    let (actual_len, actual_sha) = hash_reader(&mut f)?;
    drop(f);
    if actual_len != expect_size || actual_sha != expect_sha {
        let _ = std::fs::remove_file(part);
        bail!(
            "downloaded file verification failed: expected {expect_sha} ({expect_size}B), got {actual_sha} ({actual_len}B)"
        );
    }
    std::fs::rename(part, local)?;
    #[cfg(unix)]
    if let Some(parent) = local.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = File::open(parent).and_then(|d| d.sync_all());
    }
    Ok(())
}

async fn local_matches(local: &Path, size: u64, sha256: &str) -> bool {
    if !std::fs::metadata(local).is_ok_and(|m| m.is_file() && m.len() == size) {
        return false;
    }
    let path = local.to_path_buf();
    let expected = sha256.to_owned();
    tokio::task::spawn_blocking(move || {
        File::open(&path).ok().and_then(|mut f| hash_reader(&mut f).ok()).is_some_and(|(_, h)| h == expected)
    })
    .await
    .unwrap_or(false)
}

// ---------------------------------------------------------------- HTTP helpers

/// How many chunks to have in flight. A chunk that is not complete when the
/// budget ends is lost, so on a slow way too many at once get nothing done,
/// however often the command is repeated.
struct Pace {
    started_at: Instant,
    stop_at: Instant,
    done: u64,
    narrowed: bool,
    /// Tasks started before the first chunk was done, in order.
    running: Vec<AbortHandle>,
}

impl Pace {
    fn new(stop_at: Instant) -> Self {
        Pace { started_at: Instant::now(), stop_at, done: 0, narrowed: false, running: Vec::new() }
    }

    fn started(&mut self, task: AbortHandle) {
        if self.done == 0 {
            self.running.push(task);
        }
    }

    fn room(&self) -> usize {
        let left = self.stop_at.saturating_duration_since(Instant::now());
        room(self.done, self.narrowed, self.started_at.elapsed(), left)
    }

    /// Two thirds into the budget.
    fn check_at(&self) -> Instant {
        self.started_at + self.stop_at.saturating_duration_since(self.started_at) * 2 / 3
    }

    /// Several chunks are on their way and none has arrived.
    fn is_stuck(&self) -> bool {
        self.done == 0 && !self.narrowed && self.running.len() > 1
    }

    /// Give up all chunks but the first, which gets the whole bandwidth.
    /// Returns the position in the list of chunks to go on from.
    fn narrow(&mut self) -> usize {
        self.narrowed = true;
        for task in self.running.drain(1..) {
            task.abort();
        }
        1
    }
}

/// As many chunks as will arrive in the time `left` at the speed so far.
fn room(done: u64, narrowed: bool, elapsed: Duration, left: Duration) -> usize {
    if done == 0 {
        return if narrowed { 1 } else { MAX_LANES };
    }
    let fit = done as f64 * left.as_secs_f64() / elapsed.as_secs_f64().max(0.001);
    (fit as usize).min(MAX_LANES + done as usize).min(MAX_INFLIGHT)
}

fn compute_stop_at(deadline: Instant) -> Instant {
    let now = Instant::now();
    let reserve = (deadline.saturating_duration_since(now) / 10).min(RESERVE);
    deadline.checked_sub(reserve).unwrap_or(now)
}

fn is_transient(err: &CallError) -> bool {
    match err {
        CallError::Api { body, .. } => matches!(body.error.code, ErrorCode::Busy | ErrorCode::Unavailable),
        CallError::Transport(e) => {
            e.downcast_ref::<reqwest::Error>().is_none_or(|re| !is_pin_failure(re) && !re.is_builder())
        }
    }
}

fn transfer_unknown(err: &anyhow::Error) -> bool {
    matches!(err.downcast_ref::<CallError>(), Some(CallError::Api { body, .. }) if body.error.code == ErrorCode::NotFound)
}

async fn send_put_chunk_once(
    http: &reqwest::Client,
    url: &str,
    data: Vec<u8>,
    stop_at: Instant,
) -> Result<PutChunkResult, CallError> {
    let timeout = stop_at.saturating_duration_since(Instant::now()).max(Duration::from_millis(500));
    let resp = http
        .post(url)
        .header("content-type", "application/octet-stream")
        .timeout(timeout)
        .body(data)
        .send()
        .await
        .map_err(|e| CallError::Transport(anyhow::Error::new(e).context(url.to_owned())))?;
    decode(resp).await
}

/// Further attempts use the connection of `spare`, which is known to work.
async fn send_put_chunk_retry(
    http: &reqwest::Client,
    spare: &reqwest::Client,
    url: &str,
    path: &Path,
    offset: u64,
    len: usize,
    stop_at: Instant,
) -> Result<PutChunkResult, CallError> {
    let mut delay = Duration::from_millis(200);
    for attempt in 0..3usize {
        let p = path.to_path_buf();
        let bytes = tokio::task::spawn_blocking(move || read_chunk_at(&p, offset, len))
            .await
            .map_err(|e| CallError::Transport(e.into()))?
            .map_err(|e| CallError::Transport(e.into()))?;
        match send_put_chunk_once(if attempt == 0 { http } else { spare }, url, bytes, stop_at).await {
            Ok(r) => return Ok(r),
            Err(e) if attempt < 2 && is_transient(&e) && Instant::now() + delay < stop_at => {
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

async fn send_read_bytes_once(
    http: &reqwest::Client,
    base: &str,
    args: &FsReadBytesArgs,
    stop_at: Instant,
) -> Result<ReadBytesResponse, CallError> {
    let url = format!("{base}/v1/fs.read_bytes");
    let timeout = stop_at.saturating_duration_since(Instant::now()).max(Duration::from_millis(500));
    let body = serde_json::to_vec(args).map_err(|e| CallError::Transport(e.into()))?;
    let resp = http
        .post(&url)
        .header("content-type", "application/json")
        .timeout(timeout)
        .body(body)
        .send()
        .await
        .map_err(|e| CallError::Transport(anyhow::Error::new(e).context(url)))?;
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        let size = header_u64(resp.headers(), "ych-size")?;
        let offset = header_u64(resp.headers(), "ych-offset")?;
        let mtime = header_u64(resp.headers(), "ych-mtime")?;
        let bytes = resp.bytes().await.map_err(|e| CallError::Transport(e.into()))?;
        Ok(ReadBytesResponse { data: bytes.to_vec(), size, offset, mtime })
    } else {
        let bytes = resp.bytes().await.map_err(|e| CallError::Transport(e.into()))?;
        match serde_json::from_slice::<ErrorBody>(&bytes) {
            Ok(body) => Err(CallError::Api { status, body }),
            Err(_) => Err(CallError::Transport(anyhow!("HTTP {status}: {}", String::from_utf8_lossy(&bytes)))),
        }
    }
}

async fn send_read_bytes_retry(
    http: &reqwest::Client,
    spare: &reqwest::Client,
    base: &str,
    args: &FsReadBytesArgs,
    stop_at: Instant,
) -> Result<ReadBytesResponse, CallError> {
    let mut delay = Duration::from_millis(200);
    for attempt in 0..3usize {
        match send_read_bytes_once(if attempt == 0 { http } else { spare }, base, args, stop_at).await {
            Ok(r) => return Ok(r),
            Err(e) if attempt < 2 && is_transient(&e) && Instant::now() + delay < stop_at => {
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

fn header_u64(headers: &reqwest::header::HeaderMap, name: &str) -> Result<u64, CallError> {
    let raw = headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CallError::Transport(anyhow!("missing {name} response header")))?;
    raw.parse::<u64>().map_err(|e| CallError::Transport(anyhow!("bad {name} header {raw:?}: {e}")))
}

// ---------------------------------------------------------------- SHA-256 & cache

fn sha256_provider() -> Option<&'static dyn rustls::crypto::hash::Hash> {
    static HASH: OnceLock<Option<&'static dyn rustls::crypto::hash::Hash>> = OnceLock::new();
    *HASH.get_or_init(|| {
        ych_auth::provider()
            .cipher_suites
            .iter()
            .filter_map(|cs| cs.tls13())
            .map(|cs| cs.common.hash_provider)
            .find(|h| h.algorithm() == rustls::crypto::hash::HashAlgorithm::SHA256)
    })
}

fn sha256_hex(data: &[u8]) -> String {
    sha256_provider().map(|h| hex_lower(h.hash(data).as_ref())).unwrap_or_default()
}

fn hash_reader(reader: &mut File) -> Result<(u64, String)> {
    let provider = sha256_provider().ok_or_else(|| anyhow!("SHA-256 provider unavailable"))?;
    let (mut ctx, mut buf, mut total) = (provider.start(), vec![0u8; 1024 * 1024], 0u64);
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex_lower(ctx.finish().as_ref())))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedHash {
    size: u64,
    mtime_ns: u128,
    sha256: String,
}

fn mtime_ns(meta: &std::fs::Metadata) -> u128 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_nanos()).unwrap_or(0)
}

fn cached_file_sha256(local: &Path) -> Result<String> {
    cached_file_sha256_in(&cache_dir(), local)
}

fn cached_file_sha256_in(cache_dir: &Path, local: &Path) -> Result<String> {
    let key = local.canonicalize().unwrap_or_else(|_| local.to_path_buf()).to_string_lossy().into_owned();
    let before = std::fs::metadata(local).with_context(|| format!("stat {}", local.display()))?;
    let (size, mtime) = (before.len(), mtime_ns(&before));
    let cache_path = cache_dir.join("sha256.json");
    let mut map: BTreeMap<String, CachedHash> =
        std::fs::read(&cache_path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    if let Some(hit) = map.get(&key)
        && hit.size == size
        && hit.mtime_ns == mtime
    {
        return Ok(hit.sha256.clone());
    }
    let (_, digest) = hash_reader(&mut File::open(local)?)?;
    if let Ok(after) = std::fs::metadata(local)
        && after.len() == size
        && mtime_ns(&after) == mtime
    {
        if map.len() >= MAX_HASH_CACHE_ENTRIES {
            map.clear();
        }
        map.insert(key, CachedHash { size, mtime_ns: mtime, sha256: digest.clone() });
        if std::fs::create_dir_all(cache_dir).is_ok()
            && let Ok(bytes) = serde_json::to_vec(&map)
        {
            let tmp = cache_path.with_extension("tmp");
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &cache_path);
            }
        }
    }
    Ok(digest)
}

// ---------------------------------------------------------------- file & range helpers

fn load_or_reset_part(
    part_file: &Path,
    meta_file: &Path,
    hash: &FsHashResult,
    chunk_size: u64,
    chunk_hashes: &[String],
) -> Result<GetPartState> {
    if part_file.is_file()
        && let Ok(bytes) = std::fs::read(meta_file)
        && let Ok(existing) = serde_json::from_slice::<GetPartState>(&bytes)
        && existing.path == hash.path
        && existing.size == hash.size
        && existing.mtime == hash.mtime
        && existing.sha256 == hash.sha256
        && existing.chunk == chunk_size
        && existing.chunks == chunk_hashes
    {
        return Ok(existing);
    }
    let _ = OpenOptions::new().create(true).write(true).truncate(true).open(part_file)?;
    let state = GetPartState {
        path: hash.path.clone(),
        size: hash.size,
        mtime: hash.mtime,
        sha256: hash.sha256.clone(),
        chunk: chunk_size,
        chunks: chunk_hashes.to_vec(),
        done: Vec::new(),
    };
    save_part_state(meta_file, &state)?;
    Ok(state)
}

fn save_part_state(path: &Path, state: &GetPartState) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(&serde_json::to_vec(state)?)?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn expected_chunk_len(size: u64, chunk: u64, index: u64) -> u64 {
    size.saturating_sub(index.saturating_mul(chunk)).min(chunk)
}

fn read_chunk_at(path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut buf = vec![0u8; len];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(&mut buf, offset)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut read = 0usize;
        while read < len {
            let n = file.seek_read(&mut buf[read..], offset + read as u64)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "local file shrank during upload"));
            }
            read += n;
        }
    }
    Ok(buf)
}

fn write_chunk_at(path: &Path, offset: u64, data: &[u8]) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(data, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut written = 0usize;
        while written < data.len() {
            let n = file.seek_write(&data[written..], offset + written as u64)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "failed to write part chunk"));
            }
            written += n;
        }
        Ok(())
    }
}

fn insert_range(ranges: &mut Vec<[u64; 2]>, idx: u64) {
    let pos = ranges.partition_point(|r| r[1] < idx);
    if pos < ranges.len() && ranges[pos][0] <= idx && idx < ranges[pos][1] {
        return;
    }
    let merge_prev = pos < ranges.len() && ranges[pos][1] == idx;
    let next = usize::from(merge_prev) + pos;
    let merge_next = next < ranges.len() && ranges[next][0] == idx + 1;
    match (merge_prev, merge_next) {
        (true, true) => {
            ranges[pos][1] = ranges[next][1];
            ranges.remove(next);
        }
        (true, false) => ranges[pos][1] = idx + 1,
        (false, true) => ranges[next][0] = idx,
        (false, false) => ranges.insert(pos, [idx, idx + 1]),
    }
}

fn count_ranges(ranges: &[[u64; 2]]) -> u64 {
    ranges.iter().map(|r| r[1].saturating_sub(r[0])).sum()
}

fn missing_indices(total: u64, have: &[[u64; 2]]) -> Vec<u64> {
    let (mut out, mut cur) = (Vec::new(), 0u64);
    for &[start, end] in have {
        while cur < start.min(total) {
            out.push(cur);
            cur += 1;
        }
        cur = cur.max(end);
    }
    while cur < total {
        out.push(cur);
        cur += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use super::*;
    use crate::{ClientConfig, HostEntry};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("ych-xfer-test-{tag}-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn part_paths_and_ranges() {
        assert_eq!(part_path(Path::new("a/b.tar.gz")), PathBuf::from("a/b.tar.gz.ych-part"));
        assert_eq!(part_state_path(Path::new("a/b.tar.gz")), PathBuf::from("a/b.tar.gz.ych-part.json"));
        let mut r = Vec::new();
        insert_range(&mut r, 1);
        insert_range(&mut r, 3);
        assert_eq!(missing_indices(5, &r), vec![0, 2, 4]);
        insert_range(&mut r, 2);
        assert_eq!(r, vec![[1, 4]]);
        assert_eq!(count_ranges(&r), 3);
    }

    #[test]
    fn local_sha256_cache_hits_and_invalidates() -> Result<()> {
        let dir = temp_dir("hashcache");
        let (cache, file) = (dir.join("cache"), dir.join("sample.bin"));
        std::fs::write(&file, b"hello world")?;
        let h1 = cached_file_sha256_in(&cache, &file)?;
        assert_eq!(h1, "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
        assert_eq!(cached_file_sha256_in(&cache, &file)?, h1);
        std::fs::write(&file, b"hello world!")?;
        assert_ne!(cached_file_sha256_in(&cache, &file)?, h1);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// End-to-end TLS test of `Client::get` against a mock `fs.hash` + `fs.read_bytes`
    /// server: verifies chunk hashes, budget pause leaving only `.ych-part`,
    /// resume completion, and restart when remote mtime changes (spec §16.2).
    #[tokio::test]
    async fn get_end_to_end_resume_and_restart_on_change() -> Result<()> {
        let dir = temp_dir("get-e2e");
        let host_id = ych_auth::Identity::generate()?;
        let client_id = ych_auth::Identity::generate()?;
        let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
        std::fs::write(&cert, &client_id.cert_pem)?;
        std::fs::write(&key, &client_id.key_pem)?;
        let mut srv_cfg = ych_auth::server_config(&host_id)?;
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let srv_cfg = Arc::new(srv_cfg);

        let data = Arc::new((0..(2 * 1024 * 1024 + 321)).map(|i| ((i * 17) & 0xff) as u8).collect::<Vec<_>>());
        let mtime = Arc::new(AtomicU64::new(1000));
        let slow = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;

        let (d_s, m_s, sl_s, st_s) = (Arc::clone(&data), Arc::clone(&mtime), Arc::clone(&slow), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !st_s.load(Ordering::Relaxed) {
                let Ok((tcp, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let (cfg, d, m, sl) = (Arc::clone(&srv_cfg), Arc::clone(&d_s), Arc::clone(&m_s), Arc::clone(&sl_s));
                std::thread::spawn(move || serve_mock_get(tcp, cfg, &d, &m, &sl));
            }
        });

        let mut hosts = BTreeMap::new();
        hosts.insert(
            "t".into(),
            HostEntry {
                url: format!("https://127.0.0.1:{port}"),
                fp: host_id.fingerprint()?,
                host_id: None,
                proxy: None,
                token_file: None,
                ..HostEntry::default()
            },
        );
        let cfg = ClientConfig { budget_s: None, preconnect: None, cert, key, hosts };
        let local = dir.join("downloaded.bin");

        // 1. Short budget pauses with .ych-part only.
        let c1 = Client::new(&cfg, "t", Instant::now() + Duration::from_millis(900))?;
        let out1 = c1.get("/remote/blob", &local, GetOptions::default()).await?;
        assert!(matches!(out1, GetOutcome::Paused { done_chunks: 1..=2, total_chunks: 3, .. }), "{out1:?}");
        assert!(!local.exists() && part_path(&local).exists() && part_state_path(&local).exists());

        // 2. Resume completes and renames to LOCAL.
        slow.store(false, Ordering::Relaxed);
        let c2 = Client::new(&cfg, "t", Instant::now() + Duration::from_secs(15))?;
        let out2 = c2.get("/remote/blob", &local, GetOptions::default()).await?;
        assert!(matches!(out2, GetOutcome::Done { already_synced: false, total_chunks: 3, .. }), "{out2:?}");
        assert_eq!(std::fs::read(&local)?, *data);
        assert!(!part_path(&local).exists() && !part_state_path(&local).exists());

        // 3. Running again when LOCAL already matches skips download.
        let out3 = c2.get("/remote/blob", &local, GetOptions::default()).await?;
        assert!(matches!(out3, GetOutcome::Done { already_synced: true, downloaded_chunks: 0, .. }), "{out3:?}");

        // 4. Stale part file with old mtime restarts cleanly.
        std::fs::remove_file(&local)?;
        mtime.store(2000, Ordering::Relaxed);
        let out4 = c2.get("/remote/blob", &local, GetOptions::default()).await?;
        assert!(matches!(out4, GetOutcome::Done { downloaded_chunks: 3, .. }), "{out4:?}");
        assert_eq!(std::fs::read(&local)?, *data);

        stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn chunks_in_flight_follow_the_speed() {
        let s = Duration::from_secs;
        assert_eq!(room(0, false, s(0), s(85)), MAX_LANES);
        assert_eq!(room(0, true, s(60), s(25)), 1);
        // Fast: more with every chunk, up to the limit.
        assert_eq!(room(1, false, s(1), s(84)), MAX_LANES + 1);
        assert_eq!(room(50, false, s(5), s(80)), MAX_INFLIGHT);
        // 4 chunks in 50 s: 2 more fit into 35 s, none into 10 s.
        assert_eq!(room(4, false, s(50), s(35)), 2);
        assert_eq!(room(4, false, s(75), s(10)), 0);
    }

    #[tokio::test]
    async fn a_stuck_transfer_keeps_only_the_first_chunk() {
        let mut tasks: JoinSet<usize> = JoinSet::new();
        let mut pace = Pace::new(Instant::now() + Duration::from_secs(60));
        let (go, _) = tokio::sync::broadcast::channel::<()>(1);
        for i in 0..MAX_LANES {
            let mut wait = go.subscribe();
            pace.started(tasks.spawn(async move {
                let _ = wait.recv().await;
                i
            }));
        }
        assert!(pace.is_stuck());
        assert_eq!(pace.narrow(), 1);
        assert!(!pace.is_stuck());
        assert_eq!(pace.room(), 1);
        for _ in 1..MAX_LANES {
            assert!(tasks.join_next().await.is_some_and(|t| t.is_err_and(|e| e.is_cancelled())));
        }
        let _ = go.send(());
        assert!(matches!(tasks.join_next().await, Some(Ok(0))));
        assert!(tasks.is_empty());
    }

    /// The host took the file and forgot the transfer, but this client did not
    /// see it (a sandbox was suspended): `put` asks again and reports success.
    #[tokio::test]
    async fn put_asks_again_when_the_transfer_is_gone() -> Result<()> {
        let dir = temp_dir("put-gone");
        let local = dir.join("a.bin");
        std::fs::write(&local, b"hello")?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let server = std::thread::spawn(move || -> io::Result<Vec<String>> {
            let begin = |done: bool| {
                serde_json::json!({
                    "xfer": "x1", "path": "/r", "chunk": 1_048_576, "chunks": 1, "have": [], "done": done,
                    "untrusted": []
                })
            };
            let gone = serde_json::json!(ErrorBody::new(ErrorCode::NotFound, "unknown transfer"));
            let mut seen = Vec::new();
            for (status, answer) in [("200 OK", begin(false)), ("404 Not Found", gone), ("200 OK", begin(true))] {
                let (mut tcp, _) = listener.accept()?;
                tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
                let (mut request, mut buf) = (Vec::new(), [0u8; 4096]);
                loop {
                    let n = tcp.read(&mut buf)?;
                    request.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        if n == 0 {
                            break;
                        }
                        continue;
                    };
                    let length = head.lines().find_map(|l| l.strip_prefix("content-length:"));
                    let length = length.and_then(|v| v.trim().parse().ok()).unwrap_or(0usize);
                    if n == 0 || body.len() >= length {
                        seen.push(head.split([' ', '?']).nth(1).unwrap_or_default().to_owned());
                        break;
                    }
                }
                let answer = answer.to_string();
                write!(
                    tcp,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                    answer.len()
                )?;
            }
            Ok(seen)
        });

        let entry = HostEntry { url: format!("http://127.0.0.1:{port}"), ..HostEntry::default() };
        let hosts = BTreeMap::from([("t".to_owned(), entry)]);
        let cfg = ClientConfig { budget_s: None, preconnect: None, cert: PathBuf::new(), key: PathBuf::new(), hosts };
        let client = Client::with_bearer_token(&cfg, "t", Instant::now() + Duration::from_secs(20), None)?;
        assert_eq!(client.lanes(1).len(), 1);
        assert_eq!(client.lanes(MAX_LANES).len(), MAX_LANES);

        let out = client.put(&local, "/r", PutOptions::default()).await?;
        assert!(matches!(out, PutOutcome::Done { already_synced: false, .. }), "{out:?}");
        let seen = server.join().map_err(|_| anyhow!("mock host panicked"))??;
        assert_eq!(seen, ["/v1/put.begin", "/v1/put.chunk", "/v1/put.begin"]);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Header names and request target of one captured request. Values are
    /// never kept, so a failing assertion cannot print a token.
    struct Head {
        /// The head ended with a blank line within the budget and size limit.
        complete: bool,
        target: String,
        names: Vec<String>,
        expected_host_ok: bool,
        authorization_count: usize,
        authorization_matches: Option<bool>,
    }

    impl Head {
        /// A head that could not be read in full: only this summary is kept.
        fn incomplete() -> Self {
            Head {
                complete: false,
                target: "<incomplete>".into(),
                names: Vec::new(),
                expected_host_ok: false,
                authorization_count: 0,
                authorization_matches: None,
            }
        }
    }

    trait ReadWrite: Read + Write {}
    impl<T: Read + Write> ReadWrite for T {}

    const MAX_HEAD: usize = 64 * 1024;
    const CAPTURE_BUDGET: Duration = Duration::from_secs(10);

    /// A TCP stream whose every read and write shares one absolute deadline.
    /// It sits below TLS so rustls's internal handshake and record I/O cannot
    /// each wait a fresh relative timeout (spec §11).
    struct DeadlinedStream {
        tcp: std::net::TcpStream,
        deadline: std::time::Instant,
    }

    impl DeadlinedStream {
        fn remaining(&self) -> io::Result<Duration> {
            let left = self.deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() { Err(io::Error::new(io::ErrorKind::TimedOut, "capture budget spent")) } else { Ok(left) }
        }
    }

    impl Read for DeadlinedStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let left = self.remaining()?;
            self.tcp.set_read_timeout(Some(left))?;
            self.tcp.read(buf)
        }
    }

    impl Write for DeadlinedStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let left = self.remaining()?;
            self.tcp.set_write_timeout(Some(left))?;
            self.tcp.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            let left = self.remaining()?;
            self.tcp.set_write_timeout(Some(left))?;
            self.tcp.flush()
        }
    }

    /// Accept `n` requests on `listener` (plain HTTP, or TLS with `tls`),
    /// answer each with 404 and summarise its head. One `budget` bounds
    /// accepting, every underlying read/write and the response write; each
    /// TLS or plain I/O call gets only the time left. A socket that cannot be
    /// set up, a head over 64 KiB, a head cut short by EOF, error or the
    /// budget, or a response that cannot be fully written yields
    /// [`Head::incomplete`] and ends the capture.
    fn capture_heads(
        listener: std::net::TcpListener,
        n: usize,
        id: &str,
        auth: Option<String>,
        tls: Option<Arc<rustls::ServerConfig>>,
        budget: Duration,
    ) -> Vec<Head> {
        let deadline = std::time::Instant::now() + budget;
        // A zero timeout is an error for set_*_timeout; None means "budget spent".
        let left = || Some(deadline.saturating_duration_since(std::time::Instant::now())).filter(|d| !d.is_zero());
        let mut heads = Vec::new();
        if listener.set_nonblocking(true).is_err() {
            return heads;
        }
        while heads.len() < n && left().is_some() {
            let tcp = match listener.accept() {
                Ok((tcp, _)) => tcp,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(_) => break,
            };
            if tcp.set_nonblocking(false).is_err() {
                heads.push(Head::incomplete());
                break;
            }
            let transport = DeadlinedStream { tcp, deadline };
            let mut stream: Box<dyn ReadWrite> = match &tls {
                Some(cfg) => match rustls::ServerConnection::new(Arc::clone(cfg)) {
                    Ok(conn) => Box::new(rustls::StreamOwned::new(conn, transport)),
                    Err(_) => {
                        heads.push(Head::incomplete());
                        break;
                    }
                },
                None => Box::new(transport),
            };
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut complete = false;
            while raw.len() <= MAX_HEAD {
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    complete = true;
                    break;
                }
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            if !complete {
                heads.push(Head::incomplete());
                break;
            }
            let text = String::from_utf8_lossy(&raw).into_owned();
            let mut lines = text.split("\r\n");
            let target = lines.next().unwrap_or("").split(' ').nth(1).unwrap_or("").to_owned();
            let fields: Vec<(String, String)> = lines
                .take_while(|l| !l.is_empty())
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                .collect();
            let expected: Vec<_> = fields.iter().filter(|(k, _)| k == "ych-expected-host").collect();
            let authz: Vec<_> = fields.iter().filter(|(k, _)| k == "authorization").collect();
            let head = Head {
                complete: true,
                target,
                names: fields.iter().map(|(k, _)| k.clone()).collect(),
                expected_host_ok: expected.len() == 1 && expected[0].1 == id,
                authorization_count: authz.len(),
                authorization_matches: match (&auth, authz.as_slice()) {
                    (_, []) => None,
                    (Some(token), [one]) => Some(one.1 == format!("Bearer {token}")),
                    _ => Some(false),
                },
            };
            let body = br#"{"error":{"code":"not_found","msg":"mock","retry":false}}"#;
            let response = format!(
                "HTTP/1.1 404 Not Found\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            if stream
                .write_all(response.as_bytes())
                .and_then(|()| stream.write_all(body))
                .and_then(|()| stream.flush())
                .is_err()
            {
                heads.push(Head::incomplete());
                break;
            }
            heads.push(head);
        }
        heads
    }

    /// Review of #29 item 7 (and round 2 high 1): the raw put.chunk and
    /// fs.read_bytes requests carry exactly one Ych-Expected-Host like every
    /// other call (spec §5.9). A bearer client sends `Authorization: Bearer`
    /// only with a token and none without one. The token is passed in, not
    /// read from the environment, and assertions print header names only.
    #[tokio::test]
    async fn raw_transfer_requests_carry_expected_host() -> Result<()> {
        let id = "0123456789abcdef0123456789abcdef";
        for token in [None, Some("ych_synthetic_test_token".to_owned())] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let port = listener.local_addr()?.port();
            let (want, sid) = (token.clone(), id.to_owned());
            let server = std::thread::spawn(move || capture_heads(listener, 2, &sid, want, None, CAPTURE_BUDGET));
            let mut hosts = BTreeMap::new();
            hosts.insert(
                "b".to_owned(),
                HostEntry {
                    url: format!("http://127.0.0.1:{port}"),
                    fp: String::new(),
                    host_id: Some(id.into()),
                    proxy: None,
                    token_file: None,
                    ..HostEntry::default()
                },
            );
            let cfg =
                ClientConfig { budget_s: None, preconnect: None, cert: PathBuf::new(), key: PathBuf::new(), hosts };
            let client = Client::with_bearer_token(&cfg, "b", Instant::now() + Duration::from_secs(10), token.clone())?;
            let _ = client.put_chunk(&format!("x{}", "0".repeat(32)), 0, vec![1, 2, 3]).await;
            let args = FsReadBytesArgs { path: "/r".into(), session: None, offset: None, len: None };
            let _ = client.read_bytes(&args).await;
            let heads = server.join().map_err(|_| anyhow!("mock server panicked"))?;
            let with_token = token.is_some();
            assert_eq!(heads.len(), 2, "with_token={with_token}: requests seen");
            for h in &heads {
                assert!(h.complete, "with_token={with_token}: request head not read in full");
                assert!(h.expected_host_ok, "with_token={with_token} {}: headers {:?}", h.target, h.names);
                let want = if with_token { Some(true) } else { None };
                assert_eq!(
                    h.authorization_matches, want,
                    "with_token={with_token} {}: headers {:?}",
                    h.target, h.names
                );
            }
            assert!(heads[0].target.starts_with("/v1/put.chunk?") && heads[1].target.starts_with("/v1/fs.read_bytes"));
        }
        Ok(())
    }

    /// Review of #29 (review 4, medium 1): a key-mode client given a bearer
    /// token sends no Authorization on the wire, on the raw transfer
    /// requests too (YCH_TOKEN is bearer-only, design §2.3; spec §6.6).
    #[tokio::test]
    async fn key_mode_sends_no_authorization() -> Result<()> {
        let dir = temp_dir("key-no-authz");
        let host_id = ych_auth::Identity::generate()?;
        let client_id = ych_auth::Identity::generate()?;
        let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
        std::fs::write(&cert, &client_id.cert_pem)?;
        std::fs::write(&key, &client_id.key_pem)?;
        let mut srv_cfg = ych_auth::server_config(&host_id)?;
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let id = "0123456789abcdef0123456789abcdef";
        let sid = id.to_owned();
        let server =
            std::thread::spawn(move || capture_heads(listener, 3, &sid, None, Some(Arc::new(srv_cfg)), CAPTURE_BUDGET));
        let mut hosts = BTreeMap::new();
        hosts.insert(
            "k".to_owned(),
            HostEntry {
                url: format!("https://127.0.0.1:{port}"),
                fp: host_id.fingerprint()?,
                host_id: Some(id.into()),
                proxy: None,
                token_file: None,
                ..HostEntry::default()
            },
        );
        let cfg = ClientConfig { budget_s: None, preconnect: None, cert, key, hosts };
        let token = Some("ych_synthetic_test_token".to_owned());
        let client = Client::with_bearer_token(&cfg, "k", Instant::now() + Duration::from_secs(10), token)?;
        let _: Result<serde_json::Value, CallError> = client.call("whoami", &serde_json::json!({})).await;
        let _ = client.put_chunk(&format!("x{}", "0".repeat(32)), 0, vec![1, 2, 3]).await;
        let args = FsReadBytesArgs { path: "/r".into(), session: None, offset: None, len: None };
        let _ = client.read_bytes(&args).await;
        let heads = server.join().map_err(|_| anyhow!("mock server panicked"))?;
        assert_eq!(heads.len(), 3, "requests seen");
        for h in &heads {
            assert!(h.complete, "request head not read in full");
            assert!(h.expected_host_ok, "{}: headers {:?}", h.target, h.names);
            assert_eq!(h.authorization_count, 0, "{}: headers {:?}", h.target, h.names);
        }
        assert!(heads[0].target.starts_with("/v1/whoami"), "{}", heads[0].target);
        assert!(heads[1].target.starts_with("/v1/put.chunk?") && heads[2].target.starts_with("/v1/fs.read_bytes"));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    fn assert_incomplete_summary(h: &Head, context: &str) {
        assert!(!h.complete, "{context}: must be incomplete");
        assert_eq!(h.target, "<incomplete>", "{context}");
        assert!(h.names.is_empty(), "{context}: {:?}", h.names);
        assert!(!h.expected_host_ok, "{context}");
        assert_eq!(h.authorization_count, 0, "{context}");
        assert!(h.authorization_matches.is_none(), "{context}: {:?}", h.authorization_matches);
    }

    /// Review of #39 split (medium 1): the capture budget is one absolute
    /// deadline below TLS, so rustls cannot reset it with repeated reads.
    /// A TLS record dribbled one byte at a time keeps every recv within a
    /// fresh timeout but must still stop at the shared budget with only an
    /// incomplete summary.
    #[test]
    fn capture_heads_bounds_segmented_tls_input_by_total_budget() -> Result<()> {
        let host_id = ych_auth::Identity::generate()?;
        let mut cfg = ych_auth::server_config(&host_id)?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let budget = Duration::from_millis(300);
        let server = std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let heads = capture_heads(listener, 1, "id", None, Some(Arc::new(cfg)), budget);
            (heads, started.elapsed())
        });
        let mut client = std::net::TcpStream::connect(addr)?;
        // Record header (handshake, 16 KiB payload) followed by slow bytes.
        client.write_all(&[0x16, 0x03, 0x01, 0x40, 0x00])?;
        let drip_until = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < drip_until {
            if client.write_all(&[0u8]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = client.shutdown(std::net::Shutdown::Both);
        let (heads, elapsed) = server.join().map_err(|_| anyhow!("mock server panicked"))?;
        assert_eq!(heads.len(), 1, "requests seen");
        assert_incomplete_summary(&heads[0], "segmented TLS input");
        assert!(elapsed >= Duration::from_millis(150), "ended too early: {elapsed:?}");
        assert!(elapsed < Duration::from_millis(1200), "total budget not enforced: {elapsed:?}");
        Ok(())
    }

    /// A head cut short by EOF, and a stream whose deadline is already spent,
    /// yield the same incomplete summary and refuse further I/O.
    #[test]
    fn capture_heads_reports_incomplete_summary_on_short_head() -> Result<()> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || capture_heads(listener, 1, "id", None, None, CAPTURE_BUDGET));
        let mut client = std::net::TcpStream::connect(addr)?;
        client.write_all(b"GET /v1/whoami HTTP/1.1\r\nHost: x")?;
        client.shutdown(std::net::Shutdown::Write)?;
        let heads = server.join().map_err(|_| anyhow!("mock server panicked"))?;
        assert_eq!(heads.len(), 1, "requests seen");
        assert_incomplete_summary(&heads[0], "truncated head");

        let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
        let client = std::net::TcpStream::connect(probe.local_addr()?)?;
        let (server, _) = probe.accept()?;
        let mut spent = DeadlinedStream { tcp: server, deadline: std::time::Instant::now() };
        let mut buf = [0u8; 1];
        assert_eq!(spent.read(&mut buf).expect_err("read after deadline").kind(), io::ErrorKind::TimedOut);
        assert_eq!(spent.write(b"x").expect_err("write after deadline").kind(), io::ErrorKind::TimedOut);
        assert_eq!(spent.flush().expect_err("flush after deadline").kind(), io::ErrorKind::TimedOut);
        drop(client);
        Ok(())
    }

    fn serve_mock_get(
        tcp: std::net::TcpStream,
        cfg: Arc<rustls::ServerConfig>,
        data: &[u8],
        mtime: &AtomicU64,
        slow: &AtomicBool,
    ) {
        let _ = tcp.set_nonblocking(false);
        let Ok(conn) = rustls::ServerConnection::new(cfg) else { return };
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            let Ok(n) = tls.read(&mut buf) else { return };
            if n == 0 {
                return;
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        let path = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
        let clen: usize = head
            .lines()
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse().ok())
            })
            .unwrap_or(0);
        let mut body = raw[header_end + 4..].to_vec();
        while body.len() < clen {
            let Ok(n) = tls.read(&mut buf) else { return };
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
        }
        let mt = mtime.load(Ordering::Relaxed);
        if path == "/v1/fs.hash" {
            let chunks: Vec<String> = data.chunks(GET_CHUNK as usize).map(sha256_hex).collect();
            let res = FsHashResult {
                path: "/remote/blob".into(),
                size: data.len() as u64,
                mtime: mt,
                offset: 0,
                len: data.len() as u64,
                sha256: sha256_hex(data),
                chunk: Some(GET_CHUNK),
                chunks: Some(chunks),
                untrusted: vec!["path".into()],
            };
            let payload = serde_json::to_vec(&res).unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.write_all(&payload);
        } else if path == "/v1/fs.read_bytes" {
            let args: FsReadBytesArgs = serde_json::from_slice(&body).unwrap_or_default();
            let off = args.offset.unwrap_or(0) as usize;
            let len = args.len.unwrap_or(GET_CHUNK) as usize;
            if slow.load(Ordering::Relaxed) && off > 0 {
                std::thread::sleep(Duration::from_millis(1200));
            }
            let end = (off + len).min(data.len());
            let slice = data.get(off..end).unwrap_or(&[]);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nYch-Size: {}\r\nYch-Offset: {off}\r\nYch-Mtime: {mt}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                data.len(),
                slice.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.write_all(slice);
        }
        let _ = tls.flush();
    }
}
