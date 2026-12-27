//! host.info (P2-09, spec §18.3).
//!
//! One bounded snapshot of the machine. Every part is read defensively: a
//! probe that fails adds one line to `notes`, never an error. The result is
//! shortened and trimmed until its compact JSON fits the requested budget.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ych_proto::machine::{
    Bounded, DEFAULT_INFO_BUDGET, DEFAULT_INFO_ITEMS, DiskInfo, HostInfoArgs, HostInfoResult, INFO_UNTRUSTED, Listener,
    LogLine, MAX_INFO_BUDGET, MAX_INFO_HEADER, MAX_INFO_ITEMS, MAX_INFO_LINE, MIN_INFO_BUDGET, MemInfo, OsInfo,
};
use ych_proto::{ErrorBody, ErrorCode};
use ych_text::redact::{Policy, Redactor};

use crate::Resp;
use crate::jobs::{ApiResult, JobStore};
use crate::routes::Call;

/// Each external command is bounded by this (spec §18.3).
const COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
/// The whole host.info call is bounded by this (spec §18.3).
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// Time kept between the probe deadline and the hard call deadline so a
/// partial result (with its budget notes) can be serialized and sent before
/// the call times out.
const RESULT_MARGIN: Duration = Duration::from_millis(250);
const HOUR_MS: u64 = 3_600_000;
const MASK_SCOPE: &str = "host.info";
const CMD_STDOUT_CAP: usize = 2 * 1024 * 1024;
const CMD_STDERR_CAP: usize = 64 * 1024;

#[cfg_attr(windows, allow(unreachable_code))]
pub(crate) async fn handle(call: &Call<'_>) -> Resp {
    #[cfg(windows)]
    return windows::handle(call).await;
    let args: HostInfoArgs = match crate::parse(&call.body) {
        Ok(args) => args,
        Err(e) => return crate::reply::<()>(Err(e)),
    };
    let budget = args.budget.unwrap_or(DEFAULT_INFO_BUDGET);
    let max_items = args.max_items.unwrap_or(DEFAULT_INFO_ITEMS);
    let fallback_host = call.state.name.clone();
    let deadline = call.started + CALL_TIMEOUT;
    let probe_deadline = deadline.checked_sub(RESULT_MARGIN).unwrap_or(deadline);
    #[cfg(debug_assertions)]
    let stall_ms: Option<u64> =
        std::env::var("YCH_TEST_HOST_INFO_STALL_MS").ok().and_then(|v| v.trim().parse::<u64>().ok());
    #[cfg(not(debug_assertions))]
    let stall_ms: Option<u64> = None;
    let work = call.state.jobs.blocking(move |jobs| {
        let redactor = current_redactor(jobs)?;
        if let Some(ms) = stall_ms {
            std::thread::sleep(Duration::from_millis(ms));
        }
        let info = collect(&redactor, &fallback_host, probe_deadline);
        Ok(bound_result(info, budget, max_items))
    });
    let result = match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), work).await {
        Ok(result) => result,
        Err(_) => return crate::reply::<()>(Err(ErrorBody::new(ErrorCode::Unavailable, "host.info timed out"))),
    };
    crate::reply(result)
}

/// The host-keyed redactor (spec §14.3) with freshly loaded registered secrets.
fn current_redactor(jobs: &JobStore) -> ApiResult<Arc<Redactor>> {
    // Use this refresh's own snapshot, never a re-read of the shared one.
    #[cfg(any(unix, windows))]
    return Ok(jobs.refresh_redactor()?.0);
    #[cfg(not(any(unix, windows)))]
    Ok(jobs.redactor())
}

#[cfg_attr(target_os = "macos", allow(unreachable_code))]
fn collect(redactor: &Redactor, fallback_host: &str, deadline: Instant) -> HostInfoResult {
    #[cfg(target_os = "macos")]
    {
        // Nothing there comes from a log, so there is nothing to mask.
        let _ = redactor;
        return macos::collect(fallback_host, deadline);
    }
    let mut notes = Vec::new();

    let host = match read_trimmed("/proc/sys/kernel/hostname") {
        Ok(host) => host,
        Err(e) => {
            notes.push(format!("host: {e}"));
            fallback_host.to_owned()
        }
    };
    let os_name = read_os_name(&mut notes);
    let kernel = match read_trimmed("/proc/sys/kernel/osrelease") {
        Ok(kernel) => kernel,
        Err(e) => {
            notes.push(format!("os.kernel: {e}"));
            String::new()
        }
    };
    let os = OsInfo { name: os_name, kernel, arch: std::env::consts::ARCH.to_owned() };
    let (uptime_s, uptime_secs) = read_uptime(&mut notes);
    let load = read_load(&mut notes);
    let cpus = read_cpus(&mut notes);
    let mem = read_mem(&mut notes);
    let disks = collect_disks(&mut notes, deadline);
    let listeners = collect_listeners(&mut notes, deadline);
    let failed_units = collect_failed_units(&mut notes, deadline);
    let (mut errors, errors_omitted) = collect_errors(&mut notes, deadline, uptime_secs);
    for error in &mut errors {
        error.text = redactor.scrub_text(MASK_SCOPE, &error.text, Policy::Full);
    }

    HostInfoResult {
        host,
        os,
        uptime_s,
        load,
        cpus,
        mem,
        disks: Bounded { items: disks, omitted: 0 },
        listeners: Bounded { items: listeners, omitted: 0 },
        failed_units: Bounded { items: failed_units, omitted: 0 },
        errors: Bounded { items: errors, omitted: u32::try_from(errors_omitted).unwrap_or(u32::MAX) },
        notes: Bounded { items: notes, omitted: 0 },
        untrusted: INFO_UNTRUSTED.iter().map(|field| (*field).to_owned()).collect(),
    }
}

fn read_trimmed(path: &str) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let trimmed = text.trim();
    if trimmed.is_empty() { Err(format!("{path}: empty")) } else { Ok(trimmed.to_owned()) }
}

fn read_os_name(notes: &mut Vec<String>) -> String {
    let text = fs::read_to_string("/etc/os-release").or_else(|_| fs::read_to_string("/usr/lib/os-release"));
    match text {
        Ok(text) => match parse_os_release_name(&text) {
            Some(name) => name,
            None => {
                notes.push("os.name: no PRETTY_NAME or NAME in os-release".to_owned());
                std::env::consts::OS.to_owned()
            }
        },
        Err(e) => {
            notes.push(format!("os.name: /etc/os-release: {e}"));
            std::env::consts::OS.to_owned()
        }
    }
}

fn parse_os_release_name(text: &str) -> Option<String> {
    let mut pretty = None;
    let mut name = None;
    let mut version = None;
    let mut version_id = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let value = unquote_os_release(value.trim());
        match key.trim() {
            "PRETTY_NAME" => pretty = Some(value),
            "NAME" => name = Some(value),
            "VERSION" => version = Some(value),
            "VERSION_ID" => version_id = Some(value),
            _ => {}
        }
    }
    if let Some(pretty) = pretty.filter(|s| !s.is_empty()) {
        return Some(pretty);
    }
    let name = name.filter(|s| !s.is_empty())?;
    match version.or(version_id).filter(|s| !s.is_empty()) {
        Some(version) => Some(format!("{name} {version}")),
        None => Some(name),
    }
}

fn unquote_os_release(s: &str) -> String {
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some(next) => out.push(next),
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    } else if bytes.len() >= 2 && bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'' {
        s[1..s.len() - 1].to_owned()
    } else {
        s.to_owned()
    }
}

fn read_uptime(notes: &mut Vec<String>) -> (u64, Option<f64>) {
    match fs::read_to_string("/proc/uptime") {
        Ok(text) => match text.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()) {
            Some(secs) if secs.is_finite() && secs >= 0.0 => (secs.floor() as u64, Some(secs)),
            _ => {
                notes.push("uptime: malformed /proc/uptime".to_owned());
                (0, None)
            }
        },
        Err(e) => {
            notes.push(format!("uptime: /proc/uptime: {e}"));
            (0, None)
        }
    }
}

fn read_load(notes: &mut Vec<String>) -> [f64; 3] {
    match fs::read_to_string("/proc/loadavg") {
        Ok(text) => {
            let values: Vec<f64> = text.split_whitespace().take(3).filter_map(|s| s.parse::<f64>().ok()).collect();
            if values.len() == 3 && values.iter().all(|v| v.is_finite()) {
                [round2(values[0]), round2(values[1]), round2(values[2])]
            } else {
                notes.push("load: malformed /proc/loadavg".to_owned());
                [0.0; 3]
            }
        }
        Err(e) => {
            notes.push(format!("load: /proc/loadavg: {e}"));
            [0.0; 3]
        }
    }
}

fn round2(value: f64) -> f64 {
    if value.is_finite() { (value * 100.0).round() / 100.0 } else { 0.0 }
}

fn read_cpus(notes: &mut Vec<String>) -> u32 {
    match std::thread::available_parallelism() {
        Ok(count) => count.get() as u32,
        Err(e) => {
            notes.push(format!("cpus: {e}"));
            1
        }
    }
}

fn read_mem(notes: &mut Vec<String>) -> MemInfo {
    match read_meminfo() {
        Ok(mem) => mem,
        Err(e) => {
            notes.push(format!("mem: {e}"));
            MemInfo::default()
        }
    }
}

fn read_meminfo() -> Result<MemInfo, String> {
    let text = fs::read_to_string("/proc/meminfo").map_err(|e| format!("/proc/meminfo: {e}"))?;
    let mut fields: BTreeMap<&str, u64> = BTreeMap::new();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else { continue };
        let Some(value) = rest.split_whitespace().next() else { continue };
        if let Ok(kb) = value.parse::<u64>() {
            fields.insert(key.trim(), kb);
        }
    }
    let total = fields.get("MemTotal").copied().ok_or_else(|| "no MemTotal".to_owned())?;
    let available = fields.get("MemAvailable").copied().unwrap_or_else(|| {
        fields
            .get("MemFree")
            .copied()
            .unwrap_or(0)
            .saturating_add(fields.get("Buffers").copied().unwrap_or(0))
            .saturating_add(fields.get("Cached").copied().unwrap_or(0))
    });
    Ok(MemInfo {
        total: total.saturating_mul(1024),
        available: available.saturating_mul(1024),
        swap_total: fields.get("SwapTotal").copied().unwrap_or(0).saturating_mul(1024),
        swap_free: fields.get("SwapFree").copied().unwrap_or(0).saturating_mul(1024),
    })
}

fn shorten_line(s: &str) -> String {
    if s.chars().count() <= MAX_INFO_LINE {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(MAX_INFO_LINE - 1).collect();
    out.push('…');
    out
}

/// Length of the JSON string literal for `s`, including its quotes.
fn json_escaped_len(s: &str) -> usize {
    serde_json::to_string(s).map(|escaped| escaped.len()).unwrap_or(usize::MAX)
}

/// Shorten `s` on a character boundary until its JSON-escaped form fits
/// `max_bytes`, marking the cut with `…` (spec §18.3).
fn truncate_header(s: &str, max_bytes: usize) -> String {
    if json_escaped_len(s) <= max_bytes {
        return s.to_owned();
    }
    if json_escaped_len("…") > max_bytes {
        return String::new();
    }
    let mut out = String::new();
    for ch in s.chars() {
        let mut candidate = out.clone();
        candidate.push(ch);
        candidate.push('…');
        if json_escaped_len(&candidate) <= max_bytes {
            out.push(ch);
        } else {
            break;
        }
    }
    out.push('…');
    out
}

fn compact_len(result: &HostInfoResult) -> usize {
    serde_json::to_vec(result).map(|bytes| bytes.len()).unwrap_or(usize::MAX)
}

fn cap<T>(list: &mut Bounded<T>, max_items: usize) {
    if list.items.len() > max_items {
        let extra = list.items.len() - max_items;
        list.items.truncate(max_items);
        list.omitted = list.omitted.saturating_add(u32::try_from(extra).unwrap_or(u32::MAX));
    }
}

struct HeaderOriginals {
    host: String,
    name: String,
    kernel: String,
    arch: String,
}

fn set_headers(result: &mut HostInfoResult, originals: &HeaderOriginals, limit: usize) {
    result.host = truncate_header(&originals.host, limit);
    result.os.name = truncate_header(&originals.name, limit);
    result.os.kernel = truncate_header(&originals.kernel, limit);
    result.os.arch = truncate_header(&originals.arch, limit);
}

fn bound_result(mut result: HostInfoResult, budget: u32, max_items: u32) -> HostInfoResult {
    let budget = budget.clamp(MIN_INFO_BUDGET, MAX_INFO_BUDGET) as usize;
    let max_items = max_items.min(MAX_INFO_ITEMS) as usize;
    let originals = HeaderOriginals {
        host: result.host.clone(),
        name: result.os.name.clone(),
        kernel: result.os.kernel.clone(),
        arch: result.os.arch.clone(),
    };
    if result.untrusted.is_empty() {
        result.untrusted = INFO_UNTRUSTED.iter().map(|field| (*field).to_owned()).collect();
    }
    result.load = result.load.map(round2);

    for item in &mut result.disks.items {
        item.mount = shorten_line(&item.mount);
        item.fs = shorten_line(&item.fs);
    }
    for item in &mut result.listeners.items {
        item.proto = shorten_line(&item.proto);
        item.addr = shorten_line(&item.addr);
        if let Some(process) = &mut item.process {
            *process = shorten_line(process);
        }
    }
    for unit in &mut result.failed_units.items {
        *unit = shorten_line(unit);
    }
    for error in &mut result.errors.items {
        error.text = shorten_line(&error.text);
    }
    for note in &mut result.notes.items {
        *note = shorten_line(note);
    }

    let mut limit = MAX_INFO_HEADER;
    set_headers(&mut result, &originals, limit);
    cap(&mut result.errors, max_items);
    cap(&mut result.listeners, max_items);
    cap(&mut result.failed_units, max_items);
    cap(&mut result.disks, max_items);
    cap(&mut result.notes, max_items);

    while compact_len(&result) > budget && !result.errors.items.is_empty() {
        let _ = result.errors.items.pop();
        result.errors.omitted = result.errors.omitted.saturating_add(1);
    }
    while compact_len(&result) > budget && !result.listeners.items.is_empty() {
        let _ = result.listeners.items.pop();
        result.listeners.omitted = result.listeners.omitted.saturating_add(1);
    }
    while compact_len(&result) > budget && !result.failed_units.items.is_empty() {
        let _ = result.failed_units.items.pop();
        result.failed_units.omitted = result.failed_units.omitted.saturating_add(1);
    }
    while compact_len(&result) > budget && !result.disks.items.is_empty() {
        let _ = result.disks.items.pop();
        result.disks.omitted = result.disks.omitted.saturating_add(1);
    }
    while compact_len(&result) > budget && !result.notes.items.is_empty() {
        let _ = result.notes.items.pop();
        result.notes.omitted = result.notes.omitted.saturating_add(1);
    }
    while compact_len(&result) > budget && limit > 0 {
        limit /= 2;
        set_headers(&mut result, &originals, limit);
    }
    result
}

// ------------------------------------------------------------------ probes

struct CommandOutput {
    success: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Which end of an over-long output to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keep {
    Head,
    Tail,
}

/// Read all of `reader` line by line, keeping whole lines from one end up
/// to `cap` bytes. Every line left out is passed to `on_drop` with `true`
/// (whole), or with `false` when it was longer than `cap` (only its first
/// `cap` bytes), so callers can count exactly what was omitted with the
/// same parser they use for kept lines.
fn read_capped(reader: impl Read, cap: usize, keep: Keep, on_drop: &mut dyn FnMut(&[u8], bool)) -> String {
    use std::io::BufRead;
    let mut reader = std::io::BufReader::new(reader);
    let mut kept: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let (mut kept_len, mut full) = (0usize, false);
    let mut line = Vec::new();
    loop {
        line.clear();
        // Bounded read of one line: at most cap + 1 bytes are buffered.
        let n = match (&mut reader).take(cap as u64 + 1).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if n > cap {
            // Over-long line: drop it, skipping the rest of it unbuffered.
            on_drop(&line[..cap], false);
            if line.last() != Some(&b'\n') {
                let mut sink = Vec::new();
                while let Ok(m) = (&mut reader).take(8192).read_until(b'\n', &mut sink) {
                    if m == 0 || sink.last() == Some(&b'\n') {
                        break;
                    }
                    sink.clear();
                }
            }
            continue;
        }
        match keep {
            Keep::Head if full || kept_len + n > cap => {
                full = true;
                on_drop(&line, true);
            }
            Keep::Head | Keep::Tail => {
                kept_len += n;
                kept.push_back(line.clone());
                while keep == Keep::Tail && kept_len > cap {
                    let Some(old) = kept.pop_front() else { break };
                    kept_len -= old.len();
                    on_drop(&old, true);
                }
            }
        }
    }
    let bytes: Vec<u8> = kept.into_iter().flatten().collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn run_command(program: &str, args: &[&str], deadline: Instant) -> Result<CommandOutput, String> {
    run_command_keep(program, args, deadline, Keep::Head, |_, _| {}).map(|(out, _)| out)
}

/// Debug-only test hook: `YCH_TEST_HOST_INFO_SEGMENT_MS=<n>` makes each
/// deadline-bounded collect segment sleep `min(n, remaining time)` first.
fn segment_stall(deadline: Instant) {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("YCH_TEST_HOST_INFO_SEGMENT_MS").ok().and_then(|v| v.trim().parse::<u64>().ok()) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let pause = Duration::from_millis(ms).min(remaining);
        if !pause.is_zero() {
            std::thread::sleep(pause);
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = deadline;
}

/// Run `program`, keeping `keep`'s end of stdout; lines left out go to
/// `on_drop`, which is handed back with the output.
fn run_command_keep<D: FnMut(&[u8], bool) + Send + 'static>(
    program: &str,
    args: &[&str],
    deadline: Instant,
    keep: Keep,
    mut on_drop: D,
) -> Result<(CommandOutput, D), String> {
    let now = Instant::now();
    if now >= deadline {
        return Err(format!("{program}: time budget exhausted"));
    }
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|e| format!("{program}: {e}"))?;
    let stdout_handle = child.stdout.take().map(|pipe| {
        std::thread::spawn(move || {
            let text = read_capped(pipe, CMD_STDOUT_CAP, keep, &mut on_drop);
            (text, on_drop)
        })
    });
    let stderr_handle = child
        .stderr
        .take()
        .map(|pipe| std::thread::spawn(move || read_capped(pipe, CMD_STDERR_CAP, Keep::Head, &mut |_, _| {})));
    let command_deadline = (Instant::now() + COMMAND_TIMEOUT).min(deadline);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= command_deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{program}: timed out"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program}: {e}"));
            }
        }
    };
    let (stdout, on_drop) =
        stdout_handle.and_then(|handle| handle.join().ok()).ok_or_else(|| format!("{program}: cannot read output"))?;
    let stderr = stderr_handle.and_then(|handle| handle.join().ok()).unwrap_or_default();
    Ok((CommandOutput { success: status.success(), code: status.code(), stdout, stderr }, on_drop))
}

fn one_line(s: &str) -> String {
    let trimmed = s.trim();
    let line = trimmed.lines().next().unwrap_or_default();
    let cleaned: String = line.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    cleaned.trim().to_owned()
}

fn command_error(program: &str, out: &CommandOutput) -> String {
    let detail = one_line(&out.stderr);
    let detail = if detail.is_empty() {
        match out.code {
            Some(code) => format!("exit status {code}"),
            None => "terminated by signal".to_owned(),
        }
    } else {
        detail
    };
    format!("{program}: {detail}")
}

fn unescape_mount(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b)) {
            let value = u32::from(bytes[i + 1] - b'0') * 64
                + u32::from(bytes[i + 2] - b'0') * 8
                + u32::from(bytes[i + 3] - b'0');
            if let Ok(byte) = u8::try_from(value) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_real_mount(dev: &str, fs_name: &str) -> bool {
    if fs_name == "squashfs" {
        return false;
    }
    if dev.starts_with("/dev/") {
        return true;
    }
    matches!(fs_name, "overlay" | "nfs" | "nfs4" | "cifs" | "smb3" | "sshfs" | "fuse.sshfs" | "zfs" | "9p" | "virtiofs")
}

fn parse_df(text: &str, totals: &mut BTreeMap<String, (u64, u64)>) {
    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let Ok(blocks) = parts[1].parse::<u64>() else { continue };
        let Ok(avail) = parts[3].parse::<u64>() else { continue };
        let mount = unescape_mount(&parts[5..].join(" "));
        totals.insert(mount, (blocks.saturating_mul(1024), avail.saturating_mul(1024)));
    }
}

fn collect_disks(notes: &mut Vec<String>, deadline: Instant) -> Vec<DiskInfo> {
    segment_stall(deadline);
    let mounts_text = match fs::read_to_string("/proc/mounts") {
        Ok(text) => text,
        Err(e) => {
            notes.push(format!("disks: /proc/mounts: {e}"));
            return Vec::new();
        }
    };
    let mut mounts: Vec<(String, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    for line in mounts_text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(dev), Some(mount), Some(fs_name)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        if !is_real_mount(dev, fs_name) {
            continue;
        }
        let mount = unescape_mount(mount);
        if seen.insert(mount.clone()) {
            mounts.push((mount, fs_name.to_owned()));
        }
    }
    let mut totals: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    match run_command("df", &["-P", "-k"], deadline) {
        Ok(out) if out.success => parse_df(&out.stdout, &mut totals),
        Ok(out) => notes.push(format!("disks: {}", command_error("df", &out))),
        Err(e) => notes.push(format!("disks: {e}")),
    }
    let mut disks = Vec::new();
    for (mount, fs_name) in mounts {
        let (size, df_avail) = totals.get(&mount).copied().unwrap_or((0, 0));
        let avail = match ych_platform::disk_free(Path::new(&mount)) {
            Ok(bytes) => bytes,
            Err(e) => {
                notes.push(format!("disks: disk_free {mount}: {e}"));
                df_avail
            }
        };
        disks.push(DiskInfo { mount, fs: fs_name, size, avail });
    }
    disks.sort_by(|a, b| a.mount.cmp(&b.mount));
    disks
}

fn collect_failed_units(notes: &mut Vec<String>, deadline: Instant) -> Vec<String> {
    segment_stall(deadline);
    match run_command("systemctl", &["--failed", "--no-legend", "--no-pager", "--plain"], deadline) {
        Ok(out) if out.success => out
            .stdout
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim().trim_start_matches('●').trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.split_whitespace().next().unwrap_or_default().to_owned())
                }
            })
            .filter(|unit| !unit.is_empty())
            .collect(),
        Ok(out) => {
            notes.push(format!("failed_units: {}", command_error("systemctl", &out)));
            Vec::new()
        }
        Err(e) => {
            notes.push(format!("failed_units: {e}"));
            Vec::new()
        }
    }
}

fn parse_dmesg_line(line: &str, now: u64, uptime_secs: Option<f64>, cutoff: u64) -> Option<LogLine> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix('[')?;
    let (stamp, message) = rest.split_once(']')?;
    let secs = stamp.trim().parse::<f64>().ok()?;
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    let text = message.trim();
    if text.is_empty() {
        return None;
    }
    let t = match uptime_secs {
        Some(uptime) => {
            let age_secs = (uptime - secs).max(0.0);
            let t = now.saturating_sub((age_secs * 1000.0) as u64);
            if t < cutoff {
                return None;
            }
            Some(t)
        }
        None => None,
    };
    Some(LogLine { source: "kernel".to_owned(), t, text: text.to_owned() })
}

/// util-linux < 2.38 (EL9, Ubuntu 22.04) has no `--time-format=raw`; the
/// default `[ seconds ] message` output is what `parse_dmesg_line` expects.
const DMESG_ARGS: &[&str] = &["--level=err,crit,alert,emerg"];

/// What a `journalctl -o json` line turned out to be.
enum JournalLine {
    Show(LogLine),
    /// In the window, but journalctl elided the message (without `--all`,
    /// oversized fields are encoded as `null`): an error that cannot be
    /// shown still counts in `omitted` (spec §18.3).
    Omitted,
    /// Out of the window, empty, or not a record we display.
    Skip,
}

/// One `journalctl -o json` line; kernel lines (`_TRANSPORT=kernel`) get
/// source `kernel` so `merge_errors` can drop the copies dmesg also returned.
fn parse_journal_line(line: &str, cutoff: u64) -> JournalLine {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else { return JournalLine::Skip };
    let kernel = value.get("_TRANSPORT").and_then(|v| v.as_str()) == Some("kernel");
    let t = value
        .get("__REALTIME_TIMESTAMP")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u64>().ok())
        .map(|micros| micros / 1000);
    if let Some(millis) = t
        && millis < cutoff
    {
        return JournalLine::Skip;
    }
    let text = match value.get("MESSAGE") {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Array(items)) => {
            let bytes: Vec<u8> =
                items.iter().filter_map(|item| item.as_u64().and_then(|n| u8::try_from(n).ok())).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        Some(serde_json::Value::Null) => return JournalLine::Omitted,
        _ => return JournalLine::Skip,
    };
    if text.trim().is_empty() {
        return JournalLine::Skip;
    }
    let source = if kernel { "kernel" } else { "journal" };
    JournalLine::Show(LogLine { source: source.to_owned(), t, text })
}

fn skip_json_ws(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

/// Read a JSON string at `*i`, returning its raw contents and advancing past
/// the closing quote. Returns `None` if the prefix ends inside the string.
fn scan_json_string<'a>(s: &'a str, i: &mut usize) -> Option<&'a str> {
    let bytes = s.as_bytes();
    if bytes.get(*i) != Some(&b'"') {
        return None;
    }
    let start = *i + 1;
    let mut j = start;
    while j < bytes.len() {
        match bytes[j] {
            b'\\' => j += 2,
            b'"' => {
                *i = j + 1;
                return s.get(start..j);
            }
            _ => j += 1,
        }
    }
    None
}

/// Skip one JSON value at `*i`, so the scanner can reach the next member.
fn skip_json_value(s: &str, i: &mut usize) -> Option<()> {
    let bytes = s.as_bytes();
    match *bytes.get(*i)? {
        b'"' => {
            scan_json_string(s, i)?;
            Some(())
        }
        b'{' | b'[' => {
            let mut depth = 0usize;
            loop {
                match *bytes.get(*i)? {
                    b'"' => {
                        scan_json_string(s, i)?;
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        *i += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        *i += 1;
                        if depth == 0 {
                            return Some(());
                        }
                    }
                    _ => *i += 1,
                }
            }
        }
        _ => {
            let start = *i;
            while *i < bytes.len() && !bytes[*i].is_ascii_whitespace() && !matches!(bytes[*i], b',' | b'}' | b']') {
                *i += 1;
            }
            (*i > start).then_some(())
        }
    }
}

/// Read the top-level `__REALTIME_TIMESTAMP` string from a JSON object that
/// may be cut off after it. Whitespace around `:` is accepted (systemd v239
/// prints `"key" : "value"`), and strings are skipped so a key-looking text
/// inside a value is not mistaken for the field.
fn prefix_timestamp(prefix: &str) -> Option<u64> {
    let bytes = prefix.as_bytes();
    let mut i = 0;
    skip_json_ws(bytes, &mut i);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    loop {
        skip_json_ws(bytes, &mut i);
        match bytes.get(i) {
            Some(b'"') => {}
            _ => return None,
        }
        let key = scan_json_string(prefix, &mut i)?;
        skip_json_ws(bytes, &mut i);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        skip_json_ws(bytes, &mut i);
        if key == "__REALTIME_TIMESTAMP" {
            return scan_json_string(prefix, &mut i)?.parse::<u64>().ok();
        }
        skip_json_value(prefix, &mut i)?;
        skip_json_ws(bytes, &mut i);
        match bytes.get(i) {
            Some(b',') => i += 1,
            _ => return None,
        }
    }
}

/// SHA-256 of a kernel message: left-out lines are paired by digest, so
/// their texts are not kept.
type TextKey = [u8; 32];

fn text_key(text: &str) -> TextKey {
    use sha2::Digest as _;
    sha2::Sha256::digest(text.as_bytes()).into()
}

/// Distinct left-out kernel messages tracked per source (about 1 MiB of
/// digests and counts). Beyond it lines are still counted, see `untracked`.
const MAX_DROPPED_DISTINCT: usize = 16 * 1024;

/// Lines one source returned for the last hour: the ones kept by the
/// output cap, and the ones it left out (only counted, plus per-message
/// counts of kernel lines, which `merge_errors` needs to pair copies).
#[derive(Default)]
struct Source {
    kept: Vec<LogLine>,
    dropped: u64,
    dropped_kernel: HashMap<TextKey, u64>,
    /// Left-out kernel lines that could not be paired: new messages after
    /// `MAX_DROPPED_DISTINCT`.
    untracked: u64,
}

impl Source {
    fn drop_line(&mut self, line: Option<LogLine>) {
        let Some(line) = line else { return };
        self.dropped += 1;
        if line.source == "kernel" {
            let key = text_key(&line.text);
            if let Some(n) = self.dropped_kernel.get_mut(&key) {
                *n += 1;
            } else if self.dropped_kernel.len() < MAX_DROPPED_DISTINCT {
                self.dropped_kernel.insert(key, 1);
            } else {
                self.untracked += 1;
            }
        }
    }

    /// A journalctl line kept by the output cap: visible ones are shown,
    /// elided ones are counted.
    fn keep_journal_line(&mut self, line: JournalLine) {
        match line {
            JournalLine::Show(line) => self.kept.push(line),
            JournalLine::Omitted => self.dropped += 1,
            JournalLine::Skip => {}
        }
    }

    /// A journald record longer than the line cap: only its start was read,
    /// so it cannot be parsed. journalctl already applied `--since` and
    /// `--priority`; skip it only when the start shows a time before
    /// `cutoff` (journalctl prints `__REALTIME_TIMESTAMP` near the start).
    /// It is never a kernel record (a kernel message is at most about
    /// 1 KiB, far below the cap), so it needs no pairing.
    fn drop_cut_journal(&mut self, start: &[u8], cutoff: u64) {
        let start = String::from_utf8_lossy(start);
        let t = prefix_timestamp(&start).map(|micros| micros / 1000);
        if t.is_some_and(|millis| millis < cutoff) {
            return;
        }
        self.dropped += 1;
    }
}

/// `on_drop` for journalctl's output: whole lines are parsed like kept ones.
fn journal_sink(shared: Arc<std::sync::Mutex<Source>>, cutoff: u64) -> impl FnMut(&[u8], bool) + Send + 'static {
    move |raw: &[u8], whole: bool| {
        let mut source = shared.lock().unwrap_or_else(|e| e.into_inner());
        if whole {
            match parse_journal_line(&String::from_utf8_lossy(raw), cutoff) {
                JournalLine::Show(line) => source.drop_line(Some(line)),
                JournalLine::Omitted => source.dropped += 1,
                JournalLine::Skip => {}
            }
        } else {
            source.drop_cut_journal(raw, cutoff);
        }
    }
}

/// Kernel and journal errors of the last hour, newest first, and how many
/// such errors the output caps left out (spec §18.3).
fn collect_errors(notes: &mut Vec<String>, deadline: Instant, uptime_secs: Option<f64>) -> (Vec<LogLine>, u64) {
    use std::sync::{Arc, Mutex};
    segment_stall(deadline);
    let now = ych_platform::now_ms();
    let cutoff = now.saturating_sub(HOUR_MS);
    let take = |shared: &Arc<Mutex<Source>>| std::mem::take(&mut *shared.lock().unwrap_or_else(|e| e.into_inner()));

    // dmesg prints oldest first: keep the newest end of a long buffer. Lines
    // left out are parsed like kept ones, so lines older than an hour are not
    // counted.
    let shared = Arc::new(Mutex::new(Source::default()));
    let sink = Arc::clone(&shared);
    // A cut dmesg line still starts with its time stamp, so it parses.
    let on_drop = move |raw: &[u8], _whole: bool| {
        let line = parse_dmesg_line(&String::from_utf8_lossy(raw), now, uptime_secs, cutoff);
        sink.lock().unwrap_or_else(|e| e.into_inner()).drop_line(line);
    };
    let mut dmesg = match run_command_keep("dmesg", DMESG_ARGS, deadline, Keep::Tail, on_drop) {
        Ok((out, _)) if out.success => {
            let mut source = take(&shared);
            source.kept =
                out.stdout.lines().filter_map(|line| parse_dmesg_line(line, now, uptime_secs, cutoff)).collect();
            source
        }
        Ok((out, _)) => {
            notes.push(format!("errors: kernel: {}", command_error("dmesg", &out)));
            Source::default()
        }
        Err(e) => {
            notes.push(format!("errors: kernel: {e}"));
            Source::default()
        }
    };

    // `--reverse`: newest first, so the cap drops the oldest entries.
    let since = format!("@{}", cutoff / 1000);
    let shared = Arc::new(Mutex::new(Source::default()));
    let on_drop = journal_sink(Arc::clone(&shared), cutoff);
    let args = ["--since", since.as_str(), "--priority=err", "--no-pager", "--output=json", "--reverse"];
    let journal = match run_command_keep("journalctl", &args, deadline, Keep::Head, on_drop) {
        Ok((out, _)) if out.success => {
            let mut source = take(&shared);
            for line in out.stdout.lines() {
                source.keep_journal_line(parse_journal_line(line, cutoff));
            }
            source
        }
        Ok((out, _)) => {
            notes.push(format!("errors: journal: {}", command_error("journalctl", &out)));
            Source::default()
        }
        Err(e) => {
            notes.push(format!("errors: journal: {e}"));
            Source::default()
        }
    };
    dmesg.kept.sort_by_key(|line| line.t.unwrap_or(0));
    merge_errors(dmesg, journal)
}

/// journald also stores kernel messages, with exact times, so its copies
/// are authoritative and never dropped. dmesg adds only what journald does
/// not have: for each text, the copies dmesg has beyond journald's count
/// (kept and left-out lines of both sources included), taken from its
/// oldest. A journald copy therefore never hides a newer one, and nothing
/// is lost when dmesg failed, returned nothing, or rolled over. Returns the
/// errors newest first (§18.3: trimming drops the oldest) and how many the
/// caps left out, each message counted once.
///
/// Left-out lines that could not be paired (`Source::untracked`) are never
/// lost: dmesg's are counted in `omitted`, and journald's simply do not
/// cancel dmesg copies. Either way a message may then be counted or shown
/// twice, never not at all.
fn merge_errors(dmesg: Source, journal: Source) -> (Vec<LogLine>, u64) {
    let kept_keys: Vec<TextKey> = dmesg.kept.iter().map(|l| text_key(&l.text)).collect();
    let mut journal_copies: HashMap<TextKey, u64> = journal.dropped_kernel;
    for line in journal.kept.iter().filter(|l| l.source == "kernel") {
        *journal_copies.entry(text_key(&line.text)).or_default() += 1;
    }
    let mut dmesg_copies: HashMap<TextKey, u64> = dmesg.dropped_kernel.clone();
    for key in &kept_keys {
        *dmesg_copies.entry(*key).or_default() += 1;
    }
    // Per message: extra dmesg copies; the left-out ones are dmesg's oldest,
    // so they are the first extras, then the oldest kept ones.
    let mut omitted = journal.dropped + dmesg.untracked;
    let mut kept_extras: HashMap<TextKey, u64> = HashMap::new();
    for (key, &d) in &dmesg_copies {
        let extra = d.saturating_sub(journal_copies.get(key).copied().unwrap_or(0));
        let dropped = dmesg.dropped_kernel.get(key).copied().unwrap_or(0);
        omitted += extra.min(dropped);
        if extra > dropped {
            kept_extras.insert(*key, extra - dropped);
        }
    }
    let mut errors = journal.kept;
    for (line, key) in dmesg.kept.into_iter().zip(kept_keys) {
        // dmesg.kept is oldest first.
        if let Some(n) = kept_extras.get_mut(&key)
            && *n > 0
        {
            *n -= 1;
            errors.push(line);
        }
    }
    errors.sort_by_key(|line| std::cmp::Reverse(line.t.unwrap_or(0)));
    (errors, omitted)
}

fn parse_proc_addr(hex: &str, v6: bool) -> Option<String> {
    if v6 {
        if hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for word in 0..4 {
            let start = word * 8;
            let chunk = hex.get(start..start + 8)?;
            let value = u32::from_str_radix(chunk, 16).ok()?;
            bytes[word * 4..word * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        Some(std::net::Ipv6Addr::from(bytes).to_string())
    } else {
        if hex.len() != 8 {
            return None;
        }
        let value = u32::from_str_radix(hex, 16).ok()?;
        Some(std::net::Ipv4Addr::from(value.to_le_bytes()).to_string())
    }
}

fn parse_proc_net(text: &str, proto: &str, tcp: bool, v6: bool, out: &mut Vec<(Listener, Option<u64>)>) {
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let state = fields[3];
        if tcp && state != "0A" {
            continue;
        }
        if !tcp && !matches!(state, "07" | "0A") {
            continue;
        }
        let Some((ip_hex, port_hex)) = fields[1].split_once(':') else { continue };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else { continue };
        if port == 0 && !tcp {
            continue;
        }
        let Some(addr) = parse_proc_addr(ip_hex, v6) else { continue };
        let inode = fields[9].parse::<u64>().ok().filter(|n| *n != 0);
        let listener = Listener { proto: proto.to_owned(), addr, port, pid: None, process: None };
        out.push((listener, inode));
    }
}

fn socket_owners(inodes: &BTreeSet<u64>, deadline: Instant) -> BTreeMap<u64, (u32, String)> {
    let mut owners = BTreeMap::new();
    if inodes.is_empty() {
        return owners;
    }
    let Ok(entries) = fs::read_dir("/proc") else { return owners };
    let mut scanned = 0u32;
    for entry in entries.flatten() {
        scanned += 1;
        if scanned.is_multiple_of(32) && Instant::now() >= deadline {
            break;
        }
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else { continue };
        let mut found_here = Vec::new();
        let mut fd_count = 0u32;
        for fd in fds.flatten() {
            fd_count += 1;
            if fd_count.is_multiple_of(256) && Instant::now() >= deadline {
                break;
            }
            let Ok(target) = fs::read_link(fd.path()) else { continue };
            let Some(target) = target.to_str() else { continue };
            let Some(rest) = target.strip_prefix("socket:[") else { continue };
            let Some(number) = rest.strip_suffix(']').and_then(|s| s.parse::<u64>().ok()) else { continue };
            if inodes.contains(&number) && !owners.contains_key(&number) && !found_here.contains(&number) {
                found_here.push(number);
            }
        }
        if !found_here.is_empty() {
            let process = fs::read_to_string(entry.path().join("comm")).map(|s| s.trim().to_owned()).ok();
            let process = process.unwrap_or_default();
            for inode in found_here {
                owners.insert(inode, (pid, process.clone()));
            }
            if owners.len() >= inodes.len() {
                break;
            }
        }
    }
    owners
}

fn collect_listeners(notes: &mut Vec<String>, deadline: Instant) -> Vec<Listener> {
    segment_stall(deadline);
    let mut parsed: Vec<(Listener, Option<u64>)> = Vec::new();
    for (path, proto, tcp, v6) in [
        ("/proc/net/tcp", "tcp", true, false),
        ("/proc/net/tcp6", "tcp6", true, true),
        ("/proc/net/udp", "udp", false, false),
        ("/proc/net/udp6", "udp6", false, true),
    ] {
        match fs::read_to_string(path) {
            Ok(text) => parse_proc_net(&text, proto, tcp, v6, &mut parsed),
            Err(e) => notes.push(format!("listeners: {path}: {e}")),
        }
    }
    let inodes: BTreeSet<u64> = parsed.iter().filter_map(|(_, inode)| *inode).collect();
    let owners = socket_owners(&inodes, deadline);
    let mut listeners = Vec::with_capacity(parsed.len());
    for (mut listener, inode) in parsed {
        if let Some(inode) = inode
            && let Some((pid, process)) = owners.get(&inode)
        {
            listener.pid = Some(*pid);
            if !process.is_empty() {
                listener.process = Some(process.clone());
            }
        }
        listeners.push(listener);
    }
    listeners.sort_by(|a, b| {
        a.proto
            .cmp(&b.proto)
            .then_with(|| a.addr.cmp(&b.addr))
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.process.cmp(&b.process))
    });
    listeners
}

#[cfg(target_os = "macos")]
mod macos;
#[cfg(test)]
mod tests;
#[cfg(windows)]
mod windows;
