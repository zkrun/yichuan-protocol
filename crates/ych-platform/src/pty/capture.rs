//! Screen capture from the job's tmux server (spec §12.11, §12.12).

use std::io;
use std::process::Command;
use std::time::{Duration, Instant};

use ych_proto::interact::screen_context_rows;

use crate::{RawScreen, ShimPty};

/// One tmux command invocation may take at most this long (and never past
/// the caller's deadline).
const COMMAND_TIMEOUT: Duration = Duration::from_secs(2);

/// The job's screen with up to `history` lines above it (spec §12.11),
/// read from its tmux server, before any masking. Returns by `deadline`
/// (and each tmux command within 2 s): the deadline is computed once before
/// spawning, a command still running then is killed and the call fails with
/// `TimedOut` without joining its reader threads (PR #70 ruling M8).
///
/// `S`, `L`, the window size and cursor, and `capture-pane` all come from
/// one tmux client call sequence (PR #48 ruling 4-1). The capture uses a
/// reliable upper bound instead of prefetching by the configured column
/// width (PR #48 ruling 5-2): `capture-pane -S - -E -` reads every history
/// row tmux still holds. From that same snapshot `h = min(history, S)` and
/// `c = min(screen_context_rows(cols), S - h)`, using the actual
/// `pane_width` (`cols`). `need = screen_context_rows(cols)` is the
/// context the window needs. `top_cut` is true whenever the required
/// context cannot be confirmed complete (PR #48 final ruling M2):
/// `top_cut = (S > 0 && c < need) || (h + c < S) || (S >= L)`. Only rows
/// before the window (`c`) count, not `h` (the returned history): even when
/// `h + c >= need`, tmux evicts history in batches, so with `S < L` the
/// history above the window may still be missing context; whenever
/// `c < need`, `top_cut` is true (conservative: mask the truncation
/// boundary rather than miss it). `h + c < S` (rows above were not taken)
/// and `S >= L` (tmux already dropped history) remain extra conditions
/// forced to true and never make `top_cut` false. With `S == 0` no rows
/// exist above the window (nothing scrolled and tmux drops history in
/// batches of `L / 10`, so it never evicts it to zero): `S = 0` is not a cut
/// context (card P3-04, PR #70 ruling 4, replacing PR #48 M2 at `S = 0`).
/// `top_cut` is therefore false only when `S == 0`, or `c >= need`,
/// `h + c >= S` and `S < L`. When it cannot be determined `top_cut` is true
/// (or the call fails with `InvalidData`), never false.
///
/// `capture-pane -p -N` keeps trailing spaces as captured. With tmux
/// `>= 3.4` `-T` is added so each row stops at its last written cell (no
/// allocation padding); older tmux pads rows to the allocated width, which
/// can only mask more (PR #70 ruling 4, spec §12.11). Rows are never
/// trimmed here.
/// The output must have exactly `S + pane_height` rows (`-S -` returns all
/// history rows plus the visible screen); any mismatch with `S`, `L`,
/// `rows` or `h + c` fails with `InvalidData` rather than returning an
/// incomplete screen, so `top_cut == false` is never reported for missing
/// rows.
pub fn capture(pty: &ShimPty, history: u32, deadline: Instant) -> io::Result<RawScreen> {
    let output = run_capture_command(pty, deadline)?;
    parse_capture(&output, history)
}

/// One tmux client call sequence: both `display -p` formats and
/// `capture-pane -p -N [-T] -S - -E -`. tmux runs the commands of one client
/// invocation back to back on its single event loop, so the numbers and the
/// captured rows describe one instant.
fn run_capture_command(pty: &ShimPty, deadline: Instant) -> io::Result<Vec<u8>> {
    let now = Instant::now();
    if now >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "tmux capture: deadline already passed"));
    }
    let command_deadline = (now + COMMAND_TIMEOUT).min(deadline);
    let mut cmd = Command::new(&pty.tmux);
    cmd.arg("-S")
        .arg(&pty.socket)
        .arg("display")
        .arg("-p")
        .arg("-t")
        .arg("ych")
        .arg("#{history_size} #{history_limit}")
        .arg(";")
        .arg("display")
        .arg("-p")
        .arg("-t")
        .arg("ych")
        .arg("#{pane_width} #{pane_height} #{cursor_x} #{cursor_y} #{alternate_on}")
        .arg(";")
        .arg("capture-pane")
        .arg("-p")
        .arg("-N");
    if pty.tmux_version >= (3, 4) {
        cmd.arg("-T");
    }
    cmd.arg("-t").arg("ych").arg("-S").arg("-").arg("-E").arg("-");
    let out = super::bounded::run_bounded(cmd, command_deadline)?;
    if out.timed_out {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "tmux capture timed out"));
    }
    if !out.success {
        return Err(io::Error::other(format!("tmux capture failed: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(out.stdout)
}

/// Parse one capture snapshot and select the context, history window and
/// visible rows. Validates the numbers of that same snapshot (spec §12.12,
/// PR #48 rulings 5-2 and M2).
fn parse_capture(bytes: &[u8], history: u32) -> io::Result<RawScreen> {
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg.to_owned());
    let text = String::from_utf8_lossy(bytes);
    let body = text.strip_suffix('\n').unwrap_or(&text);
    let mut lines = body.split('\n');
    let first = lines.next().ok_or_else(|| invalid("tmux capture: missing history header"))?;
    let second = lines.next().ok_or_else(|| invalid("tmux capture: missing pane header"))?;
    let hist_fields: Vec<&str> = first.split_ascii_whitespace().collect();
    if hist_fields.len() != 2 {
        return Err(invalid("tmux capture: malformed history header"));
    }
    let size: u32 = hist_fields[0].parse().map_err(|_| invalid("tmux capture: bad history_size"))?;
    let limit: u32 = hist_fields[1].parse().map_err(|_| invalid("tmux capture: bad history_limit"))?;
    let pane_fields: Vec<&str> = second.split_ascii_whitespace().collect();
    if pane_fields.len() != 5 {
        return Err(invalid("tmux capture: malformed pane header"));
    }
    let cols: u32 = pane_fields[0].parse().map_err(|_| invalid("tmux capture: bad pane_width"))?;
    let rows: u32 = pane_fields[1].parse().map_err(|_| invalid("tmux capture: bad pane_height"))?;
    let cursor_x: u32 = pane_fields[2].parse().map_err(|_| invalid("tmux capture: bad cursor_x"))?;
    let cursor_y: u32 = pane_fields[3].parse().map_err(|_| invalid("tmux capture: bad cursor_y"))?;
    let alt_screen = match pane_fields[4] {
        "0" => false,
        "1" => true,
        _ => return Err(invalid("tmux capture: bad alternate_on")),
    };
    if cols == 0 || rows == 0 {
        return Err(invalid("tmux capture: empty pane size"));
    }
    if size > limit {
        return Err(invalid("tmux capture: history_size exceeds history_limit"));
    }
    let rest: Vec<&str> = lines.collect();
    let rows_n = rows as usize;
    let expected_rows = size as usize + rows_n;
    if rest.len() != expected_rows {
        return Err(invalid("tmux capture: row count does not equal history_size + pane_height"));
    }
    let h = history.min(size);
    let need = screen_context_rows(cols);
    let c = need.min(size - h);
    let top_cut = (size > 0 && c < need) || h + c < size || size >= limit;
    let take = (h + c) as usize;
    let visible_start = rest.len() - rows_n;
    let history_start = visible_start - take;
    let mut out_lines = Vec::with_capacity(take + rows_n);
    out_lines.extend(rest[history_start..visible_start].iter().map(|line| (*line).to_owned()));
    out_lines.extend(rest[visible_start..].iter().map(|line| (*line).to_owned()));
    Ok(RawScreen { cols, rows, cursor_x, cursor_y, alt_screen, history: h, context: c, top_cut, lines: out_lines })
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use super::capture;
    use crate::{RawScreen, ShimPty};
    use ych_proto::interact::screen_context_rows;

    fn temp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ych-pty-capture-{tag}-{}-{}-{}",
            std::process::id(),
            crate::now_ms(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn quote(path: &Path) -> String {
        format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
    }

    /// A fake tmux that prints the current content of `output`; with a
    /// counter file the script prints one of several snapshots per call.
    fn fake_tmux(dir: &Path, script: &str) -> PathBuf {
        let path = dir.join("tmux");
        fs::write(&path, script).expect("write fake tmux");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod fake tmux");
        path
    }

    fn pty_for(dir: &Path, cols: u32, tmux: PathBuf) -> ShimPty {
        ShimPty { cols, rows: 5, socket: dir.join("job.sock"), tmux, tmux_version: (3, 4) }
    }

    /// Render a snapshot like the chained tmux command does.
    fn snapshot_text(size: u32, limit: u32, cols: u32, rows: u32, history: &[String], visible: &[String]) -> String {
        assert_eq!(history.len(), size as usize);
        assert_eq!(visible.len(), rows as usize);
        let mut out = format!("{size} {limit}\n{cols} {rows} 0 0 0\n");
        for line in history {
            out.push_str(line);
            out.push('\n');
        }
        for line in visible {
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    fn visible_rows(rows: u32) -> Vec<String> {
        (0..rows).map(|i| format!("v{i}")).collect()
    }

    fn capture_text(dir: &Path, configured_cols: u32, text: &str, history: u32) -> std::io::Result<RawScreen> {
        let output = dir.join("snapshot.txt");
        fs::write(&output, text).expect("write snapshot");
        let tmux = fake_tmux(dir, &format!("#!/bin/sh\ncat {}\n", quote(&output)));
        let pty = pty_for(dir, configured_cols, tmux);
        capture(&pty, history, Instant::now() + Duration::from_secs(5))
    }

    /// Two captures with a simulated scroll in between: each result's
    /// `lines`, `context` and `top_cut` agree with that snapshot's `S`.
    /// The secret's first row is in the first capture's lines; after it
    /// scrolled out (tmux dropped history, `S >= L`) `top_cut` is true.
    #[test]
    fn capture_is_self_consistent_across_scroll() -> std::io::Result<()> {
        let dir = temp_dir("scroll");
        let cols = 20u32;
        let need = screen_context_rows(cols);
        let limit = ych_proto::interact::tmux_history_limit(cols);
        // Snapshot 1: 10 history rows, first is the secret row.
        let first_history: Vec<String> =
            (0..10).map(|i| if i == 0 { "SECRET-ROW-0".into() } else { format!("h{i}") }).collect();
        let first = snapshot_text(10, limit, cols, 5, &first_history, &visible_rows(5));
        // Snapshot 2: tmux history is full (S = L) and the secret row was
        // evicted; the oldest row is h1990 once the last h+c rows are kept.
        let second_history: Vec<String> = (0..limit).map(|i| format!("h{i}")).collect();
        let second = snapshot_text(limit, limit, cols, 5, &second_history, &visible_rows(5));
        let out1 = dir.join("snap1.txt");
        let out2 = dir.join("snap2.txt");
        fs::write(&out1, &first)?;
        fs::write(&out2, &second)?;
        let counter = dir.join("counter");
        let script = format!(
            "#!/bin/sh\nn=$(cat {c} 2>/dev/null || echo 0)\necho $((n+1)) > {c}\nif [ \"$n\" = 0 ]; then cat {a}; else cat {b}; fi\n",
            c = quote(&counter),
            a = quote(&out1),
            b = quote(&out2)
        );
        let tmux = fake_tmux(&dir, &script);
        let pty = pty_for(&dir, cols, tmux);

        let raw1 = capture(&pty, 10, Instant::now() + Duration::from_secs(5))?;
        // S=10, history=10: h=10, c=min(need, 0)=0, top_cut true (0 < need).
        let expected1_c = 0u32;
        let expected1_len = 15usize;
        assert_eq!(raw1.history, 10);
        assert_eq!(raw1.context, expected1_c);
        assert!(raw1.top_cut, "context 0 < need {need}: top_cut must be true");
        assert_eq!(raw1.lines.len(), expected1_len);
        assert_eq!(raw1.lines[0], "SECRET-ROW-0", "secret first row must be in lines");
        assert_eq!(raw1.lines[9], "h9");
        assert_eq!(raw1.lines[10], "v0");

        let history_req = 10u32;
        let raw2 = capture(&pty, history_req, Instant::now() + Duration::from_secs(5))?;
        let h = history_req.min(limit);
        let c = need.min(limit - h);
        let size = limit;
        assert_eq!(raw2.history, h);
        assert_eq!(raw2.context, c);
        assert_eq!(raw2.top_cut, (c < need) || (h + c < size) || (size >= limit));
        assert!(raw2.top_cut, "S >= L must force top_cut true");
        assert_eq!(raw2.lines.len(), (h + c) as usize + 5);
        assert_eq!(raw2.lines[0], format!("h{}", limit - (h + c)), "the oldest kept history row");
        assert!(!raw2.lines.iter().any(|line| line.contains("SECRET-ROW-0")), "secret row scrolled out");
        assert_eq!(raw2.lines[(h + c) as usize], "v0");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// PR #48 final ruling M2 regression cases at 500 columns:
    /// (i) history full then evicted and scrolled in yields S=1921,
    ///     history=2000 → h=1921, c=0 → top_cut true;
    /// (ii) S < L, h+c >= need but c < need → top_cut true;
    /// (iii) c >= need, S < L and no eviction condition → top_cut false.
    #[test]
    fn capture_top_cut_m2_regressions() -> std::io::Result<()> {
        let cols = 500u32;
        let need = screen_context_rows(cols);
        assert_eq!(need, 133);
        let limit = 2133u32;
        assert_eq!(limit, ych_proto::interact::tmux_history_limit(cols));

        // (i) S=1921, L=2133, request history=2000.
        let dir = temp_dir("m2-i");
        let hist: Vec<String> = (0..1921).map(|i| format!("h{i}")).collect();
        let text = snapshot_text(1921, limit, cols, 5, &hist, &visible_rows(5));
        let raw = capture_text(&dir, cols, &text, 2000)?;
        assert_eq!((raw.history, raw.context), (1921, 0));
        let (size, h, c) = (1921u32, 1921u32, 0u32);
        assert_eq!(raw.top_cut, (c < need) || (h + c < size) || (size >= limit));
        assert!(raw.top_cut, "(i) c=0 < need=133: top_cut must be true, never false");
        assert_eq!(raw.lines.len(), 1921 + 5);
        let _ = fs::remove_dir_all(&dir);

        // (ii) S=200 < L, request history=100 → h=100, c=100 < need,
        // h+c=200 >= S and h+c >= need, but c < need so top_cut true.
        let dir = temp_dir("m2-ii");
        let hist: Vec<String> = (0..200).map(|i| format!("h{i}")).collect();
        let text = snapshot_text(200, limit, cols, 5, &hist, &visible_rows(5));
        let raw = capture_text(&dir, cols, &text, 100)?;
        assert_eq!((raw.history, raw.context), (100, 100));
        assert!(raw.context < need, "c must be below need for this regression");
        assert!(200 >= need, "h+c must reach need");
        assert!(raw.top_cut, "(ii) c < need must force top_cut true");
        assert_eq!(raw.lines.len(), 100 + 100 + 5);
        let _ = fs::remove_dir_all(&dir);

        // (iii) S=300 < L, request history=167 → h=167, c=133 == need,
        // h+c=300 == S, S < L: the only case where top_cut is false.
        let dir = temp_dir("m2-iii");
        let hist: Vec<String> = (0..300).map(|i| format!("h{i}")).collect();
        let text = snapshot_text(300, limit, cols, 5, &hist, &visible_rows(5));
        let raw = capture_text(&dir, cols, &text, 167)?;
        assert_eq!((raw.history, raw.context), (167, 133));
        assert_eq!(raw.context, need);
        assert!(!raw.top_cut, "(iii) c >= need, h+c >= S, S < L: top_cut is false");
        assert_eq!(raw.lines.len(), 167 + 133 + 5);
        assert_eq!(raw.lines[0], "h0");
        assert_eq!(raw.lines[300], "v0");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// PR #48 ruling 5-2: the actual pane width can be narrower than the
    /// configured `pty.cols`, so more context is needed and tmux history may
    /// be short. Either the full `h + c` rows are present (with `top_cut`
    /// true) or the call fails; an incomplete snapshot never returns
    /// `top_cut: false`.
    #[test]
    fn capture_narrower_pane_never_returns_false_top_cut() -> std::io::Result<()> {
        let actual_cols = 40u32;
        let need = screen_context_rows(actual_cols);
        assert!(need > screen_context_rows(120), "narrower pane needs more context");
        // S = 2200 < L = 2552, request history=2000 → h=2000, c=200,
        // h+c=2200=S but c < need.
        let dir = temp_dir("narrow");
        let hist: Vec<String> = (0..2200).map(|i| format!("h{i}")).collect();
        let text = snapshot_text(2200, 2552, actual_cols, 5, &hist, &visible_rows(5));
        let raw = capture_text(&dir, 120, &text, 2000)?;
        assert_eq!((raw.cols, raw.history, raw.context), (actual_cols, 2000, 200));
        assert!(raw.top_cut, "c=200 < need={need}: top_cut must be true");
        assert_eq!(raw.lines.len(), 2000 + 200 + 5, "all h + c history rows are returned");
        assert_eq!(raw.lines[0], "h0");
        let _ = fs::remove_dir_all(&dir);

        // Same pane, but tmux actually dropped history (S == L = 2133):
        // request history=400 → h=400, c=need=1682, h+c=2082 < S.
        let dir = temp_dir("narrow-dropped");
        let hist: Vec<String> = (0..2133).map(|i| format!("h{i}")).collect();
        let text = snapshot_text(2133, 2133, actual_cols, 5, &hist, &visible_rows(5));
        let raw = capture_text(&dir, 500, &text, 400)?;
        assert_eq!((raw.history, raw.context), (400, need));
        assert!(raw.top_cut, "S >= L must force top_cut true");
        assert_eq!(raw.lines.len(), (400 + need) as usize + 5);
        assert_eq!(raw.lines[0], format!("h{}", 2133 - (400 + need)));
        let _ = fs::remove_dir_all(&dir);

        // The history rows are short of h + c: InvalidData, never a
        // `top_cut: false` incomplete snapshot.
        let dir = temp_dir("narrow-short");
        let hist: Vec<String> = (0..2199).map(|i| format!("h{i}")).collect();
        let text = snapshot_text_raw(2199, 2200, 2552, actual_cols, 5, &hist, &visible_rows(5));
        let err = capture_text(&dir, 120, &text, 2000).expect_err("short history must be InvalidData");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Render a snapshot whose header `S` and history row count differ.
    fn snapshot_text_raw(
        rows_given: u32,
        size: u32,
        limit: u32,
        cols: u32,
        rows: u32,
        history: &[String],
        visible: &[String],
    ) -> String {
        assert_eq!(history.len(), rows_given as usize);
        let mut out = format!("{size} {limit}\n{cols} {rows} 0 0 0\n");
        for line in history {
            out.push_str(line);
            out.push('\n');
        }
        for line in visible {
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    /// With no history nothing exists above the visible screen, so the
    /// context is not cut (`RawScreen::top_cut`: rows exist above the first
    /// line or tmux dropped history); `mask_window` must not apply its
    /// cut-context rules to a fresh screen.
    #[test]
    fn capture_empty_history_is_not_cut() -> std::io::Result<()> {
        let cols = 80u32;
        let rows = 10u32;
        let limit = ych_proto::interact::tmux_history_limit(cols);
        let dir = temp_dir("empty-history");
        let text = snapshot_text(0, limit, cols, rows, &[], &visible_rows(rows));
        let raw = capture_text(&dir, cols, &text, 0)?;
        assert_eq!((raw.history, raw.context), (0, 0));
        assert!(!raw.top_cut, "S=0 has no rows above the window to cut");
        assert_eq!(raw.lines.len(), rows as usize);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Inconsistent snapshot numbers fail with InvalidData (S > L, fewer
    /// history rows than h + c, fewer rows than pane_height).
    #[test]
    fn capture_inconsistent_snapshots_are_invalid_data() -> std::io::Result<()> {
        let cols = 500u32;
        let dir = temp_dir("invalid");
        // S > L.
        let hist: Vec<String> = (0..10).map(|i| format!("h{i}")).collect();
        let mut text = snapshot_text(10, 5, cols, 5, &hist, &visible_rows(5));
        let err = capture_text(&dir, cols, &text, 0).expect_err("S > L must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "S > L");
        // Fewer history rows than h + c: S=300, history=167 → h=167, c=133,
        // h+c=300; return only 299 history rows.
        let hist: Vec<String> = (0..299).map(|i| format!("h{i}")).collect();
        text = snapshot_text_raw(299, 300, 2133, cols, 5, &hist, &visible_rows(5));
        let err = capture_text(&dir, cols, &text, 167).expect_err("fewer history rows than h + c must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "missing history rows");
        // Fewer total rows than pane_height.
        text = snapshot_text_raw(0, 0, 2133, cols, 5, &[], &visible_rows(4));
        let err = capture_text(&dir, cols, &text, 0).expect_err("fewer visible rows than pane_height must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "missing visible rows");
        // More history rows than S.
        let hist: Vec<String> = (0..11).map(|i| format!("h{i}")).collect();
        text = snapshot_text_raw(11, 10, 2133, cols, 5, &hist, &visible_rows(5));
        let err = capture_text(&dir, cols, &text, 0).expect_err("more history rows than S must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "excess history rows");
        // Malformed header.
        let err = capture_text(&dir, cols, "not a snapshot\n", 0).expect_err("malformed header must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// A tmux command still running at the deadline is killed and the call
    /// fails with TimedOut (each command at most min(2 s, deadline − now)).
    #[test]
    fn capture_timeout_kills_the_command() -> std::io::Result<()> {
        let dir = temp_dir("timeout");
        let tmux = fake_tmux(&dir, "#!/bin/sh\nexec sleep 5\n");
        let pty = pty_for(&dir, 80, tmux);
        let started = Instant::now();
        let err = capture(&pty, 0, started + Duration::from_millis(100)).expect_err("must time out");
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(elapsed < Duration::from_secs(2), "timeout took {elapsed:?}");
        let expired = Instant::now() - Duration::from_millis(1);
        let err = capture(&pty, 0, expired).expect_err("expired deadline must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Card P3-04 (T9a): a snapshot with `S + rows - 1` rows (while
    /// `S > h + c`) fails with InvalidData; the missing row is never taken
    /// as a complete snapshot.
    #[test]
    fn capture_row_count_must_equal_history_size_plus_pane_height() -> std::io::Result<()> {
        let dir = temp_dir("row-count");
        let cols = 500u32;
        let limit = ych_proto::interact::tmux_history_limit(cols);
        let size = 1000u32;
        let rows = 5u32;
        let history_req = 400u32;
        let need = screen_context_rows(cols);
        let h = history_req.min(size);
        let c = need.min(size - h);
        assert!(size > h + c, "the missing row must be one the window needs");
        let hist: Vec<String> = (0..size - 1).map(|i| format!("h{i}")).collect();
        let text = snapshot_text_raw(size - 1, size, limit, cols, rows, &hist, &visible_rows(rows));
        let err = capture_text(&dir, cols, &text, history_req).expect_err("S + rows - 1 rows must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Card P3-04 (T9b): tmux 3.4 gets `capture-pane -T` (last written cell);
    /// tmux 3.2 does not.
    #[test]
    fn capture_uses_dash_t_on_tmux_3_4_only() -> std::io::Result<()> {
        for (version, want_t) in [((3u32, 4u32), true), ((3u32, 2u32), false)] {
            let dir = temp_dir("dash-t");
            let cols = 80u32;
            let rows = 5u32;
            let limit = ych_proto::interact::tmux_history_limit(cols);
            let snapshot = dir.join("snapshot.txt");
            fs::write(&snapshot, snapshot_text(0, limit, cols, rows, &[], &visible_rows(rows)))?;
            let args_file = dir.join("args.txt");
            let tmux = fake_tmux(
                &dir,
                &format!("#!/bin/sh\nprintf '%s\\n' \"$*\" > {}\ncat {}\n", quote(&args_file), quote(&snapshot)),
            );
            let pty = ShimPty { cols, rows, socket: dir.join("job.sock"), tmux, tmux_version: version };
            let raw = capture(&pty, 0, Instant::now() + Duration::from_secs(5))?;
            assert_eq!(raw.lines.len(), rows as usize);
            let args = fs::read_to_string(&args_file)?;
            let has_t = args.split_whitespace().any(|a| a == "-T");
            assert_eq!(has_t, want_t, "version {version:?}: args {args:?}");
            let _ = fs::remove_dir_all(&dir);
        }
        Ok(())
    }

    /// Card P3-04 (T9c): a background child that inherited stdout keeps the
    /// pipe open after the direct child is killed; capture still returns
    /// TimedOut within deadline + 500 ms (the reader threads are not joined).
    #[test]
    fn capture_times_out_when_a_child_keeps_stdout_open() -> std::io::Result<()> {
        let dir = temp_dir("inherited-stdout");
        let pid_file = dir.join("bg.pid");
        let script = format!("#!/bin/sh\nsleep 30 &\necho $! > {}\nexec sleep 30\n", quote(&pid_file));
        let tmux = fake_tmux(&dir, &script);
        let pty = pty_for(&dir, 80, tmux);
        let started = Instant::now();
        let deadline = started + Duration::from_millis(300);
        let err = capture(&pty, 0, deadline).expect_err("must time out");
        let elapsed = started.elapsed();
        if let Ok(text) = fs::read_to_string(&pid_file)
            && let Ok(pid) = text.trim().parse::<i32>()
        {
            let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::Signal::SIGKILL);
        }
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(elapsed <= Duration::from_millis(300 + 500), "capture took {elapsed:?}, deadline + 500 ms is 800 ms");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
