//! Process liveness and signalling.
//!
//! A pid alone is not an identity: it can be reused. We always pair it with
//! the process start time (Linux: field 22 of `/proc/<pid>/stat`;
//! macOS: libproc, see `proc/macos.rs`).

#[cfg(not(target_os = "macos"))]
use std::time::Instant;

#[cfg(target_os = "linux")]
mod session;
#[cfg(target_os = "linux")]
pub use session::*;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

/// Process start time in clock ticks since boot, or `None` if the process does
/// not exist or is a zombie.
#[cfg(target_os = "linux")]
pub fn start_time(pid: u32) -> Option<u64> {
    read_start(pid, false)
}

/// Fields after `comm` (field 2) as ASCII tokens. `comm` may contain spaces,
/// parentheses and non-UTF-8 bytes, so it is skipped as bytes between the
/// first `(` and the last `)` and only the fields after that are decoded
/// (PR #48 ruling 6-1).
#[cfg(target_os = "linux")]
fn stat_fields(bytes: &[u8]) -> Option<std::str::SplitAsciiWhitespace<'_>> {
    let open = bytes.iter().position(|&b| b == b'(')?;
    let close = bytes.iter().rposition(|&b| b == b')')?;
    if close < open {
        return None;
    }
    let rest = std::str::from_utf8(&bytes[close + 1..]).ok()?;
    Some(rest.split_ascii_whitespace())
}

#[cfg(target_os = "linux")]
fn read_start(pid: u32, allow_zombie: bool) -> Option<u64> {
    // comm (field 2) may contain spaces, parentheses and non-UTF-8 bytes;
    // fields resume after the last ')' (PR #48 ruling 6-1: bytes, not str).
    let bytes = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let mut fields = stat_fields(&bytes)?;
    let state = fields.next()?; // field 3
    if (!allow_zombie && state == "Z") || state == "X" {
        return None;
    }
    fields.nth(18)?.parse().ok() // field 22
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn start_time(_pid: u32) -> Option<u64> {
    None
}

/// An unreaped zombie still reserves its process group ID (spec §12.2).
#[cfg(target_os = "linux")]
pub fn leader_start(pid: u32) -> Option<u64> {
    read_start(pid, true)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn leader_start(_pid: u32) -> Option<u64> {
    None
}

/// True if `pid` is running and is the same process that had `start`.
pub fn same_process_alive(pid: u32, start: u64) -> bool {
    start_time(pid) == Some(start)
}

#[cfg(unix)]
pub fn signal_group(pgid: u32, sig: ych_signal::Sig) -> std::io::Result<()> {
    use nix::sys::signal::{Signal, killpg};
    use nix::unistd::Pid;
    let s = match sig {
        ych_signal::Sig::Int => Signal::SIGINT,
        ych_signal::Sig::Term => Signal::SIGTERM,
        ych_signal::Sig::Kill => Signal::SIGKILL,
        ych_signal::Sig::Hup => Signal::SIGHUP,
    };
    let pgid = i32::try_from(pgid).map_err(std::io::Error::other)?;
    // killpg(0) targets the caller's own group and 1 is init's (review R-00 #4).
    if pgid <= 1 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("refusing to signal group {pgid}")));
    }
    killpg(Pid::from_raw(pgid), s).map_err(std::io::Error::from)
}

/// Block until child `pid` has exited, without reaping it. While it stays a
/// zombie its pid, and so its process group id, cannot be reused, which makes
/// signalling the group race-free (review R-00 #2).
#[cfg(target_os = "linux")]
pub fn wait_exit_unreaped(pid: u32) -> std::io::Result<()> {
    use nix::errno::Errno;
    use nix::sys::wait::{Id, WaitPidFlag, waitid};
    let pid = nix::unistd::Pid::from_raw(i32::try_from(pid).map_err(std::io::Error::other)?);
    loop {
        match waitid(Id::Pid(pid), WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT) {
            Ok(_) => return Ok(()),
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

/// True only if waitid reports that child `pid` has exited. Errors count as
/// still running, so a failing syscall never disarms the timeout; the caller
/// (the shim's timer) checks under the lock that guards reaping.
#[cfg(target_os = "linux")]
pub fn child_exited(pid: u32) -> bool {
    use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid};
    let Ok(raw) = i32::try_from(pid) else { return false };
    let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT | WaitPidFlag::WNOHANG;
    matches!(waitid(Id::Pid(nix::unistd::Pid::from_raw(raw)), flags), Ok(status) if status != WaitStatus::StillAlive)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn wait_exit_unreaped(_pid: u32) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn child_exited(_pid: u32) -> bool {
    false
}

/// Fields 3–8 of `/proc/<pid>/stat` (W0-04, for P3-03 and P3-04).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    pub state: char,
    pub ppid: u32,
    pub pgrp: u32,
    /// Session id (field 6).
    pub session: u32,
    /// Foreground process group of the controlling terminal (field 8); `None` without one.
    pub tpgid: Option<u32>,
}

/// Reading or parsing `/proc/<pid>/stat` failed for a reason other than
/// "the process has gone" (PR #48 ruling 6-1): the scan has no result, not
/// an empty list.
#[cfg(target_os = "linux")]
fn process_gone(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(nix::libc::ESRCH)
}

/// An identity probe (`getpgid`/`getsid`) failing with `ESRCH` means the pid
/// has gone. Unlike [`process_gone`], any other error (even `ENOENT` or
/// `ErrorKind::NotFound`) is not a gone pid: it leaves the scan without a
/// result (card P3-09, PR #48 round 8 low item).
#[cfg(target_os = "linux")]
fn probe_gone(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(nix::libc::ESRCH)
}

/// Reading `/proc/<pid>/stat` was denied (`EACCES`/`EPERM`): with
/// `hidepid=1` another user's stat is unreadable, but `getpgid`/`getsid`
/// still work (PR #48 final ruling M1(a)).
#[cfg(target_os = "linux")]
fn access_denied(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(nix::libc::EACCES) | Some(nix::libc::EPERM))
        || e.kind() == std::io::ErrorKind::PermissionDenied
}

/// `getpgid(pid)` as an injectable identity probe for scans (PR #48 final
/// ruling M1(a)).
#[cfg(target_os = "linux")]
fn pgid_of(pid: u32) -> std::io::Result<u32> {
    let raw = i32::try_from(pid).map_err(std::io::Error::other)?;
    nix::unistd::getpgid(Some(nix::unistd::Pid::from_raw(raw))).map(|p| p.as_raw() as u32).map_err(std::io::Error::from)
}

/// `getsid(pid)` as an injectable identity probe for scans (PR #48 final
/// ruling M1(a)).
#[cfg(target_os = "linux")]
fn sid_of(pid: u32) -> std::io::Result<u32> {
    let raw = i32::try_from(pid).map_err(std::io::Error::other)?;
    nix::unistd::getsid(Some(nix::unistd::Pid::from_raw(raw))).map(|p| p.as_raw() as u32).map_err(std::io::Error::from)
}

/// What a bounded `/proc` scan selects.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanTarget {
    Group(u32),
    Session(u32),
}

#[cfg(target_os = "linux")]
impl ScanTarget {
    /// Group or session id this target matches.
    fn id(self) -> u32 {
        match self {
            Self::Group(pgid) => pgid,
            Self::Session(sid) => sid,
        }
    }

    fn matches(self, st: &Stat) -> bool {
        match self {
            Self::Group(pgid) => st.pgrp == pgid,
            Self::Session(sid) => st.session == sid,
        }
    }
}

/// Read one process's stat (PR #48 ruling 6-1). Only `NotFound`/`ESRCH`
/// mean the pid has gone; permission, IO and malformed-stat errors stay
/// errors, so a bounded scan can tell "no result" from "no members".
#[cfg(target_os = "linux")]
fn read_stat(pid: u32) -> std::io::Result<Stat> {
    let bytes = std::fs::read(format!("/proc/{pid}/stat"))?;
    parse_stat(&bytes).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("/proc/{pid}/stat: malformed stat"))
    })
}

/// Parse `/proc/<pid>/stat` bytes into fields 3–8 (PR #48 ruling 6-1): the
/// comm between the first `(` and the last `)` is skipped as bytes, so
/// truncated or invalid UTF-8 bytes in comm are not an error.
#[cfg(target_os = "linux")]
fn parse_stat(bytes: &[u8]) -> Option<Stat> {
    let mut fields = stat_fields(bytes)?;
    let state_field = fields.next()?; // field 3
    let mut chars = state_field.chars();
    let state = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    let ppid = fields.next()?.parse().ok()?;
    let pgrp = fields.next()?.parse().ok()?;
    let session = fields.next()?.parse().ok()?;
    let _tty_nr = fields.next()?;
    let tpgid = fields.next()?.parse::<i64>().ok()?;
    Some(Stat { state, ppid, pgrp, session, tpgid: u32::try_from(tpgid).ok().filter(|&t| t > 0) })
}

/// Fields 3–8 of `/proc/<pid>/stat` (W0-04, for P3-03 and P3-04); `None`
/// if the process has gone or the file cannot be read or parsed.
#[cfg(target_os = "linux")]
pub fn stat(pid: u32) -> Option<Stat> {
    read_stat(pid).ok()
}

/// Outcome of a bounded `/proc` scan (spec §12.10, PR #48 rulings 4-4,
/// 5-1, 6-1, 6-3): `Some(members)` is a complete result — `Some(vec![])`
/// means the scan finished before `deadline` and found none — and `None`
/// means the deadline passed or a read failed (no result; callers must not
/// read it as empty).
///
/// Live (non-zombie) processes whose stat matches `target`, in /proc order.
/// `/proc` is streamed straight from the `read_dir` iterator (never
/// collected first), and the deadline is checked at the start, every 64
/// entries and once more before returning, so a slow directory stops
/// mid-iteration and expiry during the last batch discards the collected
/// matches (PR #48 rulings 5-3, 6-3).
#[cfg(target_os = "linux")]
fn live_matching(target: ScanTarget, deadline: Instant) -> Option<Vec<u32>> {
    live_matching_with(
        || {
            let dir = std::fs::read_dir("/proc")?;
            let entries: Box<dyn Iterator<Item = std::io::Result<std::ffi::OsString>>> =
                Box::new(dir.map(|e| e.map(|e| e.file_name())));
            Ok(entries)
        },
        read_stat,
        target,
        pgid_of,
        sid_of,
        deadline,
        Instant::now,
    )
}

/// [`live_matching`] with injectable directory iterator, stat reader,
/// identity probes (`pgid_of`/`sid_of`) and clock, so tests can check
/// mid-iteration expiry, a failing entry/read, an EACCES fallback and a
/// gone pid (PR #48 rulings 5-3, 6-1, 6-3 and final ruling M1(a)).
///
/// An entry error, a stat error other than `NotFound`/`ESRCH` or a
/// permission error resolved by `pgid_of`/`sid_of` (including a malformed
/// stat), or an unreadable `/proc` makes the whole scan `None`, never
/// `Some(vec![])`. A pid that has gone (`NotFound`/`ESRCH`) is skipped and
/// the rest of the scan continues.
///
/// When the stat read is denied (`EACCES`/`EPERM`, as with `hidepid=1` for
/// another user's process) the scan asks `pgid_of(pid)` or `sid_of(pid)`
/// instead: `ESRCH` skips the pid (gone), a different id skips it (not a
/// member), the target's id counts it as a live member, and any other
/// error (including `ENOENT` or `ErrorKind::NotFound`) leaves the scan
/// without a result (`None`). The process state is
/// unreadable on this path, so a zombie in the group/session is counted
/// as a live member (known limitation).
#[cfg(target_os = "linux")]
fn live_matching_with<I>(
    entries: impl FnOnce() -> std::io::Result<I>,
    read: impl Fn(u32) -> std::io::Result<Stat>,
    target: ScanTarget,
    pgid_of: impl Fn(u32) -> std::io::Result<u32>,
    sid_of: impl Fn(u32) -> std::io::Result<u32>,
    deadline: Instant,
    now: impl Fn() -> Instant,
) -> Option<Vec<u32>>
where
    I: Iterator<Item = std::io::Result<std::ffi::OsString>>,
{
    if now() >= deadline {
        return None;
    }
    let entries = entries().ok()?;
    let mut members = Vec::new();
    for (idx, entry) in entries.enumerate() {
        if idx % 64 == 0 && now() >= deadline {
            return None;
        }
        let name = entry.ok()?;
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let st = match read(pid) {
            Ok(st) => st,
            Err(e) if process_gone(&e) => continue,
            Err(e) if access_denied(&e) => {
                let found = match target {
                    ScanTarget::Group(_) => pgid_of(pid),
                    ScanTarget::Session(_) => sid_of(pid),
                };
                match found {
                    Ok(id) if id == target.id() => members.push(pid),
                    Ok(_) => {}
                    Err(e) if probe_gone(&e) => continue,
                    Err(_) => return None,
                }
                continue;
            }
            Err(_) => return None,
        };
        if st.state != 'Z' && st.state != 'X' && target.matches(&st) {
            members.push(pid);
        }
    }
    if now() >= deadline {
        return None;
    }
    Some(members)
}

/// Live (non-zombie) members of the process group `pgid`; `None` if the
/// scan did not finish before `deadline` (P3-03's probe; PR #48 rulings
/// 4-4, 5-1).
#[cfg(target_os = "linux")]
pub fn group_members(pgid: u32, deadline: Instant) -> Option<Vec<u32>> {
    live_matching(ScanTarget::Group(pgid), deadline)
}

/// Live (non-zombie) processes whose session id is `sid`; `None` if the
/// scan did not finish before `deadline`. The id alone does not prove they
/// belong to a given job (see [`PidFd`]; spec §12.12).
#[cfg(target_os = "linux")]
pub fn session_members(sid: u32, deadline: Instant) -> Option<Vec<u32>> {
    live_matching(ScanTarget::Session(sid), deadline)
}

/// A pidfd (Linux ≥ 5.3). It names one process for as long as it is open,
/// so signals sent through it never reach another process. It does **not**
/// reserve the numeric pid: once the process is reaped and nothing else holds
/// the number (as a process group or session id), the kernel may reuse it.
/// Telling the members of a terminal job's session apart therefore needs an
/// anchor that still holds the session id (spec §12.12 "Session identity",
/// card P3-09); this type only pins and signals.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct PidFd {
    fd: std::os::fd::OwnedFd,
    pid: u32,
}

#[cfg(target_os = "linux")]
impl PidFd {
    /// Open a pidfd for `pid`. With `start`, also check (after opening, so
    /// the check cannot race a reuse) that it is the process that started at
    /// `start`, zombie or not; a mismatch is `NotFound`.
    pub fn open(pid: u32, start: Option<u64>) -> std::io::Result<Self> {
        use std::os::fd::FromRawFd;
        let raw_pid = nix::libc::pid_t::try_from(pid).map_err(std::io::Error::other)?;
        #[allow(unsafe_code)]
        // SAFETY: pidfd_open takes a pid and flags and returns a new fd or -1;
        // no memory is passed. A non-negative result is an fd we now own.
        let fd = unsafe { nix::libc::syscall(nix::libc::SYS_pidfd_open, raw_pid, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        #[allow(unsafe_code)]
        // SAFETY: `fd` was just returned by the kernel and is owned by nobody else.
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as std::os::fd::RawFd) };
        let me = Self { fd, pid };
        if let Some(start) = start
            && read_start(pid, true) != Some(start)
        {
            return Err(std::io::ErrorKind::NotFound.into());
        }
        Ok(me)
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// True once the process this pidfd names has exited (zombie or already
    /// reaped): `poll(POLLIN, 0)` on the pidfd reports readable. This never
    /// looks at `/proc/<pid>` by number, which may already name a reused pid.
    pub fn exited(&self) -> bool {
        use std::os::fd::AsRawFd;
        let mut pfd = nix::libc::pollfd { fd: self.fd.as_raw_fd(), events: nix::libc::POLLIN, revents: 0 };
        #[allow(unsafe_code)]
        // SAFETY: `poll` reads and writes the single `pollfd` we own on the
        // stack (`nfds` is 1) and touches no other memory; a zero timeout
        // returns at once without blocking.
        let ready = unsafe { nix::libc::poll(&mut pfd, 1, 0) };
        ready > 0 && (pfd.revents & nix::libc::POLLIN) != 0
    }

    /// Send `sig` to exactly this process (pidfd_send_signal). `ESRCH`
    /// (already exited) is an error the caller may ignore.
    pub fn signal(&self, sig: ych_signal::Sig) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        #[allow(unsafe_code)]
        // SAFETY: pidfd_send_signal(fd, sig, NULL, 0): the info pointer is
        // null, which the kernel accepts; no memory is passed.
        let r = unsafe {
            nix::libc::syscall(
                nix::libc::SYS_pidfd_send_signal,
                self.fd.as_raw_fd(),
                ych_signal::raw(sig),
                std::ptr::null::<nix::libc::siginfo_t>(),
                0,
            )
        };
        if r < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
    }
}

/// Whether this kernel has pidfd_open (terminal jobs need it, spec §12.12).
#[cfg(target_os = "linux")]
pub fn pidfd_supported() -> bool {
    PidFd::open(std::process::id(), None).is_ok()
}

/// `Some(true)` while at least one live process belongs to process group
/// `pgid`, `Some(false)` if the scan finished before `deadline` and found
/// none, and `None` if the scan did not finish before `deadline` (no
/// result; step unmet).
#[cfg(target_os = "linux")]
pub fn group_alive(pgid: u32, deadline: Instant) -> Option<bool> {
    group_members(pgid, deadline).map(|m| !m.is_empty())
}

/// `Some(n)` live members of process group `pgid` (0 = confirmed empty),
/// or `None` if the scan did not finish before `deadline`.
#[cfg(target_os = "linux")]
pub fn count_group_members(pgid: u32, deadline: Instant) -> Option<u32> {
    group_members(pgid, deadline).map(|m| m.len() as u32)
}

/// `Some(true)` while at least one process belongs to process group `pgid`
/// (other Unix targets have no `/proc`; zombies are reaped by init). This
/// is a single `killpg(0)` check, so it always has a result.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn group_alive(pgid: u32, _deadline: Instant) -> Option<bool> {
    use nix::errno::Errno;
    use nix::sys::signal::killpg;
    use nix::unistd::Pid;
    let Ok(raw) = i32::try_from(pgid) else { return Some(false) };
    Some(matches!(killpg(Pid::from_raw(raw), None), Ok(()) | Err(Errno::EPERM)))
}

/// Best-effort count on other Unix targets: 1 if the group is alive, else 0.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn count_group_members(pgid: u32, deadline: Instant) -> Option<u32> {
    group_alive(pgid, deadline).map(u32::from)
}

#[cfg(not(unix))]
pub fn group_alive(_pgid: u32, _deadline: Instant) -> Option<bool> {
    Some(false)
}

#[cfg(not(unix))]
pub fn count_group_members(_pgid: u32, _deadline: Instant) -> Option<u32> {
    Some(0)
}

#[cfg(not(unix))]
pub fn signal_group(_pgid: u32, _sig: ych_signal::Sig) -> std::io::Result<()> {
    Err(std::io::Error::other("signals not supported on this platform yet (P4)"))
}

/// Signal names used across the platform layer.
pub mod ych_signal {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Sig {
        Int,
        Term,
        Kill,
        Hup,
    }

    /// The raw signal number of `sig`.
    #[cfg(unix)]
    pub fn raw(sig: Sig) -> i32 {
        use nix::sys::signal::Signal;
        match sig {
            Sig::Int => Signal::SIGINT as i32,
            Sig::Term => Signal::SIGTERM as i32,
            Sig::Kill => Signal::SIGKILL as i32,
            Sig::Hup => Signal::SIGHUP as i32,
        }
    }

    /// `SIGTERM` → `TERM`.
    #[cfg(unix)]
    pub fn name(raw: i32) -> String {
        match nix::sys::signal::Signal::try_from(raw) {
            Ok(s) => s.as_str().trim_start_matches("SIG").to_owned(),
            Err(_) => format!("SIG{raw}"),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn own_process_is_alive() {
        let me = std::process::id();
        let start = start_time(me);
        assert!(start.is_some());
        assert!(same_process_alive(me, start.unwrap_or(0)));
        assert!(!same_process_alive(me, start.unwrap_or(0) + 1));
    }

    fn live_soon() -> std::time::Instant {
        std::time::Instant::now() + std::time::Duration::from_secs(5)
    }

    fn fake_entries(pids: &[u32]) -> std::vec::IntoIter<std::io::Result<std::ffi::OsString>> {
        pids.iter().map(|p| Ok(std::ffi::OsString::from(p.to_string()))).collect::<Vec<_>>().into_iter()
    }

    fn fake_live() -> Stat {
        Stat { state: 'S', ppid: 1, pgrp: 7, session: 7, tpgid: None }
    }

    fn no_identity(_pid: u32) -> std::io::Result<u32> {
        Ok(0)
    }

    fn denied() -> std::io::Error {
        std::io::Error::from_raw_os_error(nix::libc::EACCES)
    }

    #[test]
    fn session_and_group_members() {
        let me = std::process::id();
        let st = stat(me).expect("own stat");
        let group = group_members(st.pgrp, live_soon()).expect("group scan within deadline");
        assert!(group.contains(&me));
        let session = session_members(st.session, live_soon()).expect("session scan within deadline");
        assert!(session.contains(&me));
        // No live process has pid u32::MAX, so neither does such a group or session.
        assert_eq!(group_members(u32::MAX, live_soon()), Some(Vec::new()));
        assert_eq!(session_members(u32::MAX, live_soon()), Some(Vec::new()));
        assert!(stat(u32::MAX).is_none());
    }

    /// A complete scan that found nothing is a result (`Some`), distinct from
    /// a scan that did not finish (`None`, PR #48 ruling 5-1).
    #[test]
    fn confirmed_empty_scan_is_some_zero() {
        assert_eq!(group_members(u32::MAX, live_soon()), Some(Vec::new()));
        assert_eq!(group_alive(u32::MAX, live_soon()), Some(false));
        assert_eq!(count_group_members(u32::MAX, live_soon()), Some(0));
    }

    /// PR #48 rulings 4-4 and 5-1: an expired deadline yields no result at once.
    #[test]
    fn expired_deadline_scan_has_no_result_and_is_fast() {
        let started = std::time::Instant::now();
        let expired = started - std::time::Duration::from_millis(1);
        let me = std::process::id();
        assert_eq!(group_members(me, expired), None);
        assert_eq!(session_members(me, expired), None);
        assert_eq!(group_alive(me, expired), None);
        assert_eq!(count_group_members(me, expired), None);
        assert_eq!(live_matching(ScanTarget::Group(me), expired), None);
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_millis(50), "expired scan took {elapsed:?}");
    }

    /// PR #48 ruling 5-3: expiry inside the last batch (at the check before
    /// the result is returned) discards matches that were already collected;
    /// expiry during the scan does the same.
    #[test]
    fn mid_scan_expiry_discards_collected_matches() {
        use std::cell::Cell;
        use std::time::{Duration, Instant};
        let base = Instant::now();
        let deadline = base + Duration::from_secs(5);
        let expired = base + Duration::from_secs(6);
        let me = std::process::id();
        // 100 entries (batch checks at index 0 and 64, the second being the
        // last batch); every entry's stat matches the pick.
        let entries = || Ok(fake_entries(&[me; 100]));
        let read = |_| Ok(fake_live());

        // With a fresh clock the same target returns all 100 matches.
        let all = live_matching_with(entries, read, ScanTarget::Group(7), no_identity, no_identity, deadline, || base)
            .expect("fresh scan");
        assert_eq!(all.len(), 100);

        // Fresh at the start and at both batch checks, expired at the check
        // before the result is returned (after the last batch): the matches
        // collected in both batches are discarded.
        let calls = Cell::new(0usize);
        let late_at_return =
            live_matching_with(entries, read, ScanTarget::Group(7), no_identity, no_identity, deadline, || {
                calls.set(calls.get() + 1);
                if calls.get() <= 3 { base } else { expired }
            });
        assert_eq!(late_at_return, None);
        assert_eq!(calls.get(), 4, "start, batch 0 check, batch 1 check, final check");

        // Expired at the second (last) batch check: the matches already
        // collected from the first batch are discarded there too.
        let calls = Cell::new(0usize);
        let late_mid_scan =
            live_matching_with(entries, read, ScanTarget::Group(7), no_identity, no_identity, deadline, || {
                calls.set(calls.get() + 1);
                if calls.get() <= 2 { base } else { expired }
            });
        assert_eq!(late_mid_scan, None);
        assert_eq!(calls.get(), 3, "start, batch 0 check, batch 1 check");
    }

    /// PR #48 ruling 6-3: `/proc` is streamed straight from the directory
    /// iterator, not collected before the scan; when the clock crosses the
    /// deadline after the 10th entry, iteration is abandoned at the next
    /// 64-entry check (mid-iteration) instead of reading every entry.
    #[test]
    fn directory_iteration_stops_mid_way_on_expiry() {
        use std::cell::Cell;
        use std::time::{Duration, Instant};
        let base = Instant::now();
        let deadline = base + Duration::from_secs(5);
        let expired = base + Duration::from_secs(6);
        let pulls = Cell::new(0usize);
        let counted = &pulls;
        let entries = || {
            Ok::<_, std::io::Error>((0..200u32).map(move |i| {
                counted.set(counted.get() + 1);
                Ok::<_, std::io::Error>(std::ffi::OsString::from((10_000 + i).to_string()))
            }))
        };
        let found = live_matching_with(
            entries,
            |_| Ok(fake_live()),
            ScanTarget::Group(7),
            no_identity,
            no_identity,
            deadline,
            || if pulls.get() >= 10 { expired } else { base },
        );
        assert_eq!(found, None);
        assert_eq!(pulls.get(), 65, "aborted at the index-64 batch check; the rest of /proc was never pulled");
    }

    /// PR #48 ruling 6-1(a): comm is the bytes between the first `(`
    /// and the last `)`; truncated non-UTF-8 bytes in comm are not an error
    /// and the process still matches.
    #[test]
    fn stat_with_non_utf8_comm_still_matches_members() {
        let fixture: &[u8] = b"4242 (bad\xff\xfe) (x) S 10 20 30 0 40 0 0\n";
        let st = parse_stat(fixture).expect("non-UTF-8 comm must parse");
        assert_eq!(st, Stat { state: 'S', ppid: 10, pgrp: 20, session: 30, tpgid: Some(40) });
        let found = live_matching_with(
            || Ok(fake_entries(&[4242])),
            |pid| {
                assert_eq!(pid, 4242);
                parse_stat(fixture).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "fixture parse"))
            },
            ScanTarget::Group(20),
            no_identity,
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(found, Some(vec![4242]));
    }

    /// PR #48 rulings 6-1 and final ruling M1(a): a stat read failure other
    /// than "process gone" or a permission error resolved by `getpgid`
    /// (IO, malformed) gives the scan no result (`None`), never
    /// a confirmed empty list; a directory entry or directory error does the
    /// same.
    #[test]
    fn stat_read_failure_is_no_result_not_empty() {
        let io_failure =
            |_pid: u32| -> std::io::Result<Stat> { Err(std::io::Error::from_raw_os_error(nix::libc::EIO)) };
        let found = live_matching_with(
            || Ok(fake_entries(&[1234])),
            io_failure,
            ScanTarget::Group(7),
            no_identity,
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(found, None, "an I/O read error is no result, not an empty group");
        let malformed = live_matching_with(
            || Ok(fake_entries(&[1234])),
            |_| {
                parse_stat(b"not a proc stat")
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed stat"))
            },
            ScanTarget::Group(7),
            no_identity,
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(malformed, None, "a malformed stat is no result, not skipped");
        let entry_error = live_matching_with(
            || {
                Ok::<_, std::io::Error>(
                    vec![Err::<std::ffi::OsString, _>(std::io::Error::from(std::io::ErrorKind::PermissionDenied))]
                        .into_iter(),
                )
            },
            |_| Ok(fake_live()),
            ScanTarget::Group(7),
            no_identity,
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(entry_error, None, "a directory entry error is no result");
        let dir_error = live_matching_with(
            || {
                Err::<std::vec::IntoIter<std::io::Result<std::ffi::OsString>>, _>(std::io::Error::from(
                    std::io::ErrorKind::PermissionDenied,
                ))
            },
            |_| Ok(fake_live()),
            ScanTarget::Group(7),
            no_identity,
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(dir_error, None, "an unreadable /proc is no result");
    }

    /// PR #48 ruling 6-1(c): `NotFound`/ESRCH means that pid has gone; it is
    /// skipped and the remaining members are returned normally.
    #[test]
    fn gone_pid_is_skipped_and_rest_are_returned() {
        assert!(process_gone(&read_stat(u32::MAX).expect_err("no such pid")));
        let found = live_matching_with(
            || Ok(fake_entries(&[101, 202, 303])),
            |pid| {
                if pid == 202 {
                    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
                } else {
                    Ok(Stat { state: 'S', ppid: 1, pgrp: 7, session: 7, tpgid: None })
                }
            },
            ScanTarget::Group(7),
            no_identity,
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(found, Some(vec![101, 303]));
    }

    /// PR #48 final ruling M1(a): an EACCES/EPERM stat read (hidepid=1)
    /// falls back to `getpgid`; a process in the scanned group is a live
    /// member.
    #[test]
    fn eacces_same_group_is_counted_as_member() {
        let found = live_matching_with(
            || Ok(fake_entries(&[1234, 4321])),
            |_| Err(denied()),
            ScanTarget::Group(7),
            |pid| Ok(if pid == 1234 { 7 } else { 9 }),
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(found, Some(vec![1234]), "EACCES with the target pgid still counts as a live member");
        let eperm = live_matching_with(
            || Ok(fake_entries(&[4321])),
            |_| Err(std::io::Error::from_raw_os_error(nix::libc::EPERM)),
            ScanTarget::Group(7),
            |_| Ok(7),
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(eperm, Some(vec![4321]), "EPERM falls back to getpgid too");
        let portable_kind = live_matching_with(
            || Ok(fake_entries(&[4321])),
            |_| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            ScanTarget::Group(7),
            |_| Ok(7),
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(portable_kind, Some(vec![4321]), "PermissionDenied kind falls back to getpgid too");
    }

    /// PR #48 final ruling M1(a): an EACCES stat read with a different
    /// pgid is not a member and is skipped, leaving a confirmed empty scan.
    #[test]
    fn eacces_different_group_is_skipped() {
        let found = live_matching_with(
            || Ok(fake_entries(&[1234, 4321])),
            |_| Err(denied()),
            ScanTarget::Group(7),
            |_| Ok(9),
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(found, Some(Vec::new()), "different pgid is not a member");
    }

    /// PR #48 final ruling M1(a): if the `getpgid` fallback fails with an
    /// error other than `ESRCH`, the scan has no result (`None`), never a
    /// confirmed empty list.
    #[test]
    fn eacces_getpgid_failure_is_no_result() {
        let found = live_matching_with(
            || Ok(fake_entries(&[1234])),
            |_| Err(denied()),
            ScanTarget::Group(7),
            |_| Err(std::io::Error::from_raw_os_error(nix::libc::EIO)),
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(found, None, "a failing getpgid leaves the scan without a result");
    }

    /// PR #48 final ruling M1(a): a session scan uses `getsid` on EACCES
    /// (same sid counts, different sid skips, ESRCH skips as gone).
    #[test]
    fn eacces_session_scan_uses_getsid() {
        let found = live_matching_with(
            || Ok(fake_entries(&[101, 202, 303])),
            |_| Err(denied()),
            ScanTarget::Session(55),
            |_| Ok(0),
            |pid| {
                Ok(match pid {
                    101 | 303 => 55,
                    202 => 66,
                    _ => 0,
                })
            },
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(found, Some(vec![101, 303]));
        let gone = live_matching_with(
            || Ok(fake_entries(&[101])),
            |_| Err(denied()),
            ScanTarget::Session(55),
            no_identity,
            |_| Err(std::io::Error::from_raw_os_error(nix::libc::ESRCH)),
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(gone, Some(Vec::new()), "ESRCH from getsid means the pid is gone and skipped");
    }

    /// Card P3-09 (PR #48 round 8 low item): after an `EACCES` stat read the
    /// `getpgid`/`getsid` probe skips the pid only on `ESRCH`. Any other probe
    /// error — including a raw `ENOENT` or `ErrorKind::NotFound` — leaves the
    /// whole scan without a result (`None`), never `Some(vec![])`. A stat read
    /// itself that is `NotFound`/`ESRCH` still skips the pid.
    #[test]
    fn eacces_probe_only_esrch_skips() {
        for target in [ScanTarget::Group(7), ScanTarget::Session(55)] {
            let enoent = live_matching_with(
                || Ok(fake_entries(&[1234])),
                |_| Err(denied()),
                target,
                |_| Err(std::io::Error::from_raw_os_error(nix::libc::ENOENT)),
                |_| Err(std::io::Error::from_raw_os_error(nix::libc::ENOENT)),
                live_soon(),
                std::time::Instant::now,
            );
            assert_eq!(enoent, None, "ENOENT from the probe is no result, not a skip");
            let not_found = live_matching_with(
                || Ok(fake_entries(&[1234])),
                |_| Err(denied()),
                target,
                |_| Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
                |_| Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
                live_soon(),
                std::time::Instant::now,
            );
            assert_eq!(not_found, None, "NotFound from the probe is no result, not a skip");
        }
        let esrch = live_matching_with(
            || Ok(fake_entries(&[101, 202])),
            |pid| if pid == 101 { Err(denied()) } else { Ok(fake_live()) },
            ScanTarget::Group(7),
            |_| Err(std::io::Error::from_raw_os_error(nix::libc::ESRCH)),
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(esrch, Some(vec![202]), "ESRCH from the probe skips the pid and the scan continues");
        let stat_gone = live_matching_with(
            || Ok(fake_entries(&[101, 202, 303])),
            |pid| match pid {
                101 => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
                202 => Err(std::io::Error::from_raw_os_error(nix::libc::ESRCH)),
                _ => Ok(fake_live()),
            },
            ScanTarget::Group(7),
            no_identity,
            no_identity,
            live_soon(),
            std::time::Instant::now,
        );
        assert_eq!(stat_gone, Some(vec![303]), "a stat read that is NotFound/ESRCH still skips");
    }

    #[test]
    fn pidfd_pins_and_signals_one_process() -> std::io::Result<()> {
        assert!(pidfd_supported(), "this kernel lacks pidfd_open (Linux >= 5.3 needed)");
        let mut child = std::process::Command::new("sleep").arg("30").spawn()?;
        let pid = child.id();
        let start = start_time(pid);
        assert!(PidFd::open(pid, start.map(|s| s + 1)).is_err(), "wrong start time is refused");
        let fd = PidFd::open(pid, start)?;
        fd.signal(ych_signal::Sig::Term)?;
        let status = child.wait()?;
        assert_eq!(std::os::unix::process::ExitStatusExt::signal(&status), Some(15));
        Ok(())
    }

    #[test]
    fn own_group_has_live_members() {
        let Some(Stat { pgrp: pgid, .. }) = stat(std::process::id()) else {
            panic!("cannot read own /proc stat");
        };
        assert_eq!(group_alive(pgid, live_soon()), Some(true));
        assert!(count_group_members(pgid, live_soon()).is_some_and(|n| n >= 1));
    }
}
