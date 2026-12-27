//! Process identity and process groups on macOS (ADR-0025), through libproc.
//!
//! A start time is wall-clock microseconds as the kernel recorded them at
//! fork. The kernel never changes it, so with the pid it names one process,
//! also across restarts of the machine.

use std::time::Instant;

use nix::errno::Errno;
use nix::libc;

/// What the kernel says about `pid`, zombies included. `ESRCH`: it has gone.
fn info(pid: u32) -> Result<libc::proc_bsdinfo, Errno> {
    let raw = i32::try_from(pid).map_err(|_| Errno::ESRCH)?;
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    Errno::clear();
    #[allow(unsafe_code)]
    // SAFETY: the kernel writes at most `size` bytes into `info`, which is
    // that large and lives through the call. Argument 1 includes zombies.
    let n = unsafe { libc::proc_pidinfo(raw, libc::PROC_PIDTBSDINFO, 1, info.as_mut_ptr().cast(), size) };
    if n != size {
        return Err(Errno::last());
    }
    #[allow(unsafe_code)]
    // SAFETY: zeroed at first and then filled completely; every field is a
    // plain integer or an array of them, so any bytes are a valid value.
    Ok(unsafe { info.assume_init() })
}

fn started(info: &libc::proc_bsdinfo) -> u64 {
    info.pbi_start_tvsec.saturating_mul(1_000_000).saturating_add(info.pbi_start_tvusec)
}

/// Process start time in microseconds since the epoch, or `None` if the
/// process does not exist or is a zombie.
pub fn start_time(pid: u32) -> Option<u64> {
    info(pid).ok().filter(|i| i.pbi_status != libc::SZOMB).map(|i| started(&i))
}

/// An unreaped zombie still reserves its process group ID (spec §12.2).
pub fn leader_start(pid: u32) -> Option<u64> {
    info(pid).ok().map(|i| started(&i))
}

/// `waitid` for child `pid` with `WEXITED | WNOWAIT | flags`: whether it has
/// exited. (nix has no `waitid` on macOS.)
fn exited(pid: u32, flags: libc::c_int) -> Result<bool, Errno> {
    let id = libc::id_t::try_from(pid).map_err(|_| Errno::ECHILD)?;
    let mut status = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    #[allow(unsafe_code)]
    // SAFETY: waitid writes one siginfo_t into `status`, which lives through
    // the call; with WNOWAIT it leaves the child as it is.
    let r = unsafe { libc::waitid(libc::P_PID, id, status.as_mut_ptr(), libc::WEXITED | libc::WNOWAIT | flags) };
    Errno::result(r)?;
    #[allow(unsafe_code)]
    // SAFETY: zeroed at first; siginfo_t holds integers and pointers that
    // are never followed here, so any bytes are a valid value.
    let status = unsafe { status.assume_init() };
    // With WNOHANG and a child that still runs nothing is filled in.
    Ok(status.si_signo == libc::SIGCHLD)
}

/// Block until child `pid` has exited, without reaping it. While it stays a
/// zombie its pid, and so its process group id, cannot be reused, which makes
/// signalling the group race-free (review R-00 #2).
pub fn wait_exit_unreaped(pid: u32) -> std::io::Result<()> {
    loop {
        match exited(pid, 0) {
            Ok(_) => return Ok(()),
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

/// True only if the kernel reports that child `pid` has exited. Errors count
/// as still running, so a failing call never disarms the timeout.
pub fn child_exited(pid: u32) -> bool {
    exited(pid, libc::WNOHANG).unwrap_or(false)
}

/// Live (non-zombie) members of the process group `pgid`; `None` if there is
/// no result before `deadline` (spec §12.10: never to be read as empty).
pub fn group_members(pgid: u32, deadline: Instant) -> Option<Vec<u32>> {
    let raw = i32::try_from(pgid).ok()?;
    let mut pids: Vec<libc::pid_t> = vec![0; 256];
    let found = loop {
        if Instant::now() >= deadline {
            return None;
        }
        let bytes = libc::c_int::try_from(pids.len() * size_of::<libc::pid_t>()).ok()?;
        Errno::clear();
        #[allow(unsafe_code)]
        // SAFETY: the kernel writes at most `bytes` bytes of pids into
        // `pids`, which is that large and lives through the call.
        let n = unsafe { libc::proc_listpgrppids(raw, pids.as_mut_ptr().cast(), bytes) };
        // Zero stands for an empty group and for an error.
        if n < 0 || (n == 0 && Errno::last_raw() != 0) {
            return None;
        }
        let n = usize::try_from(n).ok()?;
        if n < pids.len() {
            break n;
        }
        // Full: there may be more.
        pids.resize(pids.len() * 2, 0);
    };
    let mut members = Vec::new();
    for &pid in &pids[..found] {
        let Ok(pid) = u32::try_from(pid) else { continue };
        match info(pid) {
            Err(Errno::ESRCH) => {}
            Ok(i) if i.pbi_status == libc::SZOMB || i.pbi_pgid != pgid => {}
            // Listed but not readable: count it rather than lose it.
            Ok(_) | Err(_) => members.push(pid),
        }
    }
    (Instant::now() < deadline).then_some(members)
}

/// `Some(true)` while at least one live process belongs to process group
/// `pgid`; `None` is no result.
pub fn group_alive(pgid: u32, deadline: Instant) -> Option<bool> {
    group_members(pgid, deadline).map(|m| !m.is_empty())
}

/// `Some(n)` live members of process group `pgid` (0 = confirmed empty), or
/// `None` without a result.
pub fn count_group_members(pgid: u32, deadline: Instant) -> Option<u32> {
    group_members(pgid, deadline).map(|m| m.len() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::time::Duration;

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn own_process_is_alive_under_its_start_time_only() {
        let me = std::process::id();
        let start = start_time(me);
        assert!(start.is_some_and(|s| s > 1_600_000_000_000_000), "{start:?}");
        assert_eq!(leader_start(me), start);
        assert!(crate::proc::same_process_alive(me, start.unwrap_or(0)));
        assert!(!crate::proc::same_process_alive(me, start.unwrap_or(0) + 1));
        assert_eq!(start_time(u32::MAX), None);
    }

    /// An exited, unreaped child is no live process and no group member, but
    /// still proves who leads the group; after the reap nothing is left.
    #[test]
    fn a_zombie_keeps_its_identity_until_it_is_reaped() -> std::io::Result<()> {
        let mut child = Command::new("/bin/sleep").arg("0.3").process_group(0).spawn()?;
        let pid = child.id();
        let start = start_time(pid);
        assert!(start.is_some());
        assert!(!child_exited(pid));
        assert_eq!(group_members(pid, soon()), Some(vec![pid]));
        wait_exit_unreaped(pid)?;
        assert!(child_exited(pid));
        assert_eq!(start_time(pid), None);
        assert_eq!(leader_start(pid), start);
        assert_eq!(count_group_members(pid, soon()), Some(0));
        assert!(child.wait()?.success());
        assert_eq!(leader_start(pid), None);
        assert_eq!(group_alive(pid, soon()), Some(false));
        assert!(wait_exit_unreaped(pid).is_err());
        assert!(!child_exited(pid));
        Ok(())
    }

    #[test]
    fn background_processes_count_as_members() -> std::io::Result<()> {
        let mut child = Command::new("/bin/sh").args(["-c", "sleep 30 & exit 0"]).process_group(0).spawn()?;
        let pgid = child.id();
        wait_exit_unreaped(pgid)?;
        assert_eq!(count_group_members(pgid, soon()), Some(1));
        crate::proc::signal_group(pgid, crate::proc::ych_signal::Sig::Kill)?;
        let end = soon();
        while group_alive(pgid, soon()) != Some(false) {
            assert!(Instant::now() < end, "still alive");
            std::thread::sleep(Duration::from_millis(10));
        }
        child.wait()?;
        Ok(())
    }

    #[test]
    fn a_passed_deadline_is_no_result() {
        assert_eq!(group_alive(std::process::id(), Instant::now()), None);
    }
}
