//! Linux probe for `awaiting_input` (spec §12.10 3(b)). Card P3-03.
//! Reads `/proc/<pid>/syscall`, `/proc/<pid>/fd/<n>` and `/proc/<pid>/stat`
//! of the job's processes; any read error counts as "not blocked" for that
//! process.

use std::time::Instant;

use crate::PidInfo;

#[cfg(target_arch = "x86_64")]
const READ_SYSCALLS: &[i64] = &[0, 17, 19, 295, 327];
#[cfg(target_arch = "aarch64")]
const READ_SYSCALLS: &[i64] = &[63, 65, 67, 69, 286];
/// Selection-class calls that block on a terminal's input (§12.10 3(b)).
#[cfg(target_arch = "x86_64")]
const SELECT_SYSCALLS: &[i64] = &[7, 23, 232, 270, 271, 281, 441];
#[cfg(target_arch = "aarch64")]
const SELECT_SYSCALLS: &[i64] = &[22, 72, 73, 441];

/// See [`crate::os::Os::input_waiting`]. Process lists come from
/// `crate::proc::group_members(.., deadline)` (pipe jobs) and
/// `crate::proc::stat` / `group_members(tpgid, deadline)` (terminal jobs);
/// those return `None` (no result) when their scan did not finish before
/// `deadline`, and the answer here is `None` too.
pub fn input_waiting(pid: &PidInfo, deadline: Instant) -> Option<bool> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (pid, deadline);
        None
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        match pid.input.as_ref()? {
            crate::InputRef::Pipe { ino } => {
                let members = crate::proc::group_members(pid.pgid, deadline)?;
                let mut read_any = false;
                for process in members {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    let Ok(syscall) = std::fs::read(format!("/proc/{process}/syscall")) else { continue };
                    read_any = true;
                    match blocked_on_pipe(process, &syscall, *ino, deadline) {
                        Some(true) => {
                            if Instant::now() >= deadline {
                                return None;
                            }
                            return Some(true);
                        }
                        Some(false) => {}
                        None => return None,
                    }
                }
                if Instant::now() >= deadline {
                    return None;
                }
                read_any.then_some(false)
            }
            // P3-05: a terminal job's foreground process group of the pane's
            // terminal (`proc::stat(child_pid).tpgid`, spec §12.10 3(b)).
            crate::InputRef::Tty { path } => {
                let tpgid = crate::proc::stat(pid.child_pid)?.tpgid?;
                let members = crate::proc::group_members(tpgid, deadline)?;
                let mut read_any = false;
                for process in members {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    let Ok(syscall) = std::fs::read(format!("/proc/{process}/syscall")) else { continue };
                    read_any = true;
                    match blocked_on_tty(process, &syscall, path, deadline) {
                        Some(true) => {
                            if Instant::now() >= deadline {
                                return None;
                            }
                            return Some(true);
                        }
                        Some(false) => {}
                        None => return None,
                    }
                }
                if Instant::now() >= deadline {
                    return None;
                }
                read_any.then_some(false)
            }
        }
    }
}

/// `Some(true)` when `/proc/<pid>/syscall` is one of the read-class calls
/// with its fd on `pipe_ino`, `Some(false)` when it is not (`running`,
/// unreadable or other calls), and `None` when `deadline` passed before
/// `read_link` could start: the result is unconfirmed, so `input_waiting`
/// answers `None` rather than guessing (spec §12.10 3(b)).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn blocked_on_pipe(pid: u32, syscall: &[u8], pipe_ino: u64, deadline: Instant) -> Option<bool> {
    let Ok(text) = std::str::from_utf8(syscall) else { return Some(false) };
    let mut fields = text.split_ascii_whitespace();
    let Some(number) = fields.next() else { return Some(false) };
    if number == "running" {
        return Some(false);
    }
    let Ok(number) = number.parse::<i64>() else { return Some(false) };
    if !READ_SYSCALLS.contains(&number) {
        return Some(false);
    }
    let Some(fd) = fields
        .next()
        .and_then(|field| field.strip_prefix("0x"))
        .and_then(|hex| i64::from_str_radix(hex, 16).ok())
        .filter(|&fd| fd >= 0)
    else {
        return Some(false);
    };
    // No new step starts after the deadline (spec §12.10): do not read the
    // fd link or report the process's state once the deadline has passed.
    if Instant::now() >= deadline {
        return None;
    }
    let Ok(link) = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")) else { return Some(false) };
    Some(link.to_str().is_some_and(|link| link == format!("pipe:[{pipe_ino}]").as_str()))
}

/// `Some(true)` when the terminal foreground process group is blocked on
/// the terminal: a selection-class call, or a read-class call whose fd is
/// the terminal `tty` (spec §12.10 3(b)). `None` when `deadline` passed
/// before `read_link` could start, as in [`blocked_on_pipe`].
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn blocked_on_tty(pid: u32, syscall: &[u8], tty: &str, deadline: Instant) -> Option<bool> {
    let Ok(text) = std::str::from_utf8(syscall) else { return Some(false) };
    let mut fields = text.split_ascii_whitespace();
    let Some(number) = fields.next() else { return Some(false) };
    if number == "running" {
        return Some(false);
    }
    let Ok(number) = number.parse::<i64>() else { return Some(false) };
    if SELECT_SYSCALLS.contains(&number) {
        return Some(true);
    }
    if !READ_SYSCALLS.contains(&number) {
        return Some(false);
    }
    let Some(fd) = fields
        .next()
        .and_then(|field| field.strip_prefix("0x"))
        .and_then(|hex| i64::from_str_radix(hex, 16).ok())
        .filter(|&fd| fd >= 0)
    else {
        return Some(false);
    };
    if Instant::now() >= deadline {
        return None;
    }
    let Ok(link) = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")) else { return Some(false) };
    Some(link.to_str() == Some(tty))
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::{InputRef, PidInfo};

    fn info(child: &Child, ino: u64) -> PidInfo {
        PidInfo {
            shim_pid: 0,
            shim_start: 0,
            child_pid: child.id(),
            child_start: None,
            pgid: child.id(),
            input: Some(InputRef::Pipe { ino }),
            pty: false,
        }
    }

    fn stop(child: &mut Child) {
        let _ = child.kill();
        let _ = child.wait();
    }

    /// `cat` with its stdin on the job's pipe is blocked in `read` on that
    /// pipe (spec §12.10 3(b)).
    #[test]
    #[cfg_attr(not(any(target_arch = "x86_64", target_arch = "aarch64")), ignore = "probe: x86_64/aarch64 only")]
    fn cat_reading_the_job_pipe_is_blocked() -> std::io::Result<()> {
        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| std::io::Error::other("piped stdin missing"))?;
        let fd = stdin.as_raw_fd();
        let ino = std::fs::metadata(format!("/proc/self/fd/{fd}"))?.ino();
        let pid = info(&child, ino);
        let until = Instant::now() + Duration::from_secs(5);
        let mut last = None;
        while Instant::now() < until {
            last = input_waiting(&pid, Instant::now() + Duration::from_secs(5));
            if last == Some(true) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        stop(&mut child);
        drop(stdin);
        assert_eq!(last, Some(true));
        Ok(())
    }

    /// `sleep` is not in a read-class call on the job's pipe: readable
    /// processes, none blocked → `Some(false)` (spec §12.10 3(b)).
    #[test]
    #[cfg_attr(not(any(target_arch = "x86_64", target_arch = "aarch64")), ignore = "probe: x86_64/aarch64 only")]
    fn sleep_not_reading_the_pipe_is_not_blocked() -> std::io::Result<()> {
        let mut child = Command::new("sleep").arg("30").process_group(0).spawn()?;
        let pid = info(&child, 0);
        let result = input_waiting(&pid, Instant::now() + Duration::from_secs(5));
        stop(&mut child);
        assert_eq!(result, Some(false));
        Ok(())
    }

    /// Spec §12.10: no step starts after the deadline. For a `cat` blocked
    /// reading the job pipe, a deadline that has already passed makes
    /// `blocked_on_pipe` answer unconfirmed (`None`) before `read_link`:
    /// not blocked and not "blocked" (the latter is what an implementation
    /// without the deadline check would return).
    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn expired_before_readlink_is_none() -> std::io::Result<()> {
        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| std::io::Error::other("piped stdin missing"))?;
        let fd = stdin.as_raw_fd();
        let ino = std::fs::metadata(format!("/proc/self/fd/{fd}"))?.ino();
        let pid = child.id();
        // Wait until cat is actually blocked reading the job pipe.
        let until = Instant::now() + Duration::from_secs(5);
        let mut blocked_syscall = None;
        while Instant::now() < until {
            if let Ok(syscall) = std::fs::read(format!("/proc/{pid}/syscall"))
                && blocked_on_pipe(pid, &syscall, ino, Instant::now() + Duration::from_secs(5)) == Some(true)
            {
                blocked_syscall = Some(syscall);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let syscall = blocked_syscall.ok_or_else(|| std::io::Error::other("cat never blocked on the pipe"))?;
        let expired = Instant::now() - Duration::from_millis(1);
        let result = blocked_on_pipe(pid, &syscall, ino, expired);
        stop(&mut child);
        drop(stdin);
        assert_eq!(result, None, "a deadline that passed before read_link must be unconfirmed, not blocked");
        Ok(())
    }

    /// Architectures without a syscall table here have no probe: even for a
    /// `cat` blocked reading the job pipe `input_waiting` answers `None`
    /// (spec §12.10 3(b)).
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn other_arch_probe_is_none() -> std::io::Result<()> {
        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| std::io::Error::other("piped stdin missing"))?;
        let fd = stdin.as_raw_fd();
        let ino = std::fs::metadata(format!("/proc/self/fd/{fd}"))?.ino();
        let pid = info(&child, ino);
        let until = Instant::now() + Duration::from_secs(5);
        let mut reading = false;
        while Instant::now() < until {
            let syscall = std::fs::read_to_string(format!("/proc/{}/syscall", child.id())).unwrap_or_default();
            let mut fields = syscall.split_ascii_whitespace();
            let _number = fields.next();
            let reading_fd = fields
                .next()
                .and_then(|field| field.strip_prefix("0x"))
                .and_then(|hex| i64::from_str_radix(hex, 16).ok());
            if let Some(fd) = reading_fd
                && std::fs::read_link(format!("/proc/{}/fd/{fd}", child.id()))
                    .ok()
                    .is_some_and(|link| link.to_str() == Some(format!("pipe:[{ino}]").as_str()))
            {
                reading = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let result = input_waiting(&pid, Instant::now() + Duration::from_secs(5));
        stop(&mut child);
        drop(stdin);
        assert!(reading, "cat never blocked reading the pipe");
        assert_eq!(result, None);
        Ok(())
    }

    /// A process group with no live members: no process is read → `None`
    /// (spec §12.10 3(b); `group_members` returns `Some(vec![])` there).
    #[test]
    fn missing_process_group_has_no_result() {
        let pid = PidInfo {
            shim_pid: 0,
            shim_start: 0,
            child_pid: u32::MAX,
            child_start: None,
            pgid: u32::MAX,
            input: Some(InputRef::Pipe { ino: 42 }),
            pty: false,
        };
        assert_eq!(input_waiting(&pid, Instant::now() + Duration::from_secs(5)), None);
    }

    /// A terminal input (`InputRef::Tty`) is P3-05's branch, not probed here.
    #[test]
    fn tty_input_is_not_probed() {
        let pid = PidInfo {
            shim_pid: 0,
            shim_start: 0,
            child_pid: 0,
            child_start: None,
            pgid: 0,
            input: Some(InputRef::Tty { path: "/dev/pts/9".into() }),
            pty: true,
        };
        assert_eq!(input_waiting(&pid, Instant::now() + Duration::from_secs(5)), None);
    }
}
