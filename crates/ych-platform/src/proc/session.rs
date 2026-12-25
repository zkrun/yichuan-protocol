//! Terminal job session identity (spec §12.12 "Session identity", card P3-09).
//!
//! A pidfd fixes a process object, not a numeric id: once the process is
//! reaped and nothing else holds its number (as a group or session id), the
//! kernel may reuse it for a new session. A process is therefore a member of
//! the job's session `sid` only if, after its pidfd was opened and its stat
//! read showed `sid`, an **anchor** still identifies `sid`: a process pinned
//! earlier with a pidfd whose `/proc` entry (zombie included) still shows its
//! recorded start time and session `sid`. The gate is anchor 0. Nothing is
//! signalled while no anchor is present; every signal goes through the
//! member's own pidfd.
//!
//! A pin names one process, not a pid: a pin whose recorded start time no
//! longer matches its pid is dead and is dropped, and the new process on that
//! pid is a new candidate. A pinned process that left the session (its stat
//! no longer shows `sid`) is neither signalled nor an anchor.

use std::fmt;
use std::time::{Duration, Instant};

use super::{PidFd, session_members, ych_signal::Sig};

/// Budget of one `/proc` scan started by a `Session` method.
const SCAN_BUDGET: Duration = Duration::from_secs(1);

/// Maximum number of anchors a [`Session`] keeps (the gate counts as one).
pub const MAX_ANCHORS: usize = 256;

/// One process's state, session id and start time from a single
/// `/proc/<pid>/stat` read (fields 3, 6 and 22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcObs {
    state: char,
    session: u32,
    start: u64,
}

impl ProcObs {
    /// Still in `/proc` (a zombie counts; `X` and a gone pid do not).
    fn present(self) -> bool {
        self.state != 'X'
    }

    /// Running (neither zombie nor dead).
    fn live(self) -> bool {
        self.state != 'Z' && self.state != 'X'
    }
}

/// Parse `state`, `session` and `starttime` from one `/proc/<pid>/stat`
/// buffer, skipping `comm` as bytes like the rest of `proc`.
fn parse_obs(bytes: &[u8]) -> Option<ProcObs> {
    let mut fields = super::stat_fields(bytes)?;
    let state_field = fields.next()?; // field 3
    let mut chars = state_field.chars();
    let state = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    let _ppid = fields.next()?; // field 4
    let _pgrp = fields.next()?; // field 5
    let session = fields.next()?.parse().ok()?; // field 6
    let _tty_nr = fields.next()?; // field 7
    let _tpgid = fields.next()?; // field 8
    let start = fields.nth(13)?.parse().ok()?; // field 22
    Some(ProcObs { state, session, start })
}

/// Read `state`, `session` and `starttime` from a single `/proc/<pid>/stat`
/// read, so they all describe the same process.
fn read_obs(pid: u32) -> std::io::Result<ProcObs> {
    let bytes = std::fs::read(format!("/proc/{pid}/stat"))?;
    parse_obs(&bytes).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("/proc/{pid}/stat: malformed stat"))
    })
}

/// One pinned process: its pidfd, the start time read when it was pinned and
/// whether it is anchor 0 (the gate).
#[derive(Debug)]
struct Anchor<F> {
    fd: F,
    start: u64,
    gate: bool,
}

/// An anchor's recorded start time and the one stat observation of its pid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AnchorObs {
    start: u64,
    obs: ProcObs,
}

/// The session did not identify any process when it had to (no anchor is
/// present, or every anchor left `/proc` or the session). It may arrive after
/// some members have already received a signal: `sent` counts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unidentified {
    pub sent: usize,
}

/// True while the numeric pid is still occupied by the process that started
/// at `start` (a zombie counts as present; `X` and a gone pid do not).
#[cfg(test)]
fn present(pid: u32, start: u64) -> bool {
    read_obs(pid).ok().filter(|o| o.present()).is_some_and(|o| o.start == start)
}

/// Pure pin decision (M1): an anchor pins this pid only while the process
/// currently on the pid has the anchor's recorded start time. A different
/// start time is a reused pid, so the old pin is dead and the pid is a new
/// candidate.
fn pinned(anchor_start: u64, observed_start: Option<u64>) -> bool {
    observed_start == Some(anchor_start)
}

/// Pure anchor decision: one stat observation of an anchor's pid still shows
/// a process there (zombie or not), with the recorded start time and session
/// `sid`. A pinned process that called `setsid` no longer holds the session.
fn anchor_holds(anchor_obs: Option<&ProcObs>, anchor_start: u64, sid: u32) -> bool {
    anchor_obs.is_some_and(|o| o.present() && o.start == anchor_start && o.session == sid)
}

/// Pure candidate part of [`Session::verify`]: the one stat observation is a
/// live process in `sid` and its pidfd had not exited after that read.
fn candidate_accepted(candidate_obs: Option<&ProcObs>, exited_after_read: bool, sid: u32) -> bool {
    !exited_after_read && candidate_obs.is_some_and(|o| o.live() && o.session == sid)
}

/// Pure final decision of [`Session::verify`]: the candidate was read live in
/// `sid`, its pidfd had not exited after the read (an exited pidfd means the
/// stat may belong to another process that reused the pid), and an anchor
/// still identified `sid` after the candidate was read.
fn accept(candidate_obs: Option<&ProcObs>, exited_after_read: bool, anchor_obs: Option<&AnchorObs>, sid: u32) -> bool {
    candidate_accepted(candidate_obs, exited_after_read, sid)
        && anchor_obs.is_some_and(|a| anchor_holds(Some(&a.obs), a.start, sid))
}

/// Result of verifying one candidate: a member to pin/signal, a candidate
/// that is not a member (rejected), or the session losing its identification.
enum Verdict<F> {
    Member { fd: F, start: u64 },
    NotMember,
    Unidentified,
}

/// OS observations used by [`Core`], kept behind a trait so tests can inject
/// stat observations, pidfd exit state and signal delivery.
trait Backend {
    type Fd;
    fn open(&self, pid: u32) -> std::io::Result<Self::Fd>;
    fn fd_pid(&self, fd: &Self::Fd) -> u32;
    fn fd_exited(&self, fd: &Self::Fd) -> bool;
    fn fd_signal(&self, fd: &Self::Fd, sig: Sig) -> std::io::Result<()>;
    fn read_obs(&self, pid: u32) -> Option<ProcObs>;
    fn scan(&self, sid: u32, deadline: Instant) -> Option<Vec<u32>>;
    fn now(&self) -> Instant;
}

/// The real Linux backend: `/proc` observations and pidfds.
struct OsBackend;

impl Backend for OsBackend {
    type Fd = PidFd;

    fn open(&self, pid: u32) -> std::io::Result<PidFd> {
        PidFd::open(pid, None)
    }

    fn fd_pid(&self, fd: &PidFd) -> u32 {
        fd.pid()
    }

    fn fd_exited(&self, fd: &PidFd) -> bool {
        fd.exited()
    }

    fn fd_signal(&self, fd: &PidFd, sig: Sig) -> std::io::Result<()> {
        fd.signal(sig)
    }

    fn read_obs(&self, pid: u32) -> Option<ProcObs> {
        read_obs(pid).ok()
    }

    fn scan(&self, sid: u32, deadline: Instant) -> Option<Vec<u32>> {
        session_members(sid, deadline)
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// The identity state and its operations, generic over the observations so
/// the logic can be tested with injected stat reads and pidfd outcomes.
struct Core<B: Backend> {
    sid: u32,
    anchors: Vec<Anchor<B::Fd>>,
    backend: B,
}

impl<B: Backend> Core<B> {
    /// Whether an anchor still identifies `sid`, from one stat read of its
    /// pid (present, recorded start time and session `sid` all together).
    fn anchor_present(&self, anchor: &Anchor<B::Fd>) -> bool {
        let pid = self.backend.fd_pid(&anchor.fd);
        let obs = self.backend.read_obs(pid);
        anchor_holds(obs.as_ref(), anchor.start, self.sid)
    }

    /// One anchor that identified `sid` after a candidate was read, with the
    /// single stat observation that showed it.
    fn identified_after(&self) -> Option<AnchorObs> {
        for anchor in &self.anchors {
            let pid = self.backend.fd_pid(&anchor.fd);
            if let Some(obs) = self.backend.read_obs(pid)
                && anchor_holds(Some(&obs), anchor.start, self.sid)
            {
                return Some(AnchorObs { start: anchor.start, obs });
            }
        }
        None
    }

    /// Whether at least one anchor is present (spec §12.12: with no anchor
    /// present nothing is signalled by session id).
    fn identified(&self) -> bool {
        self.anchors.iter().any(|a| self.anchor_present(a))
    }

    /// Whether anchor 0 (the gate) is still present.
    fn gate_present(&self) -> bool {
        self.anchors.iter().find(|a| a.gate).is_some_and(|a| self.anchor_present(a))
    }

    /// Whether `pid` is already pinned by an anchor that still names the same
    /// process in this session. A same-pid anchor whose recorded start time
    /// no longer matches (the pid was reused) or that left the session is
    /// removed first, and `pid` is then a new candidate (M1, M4).
    fn is_pinned(&mut self, pid: u32) -> bool {
        let obs = self.backend.read_obs(pid);
        let observed_start = obs.as_ref().filter(|o| o.present()).map(|o| o.start);
        let sid = self.sid;
        let backend = &self.backend;
        let mut pinned_now = false;
        self.anchors.retain(|anchor| {
            if backend.fd_pid(&anchor.fd) != pid {
                return true;
            }
            if pinned(anchor.start, observed_start) && anchor_holds(obs.as_ref(), anchor.start, sid) {
                pinned_now = true;
                true
            } else {
                false
            }
        });
        pinned_now
    }

    /// Check one candidate member, in the strict order of spec §12.12: open
    /// its pidfd, read its stat once (state, session and start time from that
    /// one read), check the pidfd has not exited after the read, then require
    /// an anchor to identify `sid` afterwards. A rejected candidate is
    /// `NotMember`; losing the session's identity is `Unidentified`.
    fn verify(&self, pid: u32) -> Verdict<B::Fd> {
        let Ok(fd) = self.backend.open(pid) else { return Verdict::NotMember };
        let Some(obs) = self.backend.read_obs(pid) else { return Verdict::NotMember };
        let exited_after_read = self.backend.fd_exited(&fd);
        if !candidate_accepted(Some(&obs), exited_after_read, self.sid) {
            return Verdict::NotMember;
        }
        let anchor_obs = self.identified_after();
        if accept(Some(&obs), exited_after_read, anchor_obs.as_ref(), self.sid) {
            Verdict::Member { fd, start: obs.start }
        } else {
            Verdict::Unidentified
        }
    }

    /// Remove every non-gate anchor whose pid observation no longer satisfies
    /// the pin rule: from one stat read of its pid (the same one observation
    /// for `pinned` and `anchor_holds`, as in [`Self::is_pinned`]), the
    /// process is gone from `/proc`, its pid was reused, or it left `sid`.
    /// The gate is not pruned here; it is released by `pty.release`
    /// (spec §12.12).
    fn prune_stale_anchors(&mut self) {
        let sid = self.sid;
        let backend = &self.backend;
        self.anchors.retain(|anchor| {
            if anchor.gate {
                return true;
            }
            let pid = backend.fd_pid(&anchor.fd);
            let obs = backend.read_obs(pid);
            let observed_start = obs.as_ref().filter(|o| o.present()).map(|o| o.start);
            pinned(anchor.start, observed_start) && anchor_holds(obs.as_ref(), anchor.start, sid)
        });
    }

    /// Scan the session once (`now + 1 s`) and pin every unpinned live member
    /// that passes [`Self::verify`], up to [`MAX_ANCHORS`]. Stale non-gate
    /// anchors are pruned before the scan runs (also when the scan returns
    /// `None`), so recovered members free their slots for new ones. A scan
    /// with no result (`None`) adds no anchors this time. Returns the anchor
    /// count.
    fn pin_members(&mut self) -> usize {
        self.prune_stale_anchors();
        let deadline = self.backend.now() + SCAN_BUDGET;
        let Some(members) = self.backend.scan(self.sid, deadline) else {
            return self.anchors.len();
        };
        for pid in members {
            // Drop a dead pin for this pid first even when the table is full:
            // a pin whose start time no longer matches (the pid was reused) or
            // that left the session is removed, so the new process on that pid
            // is a new candidate and can take the freed slot (M1).
            if self.is_pinned(pid) {
                continue;
            }
            if self.anchors.len() >= MAX_ANCHORS {
                continue;
            }
            match self.verify(pid) {
                Verdict::Member { fd, start } => {
                    if self.anchors.len() < MAX_ANCHORS {
                        self.anchors.push(Anchor { fd, start, gate: false });
                    }
                }
                Verdict::NotMember => {}
                Verdict::Unidentified => break,
            }
        }
        self.anchors.len()
    }

    /// Send `sig` to the identified members of the session. Starts only when
    /// an anchor identifies the session (`Err(Unidentified)` otherwise).
    ///
    /// First signals every pinned anchor that is still present in `sid`
    /// (skipping the gate when `spare_gate`); a pinned process that no longer
    /// shows `sid` (it left the session) is not signalled and is dropped from
    /// the anchor table. Then scans the session once (`now + 1 s`) and
    /// signals every unpinned member that passes [`Self::verify`], pinning it
    /// as an anchor while there is room. A scan with no result (`None`)
    /// signals no unpinned member this time. If identification is lost before
    /// the next signal or before returning, it stops and returns
    /// `Err(Unidentified)`. Both outcomes carry the number of signals sent.
    fn signal(&mut self, sig: Sig, spare_gate: bool) -> Result<usize, Unidentified> {
        let mut sent = 0usize;
        if !self.identified() {
            return Err(Unidentified { sent });
        }
        let mut i = 0usize;
        while i < self.anchors.len() {
            let (holds, gate) = {
                let anchor = &self.anchors[i];
                let pid = self.backend.fd_pid(&anchor.fd);
                let obs = self.backend.read_obs(pid);
                (anchor_holds(obs.as_ref(), anchor.start, self.sid), anchor.gate)
            };
            if !holds {
                // Gone from /proc, reused pid or left the session: not a pin
                // any more and not an anchor; the scan may see its pid as a
                // new candidate.
                self.anchors.remove(i);
                continue;
            }
            if !self.identified() {
                return Err(Unidentified { sent });
            }
            if spare_gate && gate {
                i += 1;
                continue;
            }
            if self.backend.fd_signal(&self.anchors[i].fd, sig).is_ok() {
                sent += 1;
            }
            i += 1;
        }
        let deadline = self.backend.now() + SCAN_BUDGET;
        let Some(members) = self.backend.scan(self.sid, deadline) else {
            return if self.identified() { Ok(sent) } else { Err(Unidentified { sent }) };
        };
        for pid in members {
            if !self.identified() {
                return Err(Unidentified { sent });
            }
            if self.is_pinned(pid) {
                continue;
            }
            match self.verify(pid) {
                Verdict::Member { fd, start } => {
                    if self.backend.fd_signal(&fd, sig).is_ok() {
                        sent += 1;
                    }
                    if self.anchors.len() < MAX_ANCHORS {
                        self.anchors.push(Anchor { fd, start, gate: false });
                    }
                }
                Verdict::NotMember => continue,
                Verdict::Unidentified => return Err(Unidentified { sent }),
            }
        }
        if !self.identified() {
            return Err(Unidentified { sent });
        }
        Ok(sent)
    }

    /// Number of live members that can be identified right now, counted by
    /// [`Self::verify`] from one session scan (`now + 1 s`); the gate is not
    /// counted when `spare_gate`. `None` if no anchor identifies the session,
    /// the session loses its identification during the scan, or the scan has
    /// no result (`None` is not zero members; only `Some(0)` confirms there
    /// are none).
    fn members_left(&mut self, spare_gate: bool) -> Option<usize> {
        if !self.identified() {
            return None;
        }
        let deadline = self.backend.now() + SCAN_BUDGET;
        let members = self.backend.scan(self.sid, deadline)?;
        let mut left = 0usize;
        for pid in members {
            if spare_gate && pid == self.sid {
                continue;
            }
            // Drop a dead pin for this pid (reused start time or left the
            // session); `verify` then decides membership for every pid.
            self.is_pinned(pid);
            match self.verify(pid) {
                Verdict::Member { .. } => left += 1,
                Verdict::NotMember => {}
                Verdict::Unidentified => return None,
            }
        }
        if !self.identified() {
            return None;
        }
        Some(left)
    }
}

/// Identity of one terminal job's session: `sid` and its anchors (the gate
/// is the anchor created by [`Session::pin_gate`]). See the module
/// documentation.
pub struct Session {
    core: Core<OsBackend>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session").field("sid", &self.core.sid).field("anchors", &self.core.anchors).finish()
    }
}

impl Session {
    /// Pin the gate (the session leader): open its pidfd with its recorded
    /// `start`, then confirm from one stat read that it is still present with
    /// that start time and leads its own session. Its pid is the session id.
    pub fn pin_gate(gate: u32, start: u64) -> std::io::Result<Session> {
        let fd = PidFd::open(gate, Some(start))?;
        let obs = read_obs(gate).ok().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, format!("gate {gate} is gone from /proc"))
        })?;
        if !anchor_holds(Some(&obs), start, gate) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("gate {gate} is not a session leader (session {})", obs.session),
            ));
        }
        Ok(Session { core: Core { sid: gate, anchors: vec![Anchor { fd, start, gate: true }], backend: OsBackend } })
    }

    /// Whether at least one anchor is present and still identifies the
    /// session (`sid`): its `/proc` entry shows the recorded start time and
    /// `sid` (spec §12.12 "Session identity"). With no anchor present nothing
    /// is signalled by session id; callers use this to tell a scan without
    /// result (`None` while identified) from a session that can no longer be
    /// identified at all.
    pub fn identified(&self) -> bool {
        self.core.identified()
    }

    /// Whether anchor 0 (the gate) is still present.
    pub fn gate_present(&self) -> bool {
        self.core.gate_present()
    }

    /// Scan the session once and pin every unpinned live member that passes
    /// `verify`, up to [`MAX_ANCHORS`]. Returns the anchor count.
    pub fn pin_members(&mut self) -> usize {
        self.core.pin_members()
    }

    /// Send `sig` to the identified members of the session (see
    /// spec §12.12 "Session identity"). `Err(Unidentified)` may arrive after
    /// some members have already received the signal; its `sent` counts them.
    pub fn signal(&mut self, sig: Sig, spare_gate: bool) -> Result<usize, Unidentified> {
        self.core.signal(sig, spare_gate)
    }

    /// Number of live members that can be identified right now; `None` if no
    /// anchor identifies the session or the scan has no result.
    pub fn members_left(&mut self, spare_gate: bool) -> Option<usize> {
        self.core.members_left(spare_gate)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use super::super::{read_start, same_process_alive, stat};
    use super::*;

    fn spawn_leader(script: &str, piped_stdin: bool) -> std::io::Result<Child> {
        spawn_leader_env(script, piped_stdin, &[])
    }

    fn spawn_leader_env(script: &str, piped_stdin: bool, env: &[(&str, &str)]) -> std::io::Result<Child> {
        use std::os::unix::process::CommandExt;
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]).stdout(Stdio::piped());
        for (key, value) in env {
            cmd.env(key, value);
        }
        if piped_stdin {
            cmd.stdin(Stdio::piped());
        }
        #[allow(unsafe_code)]
        // SAFETY: `pre_exec` runs in the forked child before exec; `setsid`
        // is async-signal-safe and succeeds because the child is not a
        // process-group leader.
        unsafe {
            cmd.pre_exec(|| nix::unistd::setsid().map(|_| ()).map_err(std::io::Error::from));
        }
        cmd.spawn()
    }

    fn read_pid(reader: &mut impl BufRead) -> u32 {
        let mut line = String::new();
        reader.read_line(&mut line).expect("leader must print a member pid");
        line.trim().parse().expect("member pid must be a number")
    }

    fn dead(pid: u32) -> bool {
        stat(pid).is_none_or(|st| st.state == 'Z' || st.state == 'X')
    }

    fn wait_until(mut cond: impl FnMut() -> bool, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn kill_quietly(child: &mut Child) {
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Kills one process through its own pidfd on drop, so a failed assertion
    /// still cleans up (M5).
    struct PidGuard {
        pid: u32,
        start: u64,
    }

    impl PidGuard {
        fn kill(&self) {
            if let Ok(fd) = PidFd::open(self.pid, Some(self.start)) {
                let _ = fd.signal(Sig::Kill);
            }
        }
    }

    impl Drop for PidGuard {
        fn drop(&mut self) {
            self.kill();
        }
    }

    /// Card P3-09: `PidFd::exited` comes from `poll(POLLIN, 0)` on the pidfd:
    /// true for an unreaped zombie (which is still `present` in `/proc`) and
    /// still true after `wait` reaps it (no longer `present`).
    #[test]
    fn exited_uses_the_pidfd() -> std::io::Result<()> {
        let mut child = Command::new("sleep").arg("30").spawn()?;
        let pid = child.id();
        let start = read_start(pid, true).expect("child start");
        let fd = PidFd::open(pid, Some(start))?;
        assert!(!fd.exited(), "a running process is not exited");
        child.kill()?;
        wait_until(|| fd.exited() && present(pid, start), "child to become a zombie the pidfd reports");
        assert!(fd.exited(), "the pidfd is readable once the child has exited");
        assert!(present(pid, start), "an unreaped zombie still holds its pid and start time");
        child.wait()?;
        assert!(fd.exited(), "the pidfd stays readable after the process is reaped");
        assert!(!present(pid, start), "a reaped process is gone from /proc");
        Ok(())
    }

    /// Card P3-09: with the gate spared, `signal(KILL, true)` sends once to
    /// the member, which dies; the leader stays alive.
    #[test]
    fn members_signalled_gate_spared() -> std::io::Result<()> {
        let mut leader = spawn_leader("sleep 30 & echo $!; exec sleep 30", false)?;
        let sid = leader.id();
        let start = read_start(sid, true).expect("leader start");
        let mut reader = BufReader::new(leader.stdout.take().expect("leader stdout"));
        let member = read_pid(&mut reader);
        drop(reader);
        let mut session = Session::pin_gate(sid, start).expect("pin gate");
        assert!(session.gate_present());
        assert_eq!(session.signal(Sig::Kill, true), Ok(1), "one member signalled, gate spared");
        wait_until(|| dead(member), "member to die");
        assert!(same_process_alive(sid, start), "the gate must survive");
        wait_until(|| session.members_left(true) == Some(0), "no identified member left");
        kill_quietly(&mut leader);
        Ok(())
    }

    /// Card P3-09: a pinned member keeps the session identified after the
    /// gate dies and is reaped, so `signal(KILL, false)` still reaches it.
    ///
    /// Reaping is controlled: the member's parent is a keeper process that
    /// leaves the gate's session with `setsid(2)` before pinning and stays
    /// alive, so the killed member remains an unreaped zombie (still
    /// `present`) until after the `signal` call returns. Without the keeper
    /// the orphaned member could be reaped before `signal`'s final identity
    /// check, turning its `Ok(1)` into `Err(Unidentified)`.
    #[test]
    fn pinned_member_survives_gate_death() -> std::io::Result<()> {
        let mut leader =
            spawn_leader("sh -c 'sleep 30 & echo $!; echo $$; exec setsid sleep 30' & exec sleep 30", false)?;
        let sid = leader.id();
        let start = read_start(sid, true).expect("leader start");
        let mut reader = BufReader::new(leader.stdout.take().expect("leader stdout"));
        let member = read_pid(&mut reader);
        let keeper = read_pid(&mut reader);
        drop(reader);
        let member_start = read_start(member, true).expect("member start");
        let keeper_start = read_start(keeper, true).expect("keeper start");
        let _guard_member = PidGuard { pid: member, start: member_start };
        let _guard_keeper = PidGuard { pid: keeper, start: keeper_start };
        wait_until(|| stat(keeper).is_some_and(|st| st.session != sid), "keeper to leave the gate's session");
        assert_eq!(stat(member).map(|st| st.session), Some(sid), "the member is in the gate's session");
        let mut session = Session::pin_gate(sid, start).expect("pin gate");
        assert!(session.pin_members() >= 2, "gate and member are pinned");
        assert!(session.core.anchors.iter().any(|a| a.fd.pid() == member), "the member is an anchor");
        assert!(session.core.anchors.iter().all(|a| a.fd.pid() != keeper), "the keeper is outside the session");
        leader.kill()?;
        leader.wait()?;
        assert!(!present(sid, start), "the gate is reaped");
        assert!(session.identified(), "the pinned member still identifies the session");
        assert_eq!(session.signal(Sig::Kill, false), Ok(1), "the pinned member is signalled");
        wait_until(|| dead(member), "member to die");
        // Kill the keeper: the zombie member is then reparented and reaped.
        _guard_keeper.kill();
        wait_until(|| read_start(keeper, true).is_none(), "keeper to leave /proc");
        wait_until(|| read_start(member, true).is_none(), "member to leave /proc");
        Ok(())
    }

    /// Card P3-09 (M5): without an anchor nothing is signalled by session id,
    /// even though B still has the same session id. B is checked twice,
    /// 200 ms apart, and its cleanup lives in a `Drop` guard so it runs even
    /// if an assertion fails.
    #[test]
    fn no_anchor_means_no_signal() -> std::io::Result<()> {
        let mut leader = spawn_leader("sleep 30 & echo $!; while read line; do sleep 30 & echo $!; done", true)?;
        let sid = leader.id();
        let start = read_start(sid, true).expect("leader start");
        let mut reader = BufReader::new(leader.stdout.take().expect("leader stdout"));
        let mut stdin = leader.stdin.take().expect("leader stdin");
        let member_a = read_pid(&mut reader);
        let mut session = Session::pin_gate(sid, start).expect("pin gate");
        assert!(session.pin_members() >= 2, "gate and member A are pinned");
        assert!(session.core.anchors.iter().any(|a| a.fd.pid() == member_a), "A is an anchor");
        // B starts only after pin_members(), so it is never pinned.
        stdin.write_all(b"spawn\n")?;
        stdin.flush()?;
        let member_b = read_pid(&mut reader);
        let start_b = read_start(member_b, true).expect("B start");
        let guard_b = PidGuard { pid: member_b, start: start_b };
        assert_eq!(stat(member_b).map(|st| st.session), Some(sid), "B is in the session but not pinned");
        leader.kill()?;
        leader.wait()?;
        drop(stdin);
        drop(reader);
        // Kill A through its own pidfd and wait until it leaves /proc, so no
        // anchor remains.
        let fd_a = PidFd::open(member_a, None).expect("open A");
        fd_a.signal(Sig::Kill)?;
        drop(fd_a);
        wait_until(|| read_start(member_a, true).is_none(), "member A to leave /proc");
        assert!(!session.identified(), "no anchor is left");
        assert_eq!(session.signal(Sig::Kill, false), Err(Unidentified { sent: 0 }), "no anchor, no signal");
        assert_eq!(session.members_left(false), None, "members cannot be identified");
        assert!(same_process_alive(member_b, start_b), "B must still be alive");
        std::thread::sleep(Duration::from_millis(200));
        assert!(same_process_alive(member_b, start_b), "B must still be alive 200 ms after the signal call");
        guard_b.kill();
        wait_until(|| read_start(member_b, true).is_none(), "member B to leave /proc");
        Ok(())
    }

    /// Card P3-09, M4: a member pinned in the session that later calls
    /// `setsid(2)` is not signalled any more and is not an anchor: after the
    /// gate dies and is reaped nothing identifies the session, and the
    /// member is still alive.
    ///
    /// The non-interactive shell would give an unredirected background
    /// command `/dev/null` as stdin, so `read` cannot gate the `setsid(2)`.
    /// The member instead polls for a marker file that the test creates only
    /// after pinning, so the order "pinned first, then leave" is guaranteed.
    #[test]
    fn pinned_member_that_left_session_is_spared() -> std::io::Result<()> {
        let gate_marker = std::env::temp_dir().join(format!("ych-p309-leave-{}", std::process::id()));
        let _ = std::fs::remove_file(&gate_marker);
        let gate_marker_str = gate_marker.to_str().expect("temp path is UTF-8");
        let mut leader = spawn_leader_env(
            "sh -c 'while [ ! -f \"$YCH_TEST_LEAVE_GATE\" ]; do sleep 0.02; done; exec setsid sleep 30' & echo $!; exec sleep 30",
            false,
            &[("YCH_TEST_LEAVE_GATE", gate_marker_str)],
        )?;
        let sid = leader.id();
        let start = read_start(sid, true).expect("leader start");
        let mut reader = BufReader::new(leader.stdout.take().expect("leader stdout"));
        let member = read_pid(&mut reader);
        drop(reader);
        let member_start = read_start(member, true).expect("member start");
        let guard_member = PidGuard { pid: member, start: member_start };
        let mut session = Session::pin_gate(sid, start).expect("pin gate");
        assert!(session.pin_members() >= 2, "gate and member are pinned");
        assert!(session.core.anchors.iter().any(|a| a.fd.pid() == member), "the member is an anchor");
        assert_eq!(stat(member).map(|st| st.session), Some(sid), "the member is still in the session when pinned");
        // Only now let the pinned member leave the session with setsid(2).
        std::fs::write(&gate_marker, b"leave\n")?;
        wait_until(|| stat(member).is_some_and(|st| st.session == member), "member to leave the session with setsid");
        assert_eq!(read_start(member, true), Some(member_start), "the same member process left the session");
        assert_eq!(session.signal(Sig::Kill, false), Ok(1), "only the gate is signalled");
        std::thread::sleep(Duration::from_millis(200));
        assert!(same_process_alive(member, member_start), "a member that left the session must not be signalled");
        kill_quietly(&mut leader);
        assert!(!present(sid, start), "the gate is reaped");
        assert!(!session.gate_present(), "the gate is no longer present");
        assert!(!session.identified(), "a member that left the session is not an anchor");
        guard_member.kill();
        wait_until(|| read_start(member, true).is_none(), "member to leave /proc");
        let _ = std::fs::remove_file(&gate_marker);
        Ok(())
    }

    /// M1: a pin only names the process with its recorded start time; a
    /// different observed start on the same pid is a reused pid, not a pin.
    #[test]
    fn pinned_requires_the_recorded_start() {
        assert!(pinned(100, Some(100)), "same start time: still pinned");
        assert!(!pinned(100, Some(200)), "different start time: the pin is dead");
        assert!(!pinned(100, None), "gone from /proc: not present");
    }

    /// Card P3-09: the pure decision behind `verify`, from the candidate's
    /// one stat observation, whether its pidfd exited after that read, and an
    /// anchor observation taken after the candidate read.
    #[test]
    fn verify_order() {
        let sid = 4242;
        let live = ProcObs { state: 'S', session: sid, start: 77 };
        let zombie = ProcObs { state: 'Z', ..live };
        let exited = ProcObs { state: 'X', ..live };
        let other_session = ProcObs { session: sid + 1, ..live };
        let anchor = AnchorObs { start: 77, obs: live };
        let anchor_other_session = AnchorObs { start: 77, obs: other_session };
        let anchor_other_start = AnchorObs { start: 78, obs: live };

        // Anchor present after the candidate was read: accepted.
        assert!(accept(Some(&live), false, Some(&anchor), sid));
        // No anchor after the candidate was read: rejected.
        assert!(!accept(Some(&live), false, None, sid));
        // The anchor called setsid: its session changed, so it no longer
        // identifies the job's session and the candidate is rejected.
        assert!(!anchor_holds(Some(&other_session), 77, sid));
        assert!(!accept(Some(&live), false, Some(&anchor_other_session), sid));
        // The anchor's recorded start time no longer matches its pid.
        assert!(!anchor_holds(Some(&live), 78, sid));
        assert!(!accept(Some(&live), false, Some(&anchor_other_start), sid));
        // A zombie (or dead) candidate is rejected even with an anchor.
        assert!(!accept(Some(&zombie), false, Some(&anchor), sid));
        assert!(!accept(Some(&exited), false, Some(&anchor), sid));
        // A live candidate in another session is rejected too.
        assert!(!accept(Some(&other_session), false, Some(&anchor), sid));
        assert!(!accept(None, false, Some(&anchor), sid));
        // M3: the pidfd exited after the stat read, so the read may belong to
        // a different process that reused the pid; the candidate is rejected.
        assert!(!accept(Some(&live), true, Some(&anchor), sid));
        // Anchor present with its start time and session unchanged: accepted.
        assert!(anchor_holds(Some(&live), 77, sid));
        assert!(!anchor_holds(Some(&live), 78, sid));
        assert!(!anchor_holds(Some(&exited), 77, sid));
        assert!(!anchor_holds(None, 77, sid));
    }

    /// Injected observations for `Core` tests.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct FakeFd {
        pid: u32,
        serial: u64,
    }

    #[derive(Default)]
    struct FakeState {
        obs: HashMap<u32, Option<ProcObs>>,
        exited: HashMap<u32, bool>,
        signals: Vec<(u32, Sig)>,
        scans: VecDeque<Option<Vec<u32>>>,
        /// Applies `(pid, value)` to `obs` on the next scan.
        scan_mutates: Vec<(u32, Option<ProcObs>)>,
        /// Number of `read_obs(pid)` calls so far.
        read_counts: HashMap<u32, usize>,
        /// On the nth `read_obs(pid)` call, applies `(target, value)` to
        /// `obs` after reading the result.
        read_mutates: HashMap<(u32, usize), (u32, Option<ProcObs>)>,
        next_serial: u64,
    }

    struct Fake {
        state: RefCell<FakeState>,
    }

    impl Fake {
        fn new() -> Self {
            Fake { state: RefCell::new(FakeState::default()) }
        }

        fn set_obs(&self, pid: u32, obs: Option<ProcObs>) {
            self.state.borrow_mut().obs.insert(pid, obs);
        }

        fn set_scan(&self, members: Option<Vec<u32>>) {
            self.state.borrow_mut().scans.push_back(members);
        }

        fn mutate_on_scan(&self, pid: u32, obs: Option<ProcObs>) {
            self.state.borrow_mut().scan_mutates.push((pid, obs));
        }

        fn mutate_on_read(&self, pid: u32, nth: usize, target: u32, obs: Option<ProcObs>) {
            self.state.borrow_mut().read_mutates.insert((pid, nth), (target, obs));
        }

        fn signals(&self) -> Vec<(u32, Sig)> {
            self.state.borrow().signals.clone()
        }

        fn anchor_pids(&self, core: &Core<Self>) -> Vec<(u32, u64)> {
            core.anchors.iter().map(|a| (a.fd.pid, a.start)).collect()
        }
    }

    impl Backend for Fake {
        type Fd = FakeFd;

        fn open(&self, pid: u32) -> std::io::Result<FakeFd> {
            let mut st = self.state.borrow_mut();
            if st.obs.get(&pid).copied().flatten().is_none() {
                return Err(std::io::ErrorKind::NotFound.into());
            }
            st.next_serial += 1;
            Ok(FakeFd { pid, serial: st.next_serial })
        }

        fn fd_pid(&self, fd: &FakeFd) -> u32 {
            fd.pid
        }

        fn fd_exited(&self, fd: &FakeFd) -> bool {
            self.state.borrow().exited.get(&fd.pid).copied().unwrap_or(false)
        }

        fn fd_signal(&self, fd: &FakeFd, sig: Sig) -> std::io::Result<()> {
            self.state.borrow_mut().signals.push((fd.pid, sig));
            Ok(())
        }

        fn read_obs(&self, pid: u32) -> Option<ProcObs> {
            let mut st = self.state.borrow_mut();
            let count = st.read_counts.entry(pid).or_insert(0);
            *count += 1;
            let nth = *count;
            let result = st.obs.get(&pid).copied().flatten();
            if let Some((target, value)) = st.read_mutates.remove(&(pid, nth)) {
                st.obs.insert(target, value);
            }
            result
        }

        fn scan(&self, _sid: u32, _deadline: Instant) -> Option<Vec<u32>> {
            let mut st = self.state.borrow_mut();
            let mutations = std::mem::take(&mut st.scan_mutates);
            for (pid, value) in mutations {
                st.obs.insert(pid, value);
            }
            st.scans.pop_front().unwrap_or_else(|| Some(Vec::new()))
        }

        fn now(&self) -> Instant {
            Instant::now()
        }
    }

    fn obs_live(session: u32, start: u64) -> ProcObs {
        ProcObs { state: 'S', session, start }
    }

    fn fake_core(sid: u32, fake: Fake, anchors: &[(u32, u64, bool)]) -> Core<Fake> {
        Core {
            sid,
            anchors: anchors
                .iter()
                .map(|&(pid, start, gate)| Anchor { fd: FakeFd { pid, serial: 0 }, start, gate })
                .collect(),
            backend: fake,
        }
    }

    /// M1: an old anchor whose pid was reused (same pid, different start) is
    /// dropped; the new process on that pid goes through `verify` and is
    /// signalled, and is pinned with its own start time.
    #[test]
    fn reused_anchor_pid_is_signalled_as_new_member() {
        let fake = Fake::new();
        fake.set_obs(10, Some(obs_live(10, 50))); // gate
        fake.set_obs(30, Some(obs_live(10, 200))); // new process on reused pid 30
        fake.set_scan(Some(vec![30]));
        let mut core = fake_core(10, fake, &[(10, 50, true), (30, 100, false)]);
        assert_eq!(core.signal(Sig::Kill, true), Ok(1), "the reused pid is a new candidate");
        assert_eq!(core.backend.signals(), vec![(30, Sig::Kill)]);
        let anchors = core.backend.anchor_pids(&core);
        assert!(!anchors.contains(&(30, 100)), "the dead pin is removed: {anchors:?}");
        assert!(anchors.contains(&(30, 200)), "the new process is pinned with its own start: {anchors:?}");
    }

    /// M1: `members_left` also drops the dead pin and counts the new process
    /// on the reused pid through `verify`.
    #[test]
    fn reused_anchor_pid_is_counted_by_members_left() {
        let fake = Fake::new();
        fake.set_obs(10, Some(obs_live(10, 50)));
        fake.set_obs(30, Some(obs_live(10, 200)));
        fake.set_scan(Some(vec![30]));
        let mut core = fake_core(10, fake, &[(10, 50, true), (30, 100, false)]);
        assert_eq!(core.members_left(true), Some(1), "the new process is counted");
        let anchors = core.backend.anchor_pids(&core);
        assert!(!anchors.contains(&(30, 100)), "the dead pin is removed: {anchors:?}");
    }

    /// M1 (round 2): at [`MAX_ANCHORS`] entries `pin_members` must still drop
    /// the dead pin for a reused pid and send the new process on that pid
    /// through `verify`; it must not stop the loop before `is_pinned`.
    #[test]
    fn pin_members_at_capacity_replaces_reused_pin() {
        let fake = Fake::new();
        fake.set_obs(10, Some(obs_live(10, 50))); // gate
        // The old process is still visible to the pre-scan prune, so its pin
        // holds and the table stays full; pid 30 is reused only when the scan
        // runs, putting the capacity check in front of `is_pinned` on trial.
        fake.set_obs(30, Some(obs_live(10, 100)));
        fake.set_scan(Some(vec![30]));
        fake.mutate_on_scan(30, Some(obs_live(10, 200))); // new process on reused pid 30
        let mut core = fake_core(10, fake, &[(10, 50, true), (30, 100, false)]);
        while core.anchors.len() < MAX_ANCHORS {
            let pid = 100 + core.anchors.len() as u32;
            // Valid pins, so the pre-scan prune (P3-12) keeps the table full.
            core.backend.set_obs(pid, Some(obs_live(10, 50)));
            core.anchors.push(Anchor { fd: FakeFd { pid, serial: 0 }, start: 50, gate: false });
        }
        assert_eq!(core.anchors.len(), MAX_ANCHORS);
        assert_eq!(core.pin_members(), MAX_ANCHORS, "the table stays at capacity");
        let anchors = core.backend.anchor_pids(&core);
        assert!(!anchors.contains(&(30, 100)), "the dead pin is removed even at capacity: {anchors:?}");
        assert!(anchors.contains(&(30, 200)), "the new process is verified and pinned: {anchors:?}");
    }

    /// Card P3-12: without an early prune, pins whose process was reaped and
    /// whose pid was not reused stay in the table and fill it up, so a new
    /// member cannot be pinned. Every stale non-gate pin is dropped before the
    /// scan, freeing its slot for the new member in the same call.
    #[test]
    fn stale_pins_are_pruned_before_scan() {
        let fake = Fake::new();
        fake.set_obs(10, Some(obs_live(10, 50))); // gate
        let members: Vec<u32> = (100..100 + (MAX_ANCHORS as u32 - 1)).collect();
        for (i, &pid) in members.iter().enumerate() {
            fake.set_obs(2000 + pid, Some(obs_live(10, 60 + i as u64)));
        }
        let scanned: Vec<u32> = members.iter().map(|&pid| 2000 + pid).collect();
        fake.set_scan(Some(scanned.clone()));
        let mut core = fake_core(10, fake, &[(10, 50, true)]);
        assert_eq!(core.pin_members(), MAX_ANCHORS, "gate plus members fill the table");
        assert_eq!(core.anchors.len(), MAX_ANCHORS);
        // All non-gate members are reaped: their pid is gone from /proc.
        for &pid in &scanned {
            core.backend.set_obs(pid, None);
        }
        // The next scan finds one new valid member in the session.
        core.backend.set_obs(999, Some(obs_live(10, 500)));
        core.backend.set_scan(Some(vec![999]));
        let count = core.pin_members();
        let anchors = core.backend.anchor_pids(&core);
        assert!(anchors.contains(&(999, 500)), "the new member is pinned: {anchors:?}");
        assert!(anchors.contains(&(10, 50)), "the gate anchor is kept: {anchors:?}");
        for &pid in &scanned {
            assert!(!anchors.iter().any(|&(p, _)| p == pid), "stale pin {pid} is removed: {anchors:?}");
        }
        assert_eq!(anchors.len(), 2, "only the gate and the new member remain: {anchors:?}");
        assert!(count <= MAX_ANCHORS, "anchor count stays within the cap: {count}");
    }

    /// Card P3-12 M2: the pre-scan prune does not depend on the scan
    /// succeeding. When the scan returns no result (`None`), stale non-gate
    /// pins are already removed, the gate stays, and `pin_members` returns
    /// the remaining anchor count.
    #[test]
    fn stale_pins_pruned_when_scan_has_no_result() {
        let fake = Fake::new();
        fake.set_obs(10, Some(obs_live(10, 50))); // gate
        fake.set_obs(20, Some(obs_live(10, 60))); // member that will be reaped
        fake.set_obs(30, Some(obs_live(10, 70))); // member that will be reaped
        fake.set_scan(None); // the scan returns no result
        let mut core = fake_core(10, fake, &[(10, 50, true), (20, 60, false), (30, 70, false)]);
        core.backend.set_obs(20, None); // pid 20 is gone from /proc
        core.backend.set_obs(30, None); // pid 30 is gone from /proc
        let count = core.pin_members();
        let anchors = core.backend.anchor_pids(&core);
        assert!(!anchors.contains(&(20, 60)), "the stale pin is removed without a scan result: {anchors:?}");
        assert!(!anchors.contains(&(30, 70)), "the stale pin is removed without a scan result: {anchors:?}");
        assert!(anchors.contains(&(10, 50)), "the gate anchor is kept: {anchors:?}");
        assert_eq!(anchors, vec![(10, 50)], "only the gate anchor remains: {anchors:?}");
        assert_eq!(count, anchors.len(), "the returned count is the remaining anchor count");
    }

    /// Card P3-12: the gate anchor is not pruned by the pre-scan cleanup when
    /// its stat cannot be read for the moment; it is released only through
    /// `pty.release` (spec §12.12).
    #[test]
    fn gate_anchor_not_pruned() {
        let fake = Fake::new();
        fake.set_obs(10, None); // gate stat temporarily unreadable
        fake.set_scan(Some(vec![]));
        let mut core = fake_core(10, fake, &[(10, 50, true)]);
        assert_eq!(core.pin_members(), 1, "the gate stays in the table");
        let anchors = core.backend.anchor_pids(&core);
        assert_eq!(anchors, vec![(10, 50)], "the gate anchor is not pruned");
        assert!(core.anchors.iter().any(|a| a.gate), "anchor 0 is still the gate");
    }

    /// M2: the session loses its anchor during the scan: `signal` stops with
    /// `Err(Unidentified)` and sends nothing to the unpinned candidate.
    #[test]
    fn signal_mid_scan_anchor_loss_is_unidentified() {
        let fake = Fake::new();
        fake.set_obs(10, Some(obs_live(10, 50))); // gate anchor
        fake.set_obs(20, Some(obs_live(10, 60))); // unpinned candidate
        fake.set_scan(Some(vec![20]));
        fake.mutate_on_scan(10, None); // anchor disappears when the scan runs
        let mut core = fake_core(10, fake, &[(10, 50, true)]);
        assert_eq!(core.signal(Sig::Kill, true), Err(Unidentified { sent: 0 }));
        assert!(core.backend.signals().is_empty(), "no signal after identity was lost");
    }

    /// M2: the last candidate is read while the anchor still holds, but the
    /// final `identified()` check loses the anchor: `verify` reports
    /// `Unidentified`, so `signal` returns `Err(Unidentified)`, not `Ok`.
    #[test]
    fn signal_last_candidate_anchor_loss_is_unidentified() {
        let fake = Fake::new();
        fake.set_obs(10, Some(obs_live(10, 50))); // gate anchor
        fake.set_obs(20, Some(obs_live(10, 60))); // last candidate
        fake.set_scan(Some(vec![20]));
        // The candidate's verify read is the second read of pid 20 (the
        // pinned check is the first); after that read the anchor is gone.
        fake.mutate_on_read(20, 2, 10, None);
        let mut core = fake_core(10, fake, &[(10, 50, true)]);
        assert_eq!(core.signal(Sig::Kill, true), Err(Unidentified { sent: 0 }));
        assert!(core.backend.signals().is_empty(), "the candidate is not signalled");
    }

    /// Every anchor disappears after one member was signalled (a killed job
    /// that is cleaned up meanwhile): the signal that was sent is reported.
    #[test]
    fn signals_sent_before_identity_loss_are_counted() {
        let fake = Fake::new();
        fake.set_obs(10, Some(obs_live(10, 50))); // gate anchor
        fake.set_obs(20, Some(obs_live(10, 60))); // signalled and pinned
        fake.set_obs(30, Some(obs_live(10, 70))); // next candidate
        fake.set_scan(Some(vec![20, 30]));
        // Pid 30 is read by the pinned check, then by `verify`.
        fake.mutate_on_read(30, 1, 10, None);
        fake.mutate_on_read(30, 2, 20, None);
        let mut core = fake_core(10, fake, &[(10, 50, true)]);
        assert_eq!(core.signal(Sig::Kill, true), Err(Unidentified { sent: 1 }));
        assert_eq!(core.backend.signals(), vec![(20, Sig::Kill)], "nothing is sent after identity was lost");
    }

    /// `pin_gate` refuses a pid that does not lead its session and a wrong
    /// start time.
    #[test]
    fn pin_gate_requires_session_leader() -> std::io::Result<()> {
        let mut child = Command::new("sleep").arg("30").spawn()?;
        let pid = child.id();
        let start = read_start(pid, true).expect("child start");
        assert!(Session::pin_gate(pid, start).is_err(), "a child is not a session leader");
        let mut leader = spawn_leader("exec sleep 30", false)?;
        let sid = leader.id();
        let start = read_start(sid, true).expect("leader start");
        assert!(Session::pin_gate(sid, start + 1).is_err(), "a wrong start time is refused");
        kill_quietly(&mut child);
        kill_quietly(&mut leader);
        Ok(())
    }
}
