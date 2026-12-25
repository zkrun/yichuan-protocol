//! Journal side of `job.input` (rev 4, spec §12.9 steps 1 and 3, §17.1;
//! W0-04). The input log decides what was accepted; these helpers make its
//! event exactly-once and durable: a record is journaled only if no event for
//! the same job and `n` follows its `after_seq` (complete lines past an
//! unpublished `head` count, so there is never a second one), and it is
//! committed only once that event is at or below the published head, which is
//! written only after the line was fsynced.

use std::io;

use ych_proto::hist::JournalEntry;

use super::{AppendError, Head, Journal, read_json};

/// What the `job.input` event of spec §17.1 records. No text, no secret values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InputEvent {
    /// Client name (`JournalEntry.by`).
    pub(crate) client: String,
    /// `key:SHA256:…` or `bearer:<name>` (`JournalEntry.auth`).
    pub(crate) auth: String,
    pub(crate) job: String,
    pub(crate) n: u64,
    pub(crate) key: String,
    /// `InputKind::name()` of each item, in order.
    pub(crate) items: Vec<String>,
    /// Total bytes of `text` and `line` items.
    pub(crate) bytes: u64,
    /// Written by recovery (spec §12.9 step 1), not by the accepting call.
    pub(crate) recovered: bool,
}

impl Journal {
    /// The published journal head `seq` (0 when empty): the `after_seq` of a
    /// record staged now. Its event, if ever written, has a larger `seq`.
    pub(crate) fn head_seq(&self) -> io::Result<u64> {
        let path = self.dir.join("head");
        if !path.try_exists()? {
            return Ok(0);
        }
        Ok(read_json::<Head>(&path)?.seq)
    }

    /// Append the `job.input` event. `NotWritten` means the journal is
    /// unchanged; `Unknown` means the line may be there (spec §12.9 step 3).
    pub(crate) fn input_accepted(&self, ev: &InputEvent) -> Result<u64, AppendError> {
        let mask = self.mask().map_err(|e| AppendError::NotWritten(io::Error::other(e.error.msg)))?;
        let mut e = JournalEntry {
            by: ev.client.clone(),
            auth: ev.auth.clone(),
            op: "job.input".into(),
            job: Some(ev.job.clone()),
            key: Some(ev.key.clone()),
            n: Some(ev.n),
            items: Some(ev.items.clone()),
            bytes: Some(ev.bytes),
            recovered: ev.recovered.then_some(true),
            ..Default::default()
        };
        super::redact(&mut e, &mask, &ev.job);
        let _guard = self.lock().map_err(AppendError::NotWritten)?;
        self.append_checked(e).map(|e| e.seq)
    }

    /// What the journal says about the `job.input` event of (`job`, `n`)
    /// after `after_seq` (spec §12.9 step 1). Verifies the whole file.
    pub(crate) fn find_input_event(&self, after_seq: u64, job: &str, n: u64) -> io::Result<InputAudit> {
        let _guard = self.lock()?;
        let path = self.dir.join("head");
        let saved = if path.try_exists()? { read_json::<Head>(&path)? } else { Head::empty() };
        let (mut found, mut next_prev) = (None, None);
        let check = self.scan(false, |e| {
            if Some(e.seq) == saved.seq.checked_add(1) {
                next_prev = Some(e.prev.clone());
            }
            if found.is_none()
                && e.seq > after_seq
                && e.op == "job.input"
                && e.job.as_deref() == Some(job)
                && e.n == Some(n)
            {
                found = Some(e.seq);
            }
        })?;
        // `scan` reports lines past the published head as a `head` fault.
        // That is only a lagging head if the line after it chains onto it;
        // any other fault (a bad line, chain or head) means damage.
        let head_ok = match &check.fault {
            None => true,
            Some(f) => f.reason == "head" && next_prev.as_deref() == Some(saved.hash.as_str()),
        };
        Ok(match found {
            _ if !head_ok => InputAudit::Damaged,
            Some(seq) if seq <= saved.seq => InputAudit::Durable,
            Some(_) => InputAudit::Unpublished,
            None => InputAudit::Absent,
        })
    }
}

/// The answer of [`Journal::find_input_event`]; what recovery (spec §12.9
/// step 1) does with a staged record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputAudit {
    /// The event is at or below the published head, so it was fsynced:
    /// commit the record.
    Durable,
    /// The event is in the file but past the published head (its fsync or
    /// the head update failed, so it may exist only in the page cache): not
    /// proof. Leave the record staged; the journal's startup recovery fsyncs
    /// and publishes the line (§17.1), after which it is `Durable`.
    Unpublished,
    /// No such event and the journal verifies: append it (`recovered: true`).
    Absent,
    /// The journal does not verify (a bad line anywhere, a broken chain, a
    /// head that matches no line): leave the record staged, append nothing.
    Damaged,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journal(tag: &str) -> io::Result<(std::path::PathBuf, Journal)> {
        let root =
            std::env::temp_dir().join(format!("ych-jinput-{tag}-{}-{}", std::process::id(), ych_platform::now_ms()));
        std::fs::create_dir(&root)?;
        let j = Journal::open(&root, [7; 32])?;
        Ok((root, j))
    }

    fn event(n: u64) -> InputEvent {
        InputEvent {
            client: "t".into(),
            auth: "bearer:t".into(),
            job: "j1".into(),
            n,
            key: "00000000000000000000000001".into(),
            items: vec!["line".into()],
            bytes: 1,
            recovered: false,
        }
    }

    #[test]
    fn written_event_is_found_after_its_after_seq_only() -> io::Result<()> {
        let (_root, j) = journal("found")?;
        let after = j.head_seq()?;
        let seq = j.input_accepted(&event(1)).map_err(AppendError::into_io)?;
        assert!(seq > after);
        assert_eq!(j.find_input_event(after, "j1", 1)?, InputAudit::Durable);
        assert_eq!(j.find_input_event(seq, "j1", 1)?, InputAudit::Absent, "only lines after after_seq count");
        assert_eq!(j.find_input_event(after, "j1", 2)?, InputAudit::Absent);
        assert_eq!(j.find_input_event(after, "j2", 1)?, InputAudit::Absent);
        Ok(())
    }

    /// The line is written but `head` was not published: the append is
    /// `Unknown` and the event is found but `Unpublished` (a failed fsync
    /// leaves the same state, so it is never taken as proof). Nothing more
    /// can be appended until startup recovery fsyncs and adopts the line;
    /// then it is `Durable`, exactly once.
    #[test]
    fn unpublished_head_is_unknown_and_found() -> io::Result<()> {
        let (root, j) = journal("head")?;
        let after = j.head_seq()?;
        // Make head publication fail after the line is written: its
        // temporary file `head.tmp` cannot be created.
        let tmp = root.join("journal/head.tmp");
        std::fs::create_dir(&tmp)?;
        let err = j.input_accepted(&event(1)).expect_err("head.tmp is a directory");
        assert!(matches!(err, AppendError::Unknown(_)), "{err:?}");
        std::fs::remove_dir(&tmp)?;
        assert_eq!(j.find_input_event(after, "j1", 1)?, InputAudit::Unpublished, "past head is not proof");
        assert_eq!(j.find_input_event(after, "j1", 2)?, InputAudit::Absent);
        let again = j.input_accepted(&event(1)).expect_err("head lags the file");
        assert!(matches!(again, AppendError::NotWritten(_)), "{again:?}");
        // Startup recovery adopts the line; the event exists exactly once.
        let j = Journal::open(&root, [7; 32])?;
        assert_eq!(j.find_input_event(after, "j1", 1)?, InputAudit::Durable);
        let lines = std::fs::read_to_string(root.join("journal/journal.jsonl"))?;
        assert_eq!(lines.lines().filter(|l| l.contains("\"job.input\"")).count(), 1);
        Ok(())
    }

    /// A torn line after a durable event makes the journal unverifiable:
    /// `Damaged`, never `Durable` (PR #48 review 3), for this record and others.
    #[test]
    fn damaged_journal_is_never_proof() -> io::Result<()> {
        use std::io::Write;
        let (root, j) = journal("torn")?;
        let after = j.head_seq()?;
        j.input_accepted(&event(1)).map_err(AppendError::into_io)?;
        assert_eq!(j.find_input_event(after, "j1", 1)?, InputAudit::Durable);
        let mut file = std::fs::OpenOptions::new().append(true).open(root.join("journal/journal.jsonl"))?;
        file.write_all(b"{\"seq\":")?;
        drop(file);
        assert_eq!(j.find_input_event(after, "j1", 1)?, InputAudit::Damaged);
        assert_eq!(j.find_input_event(after, "j1", 2)?, InputAudit::Damaged);
        Ok(())
    }

    /// A published head that matches no line (here: it names a line that is
    /// not in the file) is damage, not a lagging head.
    #[test]
    fn head_ahead_of_the_file_is_damage() -> io::Result<()> {
        let (root, j) = journal("ahead")?;
        let after = j.head_seq()?;
        j.input_accepted(&event(1)).map_err(AppendError::into_io)?;
        let head = root.join("journal/head");
        let mut saved: Head = read_json(&head)?;
        saved.seq += 1;
        ych_platform::write_json_atomic(&head, &saved)?;
        assert_eq!(j.find_input_event(after, "j1", 1)?, InputAudit::Damaged);
        Ok(())
    }
}
