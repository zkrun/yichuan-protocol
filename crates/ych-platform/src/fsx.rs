//! Private staging for file publication (spec §4 item 5, §15.4, §16.1, §17.3).
//!
//! Unix: the new content is prepared inside a fresh 0700 directory created
//! in the target's parent, its mode and owner are set there, it is fsynced,
//! and a single `renameat` publishes it. Other users cannot open or replace
//! the staging file before it becomes visible.

use std::fs::Metadata;
#[cfg(not(windows))]
use std::io;
#[cfg(not(windows))]
use std::path::Path;

/// Attributes applied to a published file before the final rename.
#[derive(Debug)]
pub enum Attrs {
    /// Keep the existing target file's mode and owner (spec §15.4, §17.3).
    Keep(Metadata),
    /// New file with this exact mode and the daemon as owner.
    Mode(u32),
    /// New file created with mode 0644 before the kernel applies umask
    /// (spec §15.4). No `fchmod` is issued.
    New,
    /// Undo recreating a missing file from the mode and owner recorded at the
    /// change (spec §17.3): the full mode only when the file has (or can be
    /// given) the recorded owner and group, otherwise only `mode & 0700`.
    Recreate { mode: u32, owner: Option<(u32, u32)> },
    /// New private file (0600), owned by the daemon.
    Private,
}

#[cfg(not(windows))]
fn parent_and_name(target: &Path) -> io::Result<(&Path, &std::ffi::OsStr)> {
    let parent = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let name =
        target.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target has no file name"))?;
    Ok((parent, name))
}

#[cfg(unix)]
mod unix {
    use super::{Attrs, parent_and_name};
    use std::ffi::OsString;
    use std::fs::{File, Metadata};
    use std::io::{self, Write};
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use nix::errno::Errno;
    use nix::fcntl::{AtFlags, OFlag, open, openat, renameat};
    use nix::sys::stat::{Mode, fchmod, fstat, fstatat, mkdirat};
    use nix::unistd::{Gid, Uid, UnlinkatFlags, fchown, fsync, getegid, geteuid, unlinkat};

    const STAGE_PREFIX: &str = ".ych-stage-";
    const MAX_STAGE_ATTEMPTS: u32 = 16;
    static NEXT: AtomicU64 = AtomicU64::new(0);

    /// Open `path` with `O_PATH`: follows symlinks, and neither blocks on a
    /// FIFO nor counts as its reader. Not `OpenOptions::custom_flags`: std
    /// clears the `O_ACCMODE` bits there, and musl counts `O_PATH` among them,
    /// so a musl build would open the file for reading instead.
    #[cfg(target_os = "linux")]
    pub fn open_path(path: &Path) -> io::Result<File> {
        Ok(File::from(open(path, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())?))
    }

    /// Publish `bytes` to `target`: write and set `attrs` inside a private
    /// staging directory, fsync, then rename over `target` (spec §4 item 5).
    pub fn publish(target: &Path, bytes: &[u8], attrs: Attrs) -> io::Result<()> {
        let (parent, name) = parent_and_name(target)?;
        let parent_fd = open_parent(parent)?;
        let (stage_fd, stage_name) = create_stage(&parent_fd)?;
        let result = (|| -> io::Result<()> {
            let create_mode = if matches!(&attrs, Attrs::New) { 0o644 } else { 0o600 };
            let fd = openat(
                stage_fd.as_fd(),
                "f",
                OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_WRONLY | OFlag::O_CLOEXEC,
                Mode::from_bits_truncate(create_mode),
            )
            .map_err(io::Error::from)?;
            let mut file = File::from(fd);
            file.write_all(bytes)?;
            apply_attrs(&file, attrs)?;
            file.sync_all()?;
            drop(file);
            call_before_rename_hook(&parent.join(&stage_name).join("f"))?;
            renameat(stage_fd.as_fd(), "f", parent_fd.as_fd(), name).map_err(io::Error::from)?;
            fsync(parent_fd.as_fd()).map_err(io::Error::from)?;
            Ok(())
        })();
        cleanup_stage(&parent_fd, &stage_fd, &stage_name);
        result
    }

    /// Two-step spool commit (spec §16.1): open and validate the spool, hash
    /// it through [`SpoolCommit::file`], then move and publish it without
    /// copying. `spool` and `target` may live in different directories on the
    /// same filesystem.
    #[derive(Debug)]
    pub struct SpoolCommit {
        spool_dir: OwnedFd,
        spool_file: File,
        spool_name: OsString,
        target_parent: OwnedFd,
        target_name: OsString,
        target_parent_path: PathBuf,
    }

    /// Outcome of [`SpoolCommit::publish`].
    #[derive(Debug)]
    pub enum SpoolError {
        /// Failed before the final rename: the target is unchanged. With
        /// `spool_kept`, the spool is back at its original name, owned by
        /// the daemon with mode 0600.
        Before { err: io::Error, spool_kept: bool },
        /// The final rename succeeded and `fsync(parent)` failed: the target
        /// state is unknown (spec §17.1 re-checks it in `Txn::end`).
        After(io::Error),
    }

    impl SpoolCommit {
        /// Open and validate the spool and the target's parent directory.
        pub fn open(spool: &Path, target: &Path) -> io::Result<Self> {
            let (target_parent, target_name) = parent_and_name(target)?;
            let target_parent_fd = open_parent(target_parent)?;
            let (spool_parent, spool_name) = parent_and_name(spool)?;
            let spool_parent_canon = std::fs::canonicalize(spool_parent).map_err(|_| spool_missing())?;
            let spool_dir = open_parent(&spool_parent_canon).map_err(|_| spool_missing())?;
            let fd = openat(
                spool_dir.as_fd(),
                spool_name,
                OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| spool_missing())?;
            let spool_file = File::from(fd);
            let meta = spool_file.metadata().map_err(|_| spool_missing())?;
            check_spool(&meta, geteuid().as_raw())?;
            Ok(Self {
                spool_dir,
                spool_file,
                spool_name: spool_name.to_os_string(),
                target_parent: target_parent_fd,
                target_name: target_name.to_os_string(),
                target_parent_path: target_parent.to_path_buf(),
            })
        }

        /// The same descriptor used to hash the spool in `put.commit`.
        pub fn file(&self) -> &File {
            &self.spool_file
        }

        /// Move the spool into a staging directory, verify its identity,
        /// apply `attrs`, fsync and rename it over the target.
        pub fn publish(self, attrs: Attrs) -> Result<(), SpoolError> {
            let Self { spool_dir, spool_file, spool_name, target_parent, target_name, target_parent_path } = self;
            let (stage_fd, stage_name) = match create_stage(&target_parent) {
                Ok(stage) => stage,
                Err(err) => return Err(SpoolError::Before { err, spool_kept: true }),
            };
            let mut leave_stage = false;
            let result = (|| -> Result<(), SpoolError> {
                if let Err(e) = renameat(spool_dir.as_fd(), spool_name.as_os_str(), stage_fd.as_fd(), "f") {
                    // Includes EXDEV: the spool has not moved.
                    return Err(SpoolError::Before { err: e.into(), spool_kept: true });
                }
                let opened = match fstat(&spool_file) {
                    Ok(meta) => meta,
                    Err(e) => {
                        return Err(rollback_swapped(&stage_fd, &spool_dir, &spool_name, e.into(), &mut leave_stage));
                    }
                };
                let staged = match fstatat(stage_fd.as_fd(), "f", AtFlags::AT_SYMLINK_NOFOLLOW) {
                    Ok(meta) => meta,
                    Err(e) => {
                        return Err(rollback_swapped(&stage_fd, &spool_dir, &spool_name, e.into(), &mut leave_stage));
                    }
                };
                if (opened.st_dev, opened.st_ino) != (staged.st_dev, staged.st_ino) {
                    let err = io::Error::other("spool was replaced after verification");
                    return Err(rollback_swapped(&stage_fd, &spool_dir, &spool_name, err, &mut leave_stage));
                }
                apply_attrs(&spool_file, attrs)
                    .map_err(|e| rollback_kept(&stage_fd, &spool_file, &spool_dir, &spool_name, e))?;
                spool_file.sync_all().map_err(|e| rollback_kept(&stage_fd, &spool_file, &spool_dir, &spool_name, e))?;
                call_before_rename_hook(&target_parent_path.join(&stage_name).join("f"))
                    .map_err(|e| rollback_kept(&stage_fd, &spool_file, &spool_dir, &spool_name, e))?;
                if let Err(e) = renameat(stage_fd.as_fd(), "f", target_parent.as_fd(), target_name.as_os_str()) {
                    return Err(rollback_kept(&stage_fd, &spool_file, &spool_dir, &spool_name, e.into()));
                }
                fsync(target_parent.as_fd()).map_err(|e| SpoolError::After(e.into()))
            })();
            if !leave_stage {
                cleanup_stage(&target_parent, &stage_fd, &stage_name);
            }
            result
        }
    }

    fn spool_missing() -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, "transfer spool missing")
    }

    /// Pure spool validation: regular file, owned by the daemon, no group or
    /// other permissions, and a single link (no shared upload inode).
    fn check_spool(meta: &Metadata, euid: u32) -> io::Result<()> {
        if meta.is_file() && meta.uid() == euid && meta.mode() & 0o077 == 0 && meta.nlink() == 1 {
            Ok(())
        } else {
            Err(spool_missing())
        }
    }

    /// Pure staging-directory validation: a directory owned by the daemon
    /// with no group or other permissions.
    pub(super) fn check_stage(meta: &Metadata, euid: u32) -> io::Result<()> {
        if !meta.is_dir() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "staging entry is not a directory"));
        }
        if meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "staging directory is not owned by the daemon",
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "staging directory is not private"));
        }
        Ok(())
    }

    /// Restore a spool whose inode matched the verified fd: put its owner and
    /// mode back through that same open fd (no read permission is needed, so
    /// a `mode: 0200` upload can still be returned), then rename it back.
    fn rollback_kept(
        stage_fd: &File,
        spool_file: &File,
        spool_dir: &OwnedFd,
        spool_name: &std::ffi::OsStr,
        err: io::Error,
    ) -> SpoolError {
        let restored = (|| -> io::Result<()> {
            let meta = fstat(spool_file).map_err(io::Error::from)?;
            let (euid, egid) = (geteuid(), getegid());
            if meta.st_uid != euid.as_raw() || meta.st_gid != egid.as_raw() {
                fchown(spool_file, Some(euid), Some(egid)).map_err(io::Error::from)?;
            }
            fchmod(spool_file, Mode::from_bits_truncate(0o600)).map_err(io::Error::from)?;
            renameat(stage_fd.as_fd(), "f", spool_dir.as_fd(), spool_name).map_err(io::Error::from)?;
            Ok(())
        })();
        let spool_kept = restored.is_ok();
        if !spool_kept {
            let _ = unlinkat(stage_fd.as_fd(), "f", UnlinkatFlags::NoRemoveDir);
        }
        SpoolError::Before { err, spool_kept }
    }

    /// The staged inode differs from the verified spool: it is not this
    /// upload, so put it back unchanged. If that fails, leave it and its
    /// staging directory in place.
    fn rollback_swapped(
        stage_fd: &File,
        spool_dir: &OwnedFd,
        spool_name: &std::ffi::OsStr,
        err: io::Error,
        leave_stage: &mut bool,
    ) -> SpoolError {
        if renameat(stage_fd.as_fd(), "f", spool_dir.as_fd(), spool_name).is_err() {
            *leave_stage = true;
        }
        SpoolError::Before { err, spool_kept: false }
    }

    fn open_parent(parent: &Path) -> io::Result<OwnedFd> {
        open(parent, OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, Mode::empty()).map_err(io::Error::from)
    }

    fn create_stage(parent_fd: &OwnedFd) -> io::Result<(File, String)> {
        let euid = geteuid().as_raw();
        for _ in 0..MAX_STAGE_ATTEMPTS {
            let seq = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("{STAGE_PREFIX}{}-{}", std::process::id(), seq);
            match mkdirat(parent_fd.as_fd(), name.as_str(), Mode::from_bits_truncate(0o700)) {
                Ok(()) => {
                    let fd = match openat(
                        parent_fd.as_fd(),
                        name.as_str(),
                        OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                        Mode::empty(),
                    ) {
                        Ok(fd) => fd,
                        Err(e) => {
                            // Only an empty directory is removed and a symlink
                            // is never followed. A restrictive umask that strips
                            // the owner read bit leaves a fresh 0700 directory
                            // unreadable for a non-root daemon, so opening it
                            // fails before it can be checked or fixed.
                            let _ = unlinkat(parent_fd.as_fd(), name.as_str(), UnlinkatFlags::RemoveDir);
                            let io_err = io::Error::from(e);
                            return Err(io::Error::new(
                                io_err.kind(),
                                format!("daemon umask removes owner read permission: {io_err}"),
                            ));
                        }
                    };
                    let file = File::from(fd);
                    let meta = file.metadata()?;
                    // On a failed identity check, never write into the
                    // directory and never remove it by name.
                    check_stage(&meta, euid)?;
                    if let Err(e) = fchmod(&file, Mode::from_bits_truncate(0o700)) {
                        cleanup_stage(parent_fd, &file, &name);
                        return Err(e.into());
                    }
                    return Ok((file, name));
                }
                Err(Errno::EEXIST) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "could not create a staging directory"))
    }

    fn cleanup_stage(parent_fd: &OwnedFd, stage_fd: &File, name: &str) {
        let _ = unlinkat(stage_fd.as_fd(), "f", UnlinkatFlags::NoRemoveDir);
        let (Ok(stage), Ok(entry)) = (fstat(stage_fd), fstatat(parent_fd.as_fd(), name, AtFlags::AT_SYMLINK_NOFOLLOW))
        else {
            return;
        };
        // Only remove the name when it still refers to the directory we hold.
        if (stage.st_dev, stage.st_ino) == (entry.st_dev, entry.st_ino) {
            let _ = unlinkat(parent_fd.as_fd(), name, UnlinkatFlags::RemoveDir);
        }
    }

    fn apply_attrs(file: &File, attrs: Attrs) -> io::Result<()> {
        match attrs {
            Attrs::Keep(meta) => {
                let (uid, gid) = (meta.uid(), meta.gid());
                let created = fstat(file).map_err(io::Error::from)?;
                if (created.st_uid, created.st_gid) != (uid, gid) {
                    fchown(file, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(io::Error::from)?;
                }
                set_mode(file, meta.mode() & 0o7777)
            }
            Attrs::Mode(mode) => set_mode(file, mode & 0o7777),
            Attrs::New => Ok(()),
            Attrs::Private => set_mode(file, 0o600),
            Attrs::Recreate { mode, owner } => {
                let same_owner = match owner {
                    Some((uid, gid)) => {
                        let created = fstat(file).map_err(io::Error::from)?;
                        (created.st_uid, created.st_gid) == (uid, gid)
                            || fchown(file, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).is_ok()
                    }
                    None => false,
                };
                set_mode(file, if same_owner { mode & 0o7777 } else { mode & 0o700 })
            }
        }
    }

    fn set_mode(file: &File, mode: u32) -> io::Result<()> {
        maybe_fail_fchmod()?;
        fchmod(file, Mode::from_bits_truncate(mode as nix::sys::stat::mode_t)).map_err(io::Error::from)
    }

    #[cfg(test)]
    pub(super) fn next_stage_seq() -> u64 {
        NEXT.load(Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub type BeforeRenameHook = Box<dyn FnMut(&Path) -> io::Result<()>>;

    #[cfg(any(test, feature = "test-hooks"))]
    thread_local! {
        static BEFORE_RENAME: std::cell::RefCell<Option<BeforeRenameHook>> = std::cell::RefCell::new(None);
        static FAIL_NEXT_FCHMOD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn set_before_rename_hook(hook: Option<BeforeRenameHook>) {
        BEFORE_RENAME.with(|slot| *slot.borrow_mut() = hook);
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn fail_next_fchmod() {
        FAIL_NEXT_FCHMOD.with(|flag| flag.set(true));
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn clear_fail_fchmod() {
        FAIL_NEXT_FCHMOD.with(|flag| flag.set(false));
    }

    #[cfg(any(test, feature = "test-hooks"))]
    fn call_before_rename_hook(path: &Path) -> io::Result<()> {
        BEFORE_RENAME.with(|slot| match slot.borrow_mut().as_mut() {
            Some(hook) => hook(path),
            None => Ok(()),
        })
    }

    #[cfg(not(any(test, feature = "test-hooks")))]
    fn call_before_rename_hook(_path: &Path) -> io::Result<()> {
        Ok(())
    }

    #[cfg(any(test, feature = "test-hooks"))]
    fn maybe_fail_fchmod() -> io::Result<()> {
        FAIL_NEXT_FCHMOD.with(|flag| {
            if flag.replace(false) { Err(io::Error::other("test: injected fchmod failure")) } else { Ok(()) }
        })
    }

    #[cfg(not(any(test, feature = "test-hooks")))]
    fn maybe_fail_fchmod() -> io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
pub use crate::windows::fsx::{SpoolCommit, SpoolError, publish};
#[cfg(target_os = "linux")]
pub use unix::open_path;
#[cfg(all(unix, any(test, feature = "test-hooks")))]
#[doc(hidden)]
pub use unix::{BeforeRenameHook, clear_fail_fchmod, fail_next_fchmod, set_before_rename_hook};
#[cfg(unix)]
pub use unix::{SpoolCommit, SpoolError, publish};

#[cfg(not(any(unix, windows)))]
mod fallback {
    use super::{Attrs, parent_and_name};
    use std::fs::{File, OpenOptions};
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    /// Publish `bytes` to `target`: write and set `attrs` inside a private
    /// staging directory, fsync, then rename over `target` (spec §4 item 5).
    pub fn publish(target: &Path, bytes: &[u8], attrs: Attrs) -> io::Result<()> {
        let _ = attrs;
        let (parent, _) = parent_and_name(target)?;
        let tmp = parent.join(format!(
            ".ych-{}-{}-{}.tmp",
            std::process::id(),
            crate::now_ms(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| -> io::Result<()> {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, target)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    /// Non-Unix fallback: open the spool for hashing and rename it on publish.
    #[derive(Debug)]
    pub struct SpoolCommit {
        spool: PathBuf,
        target: PathBuf,
        file: File,
    }

    /// Outcome of [`SpoolCommit::publish`].
    #[derive(Debug)]
    pub enum SpoolError {
        /// Failed before the final rename: the target is unchanged.
        Before { err: io::Error, spool_kept: bool },
        /// The final rename succeeded and the following sync failed.
        After(io::Error),
    }

    impl SpoolCommit {
        pub fn open(spool: &Path, target: &Path) -> io::Result<Self> {
            let meta = std::fs::symlink_metadata(spool).map_err(|_| spool_missing())?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(spool_missing());
            }
            let file = OpenOptions::new().read(true).write(true).open(spool).map_err(|_| spool_missing())?;
            Ok(Self { spool: spool.to_path_buf(), target: target.to_path_buf(), file })
        }

        pub fn file(&self) -> &File {
            &self.file
        }

        pub fn publish(self, attrs: Attrs) -> Result<(), SpoolError> {
            let _ = attrs;
            let Self { spool, target, file } = self;
            drop(file);
            std::fs::rename(&spool, &target).map_err(|err| SpoolError::Before { err, spool_kept: true })
        }
    }

    fn spool_missing() -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, "transfer spool missing")
    }
}

#[cfg(not(any(unix, windows)))]
pub use fallback::{SpoolCommit, SpoolError, publish};

#[cfg(all(test, unix))]
mod tests {
    use super::{Attrs, SpoolCommit, SpoolError, publish, unix};
    use std::cell::RefCell;
    use std::ffi::CString;
    use std::fs;
    use std::io::{self, Read};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    /// Serialize the fsx tests that rely on the process-wide staging sequence
    /// and test hooks (`NEXT`).
    fn serial() -> MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
    }

    fn test_dir(name: &str) -> io::Result<PathBuf> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ych-fsx-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir)?;
        Ok(dir)
    }

    fn stage_entries(dir: &Path) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name.starts_with(".ych-stage-") {
                names.push(name);
            }
        }
        Ok(names)
    }

    fn spool_io(err: SpoolError) -> io::Error {
        io::Error::other(format!("unexpected spool publish failure: {err:?}"))
    }

    const UMASK_CHILD_ENV: &str = "YCH_FSX_UMASK_CHILD";
    const UMASK_TARGET_ENV: &str = "YCH_FSX_UMASK_TARGET";

    /// Start a fresh copy of this test binary running `test_name` only. The
    /// child sets its own umask and calls `publish` in that new process, so
    /// no allocating code runs between `fork` and `exec` in the parallel test
    /// process.
    fn spawn_umask_child(test_name: &str, target: &Path) -> io::Result<std::process::Output> {
        std::process::Command::new(std::env::current_exe()?)
            .arg(test_name)
            .env(UMASK_CHILD_ENV, "1")
            .env(UMASK_TARGET_ENV, target)
            .output()
    }

    fn umask_child_target() -> io::Result<PathBuf> {
        std::env::var_os(UMASK_TARGET_ENV)
            .map(PathBuf::from)
            .ok_or_else(|| io::Error::other("missing umask child target"))
    }

    fn assert_umask_child_succeeded(label: &str, output: &std::process::Output) -> io::Result<()> {
        if output.status.code() == Some(0) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "{label} child failed: {} (stderr: {})",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }

    fn assert_stage_path(root: &Path, stage_file: &Path) -> io::Result<()> {
        let stage_dir = stage_file.parent().ok_or_else(|| io::Error::other("stage file has no parent"))?;
        assert_eq!(stage_dir.parent(), Some(root), "stage file must be in a directory under the test root");
        let dir_name = stage_dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        assert!(dir_name.starts_with(".ych-stage-"), "stage directory name must start with .ych-stage-: {dir_name:?}");
        assert_eq!(stage_file.file_name().and_then(|n| n.to_str()), Some("f"));
        Ok(())
    }

    struct HookGuard;

    impl HookGuard {
        fn fail() -> Self {
            unix::set_before_rename_hook(Some(Box::new(|_| Err(io::Error::other("test: injected failure")))));
            Self
        }

        fn fail_fchmod() -> Self {
            unix::fail_next_fchmod();
            Self
        }

        fn set(hook: unix::BeforeRenameHook) -> Self {
            unix::set_before_rename_hook(Some(hook));
            Self
        }
    }

    impl Drop for HookGuard {
        fn drop(&mut self) {
            unix::set_before_rename_hook(None);
            unix::clear_fail_fchmod();
        }
    }

    #[test]
    fn publish_sets_content_mode_owner_and_leaves_no_stage() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("attrs")?;
        let me = dir.metadata()?;
        let target = dir.join("new.txt");
        publish(&target, b"hello", Attrs::Mode(0o640))?;
        assert_eq!(fs::read(&target)?, b"hello");
        let after = target.metadata()?;
        assert_eq!(after.permissions().mode() & 0o7777, 0o640);
        assert_eq!((after.uid(), after.gid()), (me.uid(), me.gid()));
        assert!(stage_entries(&dir)?.is_empty(), "no .ych-stage-* directory may remain");

        let existing = dir.join("keep.sh");
        fs::write(&existing, b"old")?;
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o751))?;
        let before = existing.metadata()?;
        publish(&existing, b"new", Attrs::Keep(before.clone()))?;
        assert_eq!(fs::read(&existing)?, b"new");
        let after = existing.metadata()?;
        assert_eq!(after.permissions().mode() & 0o7777, 0o751);
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        assert!(stage_entries(&dir)?.is_empty());

        let private = dir.join("private");
        publish(&private, b"p", Attrs::Private)?;
        assert_eq!(private.metadata()?.permissions().mode() & 0o7777, 0o600);
        assert!(stage_entries(&dir)?.is_empty());
        fs::remove_dir_all(dir)
    }

    #[test]
    fn publish_recreate_mode_rules() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("recreate")?;
        let me = dir.metadata()?;
        let same = dir.join("same");
        publish(&same, b"a", Attrs::Recreate { mode: 0o751, owner: Some((me.uid(), me.gid())) })?;
        assert_eq!(same.metadata()?.permissions().mode() & 0o7777, 0o751);

        let none = dir.join("none");
        publish(&none, b"b", Attrs::Recreate { mode: 0o4755, owner: None })?;
        assert_eq!(none.metadata()?.permissions().mode() & 0o7777, 0o700);

        let legacy = dir.join("legacy");
        publish(&legacy, b"c", Attrs::Recreate { mode: 0o600, owner: None })?;
        assert_eq!(legacy.metadata()?.permissions().mode() & 0o7777, 0o600);

        if me.uid() != 0 {
            let foreign = dir.join("foreign");
            publish(&foreign, b"d", Attrs::Recreate { mode: 0o4755, owner: Some((0, 0)) })?;
            let meta = foreign.metadata()?;
            assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
            assert_eq!((meta.uid(), meta.gid()), (me.uid(), me.gid()));
        }
        assert!(stage_entries(&dir)?.is_empty());
        fs::remove_dir_all(dir)
    }

    #[test]
    fn publish_failure_before_rename_keeps_target_and_cleans_stage() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("fail")?;
        let target = dir.join("target");
        fs::write(&target, b"old")?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640))?;
        let seen = Rc::new(RefCell::new(None));
        let seen_hook = Rc::clone(&seen);
        let guard = HookGuard::set(Box::new(move |path: &Path| {
            *seen_hook.borrow_mut() = Some(path.to_path_buf());
            Err(io::Error::other("test: injected rename failure"))
        }));
        let result = publish(&target, b"new", Attrs::Keep(target.metadata()?));
        drop(guard);
        assert!(result.is_err());
        let stage_file = seen.borrow().clone().ok_or_else(|| io::Error::other("hook not called"))?;
        assert_stage_path(&dir, &stage_file)?;
        assert_eq!(fs::read(&target)?, b"old");
        assert_eq!(target.metadata()?.permissions().mode() & 0o7777, 0o640);
        assert!(stage_entries(&dir)?.is_empty(), "failed publish must remove the staging directory");

        let fresh = dir.join("fresh");
        let guard = HookGuard::fail();
        assert!(publish(&fresh, b"x", Attrs::Mode(0o600)).is_err());
        drop(guard);
        assert!(!fresh.exists());
        assert!(stage_entries(&dir)?.is_empty());
        fs::remove_dir_all(dir)
    }

    #[test]
    fn spool_commit_verifies_publishes_and_can_retry_after_failure() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("spool")?;
        let spool = dir.join(".ych-x.part");
        let target = dir.join("target.bin");
        fs::write(&target, b"old")?;
        fs::write(&spool, b"payload")?;
        fs::set_permissions(&spool, fs::Permissions::from_mode(0o600))?;
        let commit = SpoolCommit::open(&spool, &target)?;
        let mut bytes = Vec::new();
        let mut reader = commit.file();
        reader.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"payload");
        commit.publish(Attrs::Mode(0o640)).map_err(spool_io)?;
        assert_eq!(fs::read(&target)?, b"payload");
        assert_eq!(target.metadata()?.permissions().mode() & 0o7777, 0o640);
        assert!(!spool.exists());
        assert!(stage_entries(&dir)?.is_empty());

        // A failure after the spool is moved into the stage puts it back as a
        // private daemon-owned 0600 file so the same transfer can commit again.
        let retry_target = dir.join("retry.bin");
        fs::write(&retry_target, b"keep")?;
        fs::write(&spool, b"retry-payload")?;
        fs::set_permissions(&spool, fs::Permissions::from_mode(0o600))?;
        let commit = SpoolCommit::open(&spool, &retry_target)?;
        let guard = HookGuard::fail_fchmod();
        let err = match commit.publish(Attrs::Mode(0o640)) {
            Ok(()) => return Err(io::Error::other("injected fchmod failure must fail publish")),
            Err(err) => err,
        };
        drop(guard);
        match err {
            SpoolError::Before { spool_kept, .. } => assert!(spool_kept, "spool must be returned to its name"),
            other => return Err(io::Error::other(format!("expected Before, got {other:?}"))),
        }
        let meta = spool.metadata()?;
        assert_eq!(fs::read(&spool)?, b"retry-payload");
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
        assert_eq!(meta.uid(), dir.metadata()?.uid(), "spool must be owned by the daemon again");
        assert_eq!(fs::read(&retry_target)?, b"keep");
        assert!(stage_entries(&dir)?.is_empty());
        let commit = SpoolCommit::open(&spool, &retry_target)?;
        commit.publish(Attrs::Mode(0o640)).map_err(spool_io)?;
        assert_eq!(fs::read(&retry_target)?, b"retry-payload");
        assert_eq!(retry_target.metadata()?.permissions().mode() & 0o7777, 0o640);
        assert!(!spool.exists());
        assert!(stage_entries(&dir)?.is_empty());

        // Replacing the spool after open is detected by the dev/ino check;
        // the swapped-in object is put back unchanged and spool_kept is false.
        let swap_target = dir.join("swap.bin");
        fs::write(&swap_target, b"old-swap")?;
        fs::write(&spool, b"original")?;
        fs::set_permissions(&spool, fs::Permissions::from_mode(0o600))?;
        let commit = SpoolCommit::open(&spool, &swap_target)?;
        let backup = dir.join("backup.part");
        fs::rename(&spool, &backup)?;
        fs::write(&spool, b"tampered")?;
        fs::set_permissions(&spool, fs::Permissions::from_mode(0o640))?;
        let swapped = spool.metadata()?;
        let err = match commit.publish(Attrs::Mode(0o600)) {
            Ok(()) => return Err(io::Error::other("replaced spool must be rejected")),
            Err(err) => err,
        };
        match err {
            SpoolError::Before { err, spool_kept } => {
                assert_eq!(err.kind(), io::ErrorKind::Other, "unexpected error: {err}");
                assert!(!spool_kept, "a swapped-in object is not the verified spool");
            }
            other => return Err(io::Error::other(format!("expected Before, got {other:?}"))),
        }
        assert_eq!(fs::read(&swap_target)?, b"old-swap");
        assert_eq!(fs::read(&backup)?, b"original");
        assert_eq!(fs::read(&spool)?, b"tampered");
        let after = spool.metadata()?;
        assert_eq!(after.permissions().mode() & 0o7777, 0o640, "swapped-in permissions must not be changed");
        assert_eq!((after.uid(), after.gid()), (swapped.uid(), swapped.gid()), "swapped-in owner must not change");
        assert!(stage_entries(&dir)?.is_empty());
        fs::remove_dir_all(dir)
    }

    #[test]
    fn spool_open_rejects_fifo_public_mode_and_extra_link_without_deleting() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("spool-check")?;
        let target = dir.join("target");

        // A FIFO must not block the open and must be rejected as a spool.
        let fifo = dir.join(".ych-fifo.part");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).map_err(io::Error::from)?;
        let err = match SpoolCommit::open(&fifo, &target) {
            Ok(_) => return Err(io::Error::other("FIFO must be rejected")),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(fs::symlink_metadata(&fifo)?.file_type().is_fifo(), "rejected FIFO must not be deleted");

        // Group/other permissions are rejected and the file is left alone.
        let public = dir.join(".ych-public.part");
        fs::write(&public, b"public")?;
        fs::set_permissions(&public, fs::Permissions::from_mode(0o644))?;
        let err = match SpoolCommit::open(&public, &target) {
            Ok(_) => return Err(io::Error::other("world-readable spool must be rejected")),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read(&public)?, b"public");
        assert_eq!(fs::symlink_metadata(&public)?.permissions().mode() & 0o777, 0o644);

        // A second hard link is rejected and both names remain.
        let linked = dir.join(".ych-linked.part");
        let other = dir.join("other-link");
        fs::write(&linked, b"linked")?;
        fs::set_permissions(&linked, fs::Permissions::from_mode(0o600))?;
        fs::hard_link(&linked, &other)?;
        assert_eq!(fs::symlink_metadata(&linked)?.nlink(), 2);
        let err = match SpoolCommit::open(&linked, &target) {
            Ok(_) => return Err(io::Error::other("multiply linked spool must be rejected")),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read(&linked)?, b"linked");
        assert!(other.exists());

        let valid = dir.join(".ych-valid.part");
        fs::write(&valid, b"ok")?;
        fs::set_permissions(&valid, fs::Permissions::from_mode(0o600))?;
        let commit = SpoolCommit::open(&valid, &target)?;
        assert_eq!(commit.file().metadata()?.nlink(), 1);
        drop(commit);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn check_stage_rejects_wrong_owner_and_public_mode() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("stage-check")?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let euid = nix::unistd::geteuid().as_raw();
        let meta = dir.metadata()?;
        assert!(unix::check_stage(&meta, euid).is_ok());
        assert!(
            unix::check_stage(&meta, euid.wrapping_add(1)).is_err(),
            "a directory owned by another uid must be rejected"
        );

        let public = dir.join("public");
        fs::create_dir(&public)?;
        fs::set_permissions(&public, fs::Permissions::from_mode(0o755))?;
        assert!(
            unix::check_stage(&public.metadata()?, euid).is_err(),
            "a staging directory with group or other bits must be rejected"
        );

        let file = dir.join("file");
        fs::write(&file, b"x")?;
        assert!(unix::check_stage(&file.metadata()?, euid).is_err(), "a non-directory must be rejected");
        fs::remove_dir_all(dir)
    }

    #[test]
    fn stage_creation_skips_existing_name_without_removing_it() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("stage-retry")?;
        let seq = unix::next_stage_seq();
        let blocker_name = format!(".ych-stage-{}-{}", std::process::id(), seq);
        let blocker = dir.join(&blocker_name);
        fs::create_dir(&blocker)?;
        fs::set_permissions(&blocker, fs::Permissions::from_mode(0o700))?;

        let target = dir.join("target");
        publish(&target, b"new", Attrs::Mode(0o640))?;
        assert_eq!(fs::read(&target)?, b"new");
        let meta = blocker.metadata()?;
        assert!(meta.is_dir());
        assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
        let leftover: Vec<_> = stage_entries(&dir)?.into_iter().filter(|name| name != &blocker_name).collect();
        assert!(leftover.is_empty(), "only the pre-existing collision directory may remain: {leftover:?}");
        fs::remove_dir_all(dir)
    }

    /// `Attrs::New` lets the kernel apply the child's umask (spec §15.4).
    /// The umask is set in a fresh process started with fork+exec, never in
    /// the parallel test process.
    #[test]
    #[allow(unsafe_code)]
    fn new_attrs_file_mode_follows_umask_in_forked_child() -> io::Result<()> {
        if std::env::var_os(UMASK_CHILD_ENV).is_some() {
            let target = umask_child_target()?;
            // SAFETY: this is a fresh child process started by `Command`;
            // setting its umask affects only this process.
            unsafe { nix::libc::umask(0o027) };
            let code = match publish(&target, b"hello", Attrs::New) {
                Ok(()) => 0,
                Err(_) => 2,
            };
            std::process::exit(code);
        }

        let _serial = serial();
        let dir = test_dir("umask-new")?;
        let target = dir.join("new.txt");
        let output = spawn_umask_child("new_attrs_file_mode_follows_umask_in_forked_child", &target)?;
        assert_umask_child_succeeded("umask 027", &output)?;
        assert_eq!(fs::read(&target)?, b"hello");
        assert_eq!(target.metadata()?.permissions().mode() & 0o7777, 0o640);
        assert!(stage_entries(&dir)?.is_empty());
        fs::remove_dir_all(dir)
    }

    /// A umask removing the owner read bit leaves a fresh 0300 staging
    /// directory unreadable for a non-root daemon: publish reports the umask
    /// and removes the empty directory. Root ignores the mode bits and succeeds.
    #[test]
    #[allow(unsafe_code)]
    fn umask_without_owner_read_is_reported_and_cleans_stage() -> io::Result<()> {
        if std::env::var_os(UMASK_CHILD_ENV).is_some() {
            let target = umask_child_target()?;
            let is_root = nix::unistd::Uid::effective().is_root();
            // SAFETY: this is a fresh child process started by `Command`;
            // setting its umask affects only this process.
            unsafe { nix::libc::umask(0o400) };
            let code = match publish(&target, b"hello", Attrs::New) {
                Ok(()) if is_root => 0,
                Ok(()) => 3,
                Err(_) if is_root => 4,
                Err(err) if err.to_string().contains("daemon umask removes owner read permission") => 0,
                Err(_) => 5,
            };
            std::process::exit(code);
        }

        let _serial = serial();
        let dir = test_dir("umask-no-read")?;
        let target = dir.join("new.txt");
        let is_root = nix::unistd::Uid::effective().is_root();
        let output = spawn_umask_child("umask_without_owner_read_is_reported_and_cleans_stage", &target)?;
        assert_umask_child_succeeded("umask 0400", &output)?;
        assert!(stage_entries(&dir)?.is_empty(), "failed staging open must remove the empty directory");
        if is_root {
            assert_eq!(fs::read(&target)?, b"hello");
        } else {
            assert!(!target.exists());
        }
        fs::remove_dir_all(dir)
    }

    /// A file already fchowned to its old owner is still unreachable by path
    /// from that owner before the final rename, because the staging directory
    /// is 0700 and owned by the daemon. Requires root to write as another uid.
    #[test]
    #[allow(unsafe_code)]
    fn staging_file_is_unreachable_by_old_owner_before_rename() -> io::Result<()> {
        use nix::sys::wait::{WaitStatus, waitpid};
        use nix::unistd::{ForkResult, Uid, fork};

        let _serial = serial();
        if !Uid::effective().is_root() {
            eprintln!(
                "skipping staging_file_is_unreachable_by_old_owner_before_rename: requires root to chown to another uid"
            );
            return Ok(());
        }
        let other = 65534u32;
        let dir = test_dir("window")?;
        // Other users can traverse the parent; only the 0700 staging directory blocks them.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        let target = dir.join("owned.txt");
        fs::write(&target, b"old")?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640))?;
        std::os::unix::fs::chown(&target, Some(other), Some(other))?;
        let meta = target.metadata()?;
        assert_eq!((meta.uid(), meta.gid()), (other, other));
        let target_c =
            CString::new(target.as_os_str().as_bytes()).map_err(|_| io::Error::other("target path contains NUL"))?;

        struct Seen {
            stage_file: Option<PathBuf>,
            child_code: Option<i32>,
        }
        let seen = Rc::new(RefCell::new(Seen { stage_file: None, child_code: None }));
        let seen_hook = Rc::clone(&seen);
        let guard = HookGuard::set(Box::new(move |path: &Path| {
            let cpath = CString::new(path.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
            seen_hook.borrow_mut().stage_file = Some(path.to_path_buf());
            // SAFETY: fork takes no arguments and its return value is checked.
            let child = match unsafe { fork() }.map_err(io::Error::from)? {
                ForkResult::Parent { child } => child,
                ForkResult::Child => {
                    // SAFETY: the child only calls async-signal-safe libc
                    // functions on pre-allocated data, then `_exit`.
                    unsafe {
                        if nix::libc::setgid(other as nix::libc::gid_t) != 0
                            || nix::libc::setuid(other as nix::libc::uid_t) != 0
                        {
                            nix::libc::_exit(2);
                        }
                        // Positive control: the same uid can open the original target,
                        // so an EACCES below is caused by the staging directory alone.
                        let target_fd = nix::libc::open(target_c.as_ptr(), nix::libc::O_RDONLY | nix::libc::O_CLOEXEC);
                        if target_fd < 0 {
                            nix::libc::_exit(4);
                        }
                        nix::libc::close(target_fd);
                        let fd = nix::libc::open(cpath.as_ptr(), nix::libc::O_RDONLY | nix::libc::O_CLOEXEC);
                        if fd >= 0 {
                            nix::libc::close(fd);
                            nix::libc::_exit(1);
                        }
                        let code = match nix::errno::Errno::last() {
                            nix::errno::Errno::EACCES => 0,
                            _ => 3,
                        };
                        nix::libc::_exit(code);
                    }
                }
            };
            match waitpid(child, None).map_err(io::Error::from)? {
                WaitStatus::Exited(_, code) => seen_hook.borrow_mut().child_code = Some(code),
                status => return Err(io::Error::other(format!("unexpected child status: {status:?}"))),
            }
            Ok(())
        }));

        publish(&target, b"new", Attrs::Keep(meta))?;
        drop(guard);
        let seen = seen.borrow();
        let stage_file = seen.stage_file.as_ref().ok_or_else(|| io::Error::other("hook not called"))?;
        assert_stage_path(&dir, stage_file)?;
        assert_eq!(
            seen.child_code,
            Some(0),
            "same-uid child must open the original target and get EACCES opening the staged file (4 = target open failed)"
        );
        let after = target.metadata()?;
        assert_eq!(fs::read(&target)?, b"new");
        assert_eq!(after.permissions().mode() & 0o7777, 0o640);
        assert_eq!((after.uid(), after.gid()), (other, other));
        assert!(stage_entries(&dir)?.is_empty());
        fs::remove_dir_all(dir)
    }
}
