//! W-05: Windows secret store (spec §12.3 "Private files and secrets",
//! §12.7, §14, ADR-0017 decision A).
//!
//! The Linux counterparts are `shim::sudo::{private_dir, read_secret,
//! registered}`; `crate::secret_store` selects the platform.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType,
};

use super::acl;

/// Create/validate `state\secrets` and open (creating if needed) its lock
/// file `secrets\.lock`. Callers lock the returned file with `lock_shared` /
/// `try_lock` / `try_lock_shared` exactly as they lock the directory on Linux.
pub fn private_dir(state: &Path) -> io::Result<File> {
    let path = state.join("secrets");
    std::fs::create_dir_all(&path)?;
    if !acl::is_private(&path)? {
        return Err(io::Error::other(format!(
            "expected private secrets directory {} (fix permissions as documented: grant access only to SYSTEM, \
             Administrators and the current user)",
            path.display()
        )));
    }
    OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path.join(".lock"))
}

fn expected_private_secret(path: &Path, reason: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("expected private secret file {}: {reason}", path.display()))
}

/// Validate the secret file on one handle opened with
/// `FILE_FLAG_OPEN_REPARSE_POINT` (reparse points are refused like
/// `O_NOFOLLOW`): regular file, trusted owner, private effective DACL; then
/// read the content from that same handle with the Linux rules.
#[allow(unsafe_code)]
pub fn read_secret(path: &Path) -> io::Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let handle = file.as_raw_handle();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is a live handle owned by `file`; `info` is a valid
    // out pointer.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return Err(expected_private_secret(
            path,
            format!("cannot inspect the object: {}", io::Error::last_os_error()),
        ));
    }
    let attrs = info.dwFileAttributes;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(expected_private_secret(path, "reparse points are not allowed"));
    }
    if attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE) != 0 {
        return Err(expected_private_secret(path, "not a regular file"));
    }
    // SAFETY: `handle` is a live handle; `GetFileType` reads no pointers.
    let file_type = unsafe { GetFileType(handle) };
    if file_type != FILE_TYPE_DISK {
        return Err(expected_private_secret(path, "not a regular disk file"));
    }
    let check = acl::inspect_handle(handle)?;
    if let Some(problem) = check.problem(false) {
        return Err(expected_private_secret(path, problem));
    }
    let mut s = String::new();
    file.take(4097).read_to_string(&mut s)?;
    if s.ends_with('\n') {
        s.pop();
    }
    if s.is_empty() || s.len() > 4095 || s.contains(['\0', '\n', '\r']) {
        return Err(io::Error::other("invalid secret"));
    }
    Ok(s)
}

/// Values of all registered secrets: every entry of `state\secrets` whose
/// name does not start with `.` (so `.lock` and temporary files are skipped),
/// each read with [`read_secret`].
pub fn registered(state: &Path) -> io::Result<Vec<String>> {
    let mut values = Vec::new();
    for entry in std::fs::read_dir(state.join("secrets"))? {
        let entry = entry?;
        if !entry.file_name().as_encoded_bytes().starts_with(b".") {
            values.push(read_secret(&entry.path())?);
        }
    }
    Ok(values)
}

#[cfg(all(test, windows))]
mod tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::{private_dir, read_secret, registered};
    use crate::windows::acl::{is_private, is_private_root, prepare_private_root};

    fn temp_path(tag: &str) -> PathBuf {
        let unique =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        std::env::temp_dir().join(format!("ych-win-secrets-{tag}-{}-{unique}", std::process::id()))
    }

    fn icacls(path: &Path, args: &[&str]) -> io::Result<std::process::Output> {
        Command::new("icacls").arg(path.as_os_str()).args(args.iter().map(OsStr::new)).output()
    }

    fn grant_users_read(path: &Path) {
        let out = icacls(path, &["/grant", "*S-1-5-32-545:R"]).expect("run icacls /grant");
        assert!(out.status.success(), "icacls /grant failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn remove_users_grant(path: &Path) {
        let out = icacls(path, &["/remove:g", "*S-1-5-32-545"]).expect("run icacls /remove:g");
        assert!(out.status.success(), "icacls /remove:g failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn acl_text(path: &Path) -> String {
        let out = icacls(path, &[]).expect("run icacls");
        assert!(out.status.success(), "icacls failed: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn setup(tag: &str) -> io::Result<PathBuf> {
        let root = temp_path(tag);
        prepare_private_root(&root)?;
        Ok(root)
    }

    fn write_secret(root: &Path, name: &str, bytes: &[u8]) -> io::Result<PathBuf> {
        let secrets = root.join("secrets");
        fs::create_dir_all(&secrets)?;
        let path = secrets.join(name);
        let _ = fs::remove_file(&path);
        fs::write(&path, bytes)?;
        Ok(path)
    }

    /// Spec §12.3 "Private files and secrets": `state\secrets` and its
    /// inherited files are private; the lock file is `secrets\.lock`;
    /// `registered` reads dot-free entries only.
    #[test]
    fn private_dir_and_registered() -> io::Result<()> {
        let root = setup("dir")?;
        let _lock = private_dir(&root)?;
        let secrets = root.join("secrets");
        assert!(secrets.is_dir());
        assert!(is_private(&secrets)?, "secrets/ must inherit the private root DACL");
        assert!(!is_private_root(&secrets)?, "children do not carry the protected bit");
        assert!(secrets.join(".lock").is_file());

        let path = write_secret(&root, "tok", b"value\n")?;
        assert!(is_private(&path)?, "a file created in secrets/ is private by inheritance");
        assert!(!is_private_root(&path)?);
        fs::write(secrets.join(".hidden"), b"hidden\n")?;
        assert_eq!(registered(&root)?, vec!["value".to_owned()]);
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    /// Spec §12.3 "Private files and secrets": callers lock the returned
    /// handle; the shared lock held by a job shim blocks an exclusive
    /// `try_lock` from `ych secret set`.
    #[test]
    fn lock_file_shared_and_exclusive() -> io::Result<()> {
        let root = setup("lock")?;
        let shared = private_dir(&root)?;
        shared.try_lock_shared()?;
        let exclusive = private_dir(&root)?;
        assert!(
            matches!(exclusive.try_lock(), Err(fs::TryLockError::WouldBlock)),
            "the exclusive lock must fail while the shared lock is held"
        );
        drop(shared);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match exclusive.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => return Err(e.into()),
            }
        }
        exclusive.unlock()?;
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    /// Spec §12.3 "Private files and secrets": a secrets directory that
    /// grants access to another account is refused with the documented error
    /// and is never repaired silently.
    #[test]
    fn non_private_secrets_directory_is_refused() -> io::Result<()> {
        let root = setup("public-dir")?;
        let secrets = root.join("secrets");
        fs::create_dir(&secrets)?;
        grant_users_read(&secrets);
        let before = acl_text(&secrets);
        let err = private_dir(&root).expect_err("a public secrets directory must be refused");
        assert!(err.to_string().contains("expected private secrets directory"), "{err}");
        assert_eq!(acl_text(&secrets), before, "the ACL must not be modified");
        assert!(!is_private(&secrets)?);
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    /// Spec §12.3 "Private files and secrets", §12.7 §14: content rules match
    /// Linux — at most 4097 bytes read, one trailing `\n` removed, empty or
    /// over 4095 bytes or containing NUL/CR/LF is `invalid secret`.
    #[test]
    fn read_secret_content_rules() -> io::Result<()> {
        let root = setup("content")?;
        let ok_cases: Vec<(Vec<u8>, String)> = vec![
            (b"abc".to_vec(), "abc".to_owned()),
            (b"abc\n".to_vec(), "abc".to_owned()),
            (vec![b'a'; 4095], "a".repeat(4095)),
            ([vec![b'a'; 4095], vec![b'\n']].concat(), "a".repeat(4095)),
        ];
        for (index, (bytes, expected)) in ok_cases.into_iter().enumerate() {
            let path = write_secret(&root, &format!("ok{index}"), &bytes)?;
            assert!(is_private(&path)?);
            assert_eq!(read_secret(&path)?, expected, "case {index}");
        }
        let bad_cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"\n".to_vec(),
            vec![b'a'; 4096],
            [vec![b'a'; 4096], vec![b'\n']].concat(),
            vec![b'a'; 5000],
            b"a\0b".to_vec(),
            b"a\rb".to_vec(),
            b"a\nb\n".to_vec(),
            b"a\r\n".to_vec(),
            vec![0xff, 0xfe, 0x00],
        ];
        for (index, bytes) in bad_cases.into_iter().enumerate() {
            let path = write_secret(&root, &format!("bad{index}"), &bytes)?;
            let err = read_secret(&path).expect_err("invalid content must be refused");
            assert!(
                err.to_string().contains("invalid secret") || err.kind() == io::ErrorKind::InvalidData,
                "case {index}: {err}"
            );
        }
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    /// Spec §12.3 "Private files and secrets": an existing secret file with an
    /// extra explicit allow ACE is refused with an error hinting at the
    /// documented fix, and the ACE is not cleared; after the user removes it
    /// the file is accepted again. Inherited private secret files pass.
    #[test]
    fn extra_allow_ace_on_secret_file_is_refused_without_clearing() -> io::Result<()> {
        let root = setup("extra-file-ace")?;
        let path = write_secret(&root, "tok", b"value\n")?;
        assert!(is_private(&path)?, "an inherited secret file must be private");
        assert_eq!(read_secret(&path)?, "value");

        grant_users_read(&path);
        assert!(!is_private(&path)?, "the explicit Users allow ACE makes the file non-private");
        let before = acl_text(&path);
        let err = read_secret(&path).expect_err("a non-private secret file must be refused");
        let msg = err.to_string();
        assert!(msg.contains("expected private secret file"), "{msg}");
        assert!(msg.contains("fix permissions as documented"), "{msg}");
        assert!(msg.contains("S-1-5-32-545"), "the error must list the extra SID: {msg}");
        assert_eq!(acl_text(&path), before, "read_secret must not clear the extra ACE");
        assert!(!is_private(&path)?, "the extra ACE must still be present");
        assert!(registered(&root).is_err(), "registered must refuse a non-private secret file");

        remove_users_grant(&path);
        assert!(is_private(&path)?);
        assert_eq!(read_secret(&path)?, "value");
        assert_eq!(registered(&root)?, vec!["value".to_owned()]);
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    /// Spec §12.3 "Private files and secrets": a secret path is opened with
    /// `FILE_FLAG_OPEN_REPARSE_POINT`; a symbolic link is refused like
    /// `O_NOFOLLOW`. If `mklink` is not permitted, skip and print.
    #[test]
    fn reparse_point_is_refused() -> io::Result<()> {
        let root = setup("reparse")?;
        let secrets = root.join("secrets");
        let target = write_secret(&root, "target", b"real-value\n")?;
        let link = secrets.join("link");
        let status = Command::new("cmd").args(["/C", "mklink"]).arg(link.as_os_str()).arg(target.as_os_str()).output();
        let made = match status {
            Ok(out) => out.status.success(),
            Err(_) => false,
        };
        if !made {
            eprintln!("reparse_point_is_refused: mklink not permitted, skipping");
            let _ = fs::remove_dir_all(&root);
            return Ok(());
        }
        let err = read_secret(&link).expect_err("a reparse point must be refused");
        let msg = err.to_string();
        assert!(msg.contains("reparse") || msg.contains("expected private secret file"), "{msg}");
        assert_eq!(read_secret(&target)?, "real-value", "the real private secret still reads");
        let _ = fs::remove_file(&link);

        let dir_err = read_secret(&secrets).expect_err("a directory must be refused");
        assert!(dir_err.to_string().contains("expected private secret file"), "{dir_err}");
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
