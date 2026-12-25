//! W-05: private DACL for the state directory (spec §12.3 "Private files and
//! secrets", ADR-0017 decision A).
//!
//! "Private" means a DACL that grants access only to the daemon's account,
//! SYSTEM and Administrators. A new state root is created and given the fixed
//! protected DACL (`SE_DACL_PROTECTED` is set on the root only). An existing
//! root is validated per ACE and never modified: an extra allow ACE refuses
//! startup and is listed, so the user can fix the permissions as documented.

use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::RawHandle;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACE_INHERITED_OBJECT_TYPE_PRESENT, ACE_OBJECT_TYPE_PRESENT, ACL, ACL_SIZE_INFORMATION,
    AclSizeInformation, DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorControl,
    LookupAccountSidW, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE,
    ACCESS_ALLOWED_OBJECT_ACE_TYPE,
};

use crate::windows::security;

/// SYSTEM (`S-1-5-18`).
pub(crate) const SYSTEM_SID: &str = "S-1-5-18";
/// BUILTIN\Administrators (`S-1-5-32-544`).
pub(crate) const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// Fixed protected DACL for a new state root: SYSTEM, Administrators and the
/// current user, full access, inherited by children; `{SID}` is replaced with
/// the current user's SID.
pub const PRIVATE_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{SID})";

fn private_sddl(user_sid: &str) -> String {
    PRIVATE_SDDL.replace("{SID}", user_sid)
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// Frees a security descriptor allocated by `GetNamedSecurityInfoW`,
/// `GetSecurityInfo` or `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
struct LocalFreeBuffer(PSECURITY_DESCRIPTOR);

impl Drop for LocalFreeBuffer {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by a Win32 API with the local
            // allocator and is freed exactly once here.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// The result of validating one object's owner and effective DACL.
#[derive(Debug)]
pub(crate) struct PrivateCheck {
    owner: Option<String>,
    owner_ok: bool,
    dacl_present: bool,
    protected: bool,
    /// Allow ACE SIDs that are not SYSTEM, Administrators or the current user.
    extra: Vec<String>,
    /// The same SIDs formatted with their account name when it resolves.
    extra_display: Vec<String>,
}

impl PrivateCheck {
    fn is_private(&self, require_protected: bool) -> bool {
        self.owner_ok && self.dacl_present && self.extra.is_empty() && (!require_protected || self.protected)
    }

    /// A human-readable reason why the object is not private, ending with
    /// the documented fix hint; `None` when it is private.
    pub(crate) fn problem(&self, require_protected: bool) -> Option<String> {
        let mut reasons = Vec::new();
        if !self.owner_ok {
            let owner = self.owner.as_deref().unwrap_or("<missing>");
            reasons.push(format!("owner {owner} is not SYSTEM, Administrators or the current user"));
        }
        if !self.dacl_present {
            reasons.push("the DACL is missing (NULL DACL)".to_owned());
        }
        if !self.extra.is_empty() {
            reasons.push(format!("extra allow ACEs: {}", self.extra_display.join(", ")));
        }
        if require_protected && !self.protected {
            reasons.push("the DACL is not protected (SE_DACL_PROTECTED is not set)".to_owned());
        }
        if reasons.is_empty() {
            None
        } else {
            Some(format!(
                "{}; fix permissions as documented (grant access only to SYSTEM, Administrators and the current user)",
                reasons.join("; ")
            ))
        }
    }
}

fn is_trusted_sid(sid: &str, user_sid: &str) -> bool {
    sid == user_sid || sid == SYSTEM_SID || sid == ADMINISTRATORS_SID
}

#[allow(unsafe_code)]
fn wide_to_string(ptr: *const u16) -> String {
    // SAFETY: `ptr` is a NUL-terminated UTF-16 string alive for the read.
    unsafe {
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

#[allow(unsafe_code)]
fn sid_to_string(sid: PSID) -> io::Result<String> {
    if sid.is_null() {
        return Err(io::Error::other("missing SID"));
    }
    let mut raw: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is a valid SID; `raw` is a valid out pointer for the
    // allocated NUL-terminated UTF-16 string.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut raw) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a NUL-terminated UTF-16 string allocated by
    // `ConvertSidToStringSidW`.
    let sid = wide_to_string(raw);
    // SAFETY: `raw` was allocated by `ConvertSidToStringSidW` with the local
    // allocator, so `LocalFree` releases it.
    unsafe { LocalFree(raw.cast::<core::ffi::c_void>()) };
    Ok(sid)
}

/// `DOMAIN\name` (or `name`) for a SID, when the account can be resolved.
#[allow(unsafe_code)]
fn sid_to_account(sid: PSID) -> Option<String> {
    if sid.is_null() {
        return None;
    }
    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut kind = 0i32;
    // SAFETY: a null system name and zero-length buffers ask for the
    // required sizes; the call writes only the length out pointers.
    let ok = unsafe {
        LookupAccountSidW(ptr::null(), sid, ptr::null_mut(), &mut name_len, ptr::null_mut(), &mut domain_len, &mut kind)
    };
    if ok != 0 {
        return None;
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || name_len == 0 {
        return None;
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: both buffers are sized from the first call; the length
    // pointers are valid in/out parameters.
    let ok = unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if ok == 0 {
        return None;
    }
    let name = String::from_utf16_lossy(&name[..name_len as usize]);
    let domain = String::from_utf16_lossy(&domain[..domain_len as usize]);
    if name.is_empty() {
        None
    } else if domain.is_empty() {
        Some(name)
    } else {
        Some(format!("{domain}\\{name}"))
    }
}

/// Walk an effective DACL per ACE. Deny, audit and mandatory-label ACEs are
/// not restricted; every allow-type ACE's SID must be trusted.
#[allow(unsafe_code)]
fn inspect_dacl(dacl: *const ACL, user_sid: &str) -> io::Result<(bool, Vec<String>, Vec<String>)> {
    if dacl.is_null() {
        return Ok((false, Vec::new(), Vec::new()));
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    // SAFETY: `dacl` is a live ACL; `info` is a writable out structure of
    // the given size.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut extra = Vec::new();
    let mut extra_display = Vec::new();
    for index in 0..info.AceCount {
        let mut ace: *mut core::ffi::c_void = ptr::null_mut();
        // SAFETY: `dacl` is live and `index` is below its ACE count; `ace`
        // is a valid out pointer.
        let ok = unsafe { GetAce(dacl, index, &mut ace) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if ace.is_null() {
            continue;
        }
        // SAFETY: `GetAce` returned a pointer to an ACE inside the DACL; the
        // header is the first 4 bytes of every ACE.
        let header = unsafe { ptr::read_unaligned(ace.cast::<ACE_HEADER>()) };
        let sid_ptr: PSID = match header.AceType as u32 {
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                // Header (4 bytes) + mask (4 bytes), then the SID.
                // SAFETY: this ACE layout is 8 bytes before the SID and the
                // ACE is wholly inside the DACL.
                unsafe { ace.cast::<u8>().add(8).cast::<core::ffi::c_void>() }
            }
            ACCESS_ALLOWED_OBJECT_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE => {
                // Flags follow header and mask; the two GUIDs are present
                // only when the flags say so, and the SID follows them.
                // SAFETY: the flags word is at offset 8 of an object ACE
                // within the DACL; the GUIDs are skipped only when absent.
                unsafe {
                    let flags = ptr::read_unaligned(ace.cast::<u8>().add(8).cast::<u32>());
                    let mut offset = 12usize;
                    if flags & ACE_OBJECT_TYPE_PRESENT != 0 {
                        offset += 16;
                    }
                    if flags & ACE_INHERITED_OBJECT_TYPE_PRESENT != 0 {
                        offset += 16;
                    }
                    ace.cast::<u8>().add(offset).cast::<core::ffi::c_void>()
                }
            }
            _ => continue,
        };
        let sid = sid_to_string(sid_ptr)?;
        if !is_trusted_sid(&sid, user_sid) && !extra.contains(&sid) {
            let display = match sid_to_account(sid_ptr) {
                Some(account) => format!("{sid} ({account})"),
                None => sid.clone(),
            };
            extra.push(sid);
            extra_display.push(display);
        }
    }
    Ok((true, extra, extra_display))
}

#[allow(unsafe_code)]
fn inspect_descriptor(
    sd: PSECURITY_DESCRIPTOR,
    owner: PSID,
    dacl: *const ACL,
    user_sid: &str,
) -> io::Result<PrivateCheck> {
    let (owner_sid, owner_ok) = if owner.is_null() {
        (None, false)
    } else {
        let sid = sid_to_string(owner)?;
        let ok = is_trusted_sid(&sid, user_sid);
        (Some(sid), ok)
    };
    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    // SAFETY: `sd` is a live security descriptor; the out pointers are valid.
    let ok = unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let (dacl_present, extra, extra_display) = inspect_dacl(dacl, user_sid)?;
    Ok(PrivateCheck {
        owner: owner_sid,
        owner_ok,
        dacl_present,
        protected: control & SE_DACL_PROTECTED != 0,
        extra,
        extra_display,
    })
}

#[allow(unsafe_code)]
pub(crate) fn inspect_path(path: &Path) -> io::Result<PrivateCheck> {
    let wide = wide_path(path);
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is a NUL-terminated UTF-16 path alive across the call;
    // all out pointers are valid. On success `sd` is owned by the guard.
    let code = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let _guard = LocalFreeBuffer(sd);
    let user_sid = security::current_user_sid()?;
    inspect_descriptor(sd, owner, dacl, &user_sid)
}

/// Validate the owner and effective DACL of an open file object on its own
/// handle (`GetSecurityInfo`), never by path.
#[allow(unsafe_code)]
pub(crate) fn inspect_handle(handle: RawHandle) -> io::Result<PrivateCheck> {
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle` is a live file-object handle owned by the caller; all
    // out pointers are valid. On success `sd` is owned by the guard.
    let code = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let _guard = LocalFreeBuffer(sd);
    let user_sid = security::current_user_sid()?;
    inspect_descriptor(sd, owner, dacl, &user_sid)
}

/// Create a new state root with the fixed protected private DACL in one step
/// (`CreateDirectoryW` with `SECURITY_ATTRIBUTES`), so the directory carries
/// `SE_DACL_PROTECTED` and the private DACL from the moment it exists (the
/// protected bit is on the root only; children inherit through the `OICI`
/// ACEs). An existing path is never modified: the call fails with
/// `AlreadyExists`.
#[allow(unsafe_code)]
pub fn create_private_root(root: &Path) -> io::Result<()> {
    let user_sid = security::current_user_sid()?;
    let sddl = private_sddl(&user_sid);
    let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide_sddl` is a NUL-terminated UTF-16 string alive across the
    // call; `sd` is a valid out pointer.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = LocalFreeBuffer(sd);
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let wide_root = wide_path(root);
    // SAFETY: `wide_root` is a NUL-terminated UTF-16 path; `sa` points at the
    // live security descriptor owned by `_guard`.
    let ok = unsafe { CreateDirectoryW(wide_root.as_ptr(), &sa) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
            // Keep the raw OS error while reporting the `AlreadyExists` kind.
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, err.to_string()));
        }
        return Err(err);
    }
    Ok(())
}

/// Validate an existing root: it must be a directory whose owner and
/// effective DACL are private, with `SE_DACL_PROTECTED` set; an extra allow
/// ACE is listed and the ACL is never modified.
fn validate_existing_root(root: &Path) -> io::Result<()> {
    let meta = std::fs::metadata(root)?;
    if !meta.is_dir() {
        return Err(io::Error::other(format!("state directory {} is not a directory", root.display())));
    }
    let check = inspect_path(root)?;
    if check.is_private(true) {
        return Ok(());
    }
    let problem = check.problem(true).unwrap_or_else(|| "fix permissions as documented".to_owned());
    Err(io::Error::other(format!("state directory {} is not private: {problem}", root.display())))
}

/// Create the root; when another process created it first (`AlreadyExists`),
/// validate it once as an existing root without retrying or changing any ACL.
/// A newly created root is checked once more: a file system that ignores
/// security descriptors is refused instead of silently accepted.
fn create_new_root(root: &Path) -> io::Result<()> {
    match create_private_root(root) {
        Ok(()) => {
            let check = inspect_path(root)?;
            if check.is_private(true) {
                return Ok(());
            }
            let problem = check.problem(true).unwrap_or_else(|| "fix permissions as documented".to_owned());
            Err(io::Error::other(format!(
                "state directory {} was created but is not private: {problem}",
                root.display()
            )))
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => validate_existing_root(root),
        Err(e) => Err(e),
    }
}

/// Startup first step on Windows (spec §12.3 "Private files and secrets"):
/// a missing root is created atomically and gets the fixed protected DACL; an
/// existing root (including one that appears concurrently and makes the
/// create fail with `AlreadyExists`) is validated per ACE and refused (with
/// the extra ACEs listed) when it is not private, without changing any ACL.
pub fn prepare_private_root(root: &Path) -> io::Result<()> {
    match std::fs::metadata(root) {
        Ok(_) => validate_existing_root(root),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = root.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            create_new_root(root)
        }
        Err(e) => Err(e),
    }
}

/// Whether `path` has a private effective DACL and a trusted owner. The
/// protected bit is not required for children.
pub fn is_private(path: &Path) -> io::Result<bool> {
    Ok(inspect_path(path)?.is_private(false))
}

/// Whether `path` is a private state root: private as [`is_private`], plus
/// `SE_DACL_PROTECTED` on its DACL.
pub fn is_private_root(path: &Path) -> io::Result<bool> {
    Ok(inspect_path(path)?.is_private(true))
}

#[cfg(all(test, windows))]
mod tests {
    use std::ffi::OsStr;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{Arc, Barrier};

    use super::{create_private_root, inspect_path, is_private, is_private_root, prepare_private_root};

    fn temp_path(tag: &str) -> PathBuf {
        let unique =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        std::env::temp_dir().join(format!("ych-acl-{tag}-{}-{unique}", std::process::id()))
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

    /// Spec §12.3 "Private files and secrets": a new state root gets the fixed
    /// protected DACL (`SE_DACL_PROTECTED` on the root); files and the
    /// `secrets` subdirectory created normally inside inherit it without the
    /// protected bit.
    #[test]
    fn new_root_gets_protected_private_dacl() -> io::Result<()> {
        let root = temp_path("new");
        assert!(!root.exists(), "test root must not exist yet");
        prepare_private_root(&root)?;
        assert!(root.is_dir());
        assert!(is_private_root(&root)?, "a new root must be private and protected");
        assert!(is_private(&root)?);

        let file = root.join("host_id");
        std::fs::write(&file, b"x\n")?;
        let secrets = root.join("secrets");
        std::fs::create_dir(&secrets)?;
        assert!(is_private(&file)?, "a child file must inherit the private DACL");
        assert!(!is_private_root(&file)?, "the protected bit belongs to the root only");
        assert!(is_private(&secrets)?, "a child directory must inherit the private DACL");
        assert!(!is_private_root(&secrets)?, "children must not need the protected bit");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// Spec §12.3 "Private files and secrets": an existing root with an extra
    /// allow ACE is refused, the extra ACE/SID is listed and the ACL is not
    /// modified; after the user removes it, startup validation succeeds.
    #[test]
    fn existing_root_with_extra_allow_ace_is_refused_without_acl_change() -> io::Result<()> {
        let root = temp_path("existing-extra");
        prepare_private_root(&root)?;
        grant_users_read(&root);
        assert!(!is_private_root(&root)?, "Users allow ACE must make the root non-private");
        let check = inspect_path(&root)?;
        assert!(check.extra.iter().any(|sid| sid == "S-1-5-32-545"), "extra ACE SIDs: {:?}", check.extra);
        let before = acl_text(&root);

        let err = prepare_private_root(&root).expect_err("an existing root with Users:R must be refused");
        let msg = err.to_string();
        assert!(msg.contains("S-1-5-32-545"), "error must list the extra SID: {msg}");
        assert!(msg.contains("fix permissions as documented"), "error must hint at the documented fix: {msg}");
        assert_eq!(acl_text(&root), before, "refusing an existing root must not change any ACL");
        let check = inspect_path(&root)?;
        assert!(check.extra.iter().any(|sid| sid == "S-1-5-32-545"), "the extra ACE must stay in place");

        remove_users_grant(&root);
        assert!(is_private_root(&root)?, "removing the extra ACE must make the root private again");
        prepare_private_root(&root)?;
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// Spec §12.3 "Private files and secrets": an existing plain root is never
    /// silently fixed; it is refused as an existing root with its ACL intact.
    #[test]
    fn existing_plain_root_is_refused_without_acl_change() -> io::Result<()> {
        let root = temp_path("existing-plain");
        std::fs::create_dir_all(&root)?;
        let before = acl_text(&root);
        assert!(!is_private_root(&root)?, "a plain directory has no protected private DACL");
        let err = prepare_private_root(&root).expect_err("an existing plain root must be refused");
        assert!(!err.to_string().is_empty());
        assert_eq!(acl_text(&root), before, "refusing an existing root must leave its ACL untouched");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// Spec §12.3 "Private files and secrets", PR #82 M1: an existing
    /// directory is never modified (no ACL overwrite on the race path):
    /// `create_private_root` fails with `AlreadyExists` and leaves the ACL
    /// exactly as it was.
    #[test]
    fn create_private_root_refuses_existing() -> io::Result<()> {
        let root = temp_path("create-existing");
        std::fs::create_dir_all(&root)?;
        grant_users_read(&root);
        let before = acl_text(&root);
        let err = create_private_root(&root).expect_err("an existing path must not be created over");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "unexpected error: {err}");
        assert_eq!(acl_text(&root), before, "create_private_root must not change an existing directory's ACL");
        assert!(!is_private_root(&root)?, "the existing plain root stays non-private");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// Spec §12.3 "Private files and secrets", PR #82 M1: concurrent first
    /// starts on the same missing root all succeed; the single winner creates
    /// the root atomically with the protected private DACL and every loser
    /// validates that same root as existing without changing it.
    #[test]
    fn concurrent_prepare_yields_private_root() -> io::Result<()> {
        let root = temp_path("concurrent");
        assert!(!root.exists(), "test root must not exist yet");
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let root = root.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                prepare_private_root(&root)
            }));
        }
        for handle in handles {
            handle.join().expect("thread panicked")?;
        }
        assert!(is_private_root(&root)?, "the concurrently created root must be private and protected");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    /// Spec §12.3 "Private files and secrets": when an existing root is
    /// refused, nothing under it is created or modified (no subdirectories, no
    /// log; an existing `host_id` keeps its bytes). The daemon startup order
    /// is exercised by `conformance_win::secrets::startup_prepares_private_root_first`.
    #[test]
    fn refused_root_keeps_existing_records_and_creates_nothing() -> io::Result<()> {
        let root = temp_path("refused-order");
        std::fs::create_dir_all(&root)?;
        grant_users_read(&root);
        let host_id = root.join("host_id");
        std::fs::write(&host_id, b"existing-host-id\n")?;
        let before_id = std::fs::read(&host_id)?;
        let before_acl = acl_text(&root);

        assert!(prepare_private_root(&root).is_err());
        assert_eq!(std::fs::read(&host_id)?, before_id, "an existing host_id must not change");
        assert!(!root.join("jobs").exists(), "jobs/ must not be created before the root is prepared");
        assert!(!root.join("secrets").exists(), "secrets/ must not be created before the root is prepared");
        assert!(!root.join("audit.log").exists(), "logs must not be created before the root is prepared");
        assert_eq!(acl_text(&root), before_acl, "no ACL may be changed on refusal");
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}
