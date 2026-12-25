//! W-05b: Windows file publication with DACLs (spec §12.3 "Files",
//! §15.4, §16.1, §17.3, ADR-0017 decision B).
//!
//! Content is written to a staging file created with an explicit protected
//! DACL that contains only the daemon's account and SYSTEM (no inherited
//! directory ACL), flushed and `sync_all`ed, and only then moved into place.
//! Replacing an existing file uses `ReplaceFileW` (backup in the same private
//! staging directory, never `REPLACEFILE_IGNORE_MERGE_ERRORS`) and keeps the
//! replaced file's DACL and attributes. A new file gets its directory's
//! inherited DACL only after the final name is in place. Transfer spools are
//! created in a private staging directory with the same protected DACL and
//! are validated per ACE when reopened.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_SUCCESS, ERROR_UNABLE_TO_MOVE_REPLACEMENT,
    ERROR_UNABLE_TO_MOVE_REPLACEMENT_2, ERROR_UNABLE_TO_REMOVE_REPLACED, GENERIC_READ, GENERIC_WRITE,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, GetAce,
    GetAclInformation, GetSecurityDescriptorControl, GetSecurityDescriptorDacl, INHERITED_ACE, InitializeAcl,
    InitializeSecurityDescriptor, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_DACL_AUTO_INHERIT_REQ, SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED, SECURITY_DESCRIPTOR, SetKernelObjectSecurity,
    SetSecurityDescriptorControl, SetSecurityDescriptorDacl, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DEVICE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TYPE_DISK, GetFileAttributesW, GetFileInformationByHandle, GetFileType,
    INVALID_FILE_ATTRIBUTES, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING, READ_CONTROL, ReplaceFileW,
    SetFileAttributesW, WRITE_DAC,
};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

use super::acl::SYSTEM_SID;
use crate::fsx::Attrs;
use crate::windows::security;

fn parent_and_name(target: &Path) -> io::Result<(&Path, &OsStr)> {
    let parent = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let name =
        target.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target has no file name"))?;
    Ok((parent, name))
}

const STAGE_PREFIX: &str = ".ych-stage-";
const SPOOL_PREFIX: &str = ".ych-spool-";
const MAX_DIR_ATTEMPTS: u32 = 16;
static NEXT: AtomicU64 = AtomicU64::new(0);

/// Protected private DACL for staging files and directories, spool files and
/// the temporary private fallback: the service account and SYSTEM only (no
/// inheritable ACEs, no Administrators; spec §12.3 "Files").
fn private_sddl() -> io::Result<String> {
    let user = security::current_user_sid()?;
    if user == SYSTEM_SID { Ok("D:P(A;;FA;;;SY)".to_owned()) } else { Ok(format!("D:P(A;;FA;;;SY)(A;;FA;;;{user})")) }
}

fn expected_private_sids() -> io::Result<Vec<String>> {
    let user = security::current_user_sid()?;
    let mut sids = vec![SYSTEM_SID.to_owned()];
    if user != SYSTEM_SID {
        sids.push(user);
    }
    Ok(sids)
}

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"));
    }
    wide.push(0);
    Ok(wide)
}

/// Frees a security descriptor allocated by a Win32 API with the local
/// allocator.
struct LocalSd(PSECURITY_DESCRIPTOR);

impl Drop for LocalSd {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by a Win32 API with the local
            // allocator and is freed exactly once here.
            unsafe { LocalFree(self.0) };
        }
    }
}

#[allow(unsafe_code)]
fn descriptor_from_sddl(sddl: &str) -> io::Result<LocalSd> {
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
    Ok(LocalSd(sd))
}

/// One object's DACL and protection bit, copied out of a security descriptor
/// so it outlives the descriptor's `LocalFree`.
#[derive(Clone, Debug)]
struct DaclSnapshot {
    /// `None` for a NULL DACL; otherwise the self-relative ACL bytes in
    /// 4-byte words (keeps the alignment an `ACL` needs).
    words: Option<Vec<u32>>,
    protected: bool,
    /// `SE_DACL_AUTO_INHERITED` was set when the DACL was read. Not compared
    /// by [`DaclSnapshot::equal`]; written back together with
    /// `SE_DACL_AUTO_INHERIT_REQ` so the system keeps the bit.
    auto_inherited: bool,
}

impl DaclSnapshot {
    fn acl_ptr(&self) -> *const ACL {
        match &self.words {
            Some(words) => words.as_ptr().cast::<ACL>(),
            None => ptr::null(),
        }
    }

    /// The DACL's ACEs as raw bytes in their original order (ACE order
    /// matters for access checks, spec §12.3 "Files").
    #[allow(unsafe_code)]
    fn aces(&self) -> io::Result<Vec<Vec<u8>>> {
        let Some(words) = &self.words else { return Ok(Vec::new()) };
        let acl = words.as_ptr().cast::<ACL>();
        let mut info = ACL_SIZE_INFORMATION::default();
        // SAFETY: `acl` points at a copied live ACL in `words`; `info` is a
        // writable out structure of the given size.
        let ok = unsafe {
            GetAclInformation(
                acl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut aces = Vec::with_capacity(info.AceCount as usize);
        for index in 0..info.AceCount {
            let mut ace: *mut core::ffi::c_void = ptr::null_mut();
            // SAFETY: `index` is below the ACL's ACE count; `ace` is a valid
            // out pointer.
            let ok = unsafe { GetAce(acl, index, &mut ace) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the ACE header is the first 4 bytes of every ACE and
            // the ACE is wholly inside the copied ACL.
            let header = unsafe { ptr::read_unaligned(ace.cast::<ACE_HEADER>()) };
            // SAFETY: `AceSize` bytes of the ACE are inside the copied ACL.
            let bytes = unsafe { core::slice::from_raw_parts(ace.cast::<u8>(), usize::from(header.AceSize)) };
            aces.push(bytes.to_vec());
        }
        Ok(aces)
    }

    fn equal(&self, other: &DaclSnapshot) -> io::Result<bool> {
        if self.protected != other.protected || self.words.is_some() != other.words.is_some() {
            return Ok(false);
        }
        Ok(self.aces()? == other.aces()?)
    }
}

#[allow(unsafe_code)]
fn snapshot_from_sd(sd: PSECURITY_DESCRIPTOR, dacl: *const ACL) -> io::Result<DaclSnapshot> {
    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    // SAFETY: `sd` is a live security descriptor; the out pointers are valid.
    let ok = unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let protected = control & SE_DACL_PROTECTED != 0;
    let auto_inherited = control & SE_DACL_AUTO_INHERITED != 0;
    if dacl.is_null() {
        return Ok(DaclSnapshot { words: None, protected, auto_inherited });
    }
    // SAFETY: `dacl` points inside the live security descriptor `sd`.
    let size = unsafe { (*dacl).AclSize as usize };
    let mut bytes = vec![0u8; size];
    // SAFETY: `dacl` has `AclSize` readable bytes; `bytes` is large enough.
    unsafe { ptr::copy_nonoverlapping(dacl.cast::<u8>(), bytes.as_mut_ptr(), size) };
    let mut words = vec![0u32; size.div_ceil(4)];
    // SAFETY: `bytes` has `size` readable bytes and `words` has at least
    // `size` writable bytes (u32 words are 4-byte aligned).
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), words.as_mut_ptr().cast::<u8>(), size) };
    Ok(DaclSnapshot { words: Some(words), protected, auto_inherited })
}

#[allow(unsafe_code)]
fn read_dacl_handle(handle: RawHandle) -> io::Result<DaclSnapshot> {
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle` is a live file-object handle; all out pointers are
    // valid. On success `sd` is owned by the guard.
    let code = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let _guard = LocalSd(sd);
    snapshot_from_sd(sd, dacl)
}

/// Write `snap` to `handle`'s DACL exactly as read: `SetKernelObjectSecurity`
/// stores the given ACL bytes without recomputing inherited ACEs from the
/// directory (spec §12.3 "Files").
#[allow(unsafe_code)]
fn set_dacl_handle(handle: RawHandle, snap: &DaclSnapshot) -> io::Result<()> {
    let mut sd = SECURITY_DESCRIPTOR::default();
    let sd_ptr: PSECURITY_DESCRIPTOR = (&mut sd as *mut SECURITY_DESCRIPTOR).cast();
    // SAFETY: `sd` is a writable stack SECURITY_DESCRIPTOR and revision 1 is
    // the only supported version.
    let ok = unsafe { InitializeSecurityDescriptor(sd_ptr, 1) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `sd` is initialized; `snap.acl_ptr()` points at the copied live
    // ACL bytes for the duration of the call.
    let ok = unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, snap.acl_ptr(), 0) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut control = 0u16;
    if snap.protected {
        control |= SE_DACL_PROTECTED;
    }
    if snap.auto_inherited {
        control |= SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED;
    }
    let mask = SE_DACL_PROTECTED | SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED;
    // SAFETY: `sd` is initialized and live; the control bits are valid.
    let ok = unsafe { SetSecurityDescriptorControl(sd_ptr, mask, control) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a live handle opened with WRITE_DAC; `sd` and the
    // ACL bytes it references (`snap`) outlive the call.
    let ok = unsafe { SetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION, sd_ptr) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Set `path` to the private protected DACL (service account and SYSTEM
/// only), used as the fail-safe state when a replaced file's DACL cannot be
/// repaired.
#[allow(unsafe_code)]
fn set_private_protected_dacl_path(path: &Path) -> io::Result<()> {
    let sddl = private_sddl()?;
    let sd = descriptor_from_sddl(&sddl)?;
    let mut present: i32 = 0;
    let mut defaulted: i32 = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd` is a live security descriptor; the out pointers are valid.
    let ok = unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if present == 0 || dacl.is_null() {
        return Err(io::Error::other("private SDDL has no DACL"));
    }
    let wide = wide_path(path)?;
    // SAFETY: `wide` is a NUL-terminated path alive across the call and
    // `dacl` points into `sd`, which outlives the call.
    let code = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

/// Set the private protected DACL on an open handle (the replaced target's
/// handle stays usable even when ReplaceFileW left an empty DACL).
#[allow(unsafe_code)]
fn set_private_protected_dacl_handle(handle: RawHandle) -> io::Result<()> {
    let sddl = private_sddl()?;
    let sd = descriptor_from_sddl(&sddl)?;
    let mut present: i32 = 0;
    let mut defaulted: i32 = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd` is a live security descriptor; the out pointers are valid.
    let ok = unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if present == 0 || dacl.is_null() {
        return Err(io::Error::other("private SDDL has no DACL"));
    }
    // SAFETY: `handle` is a live handle opened with WRITE_DAC; `dacl` points
    // into `sd`, which outlives the call.
    let code = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

/// Reset a newly placed file's DACL to inherit from its directory: an empty
/// explicit DACL with `UNPROTECTED_DACL_SECURITY_INFORMATION` (never a NULL
/// DACL, and never before the final name is in place).
#[allow(unsafe_code)]
fn restore_inheritance(target: &Path) -> io::Result<()> {
    let mut buffer = [0u32; 4];
    // SAFETY: `buffer` is 4-byte aligned and large enough for an empty ACL.
    let ok = unsafe { InitializeAcl(buffer.as_mut_ptr().cast::<ACL>(), size_of::<ACL>() as u32, ACL_REVISION) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let wide = wide_path(target)?;
    // SAFETY: `wide` is a NUL-terminated path alive across the call;
    // `buffer` holds a valid empty ACL for the duration of the call.
    let code = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            buffer.as_ptr().cast::<ACL>(),
            ptr::null(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn open_security_handle(path: &Path, access: u32) -> io::Result<OwnedHandle> {
    let wide = wide_path(path)?;
    // SAFETY: `wide` is a NUL-terminated path alive across the call.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` was just returned by `CreateFileW` and is valid.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn read_dacl_target(target: &Path) -> io::Result<DaclSnapshot> {
    let handle = open_security_handle(target, READ_CONTROL)?;
    read_dacl_handle(handle.as_raw_handle())
}

#[allow(unsafe_code)]
fn sid_to_string(sid: PSID) -> io::Result<String> {
    if sid.is_null() {
        return Err(io::Error::other("missing SID"));
    }
    let mut raw: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is a valid SID; `raw` is a valid out pointer.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut raw) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a NUL-terminated UTF-16 string allocated by
    // `ConvertSidToStringSidW`.
    let sid = unsafe {
        let mut len = 0usize;
        while *raw.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(raw, len))
    };
    // SAFETY: `raw` was allocated by `ConvertSidToStringSidW` with the local
    // allocator, so `LocalFree` releases it.
    unsafe { LocalFree(raw.cast::<core::ffi::c_void>()) };
    Ok(sid)
}

/// Why `handle`'s DACL is not the exact protected private set written when a
/// spool or its staging directory was created; `None` when it is. This is the
/// spool-specific check required by spec §12.3: `SE_DACL_PROTECTED` set and
/// exactly the service account and SYSTEM allow ACEs, no Administrators, no
/// inherited ACEs, no others.
#[allow(unsafe_code)]
fn private_acl_problem(handle: RawHandle) -> io::Result<Option<String>> {
    let snap = read_dacl_handle(handle)?;
    if !snap.protected {
        return Ok(Some("the DACL is not protected (SE_DACL_PROTECTED is not set)".to_owned()));
    }
    let Some(words) = &snap.words else {
        return Ok(Some("the DACL is missing (NULL DACL)".to_owned()));
    };
    let expected = expected_private_sids()?;
    let acl = words.as_ptr().cast::<ACL>();
    let mut info = ACL_SIZE_INFORMATION::default();
    // SAFETY: `acl` points at a copied live ACL in `words`; `info` is a
    // writable out structure of the given size.
    let ok = unsafe {
        GetAclInformation(
            acl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.AceCount as usize != expected.len() {
        return Ok(Some(format!("expected {} ACEs, found {}", expected.len(), info.AceCount)));
    }
    let mut seen: Vec<String> = Vec::new();
    for index in 0..info.AceCount {
        let mut ace: *mut core::ffi::c_void = ptr::null_mut();
        // SAFETY: `index` is below the ACL's ACE count; `ace` is a valid out pointer.
        let ok = unsafe { GetAce(acl, index, &mut ace) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the ACE header is the first 4 bytes of every ACE.
        let header = unsafe { ptr::read_unaligned(ace.cast::<ACE_HEADER>()) };
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
            return Ok(Some(format!("unexpected ACE type {}", header.AceType)));
        }
        if u32::from(header.AceFlags) & INHERITED_ACE != 0 {
            return Ok(Some("an inherited ACE is present".to_owned()));
        }
        if header.AceFlags != 0 {
            return Ok(Some(format!("unexpected ACE flags {:#x}", header.AceFlags)));
        }
        // SAFETY: an ACCESS_ALLOWED ACE is header (4 bytes), mask (4 bytes),
        // then the SID; the ACE is wholly inside the copied ACL.
        let mask = unsafe { ptr::read_unaligned(ace.cast::<u8>().add(4).cast::<u32>()) };
        if mask != FILE_ALL_ACCESS {
            return Ok(Some(format!("unexpected access mask {mask:#x}")));
        }
        // SAFETY: the SID starts 8 bytes into an ACCESS_ALLOWED ACE and is
        // inside the copied ACL.
        let sid = match sid_to_string(unsafe { ace.cast::<u8>().add(8).cast::<core::ffi::c_void>() }) {
            Ok(sid) => sid,
            Err(e) => return Ok(Some(format!("unreadable ACE SID: {e}"))),
        };
        if !expected.contains(&sid) {
            return Ok(Some(format!("unexpected allow ACE for SID {sid}")));
        }
        if seen.contains(&sid) {
            return Ok(Some(format!("duplicate allow ACE for SID {sid}")));
        }
        seen.push(sid);
    }
    if seen.len() != expected.len() {
        return Ok(Some("a required ACE is missing".to_owned()));
    }
    Ok(None)
}

fn expected_private(path: &Path, what: &str, reason: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!(
        "expected private {what} {}: {reason}; fix permissions as documented (grant access only to SYSTEM and the \
         current user)",
        path.display()
    ))
}

/// Spool-specific validation (spec §12.3): the object on `handle` must carry
/// a protected DACL whose ACE set is exactly what was written when the spool
/// was created (the service account and SYSTEM, nothing else). The general
/// `acl::is_private` check is not used here.
pub fn validate_spool_acl(path: &Path, handle: RawHandle) -> io::Result<()> {
    match private_acl_problem(handle)? {
        None => Ok(()),
        Some(reason) => Err(expected_private(path, "spool", reason)),
    }
}

#[allow(unsafe_code)]
fn file_identity(handle: RawHandle) -> io::Result<(u32, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is a live handle; `info` is a valid out pointer.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((info.dwVolumeSerialNumber, index))
}

/// Reject directories, devices and reparse points (opened with
/// `FILE_FLAG_OPEN_REPARSE_POINT`).
#[allow(unsafe_code)]
fn check_regular_disk_file(handle: RawHandle) -> io::Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is a live handle; `info` is a valid out pointer.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let attrs = info.dwFileAttributes;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(spool_missing());
    }
    if attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE) != 0 {
        return Err(spool_missing());
    }
    // SAFETY: `handle` is a live handle; `GetFileType` reads no pointers.
    let file_type = unsafe { GetFileType(handle) };
    if file_type != FILE_TYPE_DISK {
        return Err(spool_missing());
    }
    Ok(())
}

#[allow(unsafe_code)]
fn open_object_no_follow(path: &Path, access: u32) -> io::Result<OwnedHandle> {
    let wide = wide_path(path)?;
    // SAFETY: `wide` is a NUL-terminated path alive across the call.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` was just returned by `CreateFileW` and is valid.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Validate the spool's parent staging directory: named like a spool
/// directory and carrying the same exact protected private DACL.
fn validate_spool_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| expected_private(path, "spool", "the spool path has no parent directory"))?;
    let name = parent.file_name().and_then(OsStr::to_str).unwrap_or_default();
    if !name.starts_with(SPOOL_PREFIX) {
        return Err(expected_private(path, "spool", "the spool is not inside a private staging directory"));
    }
    let handle = match open_object_no_follow(parent, READ_CONTROL | FILE_READ_ATTRIBUTES) {
        Ok(handle) => handle,
        Err(_) => {
            return Err(expected_private(path, "spool", "the private spool directory cannot be opened"));
        }
    };
    match private_acl_problem(handle.as_raw_handle())? {
        None => Ok(()),
        Some(reason) => Err(expected_private(parent, "spool directory", reason)),
    }
}

/// Open and validate an existing spool for resumption (spec §12.3): read its
/// actual DACL back on the opened handle and check it with the spool-specific
/// validation; the ACL is never modified. A missing spool is `NotFound`; a
/// spool that is not a regular file or whose DACL is not the exact private
/// protected set is refused with `expected private spool`.
pub fn validate_spool(path: &Path) -> io::Result<()> {
    let handle = match open_object_no_follow(path, READ_CONTROL | FILE_READ_ATTRIBUTES) {
        Ok(handle) => handle,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(spool_missing()),
        Err(e) => return Err(e),
    };
    if let Err(e) = check_regular_disk_file(handle.as_raw_handle()) {
        if e.kind() == io::ErrorKind::NotFound {
            return Err(expected_private(path, "spool", "not a regular file"));
        }
        return Err(e);
    }
    validate_spool_parent(path)?;
    validate_spool_acl(path, handle.as_raw_handle())
}

fn spool_missing() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "transfer spool missing")
}

#[allow(unsafe_code)]
fn move_file(from: &Path, to: &Path) -> io::Result<()> {
    let wf = wide_path(from)?;
    let wt = wide_path(to)?;
    // SAFETY: both buffers are NUL-terminated paths alive across the call.
    let ok = unsafe { MoveFileExW(wf.as_ptr(), wt.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(unsafe_code)]
fn replace_file(target: &Path, replacement: &Path, backup: &Path) -> io::Result<()> {
    let wt = wide_path(target)?;
    let wr = wide_path(replacement)?;
    let wb = wide_path(backup)?;
    // SAFETY: all three buffers are NUL-terminated paths alive across the
    // call; flags are 0 (never REPLACEFILE_IGNORE_MERGE_ERRORS) and the
    // exclude/preserved pointers are unused null pointers.
    let ok = unsafe { ReplaceFileW(wt.as_ptr(), wr.as_ptr(), wb.as_ptr(), 0, ptr::null(), ptr::null()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn remove_file_force(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(first) => {
            // A ReplaceFileW backup keeps the replaced file's read-only
            // attribute; clear it on the copy so cleanup can delete it.
            #[allow(unsafe_code)]
            let cleared = wide_path(path).is_ok_and(|wide| {
                // SAFETY: `wide` is a NUL-terminated path alive across the call.
                unsafe { SetFileAttributesW(wide.as_ptr(), FILE_ATTRIBUTE_NORMAL) != 0 }
            });
            if cleared { std::fs::remove_file(path) } else { Err(first) }
        }
    }
}

#[allow(unsafe_code)]
fn file_attributes(path: &Path) -> io::Result<u32> {
    let wide = wide_path(path)?;
    // SAFETY: `wide` is a NUL-terminated path alive across the call.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(io::Error::last_os_error());
    }
    Ok(attrs)
}

#[allow(unsafe_code)]
fn set_file_attributes(path: &Path, attrs: u32) -> io::Result<()> {
    let wide = wide_path(path)?;
    // SAFETY: `wide` is a NUL-terminated path alive across the call.
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), attrs) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn is_already_exists(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(code) if code == ERROR_ALREADY_EXISTS as i32 || code == ERROR_FILE_EXISTS as i32)
}

#[derive(Debug)]
struct StageDir {
    path: PathBuf,
}

impl StageDir {
    fn create(parent: &Path) -> io::Result<Self> {
        Ok(Self { path: create_private_dir(parent, STAGE_PREFIX)? })
    }

    fn file(&self) -> PathBuf {
        self.path.join("f")
    }

    fn backup(&self) -> PathBuf {
        self.path.join("b")
    }

    fn remove_if_empty(&self) {
        let _ = std::fs::remove_dir(&self.path);
    }
}

#[allow(unsafe_code)]
fn create_private_dir(parent: &Path, prefix: &str) -> io::Result<PathBuf> {
    let sddl = private_sddl()?;
    let sd = security::SecurityDescriptor::from_sddl(&sddl)?;
    let sa = sd.attributes();
    for _ in 0..MAX_DIR_ATTEMPTS {
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!("{prefix}{}-{}", std::process::id(), seq));
        let wide = wide_path(&path)?;
        // SAFETY: `wide` is a NUL-terminated path and `sa` points at the live
        // security descriptor owned by `sd`.
        let ok = unsafe { CreateDirectoryW(wide.as_ptr(), sa.as_ptr()) };
        if ok != 0 {
            return Ok(path);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
            continue;
        }
        return Err(err);
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "could not create a private staging directory"))
}

/// Create `path` with `CREATE_NEW` and an explicit protected private DACL:
/// the file does not inherit the directory's ACL.
#[allow(unsafe_code)]
pub fn create_private_file_new(path: &Path) -> io::Result<File> {
    let sddl = private_sddl()?;
    let sd = security::SecurityDescriptor::from_sddl(&sddl)?;
    let sa = sd.attributes();
    let wide = wide_path(path)?;
    // SAFETY: `wide` is a NUL-terminated path and `sa` points at the live
    // security descriptor owned by `sd`; no template handle is used.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            sa.as_ptr(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` was just returned by `CreateFileW` and is valid.
    Ok(unsafe { File::from_raw_handle(handle) })
}

#[allow(unsafe_code)]
fn volume_serial(path: &Path) -> io::Result<u32> {
    let handle = open_security_object(path, FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is a live handle; `info` is a valid out pointer.
    let ok = unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.dwVolumeSerialNumber)
}

#[allow(unsafe_code)]
fn open_security_object(path: &Path, access: u32, flags: u32) -> io::Result<OwnedHandle> {
    let wide = wide_path(path)?;
    // SAFETY: `wide` is a NUL-terminated path alive across the call.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` was just returned by `CreateFileW` and is valid.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Create the private spool staging directory for one upload. It lives under
/// `state_dir`, or — when the target is on a different volume — in the
/// target's directory on the target's volume (spec §12.3 "Files"); if that
/// directory cannot be created the upload fails and never falls back.
pub fn create_spool_dir(state_dir: &Path, target: &Path) -> io::Result<PathBuf> {
    let (target_parent, _) = parent_and_name(target)?;
    let same_volume = volume_serial(state_dir)? == volume_serial(target_parent)?;
    if take_fail("spool_dir_fail") {
        return Err(io::Error::other("test: injected spool directory creation failure"));
    }
    let base = if same_volume { state_dir } else { target_parent };
    create_private_dir(base, SPOOL_PREFIX)
}

/// Create a fresh spool file (`CREATE_NEW`) with the explicit protected
/// private DACL.
pub fn create_spool_file(path: &Path) -> io::Result<()> {
    let file = create_private_file_new(path)?;
    file.sync_all()?;
    Ok(())
}

/// Remove the private spool staging directory of `spool_path` when it is now
/// empty (after commit, abort or expiry).
pub fn remove_empty_spool_dir(spool_path: &Path) {
    if let Some(parent) = spool_path.parent() {
        let name = parent.file_name().and_then(OsStr::to_str).unwrap_or_default();
        if name.starts_with(SPOOL_PREFIX) {
            let _ = std::fs::remove_dir(parent);
        }
    }
}

// ------------------------------------------------------- test fault injection

#[cfg(debug_assertions)]
static FAIL_TAKEN: Mutex<Option<String>> = Mutex::new(None);
#[cfg(debug_assertions)]
static HOLD_TAKEN: Mutex<Option<String>> = Mutex::new(None);

#[cfg(debug_assertions)]
fn fail_requested(key: &str) -> bool {
    let Ok(active) = std::env::var("YCH_TEST_FSX_FAIL") else { return false };
    if active != key {
        return false;
    }
    let slot = FAIL_TAKEN.lock().unwrap_or_else(|e| e.into_inner());
    slot.as_deref() != Some(key)
}

/// Whether the fault `key` is active and has not fired yet (does not consume it).
fn pending_fail(key: &str) -> bool {
    #[cfg(debug_assertions)]
    {
        fail_requested(key)
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = key;
        false
    }
}

/// The fault `key` is active and fires now; it only ever fires once.
fn take_fail(key: &str) -> bool {
    #[cfg(debug_assertions)]
    {
        let Ok(active) = std::env::var("YCH_TEST_FSX_FAIL") else { return false };
        if active != key {
            return false;
        }
        let mut slot = FAIL_TAKEN.lock().unwrap_or_else(|e| e.into_inner());
        if slot.as_deref() == Some(key) {
            return false;
        }
        *slot = Some(key.to_owned());
        true
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = key;
        false
    }
}

/// `YCH_TEST_FSX_HOLD=<ready>,<go>`: after the staging file is written and
/// synced, write its path to `ready` and wait up to 10 s for `go` to appear.
fn maybe_hold(stage_file: &Path) -> io::Result<()> {
    #[cfg(debug_assertions)]
    {
        let Ok(spec) = std::env::var("YCH_TEST_FSX_HOLD") else { return Ok(()) };
        let (ready, go) = spec
            .split_once(',')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "YCH_TEST_FSX_HOLD must be <ready>,<go>"))?;
        {
            let mut slot = HOLD_TAKEN.lock().unwrap_or_else(|e| e.into_inner());
            if slot.as_deref() == Some(spec.as_str()) {
                return Ok(());
            }
            *slot = Some(spec.clone());
        }
        std::fs::write(ready, stage_file.to_string_lossy().as_bytes())?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !Path::new(go).exists() {
            if std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Ok(())
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = stage_file;
        Ok(())
    }
}

// ----------------------------------------------------------- error details

#[derive(Debug)]
struct PathDetail {
    key: &'static str,
    reason: &'static str,
    path: PathBuf,
    message: String,
}

impl std::fmt::Display for PathDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PathDetail {}

fn path_error(key: &'static str, reason: &'static str, path: &Path, message: String) -> io::Error {
    io::Error::other(PathDetail { key, reason, path: path.to_path_buf(), message })
}

/// The path a post-publish failure wants the server's error `detail` and log
/// to name, with the detail key and reason: `("backup", "backup_kept", path)`
/// when a backup was kept, `("path", "inherit_failed", path)` for a `New`
/// target left in place with its private protected DACL, and `("path",
/// "attributes_not_restored", path)` when old attributes could not be put
/// back on a failed replace.
pub fn error_path(err: &io::Error) -> Option<(&'static str, &'static str, String)> {
    let detail = err.get_ref()?.downcast_ref::<PathDetail>()?;
    Some((detail.key, detail.reason, detail.path.to_string_lossy().into_owned()))
}

/// Whether two paths carry the same effective DACL (same protection bit and
/// ACE set). Used by tests and conformance checks.
pub fn same_dacl(a: &Path, b: &Path) -> io::Result<bool> {
    read_dacl_target(a)?.equal(&read_dacl_target(b)?)
}

// --------------------------------------------------------------- publishing

struct Failure {
    err: io::Error,
    /// The new content is published (or the target went missing under 1177):
    /// the transfer is over and cannot be resumed.
    after: bool,
    /// For `SpoolError::Before`: the spool is back at its own path.
    source_kept: bool,
    /// A backup must stay in the staging directory.
    keep_stage: bool,
}

fn cleanup_after_success(stage: &StageDir) {
    let _ = remove_file_force(&stage.file());
    let _ = remove_file_force(&stage.backup());
    let _ = std::fs::remove_dir(&stage.path);
}

/// Undo a publication that did not happen: put the replacement back to the
/// spool path (or delete it), remove any backup copy of a still-intact target
/// and the staging directory.
fn before_failure(stage: &StageDir, source: Option<&Path>, err: io::Error) -> Failure {
    let f = stage.file();
    let source_kept = match source {
        Some(spool) => {
            if f.exists() {
                move_file(&f, spool).is_ok()
            } else {
                false
            }
        }
        None => {
            let _ = remove_file_force(&f);
            true
        }
    };
    if source.is_some() && !source_kept {
        let _ = remove_file_force(&f);
    }
    let _ = remove_file_force(&stage.backup());
    stage.remove_if_empty();
    Failure { err, after: false, source_kept, keep_stage: false }
}

fn backup_kept_failure(stage: &StageDir, target: &Path, cause: impl std::fmt::Display) -> Failure {
    let backup = stage.backup();
    let _ = remove_file_force(&stage.file());
    let message = format!(
        "target {} was replaced but its DACL could not be repaired; the old content and DACL are kept at backup {}: \
         {cause}",
        target.display(),
        backup.display()
    );
    Failure {
        err: path_error("backup", "backup_kept", &backup, message),
        after: true,
        source_kept: false,
        keep_stage: true,
    }
}

/// Restore the target's old attributes after a failed `ReplaceFileW`. A
/// failure to restore them is reported with the original replace error, the
/// target path and the restore failure, with reason
/// `attributes_not_restored`; the target's bytes and DACL are still unchanged
/// and the failure remains a pre-publish failure (spool put back, resumable).
fn restore_attrs_after_failure(
    stage: &StageDir,
    target: &Path,
    source: Option<&Path>,
    old_attrs: u32,
    err: io::Error,
) -> Failure {
    let restored = if take_fail("attr_restore_fail") {
        Err(io::Error::other("test: injected attribute restore failure"))
    } else {
        set_file_attributes(target, old_attrs)
    };
    match restored {
        Ok(()) => before_failure(stage, source, err),
        Err(attr_err) => {
            let message = format!(
                "target {} could not have its attributes restored after ReplaceFileW failed: {err}; restoring \
                 attributes failed: {attr_err}",
                target.display()
            );
            before_failure(stage, source, path_error("path", "attributes_not_restored", target, message))
        }
    }
}

/// Handle a failed `ReplaceFileW`: 1175/1176 leave the target in place (only
/// cleanup); 1177 (and any failure that left the target missing with a
/// backup) moves the backup back with `MoveFileExW`. If the move-back fails,
/// the target is missing, the backup is kept and this is a post-publish
/// failure.
fn handle_replace_error(
    stage: &StageDir,
    target: &Path,
    source: Option<&Path>,
    err: io::Error,
    old_attrs: u32,
) -> Failure {
    let backup = stage.backup();
    let target_exists = target.exists();
    if !target_exists && backup.exists() {
        let moved =
            if take_fail("move_back_fail") { Err(io::Error::from_raw_os_error(5)) } else { move_file(&backup, target) };
        return match moved {
            Ok(()) => restore_attrs_after_failure(stage, target, source, old_attrs, err),
            Err(_) => {
                let _ = set_file_attributes(&backup, old_attrs);
                let _ = remove_file_force(&stage.file());
                let message = format!(
                    "target {} is missing after ReplaceFileW; the old content and DACL are kept at backup {}: {err}",
                    target.display(),
                    backup.display()
                );
                Failure {
                    err: path_error("backup", "backup_kept", &backup, message),
                    after: true,
                    source_kept: false,
                    keep_stage: true,
                }
            }
        };
    }
    if target_exists {
        return restore_attrs_after_failure(stage, target, source, old_attrs, err);
    }
    let _ = remove_file_force(&stage.file());
    stage.remove_if_empty();
    Failure { err, after: true, source_kept: false, keep_stage: false }
}

fn replace_existing(stage: &StageDir, target: &Path, source: Option<&Path>) -> Result<(), Failure> {
    let backup = stage.backup();
    let old_dacl = match read_dacl_target(target) {
        Ok(dacl) => dacl,
        Err(e) => return Err(before_failure(stage, source, e)),
    };
    let old_attrs = match file_attributes(target) {
        Ok(attrs) => attrs,
        Err(e) => return Err(before_failure(stage, source, e)),
    };
    // ReplaceFileW refuses a read-only target; clear the flag before the
    // swap and restore the old attributes afterwards (and on any failure).
    let writable_attrs = old_attrs & !FILE_ATTRIBUTE_READONLY;
    if take_fail("commit_fail") {
        return Err(before_failure(stage, source, io::Error::other("test: injected failure before ReplaceFileW")));
    }
    if take_fail("replace_1175") {
        return Err(before_failure(
            stage,
            source,
            io::Error::from_raw_os_error(ERROR_UNABLE_TO_REMOVE_REPLACED as i32),
        ));
    }
    if take_fail("replace_1176") {
        return Err(before_failure(
            stage,
            source,
            io::Error::from_raw_os_error(ERROR_UNABLE_TO_MOVE_REPLACEMENT as i32),
        ));
    }
    // Keep a WRITE_DAC handle on the replacement file across ReplaceFileW:
    // the handle follows the file object to the target name, so the DACL can
    // still be read and repaired even when ReplaceFileW's merge leaves the
    // target with an empty DACL that denies reopening by name. Open it before
    // clearing the target's read-only attribute so an open failure leaves the
    // attributes untouched.
    let dacl_handle = match open_security_handle(&stage.file(), READ_CONTROL | WRITE_DAC) {
        Ok(handle) => handle,
        Err(e) => return Err(before_failure(stage, source, e)),
    };
    if take_fail("replace_1177") || pending_fail("move_back_fail") {
        // 1177 means the old target was renamed to the backup while the
        // replacement is still in the staging directory.
        if writable_attrs != old_attrs
            && let Err(e) = set_file_attributes(target, writable_attrs)
        {
            return Err(before_failure(stage, source, e));
        }
        if let Err(e) = move_file(target, &backup) {
            return Err(before_failure(stage, source, e));
        }
        let err = io::Error::from_raw_os_error(ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 as i32);
        drop(dacl_handle);
        return Err(handle_replace_error(stage, target, source, err, old_attrs));
    }
    if writable_attrs != old_attrs
        && let Err(e) = set_file_attributes(target, writable_attrs)
    {
        return Err(before_failure(stage, source, e));
    }
    if pending_fail("attr_restore_fail") {
        // Acts as a ReplaceFileW 1175 failure after the read-only attribute
        // was cleared; `restore_attrs_after_failure` consumes the fault and
        // fails the attribute restoration once.
        let err = io::Error::from_raw_os_error(ERROR_UNABLE_TO_REMOVE_REPLACED as i32);
        drop(dacl_handle);
        return Err(handle_replace_error(stage, target, source, err, old_attrs));
    }
    if let Err(e) = replace_file(target, &stage.file(), &backup) {
        drop(dacl_handle);
        return Err(handle_replace_error(stage, target, source, e, old_attrs));
    }
    // The new content is published from here on: the transfer can no longer
    // be resumed. Read the target DACL back and compare it with `old_dacl`;
    // Windows ReplaceFileW can merge the replacement's DACL with the
    // replaced file's explicit ACEs, so a mismatch is repaired by writing
    // `old_dacl` back exactly as it was read.
    let handle = dacl_handle.as_raw_handle();
    if take_fail("replace_dacl_mismatch") || pending_fail("dacl_fix_fail") {
        let _ = set_private_protected_dacl_handle(handle);
    }
    let mut dacl_ok = false;
    let mut fail_cause: Option<io::Error> = None;
    let current = read_dacl_handle(handle);
    let matches = match &current {
        Ok(snap) => old_dacl.equal(snap).unwrap_or(false),
        Err(_) => false,
    };
    if matches {
        dacl_ok = true;
    } else if take_fail("dacl_fix_fail") {
        fail_cause = Some(io::Error::other("test: injected DACL repair failure"));
    } else {
        let repaired = set_dacl_handle(handle, &old_dacl).and_then(|()| read_dacl_handle(handle));
        match repaired {
            Ok(snap) if old_dacl.equal(&snap).unwrap_or(false) => dacl_ok = true,
            Ok(_) => fail_cause = Some(io::Error::other("the target DACL still differs after SetSecurityInfo")),
            Err(e) => fail_cause = Some(io::Error::other(format!("SetSecurityInfo old_dacl: {e}"))),
        }
    }
    if dacl_ok {
        if let Err(e) = set_file_attributes(target, old_attrs) {
            let _ = set_file_attributes(&backup, old_attrs);
            return Err(backup_kept_failure(stage, target, format!("restoring attributes: {e}")));
        }
        let _ = set_file_attributes(&backup, old_attrs);
        drop(dacl_handle);
        cleanup_after_success(stage);
        return Ok(());
    }
    let cause = fail_cause.unwrap_or_else(|| io::Error::other("DACL repair failed"));
    let _ = set_private_protected_dacl_handle(handle);
    drop(dacl_handle);
    let _ = set_private_protected_dacl_path(target);
    let _ = set_file_attributes(target, old_attrs);
    let _ = set_file_attributes(&backup, old_attrs);
    Err(backup_kept_failure(stage, target, cause))
}

fn publish_staged(stage: &StageDir, target: &Path, attrs: Attrs, source: Option<&Path>) -> Result<(), Failure> {
    match attrs {
        Attrs::Mode(_) => Err(before_failure(
            stage,
            source,
            io::Error::new(io::ErrorKind::Unsupported, "mode is not supported on Windows"),
        )),
        Attrs::Keep(_) => replace_existing(stage, target, source),
        Attrs::New => match move_file(&stage.file(), target) {
            Ok(()) => {
                let restored = if take_fail("inherit_fail") {
                    Err(io::Error::other("test: injected SetNamedSecurityInfoW failure"))
                } else {
                    restore_inheritance(target)
                };
                match restored {
                    Ok(()) => {
                        cleanup_after_success(stage);
                        Ok(())
                    }
                    Err(e) => {
                        // The target stays in place with the private protected
                        // DACL it had in staging (never wider than intended).
                        let _ = set_private_protected_dacl_path(target);
                        let _ = remove_file_force(&stage.file());
                        stage.remove_if_empty();
                        let message = format!(
                            "target {} stays in place with its private protected DACL: restoring inherited \
                             permissions failed: {e}",
                            target.display()
                        );
                        Err(Failure {
                            err: path_error("path", "inherit_failed", target, message),
                            after: true,
                            source_kept: false,
                            keep_stage: false,
                        })
                    }
                }
            }
            Err(e) if is_already_exists(&e) => replace_existing(stage, target, source),
            Err(e) => Err(before_failure(stage, source, e)),
        },
        Attrs::Private | Attrs::Recreate { .. } => match move_file(&stage.file(), target) {
            Ok(()) => {
                cleanup_after_success(stage);
                Ok(())
            }
            // The target appeared concurrently: never replace it or keep its
            // DACL; return the original error and leave the other file alone.
            Err(e) => Err(before_failure(stage, source, e)),
        },
    }
}

/// Publish `bytes` to `target` (spec §12.3 "Files"): write and `sync_all` the
/// staging file created with an explicit protected private DACL, then move or
/// replace it into place according to `attrs`.
pub fn publish(target: &Path, bytes: &[u8], attrs: Attrs) -> io::Result<()> {
    if matches!(attrs, Attrs::Mode(_)) {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "mode is not supported on Windows"));
    }
    let (parent, _) = parent_and_name(target)?;
    let stage = StageDir::create(parent)?;
    let mut staged = false;
    let result = (|| -> io::Result<()> {
        let f = stage.file();
        let mut file = create_private_file_new(&f)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        maybe_hold(&f)?;
        staged = true;
        publish_staged(&stage, target, attrs, None).map_err(|fail| fail.err)
    })();
    if !staged {
        let _ = remove_file_force(&stage.file());
        stage.remove_if_empty();
    }
    result
}

// ------------------------------------------------------------ spool commit

/// Two-step spool commit (spec §16.1, §12.3 "Files"): open and validate the
/// spool, hash it through [`SpoolCommit::file`], then move it into the
/// target's private staging directory and publish it with the same rules as
/// [`publish`].
#[derive(Debug)]
pub struct SpoolCommit {
    spool_path: PathBuf,
    file: File,
    target: PathBuf,
}

/// Outcome of [`SpoolCommit::publish`].
#[derive(Debug)]
pub enum SpoolError {
    /// Failed before the new content is published: the target is unchanged.
    /// With `spool_kept`, the spool is back at its original path with its
    /// protected private DACL and can be committed again.
    Before { err: io::Error, spool_kept: bool },
    /// The new content was published (or the target went missing under
    /// 1177): the transfer is over and cannot be resumed.
    After(io::Error),
}

impl SpoolCommit {
    /// Open the spool (refusing reparse points), validate its DACL with the
    /// spool-specific check (spec §12.3), and remember the target.
    pub fn open(spool: &Path, target: &Path) -> io::Result<Self> {
        parent_and_name(target)?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
        let file = match opts.open(spool) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(spool_missing()),
            Err(e) => return Err(e),
        };
        if let Err(e) = check_regular_disk_file(file.as_raw_handle()) {
            if e.kind() == io::ErrorKind::NotFound {
                return Err(spool_missing());
            }
            return Err(e);
        }
        validate_spool_parent(spool)?;
        validate_spool_acl(spool, file.as_raw_handle())?;
        Ok(Self { spool_path: spool.to_path_buf(), file, target: target.to_path_buf() })
    }

    /// The same descriptor used to hash the spool in `put.commit`.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Move the spool into the target's private staging directory, verify its
    /// identity, and publish it according to `attrs`.
    pub fn publish(self, attrs: Attrs) -> Result<(), SpoolError> {
        if matches!(attrs, Attrs::Mode(_)) {
            return Err(SpoolError::Before {
                err: io::Error::new(io::ErrorKind::Unsupported, "mode is not supported on Windows"),
                spool_kept: true,
            });
        }
        let Self { spool_path, file, target } = self;
        let opened = match file_identity(file.as_raw_handle()) {
            Ok(id) => id,
            Err(err) => return Err(SpoolError::Before { err, spool_kept: true }),
        };
        drop(file);
        let (target_parent, _) = match parent_and_name(&target) {
            Ok(v) => v,
            Err(err) => return Err(SpoolError::Before { err, spool_kept: true }),
        };
        let stage = match StageDir::create(target_parent) {
            Ok(stage) => stage,
            Err(err) => return Err(SpoolError::Before { err, spool_kept: true }),
        };
        let f = stage.file();
        if let Err(err) = move_file(&spool_path, &f) {
            // Includes EXDEV: the spool has not moved.
            stage.remove_if_empty();
            return Err(SpoolError::Before { err, spool_kept: true });
        }
        let staged_identity = open_object_no_follow(&f, FILE_READ_ATTRIBUTES)
            .and_then(|handle| file_identity(handle.as_raw_handle()))
            .ok();
        if staged_identity != Some(opened) {
            // Not the verified spool: put it back unchanged.
            let _ = move_file(&f, &spool_path);
            stage.remove_if_empty();
            return Err(SpoolError::Before {
                err: io::Error::other("spool was replaced after verification"),
                spool_kept: false,
            });
        }
        let result = publish_staged(&stage, &target, attrs, Some(&spool_path));
        remove_empty_spool_dir(&spool_path);
        match result {
            Ok(()) => Ok(()),
            Err(fail) => {
                if fail.after {
                    Err(SpoolError::After(fail.err))
                } else {
                    let _ = fail.keep_stage;
                    Err(SpoolError::Before { err: fail.err, spool_kept: fail.source_kept })
                }
            }
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::windows::acl::{is_private, is_private_root};
    use std::io::Read as _;
    use std::process::Command;
    use std::sync::{Mutex, MutexGuard, OnceLock};
    use windows_sys::Win32::Foundation::{
        CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CreateProcessWithLogonW, GetExitCodeProcess, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
        STARTUPINFOW, WaitForSingleObject,
    };

    fn serial() -> MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
    }

    fn test_dir(name: &str) -> io::Result<PathBuf> {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ych-win-fsx-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir)?;
        Ok(dir)
    }

    fn icacls(path: &Path, args: &[&str]) -> io::Result<std::process::Output> {
        Command::new("icacls").arg(path).args(args).output()
    }

    /// The ACE lines of `icacls path`. The summary line is dropped: its
    /// language can change between two runs on a localized Windows.
    fn acl_text(path: &Path) -> String {
        let out = icacls(path, &[]).expect("run icacls");
        assert!(out.status.success(), "icacls failed: {}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines().filter(|line| line.contains(":(")).collect::<Vec<_>>().join("\n")
    }

    fn grant(path: &Path, sid_and_rights: &str) {
        let out = icacls(path, &["/grant", sid_and_rights]).expect("run icacls /grant");
        assert!(out.status.success(), "icacls /grant failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn grant_users_read(path: &Path) {
        grant(path, "*S-1-5-32-545:R");
    }

    fn dir_entries(dir: &Path, prefix: &str) -> io::Result<Vec<String>> {
        Ok(std::fs::read_dir(dir)?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(prefix))
            .collect())
    }

    #[allow(unsafe_code)]
    fn set_env(key: &str, value: Option<&str>) {
        // SAFETY: every test in this module holds `serial()`, so no other
        // thread reads or writes these test-only environment variables.
        unsafe {
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }

    fn reset_hooks() {
        #[cfg(debug_assertions)]
        {
            *FAIL_TAKEN.lock().unwrap_or_else(|e| e.into_inner()) = None;
            *HOLD_TAKEN.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    struct EnvGuard(&'static str);

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            reset_hooks();
            set_env(key, Some(value));
            Self(key)
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            set_env(self.0, None);
            reset_hooks();
        }
    }

    fn is_private_protected(path: &Path) -> io::Result<bool> {
        let snap = read_dacl_target(path)?;
        if !snap.protected {
            return Ok(false);
        }
        let handle = open_security_handle(path, READ_CONTROL)?;
        Ok(private_acl_problem(handle.as_raw_handle())?.is_none())
    }

    fn entries_clean(dir: &Path) -> bool {
        dir_entries(dir, ".ych-").is_ok_and(|v| v.is_empty())
    }

    #[allow(unsafe_code)]
    fn snapshot_of_sddl(sddl: &str) -> io::Result<DaclSnapshot> {
        let sd = descriptor_from_sddl(sddl)?;
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `sd` is a live security descriptor; the out pointers are valid.
        let ok = unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        snapshot_from_sd(sd.0, dacl)
    }

    #[allow(unsafe_code)]
    fn set_protected_dacl_sddl(path: &Path, sddl: &str) -> io::Result<()> {
        let sd = descriptor_from_sddl(sddl)?;
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `sd` is a live security descriptor; the out pointers are valid.
        let ok = unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(io::Error::other("SDDL has no DACL"));
        }
        let wide = wide_path(path)?;
        // SAFETY: `wide` is a NUL-terminated path alive across the call and
        // `dacl` points into `sd`, which outlives the call.
        let code = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        };
        if code != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(())
    }

    /// Spec §12.3 "Files": the DACL comparison keeps ACE order; the same ACEs
    /// in a different order are not equal, in the same order they are.
    #[test]
    fn dacl_equal_is_ordered() -> io::Result<()> {
        let allow_before_deny = snapshot_of_sddl("D:P(A;;FA;;;SY)(A;;FA;;;BA)(D;;FR;;;BG)")?;
        let deny_before_allow = snapshot_of_sddl("D:P(A;;FA;;;SY)(D;;FR;;;BG)(A;;FA;;;BA)")?;
        let same = snapshot_of_sddl("D:P(A;;FA;;;SY)(A;;FA;;;BA)(D;;FR;;;BG)")?;
        assert!(!allow_before_deny.equal(&deny_before_allow)?, "ACE order must be compared");
        assert!(allow_before_deny.equal(&same)?, "identical order must be equal");
        Ok(())
    }

    /// Spec §12.3 "Files": a DACL read from a file is written back exactly:
    /// protection bit, ACE bytes in order and the auto-inherited control bit
    /// all match the snapshot that was read.
    #[test]
    fn dacl_write_back_is_exact() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("write-back")?;
        let path = dir.join("plain.txt");
        std::fs::write(&path, b"x")?;
        grant_users_read(&path);
        let old = read_dacl_target(&path)?;
        assert!(old.auto_inherited, "a file inheriting its directory DACL has SE_DACL_AUTO_INHERITED");
        let handle = open_security_handle(&path, READ_CONTROL | WRITE_DAC)?;
        set_private_protected_dacl_path(&path)?;
        let private = read_dacl_target(&path)?;
        assert!(!old.equal(&private)?, "private DACL must differ from the file's DACL");
        assert!(private.protected);
        set_dacl_handle(handle.as_raw_handle(), &old)?;
        let now = read_dacl_target(&path)?;
        assert!(old.equal(&now)?, "written back DACL must equal the original exactly");
        assert_eq!(now.protected, old.protected);
        assert_eq!(now.auto_inherited, old.auto_inherited);
        std::fs::remove_dir_all(dir)
    }

    /// Spec §12.3 "Files": replacing keeps an explicit DACL in non-canonical
    /// order (an allow ACE before a deny ACE) exactly as it was.
    #[test]
    fn replace_keeps_noncanonical_order() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("order")?;
        let target = dir.join("ordered.txt");
        std::fs::write(&target, b"old")?;
        let user = security::current_user_sid()?;
        let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;{user})(D;;FR;;;BG)");
        set_protected_dacl_sddl(&target, &sddl)?;
        let old_acl = read_dacl_target(&target)?;
        let aces = old_acl.aces()?;
        assert_eq!(aces.len(), 3, "fixture must have three ACEs");
        assert_eq!(aces[0][0], 0, "first ACE must be allow (type 0)");
        assert_eq!(aces[2][0], 1, "last ACE must be deny (type 1): allow before deny is non-canonical");
        publish(&target, b"new", Attrs::Keep(target.metadata()?))?;
        assert_eq!(std::fs::read(&target)?, b"new");
        assert!(read_dacl_target(&target)?.equal(&old_acl)?, "ACE order must be preserved exactly");
        assert!(entries_clean(&dir), "no staging directory or backup may remain");
        std::fs::remove_dir_all(dir)
    }

    /// Spec §12.3 "Files": replacing a file keeps the replaced file's DACL
    /// and attributes; a new file gets the directory's inherited DACL
    /// (identical to `std::fs::write`); `Private` and `Recreate` are private;
    /// `Mode` is unsupported.
    #[test]
    fn publish_attrs_new_inherits_private_recreate() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("publish")?;
        let target = dir.join("existing.txt");
        std::fs::write(&target, b"old")?;
        grant_users_read(&target);
        let mut perms = target.metadata()?.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&target, perms)?;
        let old_acl = read_dacl_target(&target)?;
        assert!(std::fs::metadata(&target)?.permissions().readonly());

        publish(&target, b"new", Attrs::Keep(target.metadata()?))?;
        assert_eq!(std::fs::read(&target)?, b"new");
        assert!(read_dacl_target(&target)?.equal(&old_acl)?, "replacement must keep the old DACL");
        let text = acl_text(&target);
        assert!(
            text.contains("BUILTIN\\Users") || text.contains("S-1-5-32-545"),
            "explicit Users ACE must stay: {text}"
        );
        assert!(std::fs::metadata(&target)?.permissions().readonly(), "read-only attribute must stay");
        assert!(entries_clean(&dir), "stage directory must be cleaned");

        let new_file = dir.join("new.txt");
        let control = dir.join("control.txt");
        std::fs::write(&control, b"x")?;
        publish(&new_file, b"x", Attrs::New)?;
        let snap = read_dacl_target(&new_file)?;
        assert!(!snap.protected, "New must not stay protected");
        assert!(snap.equal(&read_dacl_target(&control)?)?, "New must equal a normally created file's inherited DACL");

        let private = dir.join("private.txt");
        publish(&private, b"p", Attrs::Private)?;
        assert!(is_private(&private)?, "Private must be private");
        assert!(is_private_protected(&private)?, "Private must keep the protected private DACL");
        let recreated = dir.join("recreated.txt");
        publish(&recreated, b"r", Attrs::Recreate { mode: 0o600, owner: None })?;
        assert!(is_private(&recreated)?, "Recreate must be private");
        assert!(entries_clean(&dir));

        let err = publish(&dir.join("mode.txt"), b"m", Attrs::Mode(0o600)).expect_err("Mode must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(!dir.join("mode.txt").exists());
        std::fs::remove_dir_all(dir)
    }

    /// Spec §12.3 "Files": a failure before publication keeps the target
    /// unchanged and leaves no temporary file or staging directory; MoveFileExW
    /// falling back on an existing target uses ReplaceFileW.
    #[test]
    fn publish_failure_leaves_target_and_no_stage() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("fail")?;
        let target = dir.join("target");
        std::fs::write(&target, b"old")?;
        grant_users_read(&target);
        let old_acl = read_dacl_target(&target)?;
        // Attrs::New on an existing target goes through ReplaceFileW and
        // keeps the target's DACL.
        publish(&target, b"new", Attrs::New)?;
        assert_eq!(std::fs::read(&target)?, b"new");
        assert!(read_dacl_target(&target)?.equal(&old_acl)?);
        assert!(entries_clean(&dir));

        // MoveFileExW over an existing directory fails; target unchanged,
        // nothing left behind.
        let as_dir = dir.join("is-a-directory");
        std::fs::create_dir(&as_dir)?;
        assert!(publish(&as_dir, b"x", Attrs::New).is_err());
        assert!(as_dir.is_dir());
        assert!(entries_clean(&dir));

        // Keep on a missing target fails before publishing and creates nothing.
        let missing = dir.join("missing");
        assert!(publish(&missing, b"x", Attrs::Keep(as_dir.metadata()?)).is_err());
        assert!(!missing.exists());
        assert!(entries_clean(&dir));
        std::fs::remove_dir_all(dir)
    }

    /// Spec §12.3 "Files": pre-publish fault keys (`commit_fail`, 1175, 1176,
    /// 1177 moved back) leave the target byte- and DACL-identical, clean the
    /// staging directory and fire only once; post-publish keys give the
    /// documented outcomes (`replace_dacl_mismatch`, `dacl_fix_fail`,
    /// `move_back_fail`, `inherit_fail`).
    #[test]
    fn publish_fault_keys() -> io::Result<()> {
        let _serial = serial();
        for (key, code) in [
            ("commit_fail", None),
            ("replace_1175", Some(ERROR_UNABLE_TO_REMOVE_REPLACED as i32)),
            ("replace_1176", Some(ERROR_UNABLE_TO_MOVE_REPLACEMENT as i32)),
            ("replace_1177", Some(ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 as i32)),
        ] {
            let dir = test_dir(key)?;
            let target = dir.join("target");
            std::fs::write(&target, b"old")?;
            grant_users_read(&target);
            let old_acl = read_dacl_target(&target)?;
            let guard = EnvGuard::set("YCH_TEST_FSX_FAIL", key);
            let err = publish(&target, b"new", Attrs::Keep(target.metadata()?)).expect_err("injected failure");
            if let Some(code) = code {
                assert_eq!(err.raw_os_error(), Some(code), "{key}: {err}");
            }
            assert_eq!(std::fs::read(&target)?, b"old", "{key}: target must be unchanged");
            assert!(read_dacl_target(&target)?.equal(&old_acl)?, "{key}: target DACL must be unchanged");
            assert!(entries_clean(&dir), "{key}: staging directory and backup must be cleaned");
            // The fault fired only once: the retry succeeds with the same env.
            publish(&target, b"new", Attrs::Keep(target.metadata()?))?;
            drop(guard);
            assert_eq!(std::fs::read(&target)?, b"new");
            assert!(read_dacl_target(&target)?.equal(&old_acl)?, "{key}: DACL kept on success");
            assert!(entries_clean(&dir));
            std::fs::remove_dir_all(dir)?;
        }

        // replace_dacl_mismatch: repair succeeds, backup deleted, success.
        let dir = test_dir("mismatch")?;
        let target = dir.join("target");
        std::fs::write(&target, b"old")?;
        grant_users_read(&target);
        let old_acl = read_dacl_target(&target)?;
        let guard = EnvGuard::set("YCH_TEST_FSX_FAIL", "replace_dacl_mismatch");
        publish(&target, b"new", Attrs::Keep(target.metadata()?))?;
        drop(guard);
        assert_eq!(std::fs::read(&target)?, b"new");
        assert!(read_dacl_target(&target)?.equal(&old_acl)?, "DACL must be written back to old_dacl");
        assert!(entries_clean(&dir), "backup must be deleted after successful repair");

        // dacl_fix_fail: error, new bytes stay, target is private protected,
        // backup kept with old bytes and DACL, error names the backup.
        let dir = test_dir("dacl-fix-fail")?;
        let target = dir.join("target");
        std::fs::write(&target, b"old")?;
        grant_users_read(&target);
        let old_acl = read_dacl_target(&target)?;
        let guard = EnvGuard::set("YCH_TEST_FSX_FAIL", "dacl_fix_fail");
        let err = publish(&target, b"new", Attrs::Keep(target.metadata()?)).expect_err("injected repair failure");
        drop(guard);
        assert_eq!(std::fs::read(&target)?, b"new", "old bytes are not restored");
        assert!(is_private_protected(&target)?, "target must be private protected");
        let (key, reason, backup) = error_path(&err).ok_or_else(|| io::Error::other("missing backup detail"))?;
        assert_eq!(key, "backup");
        assert_eq!(reason, "backup_kept");
        assert!(err.to_string().contains(&backup), "error must name the backup: {err}");
        let backup = PathBuf::from(backup);
        assert!(backup.is_file(), "backup must be kept at {backup:?}");
        assert_eq!(std::fs::read(&backup)?, b"old");
        assert!(read_dacl_target(&backup)?.equal(&old_acl)?, "backup keeps the old DACL");
        assert!(
            backup
                .parent()
                .and_then(|p| p.file_name())
                .and_then(OsStr::to_str)
                .is_some_and(|n| n.starts_with(STAGE_PREFIX))
        );
        let _ = std::fs::remove_dir_all(dir);

        // move_back_fail: error, target missing, backup kept with old
        // bytes/DACL, error names the backup.
        let dir = test_dir("move-back-fail")?;
        let target = dir.join("target");
        std::fs::write(&target, b"old")?;
        grant_users_read(&target);
        let old_acl = read_dacl_target(&target)?;
        let guard = EnvGuard::set("YCH_TEST_FSX_FAIL", "move_back_fail");
        let err = publish(&target, b"new", Attrs::Keep(target.metadata()?)).expect_err("injected move-back failure");
        drop(guard);
        assert!(!target.exists(), "target must be missing");
        let (key, reason, backup) = error_path(&err).ok_or_else(|| io::Error::other("missing backup detail"))?;
        assert_eq!(key, "backup");
        assert_eq!(reason, "backup_kept");
        assert!(err.to_string().contains(&backup));
        let backup = PathBuf::from(backup);
        assert_eq!(std::fs::read(&backup)?, b"old");
        assert!(read_dacl_target(&backup)?.equal(&old_acl)?);
        let _ = std::fs::remove_dir_all(dir);

        // inherit_fail (New): error, target stays in place with new bytes and
        // the private protected DACL, no backup, error names the target.
        let dir = test_dir("inherit-fail")?;
        let target = dir.join("fresh");
        let guard = EnvGuard::set("YCH_TEST_FSX_FAIL", "inherit_fail");
        let err = publish(&target, b"new", Attrs::New).expect_err("injected inherit failure");
        drop(guard);
        assert_eq!(std::fs::read(&target)?, b"new");
        assert!(is_private_protected(&target)?, "target must keep the private protected DACL");
        assert!(entries_clean(&dir), "no backup and no staging directory remain");
        let (key, reason, path) = error_path(&err).ok_or_else(|| io::Error::other("missing target detail"))?;
        assert_eq!(key, "path");
        assert_eq!(reason, "inherit_failed");
        assert_eq!(Path::new(&path), target.as_path());
        assert!(err.to_string().contains(&path));
        std::fs::remove_dir_all(dir)
    }

    /// Spec §12.3 "Files": replacing a file keeps the replaced file's DACL
    /// even when its inherited ACEs are stale (the file was moved from a
    /// directory with an inheritable ACE that the new directory does not
    /// grant); the DACL is compared and written back exactly as read.
    #[test]
    fn replace_keeps_stale_inherited_aces() -> io::Result<()> {
        let _serial = serial();
        let dir_a = test_dir("stale-a")?;
        let dir_b = test_dir("stale-b")?;
        grant(&dir_a, "*S-1-5-32-545:(OI)(CI)R");
        let source = dir_a.join("moved.txt");
        std::fs::write(&source, b"old")?;
        let target = dir_b.join("moved.txt");
        std::fs::rename(&source, &target)?;
        let before = acl_text(&target);
        assert!(
            before.contains("BUILTIN\\Users") || before.contains("S-1-5-32-545"),
            "fixture must carry the stale Users ACE: {before}"
        );
        let old_acl = read_dacl_target(&target)?;
        publish(&target, b"new", Attrs::Keep(target.metadata()?))?;
        assert_eq!(std::fs::read(&target)?, b"new");
        assert!(
            read_dacl_target(&target)?.equal(&old_acl)?,
            "DACL must equal the stale inherited DACL read before the write"
        );
        assert!(entries_clean(&dir_b), "no staging directory or backup may remain");
        let _ = std::fs::remove_dir_all(dir_a);
        std::fs::remove_dir_all(dir_b)
    }

    /// Spec §12.3 "Files": `Private` and `Recreate` never replace a target
    /// that appeared concurrently: the rename fails with `AlreadyExists`,
    /// the other file's bytes and DACL stay unchanged and the staging
    /// directory is removed.
    #[test]
    fn recreate_race_keeps_the_other_file() -> io::Result<()> {
        let _serial = serial();
        for (name, attrs) in [("recreate", Attrs::Recreate { mode: 0o600, owner: None }), ("private", Attrs::Private)] {
            let dir = test_dir(&format!("race-{name}"))?;
            let target = dir.join("target.txt");
            let ready = dir.join("ready");
            let go = dir.join("go");
            let hold = format!("{},{}", ready.display(), go.display());
            let hold_guard = EnvGuard::set("YCH_TEST_FSX_HOLD", &hold);
            let t = target.clone();
            let handle = std::thread::spawn(move || publish(&t, b"race-content", attrs));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !ready.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let stage_file = std::fs::read_to_string(&ready)?;
            let stage_dir =
                Path::new(&stage_file).parent().ok_or_else(|| io::Error::other("no stage dir"))?.to_path_buf();
            std::fs::write(&target, b"other-content")?;
            grant_users_read(&target);
            let other_acl = read_dacl_target(&target)?;
            let other_text = acl_text(&target);
            std::fs::write(&go, b"go")?;
            let err = handle
                .join()
                .map_err(|_| io::Error::other("publish thread panicked"))?
                .expect_err("concurrent creation must fail the publish");
            drop(hold_guard);
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{name}: {err}");
            assert_eq!(std::fs::read(&target)?, b"other-content", "{name}: other file bytes must stay");
            assert!(read_dacl_target(&target)?.equal(&other_acl)?, "{name}: other file DACL must stay");
            assert_eq!(acl_text(&target), other_text, "{name}: other file ACL text must stay");
            assert!(!stage_dir.exists(), "{name}: staging directory must be removed");
            assert!(entries_clean(&dir), "{name}: no staging directory may remain");
            std::fs::remove_dir_all(dir)?;
        }
        Ok(())
    }

    /// Spec §12.3 "Files": if restoring the target's attributes fails after a
    /// failed `ReplaceFileW`, the error names the target path with reason
    /// `attributes_not_restored`; the target bytes and DACL are unchanged,
    /// the staging directory is removed and the failure can be retried.
    #[test]
    fn readonly_attr_restore_fail_reports_target() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("attr-restore-fail")?;
        let target = dir.join("target");
        std::fs::write(&target, b"old")?;
        grant_users_read(&target);
        let mut perms = target.metadata()?.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&target, perms)?;
        let old_acl = read_dacl_target(&target)?;
        let guard = EnvGuard::set("YCH_TEST_FSX_FAIL", "attr_restore_fail");
        let err =
            publish(&target, b"new", Attrs::Keep(target.metadata()?)).expect_err("injected attribute restore failure");
        drop(guard);
        assert_eq!(std::fs::read(&target)?, b"old", "target bytes must be unchanged");
        assert!(read_dacl_target(&target)?.equal(&old_acl)?, "target DACL must be unchanged");
        let (key, reason, path) = error_path(&err).ok_or_else(|| io::Error::other("missing path detail"))?;
        assert_eq!((key, reason), ("path", "attributes_not_restored"));
        assert_eq!(Path::new(&path), target.as_path());
        let message = err.to_string();
        assert!(message.contains(&path), "error must name the target: {message}");
        assert!(message.contains("ReplaceFileW"), "error must contain the replace error: {message}");
        assert!(message.contains("restoring attributes failed"), "error must give the restore reason: {message}");
        assert!(entries_clean(&dir), "staging directory and temporary files must be cleaned");
        publish(&target, b"new", Attrs::Keep(target.metadata()?))?;
        assert_eq!(std::fs::read(&target)?, b"new");
        std::fs::remove_dir_all(dir)
    }

    /// Spec §12.3 "Files": a read-only target with `replace_1177` (moved to
    /// the backup, then moved back) keeps its bytes, DACL and read-only
    /// attribute.
    #[test]
    fn readonly_target_replace_1177_keeps_attributes() -> io::Result<()> {
        let _serial = serial();
        let dir = test_dir("readonly-1177")?;
        let target = dir.join("target");
        std::fs::write(&target, b"old")?;
        grant_users_read(&target);
        let mut perms = target.metadata()?.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&target, perms)?;
        let old_acl = read_dacl_target(&target)?;
        let guard = EnvGuard::set("YCH_TEST_FSX_FAIL", "replace_1177");
        let err = publish(&target, b"new", Attrs::Keep(target.metadata()?)).expect_err("injected 1177 failure");
        drop(guard);
        assert_eq!(err.raw_os_error(), Some(ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 as i32), "{err}");
        assert_eq!(std::fs::read(&target)?, b"old");
        assert!(read_dacl_target(&target)?.equal(&old_acl)?, "DACL must be unchanged");
        assert!(std::fs::metadata(&target)?.permissions().readonly(), "read-only attribute must be restored");
        assert!(entries_clean(&dir), "no staging directory or backup may remain");
        std::fs::remove_dir_all(dir)
    }

    /// Spec §12.3 "Files": transfer spools live in a private staging
    /// directory under the state root (or on the target's volume when they
    /// differ), carry the protected private DACL, are validated per ACE on
    /// reopen (tampering is refused without changing any ACL), and
    /// `SpoolCommit` follows the same publish rules.
    #[test]
    fn spool_lifecycle_validation_and_commit() -> io::Result<()> {
        let _serial = serial();
        let state = test_dir("spool-state")?;
        let work = test_dir("spool-work")?;
        let target = work.join("target.bin");
        let spool_dir = create_spool_dir(&state, &target)?;
        assert_eq!(spool_dir.parent(), Some(state.as_path()), "same volume: spool dir under state root");
        assert!(is_private(&spool_dir)? && is_private_root(&spool_dir)?, "spool dir must be private protected");
        let spool = spool_dir.join(".ych-test.part");
        create_spool_file(&spool)?;
        assert!(is_private(&spool)? && is_private_protected(&spool)?);
        validate_spool(&spool)?;
        assert_eq!(
            validate_spool(&spool_dir.join("missing")).expect_err("missing spool").kind(),
            io::ErrorKind::NotFound
        );

        // Tampered spools are refused with `expected private spool`, and the
        // ACL is left exactly as the tampering set it.
        for (name, sid_rights) in [("admin", "*S-1-5-32-544:F"), ("users", "*S-1-5-32-545:R")] {
            let bad = spool_dir.join(format!(".ych-{name}.part"));
            create_spool_file(&bad)?;
            grant(&bad, sid_rights);
            let before = acl_text(&bad);
            let err = validate_spool(&bad).expect_err("tampered spool must be refused");
            assert!(err.to_string().contains("expected private spool"), "{name}: {err}");
            assert_eq!(acl_text(&bad), before, "{name}: validation must not change the ACL");
        }
        let unprotected = spool_dir.join(".ych-unprotected.part");
        create_spool_file(&unprotected)?;
        let out = icacls(&unprotected, &["/inheritance:e"])?;
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let before = acl_text(&unprotected);
        let err = validate_spool(&unprotected).expect_err("unprotected spool must be refused");
        assert!(err.to_string().contains("expected private spool"), "{err}");
        assert_eq!(acl_text(&unprotected), before);

        // SpoolCommit::open rejects a tampered spool and treats a missing
        // one as missing.
        assert_eq!(SpoolCommit::open(&unprotected, &target).expect_err("tampered spool").kind(), io::ErrorKind::Other);
        assert_eq!(
            SpoolCommit::open(&spool_dir.join("nope"), &target).expect_err("missing spool").kind(),
            io::ErrorKind::NotFound
        );
        let bad_admin = spool_dir.join(".ych-admin.part");
        let msg = SpoolCommit::open(&bad_admin, &target).expect_err("tampered spool").to_string();
        assert!(msg.contains("expected private spool"), "{msg}");

        // Pre-publish failures put the spool back at its own path with its
        // bytes intact; the same SpoolCommit can be opened again and published.
        for (key, code) in [
            ("commit_fail", None),
            ("replace_1175", Some(ERROR_UNABLE_TO_REMOVE_REPLACED as i32)),
            ("replace_1176", Some(ERROR_UNABLE_TO_MOVE_REPLACEMENT as i32)),
            ("replace_1177", Some(ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 as i32)),
        ] {
            let dir = test_dir(&format!("spool-{key}"))?;
            let target = dir.join("target.bin");
            std::fs::write(&target, b"old")?;
            grant_users_read(&target);
            let old_acl = read_dacl_target(&target)?;
            let spool_dir = create_spool_dir(&state, &target)?;
            let spool = spool_dir.join(".ych-key.part");
            create_spool_file(&spool)?;
            std::fs::write(&spool, b"payload")?;
            let guard = EnvGuard::set("YCH_TEST_FSX_FAIL", key);
            let commit = SpoolCommit::open(&spool, &target)?;
            let err = match commit.publish(Attrs::Keep(target.metadata()?)) {
                Ok(()) => return Err(io::Error::other(format!("{key}: injected failure must fail"))),
                Err(e) => e,
            };
            let raw = match err {
                SpoolError::Before { err, spool_kept } => {
                    assert!(spool_kept, "{key}: spool must be put back");
                    err.raw_os_error()
                }
                other => return Err(io::Error::other(format!("{key}: expected Before, got {other:?}"))),
            };
            if let Some(code) = code {
                assert_eq!(raw, Some(code), "{key}");
            }
            assert_eq!(std::fs::read(&target)?, b"old", "{key}: target unchanged");
            assert!(read_dacl_target(&target)?.equal(&old_acl)?, "{key}: target DACL unchanged");
            assert_eq!(std::fs::read(&spool)?, b"payload", "{key}: spool bytes kept");
            validate_spool(&spool)?;
            assert!(entries_clean(&dir), "{key}: stage directory cleaned");
            let commit = SpoolCommit::open(&spool, &target)?;
            commit.publish(Attrs::Keep(target.metadata()?)).map_err(|e| io::Error::other(format!("{e:?}")))?;
            drop(guard);
            assert_eq!(std::fs::read(&target)?, b"payload", "{key}: retry publishes");
            assert!(!spool.exists() && !spool_dir.exists(), "{key}: spool and its directory are removed");
            assert!(entries_clean(&dir));
            std::fs::remove_dir_all(dir)?;
        }

        // SpoolCommit success on a new file inherits the directory DACL;
        // on an existing file it keeps the replaced DACL.
        let new_target = work.join("new-spool.bin");
        let control = work.join("control.bin");
        std::fs::write(&control, b"x")?;
        let spool_dir = create_spool_dir(&state, &new_target)?;
        let spool = spool_dir.join(".ych-new.part");
        create_spool_file(&spool)?;
        std::fs::write(&spool, b"new-content")?;
        SpoolCommit::open(&spool, &new_target)?.publish(Attrs::New).map_err(|e| io::Error::other(format!("{e:?}")))?;
        assert!(read_dacl_target(&new_target)?.equal(&read_dacl_target(&control)?)?, "New inherits");
        assert!(!spool_dir.exists());
        std::fs::write(&target, b"old")?;
        grant_users_read(&target);
        let old_acl = read_dacl_target(&target)?;
        let spool_dir = create_spool_dir(&state, &target)?;
        let spool = spool_dir.join(".ych-keep.part");
        create_spool_file(&spool)?;
        std::fs::write(&spool, b"replacement")?;
        SpoolCommit::open(&spool, &target)?
            .publish(Attrs::Keep(target.metadata()?))
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        assert_eq!(std::fs::read(&target)?, b"replacement");
        assert!(read_dacl_target(&target)?.equal(&old_acl)?);
        assert!(entries_clean(&work));

        // spool_dir_fail: creating the private spool directory fails and does
        // not fall back to the state root.
        let before_state = dir_entries(&state, SPOOL_PREFIX)?;
        let guard = EnvGuard::set("YCH_TEST_FSX_FAIL", "spool_dir_fail");
        let err = create_spool_dir(&state, &work.join("blocked.bin")).expect_err("injected spool dir failure");
        drop(guard);
        assert!(err.to_string().contains("injected"));
        assert_eq!(dir_entries(&state, SPOOL_PREFIX)?, before_state, "no fallback directory in state root");
        let _ = std::fs::remove_dir_all(state);
        let _ = std::fs::remove_dir_all(work);
        Ok(())
    }

    fn second_volume() -> Option<PathBuf> {
        ["D:\\", "E:\\", "F:\\"].into_iter().map(PathBuf::from).find(|p| p.exists())
    }

    /// Spec §12.3 "Files": when the target and the state root are on
    /// different volumes the spool is created in a sibling private staging
    /// directory on the target's volume (skipped and printed without a
    /// second volume).
    #[test]
    fn spool_dir_on_target_volume_when_cross_volume() -> io::Result<()> {
        let _serial = serial();
        let Some(other) = second_volume() else {
            eprintln!("skipping spool_dir_on_target_volume_when_cross_volume: no second volume");
            return Ok(());
        };
        let state = test_dir("cross-state")?;
        let base = other.join(format!(
            "ych-win-fsx-cross-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir(&base)?;
        let target = base.join("target.bin");
        let spool_dir = create_spool_dir(&state, &target)?;
        assert_eq!(spool_dir.parent(), Some(base.as_path()), "cross-volume spool dir is on the target's volume");
        assert!(is_private(&spool_dir)? && is_private_root(&spool_dir)?);
        let spool = spool_dir.join(".ych-cross.part");
        create_spool_file(&spool)?;
        assert!(is_private_protected(&spool)?);
        std::fs::write(&spool, b"cross")?;
        // Commit moves the spool into the target's private staging dir and
        // publishes on that volume.
        SpoolCommit::open(&spool, &target)?.publish(Attrs::New).map_err(|e| io::Error::other(format!("{e:?}")))?;
        assert_eq!(std::fs::read(&target)?, b"cross");
        assert!(!spool_dir.exists());
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(state);
        Ok(())
    }

    // ------------------------------------------- second-account access tests

    struct TestUser {
        name: String,
        pw: String,
    }

    impl TestUser {
        fn create() -> Option<Self> {
            static N: AtomicU64 = AtomicU64::new(0);
            let name = format!("ycht{}{}", std::process::id() % 100000, N.fetch_add(1, Ordering::Relaxed));
            let pw = format!("Ych!{}aA1", std::process::id());
            let out = Command::new("net").args(["user", &name, &pw, "/add"]).output().ok()?;
            if !out.status.success() {
                eprintln!(
                    "skipping second-account check: cannot create local test user ({}): {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                return None;
            }
            Some(Self { name, pw })
        }
    }

    impl Drop for TestUser {
        fn drop(&mut self) {
            let _ = Command::new("net").args(["user", &self.name, "/delete"]).output();
        }
    }

    fn public_dir(name: &str) -> io::Result<PathBuf> {
        let root = PathBuf::from(r"C:\Users\Public").join(format!(
            "ych-fsx-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root)?;
        grant(&root, "*S-1-5-32-545:(OI)(CI)R");
        Ok(root)
    }

    fn decode_output(bytes: &[u8]) -> String {
        match ych_text::encoding::detect(bytes)
            .ok()
            .and_then(|enc| ych_text::encoding::decode_verified(bytes, enc).ok())
        {
            Some(text) => text,
            None => String::from_utf8_lossy(bytes).into_owned(),
        }
    }

    fn denied(code: u32, text: &str) -> bool {
        if code == 0 {
            return false;
        }
        let lower = text.to_lowercase();
        lower.contains("access is denied") || lower.contains("denied") || text.contains("拒绝访问")
    }

    #[allow(unsafe_code)]
    fn run_as(user: &TestUser, command: &str) -> io::Result<(u32, String)> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 1,
        };
        let mut read_h: HANDLE = ptr::null_mut();
        let mut write_h: HANDLE = ptr::null_mut();
        // SAFETY: `read_h` and `write_h` are valid out pointers and `sa` is a
        // live SECURITY_ATTRIBUTES for the duration of the call.
        if unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `read_h` is a live pipe handle just created.
        unsafe { SetHandleInformation(read_h, HANDLE_FLAG_INHERIT, 0) };
        let nul = wide_path(Path::new("NUL"))?;
        let inherit_sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 1,
        };
        // SAFETY: `nul` is a NUL-terminated path and the out handle is valid;
        // `inherit_sa` makes the NUL handle inheritable for the child.
        let nul_h = unsafe {
            CreateFileW(
                nul.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &inherit_sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if nul_h == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            // SAFETY: both handles were created above.
            unsafe {
                CloseHandle(read_h);
                CloseHandle(write_h);
            }
            return Err(err);
        }
        let mut si = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, ..Default::default() };
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = nul_h;
        si.hStdOutput = write_h;
        si.hStdError = write_h;
        let mut pi = PROCESS_INFORMATION::default();
        let username: Vec<u16> = user.name.encode_utf16().chain(std::iter::once(0)).collect();
        let pw: Vec<u16> = user.pw.encode_utf16().chain(std::iter::once(0)).collect();
        let mut cmd: Vec<u16> = command.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: all pointers are valid for the call and `cmd` is writable.
        let ok = unsafe {
            CreateProcessWithLogonW(
                username.as_ptr(),
                ptr::null(),
                pw.as_ptr(),
                0,
                ptr::null(),
                cmd.as_mut_ptr(),
                CREATE_NO_WINDOW,
                ptr::null(),
                ptr::null(),
                &si,
                &mut pi,
            )
        };
        let create_err = if ok == 0 { Some(io::Error::last_os_error()) } else { None };
        // SAFETY: the parent's copies of the write end and NUL handle are
        // closed once; the child has its own copies.
        unsafe {
            CloseHandle(write_h);
            CloseHandle(nul_h);
        }
        if let Some(err) = create_err {
            // SAFETY: `read_h` is our live handle.
            unsafe { CloseHandle(read_h) };
            return Err(err);
        }
        // SAFETY: process/thread handles are live handles from CreateProcessWithLogonW.
        let wait = unsafe { WaitForSingleObject(pi.hProcess, 15_000) };
        let mut code: u32 = 0;
        // SAFETY: `pi.hProcess` is live; `code` is a valid out pointer.
        unsafe {
            GetExitCodeProcess(pi.hProcess, &mut code);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        // SAFETY: `read_h` is a live, non-inherited pipe handle owned by us.
        let mut file = unsafe { File::from_raw_handle(read_h) };
        let mut buf = Vec::new();
        let _ = file.read_to_end(&mut buf);
        drop(file);
        if wait != WAIT_OBJECT_0 {
            return Err(io::Error::other(format!("child did not exit (wait {wait})")));
        }
        Ok((code, decode_output(&buf)))
    }

    fn as_user(user: &TestUser, args: &str) -> io::Result<(u32, String)> {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        run_as(user, &format!("\"{windows}\\System32\\cmd.exe\" /c {args}"))
    }

    /// Spec §12.3 "Files": the staging file is created with an explicit
    /// protected private DACL; another account gets access denied while it is
    /// staged (before the rename), the target after `New` is readable when
    /// the directory allows it, and a `Private` target stays inaccessible.
    #[test]
    fn staging_denied_to_second_account_then_new_inherits_private_stays_private() -> io::Result<()> {
        let _serial = serial();
        let Some(user) = TestUser::create() else { return Ok(()) };
        let root = public_dir("staging")?;
        match as_user(&user, "echo probe") {
            Ok((0, _)) => {}
            Ok((code, text)) => {
                eprintln!("skipping second-account check: probe exited {code}: {text}");
                let _ = std::fs::remove_dir_all(&root);
                return Ok(());
            }
            Err(e) => {
                eprintln!("skipping second-account check: CreateProcessWithLogonW unavailable: {e}");
                let _ = std::fs::remove_dir_all(&root);
                return Ok(());
            }
        }

        // New: staged file denied; after release the target inherits the
        // directory ACL and is readable by the second account.
        let target_new = root.join("new.txt");
        let ready = root.join("ready");
        let go = root.join("go");
        let hold = format!("{},{}", ready.display(), go.display());
        let hold_guard = EnvGuard::set("YCH_TEST_FSX_HOLD", &hold);
        let t2 = target_new.clone();
        let handle = std::thread::spawn(move || publish(&t2, b"new-content", Attrs::New));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let stage_file = std::fs::read_to_string(&ready)?;
        let (code, text) = as_user(&user, &format!("type \"{stage_file}\""))?;
        assert!(denied(code, &text), "staged file {stage_file} must be denied: code={code} text={text:?}");
        let stage_dir = Path::new(&stage_file).parent().ok_or_else(|| io::Error::other("no stage dir"))?.to_path_buf();
        assert!(stage_dir.file_name().and_then(OsStr::to_str).is_some_and(|n| n.starts_with(STAGE_PREFIX)));
        std::fs::write(&go, b"go")?;
        handle.join().map_err(|_| io::Error::other("publish thread panicked"))??;
        drop(hold_guard);
        assert_eq!(std::fs::read(&target_new)?, b"new-content");
        let control = root.join("control.txt");
        std::fs::write(&control, b"new-content")?;
        assert!(
            read_dacl_target(&target_new)?.equal(&read_dacl_target(&control)?)?,
            "New target DACL must equal the directory-inherited DACL"
        );
        assert!(!stage_dir.exists(), "staging directory must be gone after publish");
        let (code, text) = as_user(&user, &format!("type \"{}\"", target_new.display()))?;
        assert_eq!(code, 0, "New target must be readable by the second account: {text:?}");
        assert!(text.contains("new-content"), "{text:?}");

        // Private: staged denied; after release the target is private and
        // the second account is refused.
        let target_private = root.join("private.txt");
        let ready = root.join("ready2");
        let go = root.join("go2");
        let hold = format!("{},{}", ready.display(), go.display());
        let hold_guard = EnvGuard::set("YCH_TEST_FSX_HOLD", &hold);
        let t2 = target_private.clone();
        let handle = std::thread::spawn(move || publish(&t2, b"secret-content", Attrs::Private));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let stage_file = std::fs::read_to_string(&ready)?;
        let (code, text) = as_user(&user, &format!("type \"{stage_file}\""))?;
        assert!(denied(code, &text), "staged file must be denied: code={code} text={text:?}");
        std::fs::write(&go, b"go")?;
        handle.join().map_err(|_| io::Error::other("publish thread panicked"))??;
        drop(hold_guard);
        assert_eq!(std::fs::read(&target_private)?, b"secret-content");
        assert!(is_private(&target_private)?, "Private target must be private");
        let (code, text) = as_user(&user, &format!("type \"{}\"", target_private.display()))?;
        assert!(denied(code, &text), "Private target must be denied: code={code} text={text:?}");
        assert!(dir_entries(&root, STAGE_PREFIX)?.is_empty(), "no staging directory may remain");
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    /// Spec §12.3 "Files": a stored transfer spool is denied to a second
    /// account both before commit and after a resumed `put.begin` reopens it.
    #[test]
    fn spool_denied_to_second_account() -> io::Result<()> {
        let _serial = serial();
        let Some(user) = TestUser::create() else { return Ok(()) };
        let root = public_dir("spool")?;
        match as_user(&user, "echo probe") {
            Ok((0, _)) => {}
            Ok((code, text)) => {
                eprintln!("skipping second-account check: probe exited {code}: {text}");
                let _ = std::fs::remove_dir_all(&root);
                return Ok(());
            }
            Err(e) => {
                eprintln!("skipping second-account check: CreateProcessWithLogonW unavailable: {e}");
                let _ = std::fs::remove_dir_all(&root);
                return Ok(());
            }
        }
        let state = root.join("state");
        std::fs::create_dir(&state)?;
        let target = root.join("target.bin");
        let spool_dir = create_spool_dir(&state, &target)?;
        let spool = spool_dir.join(".ych-x.part");
        create_spool_file(&spool)?;
        std::fs::write(&spool, b"chunk-data")?;
        let (code, text) = as_user(&user, &format!("type \"{}\"", spool.display()))?;
        assert!(denied(code, &text), "spool must be denied before commit: code={code} text={text:?}");
        validate_spool(&spool)?;
        let (code, text) = as_user(&user, &format!("type \"{}\"", spool.display()))?;
        assert!(denied(code, &text), "resumed spool must stay denied: code={code} text={text:?}");
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }
}
