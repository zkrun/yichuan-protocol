//! W-01: security descriptor helpers shared by W-02 and W-05 (spec §12.3
//! "Accounts", "Job Object", ADR-0017 item 7).

use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FALSE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// The current process token's user SID as `S-1-…`.
#[allow(unsafe_code)]
pub fn current_user_sid() -> io::Result<String> {
    let mut token: RawHandle = ptr::null_mut();
    // SAFETY: `token` is a valid out pointer; `GetCurrentProcess` returns the
    // pseudo-handle of this process, which `OpenProcessToken` only reads.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` was just opened and has no other owner; `OwnedHandle`
    // closes it on drop.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };

    let mut len = 0u32;
    // SAFETY: a null buffer with length 0 asks `GetTokenInformation` for the
    // size of the `TOKEN_USER` block; it writes only to `len`.
    let ok = unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, ptr::null_mut(), 0, &mut len) };
    if ok != 0 {
        return Err(io::Error::other("GetTokenInformation(TokenUser) returned no size"));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || len == 0 {
        return Err(err);
    }

    // u64 words keep the buffer aligned for TOKEN_USER (a pointer first).
    let mut buf = vec![0u64; (len as usize).div_ceil(std::mem::size_of::<u64>())];
    let mut got = 0u32;
    // SAFETY: `buf` has at least `len` bytes and is suitably aligned; `got`
    // is a valid out pointer.
    let ok = unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, buf.as_mut_ptr().cast(), len, &mut got) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success `GetTokenInformation` wrote a `TOKEN_USER` at the
    // start of `buf`, which stays alive to the end of this function.
    let user = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };

    let mut sid_ptr: *mut u16 = ptr::null_mut();
    // SAFETY: `user.User.Sid` points into `buf` (still alive); `sid_ptr` is a
    // valid out pointer for the allocated NUL-terminated UTF-16 string.
    let ok = unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `sid_ptr` is a NUL-terminated UTF-16 string allocated by
    // `ConvertSidToStringSidW`; reading stops at the first NUL.
    let sid = unsafe {
        let mut n = 0usize;
        while *sid_ptr.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, n))
    };
    // SAFETY: `sid_ptr` was allocated with the local allocator by
    // `ConvertSidToStringSidW`, so `LocalFree` releases it.
    unsafe { LocalFree(sid_ptr.cast::<core::ffi::c_void>()) };
    Ok(sid)
}

/// A security descriptor parsed from SDDL; freed with `LocalFree` on drop.
#[derive(Debug)]
pub struct SecurityDescriptor {
    raw: PSECURITY_DESCRIPTOR,
}

impl SecurityDescriptor {
    /// Parse an SDDL string into a security descriptor.
    #[allow(unsafe_code)]
    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide` is a NUL-terminated UTF-16 string alive across the
        // call; `raw` is a valid out pointer and no size out pointer is
        // passed.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut raw,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { raw })
    }

    /// `SECURITY_ATTRIBUTES` pointing at this descriptor with
    /// `bInheritHandle = FALSE`. The result borrows `self`, so it cannot
    /// outlive the descriptor.
    pub fn attributes(&self) -> SecurityAttributes<'_> {
        SecurityAttributes {
            raw: SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.raw,
                bInheritHandle: FALSE,
            },
            _descriptor: PhantomData,
        }
    }
}

impl Drop for SecurityDescriptor {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `self.raw` was allocated by
        // `ConvertStringSecurityDescriptorToSecurityDescriptorW` and is freed
        // exactly once here.
        unsafe { LocalFree(self.raw) };
    }
}

/// `SECURITY_ATTRIBUTES` for a [`SecurityDescriptor`], borrowing it.
pub struct SecurityAttributes<'a> {
    raw: SECURITY_ATTRIBUTES,
    _descriptor: PhantomData<&'a SecurityDescriptor>,
}

impl SecurityAttributes<'_> {
    /// Pointer for Win32 calls that take `*const SECURITY_ATTRIBUTES`.
    pub fn as_ptr(&self) -> *const SECURITY_ATTRIBUTES {
        &self.raw
    }

    /// Pointer for Win32 calls that take `*mut SECURITY_ATTRIBUTES`.
    pub fn as_mut_ptr(&mut self) -> *mut SECURITY_ATTRIBUTES {
        &mut self.raw
    }
}

impl fmt::Debug for SecurityAttributes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityAttributes")
            .field("nLength", &self.raw.nLength)
            .field("lpSecurityDescriptor", &self.raw.lpSecurityDescriptor)
            .field("bInheritHandle", &self.raw.bInheritHandle)
            .finish()
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::{SecurityDescriptor, current_user_sid};

    #[test]
    fn sid_and_sddl() {
        let sid = current_user_sid().expect("current user SID");
        assert!(sid.starts_with("S-1-"), "unexpected SID {sid:?}");
        let sd = SecurityDescriptor::from_sddl("D:P(A;;GA;;;SY)").expect("valid SDDL");
        let _attributes = sd.attributes();
        assert!(SecurityDescriptor::from_sddl("D:(bogus").is_err());
    }
}
