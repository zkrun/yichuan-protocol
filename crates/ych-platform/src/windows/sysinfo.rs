//! W-05c: Windows machine state for `host.info` (spec §12.3 "Machine state",
//! §18.3). All raw Win32 calls and their `unsafe` blocks live in this file.

use std::ffi::OsString;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::ptr;

use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsHostname, GetComputerNameExW, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX, OSVERSIONINFOW,
};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

use ych_proto::machine::{DiskInfo, MemInfo};

const PRODUCT_KEY: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
const PRODUCT_VALUE: &str = "ProductName";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// NUL-terminated UTF-16 for `path`; interior NULs are rejected because the
/// Win32 entry points would silently see a shorter path.
fn path_wide(path: &Path) -> io::Result<Vec<u16>> {
    let mut out: Vec<u16> = path.as_os_str().encode_wide().collect();
    if out.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"));
    }
    out.push(0);
    Ok(out)
}

/// Decode a fixed UTF-16 buffer up to its first NUL.
fn from_wide_nul(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end]).to_string_lossy().into_owned()
}

/// DNS host name (`ComputerNameDnsHostname`).
#[allow(unsafe_code)]
pub fn hostname() -> io::Result<String> {
    let mut size: u32 = 256;
    loop {
        let mut buf = vec![0u16; size as usize];
        let mut len = size;
        // SAFETY: `buf` has room for `len` UTF-16 units and `len` is a valid
        // out pointer; the returned count is clamped to the buffer.
        let ok = unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) };
        if ok != 0 {
            let end = (len as usize).min(buf.len());
            let name = from_wide_nul(&buf[..end]);
            return if name.is_empty() { Err(io::Error::other("empty computer name")) } else { Ok(name) };
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_MORE_DATA as i32) && len > size {
            size = len;
            continue;
        }
        return Err(err);
    }
}

/// `ProductName` from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
/// or `None` when the value cannot be read (the caller then writes only
/// "Windows").
#[allow(unsafe_code)]
fn product_name() -> Option<String> {
    let key = wide(PRODUCT_KEY);
    let value = wide(PRODUCT_VALUE);
    let mut bytes: u32 = 0;
    // SAFETY: a null buffer with a zero size asks RegGetValueW for the size
    // in bytes and writes only to `bytes`.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut bytes,
        )
    };
    if status != 0 || bytes == 0 {
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
    let mut size = bytes;
    // SAFETY: `buf` holds at least `size` bytes; RegGetValueW writes a
    // NUL-terminated UTF-16 string into it and updates `size`.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != 0 {
        return None;
    }
    let name = from_wide_nul(&buf);
    (!name.is_empty()).then_some(name)
}

/// `(name, kernel)`: `name` is `"Windows <ProductName>"` (or just `"Windows"`
/// when the registry value is unreadable); `kernel` is
/// `"<major>.<minor>.<build>"` from `RtlGetVersion`.
#[allow(unsafe_code)]
pub fn os_version() -> io::Result<(String, String)> {
    let mut info = OSVERSIONINFOW { dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32, ..Default::default() };
    // SAFETY: `info` is a valid OSVERSIONINFOW with its size field set.
    let status = unsafe { RtlGetVersion(&mut info) };
    if status < 0 {
        return Err(io::Error::other(format!("RtlGetVersion failed: {status:#x}")));
    }
    let kernel = format!("{}.{}.{}", info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber);
    let name = match product_name() {
        Some(product) => format!("Windows {product}"),
        None => "Windows".to_owned(),
    };
    Ok((name, kernel))
}

/// Milliseconds since the system started.
#[allow(unsafe_code)]
pub fn uptime_ms() -> u64 {
    // SAFETY: `GetTickCount64` takes no arguments and has no side effects.
    unsafe { GetTickCount64() }
}

/// Physical memory and the paging-file swap figures (spec §12.3).
#[allow(unsafe_code)]
pub fn memory() -> io::Result<MemInfo> {
    let mut status = MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    // SAFETY: `status` is a valid MEMORYSTATUSEX with its length field set.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let (swap_total, swap_free) =
        swap_figures(status.ullTotalPhys, status.ullAvailPhys, status.ullTotalPageFile, status.ullAvailPageFile);
    Ok(MemInfo { total: status.ullTotalPhys, available: status.ullAvailPhys, swap_total, swap_free })
}

/// `(swap_total, swap_free)` from the commit limit and the physical memory
/// figures (spec §12.3). `ullTotalPageFile` / `ullAvailPageFile` are the
/// commit limit and the commit still available, not paging-file sizes.
/// Physical memory in use can exceed the commit charge (file-backed pages are
/// not charged), so the free estimate is capped at the total.
fn swap_figures(total_phys: u64, avail_phys: u64, commit_limit: u64, commit_avail: u64) -> (u64, u64) {
    let total = commit_limit.saturating_sub(total_phys);
    (total, commit_avail.saturating_sub(avail_phys).min(total))
}

/// Fixed drives with their filesystem name, total size and the bytes
/// available to the caller. A volume that cannot be read is skipped; the
/// caller writes the per-volume errors to `notes`.
#[allow(unsafe_code)]
pub fn fixed_drives_with_errors() -> io::Result<(Vec<DiskInfo>, Vec<String>)> {
    // SAFETY: a null buffer asks for the required buffer length in UTF-16 units.
    let needed = unsafe { GetLogicalDriveStringsW(0, ptr::null_mut()) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u16; needed as usize + 1];
    // SAFETY: `buf` has room for `needed + 1` UTF-16 units.
    let written = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut drives = Vec::new();
    let mut errors = Vec::new();
    for part in buf.split(|&c| c == 0) {
        if part.is_empty() {
            continue;
        }
        let mount = OsString::from_wide(part).to_string_lossy().into_owned();
        let root: Vec<u16> = part.iter().copied().chain(std::iter::once(0)).collect();
        // SAFETY: `root` is a NUL-terminated UTF-16 root path.
        let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
        if kind != DRIVE_FIXED {
            continue;
        }
        match volume_info(&mount, &root) {
            Ok(info) => drives.push(info),
            Err(e) => errors.push(format!("{mount}: {e}")),
        }
    }
    drives.sort_by(|a, b| a.mount.cmp(&b.mount));
    Ok((drives, errors))
}

/// Fixed drives; per-volume read errors are skipped. See
/// [`fixed_drives_with_errors`] for the error list.
pub fn fixed_drives() -> io::Result<Vec<DiskInfo>> {
    fixed_drives_with_errors().map(|(drives, _errors)| drives)
}

#[allow(unsafe_code)]
fn volume_info(mount: &str, root: &[u16]) -> io::Result<DiskInfo> {
    let mut fs_buf = [0u16; 256];
    // SAFETY: `root` is NUL-terminated; `fs_buf` is writable for its length;
    // the optional out pointers are null.
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let fs = from_wide_nul(&fs_buf);
    if fs.is_empty() {
        return Err(io::Error::other("empty filesystem name"));
    }
    let (mut size, mut avail) = (0u64, 0u64);
    // SAFETY: `root` is NUL-terminated and the two out pointers are valid.
    let ok = unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut avail, &mut size, ptr::null_mut()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(DiskInfo { mount: mount.to_owned(), fs, size, avail })
}

/// Bytes available to the caller on the volume holding `path`, via
/// `lpFreeBytesAvailableToCaller` (spec §12.3, §16.1, §18.3). Extended-length
/// paths (`\\?\…`) are passed through unchanged.
#[allow(unsafe_code)]
pub(crate) fn free_bytes_available(path: &Path) -> io::Result<u64> {
    let wide_path = path_wide(path)?;
    let mut avail = 0u64;
    // SAFETY: `wide_path` is NUL-terminated; `avail` is a valid out pointer.
    let ok = unsafe { GetDiskFreeSpaceExW(wide_path.as_ptr(), &mut avail, ptr::null_mut(), ptr::null_mut()) };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(avail) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_is_not_empty() {
        let host = hostname().expect("GetComputerNameExW");
        assert!(!host.is_empty());
    }

    /// Spec §12.3 "Machine state": OS name and version; kernel is `<major>.<minor>.<build>`.
    #[test]
    fn os_version_is_windows_10_build() {
        let (name, kernel) = os_version().expect("RtlGetVersion");
        assert!(name.starts_with("Windows"), "os name must start with Windows: {name:?}");
        let parts: Vec<&str> = kernel.split('.').collect();
        assert_eq!(parts.len(), 3, "kernel must be <major>.<minor>.<build>: {kernel:?}");
        assert_eq!((parts[0], parts[1]), ("10", "0"), "unexpected kernel: {kernel:?}");
        let build: u32 = parts[2].parse().expect("build number");
        assert!(build > 0, "build must be positive: {kernel:?}");
    }

    /// Spec §12.3 "Machine state": memory, swap from the paging file.
    #[test]
    fn memory_total_is_positive_and_available_fits() {
        let mem = memory().expect("GlobalMemoryStatusEx");
        assert!(mem.total > 0, "total physical memory must be positive");
        assert!(mem.available <= mem.total, "available {} > total {}", mem.available, mem.total);
        assert!(mem.swap_free <= mem.swap_total, "swap free {} > total {}", mem.swap_free, mem.swap_total);
    }

    /// Spec §12.3 "Machine state": `swap_free` never exceeds `swap_total`.
    #[test]
    fn swap_free_is_capped_at_swap_total() {
        const GIB: u64 = 1 << 30;
        // Difference seen on windows-latest: free 2061701120 > total 2013265920.
        let (phys, avail, swap) = (16 * GIB, 12 * GIB, 2_013_265_920);
        assert_eq!(swap_figures(phys, avail, phys + swap, avail + 2_061_701_120), (swap, swap));
        // Commit charge above physical use: the difference counts as used swap.
        assert_eq!(swap_figures(phys, avail, phys + 4 * GIB, avail + 3 * GIB), (4 * GIB, 3 * GIB));
        // No paging file, or less commit than physical memory available.
        assert_eq!(swap_figures(phys, avail, phys, avail + GIB), (0, 0));
        assert_eq!(swap_figures(phys, avail, phys + GIB, avail - GIB), (GIB, 0));
    }

    /// Spec §12.3 "Machine state": fixed drives with filesystem name and free space.
    #[test]
    fn fixed_drives_include_system_volume() {
        let drives = fixed_drives().expect("fixed drives");
        let system =
            drives.iter().find(|drive| drive.mount.eq_ignore_ascii_case("C:\\")).expect("C:\\ must be a fixed drive");
        assert!(!system.fs.is_empty(), "filesystem name must not be empty");
        assert!(system.avail <= system.size, "avail {} > size {}", system.avail, system.size);
    }

    #[test]
    fn uptime_is_positive() {
        assert!(uptime_ms() > 0, "uptime since boot must be positive");
    }
}
