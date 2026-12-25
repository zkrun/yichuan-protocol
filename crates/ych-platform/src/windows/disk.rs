//! W-05c: `disk_free` on Windows (spec §12.3, §16.1, §18.3).

use std::io;
use std::path::Path;

/// Bytes available to the daemon's account on the volume holding `path`
/// (`GetDiskFreeSpaceExW`'s `lpFreeBytesAvailableToCaller`). The path may be
/// in extended-length form (`\\?\…`).
pub fn disk_free(path: &Path) -> io::Result<u64> {
    super::sysinfo::free_bytes_available(path)
}

#[cfg(test)]
mod tests {
    use super::disk_free;
    use std::path::Path;

    /// Spec §12.3 "Machine state", §16.1: free space is what the daemon's
    /// account can use on the volume holding the path.
    #[test]
    fn disk_free_on_temp_dir_is_positive() -> std::io::Result<()> {
        let unique =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("ych-disk-free-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let free = disk_free(&dir);
        let _ = std::fs::remove_dir(&dir);
        assert!(free? > 0, "free space on the temp volume must be positive");
        Ok(())
    }

    #[test]
    fn disk_free_accepts_extended_length_path() -> std::io::Result<()> {
        let dir = std::env::temp_dir();
        let normal = dir.to_string_lossy().into_owned();
        let extended = if normal.starts_with(r"\\?\") { normal } else { format!(r"\\?\{normal}") };
        let free = disk_free(Path::new(&extended))?;
        assert!(free > 0, "free space via extended-length path must be positive");
        Ok(())
    }
}
