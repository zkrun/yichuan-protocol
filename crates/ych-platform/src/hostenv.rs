//! Environment variable names and captured cwd (W-03, spec §10, §12.3).
//!
//! On Windows variable names are case-insensitive: the daemon folds ASCII
//! letters to upper case wherever it stores, merges or reports them, drops
//! hidden `=` entries and ignores variables PowerShell manages itself.
//! Other platforms return their input unchanged.

use std::borrow::Cow;

/// Name used when storing, merging or reporting an environment variable.
pub fn name(n: &str) -> Cow<'_, str> {
    #[cfg(windows)]
    {
        if n.bytes().any(|b| b.is_ascii_lowercase()) {
            return Cow::Owned(n.to_ascii_uppercase());
        }
    }
    Cow::Borrowed(n)
}

/// Canonicalize a cwd captured by the shell wrapper before comparing it with
/// the launch directory.
pub fn capture_cwd(raw: &str) -> String {
    #[cfg(windows)]
    {
        if let Ok(path) = std::fs::canonicalize(raw) {
            return path.to_string_lossy().into_owned();
        }
    }
    raw.to_owned()
}

/// Windows hidden entries (`=C:`, `=ExitCode`) are not environment variables.
pub fn hidden(name: &str) -> bool {
    #[cfg(windows)]
    {
        name.starts_with('=')
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        false
    }
}

/// Variables PowerShell changes by itself; they are never session overrides.
pub fn ignored(name: &str) -> bool {
    #[cfg(windows)]
    {
        ["PSMODULEPATH", "PSEXECUTIONPOLICYPREFERENCE", "POWERSHELL_DISTRIBUTION_CHANNEL"]
            .iter()
            .any(|v| name.eq_ignore_ascii_case(v))
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_names_hidden_and_ignored() {
        assert!(hidden("=C:") && hidden("=ExitCode"));
        assert!(!hidden("PATH") && !hidden("A=B"));
        assert_eq!(name("ych_lower"), "YCH_LOWER");
        assert!(matches!(name("PATH"), Cow::Borrowed(_)));
        assert!(matches!(name("A=B"), Cow::Borrowed(_)));
        assert!(ignored("PSMODULEPATH") && ignored("PSModulePath"));
        assert!(ignored("PSEXECUTIONPOLICYPREFERENCE") && ignored("PowerShell_Distribution_Channel"));
        assert!(!ignored("PATH"));
    }

    #[cfg(not(windows))]
    #[test]
    fn other_platforms_leave_names_unchanged() {
        assert_eq!(name("Ych_Lower"), "Ych_Lower");
        assert!(matches!(name("ych_lower"), Cow::Borrowed(_)));
        assert!(!hidden("=C:") && !hidden("PATH"));
        assert!(!ignored("PSMODULEPATH"));
        assert_eq!(capture_cwd("relative/x"), "relative/x");
    }
}
