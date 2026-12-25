//! W-02: Windows program lookup and command line (spec §12.3 "Programs and
//! shell").

use std::path::{Path, PathBuf};

/// A start error for `resolve` / `join`: the exit code and the message that
/// goes to both the job log (stderr) and `exit.json` (`error`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdError {
    pub code: i32,
    pub message: String,
}

/// Resolve `program` to an `.exe` or `.com` file (spec §12.3 "Programs and
/// shell"). Paths (containing `\` or `/`, or starting with `X:`) are used as
/// given, relative to the job cwd; a bare name is looked up in the job's
/// `PATH` (ASCII case-insensitive name) as-is when it has an extension, else
/// as `<name>.exe`, then `<name>.com`.
pub fn resolve(program: &str, env: &[(String, String)], cwd: &Path) -> Result<PathBuf, CmdError> {
    if program.contains('\0') {
        return Err(CmdError {
            code: 126,
            message: format!("ych: cannot execute {program:?}: program name contains NUL"),
        });
    }
    let not_found = || CmdError { code: 127, message: format!("ych: cannot execute \"{program}\": not found") };
    let not_exe = || CmdError {
        code: 126,
        message: format!("ych: \"{program}\" is not an .exe or .com program; run scripts and batch files with sh"),
    };
    let is_path = program.contains('\\') || program.contains('/') || is_drive_path(program);
    let found = if is_path {
        let path = Path::new(program);
        let full = if path.is_absolute() { path.to_path_buf() } else { cwd.join(path) };
        if !full.is_file() {
            return Err(not_found());
        }
        full
    } else {
        let Some(path_value) = env.iter().find(|(k, _)| k.eq_ignore_ascii_case("PATH")).map(|(_, v)| v.as_str()) else {
            return Err(not_found());
        };
        let names: Vec<String> = if Path::new(program).extension().is_some() {
            vec![program.to_owned()]
        } else {
            vec![format!("{program}.exe"), format!("{program}.com")]
        };
        let mut found = None;
        'dirs: for dir in path_value.split(';') {
            if dir.is_empty() {
                continue;
            }
            let dir = Path::new(dir);
            for name in &names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    found = Some(candidate);
                    break 'dirs;
                }
            }
        }
        found.ok_or_else(not_found)?
    };
    if !is_exe_or_com(&found) {
        return Err(not_exe());
    }
    Ok(found)
}

/// Build the NUL-terminated UTF-16 command line for `CreateProcessW`
/// (spec §12.3 "Programs and shell"): `argv[0]` is the resolved program path
/// (quoted when it contains a space or tab; a `"` is an error), the other
/// arguments follow the Microsoft C runtime quoting rules.
pub fn join(program: &Path, args: &[String]) -> Result<Vec<u16>, CmdError> {
    let prog = program.to_string_lossy();
    if prog.contains('\0') {
        return Err(CmdError {
            code: 126,
            message: format!("ych: cannot execute {prog:?}: program name contains NUL"),
        });
    }
    if args.iter().any(|arg| arg.contains('\0')) {
        return Err(CmdError { code: 126, message: format!("ych: cannot execute {prog:?}: argument contains NUL") });
    }
    if prog.contains('"') {
        return Err(CmdError { code: 126, message: "invalid program path".to_owned() });
    }
    let mut line = String::new();
    if prog.contains([' ', '\t']) {
        line.push('"');
        line.push_str(&prog);
        line.push('"');
    } else {
        line.push_str(&prog);
    }
    for arg in args {
        line.push(' ');
        if arg.is_empty() || arg.chars().any(needs_quotes) {
            line.push('"');
            let mut backslashes = 0usize;
            for ch in arg.chars() {
                match ch {
                    '\\' => backslashes += 1,
                    '"' => {
                        line.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                        backslashes = 0;
                        line.push('"');
                    }
                    other => {
                        line.extend(std::iter::repeat_n('\\', backslashes));
                        backslashes = 0;
                        line.push(other);
                    }
                }
            }
            line.extend(std::iter::repeat_n('\\', backslashes * 2));
            line.push('"');
        } else {
            line.push_str(arg);
        }
    }
    if line.encode_utf16().count() + 1 > 32_767 {
        return Err(CmdError { code: 126, message: "command line too long".to_owned() });
    }
    let mut out: Vec<u16> = line.encode_utf16().collect();
    out.push(0);
    Ok(out)
}

fn needs_quotes(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\x0b' | '"')
}

fn is_drive_path(program: &str) -> bool {
    let bytes = program.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_exe_or_com(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("com"))
}

#[cfg(all(test, windows))]
mod tests {
    use super::{join, resolve};
    use std::path::{Path, PathBuf};

    fn current_path_env(name: &str) -> Vec<(String, String)> {
        let path = std::env::var("PATH").expect("PATH in test environment");
        vec![(name.to_owned(), path)]
    }

    /// `cmd` resolves to `cmd.exe`; a `Path` spelling of the variable also
    /// works; files that exist but are not .exe/.com give 126; unknown names
    /// give 127 (spec §12.3 "Programs and shell").
    #[test]
    fn resolve_rules() -> std::io::Result<()> {
        let cwd = std::env::current_dir()?;
        let found = resolve("cmd", &current_path_env("PATH"), &cwd).expect("cmd must resolve");
        assert!(found.is_file());
        assert_eq!(found.extension().and_then(|e| e.to_str()), Some("exe"));
        assert!(found.file_stem().and_then(|s| s.to_str()).is_some_and(|s| s.eq_ignore_ascii_case("cmd")));

        let found_mixed = resolve("cmd", &current_path_env("Path"), &cwd).expect("Path spelling must work");
        assert!(found_mixed.is_file());

        let dir = std::env::temp_dir().join(format!("ych-cmdline-{}-{}", std::process::id(), crate::now_ms()));
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("x.bat"), b"@echo off\r\n")?;
        std::fs::write(dir.join("x.ps1"), b"Write-Output x\r\n")?;
        let env = vec![("PATH".to_owned(), dir.display().to_string())];
        for name in ["x.bat", "x.ps1"] {
            let err = resolve(name, &env, &cwd).expect_err("scripts must not run as argv");
            assert_eq!(err.code, 126, "{name}: {}", err.message);
            assert!(err.message.contains("sh"), "{name}: {}", err.message);
        }
        let err = resolve(".\\x.bat", &env, &dir).expect_err("relative .bat path must be refused");
        assert_eq!(err.code, 126, "{}", err.message);
        assert!(err.message.contains("sh"), "{}", err.message);

        let err = resolve("no-such-program-xyz", &env, &cwd).expect_err("unknown name must fail");
        assert_eq!(err.code, 127, "{}", err.message);
        assert_eq!(err.message, "ych: cannot execute \"no-such-program-xyz\": not found");

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// spec §12.3 "Programs and shell": an argv element with NUL is a start
    /// error 126 naming NUL; the shim never starts a truncated command line.
    #[test]
    fn join_rejects_nul() {
        let program = Path::new("C:\\dir\\prog.exe");
        for args in [vec!["before\0after".to_owned()], vec!["ok".to_owned(), "\0".to_owned()]] {
            let err = join(program, &args).expect_err("NUL in argv must fail");
            assert_eq!(err.code, 126, "{args:?}: {}", err.message);
            assert!(err.message.starts_with("ych: cannot execute "), "{}", err.message);
            assert!(err.message.contains("NUL"), "{}", err.message);
            assert!(!err.message.contains('\0'), "raw NUL in message: {:?}", err.message);
        }
    }

    /// spec §12.3 "Programs and shell": a program name with NUL is a start
    /// error 126, checked before PATH lookup and `is_file` (so not 127).
    #[test]
    fn resolve_rejects_nul() -> std::io::Result<()> {
        let cwd = std::env::current_dir()?;
        let err = resolve("cmd\0x", &current_path_env("PATH"), &cwd).expect_err("NUL in program name must fail");
        assert_eq!(err.code, 126, "{}", err.message);
        assert!(err.message.starts_with("ych: cannot execute "), "{}", err.message);
        assert!(err.message.contains("NUL"), "{}", err.message);
        assert!(!err.message.contains('\0'), "raw NUL in message: {:?}", err.message);
        Ok(())
    }

    /// The C runtime quoting round-trips all the tricky arguments of
    /// conformance_p1a `argv_is_not_reinterpreted` plus trailing backslashes
    /// and quotes before `CommandLineToArgvW` (spec §12.3 "Programs and
    /// shell").
    #[test]
    #[allow(unsafe_code)]
    fn join_round_trips() {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

        let args: Vec<String> = [
            "",
            "a b",
            "$HOME",
            "`id`",
            "'single'",
            "\"double\"",
            "back\\slash",
            "line\nbreak",
            "中文 路径",
            "emoji 🚀",
            "--flag",
            "*",
            "; rm -rf /",
            "a\\\"b",
            "dir\\",
            "\\\\\\\"",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let program = Path::new("C:\\Program Files\\ych test\\prog.exe");
        let wide = join(program, &args).expect("join must succeed");
        assert_eq!(wide.last(), Some(&0u16));

        let mut argc = 0i32;
        // SAFETY: `wide` is a NUL-terminated UTF-16 command line alive for the
        // call; `argc` is a valid out pointer.
        let argv = unsafe { CommandLineToArgvW(wide.as_ptr(), &mut argc) };
        assert!(!argv.is_null(), "CommandLineToArgvW failed");
        assert_eq!(argc as usize, args.len() + 1);
        // SAFETY: `argv` points to `argc` valid NUL-terminated UTF-16 string
        // pointers until freed with `LocalFree` below.
        let parsed: Vec<String> = (1..argc as usize)
            .map(|i| unsafe {
                let p = *argv.add(i);
                let mut n = 0usize;
                while *p.add(n) != 0 {
                    n += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
            })
            .collect();
        // SAFETY: `argv` was allocated by `CommandLineToArgvW`; freed once here.
        unsafe { LocalFree(argv.cast()) };
        assert_eq!(parsed, args);
    }

    #[test]
    fn join_limits() {
        let program = PathBuf::from("C:\\dir\\prog.exe");
        let long = vec!["x".repeat(32_767)];
        let err = join(&program, &long).expect_err("over 32 767 UTF-16 units must fail");
        assert_eq!(err.code, 126);
        assert_eq!(err.message, "command line too long");
        let err = join(Path::new("C:\\bad\"name.exe"), &[]).expect_err("quote in program path");
        assert_eq!(err.code, 126);
    }
}
