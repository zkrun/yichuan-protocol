//! Windows `sh`: PowerShell dialect and sticky wrapper (W-03, spec §12.3
//! "Programs and shell", spec §10).
//!
//! The user's script never reaches a command line: it is written verbatim to
//! `script.ps1` in the job directory (UTF-8 with BOM) and a fixed wrapper
//! `wrap.ps1` runs it with `-File`, sets UTF-8 encodings, keeps the script's
//! exit status and writes the sticky capture on exit.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use crate::shellwrap;

const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// PowerShell 7 (`pwsh.exe`) on the daemon's `PATH`, when there is one.
fn find_pwsh() -> Option<String> {
    let path = std::env::var_os("PATH")?;
    find_pwsh_in(&path, Path::is_file)
}

/// `pwsh.exe` in the first absolute directory of `path` that has it;
/// relative entries (which would depend on the daemon's start directory) are
/// skipped (spec §12.3).
fn find_pwsh_in(path: &OsStr, is_file: impl Fn(&Path) -> bool) -> Option<String> {
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("pwsh.exe"))
        .find(|candidate| is_file(candidate))
        .map(|found| found.to_string_lossy().into_owned())
}

/// Windows PowerShell 5.1 at its fixed location, or `powershell.exe` when
/// `SystemRoot` is unavailable.
fn windows_powershell() -> String {
    match std::env::var_os("SystemRoot") {
        Some(root) if !root.is_empty() => Path::new(&root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe")
            .to_string_lossy()
            .into_owned(),
        _ => "powershell.exe".to_owned(),
    }
}

/// Shell for `sh` jobs, chosen once when the daemon starts: `pwsh.exe` from
/// the daemon's `PATH`, else Windows PowerShell 5.1 (spec §12.3).
pub fn default_shell() -> String {
    find_pwsh().unwrap_or_else(windows_powershell)
}

/// PowerShell single-quoted literal: the five quote characters PowerShell
/// treats as `'` are doubled.
fn ps_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(ch);
        }
        out.push(ch);
    }
    out.push('\'');
    out
}

/// The wrapper, verbatim from the card. `<SCRIPT>`, `<STICKY>` and
/// `<STICKY_TMP>` are replaced by PowerShell single-quoted literals.
const WRAPPER: &str = r#"$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$__ych_code = 0
try {
    $global:LASTEXITCODE = $null
    & <SCRIPT>
    if ($null -ne $global:LASTEXITCODE) { $__ych_code = $global:LASTEXITCODE }
} catch {
    [Console]::Error.WriteLine(($_ | Out-String).TrimEnd())
    $__ych_code = 1
} finally {
    try {
        $__ych_sb = [System.Text.StringBuilder]::new()
        [void]$__ych_sb.Append((Get-Location -PSProvider FileSystem).ProviderPath).Append([char]0)
        foreach ($__ych_e in [System.Environment]::GetEnvironmentVariables().GetEnumerator()) {
            $__ych_k = [string]$__ych_e.Key
            if ($__ych_k.Length -gt 0 -and -not $__ych_k.StartsWith('=')) {
                [void]$__ych_sb.Append($__ych_k).Append('=').Append([string]$__ych_e.Value).Append([char]0)
            }
        }
        [System.IO.File]::WriteAllText(<STICKY_TMP>, $__ych_sb.ToString(), [System.Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath <STICKY_TMP> -Destination <STICKY> -Force
    } catch {}
}
exit $__ych_code
"#;

fn wrapper(script: &str, sticky: &str, sticky_tmp: &str) -> String {
    WRAPPER.replace("<SCRIPT>", script).replace("<STICKY_TMP>", sticky_tmp).replace("<STICKY>", sticky)
}

/// Write `script.ps1` and `wrap.ps1` into `job_dir` and return the argv that
/// runs the wrapper with `shell` (spec §12.3).
pub fn shell_argv(shell: &str, script: &str, job_dir: &Path) -> io::Result<Vec<String>> {
    let script_path = job_dir.join("script.ps1");
    let wrap_path = job_dir.join("wrap.ps1");
    let sticky = shellwrap::sticky_path(job_dir);
    let mut sticky_tmp = PathBuf::from(&sticky);
    sticky_tmp.as_mut_os_string().push(".tmp");

    write_with_bom(&script_path, script.as_bytes())?;
    let wrapper = wrapper(
        &ps_quote(&super::shim::plain_cwd(&script_path)),
        &ps_quote(&super::shim::plain_cwd(&sticky)),
        &ps_quote(&super::shim::plain_cwd(&sticky_tmp)),
    );
    write_with_bom(&wrap_path, wrapper.as_bytes())?;

    let wrap_arg = super::shim::plain_cwd(&wrap_path);
    Ok(vec![
        shell.to_owned(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-ExecutionPolicy".into(),
        "Bypass".into(),
        "-File".into(),
        wrap_arg,
    ])
}

fn write_with_bom(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut out = Vec::with_capacity(BOM.len() + bytes.len());
    out.extend_from_slice(&BOM);
    out.extend_from_slice(bytes);
    std::fs::write(path, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::{Command, Output};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// Both shells when available: PowerShell 7 (`pwsh.exe`) and Windows
    /// PowerShell 5.1. On CI (`GITHUB_ACTIONS=true`) missing pwsh 7 fails; on
    /// a laptop without it the pwsh 7 half is skipped with one line.
    fn shell_list() -> Vec<String> {
        let mut shells = Vec::new();
        match find_pwsh() {
            Some(pwsh) => shells.push(pwsh),
            None if std::env::var_os("GITHUB_ACTIONS").is_some_and(|v| v == "true") => {
                panic!("GITHUB_ACTIONS=true but pwsh.exe is not on PATH");
            }
            None => eprintln!("ych: pwsh.exe not on PATH; skipping the pwsh 7 half of the shell tests"),
        }
        shells.push(windows_powershell());
        shells
    }

    /// A fresh canonical job directory (carries the `\\?\` prefix the daemon
    /// passes).
    fn new_job_dir(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "ych-shell-test-{}-{}-{name}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("job dir");
        fs::canonicalize(&base).expect("canonical job dir")
    }

    fn run(shell: &str, dir: &Path, script: &str) -> Output {
        let argv = shell_argv(shell, script, dir).expect("shell_argv");
        Command::new(&argv[0]).args(&argv[1..]).current_dir(std::env::temp_dir()).output().expect("run wrapper")
    }

    fn stdout_text(out: &Output) -> String {
        String::from_utf8(out.stdout.clone()).expect("stdout is UTF-8").replace("\r\n", "\n").trim_end().to_owned()
    }

    #[test]
    fn default_shell_is_pwsh_when_present_else_windows_powershell() {
        let shell = default_shell();
        match find_pwsh() {
            Some(pwsh) => assert_eq!(shell, pwsh),
            None => assert_eq!(shell, windows_powershell()),
        }
    }

    #[test]
    fn find_pwsh_skips_relative_path_entries() {
        assert_eq!(find_pwsh_in(OsStr::new(r"tools;.;\bin;C:\abs"), |_| true).as_deref(), Some(r"C:\abs\pwsh.exe"));
        assert_eq!(find_pwsh_in(OsStr::new(r"tools;.;\bin"), |_| true), None);
        assert_eq!(
            find_pwsh_in(OsStr::new(r"C:\first;C:\second"), |p| p == Path::new(r"C:\second\pwsh.exe")).as_deref(),
            Some(r"C:\second\pwsh.exe")
        );
    }

    #[test]
    fn script_and_wrap_files_and_argv() {
        let script = "Write-Output 'a'\r\nWrite-Output 'b'";
        for shell in shell_list() {
            let dir = new_job_dir("files");
            let argv = shell_argv(&shell, script, &dir).expect("shell_argv");
            let wrap = super::super::shim::plain_cwd(&dir.join("wrap.ps1"));
            assert_eq!(
                argv,
                [shell.as_str(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", wrap.as_str()]
            );
            assert!(!wrap.starts_with(r"\\?\"), "wrap path keeps the prefix: {wrap}");

            let script_bytes = fs::read(dir.join("script.ps1")).expect("script.ps1");
            let mut want = BOM.to_vec();
            want.extend_from_slice(script.as_bytes());
            assert_eq!(script_bytes, want, "script.ps1 must be BOM + the verbatim bytes");

            let wrap_bytes = fs::read(dir.join("wrap.ps1")).expect("wrap.ps1");
            assert_eq!(&wrap_bytes[..3], &BOM, "wrap.ps1 must start with a BOM");
            let wrap_text = String::from_utf8(wrap_bytes[3..].to_vec()).expect("wrapper is UTF-8");
            let script_plain = super::super::shim::plain_cwd(&dir.join("script.ps1"));
            let sticky_plain = super::super::shim::plain_cwd(&shellwrap::sticky_path(&dir));
            assert!(wrap_text.contains(&format!("& '{script_plain}'")), "{wrap_text}");
            assert!(wrap_text.contains(&format!("WriteAllText('{sticky_plain}.tmp'")), "{wrap_text}");
            assert!(wrap_text.contains(&format!("-Destination '{sticky_plain}' -Force")), "{wrap_text}");
            assert!(!wrap_text.contains(r"\\?\"), "wrapper paths keep the prefix: {wrap_text}");

            let out = run(&shell, &dir, script);
            assert_eq!(out.status.code(), Some(0), "{shell}: {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(stdout_text(&out), "a\nb");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn job_dir_with_quotes_runs() {
        for shell in shell_list() {
            let dir = new_job_dir("job's \u{2019}dir");
            let out = run(&shell, &dir, "Write-Output ok\n");
            assert_eq!(out.status.code(), Some(0), "{shell}: {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(stdout_text(&out), "ok");
            assert!(shellwrap::read_capture(&dir).is_some(), "capture written in a job dir with quotes");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn exit_codes_follow_the_script() {
        for shell in shell_list() {
            let cases: &[(&str, i32, &str)] = &[
                ("exit 7\n", 7, ""),
                ("cmd /c exit 5\n", 5, ""),
                ("cmd /c exit 5; Write-Output ok\n", 5, "ok"),
                ("Write-Output x\n", 0, "x"),
            ];
            for (script, want, want_out) in cases {
                let dir = new_job_dir("exit");
                let out = run(&shell, &dir, script);
                assert_eq!(
                    out.status.code(),
                    Some(*want),
                    "{shell}: {script:?}: stderr {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                assert_eq!(stdout_text(&out), *want_out, "{shell}: {script:?}");
                let _ = fs::remove_dir_all(&dir);
            }
            let dir = new_job_dir("throw");
            let out = run(&shell, &dir, "throw 'boom'\n");
            assert_eq!(out.status.code(), Some(1), "{shell}: {}", String::from_utf8_lossy(&out.stderr));
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("boom"), "{shell}: stderr {stderr:?}");
            assert!(!stderr.contains("#< CLIXML"), "{shell}: {stderr:?}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn utf8_output_and_errors_have_no_clixml() {
        for shell in shell_list() {
            let dir = new_job_dir("utf8");
            let out = run(&shell, &dir, "Write-Output '\u{4e2d}\u{6587} \u{1f680}'\n");
            assert_eq!(out.status.code(), Some(0), "{shell}: {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(String::from_utf8(out.stdout.clone()).expect("valid UTF-8"), "\u{4e2d}\u{6587} \u{1f680}\r\n");
            let _ = fs::remove_dir_all(&dir);

            let dir = new_job_dir("write-error");
            let out = run(&shell, &dir, "Write-Error oops\n");
            let mut both = out.stdout.clone();
            both.extend_from_slice(&out.stderr);
            let text = String::from_utf8_lossy(&both);
            assert!(text.contains("oops"), "{shell}: {text:?}");
            assert!(!text.contains("#< CLIXML"), "{shell}: {text:?}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn script_is_embedded_verbatim() {
        let script = "$name = \"world\"\n\
                      $a = 'it''s'\n\
                      $b = \"dq `\"x`\" $name\"\n\
                      $here = @\"\nline1\nline2 $($a)\n\"@\n\
                      Write-Output $a\nWrite-Output $b\nWrite-Output $here\n";
        for shell in shell_list() {
            let dir = new_job_dir("verbatim");
            let out = run(&shell, &dir, script);
            assert_eq!(out.status.code(), Some(0), "{shell}: {}", String::from_utf8_lossy(&out.stderr));
            let text = String::from_utf8(out.stdout.clone()).expect("UTF-8").replace("\r\n", "\n");
            assert_eq!(text, "it's\ndq \"x\" world\nline1\nline2 it's\n");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn sticky_capture_has_cwd_and_env() {
        for shell in shell_list() {
            let dir = new_job_dir("sticky");
            let out = run(&shell, &dir, "Set-Location $env:TEMP; $env:YCH_T = 'v'\n");
            assert_eq!(out.status.code(), Some(0), "{shell}: {}", String::from_utf8_lossy(&out.stderr));
            let cap = shellwrap::read_capture(&dir).expect("sticky capture");
            let temp = std::env::var("TEMP").expect("TEMP");
            assert_eq!(
                crate::hostenv::capture_cwd(&cap.cwd),
                crate::hostenv::capture_cwd(&temp),
                "captured cwd must be TEMP: {}",
                cap.cwd
            );
            assert_eq!(cap.env.get("YCH_T").map(String::as_str), Some("v"));
            let _ = fs::remove_dir_all(&dir);

            let dir = new_job_dir("sticky-exit");
            let out = run(&shell, &dir, "exit 3\n");
            assert_eq!(out.status.code(), Some(3), "{shell}: {}", String::from_utf8_lossy(&out.stderr));
            assert!(shellwrap::read_capture(&dir).is_some(), "capture written on exit 3");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn long_script_runs() {
        let mut script = String::from("$__ych_x = 0\n");
        let mut i = 0u32;
        while script.len() < 200 * 1024 {
            script.push_str(&format!("$__ych_x = {i}\n"));
            i += 1;
        }
        script.push_str("Write-Output done\n");
        assert!(script.len() >= 200 * 1024);
        for shell in shell_list() {
            let dir = new_job_dir("long");
            let out = run(&shell, &dir, &script);
            assert_eq!(out.status.code(), Some(0), "{shell}: {}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(stdout_text(&out), "done");
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
