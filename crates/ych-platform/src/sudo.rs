//! Linux helpers for spec §12.7. No password in argv, environment or helper scripts.
use nix::libc;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

#[allow(unsafe_code)]
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

pub fn private_dir(state: &Path) -> io::Result<File> {
    let path = state.join("secrets");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&path)?;
    let dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path)?;
    let meta = dir.metadata()?;
    if meta.uid() != effective_uid() || meta.mode() & 0o777 != 0o700 {
        return Err(io::Error::other("expected private secrets directory (0700)"));
    }
    Ok(dir)
}

pub fn read_secret(path: &Path) -> io::Result<String> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != effective_uid() || meta.mode() & 0o7777 != 0o600 {
        return Err(io::Error::other("expected private secret file (0600)"));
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

pub fn registered(state: &Path) -> io::Result<Vec<String>> {
    let mut values = Vec::new();
    for entry in fs::read_dir(state.join("secrets"))? {
        let entry = entry?;
        if !entry.file_name().as_encoded_bytes().starts_with(b".") {
            values.push(read_secret(&entry.path())?);
        }
    }
    Ok(values)
}

fn needs_askpass(args: &[std::ffi::OsString]) -> bool {
    let mut skip = false;
    for arg in args {
        if std::mem::take(&mut skip) {
            continue;
        }
        let bytes = arg.as_encoded_bytes();
        match bytes {
            b"--askpass" | b"--stdin" | b"--non-interactive" => return false,
            b"--" | b"-" => break,
            b"--user" | b"--group" | b"--host" | b"--prompt" | b"--chdir" | b"--chroot" | b"--command-timeout"
            | b"--role" | b"--type" => skip = true,
            [b'-', b'-', ..] => (),
            [b'-', flags @ ..] => {
                for (i, flag) in flags.iter().enumerate() {
                    if b"ASn".contains(flag) {
                        return false;
                    }
                    if b"ughpDRTrtUC".contains(flag) {
                        skip = i + 1 == flags.len();
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    true
}

/// The PATH entry named sudo is a symlink to ych. Preserve even non-UTF8 argv.
pub fn exec() -> io::Error {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let mut cmd = Command::new("/usr/bin/sudo");
    if needs_askpass(&args) {
        cmd.arg("-A");
    }
    cmd.args(args).exec()
}

pub fn install(state: &Path, exe: &Path) -> io::Result<()> {
    let bin = state.join("helpers");
    fs::DirBuilder::new().mode(0o700).recursive(true).create(&bin)?;
    let quote = |p: &Path| -> io::Result<String> {
        let s = p.to_str().ok_or_else(|| io::Error::other("invalid helper path"))?;
        Ok(format!("'{}'", s.replace('\'', "'\\''")))
    };
    let sudo = bin.join(".sudo");
    let _ = fs::remove_file(&sudo);
    std::os::unix::fs::symlink(exe, &sudo)?;
    fs::rename(sudo, bin.join("sudo"))?;
    for (name, args) in [("askpass", format!("askpass --state-dir {}", quote(state)?)), ("noeditor", "noeditor".into())]
    {
        let tmp = bin.join(format!(".{name}"));
        let _ = fs::remove_file(&tmp);
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o700).open(&tmp)?;
        writeln!(file, "#!/bin/sh\nexec {} {args}", quote(exe)?)?;
        drop(file);
        fs::rename(tmp, bin.join(name))?;
    }
    Ok(())
}

pub fn environment(state: &Path, env: &mut BTreeMap<String, String>) -> io::Result<()> {
    let bin = state.join("helpers");
    let mut paths = vec![bin.clone()];
    if let Some(path) = env.get("PATH") {
        paths.extend(std::env::split_paths(path).filter(|p| p != &bin));
    }
    let path = std::env::join_paths(paths).map_err(io::Error::other)?;
    env.insert("PATH".into(), path.to_string_lossy().into_owned());
    env.insert("SUDO_ASKPASS".into(), bin.join("askpass").display().to_string());
    // Use a simple command name: git interprets GIT_EDITOR as shell syntax.
    for key in ["VISUAL", "EDITOR", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "SUDO_EDITOR", "SYSTEMD_EDITOR"] {
        env.insert(key.into(), "noeditor".into());
    }
    Ok(())
}

#[test]
fn sudo_options_end_at_the_command() {
    for line in ["-A id", "-S id", "-kn id", "-u nobody -n id", "--stdin id", "--non-interactive id"] {
        assert!(!needs_askpass(&line.split_whitespace().map(Into::into).collect::<Vec<_>>()));
    }
    for line in ["id", "-u Anna id", "-unobody id", "-- echo -n", "echo -S", "-k id"] {
        assert!(needs_askpass(&line.split_whitespace().map(Into::into).collect::<Vec<_>>()));
    }
}
