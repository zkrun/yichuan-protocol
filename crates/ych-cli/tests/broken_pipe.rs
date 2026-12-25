//! Card P2-24: stdout of CLI commands is quiet on a closed pipe (exit 141,
//! empty stderr, no panic) and `crates/ych-cli/src` keeps using outln!/out!.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A closed stdout pipe must give exit 141 (128 + SIGPIPE) and no panic.
///
/// The card suggests `ych --help` or `ych schema` when the help output is too
/// short. Both fit in the Linux 64 KiB pipe buffer (`ych --help` ≈ 2.7 KiB,
/// `ych schema` ≈ 5.7 KiB), so the whole output would be accepted by the
/// kernel before the reader closes and no EPIPE would occur. This test
/// therefore uses an offline command with output larger than any default pipe
/// buffer: `ych hosts` with a generated config of thousands of hosts.
#[test]
fn help_into_closed_pipe_is_quiet() {
    let dir = tempfile::tempdir().expect("test setup");
    let cfg = dir.path().join("config.toml");
    let mut text = String::new();
    for i in 0..6000 {
        text.push_str(&format!("[hosts.h{i:05}]\nurl = \"https://example.invalid/{i}\"\n"));
    }
    std::fs::write(&cfg, text).expect("test setup");

    let mut child = Command::new(env!("CARGO_BIN_EXE_ych"))
        .arg("--config")
        .arg(&cfg)
        .arg("hosts")
        .env_remove("YCH_CONFIG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ych");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut first = [0u8; 1];
    stdout.read_exact(&mut first).expect("read first byte of ych hosts output");
    drop(stdout); // close the read end

    let out = child.wait_with_output().expect("wait for ych");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(141), "exit code must be 141 on a closed pipe; stderr: {stderr:?}");
    assert!(stderr.is_empty(), "stderr must be empty on a closed pipe, got: {stderr:?}");
}

/// Card P2-24: no `println!` / `print!` in `crates/ych-cli/src` outside
/// `out.rs` (`eprintln!` / `eprint!` write stderr and are fine).
#[test]
fn no_println_outside_out_rs() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    scan(&src, &mut hits);
    assert!(hits.is_empty(), "stdout macros outside out.rs (use outln!/out! from out.rs):\n{}", hits.join("\n"));
}

fn scan(dir: &Path, hits: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("test setup") {
        let path: PathBuf = entry.expect("test setup").path();
        if path.is_dir() {
            scan(&path, hits);
            continue;
        }
        if path.file_name().and_then(|n| n.to_str()) == Some("out.rs")
            || path.extension().and_then(|e| e.to_str()) != Some("rs")
        {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("test setup");
        for (index, line) in text.lines().enumerate() {
            for needle in ["println!", "print!"] {
                for (pos, _) in line.match_indices(needle) {
                    let prev = line[..pos].chars().next_back();
                    // `eprintln!` / `eprint!` end in the needle but are stderr.
                    if prev.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                        continue;
                    }
                    hits.push(format!("{}:{}: {}", path.display(), index + 1, line.trim()));
                }
            }
        }
    }
}
