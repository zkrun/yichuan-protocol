//! Windows implementation of the platform interface (W-01; ADR-0015, ADR-0017,
//! spec §12.3).
//!
//! Each `Os` method delegates to its own file so later Windows cards change
//! one file each.

use std::io;
use std::path::Path;
use std::process::{Child, Command};

use crate::PidInfo;
use crate::os::{Delivery, Os, Stop};
use crate::proc::ych_signal::Sig;

pub mod account;
pub mod acl;
pub mod cmdline;
pub mod console;
pub mod disk;
pub mod fsx;
pub mod job;
pub mod proc;
pub mod secrets;
pub mod security;
pub mod service;
pub mod shell;
pub mod shim;
pub mod signal;
pub mod spawn;
pub mod sysinfo;
pub mod task;

pub use job::{KILL_CODE, LIMIT_FLAGS, TERM_CODE, Verify, active_processes, name, open_verified};

/// Windows host. Jobs use Job Objects; PowerShell is the shell; signals
/// terminate the job (W-02 … W-06).
#[derive(Debug)]
pub enum Windows {}

impl Os for Windows {
    fn default_shell() -> String {
        shell::default_shell()
    }

    fn shell_argv(shell: &str, script: &str, job_dir: &Path) -> io::Result<Vec<String>> {
        shell::shell_argv(shell, script, job_dir)
    }

    fn spawn_detached(cmd: &mut Command) -> io::Result<Child> {
        spawn::spawn_detached(cmd)
    }

    fn login_environment() -> bool {
        false
    }

    fn own_group(_cmd: &mut Command) {}

    fn kill_group(_child_pid: u32) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "process groups are not supported on Windows"))
    }

    fn process_start(pid: u32) -> Option<u64> {
        proc::process_start(pid)
    }

    fn signal_job(pid: &PidInfo, sig: Sig) -> Delivery {
        signal::signal_job(pid, sig)
    }

    fn kill_and_confirm(pid: &PidInfo, timeout: std::time::Duration) -> io::Result<Stop> {
        signal::kill_and_confirm(pid, timeout)
    }

    fn run_shim(dir: &Path) -> anyhow::Result<()> {
        shim::run(dir)
    }
}
