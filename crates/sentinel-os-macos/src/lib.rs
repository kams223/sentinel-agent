//! macOS platform integration for Sentinel.

#![cfg(target_os = "macos")]

use anyhow::{ensure, Context, Result};
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use sentinel_core::ProcessController;

pub struct UnixProcessController;

mod file_locker;

impl ProcessController for UnixProcessController {
    fn scan_process_memory(&self, pid: u32) -> Result<sentinel_core::MemoryScanReport> {
        Ok(sentinel_core::MemoryScanReport::unavailable(
            pid,
            "Memory inspection is unavailable on macOS",
        ))
    }

    fn find_file_locker_pid(&self, path: &std::path::Path) -> Option<u32> {
        file_locker::find(path)
    }

    fn suspend_process(&self, pid: u32) -> Result<()> {
        send_signal(pid, Signal::SIGSTOP)
    }

    fn resume_process(&self, pid: u32) -> Result<()> {
        send_signal(pid, Signal::SIGCONT)
    }

    fn kill_process(&self, pid: u32) -> Result<()> {
        send_signal(pid, Signal::SIGKILL)
    }
}

fn send_signal(pid: u32, signal: Signal) -> Result<()> {
    // Zero and negative PIDs can signal multiple processes.
    ensure!(pid != 0, "PID must be positive");
    let raw_pid = i32::try_from(pid).with_context(|| format!("PID {pid} is out of range"))?;
    kill(Pid::from_raw(raw_pid), signal)
        .with_context(|| format!("failed to send {signal:?} to PID {pid}"))
}

#[cfg(unix)]
pub fn effective_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

mod firewall;
pub use firewall::MacosNetworkController;

mod posture;
pub use posture::posture_os_checks;

pub mod esf;

#[path = "../../unix_ipc.rs"]
mod unix_ipc;
pub use unix_ipc::{
    check_private_runtime, local_socket_path, protect_license_file, restrict_database_file,
};

pub fn local_machine_id() -> Option<String> {
    let output = std::process::Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    let (_, identifier) = text
        .lines()
        .find_map(|line| line.split_once(r#""IOPlatformUUID" = "#))?;
    sentinel_core::license::machine_fingerprint(identifier.trim().trim_matches('"'))
}
