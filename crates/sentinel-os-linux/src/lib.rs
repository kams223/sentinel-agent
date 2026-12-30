//! Linux platform integration for Sentinel.

#![cfg(target_os = "linux")]

use anyhow::{ensure, Context, Result};
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use sentinel_core::ProcessController;

pub struct UnixProcessController;

mod file_locker;

mod memory;

impl ProcessController for UnixProcessController {
    fn memory_process_identity(&self, pid: u32) -> Result<Option<u64>> {
        memory::identity(pid).map(Some)
    }

    fn scan_process_memory(&self, pid: u32) -> Result<sentinel_core::MemoryScanReport> {
        memory::scan(pid, memory::identity(pid)?)
    }

    fn scan_suspended_memory(
        &self,
        pid: u32,
        identity: Option<u64>,
    ) -> Result<sentinel_core::MemoryScanReport> {
        match identity {
            Some(identity) => memory::scan(pid, identity),
            None => Ok(sentinel_core::MemoryScanReport::unavailable(
                pid,
                "Process identity could not be verified",
            )),
        }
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
pub use firewall::LinuxNetworkController;

mod posture;
pub use posture::posture_os_checks;

pub mod proc_events;

#[path = "../../unix_ipc.rs"]
mod unix_ipc;
pub use unix_ipc::{
    check_private_runtime, local_socket_path, protect_license_file, restrict_database_file,
};

pub fn local_machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .into_iter()
        .find_map(|path| {
            let value = std::fs::read_to_string(path).ok()?;
            sentinel_core::license::machine_fingerprint(&value)
        })
}
