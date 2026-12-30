//! Windows platform integration for Sentinel.

#![cfg(target_os = "windows")]

mod pipe_security;

pub use pipe_security::{create_private_pipe, protect_license_file};

use std::io;

use anyhow::{ensure, Context, Result};
use sentinel_core::ProcessController;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, NTSTATUS};
use windows_sys::Win32::System::Threading::{
    OpenProcess, TerminateProcess, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};

#[link(name = "ntdll")]
extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> NTSTATUS;
    fn NtResumeProcess(process: HANDLE) -> NTSTATUS;
}

pub struct WindowsProcessController;

mod file_locker;

pub use file_locker::mark_hidden;

mod memory;

impl ProcessController for WindowsProcessController {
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
        let process = ProcessHandle::open(pid)?;
        // SAFETY: The handle is live and was opened with suspend/resume access.
        let status = unsafe { NtSuspendProcess(process.0) };
        ensure!(
            status >= 0,
            "NtSuspendProcess failed for PID {pid} with NTSTATUS 0x{:08X}",
            status as u32
        );
        Ok(())
    }

    fn resume_process(&self, pid: u32) -> Result<()> {
        let process = ProcessHandle::open(pid)?;
        // SAFETY: The handle is live and was opened with suspend/resume access.
        let status = unsafe { NtResumeProcess(process.0) };
        ensure!(
            status >= 0,
            "NtResumeProcess failed for PID {pid} with NTSTATUS 0x{:08X}",
            status as u32
        );
        Ok(())
    }

    fn kill_process(&self, pid: u32) -> Result<()> {
        let process = ProcessHandle::open(pid)?;
        // SAFETY: The handle is live and was opened with terminate access.
        if unsafe { TerminateProcess(process.0, 1) } == 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("TerminateProcess failed for PID {pid}"));
        }
        Ok(())
    }
}

struct ProcessHandle(HANDLE);

impl ProcessHandle {
    fn open(pid: u32) -> Result<Self> {
        Self::open_with_access(pid, PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE)
    }

    fn open_with_access(pid: u32, access: u32) -> Result<Self> {
        // SAFETY: OpenProcess accepts a PID and returns an owned handle or null.
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("OpenProcess failed for PID {pid}"));
        }
        Ok(Self(handle))
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns the handle and closes it exactly once.
        unsafe { CloseHandle(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};

    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    use super::*;

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn suspends_resumes_and_terminates_child() -> Result<()> {
        let mut child = ChildGuard(
            Command::new("ping.exe")
                .args(["-n", "10", "127.0.0.1"])
                .creation_flags(CREATE_NO_WINDOW)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .context("failed to start ping.exe")?,
        );
        let controller = WindowsProcessController;
        let pid = child.0.id();

        controller.suspend_process(pid)?;
        let identity = controller.memory_process_identity(pid)?;
        let scan = controller.scan_suspended_memory(pid, identity)?;
        assert_eq!(scan.pid, pid);
        assert!(scan.scanned_regions > 0);
        controller.resume_process(pid)?;
        controller.kill_process(pid)?;

        let status = child.0.wait()?;
        assert_eq!(status.code(), Some(1));
        Ok(())
    }
}

#[cfg(target_os = "windows")]
pub mod service;

mod startup;
pub use startup::{startup_registry_commands, startup_shortcut_command};

mod firewall;
pub use firewall::WindowsNetworkController;

mod posture;
pub use posture::posture_os_checks;

pub mod etw;

pub fn local_machine_id() -> Option<String> {
    use winreg::{
        enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY},
        RegKey,
    };
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Cryptography",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()?;
    let identifier: String = key.get_value("MachineGuid").ok()?;
    sentinel_core::license::machine_fingerprint(&identifier)
}
