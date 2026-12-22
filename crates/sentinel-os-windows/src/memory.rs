use std::{io, mem::size_of};

use anyhow::{ensure, Context, Result};
use sentinel_core::memory::{MAX_MEMORY_READ_BYTES, MAX_MEMORY_REGIONS};
use sentinel_core::MemoryScanReport;
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

use crate::ProcessHandle;

pub(super) fn identity(pid: u32) -> Result<u64> {
    creation_time(&ProcessHandle::open_with_access(
        pid,
        PROCESS_QUERY_INFORMATION,
    )?)
}

fn creation_time(handle: &ProcessHandle) -> Result<u64> {
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: The handle is live and all four outputs point to writable FILETIME values.
    let success =
        unsafe { GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user) };
    if success == 0 {
        return Err(io::Error::last_os_error()).context("could not identify memory scan target");
    }
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

pub(super) fn scan(pid: u32, expected: u64) -> Result<MemoryScanReport> {
    let process =
        ProcessHandle::open_with_access(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
    ensure!(
        creation_time(&process)? == expected,
        "memory scan target changed"
    );
    let mut report = MemoryScanReport::empty(pid);
    let mut address = 0_usize;
    let mut budget = MAX_MEMORY_READ_BYTES;
    let mut buffer = vec![0; 256 * 1024];
    for _ in 0..MAX_MEMORY_REGIONS {
        let mut region = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: The address is interpreted in the target process and the output is writable.
        let size = unsafe {
            VirtualQueryEx(
                process.0,
                address as *const _,
                &mut region,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if size != size_of::<MEMORY_BASIC_INFORMATION>() {
            break;
        }
        let base = region.BaseAddress as usize;
        let Some(next) = base
            .checked_add(region.RegionSize)
            .filter(|&next| next > address)
        else {
            break;
        };
        address = next;
        if region.State != MEM_COMMIT || region.Type != MEM_PRIVATE {
            continue;
        }
        let protection = region.Protect & 0xff;
        let rwx = protection == PAGE_EXECUTE_READWRITE;
        let readable = region.Protect & PAGE_GUARD == 0
            && matches!(
                protection,
                PAGE_READONLY
                    | PAGE_READWRITE
                    | PAGE_WRITECOPY
                    | PAGE_EXECUTE_READ
                    | PAGE_EXECUTE_READWRITE
                    | PAGE_EXECUTE_WRITECOPY
            );
        let requested = if readable {
            region.RegionSize.min(buffer.len()).min(budget)
        } else {
            0
        };
        let mut read = 0;
        if requested > 0 {
            budget -= requested;
            // SAFETY: The handle has read access, and the destination has at least requested bytes.
            unsafe {
                ReadProcessMemory(
                    process.0,
                    region.BaseAddress,
                    buffer.as_mut_ptr().cast(),
                    requested,
                    &mut read,
                )
            };
        }
        report.record_region(
            base as u64,
            region.RegionSize,
            rwx,
            &buffer[..read.min(requested)],
        );
    }
    if report.scanned_bytes == 0 {
        report.unavailable_reason =
            Some("No bytes could be read from committed private memory".into());
    }
    Ok(report)
}
