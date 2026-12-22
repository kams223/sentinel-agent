use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use sentinel_core::memory::{MAX_MEMORY_READ_BYTES, MAX_MEMORY_REGIONS};
use sentinel_core::MemoryScanReport;

pub(super) fn identity(pid: u32) -> Result<u64> {
    start_time(&PathBuf::from(format!("/proc/{pid}")))
}

fn start_time(directory: &Path) -> Result<u64> {
    let stat = fs::read_to_string(directory.join("stat"))?;
    // The command name can contain spaces and parentheses.
    let (_, fields) = stat.rsplit_once(')').context("invalid process stat")?;
    let mut fields = fields.split_whitespace();
    let state = fields.next().context("missing process state")?;
    ensure!(!matches!(state, "X" | "Z"), "memory scan target exited");
    Ok(fields
        .nth(18)
        .context("missing process start time")?
        .parse()?)
}

pub(super) fn scan(pid: u32, expected: u64) -> Result<MemoryScanReport> {
    // Anchor lookups to this proc directory so a reused PID cannot retarget them.
    let proc = File::open(format!("/proc/{pid}"))?;
    let directory = PathBuf::from(format!("/proc/self/fd/{}", proc.as_raw_fd()));
    ensure!(
        start_time(&directory)? == expected,
        "memory scan target changed"
    );
    let maps = BufReader::new(File::open(directory.join("maps"))?);
    let mem = File::open(directory.join("mem")).context("OS denied access to process memory")?;
    let mut report = MemoryScanReport::empty(pid);
    let mut budget = MAX_MEMORY_READ_BYTES;
    let mut buffer = vec![0; 256 * 1024];
    for line in maps.lines().take(MAX_MEMORY_REGIONS) {
        let line = line?;
        let mut fields = line.split_whitespace();
        let (Some(range), Some(perms)) = (fields.next(), fields.next()) else {
            continue;
        };
        let rwx = perms == "rwxp";
        let name = fields.nth(3).unwrap_or_default();
        if !rwx
            && !(perms.ends_with('p')
                && (name.is_empty() || name.starts_with("[anon:") || name == "[anon]"))
        {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(base), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        else {
            continue;
        };
        let Some(size) = end
            .checked_sub(base)
            .and_then(|size| usize::try_from(size).ok())
            .filter(|&size| size != 0)
        else {
            continue;
        };
        let requested = if perms.starts_with('r') {
            size.min(buffer.len()).min(budget)
        } else {
            0
        };
        let read = if requested == 0 {
            0
        } else {
            budget -= requested;
            mem.read_at(&mut buffer[..requested], base)
                .unwrap_or_default()
        };
        report.record_region(base, size, rwx, &buffer[..read]);
    }
    if report.scanned_bytes == 0 {
        report.unavailable_reason =
            Some("No bytes could be read from selected private memory".into());
    }
    Ok(report)
}
