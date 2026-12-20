use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

pub fn find(path: &Path) -> Option<u32> {
    let target = fs::canonicalize(path).ok()?;
    let deadline = Instant::now() + Duration::from_millis(150);
    let mut found = None;
    for process in fs::read_dir("/proc").ok()?.flatten() {
        if Instant::now() >= deadline {
            return None;
        }
        let name = process.file_name();
        let Some(pid) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        if pid == 0 || pid == std::process::id() {
            continue;
        }
        let Ok(descriptors) = fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for descriptor in descriptors.flatten() {
            if Instant::now() >= deadline {
                return None;
            }
            if fs::read_link(descriptor.path()).is_ok_and(|path| path == target) {
                if found.is_some() {
                    return None;
                }
                found = Some(pid);
                break;
            }
        }
    }
    found
}
