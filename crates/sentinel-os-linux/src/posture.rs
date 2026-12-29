use std::fs;
use std::path::Path;
use std::process::Command;

pub fn posture_os_checks() -> (Option<bool>, Option<bool>) {
    (firewall(), disk_encryption())
}

fn firewall() -> Option<bool> {
    let output = Command::new("/usr/sbin/ufw")
        .env("LC_ALL", "C")
        .arg("status")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    match String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()?
        .trim()
    {
        "Status: active" => Some(true),
        "Status: inactive" => Some(false),
        _ => None,
    }
}

fn disk_encryption() -> Option<bool> {
    let mounts = fs::read_to_string("/proc/self/mountinfo").ok()?;
    // The last root mount describes the visible root when mounts are stacked.
    let device = mounts
        .lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().take(5).collect::<Vec<_>>();
            (fields.len() == 5 && fields[4] == "/").then(|| fields[2])
        })
        .next_back()?;
    let (major, minor) = device.split_once(':')?;
    major.parse::<u32>().ok()?;
    minor.parse::<u32>().ok()?;
    let block = Path::new("/sys/dev/block")
        .join(device)
        .canonicalize()
        .ok()?;
    encrypted_block(&block, 0)
}

fn encrypted_block(device: &Path, depth: u8) -> Option<bool> {
    if depth >= 12 {
        return None;
    }
    if fs::read_to_string(device.join("dm/uuid")).is_ok_and(|uuid| uuid.starts_with("CRYPT-")) {
        return Some(true);
    }
    if device.join("loop").exists() {
        return None;
    }
    let slaves = match fs::read_dir(device.join("slaves")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(false),
        Err(_) => return None,
    };
    let mut fully_encrypted = None;
    for entry in slaves {
        let child = encrypted_block(&entry.ok()?.path().canonicalize().ok()?, depth + 1)?;
        fully_encrypted = Some(fully_encrypted.unwrap_or(true) && child);
    }
    Some(fully_encrypted.unwrap_or(false))
}
