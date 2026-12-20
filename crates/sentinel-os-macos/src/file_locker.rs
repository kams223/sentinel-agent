use std::path::Path;
use std::process::Command;

pub fn find(path: &Path) -> Option<u32> {
    let path = path.canonicalize().ok()?;
    let output = Command::new("/usr/sbin/lsof")
        .args(["-t", "-S2", "--"])
        .arg(path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut pids = std::str::from_utf8(&output.stdout)
        .ok()?
        .lines()
        .map(str::parse::<u32>);
    let pid = pids.next()?.ok()?;
    (pid != 0 && pid != std::process::id() && pids.next().is_none()).then_some(pid)
}
