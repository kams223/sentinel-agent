use std::process::Command;

pub fn posture_os_checks() -> (Option<bool>, Option<bool>) {
    let firewall = read("/sbin/pfctl", &["-si"]).and_then(|text| {
        text.lines().find_map(|line| {
            let state = line.strip_prefix("Status: ")?.split_whitespace().next()?;
            match state {
                "Enabled" => Some(true),
                "Disabled" => Some(false),
                _ => None,
            }
        })
    });
    let disk = read("/usr/bin/fdesetup", &["status"]).and_then(|text| {
        let first = text.lines().next()?;
        if first == "FileVault is Off." {
            Some(false)
        } else if first == "FileVault is On." {
            Some(!text.contains("in progress"))
        } else {
            None
        }
    });
    (firewall, disk)
}

fn read(tool: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(tool)
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}
