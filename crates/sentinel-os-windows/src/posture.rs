use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, NetFwPolicy2, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
    NET_FW_PROFILE2_PUBLIC,
};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::startup::ComApartment;

pub fn posture_os_checks() -> (Option<bool>, Option<bool>) {
    let firewall = netsh_profiles().or_else(policy_profiles);
    (firewall, disk_encryption())
}

fn system_tool(path: &str) -> Option<String> {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from)?;
    Some(
        root.join("System32")
            .join(path)
            .to_string_lossy()
            .into_owned(),
    )
}

fn netsh_profiles() -> Option<bool> {
    let output = Command::new(system_tool("netsh.exe")?)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["advfirewall", "show", "allprofiles", "state"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let states: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            match (fields.next(), fields.next(), fields.next()) {
                (Some("State"), Some("ON"), None) => Some(true),
                (Some("State"), Some("OFF"), None) => Some(false),
                _ => None,
            }
        })
        .collect();
    (states.len() == 3).then(|| states.into_iter().all(|enabled| enabled))
}

fn policy_profiles() -> Option<bool> {
    let _apartment = ComApartment::enter().ok()?;
    // SAFETY: The local firewall interface is used only while COM is initialized.
    unsafe {
        let policy: INetFwPolicy2 =
            CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER).ok()?;
        for profile in [
            NET_FW_PROFILE2_DOMAIN,
            NET_FW_PROFILE2_PRIVATE,
            NET_FW_PROFILE2_PUBLIC,
        ] {
            if policy.get_FirewallEnabled(profile).ok()?.0 == 0 {
                return Some(false);
            }
        }
        Some(true)
    }
}

fn disk_encryption() -> Option<bool> {
    let output = Command::new(system_tool(r"WindowsPowerShell\v1.0\powershell.exe")?)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
            "$ErrorActionPreference='Stop'; $v=Get-BitLockerVolume -MountPoint $env:SystemDrive; if ($null -eq $v) { exit 2 }; if ($v.ProtectionStatus -eq 'On' -and $v.VolumeStatus -eq 'FullyEncrypted') { 'enabled' } else { 'disabled' }"])
        .output().ok()?;
    if !output.status.success() {
        return None;
    }
    match String::from_utf8_lossy(&output.stdout).trim() {
        "enabled" => Some(true),
        "disabled" => Some(false),
        _ => None,
    }
}
