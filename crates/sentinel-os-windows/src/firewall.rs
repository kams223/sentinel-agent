use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output};

use crate::startup::ComApartment;
use anyhow::{ensure, Context, Result};
use sentinel_core::network_control::{
    quarantine_remote_ranges, remote_block_address, remote_block_rule_name,
};
use sentinel_core::{NetworkController, QuarantineState};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, NetFwPolicy2, NET_FW_MODIFY_STATE_OK, NET_FW_PROFILE2_DOMAIN,
    NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC,
};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

pub struct WindowsNetworkController;

const QUARANTINE_RULES: [(&str, &str); 2] = [
    ("SentinelQuarantine_In", "in"),
    ("SentinelQuarantine_Out", "out"),
];

fn netsh(action: &str, args: &[&str]) -> Result<Output> {
    let root = std::env::var_os("SystemRoot").context("SystemRoot is unavailable")?;
    Command::new(PathBuf::from(root).join(r"System32\netsh.exe"))
        .creation_flags(CREATE_NO_WINDOW)
        .args(["advfirewall", "firewall", action, "rule"])
        .args(args)
        .output()
        .context("could not run Windows Firewall commands")
}

fn present(name: &str) -> Result<bool> {
    let result = netsh("show", &[&format!("name={name}")])?;
    // Match the exact name independently of the localized field label.
    Ok(result.status.success()
        && String::from_utf8_lossy(&result.stdout).lines().any(|line| {
            line.split_once(':')
                .is_some_and(|(_, value)| value.trim() == name)
        }))
}

fn add(name: &str, direction: &str, remote: &str) -> Result<()> {
    let result = netsh(
        "add",
        &[
            &format!("name={name}"),
            &format!("dir={direction}"),
            &format!("remoteip={remote}"),
            "action=block",
            "protocol=any",
            "profile=any",
            "enable=yes",
        ],
    )?;
    ensure!(
        result.status.success(),
        "Windows Firewall rejected {name}: {}",
        String::from_utf8_lossy(&result.stdout).trim()
    );
    Ok(())
}

fn remove(name: &str) -> Result<()> {
    let result = netsh("delete", &[&format!("name={name}")])?;
    ensure!(
        result.status.success(),
        "Windows Firewall could not remove {name}: {}",
        String::from_utf8_lossy(&result.stdout).trim()
    );
    Ok(())
}

fn require_active_firewall() -> Result<()> {
    let _apartment = ComApartment::enter()?;
    // SAFETY: COM is initialized for the lifetime of the local policy interface.
    unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
        let current = policy.CurrentProfileTypes()?;
        ensure!(current != 0, "Windows Firewall reported no active profiles");
        ensure!(
            policy.LocalPolicyModifyState()? == NET_FW_MODIFY_STATE_OK,
            "Windows Firewall policy does not permit Sentinel rules"
        );
        for profile in [
            NET_FW_PROFILE2_DOMAIN,
            NET_FW_PROFILE2_PRIVATE,
            NET_FW_PROFILE2_PUBLIC,
        ] {
            if current & profile.0 != 0 {
                ensure!(
                    policy.get_FirewallEnabled(profile)?.0 != 0,
                    "Windows Firewall is disabled on an active profile"
                );
            }
        }
    }
    Ok(())
}

fn install_pair(rules: [(&str, &str); 2], remote: &str) -> Result<()> {
    require_active_firewall()?;
    let [first, second] = rules;
    let first_present = present(first.0)?;
    let second_present = present(second.0)?;
    if !first_present {
        add(first.0, first.1, remote)?;
    }
    if !second_present {
        if let Err(error) = add(second.0, second.1, remote) {
            if !first_present {
                remove(first.0).context(format!("firewall rollback failed after {error:#}"))?;
            }
            return Err(error);
        }
    }
    Ok(())
}

impl NetworkController for WindowsNetworkController {
    fn block_remote_ip(&self, ip: &str) -> Result<()> {
        let ip = remote_block_address(ip)?;
        let inbound = remote_block_rule_name(ip, true);
        let outbound = remote_block_rule_name(ip, false);
        install_pair([(&inbound, "in"), (&outbound, "out")], &ip.to_string())
    }

    fn set_host_quarantine(&self, enabled: bool) -> Result<()> {
        if enabled {
            let remote = [false, true]
                .into_iter()
                .flat_map(quarantine_remote_ranges)
                .map(|(first, end)| {
                    if first == end {
                        first.to_string()
                    } else {
                        format!("{first}-{end}")
                    }
                })
                .collect::<Vec<_>>()
                .join(",");
            install_pair(QUARANTINE_RULES, &remote)
        } else {
            let mut failed = Vec::new();
            for (name, _) in QUARANTINE_RULES {
                if let Err(error) =
                    present(name).and_then(|active| if active { remove(name) } else { Ok(()) })
                {
                    failed.push(error.to_string());
                }
            }
            ensure!(failed.is_empty(), "{}", failed.join(". "));
            Ok(())
        }
    }

    fn host_quarantine_state(&self) -> Result<QuarantineState> {
        let inbound = present(QUARANTINE_RULES[0].0)?;
        let outbound = present(QUARANTINE_RULES[1].0)?;
        if inbound || outbound {
            require_active_firewall()?;
        }
        Ok(QuarantineState::from_directions(&[inbound, outbound]))
    }
}
