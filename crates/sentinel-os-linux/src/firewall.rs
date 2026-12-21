use std::io::Write;
use std::process::{Command, Output, Stdio};

use anyhow::{ensure, Context, Result};
use sentinel_core::network_control::{quarantine_exceptions, remote_block_address};
use sentinel_core::{NetworkController, QuarantineState};

pub struct LinuxNetworkController;

const INBOUND: &str = "SENTINEL_QUARANTINE_IN";
const OUTBOUND: &str = "SENTINEL_QUARANTINE_OUT";

fn tool(ipv6: bool) -> &'static str {
    if ipv6 {
        "/usr/sbin/ip6tables"
    } else {
        "/usr/sbin/iptables"
    }
}

fn query(ipv6: bool, args: &[&str]) -> Result<Output> {
    Command::new(tool(ipv6))
        .env("LC_ALL", "C")
        .args(["-w", "3"])
        .args(args)
        .output()
        .context("could not run iptables")
}

fn exists(ipv6: bool, args: &[&str]) -> Result<bool> {
    let output = query(ipv6, args)?;
    if output.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.code() == Some(1)
        && (stderr.contains("Bad rule")
            || stderr.contains("No chain/target/match")
            || stderr.contains("does not exist"))
    {
        return Ok(false);
    }
    anyhow::bail!("iptables query failed: {}", stderr.trim());
}

// A single restore transaction per IP family avoids half-applied rules within that family.
// --noflush preserves all chains and rules owned by other applications.
fn restore(ipv6: bool, changes: &str) -> Result<()> {
    let tool = if ipv6 {
        "/usr/sbin/ip6tables-restore"
    } else {
        "/usr/sbin/iptables-restore"
    };
    let mut child = Command::new(tool)
        .args(["--wait", "3", "--noflush"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("could not start iptables-restore")?;
    let mut input = child
        .stdin
        .take()
        .context("iptables-restore stdin unavailable")?;
    let written = writeln!(input, "*filter\n{changes}\nCOMMIT");
    drop(input);
    let output = child.wait_with_output()?;
    ensure!(
        output.status.success(),
        "iptables-restore failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    written?;
    Ok(())
}

fn attached(ipv6: bool, hook: &str, chain: &str) -> Result<bool> {
    let output = query(ipv6, &["-S", hook])?;
    ensure!(
        output.status.success(),
        "iptables query failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let expected = format!("-A {hook} -j {chain}");
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line == expected))
}

fn quarantined(ipv6: bool) -> Result<bool> {
    let inbound = attached(ipv6, "INPUT", INBOUND)?;
    let outbound = attached(ipv6, "OUTPUT", OUTBOUND)?;
    Ok(inbound || outbound)
}

fn set_family(ipv6: bool, enabled: bool) -> Result<()> {
    let inbound = attached(ipv6, "INPUT", INBOUND)?;
    let outbound = attached(ipv6, "OUTPUT", OUTBOUND)?;
    if !enabled {
        let mut delete = String::new();
        if inbound {
            delete.push_str(&format!(
                "-D INPUT -j {INBOUND}\n-F {INBOUND}\n-X {INBOUND}\n"
            ));
        }
        if outbound {
            delete.push_str(&format!(
                "-D OUTPUT -j {OUTBOUND}\n-F {OUTBOUND}\n-X {OUTBOUND}\n"
            ));
        }
        if inbound || outbound {
            restore(ipv6, &delete)?;
        }
        return Ok(());
    }

    let mut rules = format!(":{INBOUND} - [0:0]\n:{OUTBOUND} - [0:0]\n");
    for cidr in quarantine_exceptions(ipv6) {
        rules.push_str(&format!(
            "-A {INBOUND} -s {cidr} -j RETURN\n-A {OUTBOUND} -d {cidr} -j RETURN\n"
        ));
    }
    rules.push_str(&format!("-A {INBOUND} -j DROP\n-A {OUTBOUND} -j DROP\n"));
    if !inbound {
        rules.push_str(&format!("-I INPUT 1 -j {INBOUND}\n"));
    }
    if !outbound {
        rules.push_str(&format!("-I OUTPUT 1 -j {OUTBOUND}\n"));
    }
    restore(ipv6, &rules)
}

impl NetworkController for LinuxNetworkController {
    fn block_remote_ip(&self, ip: &str) -> Result<()> {
        let remote = remote_block_address(ip)?;
        let ip = remote.to_string();
        let mut rules = String::new();
        for (chain, endpoint) in [("INPUT", "-s"), ("OUTPUT", "-d")] {
            let args = [
                chain,
                endpoint,
                &ip,
                "-m",
                "comment",
                "--comment",
                "SentinelBlock",
                "-j",
                "DROP",
            ];
            if !exists(remote.is_ipv6(), &[&["-C"], args.as_slice()].concat())? {
                rules.push_str(&format!(
                    "-I {chain} 1 {endpoint} {ip} -m comment --comment SentinelBlock -j DROP\n"
                ));
            }
        }
        if !rules.is_empty() {
            restore(remote.is_ipv6(), &rules)?;
        }
        Ok(())
    }

    fn set_host_quarantine(&self, enabled: bool) -> Result<()> {
        if enabled {
            let already_v4 = quarantined(false)?;
            let _ = quarantined(true)?;
            set_family(false, true)?;
            if let Err(error) = set_family(true, true) {
                if !already_v4 {
                    set_family(false, false)
                        .context(format!("IPv4 rollback failed after {error:#}"))?;
                }
                return Err(error);
            }
        } else {
            let ipv4 = set_family(false, false);
            let ipv6 = set_family(true, false);
            ipv4?;
            ipv6?;
        }
        Ok(())
    }

    fn host_quarantine_state(&self) -> Result<QuarantineState> {
        Ok(QuarantineState::from_directions(&[
            attached(false, "INPUT", INBOUND)?,
            attached(false, "OUTPUT", OUTBOUND)?,
            attached(true, "INPUT", INBOUND)?,
            attached(true, "OUTPUT", OUTBOUND)?,
        ]))
    }
}
