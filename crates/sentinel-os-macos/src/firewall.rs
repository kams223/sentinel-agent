use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Output, Stdio};

use anyhow::{ensure, Context, Result};
use sentinel_core::network_control::{
    quarantine_exceptions, quarantine_remote_ranges, remote_block_address,
};
use sentinel_core::{NetworkController, QuarantineState};

pub struct MacosNetworkController;

const ANCHOR: &str = "com.sentinel";
const BLOCK: &str = "SentinelBlock";
const QUARANTINE: &str = "SentinelQuarantine";

fn read(args: &[&str]) -> Result<String> {
    let output = Command::new("/sbin/pfctl")
        .env("LC_ALL", "C")
        .args(args)
        .output()?;
    checked(output)
}

fn checked(output: Output) -> Result<String> {
    ensure!(
        output.status.success(),
        "PF rejected the request: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn ready() -> Result<()> {
    let main = read(&["-sr"])?;
    ensure!(
        main.lines().any(|line| matches!(
            line.trim(),
            "anchor \"com.sentinel\" all" | "anchor \"com.sentinel\""
        )),
        "PF must have an active com.sentinel filter anchor before Sentinel can contain traffic"
    );
    ensure!(
        read(&["-si"])?
            .lines()
            .any(|line| line.starts_with("Status: Enabled")),
        "PF must already be enabled before Sentinel can contain traffic"
    );
    Ok(())
}

fn rules() -> Result<String> {
    read(&["-a", ANCHOR, "-sr"])
}

fn load(rules: &str) -> Result<()> {
    let mut child = Command::new("/sbin/pfctl")
        .args(["-a", ANCHOR, "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().context("PF rule input unavailable")?;
    let result = input.write_all(rules.as_bytes());
    drop(input);
    checked(child.wait_with_output()?)?;
    result?;
    Ok(())
}

fn update(current: &str, additional: &[String], quarantine: bool) -> Result<()> {
    let mut rules = String::new();
    if quarantine {
        let lan = [false, true]
            .into_iter()
            .flat_map(quarantine_exceptions)
            .collect::<Vec<_>>()
            .join(", ");
        rules.push_str(&format!("table <sentinel_lan> const {{ {lan} }}\n"));
    }
    for line in current.lines() {
        let line = line.trim();
        if line.starts_with("block ") && line.ends_with(&format!("label \"{BLOCK}\"")) {
            rules.push_str(line);
            rules.push('\n');
        } else {
            ensure!(
                line.is_empty() || line.ends_with(&format!("label \"{QUARANTINE}\"")),
                "com.sentinel contains rules outside Sentinel management"
            );
        }
    }
    for line in additional {
        rules.push_str(line);
        rules.push('\n');
    }
    if quarantine {
        rules.push_str(&format!(
            "block drop in quick on ! lo0 from ! <sentinel_lan> to any label \"{QUARANTINE}\"\nblock drop out quick on ! lo0 from any to ! <sentinel_lan> label \"{QUARANTINE}\"\n"
        ));
    }
    load(&rules)
}

fn close_states(remote: &str, ipv6: bool) -> Result<()> {
    let family = if ipv6 { "::/0" } else { "0.0.0.0/0" };
    read(&["-k", remote])?;
    read(&["-k", family, "-k", remote])?;
    Ok(())
}

fn range_prefixes(first: IpAddr, last: IpAddr) -> Vec<String> {
    let ipv6 = first.is_ipv6();
    let numeric = |ip| match ip {
        IpAddr::V4(ip) => u128::from(u32::from(ip)),
        IpAddr::V6(ip) => u128::from(ip),
    };
    let end = numeric(last);
    let mut first = numeric(first);
    let bits = if ipv6 { 128 } else { 32 };
    let mut prefixes = Vec::new();
    while first <= end {
        let mut host_bits = first.trailing_zeros().min(bits - 1);
        while ((1_u128 << host_bits) - 1) > end - first {
            host_bits -= 1;
        }
        let address = if ipv6 {
            IpAddr::from(std::net::Ipv6Addr::from(first))
        } else {
            IpAddr::from(std::net::Ipv4Addr::from(first as u32))
        };
        prefixes.push(format!("{address}/{}", bits - host_bits));
        let Some(next) = first.checked_add(1_u128 << host_bits) else {
            break;
        };
        first = next;
    }
    prefixes
}

impl NetworkController for MacosNetworkController {
    fn block_remote_ip(&self, ip: &str) -> Result<()> {
        let ip = remote_block_address(ip)?;
        ready()?;
        let current = rules()?;
        let inbound = format!("block drop in quick from {ip} to any label \"{BLOCK}\"");
        let outbound = format!("block drop out quick from any to {ip} label \"{BLOCK}\"");
        let additional: Vec<_> = [inbound, outbound]
            .into_iter()
            .filter(|rule| {
                // PF may normalize the rule by inserting inet or inet6.
                !current
                    .lines()
                    .any(|line| line.replace(" inet6 ", " ").replace(" inet ", " ") == *rule)
            })
            .collect();
        update(&current, &additional, current.contains(QUARANTINE))?;
        close_states(&ip.to_string(), ip.is_ipv6())
    }

    fn set_host_quarantine(&self, enabled: bool) -> Result<()> {
        ready()?;
        update(&rules()?, &[], enabled)?;
        if enabled {
            for ipv6 in [false, true] {
                for (first, last) in quarantine_remote_ranges(ipv6) {
                    for scope in range_prefixes(first, last) {
                        close_states(&scope, ipv6)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn host_quarantine_state(&self) -> Result<QuarantineState> {
        ready()?;
        let rules = rules()?;
        let count = rules
            .lines()
            .filter(|line| line.contains(QUARANTINE))
            .count();
        Ok(QuarantineState::from_directions(&[count > 0, count > 1]))
    }
}
