use std::net::IpAddr;

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineState {
    #[default]
    Unknown,
    Off,
    Active,
    Partial,
}

impl QuarantineState {
    pub fn from_directions(directions: &[bool]) -> Self {
        if !directions.is_empty() && directions.iter().all(|&active| active) {
            Self::Active
        } else if directions.iter().any(|&active| active) {
            Self::Partial
        } else {
            Self::Off
        }
    }
}

pub trait NetworkController: Send + Sync {
    fn block_remote_ip(&self, ip: &str) -> Result<()>;
    fn set_host_quarantine(&self, enabled: bool) -> Result<()>;

    /// Detects rules already active when the daemon starts.
    fn host_quarantine_state(&self) -> Result<QuarantineState> {
        Ok(QuarantineState::Off)
    }
}

#[derive(Default)]
pub struct AuditNetworkController;

impl NetworkController for AuditNetworkController {
    fn block_remote_ip(&self, ip: &str) -> Result<()> {
        let ip = remote_block_address(ip)?;
        eprintln!("audit only: would block inbound and outbound traffic for {ip}");
        Ok(())
    }

    fn set_host_quarantine(&self, enabled: bool) -> Result<()> {
        eprintln!("audit only: would set external network quarantine to {enabled}");
        Ok(())
    }
}

// The quarantine address scope preserves loopback, private LAN and local
// control traffic. IPv4-mapped IPv6 packets are covered by the IPv4 rules.
const LAN_V4: &[(u128, u8)] = &[
    (0x0000_0000, 8),
    (0x0a00_0000, 8),
    (0x6440_0000, 10),
    (0x7f00_0000, 8),
    (0xa9fe_0000, 16),
    (0xac10_0000, 12),
    (0xc0a8_0000, 16),
    (0xe000_0000, 4),
    (0xffff_ffff, 32),
];
const LAN_V6: &[(u128, u8)] = &[
    (0, 127),
    (0x0000_0000_0000_0000_0000_ffff_0000_0000, 96),
    (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),
    (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10),
    (0xff00_0000_0000_0000_0000_0000_0000_0000, 8),
];

fn local_ranges(ipv6: bool) -> impl Iterator<Item = (u128, u128, u8)> {
    let (ranges, bits) = if ipv6 { (LAN_V6, 128) } else { (LAN_V4, 32) };
    ranges.iter().map(move |&(start, prefix)| {
        let end = start | ((1_u128 << (bits - prefix)) - 1);
        (start, end, prefix)
    })
}

fn format_address(value: u128, ipv6: bool) -> IpAddr {
    if ipv6 {
        std::net::Ipv6Addr::from(value).into()
    } else {
        std::net::Ipv4Addr::from(value as u32).into()
    }
}

pub fn quarantine_exceptions(ipv6: bool) -> Vec<String> {
    local_ranges(ipv6)
        .map(|(start, _, prefix)| format!("{}/{prefix}", format_address(start, ipv6)))
        .collect()
}

pub fn quarantine_remote_ranges(ipv6: bool) -> Vec<(IpAddr, IpAddr)> {
    let mut ranges = Vec::new();
    let mut next = Some(0);
    for (start, end, _) in local_ranges(ipv6) {
        if let Some(first) = next.filter(|&first| first < start) {
            ranges.push((format_address(first, ipv6), format_address(start - 1, ipv6)));
        }
        next = end.checked_add(1);
    }
    let end = if ipv6 {
        u128::MAX
    } else {
        u128::from(u32::MAX)
    };
    if let Some(first) = next.filter(|&first| first <= end) {
        ranges.push((format_address(first, ipv6), format_address(end, ipv6)));
    }
    ranges
}

/// Validates and canonicalizes a single remote address before firewall formatting.
pub fn remote_block_address(input: &str) -> Result<IpAddr> {
    let ip = input
        .parse::<IpAddr>()
        .context("enter one numeric IP address")?
        .to_canonical();
    let value = match ip {
        IpAddr::V4(address) => u128::from(u32::from(address)),
        IpAddr::V6(address) => u128::from(address),
    };
    ensure!(
        !local_ranges(ip.is_ipv6()).any(|(start, end, _)| (start..=end).contains(&value)),
        "loopback, private LAN and local control addresses cannot be blocked"
    );
    Ok(ip)
}

/// Rule names use only trusted direction strings and a parsed numeric address.
pub fn remote_block_rule_name(ip: IpAddr, inbound: bool) -> String {
    let direction = if inbound { "in" } else { "out" };
    format!(
        "SentinelBlock_{}_{direction}",
        ip.to_string().replace(':', "_")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_normalizes_rule_names_and_refuses_local_addresses_and_shell_text() -> Result<()> {
        let audit = AuditNetworkController;
        let address = "::ffff:198.51.100.12";
        audit.block_remote_ip(address)?;
        audit.set_host_quarantine(true)?;
        assert_eq!(audit.host_quarantine_state()?, QuarantineState::Off);
        assert_eq!(
            remote_block_rule_name(remote_block_address(address)?, false),
            "SentinelBlock_198.51.100.12_out"
        );
        for invalid in [
            "8.8.8.8 & extra",
            "1.2.3.0/24",
            "127.0.0.1",
            "::1",
            "192.168.1.1",
            "ff02::1",
            "255.255.255.255",
        ] {
            assert!(audit.block_remote_ip(invalid).is_err(), "{invalid}");
        }
        Ok(())
    }

    #[test]
    fn quarantine_ranges_preserve_loopback_dhcp_and_private_dns() {
        for (address, blocked) in [
            ("127.0.0.1", false),
            ("::1", false),
            ("0.0.0.0", false),
            ("255.255.255.255", false),
            ("ff02::1:2", false),
            ("10.0.0.53", false),
            ("fd00::53", false),
            ("fe80::53", false),
            ("198.51.100.1", true),
            ("2001:db8::1", true),
        ] {
            let address: IpAddr = address.parse().unwrap();
            assert_eq!(
                quarantine_remote_ranges(address.is_ipv6())
                    .into_iter()
                    .any(|(first, last)| (first..=last).contains(&address)),
                blocked,
                "{address}"
            );
        }
    }
}
