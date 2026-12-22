use std::net::Ipv4Addr;
use std::str::FromStr;

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use url::Host;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocType {
    Sha256,
    Ipv4,
    Domain,
}

impl IocType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Ipv4 => "ipv4",
            Self::Domain => "domain",
        }
    }

    pub fn normalize(self, input: &str) -> Result<String> {
        let input = input.trim();
        ensure!(
            !input.is_empty() && input.len() <= 1024,
            "Invalid indicator length"
        );
        match self {
            Self::Sha256 => {
                ensure!(
                    input.len() == 64 && input.bytes().all(|byte| byte.is_ascii_hexdigit()),
                    "Expected a 64-character SHA-256 hash"
                );
                Ok(input.to_ascii_lowercase())
            }
            Self::Ipv4 => Ok(input
                .parse::<Ipv4Addr>()
                .context("Expected an IPv4 address")?
                .to_string()),
            Self::Domain => {
                ensure!(
                    !input
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control() || "/\\:@%?#".contains(ch)),
                    "Expected a domain name without a URL or credentials"
                );
                let Host::Domain(domain) =
                    Host::parse(input.trim_end_matches('.')).context("Invalid domain")?
                else {
                    bail!("Expected a domain name");
                };
                ensure!(
                    domain.len() <= 253
                        && domain.contains('.')
                        && domain.split('.').all(|label| {
                            !label.is_empty()
                                && label.len() <= 63
                                && !label.starts_with('-')
                                && !label.ends_with('-')
                                && label
                                    .bytes()
                                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                        }),
                    "Expected a valid fully qualified domain"
                );
                Ok(domain)
            }
        }
    }
}

impl FromStr for IocType {
    type Err = anyhow::Error;

    fn from_str(kind: &str) -> Result<Self> {
        match kind {
            "sha256" => Ok(Self::Sha256),
            "ipv4" => Ok(Self::Ipv4),
            "domain" => Ok(Self::Domain),
            _ => bail!("Unsupported indicator type"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnrichmentReport {
    pub ioc: String,
    pub ioc_type: IocType,
    pub malicious_votes: u32,
    pub total_engines: u32,
    pub reputation_label: String,
    pub sources_queried: Vec<String>,
    pub tags: Vec<String>,
    pub ai_assessment: Option<String>,
}
