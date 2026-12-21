use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{LazyLock, RwLock};

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use url::Host;

pub const INTEL_FINDING: &str = "Matched local threat intelligence indicator";
const MAX_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Default)]
pub struct ThreatIntelMatcher {
    hashes: HashSet<String>,
    ips: HashSet<IpAddr>,
    domains: HashSet<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Indicators {
    sha256: Vec<String>,
    ips: Vec<String>,
    domains: Vec<String>,
}

impl ThreatIntelMatcher {
    pub fn baseline() -> Self {
        let mut matcher = Self::default();
        if let Err(error) =
            matcher.load_json(include_str!("threat_intel_seed.json").trim_start_matches('\u{feff}'))
        {
            eprintln!("warning: invalid embedded threat intelligence: {error:#}");
        }
        matcher
    }

    pub fn from_directory(directory: &Path) -> Result<Self> {
        let mut matcher = Self::baseline();
        let files = match fs::read_dir(directory) {
            Ok(files) => files,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(matcher),
            Err(error) => return Err(error.into()),
        };
        for entry in files {
            let entry = entry?;
            let path = entry.path();
            let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
                continue;
            };
            if !matches!(extension.to_ascii_lowercase().as_str(), "json" | "csv")
                || !entry.file_type()?.is_file()
            {
                continue;
            }
            let mut content = String::new();
            File::open(&path)?
                .take(MAX_FILE_BYTES + 1)
                .read_to_string(&mut content)?;
            if content.len() as u64 > MAX_FILE_BYTES {
                bail!("indicator file exceeds 1 MiB: {}", path.display());
            }
            let content = content.trim_start_matches('\u{feff}');
            let result = if extension.eq_ignore_ascii_case("json") {
                matcher.load_json(content)
            } else {
                matcher.load_csv(content)
            };
            result.with_context(|| format!("invalid indicator file {}", path.display()))?;
        }
        Ok(matcher)
    }

    fn load_json(&mut self, text: &str) -> Result<()> {
        let data: Indicators = serde_json::from_str(text)?;
        for (kind, entries) in [
            ("sha256", data.sha256),
            ("ip", data.ips),
            ("domain", data.domains),
        ] {
            for entry in entries {
                self.insert(kind, &entry)?;
            }
        }
        Ok(())
    }

    fn load_csv(&mut self, text: &str) -> Result<()> {
        for (line, entry) in text.lines().enumerate() {
            let entry = entry.trim();
            if entry.is_empty() || entry.starts_with('#') {
                continue;
            }
            let (kind, value) = entry
                .split_once(',')
                .with_context(|| format!("expected type,value on line {}", line + 1))?;
            let kind = kind.trim().trim_matches('"');
            let value = value.trim().trim_matches('"');
            if kind.eq_ignore_ascii_case("type") && value.eq_ignore_ascii_case("value") {
                continue;
            }
            self.insert(kind, value)
                .with_context(|| format!("line {}", line + 1))?;
        }
        Ok(())
    }

    fn insert(&mut self, kind: &str, value: &str) -> Result<()> {
        let value = value.trim();
        match kind.to_ascii_lowercase().as_str() {
            "sha256" if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
                self.hashes.insert(value.to_ascii_lowercase());
            }
            "ip" => {
                self.ips.insert(
                    value
                        .parse::<IpAddr>()
                        .context("invalid IP indicator")?
                        .to_canonical(),
                );
            }
            "domain" => {
                let domain = match Host::parse(value.trim_end_matches('.'))? {
                    Host::Domain(domain)
                        if domain.contains('.')
                            && !domain.contains(['*', ':', '/', '@', '%', ' ']) =>
                    {
                        domain
                    }
                    _ => bail!("invalid domain indicator"),
                };
                self.domains.insert(domain.to_ascii_lowercase());
            }
            _ => bail!("invalid indicator type or SHA-256 value"),
        }
        Ok(())
    }

    pub fn matches_hash(&self, hash: &str) -> bool {
        self.hashes.contains(&hash.to_ascii_lowercase())
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.ips.contains(&ip.to_canonical())
    }

    pub fn matches_domain(&self, domain: &str) -> bool {
        let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut suffix = normalized.as_str();
        loop {
            if self.domains.contains(suffix) {
                return true;
            }
            match suffix.split_once('.') {
                Some((_, rest)) => suffix = rest,
                None => return false,
            }
        }
    }
}

static LOCAL_INTEL: LazyLock<RwLock<ThreatIntelMatcher>> =
    LazyLock::new(|| RwLock::new(ThreatIntelMatcher::baseline()));

pub fn install_local_threat_intel(matcher: ThreatIntelMatcher) {
    *LOCAL_INTEL
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = matcher;
}

pub fn local_threat_intel_loaded() -> bool {
    local_intel(|matcher| {
        !(matcher.hashes.is_empty() && matcher.ips.is_empty() && matcher.domains.is_empty())
    })
}

pub(crate) fn local_intel<T>(query: impl FnOnce(&ThreatIntelMatcher) -> T) -> T {
    query(
        &LOCAL_INTEL
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_indicators_match_on_domain_boundaries() {
        let matcher = ThreatIntelMatcher::baseline();
        assert!(matcher
            .matches_hash("17A27B1759F10D1F6F1F51A11C0EFEA550E2075C2C394259AF4D3F855BBCC994"));
        assert!(matcher.matches_ip("::ffff:192.0.2.250".parse().unwrap()));
        assert!(matcher.matches_domain("accounts.phishing.sentinel-test.invalid."));
        assert!(!matcher.matches_domain("fakephishing.sentinel-test.invalid"));
    }

    #[test]
    fn merges_custom_json_and_csv_with_baseline() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let intel = directory.path().join(".sentinel/intel");
        fs::create_dir_all(&intel)?;
        fs::write(
            intel.join("custom.json"),
            r#"{"domains":["custom.example"],"ips":["198.51.100.228"]}"#,
        )?;
        let file = directory.path().join("fixture.bin");
        let contents = b"Harmless Sentinel threat intelligence fixture";
        fs::write(&file, contents)?;
        let hash = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(contents));
        fs::write(
            intel.join("custom.csv"),
            format!("type,value\nsha256,{hash}\n"),
        )?;
        let matcher = ThreatIntelMatcher::from_directory(&intel)?;
        assert!(matcher.matches_domain("custom.example"));
        assert!(matcher.matches_ip("198.51.100.228".parse()?));
        assert!(matcher.matches_hash(&hash.to_ascii_uppercase()));
        assert!(matcher.matches_domain("phishing.sentinel-test.invalid"));

        install_local_threat_intel(matcher);
        let file = crate::inspect_file(&file)?;
        let link = crate::inspect_url("https://custom.example/login");
        for report in [file, link] {
            assert_eq!(report.verdict, crate::InspectionVerdict::Dangerous);
            assert!(report
                .findings
                .iter()
                .any(|finding| finding == INTEL_FINDING));
        }
        assert!(matches!(
            crate::evaluate_egress(42, "browser", "198.51.100.228", 443),
            Some((crate::ThreatSeverity::Critical, reason)) if reason == INTEL_FINDING
        ));
        install_local_threat_intel(ThreatIntelMatcher::baseline());
        Ok(())
    }
}
