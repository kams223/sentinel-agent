use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use anyhow::{ensure, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::{Host, Url};

pub(crate) const DISGUISED_PE_FINDING: &str =
    "Windows executable header conflicts with the apparent file type.";

use crate::{
    reverse_engineer_bytes, scan_text_for_prompt_injection, BinaryCapability,
    ReverseEngineeringReport,
};

const FILE_LIMIT: u64 = 10 * 1024 * 1024;
pub const MAX_INSPECTION_TARGET_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectionVerdict {
    Safe,
    Suspicious,
    Dangerous,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactType {
    Url,
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactReport {
    pub target: String,
    pub artifact_type: ArtifactType,
    pub sha256: Option<String>,
    pub risk_score: u8,
    pub verdict: InspectionVerdict,
    pub findings: Vec<String>,
    pub ai_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_rules: Vec<crate::RuleMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_engineering: Option<ReverseEngineeringReport>,
}

impl ArtifactReport {
    fn new(target: &str, artifact_type: ArtifactType) -> Self {
        Self {
            target: target.into(),
            artifact_type,
            sha256: None,
            risk_score: 0,
            verdict: InspectionVerdict::Safe,
            findings: Vec::new(),
            ai_summary: None,
            custom_rules: Vec::new(),
            reverse_engineering: None,
        }
    }

    fn flag(&mut self, points: u8, finding: impl Into<String>) {
        self.findings.push(finding.into());
        self.risk_score = self.risk_score.saturating_add(points).min(100);
        self.verdict = match self.risk_score {
            70..=100 => InspectionVerdict::Dangerous,
            1..=69 => InspectionVerdict::Suspicious,
            _ => InspectionVerdict::Safe,
        };
    }
}

/// Classifies URL syntax locally. This function performs no resolution or network I/O.
pub fn inspect_url(url: &str) -> ArtifactReport {
    let input = url.trim();
    let mut report = ArtifactReport::new(input, ArtifactType::Url);
    if input.len() > MAX_INSPECTION_TARGET_BYTES || input.chars().any(char::is_control) {
        report.flag(
            45,
            "The URL exceeds inspection limits or contains control characters.",
        );
        return report;
    }
    let Some(parsed) = Url::parse(input)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some())
    else {
        report.flag(45, "The target is not a valid HTTP or HTTPS URL.");
        return report;
    };
    if crate::threat_intel::local_intel(|intel| match parsed.host() {
        Some(Host::Ipv4(ip)) => intel.matches_ip(ip.into()),
        Some(Host::Ipv6(ip)) => intel.matches_ip(ip.into()),
        Some(Host::Domain(domain)) => intel.matches_domain(domain),
        None => false,
    }) {
        report.flag(100, crate::INTEL_FINDING);
    }
    let authority = input.split_once("://").map_or("", |(_, rest)| {
        rest.split(['/', '\\', '?', '#']).next().unwrap_or_default()
    });
    if authority.contains('@') || !parsed.username().is_empty() || parsed.password().is_some() {
        report.flag(
            55,
            "User information can disguise the actual destination host.",
        );
    }
    match parsed.host() {
        Some(Host::Ipv4(_) | Host::Ipv6(_)) => {
            report.flag(30, "The destination is a numeric IP address.")
        }
        Some(Host::Domain(domain)) => {
            let labels: Vec<_> = domain.trim_end_matches('.').split('.').collect();
            if labels.iter().any(|label| label.starts_with("xn--")) {
                report.flag(
                    30,
                    "The hostname contains Punycode and may resemble another domain.",
                );
            }
            if matches!(labels.last(), Some(&("zip" | "mov" | "tk" | "top" | "xyz"))) {
                report.flag(
                    20,
                    "The destination uses a top-level domain associated with deceptive links.",
                );
            }
            let domain_labels = if labels.ends_with(&["co", "uk"])
                || labels.ends_with(&["com", "au"])
                || labels.ends_with(&["co", "jp"])
            {
                3
            } else {
                2
            };
            if labels[..labels.len().saturating_sub(domain_labels)]
                .iter()
                .any(|label| {
                    [
                        "paypal",
                        "microsoft",
                        "apple",
                        "google",
                        "amazon",
                        "github",
                        "netflix",
                        "example",
                    ]
                    .iter()
                    .any(|brand| label.contains(brand))
                })
            {
                report.flag(
                    25,
                    "A brand keyword appears in a subdomain controlled by another domain.",
                );
            }
        }
        None => {}
    }
    report
}

static URL_TEXT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s<>"'\x00-\x1f]+"#).ok());
static ENCODED_PS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[\x20-\x7e]{0,512}\s-(?:enc|encodedcommand)\b",
    )
    .ok()
});

/// Reads at most 10 MiB from a regular file, without loading or executing it.
pub fn inspect_file(path: &Path) -> Result<ArtifactReport> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file(),
        "Select a regular file. Symbolic links and special files are unsupported."
    );
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    ensure!(opened.is_file(), "Select a regular file.");
    let mut bytes = Vec::new();
    (&mut file).take(FILE_LIMIT).read_to_end(&mut bytes)?;
    let mut report = inspect_bytes(path, &bytes);
    let custom_rules = crate::custom_rules::active_custom_rules().scan_bytes(&bytes);
    for rule in &custom_rules {
        report.findings.push(rule.summary());
        if rule.risk_score() > report.risk_score {
            report.risk_score = rule.risk_score();
            report.verdict = if report.risk_score >= 70 {
                InspectionVerdict::Dangerous
            } else {
                InspectionVerdict::Suspicious
            };
        }
    }
    report.custom_rules = custom_rules;
    if let Some(binary) = reverse_engineer_bytes(&bytes) {
        use BinaryCapability::*;
        for capability in &binary.detected_capabilities {
            let (weight, finding) = match capability {
                ProcessInjection => (24, "Imports include APIs associated with cross-process memory or injection."),
                RansomwareEncryption => (8, "Imports include encryption APIs with legitimate and malicious uses."),
                NetworkC2 => (8, "Imports include networking APIs that could support command-and-control traffic."),
                PersistenceRegistry => (12, "Imports include Windows registry modification APIs."),
                CredentialAccess => (24, "Imports include APIs that could access credentials or memory dumps."),
                AntiAnalysis => (12, "Imports include debugging or debugger-detection APIs."),
                PackedSection => (35, "A section name matches a known packer convention."),
            };
            report.flag(weight, finding);
        }
        report.reverse_engineering = Some(binary);
    }
    if metadata.len() > FILE_LIMIT
        || opened.len() > FILE_LIMIT
        || file.metadata()?.len() > FILE_LIMIT
    {
        report.flag(
            10,
            "Only the first 10 MiB were inspected. The SHA-256 covers that prefix.",
        );
    } else if report
        .sha256
        .as_deref()
        .is_some_and(|hash| crate::threat_intel::local_intel(|intel| intel.matches_hash(hash)))
    {
        report.flag(100, crate::INTEL_FINDING);
    }
    Ok(report)
}

fn inspect_bytes(path: &Path, bytes: &[u8]) -> ArtifactReport {
    let mut report = ArtifactReport::new(&path.to_string_lossy(), ArtifactType::File);
    report.sha256 = Some(format!("{:x}", Sha256::digest(bytes)));
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if bytes.starts_with(b"MZ") {
        let disguised = path
            .file_stem()
            .and_then(|stem| Path::new(stem).extension())
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "pdf" | "doc" | "docx" | "xls" | "xlsx" | "txt" | "png" | "jpg"
                )
            });
        if disguised
            || !matches!(
                extension.as_str(),
                "exe" | "dll" | "sys" | "scr" | "com" | "ocx" | "cpl"
            )
        {
            report.flag(80, DISGUISED_PE_FINDING);
        }
    } else if (extension == "pdf" && !bytes.starts_with(b"%PDF-"))
        || (matches!(extension.as_str(), "docx" | "xlsx" | "pptx")
            && !bytes.starts_with(b"PK\x03\x04"))
    {
        report.flag(35, "The file header does not match its document extension.");
    }
    let mut counts = [0_u32; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    let entropy: f64 = counts
        .into_iter()
        .filter(|&count| count != 0)
        .map(|count| {
            let frequency = f64::from(count) / bytes.len() as f64;
            -frequency * frequency.log2()
        })
        .sum();
    if entropy > 7.2 {
        report.flag(35, format!("High byte entropy ({entropy:.2} bits per byte) can indicate packing, encryption, or compression."));
    }
    let text = String::from_utf8_lossy(bytes);
    if ENCODED_PS
        .as_ref()
        .is_some_and(|pattern| pattern.is_match(&text))
    {
        report.flag(45, "Text contains a PowerShell encoded-command indicator.");
    }
    if URL_TEXT.as_ref().is_some_and(|pattern| {
        pattern.find_iter(&text).take(512).any(|url| {
            let url = url.as_str().trim_end_matches(['.', ',', ';', ')']);
            url.len() <= MAX_INSPECTION_TARGET_BYTES && inspect_url(url).risk_score >= 20
        })
    }) {
        report.flag(
            25,
            "Text contains a URL with suspicious hostname or authority indicators.",
        );
    }
    // Use overlapping windows because the shared clipboard rule caps input at 64 KiB.
    let mut prompt_score = 0;
    for offset in (0..text.len()).step_by(32 * 1024) {
        let mut start = offset;
        while !text.is_char_boundary(start) {
            start -= 1;
        }
        match scan_text_for_prompt_injection(&text[start..]) {
            Some((crate::ThreatSeverity::Critical, _)) => {
                prompt_score = 75;
                break;
            }
            Some(_) => prompt_score = 45,
            None => {}
        }
    }
    if prompt_score != 0 {
        report.flag(prompt_score, "Text contains a prompt-injection indicator.");
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_phishing_indicators_without_connecting() {
        let report = inspect_url("https://example.com@paypal.xn--bcher-kva.zip/login");
        assert_eq!(report.verdict, InspectionVerdict::Dangerous);
        assert_eq!(report.findings.len(), 4);
        assert_eq!(inspect_url("https://127.0.0.1/").risk_score, 30);
        assert_eq!(
            inspect_url("https://example.com/").verdict,
            InspectionVerdict::Safe
        );
    }

    #[test]
    fn flags_pe_disguised_by_document_suffix() {
        for filename in ["invoice.pdf", "invoice.pdf.exe", "invoice.docx"] {
            let report = inspect_bytes(Path::new(filename), b"MZ\0\0");
            assert_eq!(report.verdict, InspectionVerdict::Dangerous);
            assert_eq!(report.sha256.as_deref().map(str::len), Some(64));
        }
    }

    #[test]
    fn flags_high_entropy_payload() {
        let payload: Vec<_> = (0..=255).cycle().take(4096).collect();
        let report = inspect_bytes(Path::new("payload.bin"), &payload);
        assert_eq!(report.verdict, InspectionVerdict::Suspicious);
        assert!(report.findings[0].contains("8.00"));
    }
}
