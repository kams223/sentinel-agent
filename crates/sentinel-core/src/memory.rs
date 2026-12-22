use regex::bytes::RegexSet;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

pub const MAX_MEMORY_READ_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MEMORY_REGIONS: usize = 16_384;
const MAX_FINDINGS: usize = 32;
const MARKERS: [(&str, &str, u8); 3] = [
    ("http(s)://", "URL scheme in private memory", 10),
    ("-enc", "Possible encoded PowerShell argument", 45),
    ("YOUR FILES ARE ENCRYPTED", "Ransom note marker", 75),
];
static MARKER_PATTERNS: LazyLock<Result<RegexSet, regex::Error>> = LazyLock::new(|| {
    RegexSet::new([
        r"(?i-u)https?://",
        r"(?i-u)(?:^|[\x00\s])-(?:enc|encodedcommand)(?:[\x00\s]|$)",
        r"(?i-u)your files are encrypted",
    ])
});

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryFinding {
    pub region_base: String,
    pub region_size: usize,
    pub is_rwx: bool,
    pub indicator: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryScanReport {
    pub pid: u32,
    pub scanned_regions: usize,
    #[serde(default)]
    pub scanned_bytes: usize,
    pub rwx_regions: usize,
    pub findings: Vec<MemoryFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_rules: Vec<crate::RuleMatch>,
    pub risk_score: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

impl MemoryScanReport {
    pub fn empty(pid: u32) -> Self {
        Self {
            pid,
            scanned_regions: 0,
            scanned_bytes: 0,
            rwx_regions: 0,
            findings: Vec::new(),
            custom_rules: Vec::new(),
            risk_score: 0,
            unavailable_reason: None,
        }
    }

    pub fn unavailable(pid: u32, reason: &str) -> Self {
        Self {
            unavailable_reason: Some(reason.into()),
            ..Self::empty(pid)
        }
    }

    pub fn record_region(&mut self, base: u64, size: usize, rwx: bool, bytes: &[u8]) {
        self.scanned_regions += 1;
        self.scanned_bytes += bytes.len();
        if rwx {
            self.rwx_regions += 1;
        }
        let mut score: u8 = if rwx { 45 } else { 0 };
        if rwx {
            self.record_finding(base, size, rwx, "Writable and executable region", "RWX");
        }
        if let Ok(patterns) = &*MARKER_PATTERNS {
            let matches = patterns.matches(bytes);
            for (index, (marker, label, weight)) in MARKERS.iter().enumerate() {
                if matches.matched(index) {
                    score = score.saturating_add(*weight);
                    // A fixed marker is sufficient evidence. Adjacent memory can contain secrets.
                    self.record_finding(base, size, rwx, label, marker);
                }
            }
        }
        if !bytes.is_empty() {
            for rule in crate::custom_rules::active_custom_rules().scan_bytes(bytes) {
                score = score.max(rule.risk_score());
                if self.custom_rules.len() < crate::custom_rules::MAX_CUSTOM_RULES
                    && !self
                        .custom_rules
                        .iter()
                        .any(|previous| previous.name == rule.name)
                {
                    self.record_finding(base, size, rwx, &rule.summary(), "Analyst rule");
                    self.custom_rules.push(rule);
                }
            }
        }
        self.risk_score = self.risk_score.max(score.min(100));
    }

    fn record_finding(
        &mut self,
        base: u64,
        size: usize,
        rwx: bool,
        indicator: &str,
        excerpt: &str,
    ) {
        if self.findings.len() < MAX_FINDINGS {
            self.findings.push(MemoryFinding {
                region_base: format!("0x{base:x}"),
                region_size: size,
                is_rwx: rwx,
                indicator: indicator.into(),
                excerpt: excerpt.into(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_rwx_metadata_without_readable_bytes() {
        let mut report = MemoryScanReport::empty(42);
        report.record_region(0x1000, 4096, true, &[]);
        assert_eq!(report.rwx_regions, 1);
        assert_eq!(report.scanned_regions, 1);
        assert_eq!(report.risk_score, 45);
        assert_eq!(report.findings[0].region_base, "0x1000");
    }

    #[test]
    fn recognizes_markers_without_retaining_raw_memory() {
        let mut report = MemoryScanReport::empty(42);
        report.record_region(
            0x1000,
            4096,
            true,
            b"HTTPS://private-domain/secret -ENC secret-payload Your Files Are Encrypted",
        );
        assert_eq!(report.risk_score, 100);
        let evidence = serde_json::to_string(&report).expect("valid report");
        assert!(evidence.contains("http(s)://"));
        assert!(evidence.contains("-enc"));
        assert!(evidence.contains("YOUR FILES ARE ENCRYPTED"));
        assert!(!evidence.contains("secret"));
        assert!(!evidence.contains("private-domain"));
    }
}
