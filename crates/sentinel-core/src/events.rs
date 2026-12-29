use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::ArtifactReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ThreatSeverity {
    Info,
    Low,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessContext {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub cmdline: Vec<String>,
    pub exe_path: Option<PathBuf>,
    pub is_signed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SecurityEvent {
    CustomRuleMatched {
        rule: crate::RuleMatch,
        pid: u32,
        process_name: String,
    },
    ArtifactInspected {
        report: ArtifactReport,
    },
    ProcessSpawned {
        process: ProcessContext,
    },
    PersistenceModified {
        mechanism: String,
        entry_name: String,
        target_command: String,
        pid: Option<u32>,
    },
    MaliciousDownloadDetected {
        report: ArtifactReport,
    },
    RansomwareBehaviorDetected {
        pid: Option<u32>,
        indicator: String,
        details: String,
    },
    CanaryTriggered {
        /// Filesystem watchers may report a path without identifying its caller.
        process: Option<ProcessContext>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        locker_pid: Option<u32>,
        path: PathBuf,
    },
    SuspiciousEgress {
        process: ProcessContext,
        destination: SocketAddr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    PromptInjectionDetected {
        source: String,
        matched_pattern: String,
        excerpt: String,
        pid: Option<u32>,
    },
    SuspiciousExecutionChain {
        child: ProcessContext,
        parent_name: String,
        reason: String,
    },
    RapidEnumerationBurst {
        process: ProcessContext,
        entry_count: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub timestamp: SystemTime,
    pub severity: ThreatSeverity,
    pub title: String,
    pub event: SecurityEvent,
    pub action_taken: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_scan: Option<crate::MemoryScanReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryManifestEntry {
    pub id: String,
    pub file_path: PathBuf,
    pub lure_category: String,
    pub sha256_baseline: String,
    pub created_at: i64,
}
