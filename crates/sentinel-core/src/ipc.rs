use serde::{Deserialize, Serialize};

use crate::{
    Alert, ArtifactReport, EnrichmentReport, IocType, KernelTelemetryStatus, QuarantineState,
    SystemPostureReport, TriageReport,
};

pub const MAX_CHAT_QUESTION_BYTES: usize = 1000;

#[derive(Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetLicenseStatus,
    ActivateLicense { key: String },
    EnrichIoc { ioc: String, ioc_type: IocType },
    SetMode { audit_only: bool },
    GetRecentAlerts { limit: usize },
    AskSentinel { question: String },
    InspectTarget { target: String, is_file: bool },
    ResumePid { pid: u32 },
    KillPid { pid: u32 },
    ScanProcessMemory { pid: u32 },
    GetNetworkStatus,
    GetPostureReport,
    GetCustomRulesStatus,
    ReloadCustomRules,
    GetMitreCoverage,
    ExportForensicBundle,
    BlockIp { ip: String },
    SetQuarantine { enabled: bool },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonMode {
    AuditOnly,
    ActiveDefense,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AlertWithTriage {
    pub alert: Alert,
    pub triage_report: Option<TriageReport>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DaemonStats {
    pub total_alerts: u64,
    pub suspended_pids: Vec<u32>,
    pub resumed_processes: u64,
    pub terminated_processes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkStatus {
    pub audit_only: bool,
    pub quarantine: QuarantineState,
    pub blocked_ips: Vec<String>,
    pub dry_run: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong {
        status: String,
        mode: DaemonMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stats: Option<DaemonStats>,
        #[serde(default)]
        telemetry: KernelTelemetryStatus,
        #[serde(default)]
        license: crate::license::LicenseStatus,
    },
    RecentAlerts {
        alerts: Vec<AlertWithTriage>,
    },
    ProcessResumed {
        pid: u32,
    },
    ProcessKilled {
        pid: u32,
    },
    ChatReply {
        answer: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        executed_sql: Option<String>,
        #[serde(default)]
        matched_rows: usize,
    },
    ArtifactReportResult(ArtifactReport),
    MemoryScanResult(crate::MemoryScanReport),
    EnrichmentResult(EnrichmentReport),
    NetworkStatus(NetworkStatus),
    PostureReport {
        #[serde(flatten)]
        posture: SystemPostureReport,
        #[serde(default)]
        license: crate::license::LicenseStatus,
    },
    LicenseStatus(crate::license::LicenseStatus),
    CustomRulesStatus(crate::CustomRulesStatus),
    MitreCoverage(crate::mitre::MitreCoverageSummary),
    ForensicBundleExported {
        path: String,
    },
    Error {
        message: String,
    },
}
