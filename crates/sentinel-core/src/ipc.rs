use serde::{Deserialize, Serialize};

use crate::{Alert, TriageReport};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetRecentAlerts { limit: usize },
    ResumePid { pid: u32 },
    KillPid { pid: u32 },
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
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong { status: String, mode: DaemonMode },
    RecentAlerts { alerts: Vec<AlertWithTriage> },
    ProcessResumed { pid: u32 },
    ProcessKilled { pid: u32 },
    Error { message: String },
}
