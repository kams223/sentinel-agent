use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::mpsc::Sender;

use serde::{Deserialize, Serialize};

use crate::events::{ProcessContext, SecurityEvent};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelTelemetryStatus {
    pub backend_name: String,
    pub is_kernel_mode: bool,
    pub fallback_reason: Option<String>,
}

impl Default for KernelTelemetryStatus {
    fn default() -> Self {
        Self {
            backend_name: "Starting telemetry".into(),
            is_kernel_mode: false,
            fallback_reason: None,
        }
    }
}

/// Native adapters publish readiness before delivering observations.
pub enum KernelProcessEvent {
    Ready,
    Spawn {
        process: ProcessContext,
        parent_name: Option<String>,
    },
}

#[async_trait]
pub trait TelemetryProvider: Send + Sync {
    async fn start_stream(&self, tx: Sender<SecurityEvent>) -> Result<()>;
}

pub trait ProcessController: Send + Sync {
    fn suspend_process(&self, pid: u32) -> Result<()>;
    fn resume_process(&self, pid: u32) -> Result<()>;
    /// Returns a unique observable current locker when available.
    /// A locker lookup does not establish who caused a filesystem event.
    fn find_file_locker_pid(&self, _path: &std::path::Path) -> Option<u32> {
        None
    }

    fn kill_process(&self, pid: u32) -> Result<()>;

    /// OS process creation identity, where the platform supports memory reads.
    fn memory_process_identity(&self, _pid: u32) -> Result<Option<u64>> {
        Ok(None)
    }

    fn scan_process_memory(&self, pid: u32) -> Result<crate::MemoryScanReport> {
        Ok(crate::MemoryScanReport::empty(pid))
    }

    /// Platform readers validate identity against the same handle used for inspection.
    fn scan_suspended_memory(
        &self,
        pid: u32,
        _identity: Option<u64>,
    ) -> Result<crate::MemoryScanReport> {
        self.scan_process_memory(pid)
    }
}
