use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::mpsc::Sender;

use crate::events::SecurityEvent;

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
}
