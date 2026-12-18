use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context, Result};
use clap::Parser;
use sentinel_canary::CanaryManager;
use sentinel_core::{evaluate_event, Alert, SecurityEvent, ThreatSeverity};
use sentinel_store::{sanitize_alert, AlertStore};
use tokio::{signal, sync::mpsc, task};
use uuid::Uuid;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use sentinel_core::ProcessController;

#[cfg(target_os = "linux")]
pub fn create_process_controller() -> Box<dyn ProcessController> {
    Box::new(sentinel_os_linux::UnixProcessController)
}

#[cfg(target_os = "macos")]
pub fn create_process_controller() -> Box<dyn ProcessController> {
    Box::new(sentinel_os_macos::UnixProcessController)
}

#[cfg(target_os = "windows")]
pub fn create_process_controller() -> Box<dyn ProcessController> {
    Box::new(sentinel_os_windows::WindowsProcessController)
}

#[derive(Parser)]
#[command(about = "Watch Sentinel's local canary files and record security alerts")]
struct Args {
    /// Record alerts without suspending processes (default).
    #[arg(long, conflicts_with = "active_defense")]
    audit_only: bool,

    /// Suspend attributed processes for high or critical alerts.
    #[arg(long)]
    active_defense: bool,

    #[arg(long, default_value = "./canary_sandbox")]
    canary_dir: PathBuf,

    #[arg(long, default_value = "sentinel.db")]
    db_path: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let audit_only = args.audit_only || !args.active_defense;
    let store = Arc::new(task::spawn_blocking(move || AlertStore::open(args.db_path)).await??);
    let controller = create_process_controller();
    let mut canaries = CanaryManager::new(args.canary_dir);
    canaries
        .deploy()
        .await
        .context("could not deploy canaries")?;
    let (tx, mut rx) = mpsc::channel(128);
    let _watcher = canaries
        .watch(tx)
        .context("could not start canary watcher")?;
    let shutdown = signal::ctrl_c();
    tokio::pin!(shutdown);

    loop {
        let event = tokio::select! {
            result = &mut shutdown => {
                result.context("could not listen for Ctrl+C")?;
                break;
            }
            event = rx.recv() => match event {
                Some(event) => event,
                None => break,
            },
        };
        let Some(severity @ (ThreatSeverity::High | ThreatSeverity::Critical)) =
            evaluate_event(&event)
        else {
            continue;
        };

        let (title, pid) = match &event {
            SecurityEvent::CanaryTriggered { process, .. } => (
                "Canary triggered",
                process.as_ref().map(|process| process.pid),
            ),
            SecurityEvent::RapidEnumerationBurst { process, .. } => {
                ("Rapid enumeration burst", Some(process.pid))
            }
            SecurityEvent::ProcessSpawned { .. } | SecurityEvent::SuspiciousEgress { .. } => {
                continue
            }
        };
        let action_taken = match (audit_only, pid) {
            (true, _) => "audit_only".into(),
            (false, None) => "pid_unavailable".into(),
            (false, Some(pid)) => match controller.suspend_process(pid) {
                Ok(()) => "suspended".into(),
                Err(error) => format!("suspend_failed: {error:#}"),
            },
        };
        let alert = Alert {
            id: Uuid::new_v4().to_string(),
            timestamp: SystemTime::now(),
            severity,
            title: title.into(),
            event,
            action_taken: Some(action_taken),
        };
        let store = Arc::clone(&store);
        task::spawn_blocking(move || -> Result<()> {
            store.insert_alert(&alert)?;
            let line = serde_json::to_string(&sanitize_alert(&alert))?;
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{line}")?;
            stdout.flush()?;
            Ok(())
        })
        .await??;
    }
    Ok(())
}
