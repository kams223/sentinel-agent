//! Collects native and polling-based behavioral telemetry.

mod clipboard_guard;
mod event_driven;
pub use event_driven::EventDrivenProcessMonitor;
mod downloads_guard;
mod persistence_guard;

pub use downloads_guard::DownloadsGuardMonitor;
pub use persistence_guard::PersistenceGuardMonitor;
mod network;

pub use clipboard_guard::ClipboardGuardMonitor;
pub use network::NetworkTelemetryMonitor;

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use async_trait::async_trait;
use sentinel_core::{BehaviorAnalyzer, ProcessContext, SecurityEvent, TelemetryProvider};
use sysinfo::{Pid, Process, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tokio::sync::mpsc::Sender;
use tokio::task;
use tokio::time::{self, MissedTickBehavior};

pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(150);

pub struct ProcessTelemetryMonitor {
    pub poll_interval: Duration,
    pub verbose_spawns: bool,
}

impl Default for ProcessTelemetryMonitor {
    fn default() -> Self {
        Self {
            poll_interval: DEFAULT_POLL_INTERVAL,
            verbose_spawns: false,
        }
    }
}

#[async_trait]
impl TelemetryProvider for ProcessTelemetryMonitor {
    async fn start_stream(&self, tx: Sender<SecurityEvent>) -> Result<()> {
        ensure!(
            !self.poll_interval.is_zero(),
            "process polling interval must be positive"
        );
        let mut ticks = time::interval(self.poll_interval);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut snapshot = ProcessSnapshot::default();
        let verbose_spawns = self.verbose_spawns;

        loop {
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                _ = ticks.tick() => {}
            }
            let (next, events) = task::spawn_blocking(move || {
                let events = snapshot.refresh(verbose_spawns);
                (snapshot, events)
            })
            .await
            .context("process snapshot task failed")?;
            snapshot = next;

            for event in events {
                if tx.send(event).await.is_err() {
                    return Ok(());
                }
            }
        }
    }
}

#[derive(Default)]
struct ProcessSnapshot {
    system: System,
    previous: Option<HashMap<Pid, u64>>,
    analyzer: BehaviorAnalyzer,
}

impl ProcessSnapshot {
    fn refresh(&mut self, verbose_spawns: bool) -> Vec<SecurityEvent> {
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            process_refresh_kind(),
        );
        let processes = self.system.processes();
        let current = processes
            .iter()
            .map(|(&pid, process)| (pid, process.start_time()))
            .collect();
        // The first snapshot establishes a baseline without replaying existing processes.
        let Some(previous) = self.previous.replace(current) else {
            return Vec::new();
        };

        let mut events = Vec::new();
        for (&pid, process) in processes {
            if pid.as_u32() == 0 || previous.get(&pid) == Some(&process.start_time()) {
                continue;
            }
            let parent = process.parent().filter(|pid| {
                pid.as_u32() != 0
                    && processes
                        .get(pid)
                        .is_none_or(|parent| parent.start_time() <= process.start_time())
            });
            let parent_name = parent
                .and_then(|pid| processes.get(&pid))
                .map(|parent| parent.name().to_string_lossy());
            let context = process_context(process, parent);
            events.extend(analyze_process(
                &mut self.analyzer,
                context,
                parent_name.as_deref(),
                verbose_spawns,
            ));
        }
        events
    }
}

fn analyze_process(
    analyzer: &mut BehaviorAnalyzer,
    process: ProcessContext,
    parent_name: Option<&str>,
    verbose_spawns: bool,
) -> Vec<SecurityEvent> {
    let mut events = analyzer.inspect_process(&process, parent_name);
    events.extend(
        sentinel_core::custom_rules::active_custom_rules()
            .scan_process(&process)
            .into_iter()
            .map(|rule| SecurityEvent::CustomRuleMatched {
                rule,
                pid: process.pid,
                process_name: process.name.clone(),
            }),
    );
    if verbose_spawns {
        events.push(SecurityEvent::ProcessSpawned { process });
    }
    events
}

fn process_refresh_kind() -> ProcessRefreshKind {
    ProcessRefreshKind::nothing()
        .without_tasks()
        .with_cmd(UpdateKind::OnlyIfNotSet)
        .with_exe(UpdateKind::OnlyIfNotSet)
}

fn process_context(process: &Process, parent: Option<Pid>) -> ProcessContext {
    ProcessContext {
        pid: process.pid().as_u32(),
        ppid: parent.map(Pid::as_u32).filter(|&pid| pid != 0),
        name: process.name().to_string_lossy().into_owned(),
        cmdline: process
            .cmd()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect(),
        exe_path: process.exe().map(ToOwned::to_owned),
        is_signed: Some(false),
    }
}
