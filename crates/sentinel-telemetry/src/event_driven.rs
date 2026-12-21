use std::future::Future;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use sentinel_core::{
    BehaviorAnalyzer, KernelProcessEvent, KernelTelemetryStatus, SecurityEvent, TelemetryProvider,
};
use tokio::sync::{mpsc, watch};

use crate::{analyze_process, ProcessTelemetryMonitor};

pub struct EventDrivenProcessMonitor {
    polling: ProcessTelemetryMonitor,
    status: watch::Sender<KernelTelemetryStatus>,
}

impl EventDrivenProcessMonitor {
    pub fn new(
        polling: ProcessTelemetryMonitor,
        status: watch::Sender<KernelTelemetryStatus>,
    ) -> Self {
        Self { polling, status }
    }

    async fn use_backend<F>(
        &self,
        tx: mpsc::Sender<SecurityEvent>,
        backend: &str,
        stream: impl FnOnce(mpsc::Sender<KernelProcessEvent>) -> F,
    ) -> Result<()>
    where
        F: Future<Output = Result<()>> + Send,
    {
        let (sender, receiver) = mpsc::channel(256);
        let result = self
            .analyze_native(&tx, backend, receiver, stream(sender))
            .await;
        if tx.is_closed() {
            return Ok(());
        }
        let reason = match result {
            Ok(()) => format!("{backend} stream ended"),
            Err(error) => format!("{backend}: {error:#}"),
        };
        self.fallback(tx, reason).await
    }

    async fn fallback(&self, tx: mpsc::Sender<SecurityEvent>, reason: String) -> Result<()> {
        eprintln!("info: {reason}; using user-space process polling");
        self.status.send_replace(KernelTelemetryStatus {
            backend_name: "User-Space Poll".into(),
            is_kernel_mode: false,
            fallback_reason: Some(reason),
        });
        self.polling.start_stream(tx).await
    }

    async fn analyze_native(
        &self,
        tx: &mpsc::Sender<SecurityEvent>,
        backend: &str,
        mut events: mpsc::Receiver<KernelProcessEvent>,
        native: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        let mut analyzer = BehaviorAnalyzer::new();
        let mut ready = false;
        let startup = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(native, startup);
        loop {
            tokio::select! {
                _ = tx.closed() => return Ok(()),
                result = &mut native => return result,
                _ = &mut startup, if !ready => bail!("native subscription did not become ready"),
                event = events.recv() => match event {
                    Some(KernelProcessEvent::Ready) => {
                        ready = true;
                        self.status.send_replace(KernelTelemetryStatus {
                            backend_name: backend.into(), is_kernel_mode: true, fallback_reason: None,
                        });
                    }
                    Some(KernelProcessEvent::Spawn { process, parent_name }) if ready => {
                        #[cfg(windows)]
                        let (process, parent_name) = tokio::task::spawn_blocking(move || enrich_windows(process, parent_name))
                            .await.context("could not enrich ETW observation")?;
                        for event in analyze_process(&mut analyzer, process, parent_name.as_deref(), self.polling.verbose_spawns) {
                            if tx.send(event).await.is_err() { return Ok(()); }
                        }
                    }
                    Some(_) => bail!("native adapter published a process before readiness"),
                    None => {
                        // Prefer the native error over a generic channel-closed message.
                        return native.await.context("native observation stream stopped");
                    }
                }
            }
        }
    }
}

#[async_trait]
impl TelemetryProvider for EventDrivenProcessMonitor {
    async fn start_stream(&self, tx: mpsc::Sender<SecurityEvent>) -> Result<()> {
        #[cfg(windows)]
        return self
            .use_backend(tx, "ETW Kernel", sentinel_os_windows::etw::stream)
            .await;
        #[cfg(target_os = "linux")]
        return self
            .use_backend(tx, "Netlink Kernel", sentinel_os_linux::proc_events::stream)
            .await;
        #[cfg(target_os = "macos")]
        return self
            .use_backend(tx, "Endpoint Security", |_| async {
                bail!("{}", sentinel_os_macos::esf::unavailable_reason())
            })
            .await;
    }
}

#[cfg(windows)]
fn enrich_windows(
    mut process: sentinel_core::ProcessContext,
    mut parent_name: Option<String>,
) -> (sentinel_core::ProcessContext, Option<String>) {
    use sysinfo::{Pid, ProcessesToUpdate, System};

    let child = Pid::from_u32(process.pid);
    let parent = process.ppid.map(Pid::from_u32);
    let mut pids = vec![child];
    pids.extend(parent);
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&pids),
        true,
        crate::process_refresh_kind(),
    );
    let live_child = system.process(child).filter(|live| {
        process.name.is_empty()
            || process
                .name
                .eq_ignore_ascii_case(&live.name().to_string_lossy())
    });
    if let Some(live) = live_child {
        let fallback = crate::process_context(live, parent);
        if process.name.is_empty() {
            process.name = fallback.name;
        }
        if process.cmdline.is_empty() {
            process.cmdline = fallback.cmdline;
        }
        process.exe_path = fallback.exe_path.or(process.exe_path);
    }
    if parent_name.is_none() {
        // Only use a live parent when it is consistent with the observed child.
        parent_name = parent
            .and_then(|pid| system.process(pid))
            .filter(|candidate| {
                live_child.is_some_and(|child| {
                    child.parent() == parent && candidate.start_time() <= child.start_time()
                })
            })
            .map(|parent| parent.name().to_string_lossy().into_owned());
    }
    (process, parent_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::ProcessContext;

    #[tokio::test]
    async fn processes_native_events_and_updates_status_on_fallback() -> Result<()> {
        let (status, mut current) = watch::channel(KernelTelemetryStatus::default());
        let (tx, mut events) = mpsc::channel(8);
        let (finish, stop) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            EventDrivenProcessMonitor::new(ProcessTelemetryMonitor::default(), status)
                .use_backend(tx, "Fixture Kernel", |sender| async move {
                    sender.send(KernelProcessEvent::Ready).await?;
                    for pid in 100..104 {
                        sender
                            .send(KernelProcessEvent::Spawn {
                                process: ProcessContext {
                                    pid,
                                    ppid: Some(42),
                                    name: "whoami".into(),
                                    cmdline: vec![],
                                    exe_path: None,
                                    is_signed: None,
                                },
                                parent_name: None,
                            })
                            .await?;
                    }
                    let _ = stop.await;
                    bail!("fixture provider stopped")
                })
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), current.changed()).await??;
        assert!(current.borrow().is_kernel_mode);
        let alert = tokio::time::timeout(Duration::from_secs(5), events.recv()).await?;
        assert!(matches!(
            alert,
            Some(SecurityEvent::RapidEnumerationBurst { .. })
        ));
        finish
            .send(())
            .map_err(|()| anyhow::anyhow!("fixture receiver closed"))?;
        tokio::time::timeout(Duration::from_secs(5), current.changed()).await??;
        assert_eq!(current.borrow().backend_name, "User-Space Poll");
        assert!(current
            .borrow()
            .fallback_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("fixture provider stopped")));
        drop(events);
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn failed_subscription_falls_back_without_claiming_kernel_readiness() -> Result<()> {
        let (status, mut current) = watch::channel(KernelTelemetryStatus::default());
        let (tx, events) = mpsc::channel(8);
        let task = tokio::spawn(async move {
            EventDrivenProcessMonitor::new(ProcessTelemetryMonitor::default(), status)
                .use_backend(tx, "Fixture Kernel", |_| async { bail!("access denied") })
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), current.changed()).await??;
        assert!(!current.borrow().is_kernel_mode);
        assert_eq!(current.borrow().backend_name, "User-Space Poll");
        drop(events);
        task.await??;
        Ok(())
    }
}
