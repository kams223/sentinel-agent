use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use async_trait::async_trait;
use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sentinel_core::{
    inspect_file, ArtifactReport, InspectionVerdict, SecurityEvent, TelemetryProvider,
};
use tokio::sync::mpsc;
use tokio::task;
use tokio::time::{self, Instant, MissedTickBehavior};

const QUIET_TIME: Duration = Duration::from_millis(500);
const MAX_PENDING: usize = 1024;

#[derive(Default)]
pub struct DownloadsGuardMonitor {
    pub directory: Option<PathBuf>,
}

#[async_trait]
impl TelemetryProvider for DownloadsGuardMonitor {
    async fn start_stream(&self, tx: mpsc::Sender<SecurityEvent>) -> Result<()> {
        self.start_with_health(tx, &AtomicBool::new(false)).await
    }
}

impl DownloadsGuardMonitor {
    pub async fn start_with_health(
        &self,
        tx: mpsc::Sender<SecurityEvent>,
        active: &AtomicBool,
    ) -> Result<()> {
        let Some(directory) = self.directory.clone().or_else(dirs::download_dir) else {
            tx.closed().await;
            return Ok(());
        };
        let directory = match tokio::fs::canonicalize(&directory).await {
            Ok(directory) => directory,
            Err(error)
                if self.directory.is_none() && error.kind() == std::io::ErrorKind::NotFound =>
            {
                tx.closed().await;
                return Ok(());
            }
            Err(error) => return Err(error).context("could not open Downloads directory"),
        };
        let (incoming, events) = mpsc::channel(1024);
        let _watcher = start_watch(&directory, incoming)?;
        active.store(true, Ordering::Relaxed);
        let result = run(directory, events, tx).await;
        active.store(false, Ordering::Relaxed);
        result
    }
}

fn start_watch(directory: &Path, incoming: mpsc::Sender<Event>) -> Result<RecommendedWatcher> {
    let mut watcher = notify::recommended_watcher(move |result| {
        if let Ok(event) = result {
            let _ = incoming.try_send(event);
        }
    })?;
    watcher.watch(directory, RecursiveMode::NonRecursive)?;
    Ok(watcher)
}

fn partial(path: &Path) -> bool {
    path.extension()
        .and_then(|value| value.to_str())
        .is_some_and(|extension| {
            ["crdownload", "part", "tmp", "download"]
                .iter()
                .any(|suffix| extension.eq_ignore_ascii_case(suffix))
        })
}

async fn run(
    directory: PathBuf,
    mut events: mpsc::Receiver<Event>,
    tx: mpsc::Sender<SecurityEvent>,
) -> Result<()> {
    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
    let mut tick = time::interval(Duration::from_millis(50));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = tx.closed() => return Ok(()),
            event = events.recv() => {
                let Some(event) = event else { return Ok(()); };
                let new_paths = match event.kind {
                    EventKind::Create(_) => event.paths.as_slice(),
                    EventKind::Modify(ModifyKind::Name(RenameMode::From)) => &[],
                    EventKind::Modify(ModifyKind::Name(_)) => event.paths.last().map_or(&[][..], std::slice::from_ref),
                    _ => &[],
                };
                for path in new_paths {
                    if path.parent() == Some(directory.as_path()) && !partial(path)
                        && (pending.len() < MAX_PENDING || pending.contains_key(path))
                    {
                        pending.insert(path.clone(), Instant::now() + QUIET_TIME);
                    }
                }
                if matches!(event.kind, EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Any)) {
                    for path in &event.paths {
                        if let Some(deadline) = pending.get_mut(path) {
                            *deadline = Instant::now() + QUIET_TIME;
                        }
                    }
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                let ready = pending.iter()
                    .filter(|(_, deadline)| **deadline <= now)
                    .min_by_key(|(_, deadline)| **deadline)
                    .map(|(path, _)| path.clone());
                if let Some(path) = ready {
                    pending.remove(&path);
                    let scanned_path = path.clone();
                    match task::spawn_blocking(move || inspect_stable(&scanned_path)).await? {
                        Scan::Ready(report) => {
                            if report.verdict != InspectionVerdict::Safe
                                && tx.send(SecurityEvent::MaliciousDownloadDetected { report: *report }).await.is_err()
                            {
                                return Ok(());
                            }
                        }
                        Scan::Changed => { pending.insert(path, Instant::now() + QUIET_TIME); }
                        Scan::Unavailable => {}
                    }
                }
            }
        }
    }
}

enum Scan {
    Ready(Box<ArtifactReport>),
    Changed,
    Unavailable,
}

fn file_stamp(path: &Path) -> Option<(u64, SystemTime)> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    Some((metadata.len(), metadata.modified().ok()?))
}

fn inspect_stable(path: &Path) -> Scan {
    let Some(before) = file_stamp(path) else {
        return Scan::Unavailable;
    };
    let report = inspect_file(path);
    match file_stamp(path) {
        Some(after) if before != after => Scan::Changed,
        Some(_) => report.map_or(Scan::Unavailable, |report| Scan::Ready(Box::new(report))),
        None => Scan::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ignores_browser_partial_and_inspects_completed_disguised_executable() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().canonicalize()?;
        let (tx, mut rx) = mpsc::channel(8);
        let (incoming, events) = mpsc::channel(32);
        let _watcher = start_watch(&root, incoming)?;
        let runner = tokio::spawn(run(root.clone(), events, tx));
        let partial_path = root.join("invoice.pdf.exe.CRDOWNLOAD");
        fs::write(&partial_path, b"MZ\x00\x00")?;
        assert!(partial(&partial_path));
        assert!(
            time::timeout(QUIET_TIME + Duration::from_millis(300), rx.recv())
                .await
                .is_err()
        );

        let completed = root.join("invoice.pdf.exe");
        fs::rename(&partial_path, &completed)?;
        let alert = time::timeout(Duration::from_secs(5), rx.recv()).await?;
        assert!(
            matches!(alert, Some(SecurityEvent::MaliciousDownloadDetected { report })
            if report.verdict == InspectionVerdict::Dangerous && Path::new(&report.target) == completed)
        );
        drop(rx);
        runner.await??;
        Ok(())
    }
}
