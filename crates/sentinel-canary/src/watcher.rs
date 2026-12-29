use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use notify::event::{ModifyKind, RenameMode};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sentinel_core::{FileVelocityTracker, SecurityEvent};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::CanaryManager;

/// Keep this handle alive to continue monitoring.
pub struct CanaryWatcher {
    _watcher: RecommendedWatcher,
    relay: JoinHandle<()>,
}

impl Drop for CanaryWatcher {
    fn drop(&mut self) {
        self.relay.abort();
    }
}

impl CanaryManager {
    /// Requires a Tokio runtime and a completed deployment. Access events
    /// depend on the native watcher backend's capabilities.
    pub fn watch(&self, tx: mpsc::Sender<SecurityEvent>) -> Result<CanaryWatcher> {
        self.watch_with_velocity(&[], tx)
    }

    pub fn watch_with_velocity(
        &self,
        velocity_roots: &[PathBuf],
        tx: mpsc::Sender<SecurityEvent>,
    ) -> Result<CanaryWatcher> {
        watch_roots(self, velocity_roots, tx)
    }
}

fn watch_roots(
    manager: &CanaryManager,
    velocity_roots: &[PathBuf],
    tx: mpsc::Sender<SecurityEvent>,
) -> Result<CanaryWatcher> {
    ensure!(!manager.hashes().is_empty(), "no decoys in the manifest");
    let runtime = Handle::try_current().context("canary watcher requires a Tokio runtime")?;
    let paths: HashSet<_> = manager.hashes().keys().cloned().collect();
    let directories: HashSet<PathBuf> = paths
        .iter()
        .filter_map(|path| path.parent().map(Path::to_path_buf))
        .collect();
    let velocity_paths = velocity_roots.to_vec();
    let (pending, mut events) = mpsc::unbounded_channel();
    let mut tracker = FileVelocityTracker::default();
    let mut watcher = RecommendedWatcher::new(
        move |result: notify::Result<Event>| {
            let Ok(event) = result else {
                return;
            };
            if matches!(
                event.kind,
                EventKind::Any
                    | EventKind::Access(_)
                    | EventKind::Create(_)
                    | EventKind::Modify(_)
                    | EventKind::Remove(_)
            ) {
                for path in &event.paths {
                    if paths.contains(path) {
                        let _ = pending.send(SecurityEvent::CanaryTriggered {
                            process: None,
                            locker_pid: None,
                            path: path.clone(),
                        });
                    }
                }
            }
            if velocity_paths.is_empty() {
                return;
            }
            let changed: &[PathBuf] = match event.kind {
                // A paired rename includes the source and destination. Count the destination once.
                EventKind::Modify(ModifyKind::Name(RenameMode::From)) => return,
                EventKind::Modify(ModifyKind::Name(_)) => {
                    event.paths.last().map_or(&[], std::slice::from_ref)
                }
                EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Any) => &event.paths,
                _ => return,
            };
            for path in changed {
                if velocity_paths.iter().any(|root| path.starts_with(root)) && path.is_file() {
                    if let Some(alert) = tracker.observe(path) {
                        let _ = pending.send(alert);
                    }
                }
            }
        },
        Config::default(),
    )?;
    for directory in directories
        .iter()
        .chain(velocity_roots)
        .collect::<HashSet<_>>()
    {
        if !directory.is_dir() {
            continue;
        }
        watcher.watch(
            directory,
            if velocity_roots.contains(directory) {
                RecursiveMode::Recursive
            } else {
                RecursiveMode::NonRecursive
            },
        )?;
    }
    let relay = runtime.spawn(async move {
        while let Some(event) = events.recv().await {
            if tx.send(event).await.is_err() {
                break;
            }
        }
    });
    Ok(CanaryWatcher {
        _watcher: watcher,
        relay,
    })
}
