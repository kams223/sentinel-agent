use std::collections::HashSet;
use std::path::PathBuf;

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
        watch_roots(&[self], false, tx)
    }

    /// Shares one write/rename window across all protected directories.
    pub fn watch_user_dirs(
        managers: &[Self],
        tx: mpsc::Sender<SecurityEvent>,
    ) -> Result<CanaryWatcher> {
        watch_roots(&managers.iter().collect::<Vec<_>>(), true, tx)
    }
}

fn watch_roots(
    managers: &[&CanaryManager],
    watch_velocity: bool,
    tx: mpsc::Sender<SecurityEvent>,
) -> Result<CanaryWatcher> {
    ensure!(
        !managers.is_empty() && managers.iter().all(|manager| manager.hashes().len() == 3),
        "deploy all canaries before watching"
    );
    let runtime = Handle::try_current().context("canary watcher requires a Tokio runtime")?;
    let paths: HashSet<_> = managers
        .iter()
        .flat_map(|manager| manager.hashes().keys().cloned())
        .collect();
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
            if !watch_velocity {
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
                if path.is_file() {
                    if let Some(alert) = tracker.observe(path) {
                        let _ = pending.send(alert);
                    }
                }
            }
        },
        Config::default(),
    )?;
    let mut roots = HashSet::new();
    for manager in managers {
        if roots.insert(manager.directory()) {
            watcher.watch(
                manager.directory(),
                if watch_velocity {
                    RecursiveMode::Recursive
                } else {
                    RecursiveMode::NonRecursive
                },
            )?;
        }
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
