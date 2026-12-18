use std::collections::HashSet;

use anyhow::{ensure, Context, Result};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sentinel_core::SecurityEvent;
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
        ensure!(
            self.hashes().len() == 3,
            "deploy all canaries before watching"
        );
        let runtime = Handle::try_current().context("canary watcher requires a Tokio runtime")?;
        let paths: HashSet<_> = self.hashes().keys().cloned().collect();
        let (pending, mut events) = mpsc::unbounded_channel();
        // Keep filesystem callback threads independent of downstream backpressure.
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
                    for path in event.paths {
                        if paths.contains(&path)
                            && pending
                                .send(SecurityEvent::CanaryTriggered {
                                    process: None,
                                    path,
                                })
                                .is_err()
                        {
                            break;
                        }
                    }
                }
            },
            Config::default(),
        )?;
        watcher.watch(self.directory(), RecursiveMode::NonRecursive)?;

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
}
