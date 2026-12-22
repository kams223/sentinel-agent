use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use sentinel_core::{evaluate_posture, PostureSignals, SystemPostureReport};
use tokio::{sync::RwLock, task, time};

const OS_REFRESH: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct PostureMonitor {
    pub downloads_guard: AtomicBool,
    pub clipboard_guard: AtomicBool,
    pub file_velocity: AtomicBool,
    canary_paths: OnceLock<Vec<PathBuf>>,
    os: RwLock<Option<OsSample>>,
}

struct OsSample {
    at: Instant,
    firewall: Option<bool>,
    disk_encrypted: Option<bool>,
}

impl PostureMonitor {
    pub fn set_canary_paths(&self, paths: Vec<PathBuf>) {
        let _ = self.canary_paths.set(paths);
    }

    pub fn mitre_signals(&self) -> sentinel_core::mitre::MitreSignals {
        sentinel_core::mitre::MitreSignals {
            canaries: self
                .canary_paths
                .get()
                .is_some_and(|paths| !paths.is_empty()),
            downloads: self.downloads_guard.load(Ordering::Relaxed),
            clipboard: self.clipboard_guard.load(Ordering::Relaxed),
            file_velocity: self.file_velocity.load(Ordering::Relaxed),
        }
    }

    pub async fn snapshot(&self, audit_only: bool) -> SystemPostureReport {
        let mut canaries = false;
        if let Some(paths) = self.canary_paths.get().filter(|paths| !paths.is_empty()) {
            canaries = true;
            for path in paths {
                if !tokio::fs::symlink_metadata(path)
                    .await
                    .is_ok_and(|metadata| metadata.is_file())
                {
                    canaries = false;
                    break;
                }
            }
        }
        let os = self.os.read().await;
        let sample = os
            .as_ref()
            .filter(|sample| sample.at.elapsed() <= OS_REFRESH * 2);
        evaluate_posture(&PostureSignals {
            active_defense: !audit_only,
            canaries,
            downloads_guard: self.downloads_guard.load(Ordering::Relaxed),
            clipboard_guard: self.clipboard_guard.load(Ordering::Relaxed),
            local_threat_intel: sentinel_core::threat_intel::local_threat_intel_loaded(),
            firewall: sample.and_then(|sample| sample.firewall),
            disk_encrypted: sample.and_then(|sample| sample.disk_encrypted),
        })
    }

    pub async fn monitor_os(&self) {
        loop {
            let mut probe = task::spawn_blocking(check_os);
            let sample = match time::timeout(Duration::from_secs(8), &mut probe).await {
                Ok(Ok((firewall, disk_encrypted))) => Some(OsSample {
                    at: Instant::now(),
                    firewall,
                    disk_encrypted,
                }),
                Ok(Err(_)) => None,
                Err(_) => {
                    *self.os.write().await = None;
                    // Keep at most one native probe in flight.
                    let _ = probe.await;
                    None
                }
            };
            *self.os.write().await = sample;
            time::sleep(OS_REFRESH).await;
        }
    }
}

fn check_os() -> (Option<bool>, Option<bool>) {
    #[cfg(target_os = "windows")]
    return sentinel_os_windows::posture_os_checks();
    #[cfg(target_os = "linux")]
    return sentinel_os_linux::posture_os_checks();
    #[cfg(target_os = "macos")]
    return sentinel_os_macos::posture_os_checks();
}
