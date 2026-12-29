use std::time::Duration;

use anyhow::{Context, Result};
use sentinel_canary::CanaryManager;
use sentinel_core::{evaluate_event, SecurityEvent, ThreatSeverity};
use sha2::{Digest, Sha256};
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::time::timeout;

#[tokio::test(flavor = "current_thread")]
async fn canary_append_emits_critical_event() -> Result<()> {
    let sandbox = tempfile::tempdir()?;
    let roots = std::array::from_fn(|_| sandbox.path().to_path_buf());
    let entries = CanaryManager::plan(&roots, 1).await?;
    for entry in &entries {
        CanaryManager::create_missing(entry).await?;
    }
    let manager = CanaryManager::from_manifest(&entries);
    let path = entries[0].file_path.clone();
    let expected_hash = format!("{:x}", Sha256::digest(fs::read(&path).await?));
    assert_eq!(manager.hashes().len(), 5);
    assert_eq!(manager.hashes().get(&path), Some(&expected_hash));

    let (tx, mut rx) = mpsc::channel(16);
    let _watcher = manager.watch(tx)?;
    assert!(timeout(Duration::from_millis(200), rx.recv())
        .await
        .is_err());

    let mut file = OpenOptions::new().append(true).open(&path).await?;
    file.write_all(b"\nTRIPWIRE_TEST=1\n").await?;
    file.flush().await?;
    drop(file);

    let event = timeout(Duration::from_secs(3), rx.recv())
        .await
        .context("canary event did not arrive within three seconds")?
        .context("canary watcher closed its event channel")?;
    assert!(matches!(
        &event,
        SecurityEvent::CanaryTriggered { path: event_path, .. } if event_path == &path
    ));
    assert!(matches!(
        evaluate_event(&event),
        Some(ThreatSeverity::Critical)
    ));
    Ok(())
}
