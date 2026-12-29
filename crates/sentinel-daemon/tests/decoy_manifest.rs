use anyhow::Result;
use sentinel_canary::CanaryManager;
use sentinel_store::AlertStore;

#[tokio::test]
async fn decoys_persist_and_require_explicit_restoration() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let database = temp.path().join("test.db");
    let roots = std::array::from_fn(|_| temp.path().to_path_buf());
    let entries = CanaryManager::plan(&roots, 42).await?;
    let store = AlertStore::open(&database)?;
    assert!(store.seed_canary_manifest(&entries)?);
    for entry in &entries {
        let filename = entry
            .file_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        assert!(!filename.to_ascii_lowercase().contains("canary"));
        CanaryManager::create_missing(entry).await?;
    }
    drop(store);
    let store = AlertStore::open(database)?;
    let reloaded = store.canary_manifest()?;
    assert_eq!(reloaded.len(), 5);
    for entry in &entries {
        assert!(reloaded.contains(entry));
    }
    let removed = &entries[0];
    tokio::fs::remove_file(&removed.file_path).await?;
    let manager = CanaryManager::from_manifest(&reloaded);
    assert_eq!(
        manager.hashes().get(&removed.file_path),
        Some(&removed.sha256_baseline)
    );
    assert!(!removed.file_path.exists());
    assert!(!store.seed_canary_manifest(&entries)?);
    CanaryManager::create_missing(removed).await?;
    assert!(CanaryManager::create_missing(removed).await.is_err());
    Ok(())
}
