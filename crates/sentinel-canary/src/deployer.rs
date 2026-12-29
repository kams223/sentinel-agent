use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::PathBuf;

use anyhow::{ensure, Context, Result};
use sentinel_core::CanaryManifestEntry;
use sha2::{Digest, Sha256};
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

const LURES: [&str; 5] = ["aws", "ssh", "environment", "kubernetes", "wallet"];

pub struct CanaryManager {
    hashes: HashMap<PathBuf, String>,
}

impl CanaryManager {
    pub fn from_manifest(entries: &[CanaryManifestEntry]) -> Self {
        Self {
            hashes: entries
                .iter()
                .map(|entry| (entry.file_path.clone(), entry.sha256_baseline.clone()))
                .collect(),
        }
    }

    pub fn hashes(&self) -> &HashMap<PathBuf, String> {
        &self.hashes
    }

    pub async fn plan(
        directories: &[PathBuf; 5],
        created_at: i64,
    ) -> Result<Vec<CanaryManifestEntry>> {
        let mut entries = Vec::with_capacity(LURES.len());
        for (lure, directory) in LURES.into_iter().zip(directories) {
            let directory = fs::canonicalize(directory).await?;
            let mut entry = None;
            for _ in 0..32 {
                let id = Uuid::new_v4().simple().to_string();
                let suffix = &id[..4];
                let (name, contents) = recipe(lure, suffix).context("unknown decoy category")?;
                let path = directory.join(name);
                match fs::symlink_metadata(&path).await {
                    Err(error) if error.kind() == ErrorKind::NotFound => {
                        entry = Some(CanaryManifestEntry {
                            id,
                            file_path: path,
                            lure_category: lure.into(),
                            sha256_baseline: format!("{:x}", Sha256::digest(contents)),
                            created_at,
                        });
                        break;
                    }
                    Ok(_) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            entries.push(entry.context("could not allocate a unique decoy filename")?);
        }
        Ok(entries)
    }

    /// Creates a recorded decoy after first-run seeding or explicit acknowledgment.
    pub async fn create_missing(entry: &CanaryManifestEntry) -> Result<()> {
        let suffix = entry
            .id
            .get(..4)
            .filter(|suffix| suffix.bytes().all(|b| b.is_ascii_hexdigit()))
            .context("invalid decoy identifier")?;
        let (filename, contents) =
            recipe(&entry.lure_category, suffix).context("unknown decoy category")?;
        ensure!(
            entry.file_path.is_absolute()
                && entry
                    .file_path
                    .file_name()
                    .is_some_and(|name| name == filename.as_str()),
            "invalid manifest path"
        );
        ensure!(
            format!("{:x}", Sha256::digest(&contents)) == entry.sha256_baseline,
            "decoy recipe differs from its recorded baseline"
        );
        let path = &entry.file_path;
        let parent = path.parent().context("decoy path has no parent")?;
        ensure!(
            fs::canonicalize(parent).await? == parent,
            "decoy parent path changed"
        );
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(path)
            .await
            .with_context(|| format!("could not create {}", path.display()))?;
        file.write_all(contents.as_bytes()).await?;
        file.sync_all().await?;
        Ok(())
    }
}

fn recipe(lure: &str, suffix: &str) -> Option<(String, String)> {
    let (name, contents) = match lure {
        "aws" => (format!(".aws_credentials_{suffix}.bak"), format!(
            "[production]\naws_access_key_id = AKIAIOSFODNN7FAK{}\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYDUMMY00{suffix}\n", suffix.to_ascii_uppercase())),
        "ssh" => (format!("id_rsa_prod_{suffix}"), format!(
            "-----BEGIN RSA PRIVATE KEY-----\nU2ltdWxhdGVkS2V5TWF0ZXJpYWxPbkZha2VJZA{suffix}\n-----END RSA PRIVATE KEY-----\n")),
        "environment" => (format!(".env.production.{suffix}"), format!(
            "APP_ENV=production\nDATABASE_URL=postgresql://app:dev{suffix}@db.example.invalid:5432/app\nAPI_TOKEN=sk_test_{suffix}0000000000000000\n")),
        "kubernetes" => (format!("kubeconfig_cluster_{suffix}.yaml"), format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- name: prod\n  cluster:\n    server: https://cluster.example.invalid\ncontexts:\n- name: prod-admin\n  context:\n    cluster: prod\n    user: admin\ncurrent-context: prod-admin\nusers:\n- name: admin\n  user:\n    token: dummy-{suffix}\n")),
        "wallet" => (format!("wallet_recovery_seed_{suffix}.txt"), format!(
            "Production recovery reference {suffix}\nanchor drift forest silver meadow cabin river zebra maple letter moon placeholder\n")),
        _ => return None,
    };
    Some((name, contents))
}
