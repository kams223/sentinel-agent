use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncWriteExt;

const DECOYS: [(&str, &str); 3] = [
    (
        ".canary_aws_credentials",
        "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n\
         aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
    ),
    (
        ".canary_id_rsa",
        "-----BEGIN RSA PRIVATE KEY-----\n\
         MIIEowIBAAKCAQEAU2VudGluZWxDYW5hcnlJbnZhbGlkS2V5TWF0ZXJpYWw=\n\
         -----END RSA PRIVATE KEY-----\n",
    ),
    (
        ".canary_env",
        "APP_ENV=production\n\
         DATABASE_URL=postgresql://app:sentinel_decoy@db.example.invalid:5432/app\n\
         API_TOKEN=sk_test_sentinel_canary_0000000000000000\n",
    ),
];

pub struct CanaryManager {
    directory: PathBuf,
    hashes: HashMap<PathBuf, [u8; 32]>,
}

impl Default for CanaryManager {
    fn default() -> Self {
        Self::new("./canary_sandbox")
    }
}

impl CanaryManager {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            hashes: HashMap::new(),
        }
    }

    pub fn hashes(&self) -> &HashMap<PathBuf, [u8; 32]> {
        &self.hashes
    }

    /// Deploys decoys before monitoring begins. Existing files are preserved.
    pub async fn deploy(&mut self) -> Result<()> {
        fs::create_dir_all(&self.directory).await?;
        self.directory = fs::canonicalize(&self.directory).await?;

        for (name, contents) in DECOYS {
            let path = self.directory.join(name);
            if self.hashes.contains_key(&path) {
                continue;
            }

            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .await
                .with_context(|| format!("could not create canary {}", path.display()))?;
            let result = write_decoy(&mut file, contents.as_bytes()).await;
            drop(file);
            if let Err(error) = result {
                let _ = fs::remove_file(&path).await;
                return Err(error).with_context(|| format!("could not write {}", path.display()));
            }
            self.hashes.insert(path, Sha256::digest(contents).into());
        }
        Ok(())
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }
}

async fn write_decoy(file: &mut fs::File, contents: &[u8]) -> std::io::Result<()> {
    file.write_all(contents).await?;
    file.flush().await
}
