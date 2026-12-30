use std::path::PathBuf;

use anyhow::{ensure, Context, Result};
use sentinel_core::license::{
    default_license_path, load_license_status, persist_verified_key, verify_license, LicenseStatus,
    LicenseTier, MAX_LICENSE_BYTES,
};

#[cfg(target_os = "linux")]
use sentinel_os_linux as platform;
#[cfg(target_os = "macos")]
use sentinel_os_macos as platform;
#[cfg(windows)]
use sentinel_os_windows as platform;

pub struct LocalLicense {
    path: Option<PathBuf>,
    active: LicenseStatus,
}

impl LocalLicense {
    pub fn load() -> Self {
        let path = dirs::home_dir().as_deref().map(default_license_path);
        let machine_id = platform::local_machine_id();
        let active = load_license_status(path.as_deref(), machine_id);
        Self { path, active }
    }

    pub fn status(&mut self) -> LicenseStatus {
        // Refresh after a foreground CLI activation and when a saved license expires.
        self.active = load_license_status(self.path.as_deref(), self.active.machine_id.clone());
        self.active.clone()
    }

    pub fn activate(&mut self, key: &str) -> Result<LicenseStatus> {
        ensure!(key.len() <= MAX_LICENSE_BYTES, "license key is too long");
        let claims = verify_license(key, self.active.machine_id.as_deref())?;
        ensure!(
            claims.tier != LicenseTier::Community,
            "expected a Pro or Enterprise license"
        );
        let path = self
            .path
            .as_deref()
            .context("no home directory for license storage")?;
        persist_verified_key(path, key, platform::protect_license_file)
            .context("could not save private license file")?;
        self.active = LicenseStatus::from_claims(claims, self.active.machine_id.clone());
        Ok(self.active.clone())
    }
}
