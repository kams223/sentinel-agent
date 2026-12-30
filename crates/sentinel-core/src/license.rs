use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const SENTINEL_PUBLIC_KEY: [u8; 32] = [
    0xfe, 0xc1, 0x7f, 0xca, 0x86, 0x08, 0xcc, 0x33, 0xab, 0x39, 0x6c, 0x3e, 0x34, 0xb9, 0xe3, 0x07,
    0xea, 0xb2, 0xb7, 0x7f, 0xe0, 0x49, 0x91, 0xb5, 0xdb, 0x57, 0x0a, 0xec, 0x04, 0x9c, 0x7e, 0xcc,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LicenseTier {
    Community,
    Pro,
    Enterprise,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseClaims {
    pub v: u8,
    pub id: String,
    pub sub: String,
    pub tier: LicenseTier,
    pub seats: u32,
    pub iat: u64,
    pub exp: Option<u64>,
    pub mid: Option<String>,
}

#[derive(Debug, Error)]
pub enum LicenseError {
    #[error("invalid license key format")]
    InvalidFormat,
    #[error("base64 decoding failed")]
    Base64Decode,
    #[error("invalid cryptographic signature")]
    InvalidSignature,
    #[error("malformed license payload")]
    MalformedPayload,
    #[error("license expired at timestamp {0}")]
    Expired(u64),
    #[error("license is bound to a different machine ID")]
    MachineMismatch,
}

/// Verifies an offline `SENTINEL-PRO-<payload>.<sig>` license key.
pub fn verify_license(
    raw_key: &str,
    local_machine_id: Option<&str>,
) -> Result<LicenseClaims, LicenseError> {
    let verifying_key = VerifyingKey::from_bytes(&SENTINEL_PUBLIC_KEY)
        .map_err(|_| LicenseError::InvalidSignature)?;
    verify_with_key(raw_key, local_machine_id, &verifying_key)
}

fn verify_with_key(
    raw_key: &str,
    local_machine_id: Option<&str>,
    verifying_key: &VerifyingKey,
) -> Result<LicenseClaims, LicenseError> {
    let trimmed = raw_key.trim();
    if trimmed.len() > MAX_LICENSE_BYTES {
        return Err(LicenseError::InvalidFormat);
    }

    let body = trimmed
        .strip_prefix("SENTINEL-PRO-")
        .or_else(|| trimmed.strip_prefix("SENTINEL-ENTERPRISE-"))
        .ok_or(LicenseError::InvalidFormat)?;

    let (payload_b64, sig_b64) = body.split_once('.').ok_or(LicenseError::InvalidFormat)?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| LicenseError::Base64Decode)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| LicenseError::Base64Decode)?;

    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| LicenseError::InvalidSignature)?;
    let signature = Signature::from_bytes(&sig_array);

    verifying_key
        .verify(&payload_bytes, &signature)
        .map_err(|_| LicenseError::InvalidSignature)?;

    let claims: LicenseClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| LicenseError::MalformedPayload)?;

    if let Some(exp) = claims.exp {
        if expired(exp) {
            return Err(LicenseError::Expired(exp));
        }
    }

    if let Some(ref bound_mid) = claims.mid {
        match local_machine_id {
            Some(current_mid) if current_mid == bound_mid => {}
            _ => return Err(LicenseError::MachineMismatch),
        }
    }

    Ok(claims)
}

pub const MAX_LICENSE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseStatus {
    pub tier: LicenseTier,
    pub sub: Option<String>,
    pub seats: Option<u32>,
    pub exp: Option<u64>,
    pub machine_id: Option<String>,
}

impl Default for LicenseStatus {
    fn default() -> Self {
        Self {
            tier: LicenseTier::Community,
            sub: None,
            seats: None,
            exp: None,
            machine_id: None,
        }
    }
}

impl LicenseStatus {
    pub fn from_claims(claims: LicenseClaims, machine_id: Option<String>) -> Self {
        Self {
            tier: claims.tier,
            sub: Some(claims.sub),
            seats: Some(claims.seats),
            exp: claims.exp,
            machine_id,
        }
    }
}

fn expired(exp: u64) -> bool {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(true, |now| now.as_secs() >= exp)
}

pub fn default_license_path(home: &Path) -> PathBuf {
    home.join(".sentinel").join("license.key")
}

/// Hashes a platform-provided local identifier without exposing the raw identifier.
pub fn machine_fingerprint(identifier: &str) -> Option<String> {
    let identifier = identifier.trim().to_ascii_lowercase();
    if identifier.is_empty() {
        return None;
    }
    let digest = format!("{:x}", Sha256::digest(identifier));
    Some(digest[..16].to_owned())
}

pub fn load_license_status(path: Option<&Path>, machine_id: Option<String>) -> LicenseStatus {
    let claims = path.and_then(|path| {
        if !fs::symlink_metadata(path).ok()?.is_file() {
            return None;
        }
        let file = File::open(path).ok()?;
        let mut key = String::new();
        file.take((MAX_LICENSE_BYTES + 1) as u64)
            .read_to_string(&mut key)
            .ok()?;
        if key.len() > MAX_LICENSE_BYTES {
            return None;
        }
        verify_license(&key, machine_id.as_deref()).ok()
    });
    match claims {
        Some(claims) => LicenseStatus::from_claims(claims, machine_id),
        None => LicenseStatus {
            machine_id,
            ..LicenseStatus::default()
        },
    }
}

/// Writes a verified key atomically, applying platform protection before writing it.
pub fn persist_verified_key(
    path: &Path,
    key: &str,
    protect: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing license directory"))?;
    fs::create_dir_all(directory)?;
    if !fs::symlink_metadata(directory)?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "license directory must not be a symbolic link",
        ));
    }
    let mut pending = tempfile::NamedTempFile::new_in(directory)?;
    protect(pending.path())?;
    pending.write_all(key.trim().as_bytes())?;
    pending.as_file().sync_all()?;
    pending.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn fixture(exp: Option<u64>, mid: Option<&str>) -> (String, VerifyingKey) {
        let signing = SigningKey::from_bytes(&[11; 32]);
        let payload = serde_json::to_vec(&LicenseClaims {
            v: 1,
            id: "fixture".into(),
            sub: "Example Subscriber".into(),
            tier: LicenseTier::Pro,
            seats: 3,
            iat: 1,
            exp,
            mid: mid.map(str::to_owned),
        })
        .expect("serialize fixture");
        let signature = signing.sign(&payload);
        (
            format!(
                "SENTINEL-PRO-{}.{}",
                URL_SAFE_NO_PAD.encode(payload),
                URL_SAFE_NO_PAD.encode(signature.to_bytes())
            ),
            signing.verifying_key(),
        )
    }

    #[test]
    fn verifies_valid_pro_license() {
        let (key, public) = fixture(None, Some("fixture-machine"));
        assert_eq!(
            verify_with_key(&key, Some("fixture-machine"), &public)
                .expect("valid fixture")
                .tier,
            LicenseTier::Pro
        );
    }

    #[test]
    fn rejects_tampered_payload() {
        let (key, public) = fixture(None, None);
        let (_, signature) = key.split_once('.').expect("valid fixture");
        let changed = format!(
            "SENTINEL-PRO-{}.{}",
            URL_SAFE_NO_PAD.encode(b"tampered"),
            signature
        );
        assert!(matches!(
            verify_with_key(&changed, None, &public),
            Err(LicenseError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_expired_and_other_machine_licenses() {
        let (key, public) = fixture(Some(1), None);
        assert!(matches!(
            verify_with_key(&key, None, &public),
            Err(LicenseError::Expired(1))
        ));
        let (key, public) = fixture(None, Some("another-machine"));
        assert!(matches!(
            verify_with_key(&key, Some("this-machine"), &public),
            Err(LicenseError::MachineMismatch)
        ));
        assert!(matches!(
            verify_with_key(&key, None, &public),
            Err(LicenseError::MachineMismatch)
        ));
    }
}
