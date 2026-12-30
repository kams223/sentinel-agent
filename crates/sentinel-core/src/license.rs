use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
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
    let trimmed = raw_key.trim();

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

    let verifying_key = VerifyingKey::from_bytes(&SENTINEL_PUBLIC_KEY)
        .map_err(|_| LicenseError::InvalidSignature)?;

    verifying_key
        .verify(&payload_bytes, &signature)
        .map_err(|_| LicenseError::InvalidSignature)?;

    let claims: LicenseClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| LicenseError::MalformedPayload)?;

    if let Some(exp) = claims.exp {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now > exp {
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
