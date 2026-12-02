// SPDX-License-Identifier: Apache-2.0

//! Bounded, expiring, offline-verifiable post-quantum signed agent Grants.

use std::io::Cursor;

use origin_envelope::{
    sign_detached_archival, verify_detached_with_archival, ArchivalSignerKey,
    SealedSenderKeys, SigningIdentity, TrustPolicy, VerifiedMetadata,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{GuardError, DEFAULT_TTL_SECS, MAX_TTL_SECS, SECRET_HANDLE_PREFIX};

pub const GRANT_FORMAT_VERSION: u8 = 1;
pub const GRANT_CONTEXT: &[u8] = b"origin-guard-grant-v1";

/// Scoped permission route inside a signed Grant.
///
/// Stores only the BLAKE3 hash of the placeholder handle (`handle_hash_hex`),
/// never the raw placeholder handle and never the real secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRoute {
    pub route_name: String,
    pub secret_name: String,
    pub env_var: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url_env: Option<String>,
    pub upstream_origin: String,
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
    pub handle_hash_hex: String,
}

/// Signed Grant payload serialized deterministically and covered by `OENV`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardGrantPayload {
    pub version: u8,
    pub grant_id: String,
    pub issuer_fingerprint: String,
    pub agent_label: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub routes: Vec<GrantRoute>,
}

/// Grant + detached 3-family archival `OENV` proof (`Ed25519 + Falcon-1024 + SLH-DSA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGrant {
    pub payload: GuardGrantPayload,
    pub proof_armored: String,
}

/// Result of offline Grant verification.
#[derive(Debug, Clone)]
pub struct VerifiedGrant {
    pub grant_id: String,
    pub issuer_fingerprint: String,
    pub agent_label: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub route_count: usize,
    pub envelope: VerifiedMetadata,
}

/// Generate a fresh high-entropy `org_guard_<hex>` handle and its BLAKE3 hash.
pub fn generate_handle() -> Result<(Zeroizing<String>, String), GuardError> {
    let mut bytes = [0u8; 24];
    origin_crypto_sdk::fill_random(&mut bytes)
        .map_err(|e| GuardError::Crypto(format!("CSPRNG failure: {e}")))?;
    let handle = Zeroizing::new(format!("{SECRET_HANDLE_PREFIX}{}", hex::encode(bytes)));
    let hash_hex = hash_handle(&handle);
    Ok((handle, hash_hex))
}

/// Canonical BLAKE3 hex digest of a placeholder handle.
pub fn hash_handle(handle: &str) -> String {
    hex::encode(blake3::hash(handle.as_bytes()).as_bytes())
}

/// Generate a unique compact Grant ID.
pub fn generate_grant_id() -> Result<String, GuardError> {
    let mut bytes = [0u8; 8];
    origin_crypto_sdk::fill_random(&mut bytes)
        .map_err(|e| GuardError::Crypto(format!("CSPRNG failure: {e}")))?;
    Ok(format!("grant-{}", hex::encode(bytes)))
}

/// Parse a TTL spec (`60`, `30m`, `1h`, `1d`). Empty/default yields `30m`.
pub fn parse_ttl_secs(spec: Option<&str>, allow_long_lived: bool) -> Result<u64, GuardError> {
    let secs = match spec {
        None => DEFAULT_TTL_SECS,
        Some(s) => {
            let trimmed = s.trim().to_ascii_lowercase();
            if let Some(num) = trimmed.strip_suffix('s') {
                parse_u64(&trimmed, num)?
            } else if let Some(num) = trimmed.strip_suffix('m') {
                parse_u64(&trimmed, num)?
                    .checked_mul(60)
                    .ok_or_else(|| GuardError::InvalidInput("TTL overflow".into()))?
            } else if let Some(num) = trimmed.strip_suffix('h') {
                parse_u64(&trimmed, num)?
                    .checked_mul(3600)
                    .ok_or_else(|| GuardError::InvalidInput("TTL overflow".into()))?
            } else if let Some(num) = trimmed.strip_suffix('d') {
                parse_u64(&trimmed, num)?
                    .checked_mul(86400)
                    .ok_or_else(|| GuardError::InvalidInput("TTL overflow".into()))?
            } else {
                parse_u64(&trimmed, &trimmed)?
            }
        }
    };
    if secs == 0 {
        return Err(GuardError::InvalidInput("TTL must be greater than zero".into()));
    }
    if secs > MAX_TTL_SECS && !allow_long_lived {
        return Err(GuardError::InvalidInput(format!(
            "TTL {secs}s exceeds 24h cap ({MAX_TTL_SECS}s); pass --allow-long-lived to override"
        )));
    }
    Ok(secs)
}

fn parse_u64(full: &str, digits: &str) -> Result<u64, GuardError> {
    digits
        .parse::<u64>()
        .map_err(|_| GuardError::InvalidInput(format!("invalid TTL '{full}' (expected e.g. 60, 30m, 1h)")))
}

/// Mint and sign a Grant with the issuer's archival 3-family keyset.
pub fn mint_grant(
    payload: GuardGrantPayload,
    identity: &SigningIdentity,
    archival: ArchivalSignerKey<'_>,
) -> Result<SignedGrant, GuardError> {
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| GuardError::InvalidInput(format!("serializing grant: {e}")))?;
    let mut cursor = Cursor::new(&bytes);
    let proof_bytes = sign_detached_archival(&mut cursor, identity, Some(archival), GRANT_CONTEXT, true)
        .map_err(|e| GuardError::Signature(format!("signing grant: {e}")))?;
    let proof_armored = String::from_utf8(proof_bytes)
        .map_err(|e| GuardError::Signature(format!("invalid UTF-8 armor: {e}")))?;
    Ok(SignedGrant {
        payload,
        proof_armored,
    })
}

/// Verify a `SignedGrant` completely offline against pinned public keys and `now_secs`.
pub fn verify_grant_offline(
    grant: &SignedGrant,
    sender_keys: &SealedSenderKeys,
    now_secs: u64,
) -> Result<VerifiedGrant, GuardError> {
    if grant.payload.version != GRANT_FORMAT_VERSION {
        return Err(GuardError::InvalidInput(format!(
            "unsupported grant version {}",
            grant.payload.version
        )));
    }
    let bytes = serde_json::to_vec(&grant.payload)
        .map_err(|e| GuardError::InvalidInput(format!("serializing grant: {e}")))?;
    let mut cursor = Cursor::new(&bytes);
    let envelope = verify_detached_with_archival(
        &mut cursor,
        grant.proof_armored.as_bytes(),
        GRANT_CONTEXT,
        TrustPolicy::ArchivalRoot,
        sender_keys,
    )
    .map_err(|e| GuardError::Signature(e.to_string()))?;

    if grant.payload.issued_at > grant.payload.expires_at || now_secs >= grant.payload.expires_at {
        return Err(GuardError::GrantExpired {
            expires_at: grant.payload.expires_at,
            now: now_secs,
        });
    }

    Ok(VerifiedGrant {
        grant_id: grant.payload.grant_id.clone(),
        issuer_fingerprint: grant.payload.issuer_fingerprint.clone(),
        agent_label: grant.payload.agent_label.clone(),
        issued_at: grant.payload.issued_at,
        expires_at: grant.payload.expires_at,
        route_count: grant.payload.routes.len(),
        envelope,
    })
}
