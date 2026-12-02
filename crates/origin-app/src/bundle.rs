// SPDX-License-Identifier: Apache-2.0

//! Canonical `origin-pubkey-v1` public identity bundle and PQ key selection.

use std::fs;
use std::path::Path;

use base64::Engine as _;
use origin_crypto_sdk::kem::hybrid::{X25519NtruHqcPublicKey, X25519NtruPublicKey};
use origin_crypto_sdk::pqc::slhdsa::{SlhDsa128sPublicKey, SlhDsaPublicKey};
use origin_envelope::{
    ArchivalSignerKey, ArchivalVerifierKey, RecipientPublicKey, RecipientSecretKey,
    SealedSenderKeys, SigningIdentity,
};
use origin_identity::{DerivedSigningKeys, SubkeyDomain, UnlockedIdentity};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

pub const PUBKEY_BUNDLE_FORMAT: &str = "origin-pubkey-v1";

/// Public identity bundle containing NO secret material (`$ORIGIN_HOME/public.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicIdentityBundle {
    pub format: String,
    pub fingerprint_hex: String,
    #[serde(default)]
    pub kem_0004_key_id_hex: String,
    pub kem_0004_pk_b64: String,
    #[serde(default)]
    pub kem_0001_key_id_hex: String,
    pub kem_0001_pk_b64: String,
    pub ed25519_pk_hex: String,
    pub falcon_pk_b64: String,
    pub slh_128f_pk_hex: String,
    pub slh_128s_pk_hex: String,
}

impl PublicIdentityBundle {
    /// Derive the canonical public bundle from an unlocked identity.
    pub fn from_identity(id: &UnlockedIdentity) -> Result<Self, String> {
        let kem = id
            .derive_kem_keys(SubkeyDomain::Seal)
            .map_err(|e| e.to_string())?;
        let sig = id
            .derive_signing_keys(SubkeyDomain::Notary)
            .map_err(|e| e.to_string())?;

        let rec4 = RecipientPublicKey::X25519NtruHqc(kem.suite_0004_pk);
        let rec1 = RecipientPublicKey::X25519Ntru(kem.suite_0001_pk);
        let b64 = base64::engine::general_purpose::STANDARD;

        Ok(Self {
            format: PUBKEY_BUNDLE_FORMAT.to_string(),
            fingerprint_hex: hex::encode(id.fingerprint()),
            kem_0004_key_id_hex: hex::encode(rec4.key_id()),
            kem_0004_pk_b64: b64.encode(rec4.to_wire_bytes()),
            kem_0001_key_id_hex: hex::encode(rec1.key_id()),
            kem_0001_pk_b64: b64.encode(rec1.to_wire_bytes()),
            ed25519_pk_hex: hex::encode(sig.hybrid.ed25519_pk().to_bytes()),
            falcon_pk_b64: b64.encode(sig.hybrid.falcon1024_pk().as_bytes()),
            slh_128f_pk_hex: hex::encode(sig.slh_128f_pk.as_bytes()),
            slh_128s_pk_hex: hex::encode(sig.slh_128s_pk.as_bytes()),
        })
    }

    pub fn from_json_str(text: &str) -> Result<Self, String> {
        let bundle: Self =
            serde_json::from_str(text).map_err(|e| format!("invalid public bundle JSON: {e}"))?;
        if bundle.format != PUBKEY_BUNDLE_FORMAT {
            return Err(format!(
                "unsupported public bundle format '{}' (expected {PUBKEY_BUNDLE_FORMAT})",
                bundle.format
            ));
        }
        Ok(bundle)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Self::from_json_str(&text)
    }

    pub fn to_value(&self) -> Result<Value, String> {
        serde_json::to_value(self).map_err(|e| e.to_string())
    }

    /// Extract recipient public key for KEM suite `0x0004` or `0x0001`.
    pub fn recipient_key(&self, suite: u16) -> Result<RecipientPublicKey, String> {
        let b64 = base64::engine::general_purpose::STANDARD;
        match suite {
            0x0004 => {
                let raw = b64
                    .decode(self.kem_0004_pk_b64.trim())
                    .map_err(|e| format!("invalid kem_0004_pk_b64: {e}"))?;
                if raw.len() != 32 + 1158 + 2241 {
                    return Err(format!(
                        "invalid Suite 0x0004 public key length {} (expected 3431)",
                        raw.len()
                    ));
                }
                let mut x25519 = [0u8; 32];
                x25519.copy_from_slice(&raw[..32]);
                let mut ntru = [0u8; 1158];
                ntru.copy_from_slice(&raw[32..32 + 1158]);
                let mut hqc = [0u8; 2241];
                hqc.copy_from_slice(&raw[32 + 1158..]);
                Ok(RecipientPublicKey::X25519NtruHqc(X25519NtruHqcPublicKey {
                    x25519,
                    ntru,
                    hqc,
                }))
            }
            0x0001 => {
                let raw = b64
                    .decode(self.kem_0001_pk_b64.trim())
                    .map_err(|e| format!("invalid kem_0001_pk_b64: {e}"))?;
                if raw.len() != 32 + 1158 {
                    return Err(format!(
                        "invalid Suite 0x0001 public key length {} (expected 1190)",
                        raw.len()
                    ));
                }
                let mut x25519 = [0u8; 32];
                x25519.copy_from_slice(&raw[..32]);
                let mut ntru = [0u8; 1158];
                ntru.copy_from_slice(&raw[32..]);
                Ok(RecipientPublicKey::X25519Ntru(X25519NtruPublicKey {
                    x25519,
                    ntru,
                }))
            }
            other => Err(format!(
                "unsupported KEM suite 0x{other:04x} (supported: 0x0004, 0x0001)"
            )),
        }
    }

    pub fn ed25519_pk(&self) -> Result<[u8; 32], String> {
        let vec = hex::decode(self.ed25519_pk_hex.trim())
            .map_err(|e| format!("invalid ed25519_pk_hex: {e}"))?;
        vec.try_into()
            .map_err(|_| "ed25519_pk_hex must be 32 bytes".to_string())
    }

    pub fn falcon_pk(&self) -> Result<Vec<u8>, String> {
        base64::engine::general_purpose::STANDARD
            .decode(self.falcon_pk_b64.trim())
            .map_err(|e| format!("invalid falcon_pk_b64: {e}"))
    }

    pub fn slh_128f_pk(&self) -> Result<SlhDsaPublicKey, String> {
        let bytes = hex::decode(self.slh_128f_pk_hex.trim())
            .map_err(|e| format!("invalid slh_128f_pk_hex: {e}"))?;
        SlhDsaPublicKey::from_bytes(&bytes)
            .map_err(|e| format!("invalid SLH-DSA-128f key: {e}"))
    }

    pub fn slh_128s_pk(&self) -> Result<SlhDsa128sPublicKey, String> {
        let bytes = hex::decode(self.slh_128s_pk_hex.trim())
            .map_err(|e| format!("invalid slh_128s_pk_hex: {e}"))?;
        SlhDsa128sPublicKey::from_bytes(&bytes)
            .map_err(|e| format!("invalid SLH-DSA-128s key: {e}"))
    }

    pub fn sealed_sender_keys(&self, prefer_compact: bool) -> Result<SealedSenderKeys, String> {
        let archival = if prefer_compact {
            ArchivalVerifierKey::Slh128s(self.slh_128s_pk()?)
        } else {
            ArchivalVerifierKey::Slh128f(self.slh_128f_pk()?)
        };
        Ok(SealedSenderKeys {
            ed25519_pk: self.ed25519_pk()?,
            falcon_pk: self.falcon_pk()?,
            archival_pk: Some(archival),
        })
    }
}

pub fn select_recipient_secret(
    id: &UnlockedIdentity,
    suite_id: u16,
) -> Result<RecipientSecretKey, String> {
    let kem = id
        .derive_kem_keys(SubkeyDomain::Seal)
        .map_err(|e| e.to_string())?;
    match suite_id {
        0x0004 => Ok(RecipientSecretKey::X25519NtruHqc {
            public: kem.suite_0004_pk,
            secret: kem.suite_0004_sk,
        }),
        0x0001 => Ok(RecipientSecretKey::X25519Ntru {
            public: kem.suite_0001_pk,
            secret: kem.suite_0001_sk,
        }),
        other => Err(format!("unsupported KEM suite 0x{other:04x}")),
    }
}

pub fn derive_notary_identity(
    id: &UnlockedIdentity,
) -> Result<(SigningIdentity, DerivedSigningKeys), String> {
    let domain_seed = Zeroizing::new(
        id.derive_domain_seed(SubkeyDomain::Notary)
            .map_err(|e| e.to_string())?,
    );
    let signing_id = SigningIdentity::from_seed(&domain_seed, &SubkeyDomain::Notary.as_label())
        .map_err(|e| e.to_string())?;
    let keys = id
        .derive_signing_keys(SubkeyDomain::Notary)
        .map_err(|e| e.to_string())?;
    Ok((signing_id, keys))
}

pub fn archival_signer<'a>(
    keys: &'a DerivedSigningKeys,
    compact: bool,
    disabled: bool,
) -> Option<ArchivalSignerKey<'a>> {
    if disabled {
        None
    } else if compact {
        Some(ArchivalSignerKey::Slh128s(&keys.slh_128s_sk))
    } else {
        Some(ArchivalSignerKey::Slh128f(&keys.slh_128f_sk))
    }
}
