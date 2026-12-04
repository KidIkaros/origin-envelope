// SPDX-License-Identifier: Apache-2.0

//! # origin-identity
//!
//! Pure, zero-filesystem, zero-clock identity kernel shared by every Origin
//! replacement application (`origin-notary`, `origin-seal`, `origin-web`,
//! `arca`, `vallum`, `origin-cbom`).
//!
//! One master seed (`UnlockedIdentity`) protects the entire stack and derives
//! domain-separated `HKDF-SHA3-512` subkeys for:
//! - `origin/notary/v1`
//! - `origin/seal/v1`
//! - `origin/arca/v1`
//! - `origin/vallum/v1`
//! - `origin/cbom/v1`
//!
//! Filesystem persistence under `~/.origin/` lives separately in the thin
//! `origin-identity-fs` adapter so this crate compiles unchanged to
//! `wasm32-unknown-unknown`.

use std::collections::BTreeSet;
use std::fmt;

use origin_crypto_sdk::blob::{create_blob, detect_blob_version, recover_seed};
use origin_crypto_sdk::entropy::structural;
use origin_crypto_sdk::error_correction::ReedSolomonCodec;
use origin_crypto_sdk::kdf::hkdf::hkdf_sha3_512;
use origin_crypto_sdk::kem::hybrid::{
    X25519NtruHqcKem, X25519NtruHqcPublicKey, X25519NtruHqcSecretKey, X25519NtruKem,
    X25519NtruPublicKey, X25519NtruSecretKey,
};
use origin_crypto_sdk::pqc::slhdsa::{
    self, SlhDsa128sPrivateKey, SlhDsa128sPublicKey, SlhDsaPrivateKey, SlhDsaPublicKey,
};
use origin_crypto_sdk::prelude::{HybridSigningKeyBundle, MemoryTier};
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, Zeroizing};

const BUNDLE_MAGIC: &[u8; 4] = b"OIDB";
const BUNDLE_VERSION: u8 = 0x01;

const SHARD_MAGIC: &[u8; 4] = b"OSHD";
const SHARD_VERSION: u8 = 0x01;
const SHARD_COMMIT_LABEL: &[u8] = b"origin-identity-shard-v1";
const FINGERPRINT_LABEL: &[u8] = b"origin-identity-fingerprint-v1";
const MAX_SHARDS: u8 = 16;

// ── Errors ───────────────────────────────────────────────────────────────

/// Identity kernel errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// Supplied entropy failed structural randomness quality gates.
    LowEntropy(Vec<String>),
    /// Vault creation or bundle encoding failed.
    VaultError(String),
    /// Unlocking a vault or decoy bundle failed (wrong passphrase or tampered blob).
    DecryptionFailed,
    /// Recovery shard structure, commitment, or parameters are invalid.
    InvalidShard(String),
    /// Fewer distinct valid shards were provided than the threshold requires.
    InsufficientShards { have: usize, need: usize },
    /// HKDF or downstream key derivation failed.
    DerivationFailed(String),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LowEntropy(reasons) => {
                write!(f, "entropy rejected by quality gate: {}", reasons.join("; "))
            }
            Self::VaultError(msg) => write!(f, "vault error: {msg}"),
            Self::DecryptionFailed => f.write_str("vault decryption failed"),
            Self::InvalidShard(msg) => write!(f, "invalid recovery shard: {msg}"),
            Self::InsufficientShards { have, need } => {
                write!(f, "insufficient recovery shards: have {have}, need {need}")
            }
            Self::DerivationFailed(msg) => write!(f, "key derivation failed: {msg}"),
        }
    }
}

impl std::error::Error for IdentityError {}

// ── Vocabulary ───────────────────────────────────────────────────────────

/// Argon2id memory-hardness tier matching SDK `ORGB` v2 persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfTier {
    Nano,
    Standard,
    Sovereign,
}

impl From<KdfTier> for MemoryTier {
    fn from(value: KdfTier) -> Self {
        match value {
            KdfTier::Nano => Self::Nano,
            KdfTier::Standard => Self::Standard,
            KdfTier::Sovereign => Self::Sovereign,
        }
    }
}

/// Application subkey isolation domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubkeyDomain {
    Notary,
    Seal,
    Arca,
    Vallum,
    Cbom,
    Account,
    Memory,
    Pass,
    Contacts,
    Ssh,
    Custom(&'static str),
}

impl SubkeyDomain {
    /// Canonical domain-separation string fed into `HKDF-SHA3-512`.
    pub fn as_label(self) -> String {
        match self {
            Self::Notary => "origin/notary/v1".to_string(),
            Self::Seal => "origin/seal/v1".to_string(),
            Self::Arca => "origin/arca/v1".to_string(),
            Self::Vallum => "origin/vallum/v1".to_string(),
            Self::Cbom => "origin/cbom/v1".to_string(),
            Self::Account => "origin/account/v1".to_string(),
            Self::Memory => "origin/memory/v1".to_string(),
            Self::Pass => "origin/pass/v1".to_string(),
            Self::Contacts => "origin/contacts/v1".to_string(),
            Self::Ssh => "origin/ssh/v1".to_string(),
            Self::Custom(name) => format!("origin/custom/{name}"),
        }
    }
}

/// Zero-PII 16-digit Mullvad-style account number (`OIP-1`) derived from an identity's
/// `SubkeyDomain::Account` seed. Zeroized on drop and redacted in `Debug`.
#[derive(Clone)]
pub struct AccountNumber {
    digits: Zeroizing<String>,
}

impl fmt::Debug for AccountNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountNumber([REDACTED])")
    }
}

impl AccountNumber {
    /// Raw 16-digit account number (no spaces).
    pub fn compact(&self) -> &str {
        &self.digits
    }

    /// Human-readable `XXXX XXXX XXXX XXXX` grouped format.
    pub fn grouped(&self) -> String {
        let b = self.digits.as_bytes();
        format!(
            "{} {} {} {}",
            std::str::from_utf8(&b[0..4]).unwrap_or(""),
            std::str::from_utf8(&b[4..8]).unwrap_or(""),
            std::str::from_utf8(&b[8..12]).unwrap_or(""),
            std::str::from_utf8(&b[12..16]).unwrap_or(""),
        )
    }

    /// Blinded 64-hex-char server identifier (`BLAKE3("origin-acct-v1\0" || compact)`).
    /// Safe to transmit to optional remote sync/relay services with zero PII or identity graph.
    pub fn service_hash_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"origin-acct-v1\0");
        hasher.update(self.digits.as_bytes());
        hasher.finalize().to_hex().to_string()
    }
}

// ── Encrypted Vaults & Decoy Bundles ─────────────────────────────────────

/// Serialized `ORGB` v2 (or legacy v1) encrypted vault blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedVaultBlob(Vec<u8>);

impl EncryptedVaultBlob {
    /// Wrap raw encrypted vault bytes after basic structural sanity check.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, IdentityError> {
        if detect_blob_version(&bytes).is_none() {
            return Err(IdentityError::VaultError(
                "unrecognized vault blob format (expected ORGB v1/v2)".into(),
            ));
        }
        Ok(Self(bytes))
    }

    /// Borrow the raw serialized bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume into owned serialized bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Detected `ORGB` format version (`1` or `2`).
    pub fn format_version(&self) -> Option<u8> {
        detect_blob_version(&self.0)
    }
}

/// Primary vault plus optional indistinguishable P2 decoy vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultBundle {
    pub primary: EncryptedVaultBlob,
    pub decoy: Option<EncryptedVaultBlob>,
}

impl VaultBundle {
    /// Serialize into canonical `OIDB` binary framing.
    pub fn to_bytes(&self) -> Vec<u8> {
        let count: u8 = if self.decoy.is_some() { 2 } else { 1 };
        let mut out = Vec::with_capacity(
            6 + 4 + self.primary.as_bytes().len() + self.decoy.as_ref().map_or(0, |d| 4 + d.as_bytes().len()),
        );
        out.extend_from_slice(BUNDLE_MAGIC);
        out.push(BUNDLE_VERSION);
        out.push(count);
        let p = self.primary.as_bytes();
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
        if let Some(decoy) = &self.decoy {
            let d = decoy.as_bytes();
            out.extend_from_slice(&(d.len() as u32).to_be_bytes());
            out.extend_from_slice(d);
        }
        out
    }

    /// Decode an `OIDB` bundle strictly.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() < 6 || &bytes[..4] != BUNDLE_MAGIC {
            return Err(IdentityError::VaultError("bad vault bundle magic".into()));
        }
        if bytes[4] != BUNDLE_VERSION {
            return Err(IdentityError::VaultError(format!(
                "unsupported vault bundle version {}",
                bytes[4]
            )));
        }
        let count = bytes[5];
        if count != 1 && count != 2 {
            return Err(IdentityError::VaultError(
                "invalid vault count in bundle".into(),
            ));
        }

        let mut cur = 6usize;
        let primary = read_blob_slice(bytes, &mut cur)?;
        let decoy = if count == 2 {
            Some(read_blob_slice(bytes, &mut cur)?)
        } else {
            None
        };
        if cur != bytes.len() {
            return Err(IdentityError::VaultError(
                "trailing bytes in vault bundle".into(),
            ));
        }
        Ok(Self { primary, decoy })
    }
}

fn read_blob_slice(bytes: &[u8], cur: &mut usize) -> Result<EncryptedVaultBlob, IdentityError> {
    if *cur + 4 > bytes.len() {
        return Err(IdentityError::VaultError("truncated vault length".into()));
    }
    let len = u32::from_be_bytes([bytes[*cur], bytes[*cur + 1], bytes[*cur + 2], bytes[*cur + 3]])
        as usize;
    *cur += 4;
    if len == 0 || len > 4096 || *cur + len > bytes.len() {
        return Err(IdentityError::VaultError("invalid vault entry length".into()));
    }
    let slice = bytes[*cur..*cur + len].to_vec();
    *cur += len;
    EncryptedVaultBlob::from_bytes(slice)
}

// ── Derived Domain Key Sets ──────────────────────────────────────────────

/// Full signing key material derived for one `SubkeyDomain`.
///
/// `hybrid` carries the operational Ed25519+Falcon-1024 keys plus the
/// zero-lattice Ed448 key; the SLH fields carry the archival hash-based keys.
pub struct DerivedSigningKeys {
    pub domain_label: String,
    pub hybrid: HybridSigningKeyBundle,
    pub slh_128f_pk: SlhDsaPublicKey,
    pub slh_128f_sk: SlhDsaPrivateKey,
    pub slh_128s_pk: SlhDsa128sPublicKey,
    pub slh_128s_sk: SlhDsa128sPrivateKey,
}

impl fmt::Debug for DerivedSigningKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedSigningKeys")
            .field("domain_label", &self.domain_label)
            .finish_non_exhaustive()
    }
}

/// Full hybrid + post-lattice KEM keypairs derived for one `SubkeyDomain`.
pub struct DerivedKemKeys {
    pub domain_label: String,
    /// Suite `0x0001`: `X25519 + sntrup761`.
    pub suite_0001_pk: X25519NtruPublicKey,
    pub suite_0001_sk: X25519NtruSecretKey,
    /// Suite `0x0004`: `X25519 + sntrup761 + HQC-128`.
    pub suite_0004_pk: X25519NtruHqcPublicKey,
    pub suite_0004_sk: X25519NtruHqcSecretKey,
}

impl fmt::Debug for DerivedKemKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedKemKeys")
            .field("domain_label", &self.domain_label)
            .finish_non_exhaustive()
    }
}

// ── Recovery Shards ──────────────────────────────────────────────────────

/// Authenticated Reed-Solomon recovery shard for `k`-of-`n` identity recovery.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryShard {
    pub version: u8,
    pub index: u8,
    pub threshold: u8,
    pub total: u8,
    pub commitment: [u8; 32],
    pub data: Vec<u8>,
}

impl fmt::Debug for RecoveryShard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryShard")
            .field("version", &self.version)
            .field("index", &self.index)
            .field("threshold", &self.threshold)
            .field("total", &self.total)
            .field("commitment", &hex_prefix(&self.commitment))
            .finish_non_exhaustive()
    }
}

impl Drop for RecoveryShard {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

impl RecoveryShard {
    /// Encode shard in binary framing:
    /// `OSHD(4) | version(1) | index(1) | threshold(1) | total(1) | commitment(32) | data_len(u16 BE) | data`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(42 + self.data.len());
        out.extend_from_slice(SHARD_MAGIC);
        out.push(self.version);
        out.push(self.index);
        out.push(self.threshold);
        out.push(self.total);
        out.extend_from_slice(&self.commitment);
        out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Parse and structurally validate a binary recovery shard.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() < 42 || &bytes[..4] != SHARD_MAGIC {
            return Err(IdentityError::InvalidShard("bad shard magic".into()));
        }
        let version = bytes[4];
        if version != SHARD_VERSION {
            return Err(IdentityError::InvalidShard(format!(
                "unsupported shard version {version}"
            )));
        }
        let index = bytes[5];
        let threshold = bytes[6];
        let total = bytes[7];
        validate_shard_params(threshold, total)?;
        if index >= total {
            return Err(IdentityError::InvalidShard(format!(
                "shard index {index} out of bounds for total {total}"
            )));
        }
        let mut commitment = [0u8; 32];
        commitment.copy_from_slice(&bytes[8..40]);
        let data_len = u16::from_be_bytes([bytes[40], bytes[41]]) as usize;
        if data_len == 0 || 42 + data_len != bytes.len() {
            return Err(IdentityError::InvalidShard(
                "shard payload length mismatch".into(),
            ));
        }
        Ok(Self {
            version,
            index,
            threshold,
            total,
            commitment,
            data: bytes[42..].to_vec(),
        })
    }
}

// ── Core Identity ────────────────────────────────────────────────────────

/// Unlocked master identity holding the root 32-byte seed in zeroizing memory.
pub struct UnlockedIdentity {
    seed: [u8; 32],
}

impl Drop for UnlockedIdentity {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl fmt::Debug for UnlockedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnlockedIdentity([REDACTED])")
    }
}

impl UnlockedIdentity {
    /// Construct an identity from newly generated 32-byte entropy after running
    /// structural entropy quality checks. Rejects all-zero, constant, and
    /// low-entropy patterns.
    pub fn from_entropy(entropy: [u8; 32]) -> Result<Self, IdentityError> {
        if entropy.iter().all(|&b| b == entropy[0]) {
            return Err(IdentityError::LowEntropy(vec![
                "entropy is constant/all-zero".into(),
            ]));
        }
        let metrics = structural::analyze(&entropy);
        let (ok, warnings) = structural::check_quality(&metrics, 256);
        if !ok {
            return Err(IdentityError::LowEntropy(warnings));
        }
        Ok(Self { seed: entropy })
    }

    /// Construct directly from an existing 32-byte seed (for deterministic tests
    /// or migrated seeds). Prefer [`Self::from_entropy`] for new keys.
    pub fn from_seed_unchecked(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// Encrypt the master seed into an `ORGB` v2 vault blob.
    pub fn create_vault(
        &self,
        passphrase: &[u8],
        tier: KdfTier,
    ) -> Result<EncryptedVaultBlob, IdentityError> {
        let raw = create_blob(passphrase, tier.into(), Some(&self.seed))
            .map_err(|e| IdentityError::VaultError(e.to_string()))?;
        EncryptedVaultBlob::from_bytes(raw)
    }

    /// Decrypt an `ORGB` v1/v2 vault blob with `passphrase`.
    pub fn unlock(blob: &[u8], passphrase: &[u8]) -> Result<Self, IdentityError> {
        let seed = recover_seed(blob, passphrase, MemoryTier::Standard)
            .map_err(|_| IdentityError::DecryptionFailed)?;
        Ok(Self { seed })
    }

    /// Package a primary identity and an indistinguishable P2 decoy identity
    /// into one [`VaultBundle`]. Unlocking tries both passphrases cleanly.
    pub fn create_bundle_with_decoy(
        primary: &Self,
        primary_pass: &[u8],
        decoy: &Self,
        decoy_pass: &[u8],
        tier: KdfTier,
    ) -> Result<VaultBundle, IdentityError> {
        let primary_blob = primary.create_vault(primary_pass, tier)?;
        let decoy_blob = decoy.create_vault(decoy_pass, tier)?;
        Ok(VaultBundle {
            primary: primary_blob,
            decoy: Some(decoy_blob),
        })
    }

    /// Unlock a [`VaultBundle`] transparently (routes primary or P2 decoy).
    pub fn unlock_bundle(bundle: &VaultBundle, passphrase: &[u8]) -> Result<Self, IdentityError> {
        if let Ok(id) = Self::unlock(bundle.primary.as_bytes(), passphrase) {
            return Ok(id);
        }
        if let Some(decoy) = &bundle.decoy {
            if let Ok(id) = Self::unlock(decoy.as_bytes(), passphrase) {
                return Ok(id);
            }
        }
        Err(IdentityError::DecryptionFailed)
    }

    /// Derive a domain-separated 32-byte sub-seed via `HKDF-SHA3-512`.
    pub fn derive_domain_seed(&self, domain: SubkeyDomain) -> Result<[u8; 32], IdentityError> {
        let label = domain.as_label();
        let mut out = [0u8; 32];
        hkdf_sha3_512(&self.seed, Some(b"origin-identity-hkdf-v1"), label.as_bytes(), &mut out)
            .map_err(|e| IdentityError::DerivationFailed(e.to_string()))?;
        Ok(out)
    }

    /// Derive signing keys (`Ed25519 + Falcon-1024` plus zero-lattice Ed448
    /// in the hybrid bundle, `SLH-DSA-128f`, and compact `SLH-DSA-128s`) for `domain`.
    pub fn derive_signing_keys(
        &self,
        domain: SubkeyDomain,
    ) -> Result<DerivedSigningKeys, IdentityError> {
        let domain_label = domain.as_label();
        let mut domain_seed = self.derive_domain_seed(domain)?;

        let hybrid = HybridSigningKeyBundle::from_seed(&domain_seed, &domain_label)
            .map_err(|e| IdentityError::DerivationFailed(format!("hybrid sig keygen: {e:?}")))?;

        let mut slh_f_seed = [0u8; 32];
        let mut slh_s_seed = [0u8; 32];
        hkdf_sha3_512(&domain_seed, None, b"origin-identity/slh-128f", &mut slh_f_seed)
            .map_err(|e| IdentityError::DerivationFailed(e.to_string()))?;
        hkdf_sha3_512(&domain_seed, None, b"origin-identity/slh-128s", &mut slh_s_seed)
            .map_err(|e| IdentityError::DerivationFailed(e.to_string()))?;

        let (slh_128f_pk, slh_128f_sk) = slhdsa::generate_keypair_from_seed(&slh_f_seed)
            .map_err(|e| IdentityError::DerivationFailed(format!("slh-128f keygen: {e:?}")))?;
        let (slh_128s_pk, slh_128s_sk) = slhdsa::generate_keypair_128s_from_seed(&slh_s_seed)
            .map_err(|e| IdentityError::DerivationFailed(format!("slh-128s keygen: {e:?}")))?;

        domain_seed.zeroize();
        slh_f_seed.zeroize();
        slh_s_seed.zeroize();

        Ok(DerivedSigningKeys {
            domain_label,
            hybrid,
            slh_128f_pk,
            slh_128f_sk,
            slh_128s_pk,
            slh_128s_sk,
        })
    }

    /// Derive hybrid (`Suite 0x0001`) and post-lattice (`Suite 0x0004`) KEM keys
    /// for `domain`.
    pub fn derive_kem_keys(&self, domain: SubkeyDomain) -> Result<DerivedKemKeys, IdentityError> {
        let domain_label = domain.as_label();
        let mut domain_seed = self.derive_domain_seed(domain)?;

        let mut kem1_seed = [0u8; 32];
        let mut kem4_seed = [0u8; 32];
        hkdf_sha3_512(&domain_seed, None, b"origin-identity/kem-0001", &mut kem1_seed)
            .map_err(|e| IdentityError::DerivationFailed(e.to_string()))?;
        hkdf_sha3_512(&domain_seed, None, b"origin-identity/kem-0004", &mut kem4_seed)
            .map_err(|e| IdentityError::DerivationFailed(e.to_string()))?;

        let (suite_0001_pk, suite_0001_sk) = X25519NtruKem::generate_keypair_from_seed(&kem1_seed)
            .map_err(|e| IdentityError::DerivationFailed(format!("kem 0x0001 keygen: {e:?}")))?;
        let (suite_0004_pk, suite_0004_sk) =
            X25519NtruHqcKem::generate_keypair_from_seed(&kem4_seed)
                .map_err(|e| IdentityError::DerivationFailed(format!("kem 0x0004 keygen: {e:?}")))?;

        domain_seed.zeroize();
        kem1_seed.zeroize();
        kem4_seed.zeroize();

        Ok(DerivedKemKeys {
            domain_label,
            suite_0001_pk,
            suite_0001_sk,
            suite_0004_pk,
            suite_0004_sk,
        })
    }

    /// Expose the raw 32-byte master seed strictly for transferring custody
    /// to an isolated local `OACP-1` session daemon (`origin unlock`).
    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Derive the deterministic `OIP-1` 16-digit Mullvad-style account identifier.
    pub fn derive_account(&self) -> Result<AccountNumber, IdentityError> {
        let mut seed = self.derive_domain_seed(SubkeyDomain::Account)?;
        let mut first_16 = [0u8; 16];
        first_16.copy_from_slice(&seed[..16]);
        seed.zeroize();
        let n = u128::from_be_bytes(first_16) % 10_000_000_000_000_000u128;
        first_16.zeroize();
        Ok(AccountNumber {
            digits: Zeroizing::new(format!("{n:016}")),
        })
    }

    /// Stable public identity fingerprint derived from a domain-separated
    /// subkey digest (never exposes raw master seed material).
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut tag_key = [0u8; 32];
        let _ = hkdf_sha3_512(
            &self.seed,
            Some(FINGERPRINT_LABEL),
            b"origin-identity/public-fp",
            &mut tag_key,
        );
        let mut hasher = Sha3_256::new();
        hasher.update(FINGERPRINT_LABEL);
        hasher.update(tag_key);
        tag_key.zeroize();
        hasher.finalize().into()
    }

    /// Export `total` Reed-Solomon recovery shards where any `threshold` shards
    /// reconstruct this identity cleanly.
    pub fn export_shards(
        &self,
        threshold: u8,
        total: u8,
    ) -> Result<Vec<RecoveryShard>, IdentityError> {
        validate_shard_params(threshold, total)?;
        let parity = total - threshold;
        let codec = ReedSolomonCodec::new(threshold as usize, parity as usize);
        let raw_shards = codec
            .encode_shards(&self.seed)
            .map_err(|e| IdentityError::InvalidShard(e.to_string()))?;

        let commitment = shard_commitment(&self.seed, threshold, total);
        let shards = raw_shards
            .into_iter()
            .enumerate()
            .map(|(i, data)| RecoveryShard {
                version: SHARD_VERSION,
                index: i as u8,
                threshold,
                total,
                commitment,
                data,
            })
            .collect();
        Ok(shards)
    }

    /// Reconstruct an [`UnlockedIdentity`] from any `threshold` valid shards.
    pub fn recover_from_shards(shards: &[RecoveryShard]) -> Result<Self, IdentityError> {
        let first = shards
            .first()
            .ok_or(IdentityError::InsufficientShards { have: 0, need: 2 })?;
        validate_shard_params(first.threshold, first.total)?;
        let threshold = first.threshold as usize;
        let total = first.total as usize;
        let commitment = first.commitment;

        if shards.len() < threshold {
            return Err(IdentityError::InsufficientShards {
                have: shards.len(),
                need: threshold,
            });
        }

        let shard_len = first.data.len();
        let mut slots: Vec<Option<Vec<u8>>> = vec![None; total];
        let mut seen = BTreeSet::new();

        for s in shards {
            if s.version != SHARD_VERSION
                || s.threshold != first.threshold
                || s.total != first.total
                || s.commitment != commitment
                || s.data.len() != shard_len
            {
                return Err(IdentityError::InvalidShard(
                    "shard metadata or commitment mismatch".into(),
                ));
            }
            if (s.index as usize) >= total {
                return Err(IdentityError::InvalidShard(format!(
                    "shard index {} >= total {total}",
                    s.index
                )));
            }
            if !seen.insert(s.index) {
                return Err(IdentityError::InvalidShard(format!(
                    "duplicate shard index {}",
                    s.index
                )));
            }
            slots[s.index as usize] = Some(s.data.clone());
        }

        let codec = ReedSolomonCodec::new(threshold, total - threshold);
        let mut recovered = codec
            .decode_shards(&slots, 32)
            .map_err(|e| IdentityError::InvalidShard(e.to_string()))?;
        if recovered.len() != 32 {
            recovered.zeroize();
            return Err(IdentityError::InvalidShard(
                "decoded seed length mismatch".into(),
            ));
        }

        let mut seed = [0u8; 32];
        seed.copy_from_slice(&recovered);
        recovered.zeroize();

        let recomputed = shard_commitment(&seed, first.threshold, first.total);
        if recomputed != commitment {
            seed.zeroize();
            return Err(IdentityError::InvalidShard(
                "shard commitment verification failed (corrupted or forged shard)".into(),
            ));
        }

        Ok(Self { seed })
    }
}

fn validate_shard_params(threshold: u8, total: u8) -> Result<(), IdentityError> {
    if threshold < 2 || threshold > total || total > MAX_SHARDS {
        return Err(IdentityError::InvalidShard(format!(
            "invalid shard parameters: threshold={threshold}, total={total} (require 2 <= threshold <= total <= {MAX_SHARDS})"
        )));
    }
    Ok(())
}

fn shard_commitment(seed: &[u8; 32], threshold: u8, total: u8) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SHARD_COMMIT_LABEL);
    hasher.update(&[threshold, total]);
    hasher.update(seed);
    *hasher.finalize().as_bytes()
}

fn hex_prefix(bytes: &[u8; 32]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}..", bytes[0], bytes[1], bytes[2], bytes[3])
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn test_seed(tag: u8) -> [u8; 32] {
        *blake3::hash(&[b"origin-identity-test-seed".as_slice(), &[tag]].concat()).as_bytes()
    }

    #[test]
    fn entropy_gate_rejects_zeros_and_accepts_good_seed() {
        assert!(matches!(
            UnlockedIdentity::from_entropy([0u8; 32]).unwrap_err(),
            IdentityError::LowEntropy(_)
        ));
        assert!(matches!(
            UnlockedIdentity::from_entropy([0xAAu8; 32]).unwrap_err(),
            IdentityError::LowEntropy(_)
        ));
        let sequential: [u8; 32] = std::array::from_fn(|i| i as u8);
        assert!(matches!(
            UnlockedIdentity::from_entropy(sequential).unwrap_err(),
            IdentityError::LowEntropy(_)
        ));

        let good = test_seed(1);
        let id = UnlockedIdentity::from_entropy(good).unwrap();
        assert_eq!(id.fingerprint().len(), 32);
    }

    #[test]
    fn vault_roundtrip_and_wrong_passphrase() {
        let id = UnlockedIdentity::from_entropy(test_seed(2)).unwrap();
        let blob = id.create_vault(b"correct horse battery", KdfTier::Nano).unwrap();
        assert_eq!(blob.format_version(), Some(2));

        let opened = UnlockedIdentity::unlock(blob.as_bytes(), b"correct horse battery").unwrap();
        assert_eq!(opened.fingerprint(), id.fingerprint());

        let err = UnlockedIdentity::unlock(blob.as_bytes(), b"wrong pass").unwrap_err();
        assert_eq!(err, IdentityError::DecryptionFailed);
    }

    #[test]
    fn decoy_bundle_routes_both_identities_cleanly() {
        let real = UnlockedIdentity::from_entropy(test_seed(3)).unwrap();
        let decoy = UnlockedIdentity::from_entropy(test_seed(4)).unwrap();
        assert_ne!(real.fingerprint(), decoy.fingerprint());

        let bundle = UnlockedIdentity::create_bundle_with_decoy(
            &real,
            b"real-passphrase",
            &decoy,
            b"decoy-passphrase",
            KdfTier::Nano,
        )
        .unwrap();
        let wire = bundle.to_bytes();
        let decoded = VaultBundle::from_bytes(&wire).unwrap();

        let opened_real = UnlockedIdentity::unlock_bundle(&decoded, b"real-passphrase").unwrap();
        assert_eq!(opened_real.fingerprint(), real.fingerprint());

        let opened_decoy = UnlockedIdentity::unlock_bundle(&decoded, b"decoy-passphrase").unwrap();
        assert_eq!(opened_decoy.fingerprint(), decoy.fingerprint());

        assert_eq!(
            UnlockedIdentity::unlock_bundle(&decoded, b"bad").unwrap_err(),
            IdentityError::DecryptionFailed
        );
    }

    #[test]
    fn domain_subkeys_are_isolated_across_apps() {
        let id = UnlockedIdentity::from_entropy(test_seed(5)).unwrap();
        let notary = id.derive_domain_seed(SubkeyDomain::Notary).unwrap();
        let seal = id.derive_domain_seed(SubkeyDomain::Seal).unwrap();
        let arca = id.derive_domain_seed(SubkeyDomain::Arca).unwrap();
        let vallum = id.derive_domain_seed(SubkeyDomain::Vallum).unwrap();
        let cbom = id.derive_domain_seed(SubkeyDomain::Cbom).unwrap();
        let account = id.derive_domain_seed(SubkeyDomain::Account).unwrap();
        let memory = id.derive_domain_seed(SubkeyDomain::Memory).unwrap();
        let pass = id.derive_domain_seed(SubkeyDomain::Pass).unwrap();
        let contacts = id.derive_domain_seed(SubkeyDomain::Contacts).unwrap();
        let ssh = id.derive_domain_seed(SubkeyDomain::Ssh).unwrap();

        let uniq: BTreeSet<[u8; 32]> = [
            notary, seal, arca, vallum, cbom, account, memory, pass, contacts, ssh,
        ]
        .into_iter()
        .collect();
        assert_eq!(uniq.len(), 10);

        let kem = id.derive_kem_keys(SubkeyDomain::Seal).unwrap();
        let sig = id.derive_signing_keys(SubkeyDomain::Notary).unwrap();
        assert_ne!(
            kem.suite_0004_pk.x25519,
            sig.hybrid.ed25519_pk().to_bytes()
        );
    }

    #[test]
    fn account_number_is_deterministic_grouped_and_decoy_isolated() {
        let primary = UnlockedIdentity::from_seed_unchecked([0x55u8; 32]);
        let decoy = UnlockedIdentity::from_seed_unchecked([0x66u8; 32]);

        let a1 = primary.derive_account().unwrap();
        let a2 = primary.derive_account().unwrap();
        let d = decoy.derive_account().unwrap();

        assert_eq!(a1.compact().len(), 16);
        assert!(a1.compact().chars().all(|c| c.is_ascii_digit()));
        assert_eq!(a1.grouped().len(), 19);
        assert_eq!(a1.grouped().replace(' ', ""), a1.compact());
        assert_eq!(a1.compact(), a2.compact());
        assert_eq!(a1.service_hash_hex(), a2.service_hash_hex());
        assert_eq!(a1.service_hash_hex().len(), 64);
        assert_ne!(a1.compact(), d.compact());
        assert_ne!(a1.service_hash_hex(), d.service_hash_hex());
        assert_eq!(format!("{a1:?}"), "AccountNumber([REDACTED])");
    }

    #[test]
    fn shards_recover_from_any_k_of_n_and_reject_tamper() {
        let id = UnlockedIdentity::from_entropy(test_seed(6)).unwrap();
        let shards = id.export_shards(3, 5).unwrap();
        assert_eq!(shards.len(), 5);

        // Wire roundtrip on subset [0, 2, 4]
        let subset: Vec<RecoveryShard> = [0, 2, 4]
            .into_iter()
            .map(|i| RecoveryShard::from_bytes(&shards[i].to_bytes()).unwrap())
            .collect();
        let recovered = UnlockedIdentity::recover_from_shards(&subset).unwrap();
        assert_eq!(recovered.fingerprint(), id.fingerprint());

        // Insufficient shards
        assert!(matches!(
            UnlockedIdentity::recover_from_shards(&shards[..2]).unwrap_err(),
            IdentityError::InsufficientShards { have: 2, need: 3 }
        ));

        // Corrupt a parity shard -> commitment verification catches forgery
        let mut tampered = shards[4].clone();
        tampered.data[0] ^= 0xFF;
        let bad_subset = vec![shards[0].clone(), shards[1].clone(), tampered];
        assert!(matches!(
            UnlockedIdentity::recover_from_shards(&bad_subset).unwrap_err(),
            IdentityError::InvalidShard(_)
        ));
    }

    proptest! {
        #[test]
        fn any_three_shards_recover_seed(
            seed in any::<[u8; 32]>(),
            a in 0usize..5,
            b in 0usize..5,
            c in 0usize..5,
        ) {
            prop_assume!(a != b && b != c && a != c);
            let id = UnlockedIdentity::from_seed_unchecked(seed);
            let shards = id.export_shards(3, 5).unwrap();
            let subset = vec![shards[a].clone(), shards[b].clone(), shards[c].clone()];
            let recovered = UnlockedIdentity::recover_from_shards(&subset).unwrap();
            prop_assert_eq!(recovered.fingerprint(), id.fingerprint());
        }
    }
}
