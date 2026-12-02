// SPDX-License-Identifier: Apache-2.0

//! `origin-pass` — Human-only encrypted password & 2FA/TOTP vault (`OGPV` v1)
//! and encrypted petname contacts book (`OGCV` v1).
//!
//! Strictly isolated from `origin-guard` (`SubkeyDomain::Pass` /
//! `SubkeyDomain::Contacts` vs `SubkeyDomain::Arca`) so AI agent MCP/proxy
//! capabilities can never read human passwords, TOTP secrets, or SSH keys.

#![forbid(unsafe_code)]

pub mod bitwarden;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use origin_crypto_sdk::chacha20_blake3::ChaCha20Blake3;
use origin_crypto_sdk::drbg::otp::{base32_decode, format_code, totp, HashAlgorithm};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use bitwarden::{import_bitwarden_cli_lists, import_bitwarden_json, BitwardenImportSummary};

const OGPV_MAGIC: &[u8; 4] = b"OGPV";
const OGPV_VERSION_V1: u8 = 0x01;
const OGPV_VERSION_V2: u8 = 0x02;
const OGPV_AAD_V1: &[u8] = b"origin-pass-vault-v1";

const OGCV_MAGIC: &[u8; 4] = b"OGCV";
const OGCV_VERSION_V2: u8 = 0x02;
const OGCV_AAD_V1: &[u8] = b"origin-contacts-vault-v1";

const NONCE_LEN: usize = 24;
const MAX_SLOTS: usize = 8;

/// Errors returned by [`PassVault`], [`ContactsBook`], or CSV/password helpers.
#[derive(Debug)]
pub enum PassError {
    InvalidInput(String),
    NotFound(String),
    Crypto(String),
    Vault(String),
}

impl fmt::Display for PassError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::NotFound(m) => write!(f, "entry not found: {m}"),
            Self::Crypto(m) => write!(f, "cryptographic error: {m}"),
            Self::Vault(m) => write!(f, "vault error: {m}"),
        }
    }
}

impl std::error::Error for PassError {}

// ── Shared multi-slot AEAD container helpers ─────────────────────────────

#[derive(Clone)]
struct EncryptedSlot {
    slot_ver: u8,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

fn slot_aad_v2(magic: &[u8; 4], slot_index: usize, key: &[u8; 32]) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key("origin/slot-key-id/v2");
    hasher.update(key);
    let key_id = hasher.finalize();
    let idx_be = (slot_index as u16).to_be_bytes();
    let mut aad = Vec::with_capacity(4 + 1 + 2 + 16);
    aad.extend_from_slice(magic);
    aad.push(OGPV_VERSION_V2);
    aad.extend_from_slice(&idx_be);
    aad.extend_from_slice(&key_id.as_bytes()[..16]);
    aad
}

fn decrypt_slot_bytes(
    slot: &EncryptedSlot,
    slot_index: usize,
    key: &[u8; 32],
    magic: &[u8; 4],
    legacy_aad: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let pt = match slot.slot_ver {
        OGPV_VERSION_V2 => {
            let aad = slot_aad_v2(magic, slot_index, key);
            ChaCha20Blake3::decrypt(key, &slot.nonce, &slot.ciphertext, &aad).ok()?
        }
        OGPV_VERSION_V1 => {
            ChaCha20Blake3::decrypt(key, &slot.nonce, &slot.ciphertext, legacy_aad).ok()?
        }
        _ => return None,
    };
    Some(Zeroizing::new(pt))
}

fn parse_slots(
    raw: &[u8],
    magic: &[u8; 4],
    kind_label: &str,
) -> Result<(u8, Vec<EncryptedSlot>), PassError> {
    if raw.len() < 6 || &raw[..4] != magic {
        return Err(PassError::Vault(format!(
            "bad {kind_label} magic (expected {})",
            String::from_utf8_lossy(magic)
        )));
    }
    let container_ver = raw[4];
    if container_ver != OGPV_VERSION_V1 && container_ver != OGPV_VERSION_V2 {
        return Err(PassError::Vault(format!(
            "unsupported {kind_label} version {container_ver}"
        )));
    }
    let count = raw[5] as usize;
    if count > MAX_SLOTS {
        return Err(PassError::Vault(format!("invalid {kind_label} slot count")));
    }
    let mut cur = 6usize;
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        if cur + 4 > raw.len() {
            return Err(PassError::Vault(format!("truncated {kind_label} slot length")));
        }
        let slot_len = u32::from_be_bytes([raw[cur], raw[cur + 1], raw[cur + 2], raw[cur + 3]])
            as usize;
        cur += 4;
        if container_ver == OGPV_VERSION_V1 {
            if slot_len < NONCE_LEN + 16 || cur + slot_len > raw.len() {
                return Err(PassError::Vault(format!("truncated or invalid {kind_label} slot")));
            }
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&raw[cur..cur + NONCE_LEN]);
            let ciphertext = raw[cur + NONCE_LEN..cur + slot_len].to_vec();
            cur += slot_len;
            slots.push(EncryptedSlot {
                slot_ver: OGPV_VERSION_V1,
                nonce,
                ciphertext,
            });
        } else {
            if slot_len < 1 + NONCE_LEN + 16 || cur + slot_len > raw.len() {
                return Err(PassError::Vault(format!("truncated or invalid {kind_label} slot")));
            }
            let slot_ver = raw[cur];
            if slot_ver != OGPV_VERSION_V1 && slot_ver != OGPV_VERSION_V2 {
                return Err(PassError::Vault(format!(
                    "unsupported {kind_label} slot version {slot_ver}"
                )));
            }
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&raw[cur + 1..cur + 1 + NONCE_LEN]);
            let ciphertext = raw[cur + 1 + NONCE_LEN..cur + slot_len].to_vec();
            cur += slot_len;
            slots.push(EncryptedSlot {
                slot_ver,
                nonce,
                ciphertext,
            });
        }
    }
    if cur != raw.len() {
        return Err(PassError::Vault(format!("trailing bytes in {kind_label}")));
    }
    Ok((container_ver, slots))
}

fn encode_slots(magic: &[u8; 4], slots: &[EncryptedSlot]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(magic);
    out.push(OGPV_VERSION_V2);
    out.push(slots.len() as u8);
    for slot in slots {
        let slot_len = (1 + NONCE_LEN + slot.ciphertext.len()) as u32;
        out.extend_from_slice(&slot_len.to_be_bytes());
        out.push(slot.slot_ver);
        out.extend_from_slice(&slot.nonce);
        out.extend_from_slice(&slot.ciphertext);
    }
    out
}

trait RevisionedContainer: Sized {
    fn revision(&self) -> u64;
    fn with_revision(&self, rev: u64) -> Self;
}

fn load_slot<T: for<'de> Deserialize<'de> + Default>(
    raw: &[u8],
    key: &[u8; 32],
    magic: &[u8; 4],
    legacy_aad: &[u8],
    kind_label: &str,
) -> Result<T, PassError> {
    let (_, slots) = parse_slots(raw, magic, kind_label)?;
    for (idx, slot) in slots.iter().enumerate() {
        if let Some(pt) = decrypt_slot_bytes(slot, idx, key, magic, legacy_aad) {
            let val: T = serde_json::from_slice(&pt).map_err(|e| {
                PassError::Vault(format!("corrupt {kind_label} JSON: {e}"))
            })?;
            return Ok(val);
        }
    }
    Ok(T::default())
}

fn save_slot<T: Serialize + for<'de> Deserialize<'de> + RevisionedContainer>(
    val: &T,
    existing: Option<&[u8]>,
    key: &[u8; 32],
    magic: &[u8; 4],
    legacy_aad: &[u8],
    kind_label: &str,
) -> Result<Vec<u8>, PassError> {
    let mut slots = match existing {
        Some(bytes) if !bytes.is_empty() => parse_slots(bytes, magic, kind_label)?.1,
        _ => Vec::new(),
    };

    let mut matched_idx = None;
    let mut prev_rev = None;
    for (idx, slot) in slots.iter().enumerate() {
        if let Some(pt) = decrypt_slot_bytes(slot, idx, key, magic, legacy_aad) {
            let prev: T = serde_json::from_slice(&pt).map_err(|e| {
                PassError::Vault(format!("corrupt {kind_label} JSON: {e}"))
            })?;
            matched_idx = Some(idx);
            prev_rev = Some(prev.revision());
            break;
        }
    }

    let next_rev = if let Some(prev) = prev_rev {
        if val.revision() < prev {
            return Err(PassError::Vault(format!(
                "stale {kind_label} revision {} is older than on-disk revision {prev}",
                val.revision()
            )));
        }
        val.revision().max(prev).saturating_add(1)
    } else {
        val.revision().max(1)
    };

    let target_idx = match matched_idx {
        Some(idx) => idx,
        None => {
            if slots.len() >= MAX_SLOTS {
                return Err(PassError::Vault(format!(
                    "{kind_label} exceeds maximum slot count ({MAX_SLOTS})"
                )));
            }
            slots.len()
        }
    };

    let to_save = val.with_revision(next_rev);
    let pt = Zeroizing::new(
        serde_json::to_vec(&to_save)
            .map_err(|e| PassError::Vault(format!("serializing {kind_label}: {e}")))?,
    );
    let mut nonce = [0u8; NONCE_LEN];
    origin_crypto_sdk::fill_random(&mut nonce)
        .map_err(|e| PassError::Crypto(format!("CSPRNG failure: {e}")))?;
    let aad = slot_aad_v2(magic, target_idx, key);
    let ct = ChaCha20Blake3::encrypt(key, &nonce, &pt, &aad)
        .map_err(|e| PassError::Crypto(format!("encrypting {kind_label}: {e:?}")))?;

    let new_slot = EncryptedSlot {
        slot_ver: OGPV_VERSION_V2,
        nonce,
        ciphertext: ct,
    };

    if let Some(idx) = matched_idx {
        slots[idx] = new_slot;
    } else {
        slots.push(new_slot);
    }

    Ok(encode_slots(magic, &slots))
}

// ── Password & TOTP Vault (OGPV v1) ──────────────────────────────────────

pub(crate) mod serde_zeroizing {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(val: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(val.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(d).map(Zeroizing::new)
    }
}

pub(crate) mod serde_opt_zeroizing {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(
        val: &Option<Zeroizing<String>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            Some(v) => s.serialize_some(v.as_str()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Zeroizing<String>>, D::Error> {
        Option::<String>::deserialize(d).map(|opt| opt.map(Zeroizing::new))
    }
}

/// Type of item stored in [`PassVault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassItemKind {
    #[default]
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
}

/// Structured custom field inside a vault entry (with optional hidden value).
#[derive(Clone, Serialize, Deserialize)]
pub struct CustomField {
    pub name: String,
    #[serde(default, with = "serde_zeroizing")]
    pub value: Zeroizing<String>,
    #[serde(default)]
    pub hidden: bool,
}

impl fmt::Debug for CustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomField")
            .field("name", &self.name)
            .field("hidden", &self.hidden)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Payment card entry fields (`Bitwarden type = 3`).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct CardDetails {
    #[serde(default)]
    pub cardholder_name: String,
    #[serde(default)]
    pub brand: String,
    #[serde(default, with = "serde_zeroizing")]
    pub number: Zeroizing<String>,
    #[serde(default)]
    pub exp_month: String,
    #[serde(default)]
    pub exp_year: String,
    #[serde(default, with = "serde_zeroizing")]
    pub code: Zeroizing<String>,
}

impl fmt::Debug for CardDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardDetails")
            .field("cardholder_name", &self.cardholder_name)
            .field("brand", &self.brand)
            .field("number", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

/// Personal identity profile fields (`Bitwarden type = 4`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityDetails {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub company: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub address1: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub postal_code: String,
    #[serde(default)]
    pub country: String,
}

/// Single credential, secure note, payment card, or identity stored inside [`PassVault`].
#[derive(Clone, Serialize, Deserialize)]
pub struct PassEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: PassItemKind,
    pub name: String,
    #[serde(default)]
    pub username: String,
    #[serde(default, with = "serde_zeroizing")]
    pub password: Zeroizing<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_fields: Vec<CustomField>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_zeroizing"
    )]
    pub totp_secret_b32: Option<Zeroizing<String>>,
    #[serde(default = "default_totp_digits")]
    pub totp_digits: u32,
    #[serde(default = "default_totp_period")]
    pub totp_period: u64,
    #[serde(default = "default_totp_algo")]
    pub totp_algo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<CardDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_bw_id: Option<String>,
    #[serde(default)]
    pub updated_at: u64,
}

impl Default for PassEntry {
    fn default() -> Self {
        Self {
            id: String::new(),
            kind: PassItemKind::Login,
            name: String::new(),
            username: String::new(),
            password: Zeroizing::new(String::new()),
            url: None,
            notes: None,
            folder: None,
            tags: Vec::new(),
            favorite: false,
            uris: Vec::new(),
            custom_fields: Vec::new(),
            totp_secret_b32: None,
            totp_digits: default_totp_digits(),
            totp_period: default_totp_period(),
            totp_algo: default_totp_algo(),
            card: None,
            identity: None,
            source_bw_id: None,
            updated_at: 0,
        }
    }
}

fn default_totp_digits() -> u32 {
    6
}

fn default_totp_period() -> u64 {
    30
}

fn default_totp_algo() -> String {
    "SHA1".to_string()
}

impl fmt::Debug for PassEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassEntry")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("url", &self.url)
            .field("folder", &self.folder)
            .field("favorite", &self.favorite)
            .field("has_totp", &self.totp_secret_b32.is_some())
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Safe metadata listing view (never contains passwords, card secrets, or TOTP shared secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassMetadata {
    pub id: String,
    pub kind: PassItemKind,
    pub name: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub favorite: bool,
    pub has_password: bool,
    pub has_notes: bool,
    pub has_totp: bool,
    pub totp_digits: u32,
    pub totp_period: u64,
    pub custom_field_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_brand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_last4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_email: Option<String>,
    pub password_weak: bool,
    pub password_reused_count: usize,
    pub updated_at: u64,
}

/// Human-only encrypted password & TOTP authenticator store (`$ORIGIN_HOME/pass.ogp`).
#[derive(Clone, Serialize, Deserialize)]
pub struct PassVault {
    pub version: u8,
    #[serde(default)]
    pub revision: u64,
    pub entries: BTreeMap<String, PassEntry>,
}

impl Default for PassVault {
    fn default() -> Self {
        Self {
            version: OGPV_VERSION_V2,
            revision: 0,
            entries: BTreeMap::new(),
        }
    }
}

impl RevisionedContainer for PassVault {
    fn revision(&self) -> u64 {
        self.revision
    }

    fn with_revision(&self, rev: u64) -> Self {
        let mut cloned = self.clone();
        cloned.version = OGPV_VERSION_V2;
        cloned.revision = rev;
        cloned
    }
}

impl fmt::Debug for PassVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassVault")
            .field("version", &self.version)
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl PassVault {
    /// Insert or update a credential/item entry (keyed by `entry.id` when non-empty, else `entry.name`).
    pub fn upsert(&mut self, mut entry: PassEntry) -> Result<(), PassError> {
        let name = entry.name.trim().to_string();
        if name.is_empty() {
            return Err(PassError::InvalidInput("entry name cannot be empty".into()));
        }
        entry.folder = entry
            .folder
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let mut uris: Vec<String> = entry
            .uris
            .drain(..)
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
        if let Some(ref single) = entry.url {
            let trimmed = single.trim().to_string();
            if !trimmed.is_empty() && !uris.iter().any(|u| u == &trimmed) {
                uris.insert(0, trimmed);
            }
        }
        entry.url = uris.first().cloned();
        entry.uris = uris;

        match entry.kind {
            PassItemKind::Login => {
                if entry.password.is_empty()
                    && entry.totp_secret_b32.is_none()
                    && entry.notes.as_deref().is_none_or(|s| s.trim().is_empty())
                    && entry.custom_fields.is_empty()
                {
                    return Err(PassError::InvalidInput(
                        "entry must include a password, TOTP secret, note, or custom field".into(),
                    ));
                }
            }
            PassItemKind::SecureNote | PassItemKind::SshKey => {
                if entry.notes.as_deref().is_none_or(|s| s.trim().is_empty())
                    && entry.custom_fields.is_empty()
                {
                    return Err(PassError::InvalidInput(
                        "note entry must include notes or custom fields".into(),
                    ));
                }
            }
            PassItemKind::Card => {
                if entry.card.is_none() {
                    return Err(PassError::InvalidInput("card entry requires card details".into()));
                }
            }
            PassItemKind::Identity => {
                if entry.identity.is_none() {
                    return Err(PassError::InvalidInput(
                        "identity entry requires identity details".into(),
                    ));
                }
            }
        }

        if let Some(ref b32) = entry.totp_secret_b32 {
            let norm = normalize_base32(b32);
            let raw = base32_decode(&norm)
                .map_err(|e| PassError::InvalidInput(format!("invalid base32 TOTP secret: {e}")))?;
            if raw.is_empty() {
                return Err(PassError::InvalidInput("TOTP secret decoded to empty bytes".into()));
            }
            entry.totp_secret_b32 = Some(Zeroizing::new(norm));
        }
        if !(6..=8).contains(&entry.totp_digits) {
            return Err(PassError::InvalidInput(
                "TOTP digits must be 6, 7, or 8".into(),
            ));
        }
        if entry.totp_period == 0 {
            return Err(PassError::InvalidInput("TOTP period must be > 0".into()));
        }
        let _ = parse_hash_algo(&entry.totp_algo)?;

        entry.name = name.clone();
        let key = {
            let trimmed_id = entry.id.trim();
            if trimmed_id.is_empty() {
                name
            } else {
                trimmed_id.to_string()
            }
        };
        entry.id = key.clone();
        self.entries.insert(key, entry);
        Ok(())
    }

    fn resolve_key(&self, id_or_name: &str) -> Option<String> {
        let q = id_or_name.trim();
        if self.entries.contains_key(q) {
            return Some(q.to_string());
        }
        self.entries
            .iter()
            .find(|(_, e)| e.name == q)
            .map(|(k, _)| k.clone())
    }

    /// Retrieve an entry by `id` (fallback to exact `name`).
    pub fn get(&self, id_or_name: &str) -> Option<&PassEntry> {
        let key = self.resolve_key(id_or_name)?;
        self.entries.get(&key)
    }

    /// Remove an entry by `id` (fallback to exact `name`), returning whether it existed.
    pub fn remove(&mut self, id_or_name: &str) -> bool {
        let Some(key) = self.resolve_key(id_or_name) else {
            return false;
        };
        self.entries.remove(&key).is_some()
    }

    /// Sorted distinct non-empty folder names across all vault entries.
    pub fn folders(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for e in self.entries.values() {
            if let Some(ref f) = e.folder {
                let trimmed = f.trim();
                if !trimmed.is_empty() {
                    set.insert(trimmed.to_string());
                }
            }
        }
        set.into_iter().collect()
    }

    /// Safe metadata view without passwords, card secrets, or TOTP shared secrets.
    pub fn list_meta(&self) -> Vec<PassMetadata> {
        let mut pw_counts: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        for e in self.entries.values() {
            if e.kind == PassItemKind::Login && !e.password.is_empty() {
                let digest = *blake3::hash(e.password.as_bytes()).as_bytes();
                *pw_counts.entry(digest).or_insert(0) += 1;
            }
        }

        let mut list: Vec<PassMetadata> = self
            .entries
            .iter()
            .map(|(key, e)| {
                let id = if e.id.trim().is_empty() {
                    key.clone()
                } else {
                    e.id.clone()
                };
                let mut uris = e.uris.clone();
                if uris.is_empty() {
                    if let Some(ref u) = e.url {
                        uris.push(u.clone());
                    }
                }
                let url = e.url.clone().or_else(|| uris.first().cloned());
                let reused = if e.kind == PassItemKind::Login && !e.password.is_empty() {
                    let digest = *blake3::hash(e.password.as_bytes()).as_bytes();
                    pw_counts.get(&digest).copied().unwrap_or(1).saturating_sub(1)
                } else {
                    0
                };
                let card_brand = e
                    .card
                    .as_ref()
                    .map(|c| c.brand.trim().to_string())
                    .filter(|s| !s.is_empty());
                let card_last4 = e.card.as_ref().and_then(|c| {
                    let digits: String = c.number.chars().filter(|ch| ch.is_ascii_digit()).collect();
                    if digits.len() >= 4 {
                        Some(digits[digits.len() - 4..].to_string())
                    } else {
                        None
                    }
                });
                let identity_email = e
                    .identity
                    .as_ref()
                    .map(|id| id.email.trim().to_string())
                    .filter(|s| !s.is_empty());

                PassMetadata {
                    id,
                    kind: e.kind,
                    name: e.name.clone(),
                    username: e.username.clone(),
                    url,
                    uris,
                    folder: e.folder.clone(),
                    tags: e.tags.clone(),
                    favorite: e.favorite,
                    has_password: !e.password.is_empty(),
                    has_notes: e.notes.as_deref().is_some_and(|n| !n.trim().is_empty()),
                    has_totp: e.totp_secret_b32.is_some(),
                    totp_digits: e.totp_digits,
                    totp_period: e.totp_period,
                    custom_field_count: e.custom_fields.len(),
                    card_brand,
                    card_last4,
                    identity_email,
                    password_weak: e.kind == PassItemKind::Login
                        && !e.password.is_empty()
                        && e.password.len() < 12,
                    password_reused_count: reused,
                    updated_at: e.updated_at,
                }
            })
            .collect();
        list.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.id.cmp(&b.id))
        });
        list
    }

    /// Match login entries against a browser URL or host (`eTLD+1` + exact host priority).
    ///
    /// Shared-hosting/public suffixes (e.g. `github.io`) are **never** transitive: two
    /// different tenants of `*.github.io` are unrelated origins, so matching there is
    /// exact-host-only.
    pub fn match_entries_for_origin<'a>(&'a self, origin_or_host: &str) -> Vec<&'a PassEntry> {
        let Some(target_host) = extract_host(origin_or_host) else {
            return Vec::new();
        };
        let target_on_shared_host = is_shared_host(&target_host);
        let target_etld = etld_plus_one(&target_host);
        let mut ranked: Vec<(u8, &PassEntry)> = Vec::new();
        for entry in self.entries.values() {
            if entry.kind != PassItemKind::Login {
                continue;
            }
            let mut best_rank: Option<u8> = None;
            let mut candidates: Vec<&str> = entry.uris.iter().map(String::as_str).collect();
            if let Some(ref single) = entry.url {
                candidates.push(single.as_str());
            }
            for uri in candidates {
                let Some(entry_host) = extract_host(uri) else {
                    continue;
                };
                if entry_host == target_host {
                    best_rank = Some(0);
                    break;
                }
                // Shared-hosting tenants must never match on eTLD+1 (`evil.github.io` is
                // not `myapp.github.io`). Same guard applies when the *entry* sits on a
                // shared suffix and the target does not.
                if target_on_shared_host
                    || is_shared_host(&entry_host)
                    || etld_plus_one(&entry_host) != target_etld
                {
                    continue;
                }
                best_rank = Some(best_rank.map_or(1, |r| r.min(1)));
            }
            if let Some(rank) = best_rank {
                ranked.push((rank, entry));
            }
        }
        ranked.sort_by(|(ra, ea), (rb, eb)| {
            ra.cmp(rb)
                .then_with(|| eb.favorite.cmp(&ea.favorite))
                .then_with(|| ea.name.to_lowercase().cmp(&eb.name.to_lowercase()))
        });
        ranked.into_iter().map(|(_, e)| e).collect()
    }

    /// Compute the current RFC 6238 TOTP code and remaining validity seconds.
    pub fn totp_code(&self, id_or_name: &str, now_unix_secs: u64) -> Result<(String, u64), PassError> {
        let entry = self
            .get(id_or_name)
            .ok_or_else(|| PassError::NotFound(id_or_name.trim().to_string()))?;
        let Some(ref secret_b32) = entry.totp_secret_b32 else {
            return Err(PassError::InvalidInput(format!(
                "entry '{}' has no TOTP secret configured",
                entry.name
            )));
        };
        totp_code_from_b32(
            secret_b32,
            entry.totp_digits,
            entry.totp_period,
            &entry.totp_algo,
            now_unix_secs,
        )
    }

    /// Current monotonic payload revision number (`0` for unpersisted/legacy v1).
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Decrypt the slot matching `key` in an `OGPV` blob (sibling decoy slots stay invisible).
    pub fn load_from_bytes(raw: &[u8], key: &[u8; 32]) -> Result<Self, PassError> {
        load_slot(raw, key, OGPV_MAGIC, OGPV_AAD_V1, "pass vault")
    }

    /// Decrypt `raw` and enforce that its monotonic `revision` is at least `min_revision`.
    pub fn load_from_bytes_min_revision(
        raw: &[u8],
        key: &[u8; 32],
        min_revision: u64,
    ) -> Result<Self, PassError> {
        let loaded = Self::load_from_bytes(raw, key)?;
        if loaded.revision < min_revision {
            return Err(PassError::Vault(format!(
                "rollback detected in pass vault: revision {} < minimum {min_revision}",
                loaded.revision
            )));
        }
        Ok(loaded)
    }

    /// Encrypt and persist this vault into `existing` `OGPV` bytes (preserving sibling slots).
    pub fn save_into_bytes(
        &self,
        existing: Option<&[u8]>,
        key: &[u8; 32],
    ) -> Result<Vec<u8>, PassError> {
        save_slot(self, existing, key, OGPV_MAGIC, OGPV_AAD_V1, "pass vault")
    }
}

/// Compute an RFC 6238 TOTP code and remaining period seconds directly from Base32 parameters.
pub fn totp_code_from_b32(
    secret_b32: &str,
    digits: u32,
    period: u64,
    algo: &str,
    now_unix_secs: u64,
) -> Result<(String, u64), PassError> {
    if !(6..=8).contains(&digits) {
        return Err(PassError::InvalidInput(
            "TOTP digits must be 6, 7, or 8".into(),
        ));
    }
    let norm = normalize_base32(secret_b32);
    let secret_bytes = Zeroizing::new(
        base32_decode(&norm)
            .map_err(|e| PassError::InvalidInput(format!("invalid base32 TOTP secret: {e}")))?,
    );
    if secret_bytes.is_empty() {
        return Err(PassError::InvalidInput(
            "TOTP secret decoded to empty bytes".into(),
        ));
    }
    let parsed_algo = parse_hash_algo(algo)?;
    let eff_period = period.max(1);
    let code = totp(&secret_bytes, now_unix_secs, eff_period, digits, parsed_algo);
    let remaining = eff_period - (now_unix_secs % eff_period);
    Ok((format_code(code, digits), remaining))
}

/// Zero-key structural inspection of an `OGPV` encrypted password store.
pub fn inspect_pass_header(raw: &[u8]) -> Result<(u8, usize), PassError> {
    let (ver, slots) = parse_slots(raw, OGPV_MAGIC, "pass vault")?;
    Ok((ver, slots.len()))
}

/// Extract lowercase hostname from a URL, origin, or bare host string.
pub fn extract_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// Extract registrable domain (`eTLD+1`) for subdomain matching.
pub fn etld_plus_one(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    let last2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let two_part_tld = matches!(
        last2.as_str(),
        "co.uk" | "org.uk" | "gov.uk" | "ac.uk"
            | "com.au" | "net.au" | "gov.au"
            | "co.jp" | "or.jp" | "ne.jp"
            | "com.br" | "co.in" | "co.nz" | "co.za"
            | "com.cn" | "com.mx" | "com.tr" | "com.tw" | "co.kr"
    );
    if two_part_tld && labels.len() >= 3 {
        labels[labels.len() - 3..].join(".")
    } else {
        last2
    }
}

/// Public hosting suffixes where distinct tenants are distinct trust origins.
/// `eTLD+1` matching is disabled across these (password-manager rule:
/// `evil.github.io` must never receive `myapp.github.io` credentials).
pub const SHARED_HOST_SUFFIXES: &[&str] = &[
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "herokuapp.com",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "web.app",
    "firebaseapp.com",
    "azurewebsites.net",
    "azurestaticapps.net",
    "cloudfront.net",
    "s3.amazonaws.com",
    "s3-website-region.amazonaws.com",
    "workers.dev",
    "fly.dev",
    "onrender.com",
    "repl.co",
    "glitch.me",
    "blogspot.com",
    "githubpreview.dev",
];

/// True when `host` is or lives under a shared-hosting public suffix.
pub fn is_shared_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    SHARED_HOST_SUFFIXES
        .iter()
        .any(|s| h == *s || h.ends_with(&format!(".{s}")))
}

pub(crate) fn normalize_base32(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase()
}

fn parse_hash_algo(s: &str) -> Result<HashAlgorithm, PassError> {
    match s.trim().to_ascii_uppercase().as_str() {
        "" | "SHA1" | "SHA-1" => Ok(HashAlgorithm::Sha1),
        "SHA256" | "SHA-256" => Ok(HashAlgorithm::Sha256),
        "SHA512" | "SHA-512" => Ok(HashAlgorithm::Sha512),
        other => Err(PassError::InvalidInput(format!(
            "unsupported TOTP algorithm '{other}' (expected SHA1 | SHA256 | SHA512)"
        ))),
    }
}

// ── Password Generator ───────────────────────────────────────────────────

/// Generate a high-entropy random password guaranteed to mix character classes.
pub fn generate_password(
    length: usize,
    include_symbols: bool,
) -> Result<Zeroizing<String>, PassError> {
    if !(8..=256).contains(&length) {
        return Err(PassError::InvalidInput(
            "password length must be between 8 and 256 characters".into(),
        ));
    }
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGITS: &[u8] = b"23456789";
    const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}:,.?";

    let mut alphabet = Vec::new();
    alphabet.extend_from_slice(UPPER);
    alphabet.extend_from_slice(LOWER);
    alphabet.extend_from_slice(DIGITS);
    if include_symbols {
        alphabet.extend_from_slice(SYMBOLS);
    }

    let mut classes: Vec<&[u8]> = vec![UPPER, LOWER, DIGITS];
    if include_symbols {
        classes.push(SYMBOLS);
    }

    let mut out = Vec::with_capacity(length);
    for cls in &classes {
        out.push(pick_uniform(cls)?);
    }
    while out.len() < length {
        out.push(pick_uniform(&alphabet)?);
    }

    // Fisher-Yates shuffle using CSPRNG.
    for i in (1..out.len()).rev() {
        let j = uniform_index(i + 1)?;
        out.swap(i, j);
    }

    let s = String::from_utf8(out).map_err(|e| PassError::Crypto(e.to_string()))?;
    Ok(Zeroizing::new(s))
}

fn pick_uniform(pool: &[u8]) -> Result<u8, PassError> {
    let idx = uniform_index(pool.len())?;
    Ok(pool[idx])
}

fn uniform_index(bound: usize) -> Result<usize, PassError> {
    let limit = u32::MAX - (u32::MAX % (bound as u32));
    loop {
        let mut buf = [0u8; 4];
        origin_crypto_sdk::fill_random(&mut buf)
            .map_err(|e| PassError::Crypto(format!("CSPRNG failure: {e}")))?;
        let v = u32::from_le_bytes(buf);
        if v < limit {
            return Ok((v as usize) % bound);
        }
    }
}

// ── Bitwarden & 1Password CSV Import ─────────────────────────────────────

/// Supported third-party password manager CSV formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFormat {
    BitwardenCsv,
    OnePasswordCsv,
}

/// Import entries from Bitwarden (`name,login_username,login_password,login_uri,login_totp,notes`)
/// or 1Password (`Title,Username,Password,URL,Notes,OTPAuth`) CSV exports.
pub fn import_csv(
    format: ImportFormat,
    csv_text: &str,
    now_unix_secs: u64,
) -> Result<Vec<PassEntry>, PassError> {
    let rows = parse_csv_rows(csv_text);
    if rows.is_empty() {
        return Err(PassError::InvalidInput("CSV input is empty".into()));
    }
    let header: Vec<String> = rows[0]
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let idx = |candidates: &[&str]| -> Option<usize> {
        candidates
            .iter()
            .find_map(|c| header.iter().position(|h| h == c))
    };

    let (name_i, user_i, pass_i, url_i, notes_i, totp_i, folder_i, fav_i, type_i) = match format {
        ImportFormat::BitwardenCsv => (
            idx(&["name", "title"]),
            idx(&["login_username", "username"]),
            idx(&["login_password", "password"]),
            idx(&["login_uri", "url"]),
            idx(&["notes"]),
            idx(&["login_totp", "totp", "otpauth"]),
            idx(&["folder"]),
            idx(&["favorite"]),
            idx(&["type"]),
        ),
        ImportFormat::OnePasswordCsv => (
            idx(&["title", "name"]),
            idx(&["username", "login_username"]),
            idx(&["password", "login_password"]),
            idx(&["url", "website", "login_uri"]),
            idx(&["notes", "note"]),
            idx(&["otpauth", "totp", "one-time password"]),
            idx(&["folder"]),
            idx(&["favorite"]),
            idx(&["type"]),
        ),
    };

    let name_col = name_i
        .ok_or_else(|| PassError::InvalidInput("CSV header missing name/title column".into()))?;

    let mut entries = Vec::new();
    let mut used_ids: BTreeSet<String> = BTreeSet::new();
    for row in rows.iter().skip(1) {
        if row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        let get_col = |ci: Option<usize>| -> String {
            ci.and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let name = get_col(Some(name_col));
        if name.is_empty() {
            continue;
        }
        let kind = match get_col(type_i).to_ascii_lowercase().as_str() {
            "note" | "secure_note" | "securenote" => PassItemKind::SecureNote,
            _ => PassItemKind::Login,
        };
        let folder = {
            let f = get_col(folder_i);
            (!f.is_empty() && !f.eq_ignore_ascii_case("no folder")).then_some(f)
        };
        let fav_str = get_col(fav_i).to_ascii_lowercase();
        let favorite = matches!(fav_str.as_str(), "1" | "true" | "yes");
        let username = get_col(user_i);
        let password = get_col(pass_i);
        let url_raw = get_col(url_i);
        let notes_raw = get_col(notes_i);
        let totp_raw = get_col(totp_i);

        let (totp_secret, digits, period, algo) = parse_totp_spec(&totp_raw)?;
        if kind == PassItemKind::Login && password.is_empty() && totp_secret.is_none() {
            continue;
        }
        if kind == PassItemKind::SecureNote && notes_raw.is_empty() {
            continue;
        }

        let mut id = name.clone();
        let mut suffix = 2usize;
        while used_ids.contains(&id) {
            id = format!("{name}#{suffix}");
            suffix += 1;
        }
        used_ids.insert(id.clone());

        let uris = if url_raw.is_empty() {
            Vec::new()
        } else {
            vec![url_raw.clone()]
        };

        entries.push(PassEntry {
            id,
            kind,
            name,
            username,
            password: Zeroizing::new(password),
            url: (!url_raw.is_empty()).then_some(url_raw),
            uris,
            notes: (!notes_raw.is_empty()).then_some(notes_raw),
            folder,
            favorite,
            totp_secret_b32: totp_secret.map(Zeroizing::new),
            totp_digits: digits,
            totp_period: period,
            totp_algo: algo,
            updated_at: now_unix_secs,
            ..Default::default()
        });
    }
    Ok(entries)
}

pub(crate) fn parse_totp_spec(raw: &str) -> Result<(Option<String>, u32, u64, String), PassError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok((None, 6, 30, "SHA1".to_string()));
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let query = trimmed.split_once('?').map(|(_, q)| q).unwrap_or("");
        let mut secret = None;
        let mut digits = 6u32;
        let mut period = 30u64;
        let mut algo = "SHA1".to_string();
        for pair in query.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            match k.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(normalize_base32(v)),
                "digits" => {
                    if let Ok(d) = v.parse::<u32>() {
                        digits = d;
                    }
                }
                "period" => {
                    if let Ok(p) = v.parse::<u64>() {
                        period = p;
                    }
                }
                "algorithm" => algo = v.to_ascii_uppercase(),
                _ => {}
            }
        }
        return Ok((secret, digits, period, algo));
    }
    Ok((Some(normalize_base32(trimmed)), 6, 30, "SHA1".to_string()))
}

fn parse_csv_rows(input: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                other => field.push(other),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

// ── Petname Contacts Book (OGCV v1) ──────────────────────────────────────

/// Verified public identity bundle stored under a human-friendly petname.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactEntry {
    pub name: String,
    pub fingerprint_hex: String,
    pub public_bundle_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub added_at: u64,
}

/// Encrypted multi-slot petname contacts store (`$ORIGIN_HOME/contacts.ogc`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactsBook {
    pub version: u8,
    #[serde(default)]
    pub revision: u64,
    pub contacts: BTreeMap<String, ContactEntry>,
}

impl Default for ContactsBook {
    fn default() -> Self {
        Self {
            version: OGCV_VERSION_V2,
            revision: 0,
            contacts: BTreeMap::new(),
        }
    }
}

impl RevisionedContainer for ContactsBook {
    fn revision(&self) -> u64 {
        self.revision
    }

    fn with_revision(&self, rev: u64) -> Self {
        let mut cloned = self.clone();
        cloned.version = OGCV_VERSION_V2;
        cloned.revision = rev;
        cloned
    }
}

impl ContactsBook {
    /// Insert or update a contact under a unique case-preserving petname.
    pub fn upsert(&mut self, mut entry: ContactEntry) -> Result<(), PassError> {
        let name = entry.name.trim().to_string();
        if name.is_empty() || name.contains('/') || name.contains('\\') {
            return Err(PassError::InvalidInput(
                "contact petname must be non-empty and cannot contain slashes".into(),
            ));
        }
        entry.name = name.clone();
        self.contacts.insert(name, entry);
        Ok(())
    }

    /// Look up a contact by petname.
    pub fn get(&self, name: &str) -> Option<&ContactEntry> {
        self.contacts.get(name.trim())
    }

    /// Remove a contact by petname.
    pub fn remove(&mut self, name: &str) -> bool {
        self.contacts.remove(name.trim()).is_some()
    }

    /// Sorted contact entries.
    pub fn list(&self) -> Vec<&ContactEntry> {
        self.contacts.values().collect()
    }

    /// Current monotonic payload revision number (`0` for unpersisted/legacy v1).
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Decrypt the matching slot inside an `OGCV` container.
    pub fn load_from_bytes(raw: &[u8], key: &[u8; 32]) -> Result<Self, PassError> {
        load_slot(raw, key, OGCV_MAGIC, OGCV_AAD_V1, "contacts book")
    }

    /// Decrypt `raw` and enforce that its monotonic `revision` is at least `min_revision`.
    pub fn load_from_bytes_min_revision(
        raw: &[u8],
        key: &[u8; 32],
        min_revision: u64,
    ) -> Result<Self, PassError> {
        let loaded = Self::load_from_bytes(raw, key)?;
        if loaded.revision < min_revision {
            return Err(PassError::Vault(format!(
                "rollback detected in contacts book: revision {} < minimum {min_revision}",
                loaded.revision
            )));
        }
        Ok(loaded)
    }

    /// Encrypt and persist this contacts book into `existing` `OGCV` bytes.
    pub fn save_into_bytes(
        &self,
        existing: Option<&[u8]>,
        key: &[u8; 32],
    ) -> Result<Vec<u8>, PassError> {
        save_slot(self, existing, key, OGCV_MAGIC, OGCV_AAD_V1, "contacts book")
    }
}

/// Zero-key structural inspection of an `OGCV` encrypted contacts store.
pub fn inspect_contacts_header(raw: &[u8]) -> Result<(u8, usize), PassError> {
    let (ver, slots) = parse_slots(raw, OGCV_MAGIC, "contacts book")?;
    Ok((ver, slots.len()))
}
