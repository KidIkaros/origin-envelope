// SPDX-License-Identifier: Apache-2.0

//! Multi-slot AEAD-encrypted secret store (`OGVS` v1) keyed by `SubkeyDomain::Arca`.
//!
//! Storing independent ChaCha20-BLAKE3 slots in one container allows primary
//! and P2 decoy identities to maintain completely isolated secret namespaces
//! inside the same `~/.origin/secrets.ogv` file without leaking which vault
//! identity owns which secrets.

use std::collections::BTreeMap;

use origin_crypto_sdk::chacha20_blake3::ChaCha20Blake3;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{now_unix_secs, GuardError};

const STORE_MAGIC: &[u8; 4] = b"OGVS";
const STORE_VERSION_V1: u8 = 0x01;
const STORE_VERSION_V2: u8 = 0x02;
const STORE_AAD_V1: &[u8] = b"origin-guard-secrets-v1";
const NONCE_LEN: usize = 24;
const MAX_SLOTS: usize = 8;

/// URI scheme permitted for guarded upstream origins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

/// Strictly validated upstream origin (`scheme://host[:port]`, no paths/userinfo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOrigin {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub canonical: String,
}

impl ParsedOrigin {
    /// Host header value (`host` or `host:port` when non-default).
    pub fn host_header(&self) -> String {
        let default_port = match self.scheme {
            Scheme::Http => 80,
            Scheme::Https => 443,
        };
        let host_fmt = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host_fmt
        } else {
            format!("{host_fmt}:{}", self.port)
        }
    }

    /// TCP connect target (`host:port`).
    pub fn socket_addr_str(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Validate and canonicalize an upstream origin string.
pub fn validate_origin(origin: &str) -> Result<ParsedOrigin, GuardError> {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(GuardError::InvalidInput(
            "upstream origin must not be empty or contain whitespace".into(),
        ));
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (Scheme::Https, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (Scheme::Http, r)
    } else {
        return Err(GuardError::InvalidInput(format!(
            "upstream origin '{trimmed}' must start with https:// or http://"
        )));
    };

    if rest.is_empty() {
        return Err(GuardError::InvalidInput("upstream origin missing host".into()));
    }
    if rest.contains(['@', '/', '?', '#']) {
        return Err(GuardError::InvalidInput(format!(
            "upstream origin '{trimmed}' must be scheme://host[:port] with no path, query, fragment, or userinfo"
        )));
    }

    let default_port = match scheme {
        Scheme::Http => 80u16,
        Scheme::Https => 443u16,
    };

    let (host, port) = if let Some(bracketed) = rest.strip_prefix('[') {
        let end = bracketed.find(']').ok_or_else(|| {
            GuardError::InvalidInput(format!("unclosed IPv6 bracket in '{trimmed}'"))
        })?;
        let h = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let p = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            port_str.parse::<u16>().map_err(|_| {
                GuardError::InvalidInput(format!("invalid port in origin '{trimmed}'"))
            })?
        } else {
            return Err(GuardError::InvalidInput(format!(
                "invalid host/port syntax in '{trimmed}'"
            )));
        };
        (h.to_ascii_lowercase(), p)
    } else if let Some(colon) = rest.rfind(':') {
        let h = &rest[..colon];
        let port_str = &rest[colon + 1..];
        let p = port_str.parse::<u16>().map_err(|_| {
            GuardError::InvalidInput(format!("invalid port in origin '{trimmed}'"))
        })?;
        (h.to_ascii_lowercase(), p)
    } else {
        (rest.to_ascii_lowercase(), default_port)
    };

    if host.is_empty() || port == 0 {
        return Err(GuardError::InvalidInput(format!(
            "invalid host or port in origin '{trimmed}'"
        )));
    }

    let scheme_str = match scheme {
        Scheme::Http => "http",
        Scheme::Https => "https",
    };
    let canonical = if port == default_port {
        let host_disp = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        format!("{scheme_str}://{host_disp}")
    } else {
        let host_disp = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        format!("{scheme_str}://{host_disp}:{port}")
    };

    Ok(ParsedOrigin {
        scheme,
        host,
        port,
        canonical,
    })
}

/// Validate a logical secret name (URL path segment & env-safe identifier).
pub fn validate_secret_name(name: &str) -> Result<(), GuardError> {
    if name.is_empty() || name.len() > 64 {
        return Err(GuardError::InvalidInput(
            "secret name must be 1..=64 characters".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || name == "."
        || name == ".."
        || name.contains("..")
    {
        return Err(GuardError::InvalidInput(format!(
            "invalid secret name '{name}': use ASCII alphanumeric, '_', '-', or single '.'"
        )));
    }
    Ok(())
}

/// Validate an env-var name destined for a wrapped agent's environment.
///
/// Stricter than [`validate_secret_name`]: additionally rejects names that would
/// shadow the runtime, loader, shell, or Origin Guard's own injection namespace
/// (`cmd.env_remove` on `PATH`/`LD_PRELOAD`/`NODE_OPTIONS`/… lets a secret-store
/// entry break or hijack every guarded child process).
pub fn validate_env_var_name(env_var: &str) -> Result<(), GuardError> {
    validate_secret_name(env_var)?;
    const FORBIDDEN_ENV_VARS: &[&str] = &[
        "PATH",
        "HOME",
        "SHELL",
        "IFS",
        "ENV",
        "BASH_ENV",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "RUBYOPT",
        "PERL5OPT",
        "ORIGIN_PASSPHRASE",
        "ORIGIN_DECOY_PASSPHRASE",
        "ORIGIN_SECRET_VALUE",
    ];
    if FORBIDDEN_ENV_VARS.contains(&env_var)
        || env_var.starts_with("ORIGIN_GUARD_")
        || env_var.starts_with("LD_")
        || env_var.starts_with("DYLD_")
    {
        return Err(GuardError::InvalidInput(format!(
            "env var '{env_var}' is reserved and cannot guard a secret"
        )));
    }
    Ok(())
}

/// Stored secret record held in zeroized memory.
#[derive(Clone)]
pub struct SecretEntry {
    pub name: String,
    pub value: Zeroizing<String>,
    pub allowed_origins: Vec<String>,
    pub default_env_var: Option<String>,
    pub default_base_url_env: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl std::fmt::Debug for SecretEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretEntry")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("allowed_origins", &self.allowed_origins)
            .field("default_env_var", &self.default_env_var)
            .field("default_base_url_env", &self.default_base_url_env)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct WireSecretEntry {
    name: String,
    value: String,
    allowed_origins: Vec<String>,
    #[serde(default)]
    default_env_var: Option<String>,
    #[serde(default)]
    default_base_url_env: Option<String>,
    created_at: u64,
    updated_at: u64,
}

impl Drop for WireSecretEntry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct WireStorePayload {
    version: u8,
    #[serde(default)]
    revision: u64,
    entries: Vec<WireSecretEntry>,
}

/// Encrypted secrets collection unlocked by an identity's `Arca` domain subkey.
#[derive(Default, Clone, Debug)]
pub struct SecretStore {
    revision: u64,
    entries: BTreeMap<String, SecretEntry>,
}

impl SecretStore {
    /// Current monotonic payload revision number (`0` for unpersisted/legacy v1).
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn get(&self, name: &str) -> Option<&SecretEntry> {
        self.entries.get(name)
    }

    pub fn list(&self) -> impl Iterator<Item = &SecretEntry> {
        self.entries.values()
    }

    /// Insert or update a secret entry, normalizing and validating its origin.
    pub fn upsert(
        &mut self,
        name: impl Into<String>,
        value: Zeroizing<String>,
        upstream_origin: &str,
        default_env_var: Option<String>,
        default_base_url_env: Option<String>,
    ) -> Result<(), GuardError> {
        let name = name.into();
        validate_secret_name(&name)?;
        if value.is_empty() {
            return Err(GuardError::InvalidInput("secret value cannot be empty".into()));
        }
        let parsed = validate_origin(upstream_origin)?;
        let now = now_unix_secs();
        let created_at = self.entries.get(&name).map_or(now, |e| e.created_at);
        self.entries.insert(
            name.clone(),
            SecretEntry {
                name,
                value,
                allowed_origins: vec![parsed.canonical],
                default_env_var,
                default_base_url_env,
                created_at,
                updated_at: now,
            },
        );
        Ok(())
    }

    /// Remove a secret by name. Returns `true` if it existed.
    pub fn remove(&mut self, name: &str) -> bool {
        self.entries.remove(name).is_some()
    }

    /// Load the slot decrypted by `key` from an `OGVS` container.
    ///
    /// If the file contains slots belonging to other identities (e.g. a
    /// primary vs. P2 decoy vault) and none decrypt under `key`, an empty
    /// `SecretStore` is returned cleanly.
    pub fn load_from_bytes(raw: &[u8], key: &[u8; 32]) -> Result<Self, GuardError> {
        let (_, slots) = parse_slots(raw)?;
        for (idx, slot) in slots.iter().enumerate() {
            if let Some(pt) = decrypt_slot_bytes(slot, idx, key) {
                let wire: WireStorePayload = serde_json::from_slice(&pt).map_err(|e| {
                    GuardError::Vault(format!("corrupt secret slot payload: {e}"))
                })?;
                if wire.version != STORE_VERSION_V1 && wire.version != STORE_VERSION_V2 {
                    return Err(GuardError::Vault(format!(
                        "unsupported secret payload version {}",
                        wire.version
                    )));
                }
                let mut entries = BTreeMap::new();
                for item in wire.entries {
                    entries.insert(
                        item.name.clone(),
                        SecretEntry {
                            name: item.name.clone(),
                            value: Zeroizing::new(item.value.clone()),
                            allowed_origins: item.allowed_origins.clone(),
                            default_env_var: item.default_env_var.clone(),
                            default_base_url_env: item.default_base_url_env.clone(),
                            created_at: item.created_at,
                            updated_at: item.updated_at,
                        },
                    );
                }
                return Ok(Self {
                    revision: wire.revision,
                    entries,
                });
            }
        }
        Ok(Self::default())
    }

    /// Decrypt `raw` and enforce that its monotonic `revision` is at least `min_revision`.
    pub fn load_from_bytes_min_revision(
        raw: &[u8],
        key: &[u8; 32],
        min_revision: u64,
    ) -> Result<Self, GuardError> {
        let store = Self::load_from_bytes(raw, key)?;
        if store.revision < min_revision {
            return Err(GuardError::Vault(format!(
                "rollback detected in secret store: revision {} < minimum {min_revision}",
                store.revision
            )));
        }
        Ok(store)
    }

    /// Encrypt and persist this store into `existing` `OGVS` bytes (or a fresh
    /// container), replacing only the slot owned by `key` and preserving any
    /// unrelated sibling slots verbatim.
    pub fn save_into_bytes(
        &self,
        existing: Option<&[u8]>,
        key: &[u8; 32],
    ) -> Result<Vec<u8>, GuardError> {
        let mut slots = match existing {
            Some(bytes) if !bytes.is_empty() => parse_slots(bytes)?.1,
            _ => Vec::new(),
        };

        let mut matched_idx = None;
        let mut prev_rev = None;
        for (idx, slot) in slots.iter().enumerate() {
            if let Some(pt) = decrypt_slot_bytes(slot, idx, key) {
                let prev: WireStorePayload = serde_json::from_slice(&pt).map_err(|e| {
                    GuardError::Vault(format!("corrupt secret slot payload: {e}"))
                })?;
                matched_idx = Some(idx);
                prev_rev = Some(prev.revision);
                break;
            }
        }

        let next_rev = if let Some(prev) = prev_rev {
            if self.revision < prev {
                return Err(GuardError::Vault(format!(
                    "stale secret store revision {} is older than on-disk revision {prev}",
                    self.revision
                )));
            }
            self.revision.max(prev).saturating_add(1)
        } else {
            self.revision.max(1)
        };

        let target_idx = match matched_idx {
            Some(idx) => idx,
            None => {
                if slots.len() >= MAX_SLOTS {
                    return Err(GuardError::Vault(format!(
                        "secret store exceeds maximum slot count ({MAX_SLOTS})"
                    )));
                }
                slots.len()
            }
        };

        let wire = WireStorePayload {
            version: STORE_VERSION_V2,
            revision: next_rev,
            entries: self
                .entries
                .values()
                .map(|e| WireSecretEntry {
                    name: e.name.clone(),
                    value: (*e.value).clone(),
                    allowed_origins: e.allowed_origins.clone(),
                    default_env_var: e.default_env_var.clone(),
                    default_base_url_env: e.default_base_url_env.clone(),
                    created_at: e.created_at,
                    updated_at: e.updated_at,
                })
                .collect(),
        };

        let pt = Zeroizing::new(
            serde_json::to_vec(&wire)
                .map_err(|e| GuardError::Vault(format!("serializing secrets: {e}")))?,
        );
        let mut nonce = [0u8; NONCE_LEN];
        origin_crypto_sdk::fill_random(&mut nonce)
            .map_err(|e| GuardError::Crypto(format!("CSPRNG failure: {e}")))?;
        let aad = slot_aad_v2(target_idx, key);
        let ct = ChaCha20Blake3::encrypt(key, &nonce, &pt, &aad)
            .map_err(|e| GuardError::Crypto(format!("encrypting secrets: {e:?}")))?;

        let new_slot = EncryptedSlot {
            slot_ver: STORE_VERSION_V2,
            nonce,
            ciphertext: ct,
        };

        if let Some(idx) = matched_idx {
            slots[idx] = new_slot;
        } else {
            slots.push(new_slot);
        }

        Ok(encode_slots(&slots))
    }
}

/// Zero-key structural inspection of an `OGVS` secret store container.
pub fn inspect_store_header(raw: &[u8]) -> Result<(u8, usize), GuardError> {
    let (ver, slots) = parse_slots(raw)?;
    Ok((ver, slots.len()))
}

#[derive(Clone)]
struct EncryptedSlot {
    slot_ver: u8,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

fn slot_aad_v2(slot_index: usize, key: &[u8; 32]) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key("origin/slot-key-id/v2");
    hasher.update(key);
    let key_id = hasher.finalize();
    let idx_be = (slot_index as u16).to_be_bytes();
    let mut aad = Vec::with_capacity(4 + 1 + 2 + 16);
    aad.extend_from_slice(STORE_MAGIC);
    aad.push(STORE_VERSION_V2);
    aad.extend_from_slice(&idx_be);
    aad.extend_from_slice(&key_id.as_bytes()[..16]);
    aad
}

fn decrypt_slot_bytes(
    slot: &EncryptedSlot,
    slot_index: usize,
    key: &[u8; 32],
) -> Option<Zeroizing<Vec<u8>>> {
    let pt = match slot.slot_ver {
        STORE_VERSION_V2 => {
            let aad = slot_aad_v2(slot_index, key);
            ChaCha20Blake3::decrypt(key, &slot.nonce, &slot.ciphertext, &aad).ok()?
        }
        STORE_VERSION_V1 => {
            ChaCha20Blake3::decrypt(key, &slot.nonce, &slot.ciphertext, STORE_AAD_V1).ok()?
        }
        _ => return None,
    };
    Some(Zeroizing::new(pt))
}

fn parse_slots(raw: &[u8]) -> Result<(u8, Vec<EncryptedSlot>), GuardError> {
    if raw.len() < 6 || &raw[..4] != STORE_MAGIC {
        return Err(GuardError::Vault("bad secret store magic (expected OGVS)".into()));
    }
    let container_ver = raw[4];
    if container_ver != STORE_VERSION_V1 && container_ver != STORE_VERSION_V2 {
        return Err(GuardError::Vault(format!(
            "unsupported secret store version {container_ver}"
        )));
    }
    let count = raw[5] as usize;
    if count > MAX_SLOTS {
        return Err(GuardError::Vault("invalid secret store slot count".into()));
    }
    let mut cur = 6usize;
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        if cur + 4 > raw.len() {
            return Err(GuardError::Vault("truncated secret store slot length".into()));
        }
        let slot_len = u32::from_be_bytes([raw[cur], raw[cur + 1], raw[cur + 2], raw[cur + 3]])
            as usize;
        cur += 4;
        if container_ver == STORE_VERSION_V1 {
            if slot_len < NONCE_LEN + 16 || cur + slot_len > raw.len() {
                return Err(GuardError::Vault("truncated or invalid secret store slot".into()));
            }
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&raw[cur..cur + NONCE_LEN]);
            let ciphertext = raw[cur + NONCE_LEN..cur + slot_len].to_vec();
            cur += slot_len;
            slots.push(EncryptedSlot {
                slot_ver: STORE_VERSION_V1,
                nonce,
                ciphertext,
            });
        } else {
            if slot_len < 1 + NONCE_LEN + 16 || cur + slot_len > raw.len() {
                return Err(GuardError::Vault("truncated or invalid secret store slot".into()));
            }
            let slot_ver = raw[cur];
            if slot_ver != STORE_VERSION_V1 && slot_ver != STORE_VERSION_V2 {
                return Err(GuardError::Vault(format!(
                    "unsupported secret store slot version {slot_ver}"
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
        return Err(GuardError::Vault("trailing bytes in secret store".into()));
    }
    Ok((container_ver, slots))
}

fn encode_slots(slots: &[EncryptedSlot]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(STORE_MAGIC);
    out.push(STORE_VERSION_V2);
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

/// Candidate credential parsed from a `.env` file.
pub struct DotenvCandidate {
    pub env_var: String,
    pub value: Zeroizing<String>,
    pub suggested_origin: Option<&'static str>,
    pub suggested_base_url_env: Option<&'static str>,
}

/// Inferred upstream origin + base-URL override env var for common providers.
pub fn infer_provider_defaults(env_var: &str) -> (Option<&'static str>, Option<&'static str>) {
    match env_var {
        "ANTHROPIC_API_KEY" => (Some("https://api.anthropic.com"), Some("ANTHROPIC_BASE_URL")),
        "OPENAI_API_KEY" => (Some("https://api.openai.com"), Some("OPENAI_BASE_URL")),
        "GEMINI_API_KEY" | "GOOGLE_API_KEY" => {
            (Some("https://generativelanguage.googleapis.com"), None)
        }
        "GITHUB_TOKEN" | "GH_TOKEN" => (Some("https://api.github.com"), Some("GITHUB_API_URL")),
        "STRIPE_API_KEY" | "STRIPE_SECRET_KEY" => (Some("https://api.stripe.com"), None),
        "OPENROUTER_API_KEY" => (Some("https://openrouter.ai"), Some("OPENROUTER_BASE_URL")),
        _ => (None, None),
    }
}

/// Parse `KEY=VALUE` lines from a `.env` file, ignoring comments and blanks.
pub fn parse_dotenv(text: &str) -> Vec<DotenvCandidate> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let env_var = k.trim().to_string();
        if env_var.is_empty() {
            continue;
        }
        let v = strip_quotes_and_comment(v.trim());
        if v.is_empty() {
            continue;
        }
        let (suggested_origin, suggested_base_url_env) = infer_provider_defaults(&env_var);
        out.push(DotenvCandidate {
            env_var,
            value: Zeroizing::new(v),
            suggested_origin,
            suggested_base_url_env,
        });
    }
    out
}

fn strip_quotes_and_comment(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        return raw[1..raw.len() - 1].to_string();
    }
    if let Some((val, _comment)) = raw.split_once(" #") {
        return val.trim_end().to_string();
    }
    raw.to_string()
}
