// SPDX-License-Identifier: Apache-2.0

//! Identity bundle serialization, passphrase hygiene, vault loading, and
//! atomic file persistence helpers for `origin-cli`.

use std::fs;
use std::path::{Path, PathBuf};

use origin_app::bundle::PublicIdentityBundle as SharedPublicIdentityBundle;
use origin_envelope::{ArchivalSignerKey, RecipientSecretKey, SigningIdentity};
use origin_identity::{IdentityError, KdfTier, UnlockedIdentity, VaultBundle};
use origin_identity_fs::{
    default_home_dir, default_vault_path, load_bundle, load_vault, save_bundle_atomic,
    save_vault_atomic,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const PASSPHRASE_ENV: &str = "ORIGIN_PASSPHRASE";

/// Distinct exit error separating policy refusals (`code = 2`) from auth/I/O errors (`code = 1`).
#[derive(Debug)]
pub struct CliError {
    pub code: i32,
    pub message: String,
}

impl CliError {
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: msg.into(),
        }
    }

    pub fn policy(msg: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: msg.into(),
        }
    }
}

impl From<origin_envelope::EnvelopeError> for CliError {
    fn from(value: origin_envelope::EnvelopeError) -> Self {
        match &value {
            origin_envelope::EnvelopeError::Policy(_)
            | origin_envelope::EnvelopeError::PolicyRefused(_) => Self::policy(value.to_string()),
            _ => Self::err(value.to_string()),
        }
    }
}

impl From<IdentityError> for CliError {
    fn from(value: IdentityError) -> Self {
        Self::err(value.to_string())
    }
}

impl From<origin_identity_fs::FsIdentityError> for CliError {
    fn from(value: origin_identity_fs::FsIdentityError) -> Self {
        Self::err(value.to_string())
    }
}

impl From<origin_guard::GuardError> for CliError {
    fn from(value: origin_guard::GuardError) -> Self {
        Self::err(value.to_string())
    }
}

impl From<origin_memory::MemoryError> for CliError {
    fn from(value: origin_memory::MemoryError) -> Self {
        Self::err(value.to_string())
    }
}

impl From<origin_pass::PassError> for CliError {
    fn from(value: origin_pass::PassError) -> Self {
        Self::err(value.to_string())
    }
}

/// CLI error wrapper around [`SharedPublicIdentityBundle`] from `origin-app`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PublicIdentityBundle(pub SharedPublicIdentityBundle);

impl std::ops::Deref for PublicIdentityBundle {
    type Target = SharedPublicIdentityBundle;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl PublicIdentityBundle {
    /// Derive the public bundle from an unlocked identity.
    pub fn from_identity(id: &UnlockedIdentity) -> Result<Self, CliError> {
        SharedPublicIdentityBundle::from_identity(id)
            .map(Self)
            .map_err(CliError::err)
    }

    pub fn load(path: &Path) -> Result<Self, CliError> {
        SharedPublicIdentityBundle::load(path)
            .map(Self)
            .map_err(CliError::err)
    }

    pub fn recipient_key(&self, suite: u16) -> Result<origin_envelope::RecipientPublicKey, CliError> {
        self.0.recipient_key(suite).map_err(CliError::err)
    }

    pub fn sealed_sender_keys_for_suites(
        &self,
        signature_suites: &[u16],
    ) -> Result<origin_envelope::SealedSenderKeys, CliError> {
        self.0
            .sealed_sender_keys_for_suites(signature_suites)
            .map_err(CliError::err)
    }
}

// ── Home Layout, Passphrases & Key Helpers ───────────────────────────────

pub fn home_bundle_path() -> Result<PathBuf, CliError> {
    Ok(default_home_dir()?.join("identity.oidb"))
}

pub fn home_pubkey_path() -> Result<PathBuf, CliError> {
    Ok(default_home_dir()?.join("public.json"))
}

pub fn home_secrets_path() -> Result<PathBuf, CliError> {
    Ok(default_home_dir()?.join("secrets.ogv"))
}

pub fn home_memory_path() -> Result<PathBuf, CliError> {
    Ok(default_home_dir()?.join("memory.ogm"))
}

pub fn home_pass_path() -> Result<PathBuf, CliError> {
    Ok(default_home_dir()?.join("pass.ogp"))
}

pub fn home_contacts_path() -> Result<PathBuf, CliError> {
    Ok(default_home_dir()?.join("contacts.ogc"))
}

pub fn home_grants_dir() -> Result<PathBuf, CliError> {
    Ok(default_home_dir()?.join("grants"))
}

pub fn home_audits_dir() -> Result<PathBuf, CliError> {
    Ok(default_home_dir()?.join("audits"))
}

pub fn parse_kdf_tier(s: &str) -> Result<KdfTier, CliError> {
    match s {
        "nano" => Ok(KdfTier::Nano),
        "standard" => Ok(KdfTier::Standard),
        "sovereign" => Ok(KdfTier::Sovereign),
        other => Err(CliError::err(format!(
            "unknown KDF tier '{other}' (expected nano | standard | sovereign)"
        ))),
    }
}

/// Read passphrase safely: `--passphrase-file` > `ORIGIN_PASSPHRASE` env > hidden prompt.
pub fn resolve_passphrase(
    passphrase_file: Option<&Path>,
    prompt_label: &str,
) -> Result<Zeroizing<String>, CliError> {
    read_secret_input(passphrase_file, PASSPHRASE_ENV, prompt_label, false)
}

/// Read secret material safely: `--value-file` (`'-'` for stdin) > env > hidden prompt.
pub fn read_secret_input(
    file: Option<&Path>,
    env_var: &str,
    prompt_label: &str,
    allow_stdin: bool,
) -> Result<Zeroizing<String>, CliError> {
    if let Some(p) = file {
        if allow_stdin && p == Path::new("-") {
            let mut buf = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
                .map_err(|e| CliError::err(format!("reading secret from stdin: {e}")))?;
            let trimmed = buf.trim_end_matches(['\n', '\r']).to_string();
            return Ok(Zeroizing::new(trimmed));
        }
        warn_if_loose_permissions(p);
        let text = fs::read_to_string(p)
            .map_err(|e| CliError::err(format!("cannot read secret file {}: {e}", p.display())))?;
        let trimmed = text.trim_end_matches(['\n', '\r']).to_string();
        return Ok(Zeroizing::new(trimmed));
    }
    if let Ok(env_val) = std::env::var(env_var) {
        if !env_val.is_empty() {
            return Ok(Zeroizing::new(env_val));
        }
    }
    let val = rpassword::prompt_password(prompt_label)
        .map_err(|e| CliError::err(format!("secret prompt failed: {e}")))?;
    Ok(Zeroizing::new(val))
}

#[cfg(unix)]
fn warn_if_loose_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            eprintln!(
                "warning: passphrase file {} has group/other permissions ({:03o}); consider chmod 600",
                path.display(),
                mode
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_if_loose_permissions(_path: &Path) {}

/// Unlock the identity stored in `$ORIGIN_HOME` (`~/.origin/identity.oidb` or `identity.orgb`).
pub fn unlock_home_identity(passphrase_file: Option<&Path>) -> Result<UnlockedIdentity, CliError> {
    let oidb = home_bundle_path()?;
    let orgb = default_vault_path()?;
    if oidb.exists() {
        let pw = resolve_passphrase(passphrase_file, "Vault passphrase: ")?;
        let bundle = load_bundle(&oidb)?;
        return Ok(UnlockedIdentity::unlock_bundle(&bundle, pw.as_bytes())?);
    }
    if orgb.exists() {
        let pw = resolve_passphrase(passphrase_file, "Vault passphrase: ")?;
        let blob = load_vault(&orgb)?;
        return Ok(UnlockedIdentity::unlock(blob.as_bytes(), pw.as_bytes())?);
    }
    Err(CliError::err(format!(
        "no identity vault found in {} — run `origin init` first",
        default_home_dir()?.display()
    )))
}

/// Unlock the identity in an explicit `home` directory using `passphrase` directly (no stdin prompts).
pub fn unlock_home_identity_with_passphrase(
    home: &Path,
    passphrase: &[u8],
) -> Result<UnlockedIdentity, CliError> {
    let oidb = home.join("identity.oidb");
    if oidb.exists() {
        let bundle = load_bundle(&oidb)?;
        return Ok(UnlockedIdentity::unlock_bundle(&bundle, passphrase)?);
    }
    let orgb = home.join("identity.orgb");
    if orgb.exists() {
        let blob = load_vault(&orgb)?;
        return Ok(UnlockedIdentity::unlock(blob.as_bytes(), passphrase)?);
    }
    Err(CliError::err(format!(
        "no identity vault found in {} — run `origin setup` first",
        home.display()
    )))
}

/// Derive `SigningIdentity` + `DerivedSigningKeys` for `SubkeyDomain::Notary` in lockstep.
pub fn derive_notary_identity(
    id: &UnlockedIdentity,
) -> Result<(SigningIdentity, origin_identity::DerivedSigningKeys), CliError> {
    origin_app::bundle::derive_notary_identity(id).map_err(CliError::err)
}

pub fn select_recipient_secret(
    id: &UnlockedIdentity,
    suite_id: u16,
) -> Result<RecipientSecretKey, CliError> {
    origin_app::bundle::select_recipient_secret(id, suite_id).map_err(CliError::err)
}

pub fn archival_signer<'a>(
    keys: &'a origin_identity::DerivedSigningKeys,
    compact: bool,
    disabled: bool,
) -> Option<ArchivalSignerKey<'a>> {
    origin_app::bundle::archival_signer(keys, compact, disabled)
}

pub fn zero_lattice_archival_signer<'a>(
    keys: &'a origin_identity::DerivedSigningKeys,
    disabled: bool,
) -> Option<ArchivalSignerKey<'a>> {
    origin_app::bundle::zero_lattice_archival_signer(keys, disabled)
}

pub fn persist_home_vault(
    id: &UnlockedIdentity,
    passphrase: &[u8],
    decoy: Option<(&UnlockedIdentity, &[u8])>,
    tier: KdfTier,
) -> Result<PathBuf, CliError> {
    let home = default_home_dir()?;
    fs::create_dir_all(&home)
        .map_err(|e| CliError::err(format!("cannot create {}: {e}", home.display())))?;
    let vault_path = if let Some((decoy_id, decoy_pw)) = decoy {
        let p = home_bundle_path()?;
        let bundle: VaultBundle =
            UnlockedIdentity::create_bundle_with_decoy(id, passphrase, decoy_id, decoy_pw, tier)?;
        save_bundle_atomic(&p, &bundle)?;
        // Remove stale single vault if converting cleanly.
        let single = default_vault_path()?;
        if single.exists() {
            let _ = fs::remove_file(single);
        }
        p
    } else {
        let p = default_vault_path()?;
        let blob = id.create_vault(passphrase, tier)?;
        save_vault_atomic(&p, &blob)?;
        let oidb = home_bundle_path()?;
        if oidb.exists() {
            let _ = fs::remove_file(oidb);
        }
        p
    };

    let bundle_json = serde_json::to_string_pretty(&PublicIdentityBundle::from_identity(id)?)
        .map_err(|e| CliError::err(e.to_string()))?;
    write_file_atomic(&home_pubkey_path()?, bundle_json.as_bytes(), false)?;
    Ok(vault_path)
}

/// Write `data` atomically (`tmp` + `sync_all` + `rename` + parent-dir `sync_all`).
pub fn write_file_atomic(path: &Path, data: &[u8], secret_mode: bool) -> Result<(), CliError> {
    origin_identity_fs::write_file_atomic(path, data, secret_mode).map_err(|e| CliError::err(e.to_string()))
}

/// Read secret PSK bytes cleanly (trimming single trailing newline) inside `Zeroizing`.
pub fn read_psk_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    warn_if_loose_permissions(path);
    let mut bytes = fs::read(path)
        .map_err(|e| CliError::err(format!("cannot read PSK file {}: {e}", path.display())))?;
    while bytes.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() {
        bytes.zeroize();
        return Err(CliError::err("PSK file is empty"));
    }
    Ok(Zeroizing::new(bytes))
}
