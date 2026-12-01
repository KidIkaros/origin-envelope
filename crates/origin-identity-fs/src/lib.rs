// SPDX-License-Identifier: Apache-2.0

//! # origin-identity-fs
//!
//! Thin impure `~/.origin/` filesystem adapter for [`origin_identity`].
//! Keeps all I/O out of Layer 1 pure crates while providing atomic vault
//! writes and restricted Unix file permissions (`0700` dir, `0600` file).

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use origin_identity::{EncryptedVaultBlob, IdentityError, VaultBundle};

/// Errors returned by filesystem identity persistence helpers.
#[derive(Debug)]
pub enum FsIdentityError {
    /// Could not resolve `$ORIGIN_HOME` or `$HOME`.
    MissingHome,
    /// Underlying I/O error.
    Io(std::io::Error),
    /// Pure identity validation/decoding error.
    Identity(IdentityError),
}

impl fmt::Display for FsIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHome => f.write_str("neither ORIGIN_HOME nor HOME is set"),
            Self::Io(e) => write!(f, "identity I/O error: {e}"),
            Self::Identity(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for FsIdentityError {}

impl From<std::io::Error> for FsIdentityError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<IdentityError> for FsIdentityError {
    fn from(value: IdentityError) -> Self {
        Self::Identity(value)
    }
}

/// Resolve `$ORIGIN_HOME` if set, otherwise `$HOME/.origin`.
pub fn default_home_dir() -> Result<PathBuf, FsIdentityError> {
    if let Ok(custom) = std::env::var("ORIGIN_HOME") {
        if !custom.is_empty() {
            return Ok(PathBuf::from(custom));
        }
    }
    let home = std::env::var_os("HOME").ok_or(FsIdentityError::MissingHome)?;
    Ok(PathBuf::from(home).join(".origin"))
}

/// Default vault location: `~/.origin/identity.orgb`.
pub fn default_vault_path() -> Result<PathBuf, FsIdentityError> {
    Ok(default_home_dir()?.join("identity.orgb"))
}

/// Atomically persist an [`EncryptedVaultBlob`] to `path` (`0700` dir, `0600` file on Unix).
pub fn save_vault_atomic(path: &Path, blob: &EncryptedVaultBlob) -> Result<(), FsIdentityError> {
    write_atomic_secret(path, blob.as_bytes())
}

/// Load and structurally validate an [`EncryptedVaultBlob`] from `path`.
pub fn load_vault(path: &Path) -> Result<EncryptedVaultBlob, FsIdentityError> {
    let bytes = fs::read(path)?;
    Ok(EncryptedVaultBlob::from_bytes(bytes)?)
}

/// Atomically persist a [`VaultBundle`] (primary + optional P2 decoy) to `path`.
pub fn save_bundle_atomic(path: &Path, bundle: &VaultBundle) -> Result<(), FsIdentityError> {
    write_atomic_secret(path, &bundle.to_bytes())
}

/// Load and structurally decode a [`VaultBundle`] from `path`.
pub fn load_bundle(path: &Path) -> Result<VaultBundle, FsIdentityError> {
    let bytes = fs::read(path)?;
    Ok(VaultBundle::from_bytes(&bytes)?)
}

fn write_atomic_secret(path: &Path, data: &[u8]) -> Result<(), FsIdentityError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    set_dir_permissions(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("identity");
    let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    {
        let mut f = open_secret_temp(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }

    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(unix)]
fn set_dir_permissions(dir: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_dir_permissions(_dir: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(unix)]
fn open_secret_temp(path: &Path) -> Result<fs::File, std::io::Error> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_secret_temp(path: &Path) -> Result<fs::File, std::io::Error> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use origin_identity::{KdfTier, UnlockedIdentity};

    #[test]
    fn atomic_vault_save_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join(".origin/identity.orgb");
        let seed: [u8; 32] =
            *b"\x91\x4e\x2b\x8c\x17\x6f\xd3\x04\x5a\xe2\x38\xc1\x7d\xb9\x06\x4f\
               \xa3\x1d\x85\x62\xc9\x30\xf7\x5e\x12\x9b\x64\x08\xe4\x71\x2c\xd5";
        let id = UnlockedIdentity::from_seed_unchecked(seed);
        let blob = id.create_vault(b"pass-fs-test", KdfTier::Nano).unwrap();

        save_vault_atomic(&vault_path, &blob).unwrap();
        let reloaded = load_vault(&vault_path).unwrap();
        assert_eq!(reloaded, blob);

        let opened = UnlockedIdentity::unlock(reloaded.as_bytes(), b"pass-fs-test").unwrap();
        assert_eq!(opened.fingerprint(), id.fingerprint());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
