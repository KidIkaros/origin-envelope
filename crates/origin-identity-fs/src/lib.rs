// SPDX-License-Identifier: Apache-2.0

//! # origin-identity-fs
//!
//! Thin impure `~/.origin/` filesystem adapter for [`origin_identity`].
//! Keeps all I/O out of Layer 1 pure crates while providing atomic vault
//! writes and restricted Unix file permissions (`0700` dir, `0600` file).

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use origin_identity::{EncryptedVaultBlob, IdentityError, VaultBundle};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

/// Exclusive advisory file lock guard held across vault read-modify-write cycles.
#[derive(Debug)]
pub struct VaultLockGuard {
    _file: fs::File,
}

/// Acquire an exclusive advisory lock (`flock` / OS file lock) on the sibling
/// lock file `<path>.lock` before performing a vault read-modify-write cycle.
pub fn lock_vault_file(path: &Path) -> Result<VaultLockGuard, FsIdentityError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let _ = set_dir_permissions(parent);

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault");
    let lock_path = parent.join(format!(".{file_name}.lock"));

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)?
    };
    #[cfg(not(unix))]
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;

    file.lock()?;
    Ok(VaultLockGuard { _file: file })
}

/// Atomically persist `data` to `path` (`0700` dir when `secret_mode`, `0600`/`0644` file on creation, `fsync` file + parent dir).
pub fn write_file_atomic(
    path: &Path,
    data: &[u8],
    secret_mode: bool,
) -> Result<(), FsIdentityError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let existed = parent.exists();
    fs::create_dir_all(parent)?;
    if secret_mode && (!existed || default_home_dir().is_ok_and(|home| home == parent)) {
        set_dir_permissions(parent)?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = open_atomic_temp(&tmp, secret_mode)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    sync_parent_dir(parent);
    Ok(())
}

/// Atomically persist an [`EncryptedVaultBlob`] to `path` (`0700` dir, `0600` file on Unix).
pub fn save_vault_atomic(path: &Path, blob: &EncryptedVaultBlob) -> Result<(), FsIdentityError> {
    write_file_atomic(path, blob.as_bytes(), true)
}

/// Load and structurally validate an [`EncryptedVaultBlob`] from `path`.
pub fn load_vault(path: &Path) -> Result<EncryptedVaultBlob, FsIdentityError> {
    let bytes = fs::read(path)?;
    Ok(EncryptedVaultBlob::from_bytes(bytes)?)
}

/// Atomically persist a [`VaultBundle`] (primary + optional P2 decoy) to `path`.
pub fn save_bundle_atomic(path: &Path, bundle: &VaultBundle) -> Result<(), FsIdentityError> {
    write_file_atomic(path, &bundle.to_bytes(), true)
}

/// Load and structurally decode a [`VaultBundle`] from `path`.
pub fn load_bundle(path: &Path) -> Result<VaultBundle, FsIdentityError> {
    let bytes = fs::read(path)?;
    Ok(VaultBundle::from_bytes(&bytes)?)
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) {
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) {}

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
fn open_atomic_temp(path: &Path, secret_mode: bool) -> Result<fs::File, std::io::Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let mode = if secret_mode { 0o600 } else { 0o644 };
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
}

#[cfg(not(unix))]
fn open_atomic_temp(path: &Path, _secret_mode: bool) -> Result<fs::File, std::io::Error> {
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

    #[test]
    fn concurrent_locked_rmw_has_zero_lost_updates() {
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let target = Arc::new(dir.path().join("counter.dat"));
        write_file_atomic(&target, b"0", true).unwrap();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let p = Arc::clone(&target);
            handles.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    let _guard = lock_vault_file(&p).unwrap();
                    let raw = fs::read_to_string(&*p).unwrap();
                    let val: u64 = raw.trim().parse().unwrap();
                    write_file_atomic(&p, (val + 1).to_string().as_bytes(), true).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let final_val: u64 = fs::read_to_string(&*target).unwrap().trim().parse().unwrap();
        assert_eq!(final_val, 200);
    }
}
