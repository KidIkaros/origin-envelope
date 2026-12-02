// SPDX-License-Identifier: Apache-2.0

//! Canonical encrypted full-state backup & restore use cases (`origin-backup-v1`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::Path;

use base64::Engine as _;
use origin_envelope::{inspect, open, seal, EnvelopeKind, SealOptions, SealedSenderKeys};
use origin_identity::UnlockedIdentity;
use origin_identity_fs::write_file_atomic;
use origin_policy::{TrustPolicy as PolicyEngine, SUITE_KEM_X25519_SNTRUP761_HQC128};
use rand::SeedableRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::bundle::{
    archival_signer, derive_notary_identity, select_recipient_secret, PublicIdentityBundle,
};
use crate::now_unix_secs;

pub const BACKUP_FORMAT: &str = "origin-backup-v1";
pub const BACKUP_CONTEXT: &[u8] = b"origin-backup-v1";
pub const BACKUP_STALE_SECS: u64 = 7 * 86_400;

pub const BACKUP_FILE_NAMES: &[&str] = &[
    "identity.oidb",
    "identity.orgb",
    "public.json",
    "secrets.ogv",
    "memory.ogm",
    "pass.ogp",
    "contacts.ogc",
];

#[derive(Serialize, Deserialize)]
struct OriginBackupArchive {
    format: String,
    created_at: u64,
    fingerprint_hex: String,
    files: BTreeMap<String, String>,
}

pub struct CreatedBackup {
    pub file_count: usize,
    pub created_at: u64,
    /// True when the sealed archive was decrypted-and-parsed back before the
    /// freshness timestamp was written ("round-trip or it didn't happen").
    pub verified: bool,
}

#[derive(Debug)]
pub enum BackupError {
    BadInput(String),
    Conflict(String),
    Internal(String),
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadInput(m) | Self::Conflict(m) | Self::Internal(m) => f.write_str(m),
        }
    }
}

/// Seal all existing Origin vault state in `home` into `out_path` using Suite `0x0004` + 3-family OENV.
pub fn create_encrypted_backup(
    home: &Path,
    id: &UnlockedIdentity,
    out_path: &Path,
) -> Result<CreatedBackup, BackupError> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut files = BTreeMap::new();
    for &name in BACKUP_FILE_NAMES {
        let p = home.join(name);
        if p.is_file() {
            let bytes = fs::read(&p)
                .map_err(|e| BackupError::Internal(format!("reading {}: {e}", p.display())))?;
            files.insert(name.to_string(), b64.encode(bytes));
        }
    }
    if files.is_empty() {
        return Err(BackupError::BadInput(
            "no Origin vault files found to back up".to_string(),
        ));
    }

    let now = now_unix_secs();
    let file_count = files.len();
    let archive = OriginBackupArchive {
        format: BACKUP_FORMAT.to_string(),
        created_at: now,
        fingerprint_hex: hex::encode(id.fingerprint()),
        files: files.clone(),
    };
    let pt = Zeroizing::new(
        serde_json::to_vec(&archive).map_err(|e| BackupError::Internal(e.to_string()))?,
    );

    let self_bundle =
        PublicIdentityBundle::from_identity(id).map_err(BackupError::Internal)?;
    let recip = self_bundle
        .recipient_key(SUITE_KEM_X25519_SNTRUP761_HQC128)
        .map_err(BackupError::Internal)?;
    let (signing_id, sig_keys) = derive_notary_identity(id).map_err(BackupError::Internal)?;
    let signer = archival_signer(&sig_keys, false, false);

    let mut rng_seed = [0u8; 32];
    origin_crypto_sdk::fill_random(&mut rng_seed)
        .map_err(|e| BackupError::Internal(format!("OS CSPRNG failed: {e}")))?;
    let mut rng = rand::rngs::StdRng::from_seed(rng_seed);
    rng_seed.zeroize();

    let opts = SealOptions {
        context: BACKUP_CONTEXT,
        psk: None,
        chunk_size: origin_envelope::DEFAULT_CHUNK_SIZE,
        armor: false,
    };
    let mut sealed = Vec::new();
    seal(
        &mut Cursor::new(pt.as_slice()),
        &mut sealed,
        &[recip],
        Some((&signing_id, signer)),
        &mut rng,
        &opts,
    )
    .map_err(|e| BackupError::Internal(e.to_string()))?;

    // Round-trip self-verification: decrypt the archive back, check the identity
    // fingerprint and that every stored file decodes byte-identically. A backup that
    // cannot be read back must never stamp `.last_backup_ts` ("fresh").
    {
        let secret = select_recipient_secret(id, SUITE_KEM_X25519_SNTRUP761_HQC128)
            .map_err(BackupError::Internal)?;
        let sender_keys: SealedSenderKeys = self_bundle
            .sealed_sender_keys(false)
            .map_err(BackupError::Internal)?;
        let mut rt_pt = Zeroizing::new(Vec::new());
        open(
            &mut Cursor::new(&sealed),
            &mut *rt_pt,
            &secret,
            None,
            Some(&sender_keys),
            &PolicyEngine::post_lattice_confidentiality(),
            0,
        )
        .map_err(|e| BackupError::Internal(format!("backup self-verification failed: {e}")))?;
        let rt_archive: OriginBackupArchive = serde_json::from_slice(&rt_pt)
            .map_err(|e| BackupError::Internal(format!("backup self-verification failed: {e}")))?;
        if rt_archive.format != BACKUP_FORMAT
            || rt_archive.fingerprint_hex != hex::encode(id.fingerprint())
            || rt_archive.files.len() != file_count
        {
            return Err(BackupError::Internal(
                "backup self-verification failed: archive mismatch".to_string(),
            ));
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        for (name, encoded) in &rt_archive.files {
            let decoded = b64
                .decode(encoded.as_bytes())
                .map_err(|e| BackupError::Internal(format!("backup self-verification failed: {name}: {e}")))?;
            let expected = b64
                .decode(files.get(name).map(String::as_str).unwrap_or_default().as_bytes())
                .map_err(|e| BackupError::Internal(format!("backup self-verification failed: {name}: {e}")))?;
            if decoded.as_slice() != expected.as_slice() {
                return Err(BackupError::Internal(format!(
                    "backup self-verification failed: '{name}' does not round-trip"
                )));
            }
        }
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| BackupError::Internal(format!("creating {}: {e}", parent.display())))?;
        }
    }
    write_file_atomic(out_path, &sealed, true)
        .map_err(|e| BackupError::Internal(e.to_string()))?;
    let _ = write_file_atomic(
        &home.join(".last_backup_ts"),
        now.to_string().as_bytes(),
        true,
    );
    // Record WHERE the verified archive lives so freshness checks can confirm
    // the artifact still exists ("fresh" must mean "restorable", not "stamped").
    let _ = write_file_atomic(
        &home.join(".last_backup_path"),
        out_path.display().to_string().as_bytes(),
        true,
    );
    Ok(CreatedBackup {
        file_count,
        created_at: now,
        verified: true,
    })
}

/// Inspect, decrypt, verify post-lattice + sender signature, and restore `raw` backup bytes into `home`.
pub fn restore_encrypted_backup(
    home: &Path,
    id: &UnlockedIdentity,
    raw: &[u8],
    force: bool,
) -> Result<Vec<String>, BackupError> {
    let info = inspect(raw).map_err(|e| BackupError::BadInput(e.to_string()))?;
    if info.kind != EnvelopeKind::SealedPayload {
        return Err(BackupError::BadInput(
            "artifact is not a sealed backup envelope".to_string(),
        ));
    }
    let kem_suite = info
        .kem_suite_id
        .ok_or_else(|| BackupError::BadInput("backup envelope missing KEM suite id".into()))?;
    let secret = select_recipient_secret(id, kem_suite).map_err(BackupError::BadInput)?;
    let self_bundle =
        PublicIdentityBundle::from_identity(id).map_err(BackupError::Internal)?;
    let sender_keys: SealedSenderKeys = self_bundle
        .sealed_sender_keys(false)
        .map_err(BackupError::Internal)?;

    let mut pt = Zeroizing::new(Vec::new());
    open(
        &mut Cursor::new(raw),
        &mut *pt,
        &secret,
        None,
        Some(&sender_keys),
        &PolicyEngine::post_lattice_confidentiality(),
        0,
    )
    .map_err(|e| BackupError::BadInput(e.to_string()))?;

    let archive: OriginBackupArchive = serde_json::from_slice(&pt)
        .map_err(|e| BackupError::BadInput(format!("invalid backup payload JSON: {e}")))?;
    if archive.format != BACKUP_FORMAT {
        return Err(BackupError::BadInput(format!(
            "unsupported backup format '{}'",
            archive.format
        )));
    }

    fs::create_dir_all(home)
        .map_err(|e| BackupError::Internal(format!("creating {}: {e}", home.display())))?;

    let b64 = base64::engine::general_purpose::STANDARD;
    let mut restored = Vec::with_capacity(archive.files.len());
    for (name, encoded) in &archive.files {
        if !BACKUP_FILE_NAMES.contains(&name.as_str()) {
            return Err(BackupError::BadInput(format!(
                "refusing unexpected filename '{name}' in backup"
            )));
        }
        let dest = home.join(name);
        if dest.exists() && !force {
            return Err(BackupError::Conflict(format!(
                "{} already exists (pass force / overwrite to replace)",
                name
            )));
        }
        let bytes = b64
            .decode(encoded.as_bytes())
            .map_err(|e| BackupError::BadInput(format!("decoding {name}: {e}")))?;
        let secret_mode = name != "public.json";
        write_file_atomic(&dest, &bytes, secret_mode)
            .map_err(|e| BackupError::Internal(e.to_string()))?;
        restored.push(name.clone());
    }
    Ok(restored)
}

pub fn last_backup_age_secs(home: &Path, now: u64) -> Option<u64> {
    let ts_path = home.join(".last_backup_ts");
    let raw = fs::read_to_string(ts_path).ok()?;
    let ts: u64 = raw.trim().parse().ok()?;
    Some(now.saturating_sub(ts))
}

/// Path of the most recent backup archive, if recorded.
pub fn last_backup_path(home: &Path) -> Option<std::path::PathBuf> {
    let raw = fs::read_to_string(home.join(".last_backup_path")).ok()?;
    let p = raw.trim();
    if p.is_empty() {
        None
    } else {
        Some(std::path::PathBuf::from(p))
    }
}

/// True when a fresh backup is recorded AND its archive is still on disk
/// (older installs without a recorded path fall back to the timestamp only).
pub fn backup_verified_present(home: &Path, now: u64) -> bool {
    match last_backup_age_secs(home, now) {
        None => false,
        Some(age) if age > BACKUP_STALE_SECS => false,
        Some(_) => match last_backup_path(home) {
            Some(p) => p.is_file(),
            None => true,
        },
    }
}
