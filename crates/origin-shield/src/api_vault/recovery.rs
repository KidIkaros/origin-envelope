// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::net::TcpStream;
use std::sync::Arc;

use base64::Engine as _;
use origin_app::backup::{create_encrypted_backup, restore_encrypted_backup, BackupError};
use origin_guard::daemon::DaemonClient;
use origin_guard::now_unix_secs;
use origin_identity::{RecoveryShard, UnlockedIdentity};
use origin_identity_fs::save_vault_atomic;
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::auth::{parse_tier_str, spawn_owned_daemon, unlock_identity_in_home, write_public_bundle_file};
use crate::{
    http_reason, write_atomic_0600, write_human_disabled, write_json_resp, ParsedHttpReq,
    ShieldRuntime, DEFAULT_UNLOCK_TTL_SECS,
};

#[derive(Deserialize)]
struct ShardsExportBody {
    threshold: u8,
    total: u8,
    #[serde(default)]
    out_dir: Option<String>,
}

#[derive(Deserialize)]
struct ShardsRecoverBody {
    shards_b64: Vec<String>,
    passphrase: String,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    force: Option<bool>,
    /// Required when `force` overwrites an existing vault: proves the caller
    /// still controls the identity being replaced. Without this, any token
    /// holder could destroy the human's vault while the console is locked.
    #[serde(default)]
    existing_passphrase: Option<String>,
}

#[derive(Deserialize)]
struct BackupBody {
    #[serde(default)]
    out_path: Option<String>,
}

#[derive(Deserialize)]
struct RestoreBody {
    backup_b64: String,
    #[serde(default)]
    passphrase: Option<String>,
    #[serde(default)]
    force: Option<bool>,
}

pub(crate) fn handle_shards_export(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<ShardsExportBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let Some(res) = crate::with_human_id(runtime, |id| -> Result<Value, (u16, String)> {
        let shards = id
            .export_shards(payload.threshold, payload.total)
            .map_err(|e| (400, e.to_string()))?;
        let out_dir = payload
            .out_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|dir| crate::safe_external_path(dir, "out_dir"))
            .transpose()?;
        if let Some(ref dir) = out_dir {
            fs::create_dir_all(dir)
                .map_err(|e| (500, format!("creating {}: {e}", dir.display())))?;
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut list = Vec::with_capacity(shards.len());
        for s in &shards {
            let bytes = s.to_bytes();
            let filename = format!("shard-{}.oshd", s.index);
            if let Some(ref dir) = out_dir {
                write_atomic_0600(&dir.join(&filename), &bytes).map_err(|e| (500, e))?;
            }
            list.push(json!({
                "index": s.index,
                "filename": filename,
                "bytes_b64": b64.encode(&bytes),
            }));
        }
        Ok(json!({
            "threshold": payload.threshold,
            "total": payload.total,
            "fingerprint": hex::encode(id.fingerprint()),
            "commitment_hex": hex::encode(shards[0].commitment),
            "written_dir": out_dir.map(|d| d.display().to_string()),
            "acknowledged": false,
            "shards": list,
        }))
    }) else {
        write_human_disabled(stream, "unlock vault first to export recovery shards");
        return;
    };

    match res {
        Ok(val) => write_json_resp(stream, 200, "OK", &val),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

/// Download interlock acknowledgement: marks `OSHD` shards stored only once confirmed by the user.
pub(crate) fn handle_shards_ack(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let Some(res) = crate::with_human_id(runtime, |_| {
        write_atomic_0600(
            &runtime.home.join(".shards_exported_ts"),
            now_unix_secs().to_string().as_bytes(),
        )
    }) else {
        write_human_disabled(stream, "unlock vault first to acknowledge recovery shards");
        return;
    };
    match res {
        Ok(()) => write_json_resp(stream, 200, "OK", &json!({ "acknowledged": true })),
        Err(e) => write_json_resp(stream, 500, "Internal Server Error", &json!({ "error": e })),
    }
}

pub(crate) fn handle_shards_recover(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &Arc<ShieldRuntime>,
) {
    let Ok(payload) = serde_json::from_slice::<ShardsRecoverBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let home = &runtime.home;
    // F-14: same critical-section discipline as setup.
    let _recover_lock = match origin_identity_fs::lock_vault_file(&home.join("identity.setup-lock")) {
        Ok(g) => g,
        Err(e) => {
            write_json_resp(
                stream,
                500,
                "Internal Server Error",
                &json!({ "error": format!("locking identity recovery: {e}") }),
            );
            return;
        }
    };
    let oidb = home.join("identity.oidb");
    let orgb = home.join("identity.orgb");
    let vault_exists = oidb.exists() || orgb.exists();
    if vault_exists && !payload.force.unwrap_or(false) {
        write_json_resp(
            stream,
            409,
            "Conflict",
            &json!({ "error": "identity vault already exists (pass force: true to overwrite)" }),
        );
        return;
    }
    if vault_exists {
        // Destructive overwrite of an existing identity requires proof of custody
        // over the CURRENT vault, even though the console may be locked.
        let Some(ref existing_pw) = payload.existing_passphrase else {
            write_json_resp(
                stream,
                403,
                "Forbidden",
                &json!({ "error": "overwriting an existing vault requires existing_passphrase" }),
            );
            return;
        };
        if unlock_identity_in_home(home, existing_pw.as_bytes()).is_err() {
            write_json_resp(
                stream,
                403,
                "Forbidden",
                &json!({ "error": "existing_passphrase does not unlock the current vault" }),
            );
            return;
        }
    }
    // Transparency: capture the outgoing fingerprint (public.json) before it is
    // replaced, so the response can state that the identity changed.
    let prev_fp = fs::read_to_string(home.join("public.json"))
        .ok()
        .and_then(|txt| serde_json::from_str::<Value>(&txt).ok())
        .and_then(|v| v.get("fingerprint_hex").and_then(Value::as_str).map(str::to_string));
    let pw = Zeroizing::new(payload.passphrase);
    if pw.len() < 8 {
        write_json_resp(
            stream,
            400,
            "Bad Request",
            &json!({ "error": "new vault passphrase must be at least 8 characters" }),
        );
        return;
    }
    let Ok(tier) = parse_tier_str(payload.tier.as_deref()) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "unknown KDF tier" }));
        return;
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut shards = Vec::with_capacity(payload.shards_b64.len());
    for raw_b64 in &payload.shards_b64 {
        let Ok(bytes) = b64.decode(raw_b64.trim().as_bytes()) else {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid base64 shard" }));
            return;
        };
        match RecoveryShard::from_bytes(&bytes) {
            Ok(s) => shards.push(s),
            Err(e) => {
                write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() }));
                return;
            }
        }
    }
    let recovered = match UnlockedIdentity::recover_from_shards(&shards) {
        Ok(id) => id,
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() }));
            return;
        }
    };
    if vault_exists {
        // Snapshot the outgoing vault next to the new one instead of deleting it;
        // recovery must be reversible.
        let ts = now_unix_secs();
        for (label, src) in [("oidb", &oidb), ("orgb", &orgb)] {
            if src.is_file() {
                let backup_path = home.join(format!("{label}.pre-recover-{ts}"));
                if let Err(e) = fs::copy(src, &backup_path) {
                    write_json_resp(
                        stream,
                        500,
                        "Internal Server Error",
                        &json!({ "error": format!("backing up outgoing vault: {e}") }),
                    );
                    return;
                }
            }
        }
        // A live daemon seeded by the OLD identity can never verify the new
        // session's approval MACs — stop it before installing the replacement.
        if let Ok(client) = DaemonClient::connect(home) {
            let _ = client.lock();
        }
    }
    let blob = match recovered.create_vault(pw.as_bytes(), tier) {
        Ok(b) => b,
        Err(e) => {
            write_json_resp(
                stream,
                500,
                "Internal Server Error",
                &json!({ "error": e.to_string() }),
            );
            return;
        }
    };
    if let Err(e) = save_vault_atomic(&orgb, &blob) {
        write_json_resp(
            stream,
            500,
            "Internal Server Error",
            &json!({ "error": e.to_string() }),
        );
        return;
    }
    if oidb.exists() {
        let _ = fs::remove_file(&oidb);
    }
    if let Err(e) = write_public_bundle_file(home, &recovered) {
        write_json_resp(stream, 500, "Internal Server Error", &json!({ "error": e }));
        return;
    }
    let fp = hex::encode(recovered.fingerprint());
    let _ = spawn_owned_daemon(runtime, &recovered, DEFAULT_UNLOCK_TTL_SECS, true, true);
    if let Ok(mut wg) = runtime.human_id.write() {
        *wg = Some(recovered);
    }
    if let Ok(mut ss) = runtime.session_started.lock() {
        *ss = Some(std::time::Instant::now());
    }
    let presence_id = super::auth::mint_if_enforced(runtime);
    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "recovered": true,
            "shards_used": shards.len(),
            "fingerprint": fp,
            "previous_fingerprint": prev_fp,
            "fingerprint_changed": prev_fp.as_ref().map(|p| p != &fp).unwrap_or(false),
            "presence_id": presence_id,
        }),
    );
}

fn map_backup_err(err: BackupError) -> (u16, String) {
    match err {
        BackupError::BadInput(m) => (400, m),
        BackupError::Conflict(m) => (409, m),
        BackupError::Internal(m) => (500, m),
    }
}

pub(crate) fn handle_backup(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let body: BackupBody = serde_json::from_slice(&req.body).unwrap_or(BackupBody { out_path: None });
    let Some(res) = crate::with_human_id(runtime, |id| -> Result<(String, usize, u64, bool), (u16, String)> {
        let home = &runtime.home;
        let now = now_unix_secs();
        let out_path = match body.out_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => crate::safe_external_path(p, "out_path")?,
            None => home.join("backups").join(format!("origin-backup-{now}.oenv")),
        };
        let created = create_encrypted_backup(home, id, &out_path).map_err(map_backup_err)?;
        Ok((out_path.display().to_string(), created.file_count, created.created_at, created.verified))
    }) else {
        write_human_disabled(stream, "unlock vault first to create an encrypted backup");
        return;
    };

    match res {
        Ok((path, file_count, created_at, verified)) => write_json_resp(
            stream,
            200,
            "OK",
            &json!({ "path": path, "file_count": file_count, "created_at": created_at, "verified": verified }),
        ),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_restore(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<RestoreBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let Ok(raw) = b64.decode(payload.backup_b64.trim().as_bytes()) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid base64 backup" }));
        return;
    };

    let force = payload.force.unwrap_or(false);
    let res = if let Some(r) = crate::with_human_id(runtime, |id| {
        restore_encrypted_backup(&runtime.home, id, &raw, force).map_err(map_backup_err)
    }) {
        r
    } else if let Some(pw) = payload.passphrase.as_deref().filter(|s| !s.is_empty()) {
        match unlock_identity_in_home(&runtime.home, pw.as_bytes()) {
            Ok(id) => restore_encrypted_backup(&runtime.home, &id, &raw, force).map_err(map_backup_err),
            Err(msg) => Err((401, msg)),
        }
    } else {
        Err((403, "unlock vault first or pass passphrase to restore".to_string()))
    };

    match res {
        Ok(files) => write_json_resp(
            stream,
            200,
            "OK",
            &json!({ "restored_count": files.len(), "files": files }),
        ),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}
