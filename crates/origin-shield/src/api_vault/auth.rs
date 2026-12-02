// SPDX-License-Identifier: Apache-2.0

use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use origin_guard::daemon::{run_daemon_loop_with_options, DaemonClient, DaemonOptions};
use origin_identity::{KdfTier, UnlockedIdentity};
use origin_identity_fs::{load_bundle, load_vault, lock_vault_file, save_bundle_atomic, save_vault_atomic};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    lock_runtime_and_daemon, public_bundle_value, session_remaining_secs, write_atomic_mode,
    write_json_resp, ParsedHttpReq, ShieldRuntime, DEFAULT_UNLOCK_TTL_SECS,
};

#[derive(Deserialize)]
struct SetupBody {
    passphrase: String,
    #[serde(default)]
    decoy_passphrase: Option<String>,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    start_daemon: Option<bool>,
}

#[derive(Deserialize)]
struct UnlockBody {
    passphrase: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    enable_ssh: Option<bool>,
    #[serde(default)]
    ssh_confirm_required: Option<bool>,
    #[serde(default)]
    start_daemon: Option<bool>,
}

pub(crate) fn handle_setup(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &Arc<ShieldRuntime>,
) {
    let home = &runtime.home;
    // F-14: hold an identity-wide lock across the check-derive-write critical
    // section so two concurrent setups cannot both pass the existence check.
    let _setup_lock = match lock_vault_file(&home.join("identity.setup-lock")) {
        Ok(g) => g,
        Err(e) => {
            write_json_resp(
                stream,
                500,
                "Internal Server Error",
                &json!({ "error": format!("locking identity setup: {e}") }),
            );
            return;
        }
    };
    if home.join("identity.oidb").exists() || home.join("identity.orgb").exists() {
        write_json_resp(
            stream,
            409,
            "Conflict",
            &json!({ "error": "vault is already initialized in this $ORIGIN_HOME" }),
        );
        return;
    }
    let Ok(payload) = serde_json::from_slice::<SetupBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let pw = Zeroizing::new(payload.passphrase);
    if pw.len() < 8 {
        write_json_resp(
            stream,
            400,
            "Bad Request",
            &json!({ "error": "passphrase must be at least 8 characters" }),
        );
        return;
    }
    let decoy_pw = payload
        .decoy_passphrase
        .map(Zeroizing::new)
        .filter(|s| !s.is_empty());
    if let Some(ref dpw) = decoy_pw {
        if dpw.len() < 8 {
            write_json_resp(
                stream,
                400,
                "Bad Request",
                &json!({ "error": "decoy passphrase must be at least 8 characters" }),
            );
            return;
        }
        if dpw.as_str() == pw.as_str() {
            write_json_resp(
                stream,
                400,
                "Bad Request",
                &json!({ "error": "decoy passphrase must differ from primary passphrase" }),
            );
            return;
        }
    }
    let Ok(tier) = parse_tier_str(payload.tier.as_deref()) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "unknown KDF tier" }));
        return;
    };

    let mut primary_seed = Zeroizing::new([0u8; 32]);
    if let Err(e) = origin_crypto_sdk::fill_random(&mut *primary_seed) {
        write_json_resp(
            stream,
            500,
            "Internal Server Error",
            &json!({ "error": format!("CSPRNG failed: {e}") }),
        );
        return;
    }
    let id = UnlockedIdentity::from_seed_unchecked(*primary_seed);

    let vault_kind = if let Some(ref dpw) = decoy_pw {
        let mut decoy_seed = Zeroizing::new([0u8; 32]);
        if let Err(e) = origin_crypto_sdk::fill_random(&mut *decoy_seed) {
            write_json_resp(
                stream,
                500,
                "Internal Server Error",
                &json!({ "error": format!("CSPRNG failed: {e}") }),
            );
            return;
        }
        let decoy_id = UnlockedIdentity::from_seed_unchecked(*decoy_seed);
        match UnlockedIdentity::create_bundle_with_decoy(
            &id,
            pw.as_bytes(),
            &decoy_id,
            dpw.as_bytes(),
            tier,
        ) {
            Ok(bundle) => {
                if let Err(e) = save_bundle_atomic(&home.join("identity.oidb"), &bundle) {
                    write_json_resp(
                        stream,
                        500,
                        "Internal Server Error",
                        &json!({ "error": e.to_string() }),
                    );
                    return;
                }
            }
            Err(e) => {
                write_json_resp(
                    stream,
                    500,
                    "Internal Server Error",
                    &json!({ "error": e.to_string() }),
                );
                return;
            }
        }
        "oidb"
    } else {
        match id.create_vault(pw.as_bytes(), tier) {
            Ok(blob) => {
                if let Err(e) = save_vault_atomic(&home.join("identity.orgb"), &blob) {
                    write_json_resp(
                        stream,
                        500,
                        "Internal Server Error",
                        &json!({ "error": e.to_string() }),
                    );
                    return;
                }
            }
            Err(e) => {
                write_json_resp(
                    stream,
                    500,
                    "Internal Server Error",
                    &json!({ "error": e.to_string() }),
                );
                return;
            }
        }
        "orgb"
    };

    if let Err(e) = write_public_bundle_file(home, &id) {
        write_json_resp(stream, 500, "Internal Server Error", &json!({ "error": e }));
        return;
    }

    let fp = hex::encode(id.fingerprint());
    let acct = id.derive_account().ok();
    if payload.start_daemon.unwrap_or(true) {
        let _ = spawn_owned_daemon(runtime, &id, DEFAULT_UNLOCK_TTL_SECS, true, true);
    }
    if let Ok(mut wg) = runtime.human_id.write() {
        *wg = Some(id);
    }
    if let Ok(mut ss) = runtime.session_started.lock() {
        *ss = Some(std::time::Instant::now());
    }
    let presence_id = mint_if_enforced(runtime);

    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "initialized": true,
            "vault_kind": vault_kind,
            "fingerprint": fp,
            "account_grouped": acct.as_ref().map(|a| a.grouped()),
            "account_service_hash": acct.as_ref().map(|a| a.service_hash_hex()),
            "presence_id": presence_id,
        }),
    );
}

pub(crate) fn handle_unlock(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &Arc<ShieldRuntime>,
) {
    let Ok(payload) = serde_json::from_slice::<UnlockBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let pw = Zeroizing::new(payload.passphrase);

    // Online-guessing throttle + KDF serialization (F-10): one Argon2 derive at a
    // time (the gate mutex doubles as a capacity-1 semaphore), and repeated
    // failures cool down before the next attempt is even derived.
    let id = {
        let mut gate = match runtime.unlock_gate.lock() {
            Ok(g) => g,
            Err(_) => {
                write_json_resp(
                    stream,
                    500,
                    "Internal Server Error",
                    &json!({ "error": "unlock gate poisoned" }),
                );
                return;
            }
        };
        if let Some(last) = gate.last_failure {
            let wait = crate::UnlockGate::backoff_secs(gate.consecutive_failures);
            if wait > 0 {
                let elapsed = last.elapsed().as_secs();
                if elapsed < wait {
                    drop(gate);
                    write_json_resp(
                        stream,
                        429,
                        "Too Many Requests",
                        &json!({
                            "error": "too many failed unlocks; retry later",
                            "retry_after_secs": wait - elapsed,
                        }),
                    );
                    return;
                }
            }
        }
        match unlock_identity_in_home(&runtime.home, pw.as_bytes()) {
            Ok(id) => {
                gate.consecutive_failures = 0;
                gate.last_failure = None;
                id
            }
            Err(msg) => {
                gate.consecutive_failures = gate.consecutive_failures.saturating_add(1);
                gate.last_failure = Some(std::time::Instant::now());
                drop(gate);
                write_json_resp(stream, 401, "Unauthorized", &json!({ "error": msg }));
                return;
            }
        }
    };

    let fp = hex::encode(id.fingerprint());
    let acct = id.derive_account().ok();
    let ttl_secs = payload.ttl_secs.unwrap_or(DEFAULT_UNLOCK_TTL_SECS).clamp(60, 86_400);
    let enable_ssh = payload.enable_ssh.unwrap_or(true);
    let ssh_confirm = payload.ssh_confirm_required.unwrap_or(true);
    // Reconcile identity stores (S-05): a live daemon seeded by a DIFFERENT
    // identity (e.g. after shard recovery) can never verify this session's
    // approval MACs — lock it before spawning ours so stale state cannot linger.
    if let Ok(client) = DaemonClient::connect(&runtime.home) {
        if let Ok(ping) = client.ping() {
            if ping.fingerprint != fp {
                let _ = client.lock();
            }
        }
    }
    if payload.start_daemon.unwrap_or(true) {
        let _ = spawn_owned_daemon(runtime, &id, ttl_secs, enable_ssh, ssh_confirm);
    }
    if let Ok(mut wg) = runtime.human_id.write() {
        *wg = Some(id);
    }
    if let Ok(mut ss) = runtime.session_started.lock() {
        *ss = Some(std::time::Instant::now());
    }
    // The RAM identity lives exactly as long as the user asked (I-3).
    crate::set_session_ttl(runtime, ttl_secs);
    let presence_id = mint_if_enforced(runtime);

    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "unlocked": true,
            "human_controls_enabled": true,
            "fingerprint": fp,
            "account_grouped": acct.as_ref().map(|a| a.grouped()),
            "session_remaining_secs": session_remaining_secs(runtime),
            "presence_id": presence_id,
        }),
    );
}

pub(crate) fn handle_lock(stream: &mut TcpStream, runtime: &Arc<ShieldRuntime>) {
    lock_runtime_and_daemon(runtime);
    write_json_resp(stream, 200, "OK", &json!({ "locked": true }));
}

pub(crate) fn parse_tier_str(s: Option<&str>) -> Result<KdfTier, String> {
    match s.unwrap_or("standard").to_ascii_lowercase().as_str() {
        "nano" => Ok(KdfTier::Nano),
        "standard" => Ok(KdfTier::Standard),
        "high" | "sovereign" => Ok(KdfTier::Sovereign),
        other => Err(format!("unknown KDF tier '{other}'")),
    }
}

pub(crate) fn unlock_identity_in_home(
    home: &Path,
    passphrase: &[u8],
) -> Result<UnlockedIdentity, String> {
    let oidb = home.join("identity.oidb");
    if oidb.exists() {
        let bundle = load_bundle(&oidb).map_err(|e| e.to_string())?;
        return UnlockedIdentity::unlock_bundle(&bundle, passphrase)
            .map_err(|_| "Incorrect passphrase or unreadable OIDB vault".to_string());
    }
    let orgb = home.join("identity.orgb");
    if orgb.exists() {
        let blob = load_vault(&orgb).map_err(|e| e.to_string())?;
        return UnlockedIdentity::unlock(blob.as_bytes(), passphrase)
            .map_err(|_| "Incorrect passphrase or unreadable ORGB vault".to_string());
    }
    Err("No identity vault found in $ORIGIN_HOME — complete Setup first".to_string())
}

pub(crate) fn spawn_owned_daemon(
    runtime: &ShieldRuntime,
    id: &UnlockedIdentity,
    ttl_secs: u64,
    enable_ssh_agent: bool,
    ssh_confirm_required: bool,
) -> Result<bool, String> {
    if DaemonClient::is_unlocked(&runtime.home) {
        // A daemon is already live: this session adopts it (subsequent /api/lock
        // may lock it), but the daemon keeps its original seed and TTL.
        runtime
            .adopted_daemon
            .store(true, std::sync::atomic::Ordering::Release);
        return Ok(false);
    }
    let home_bg = runtime.home.clone();
    // Zeroized staging copy of the seed for the daemon thread.
    let seed = Zeroizing::new(*id.seed_bytes());
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let opts = DaemonOptions {
            enable_ssh_agent,
            ssh_confirm_required,
            approval_timeout_secs: 60,
            ..DaemonOptions::default()
        };
        let _ = run_daemon_loop_with_options(&home_bg, *seed, ttl_secs, opts, move |_| {
            let _ = tx.send(());
        });
    });
    match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(()) => {
            if let Ok(mut og) = runtime.owned_daemon.lock() {
                *og = Some(handle);
            }
            runtime
                .adopted_daemon
                .store(true, std::sync::atomic::Ordering::Release);
            Ok(true)
        }
        Err(_) => {
            let _ = handle.join();
            Err("session daemon did not become ready in time".to_string())
        }
    }
}

/// Mint a presence capability when enforcement is on; `null` otherwise.
pub(crate) fn mint_if_enforced(runtime: &ShieldRuntime) -> Option<String> {
    if runtime.hardening.enforce_presence {
        crate::mint_presence(runtime)
    } else {
        None
    }
}

pub(crate) fn write_public_bundle_file(home: &Path, id: &UnlockedIdentity) -> Result<(), String> {
    let payload = public_bundle_value(id)?;
    let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| e.to_string())?;
    write_atomic_mode(&home.join("public.json"), &bytes, false)
}
