// SPDX-License-Identifier: Apache-2.0

//! Vault, identity, doctor, contacts, passwords (+CSV), recovery shards,
//! and encrypted backup/restore API handlers for **Origin Shield**.

mod auth;
mod pass;
mod recovery;

use std::fs;
use std::net::TcpStream;

use origin_app::backup::{backup_verified_present, last_backup_age_secs};
use origin_app::harness::detect_installed_harness_ids;
use origin_guard::daemon::DaemonClient;
use origin_guard::hygiene;
use origin_guard::now_unix_secs;
use origin_guard::ssh_agent::{SshIdentityKey, SSH_AGENT_SOCKET_NAME};
use serde_json::{json, Value};

use crate::{public_bundle_value, write_json_resp, ShieldRuntime, BACKUP_STALE_SECS};

pub(crate) use auth::{handle_lock, handle_setup, handle_unlock};
pub(crate) use pass::{
    handle_contacts_delete, handle_contacts_list, handle_contacts_upsert, handle_pass_bw_status,
    handle_pass_bw_sync, handle_pass_copy, handle_pass_delete, handle_pass_fill,
    handle_pass_generate, handle_pass_import_csv, handle_pass_import_json, handle_pass_list,
    handle_pass_match_origin, handle_pass_reveal, handle_pass_upsert, load_contacts_list,
};
pub(crate) use recovery::{
    handle_backup, handle_restore, handle_shards_ack, handle_shards_export, handle_shards_recover,
};

pub(crate) fn handle_status(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let home = &runtime.home;
    let oidb = home.join("identity.oidb").exists();
    let orgb = home.join("identity.orgb").exists();
    let vault_initialized = oidb || orgb;
    let vault_kind = if oidb {
        "oidb"
    } else if orgb {
        "orgb"
    } else {
        "uninitialized"
    };

    let human_controls_enabled = crate::with_human_id(runtime, |_| ()).is_some();
    let fingerprint = crate::with_human_id(runtime, |id| hex::encode(id.fingerprint())).or_else(|| {
        fs::read_to_string(home.join("public.json"))
            .ok()
            .and_then(|txt| serde_json::from_str::<Value>(&txt).ok())
            .and_then(|v| v.get("fingerprint_hex").and_then(Value::as_str).map(str::to_string))
    });
    let ssh_pubkey =
        crate::with_human_id(runtime, SshIdentityKey::from_identity)
            .and_then(Result::ok)
            .map(|k| k.authorized_keys_line().to_string());

    let now = now_unix_secs();
    let backup_age = last_backup_age_secs(home, now);
    let backup_stale = vault_initialized && backup_age.is_none_or(|age| age > BACKUP_STALE_SECS);
    let ssh_socket_path = home.join(SSH_AGENT_SOCKET_NAME).display().to_string();
    let detected_harnesses = detect_installed_harness_ids(false);
    let contacts_count = crate::with_human_id(runtime, |id| {
        load_contacts_list(home, id).map(|v| v.len()).unwrap_or(0)
    })
    .unwrap_or(0);
    let shards_recorded = home.join(".shards_exported_ts").is_file();

    // ── Single checklist derivation (GUI bloopers B-2/B-5) ─────────────
    // Every UI surface (pill, posture ring, banners, doctor) reads THIS list
    // instead of re-deriving done-states from raw fields. Each step's done-
    // state is a measurable fact the user can act on; steps that do not apply
    // to every user are dismissible and excluded from the score.
    let backup_present = backup_verified_present(home, now);
    let pass_count = crate::with_human_id(runtime, |id| {
        pass::pass_entry_count(home, id)
    })
    .unwrap_or(0);
    let secret_count = crate::with_human_id(runtime, |id| {
        crate::api_shield::guarded_secret_count(home, id)
    })
    .unwrap_or(0);
    let harness_wired = origin_app::harness::list_harnesses()
        .iter()
        .any(|h| h.installed && h.wired);
    let checklist = json!([
        { "id": "keys", "label": "Guard an AI API key", "view": "firewall", "dismissible": false,
          "done": secret_count > 0,
          "why": if secret_count > 0 { format!("{secret_count} key(s) guarded") } else { "No API keys guarded yet".into() } },
        { "id": "harness", "label": "Connect an AI harness", "view": "harnesses", "dismissible": true,
          "done": harness_wired,
          "why": if harness_wired { "origin mcp wired into an agent config".to_string() } else { "No agent config wired yet (not needed for vault-only use)".to_string() } },
        { "id": "passwords", "label": "Add passwords / 2FA", "view": "passwords", "dismissible": false,
          "done": pass_count > 0,
          "why": if pass_count > 0 { format!("{pass_count} vault item(s)") } else { "Vault is empty".into() } },
        { "id": "contact", "label": "Save a trusted contact", "view": "contacts", "dismissible": true,
          "done": contacts_count > 0,
          "why": if contacts_count > 0 { format!("{contacts_count} contact(s) pinned") } else { "No peer pinned yet (only needed to share encrypted files)".into() } },
        { "id": "backup", "label": "Create an encrypted backup", "view": "recovery", "dismissible": false,
          "done": backup_present,
          "why": if backup_present { "Verified backup on disk".to_string() } else if let Some(age) = backup_age { format!("Last backup {}s ago or archive missing", age) } else { "No backup recorded yet".to_string() } },
        { "id": "shards", "label": "Export recovery shares", "view": "recovery", "dismissible": false,
          "done": shards_recorded,
          "why": if shards_recorded { "Shard export acknowledged".to_string() } else { "No recovery shares exported yet".to_string() } }
    ]);
    let checklist_open = checklist
        .as_array()
        .map(|a| a.iter().filter(|c| c["done"] == false && c["dismissible"] == false).count())
        .unwrap_or(0);

    match DaemonClient::connect(home) {
        Ok(client) => match (client.ping(), client.account()) {
            (Ok(ping), Ok(account)) => write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "unlocked": true,
                    "ping": ping,
                    "account": account,
                    "human_controls_enabled": human_controls_enabled,
                    "vault_initialized": vault_initialized,
                    "vault_kind": vault_kind,
                    "home_dir": home.display().to_string(),
                    "fingerprint": fingerprint,
                    "ssh_pubkey": ssh_pubkey,
                    "ssh_socket_path": ssh_socket_path,
                    "last_backup_age_secs": backup_age,
                    "backup_stale": backup_stale,
                    "detected_harnesses": detected_harnesses,
                    "contacts_count": contacts_count,
                    "shards_recorded": shards_recorded,
                    "checklist": checklist,
                    "checklist_open": checklist_open,
                    "layers": json!({
                        "shield": if human_controls_enabled { "unlocked" } else { "locked" },
                        "daemon": "attached",
                        "presence": if !runtime.hardening.enforce_presence { "not_required" } else if crate::live_presence_count(runtime) > 0 { "live" } else { "absent" },
                    }),
                    "shield_session_remaining_secs": crate::session_remaining_secs(runtime),
                    "shield_session_ttl_total_secs": crate::session_ttl_total(runtime),
                    "presence_required": runtime.hardening.enforce_presence,
                    "presence_active": crate::live_presence_count(runtime) > 0,
                    "daemon_fingerprint": ping.fingerprint.clone(),
                    "shield_fingerprint": fingerprint.clone(),
                    "identity_mismatch": fingerprint
                        .as_ref()
                        .map(|f| ping.fingerprint != *f)
                        .unwrap_or(false),
                }),
            ),
            (Err(e), _) | (_, Err(e)) => {
                write_json_resp(stream, 502, "Bad Gateway", &json!({ "error": e.to_string() }))
            }
        },
        Err(_) => write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "unlocked": false,
                "human_controls_enabled": human_controls_enabled,
                "vault_initialized": vault_initialized,
                "vault_kind": vault_kind,
                "home_dir": home.display().to_string(),
                "fingerprint": fingerprint,
                "ssh_pubkey": ssh_pubkey,
                "ssh_socket_path": ssh_socket_path,
                "last_backup_age_secs": backup_age,
                "backup_stale": backup_stale,
                "detected_harnesses": detected_harnesses,
                "contacts_count": contacts_count,
                "shards_recorded": shards_recorded,
                "checklist": checklist,
                "checklist_open": checklist_open,
                "layers": json!({
                    "shield": if human_controls_enabled { "unlocked" } else { "locked" },
                    "daemon": "offline",
                    "presence": if !runtime.hardening.enforce_presence { "not_required" } else if crate::live_presence_count(runtime) > 0 { "live" } else { "absent" },
                }),
                "shield_session_remaining_secs": crate::session_remaining_secs(runtime),
                "shield_session_ttl_total_secs": crate::session_ttl_total(runtime),
                "presence_required": runtime.hardening.enforce_presence,
                "presence_active": crate::live_presence_count(runtime) > 0,
                "daemon_fingerprint": None::<String>,
                "shield_fingerprint": fingerprint,
                "identity_mismatch": false,
            }),
        ),
    }
}

pub(crate) fn handle_doctor(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let home = &runtime.home;
    let oidb = home.join("identity.oidb").exists();
    let orgb = home.join("identity.orgb").exists();
    let has_vault = oidb || orgb;
    let ping = DaemonClient::connect(home).ok().and_then(|c| c.ping().ok());
    let now = now_unix_secs();
    let backup_age = last_backup_age_secs(home, now);
    let backup_fresh = has_vault && backup_age.is_some_and(|age| age <= BACKUP_STALE_SECS);
    let shards_recorded = home.join(".shards_exported_ts").is_file();
    let harnesses = detect_installed_harness_ids(false);

    #[allow(unused_mut)]
    let mut home_perms_ok = true;
    #[allow(unused_mut)]
    let mut home_mode_txt = "ok".to_string();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = fs::metadata(home) {
            let mode = m.permissions().mode() & 0o777;
            home_mode_txt = format!("{:03o}", mode);
            if mode & 0o077 != 0 {
                home_perms_ok = false;
            }
        }
    }

    let mut hygiene_count = 0usize;
    if let Ok(cwd) = std::env::current_dir() {
        if let Ok(f) = hygiene::scan_workspace(&cwd) {
            hygiene_count = f.len();
        }
    }

    let mut score: i32 = 0;
    if has_vault {
        score += 25;
    }
    if oidb {
        score += 10;
    }
    if ping.is_some() {
        score += 20;
    }
    if ping.as_ref().is_some_and(|p| p.ssh_agent_active && p.ssh_confirm_required) {
        score += 10;
    }
    if backup_fresh {
        score += 15;
    }
    if shards_recorded {
        score += 10;
    }
    if home_perms_ok {
        score += 10;
    }
    let score = score.clamp(0, 100) as u8;

    let checks = vec![
        json!({
            "id": "vault",
            "label": "Post-Quantum Identity Vault",
            "status": if oidb { "ok" } else if orgb { "info" } else { "warn" },
            "detail": if oidb {
                "OIDB primary + Plausible Deniability P2 decoy vault active"
            } else if orgb {
                "ORGB single vault active (decoy optional via CLI: origin init --decoy)"
            } else {
                "No vault initialized yet"
            },
            "action_view": "recovery"
        }),
        json!({
            "id": "perms",
            "label": "Home Directory Permissions",
            "status": if home_perms_ok { "ok" } else { "warn" },
            "detail": format!("{} mode {}", home.display(), home_mode_txt),
            "action_view": "health"
        }),
        json!({
            "id": "daemon",
            "label": "OACP-1 Firewall Daemon & SSH Guard",
            "status": if ping.is_some() { "ok" } else { "warn" },
            "detail": match &ping {
                Some(p) => format!(
                    "Unlocked ({}m TTL left) · SSH {}",
                    p.remaining_secs.div_ceil(60),
                    if p.ssh_agent_active {
                        if p.ssh_confirm_required { "ask-confirm" } else { "auto-sign" }
                    } else { "disabled" }
                ),
                None => "Session daemon locked — local MCP/proxy routes dormant".to_string(),
            },
            "action_view": "network"
        }),
        json!({
            "id": "backup",
            "label": "Encrypted Full-State Backup (Suite 0x0004)",
            "status": if backup_fresh { "ok" } else { "warn" },
            "detail": match backup_age {
                Some(age) if age <= BACKUP_STALE_SECS => format!("Verified backup created {}s ago", age),
                Some(age) => format!("Backup stale ({}d old)", age / 86_400),
                None => "No encrypted .oenv backup recorded yet".to_string(),
            },
            "action_view": "recovery"
        }),
        json!({
            "id": "shards",
            "label": "Threshold Recovery Shards (OSHD)",
            "status": if shards_recorded { "ok" } else { "info" },
            "detail": if shards_recorded {
                "k-of-n Reed-Solomon recovery shards exported & acknowledged".to_string()
            } else {
                "Optional: generate & save k-of-n offline recovery shards".to_string()
            },
            "action_view": "recovery"
        }),
        json!({
            "id": "harnesses",
            "label": "Detected AI Coding Harnesses",
            "status": "info",
            "detail": if harnesses.is_empty() {
                "No harness binaries detected on PATH".to_string()
            } else {
                format!("Found on PATH: {}", harnesses.join(", "))
            },
            "action_view": "harnesses"
        }),
        json!({
            "id": "hygiene",
            "label": "Workspace Hygiene Context",
            "status": if hygiene_count == 0 { "ok" } else { "warn" },
            "detail": if hygiene_count == 0 {
                "Current working directory clean of obvious secret leaks".to_string()
            } else {
                format!("{hygiene_count} workspace hygiene item(s) flagged")
            },
            "action_view": "scanner"
        }),
    ];

    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "score": score,
            "checks": checks,
            "detected_harnesses": harnesses,
        }),
    );
}

pub(crate) fn handle_identity(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let home = &runtime.home;
    let oidb = home.join("identity.oidb").exists();
    let orgb = home.join("identity.orgb").exists();
    // Identity-first: an unlocked (possibly decoy) session must never have its
    // public bundle silently replaced by the primary bundle cached on disk.
    let bundle_json = crate::with_human_id(runtime, |id| {
        public_bundle_value(id)
            .ok()
            .and_then(|v| serde_json::to_string_pretty(&v).ok())
    })
    .flatten()
    .or_else(|| fs::read_to_string(home.join("public.json")).ok());
    let unlocked = crate::with_human_id(runtime, |id| {
        let acct = id.derive_account().ok();
        let ssh = SshIdentityKey::from_identity(id)
            .ok()
            .map(|k| k.authorized_keys_line().to_string());
        (
            hex::encode(id.fingerprint()),
            acct.as_ref().map(|a| a.grouped()),
            acct.as_ref().map(|a| a.service_hash_hex()),
            ssh,
        )
    });

    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "home_dir": home.display().to_string(),
            "vault_kind": if oidb { "oidb" } else if orgb { "orgb" } else { "uninitialized" },
            "public_bundle_json": bundle_json,
            "fingerprint": unlocked.as_ref().map(|u| &u.0),
            "account_grouped": unlocked.as_ref().and_then(|u| u.1.as_ref()),
            "account_service_hash": unlocked.as_ref().and_then(|u| u.2.as_ref()),
            "ssh_pubkey": unlocked.as_ref().and_then(|u| u.3.as_ref()),
        }),
    );
}
