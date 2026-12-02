// SPDX-License-Identifier: Apache-2.0

//! AI Key Firewall (+`.env` import), Live Approvals, AI Memory Graph, SSH/Vallum
//! PQ Tunnel, Harness Wiring, and EventBus handlers for **Origin Shield**.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use origin_envelope::{ArchivalSignerKey, RecipientPublicKey, SigningIdentity};
use origin_guard::daemon::{
    compute_human_approval_mac, ApprovalDecision, DaemonClient, SecretMetadata,
};
use origin_guard::now_unix_secs;
use origin_guard::ssh_agent::SSH_AGENT_SOCKET_NAME;
use origin_guard::vault::{
    parse_dotenv, validate_env_var_name, validate_origin, validate_secret_name, SecretStore,
};
use origin_identity::{SubkeyDomain, UnlockedIdentity};
use origin_identity_fs::lock_vault_file;
use origin_memory::{EvidenceKind, MemoryGraph, MemoryQuery, TrustLevel};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{http_reason, write_atomic_0600, write_human_disabled, write_json_resp, ParsedHttpReq, ShieldRuntime};

#[derive(Deserialize)]
struct SecretUpsertBody {
    name: String,
    upstream: String,
    value: String,
    #[serde(default)]
    env_var: Option<String>,
}

#[derive(Deserialize)]
struct SecretDeleteBody {
    name: String,
}

#[derive(Deserialize)]
struct SecretImportDotenvBody {
    dotenv_text: String,
    #[serde(default)]
    default_upstream: Option<String>,
    #[serde(default)]
    dry_run: Option<bool>,
}

#[derive(Deserialize)]
struct ResolveApprovalBody {
    id: String,
    decision: String,
}

#[derive(Deserialize)]
struct MemoryAddBody {
    title: String,
    body: String,
    #[serde(default)]
    topics: Vec<String>,
    #[serde(default)]
    evidence: Option<String>,
    #[serde(default)]
    human_only: bool,
}

#[derive(Deserialize)]
struct ApproveBody {
    node_id: String,
}

#[derive(Deserialize)]
struct RevokeBody {
    node_id: String,
    reason: String,
}

#[derive(Deserialize)]
struct RollbackBody {
    agent_label: String,
    reason: String,
}

#[derive(Deserialize)]
struct WireHarnessBody {
    harness: String,
    #[serde(default)]
    target_dir: Option<String>,
}

// ── AI Key Firewall (`secrets.ogv`) ──────────────────────────────────────

pub(crate) fn handle_secrets_list(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let home = &runtime.home;
    match DaemonClient::connect(home) {
        Ok(client) => match client.list_secrets() {
            Ok(secrets) => write_json_resp(stream, 200, "OK", &json!({ "secrets": secrets })),
            Err(e) => {
                write_json_resp(stream, 502, "Bad Gateway", &json!({ "error": e.to_string() }))
            }
        },
        Err(_) => {
            let fallback = crate::with_human_id(runtime, |id| load_secrets_meta(home, id))
                .and_then(Result::ok)
                .unwrap_or_default();
            write_json_resp(stream, 200, "OK", &json!({ "secrets": fallback }));
        }
    }
}

/// Number of guarded API keys (for the status checklist). Never surfaces values.
pub(crate) fn guarded_secret_count(home: &Path, id: &UnlockedIdentity) -> usize {
    load_secrets_meta(home, id).map(|v| v.len()).unwrap_or(0)
}

fn load_secrets_meta(home: &Path, id: &UnlockedIdentity) -> Result<Vec<SecretMetadata>, String> {
    let secrets_path = home.join("secrets.ogv");
    if !secrets_path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read(&secrets_path).map_err(|e| format!("reading secrets.ogv: {e}"))?;
    let key = Zeroizing::new(
        id.derive_domain_seed(SubkeyDomain::Arca)
            .map_err(|e| e.to_string())?,
    );
    let store = SecretStore::load_from_bytes(&raw, &key).map_err(|e| e.to_string())?;
    Ok(store
        .list()
        .map(|e| SecretMetadata {
            name: e.name.clone(),
            allowed_origins: e.allowed_origins.clone(),
            default_env_var: e.default_env_var.clone(),
            default_base_url_env: e.default_base_url_env.clone(),
        })
        .collect())
}

pub(crate) fn handle_secret_upsert(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = crate::with_human_id(runtime, |id| -> Result<(String, String), (u16, String)> {
        let payload = serde_json::from_slice::<SecretUpsertBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let name = payload.name.trim().to_string();
        let upstream = payload.upstream.trim().to_string();
        validate_secret_name(&name).map_err(|e| (400, e.to_string()))?;
        validate_origin(&upstream).map_err(|e| (400, e.to_string()))?;
        let value = Zeroizing::new(payload.value);
        if value.is_empty() {
            return Err((400, "secret value cannot be empty".to_string()));
        }

        let secrets_path = runtime.home.join("secrets.ogv");
        let _lock = lock_vault_file(&secrets_path)
            .map_err(|e| (500, format!("locking secrets.ogv: {e}")))?;
        let key = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Arca)
                .map_err(|e| (500, e.to_string()))?,
        );
        let existing = if secrets_path.is_file() {
            Some(
                fs::read(&secrets_path)
                    .map_err(|e| (500, format!("reading secrets.ogv: {e}")))?,
            )
        } else {
            None
        };
        let mut store = match existing.as_deref() {
            Some(raw) => SecretStore::load_from_bytes(raw, &key)
                .map_err(|e| (500, e.to_string()))?,
            None => SecretStore::default(),
        };
        let eff_env = payload
            .env_var
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| Some(name.clone()));
        // `env_var` reaches `Command::env`/`env_remove` in `origin guard run`:
        // unvalidated names could shadow PATH/LD_PRELOAD/NODE_OPTIONS or Origin
        // Guard's own injection namespace (F-11).
        validate_env_var_name(eff_env.as_deref().unwrap_or(&name)).map_err(|e| (400, e.to_string()))?;
        store
            .upsert(&name, value, &upstream, eff_env, None)
            .map_err(|e| (400, e.to_string()))?;
        let encoded = store
            .save_into_bytes(existing.as_deref(), &key)
            .map_err(|e| (500, e.to_string()))?;
        write_atomic_0600(&secrets_path, &encoded).map_err(|e| (500, e))?;
        Ok((name, upstream))
    }) else {
        write_human_disabled(stream, "unlock vault first to modify secrets.ogv");
        return;
    };

    match res {
        Ok((name, upstream)) => {
            write_json_resp(stream, 200, "OK", &json!({ "saved": name, "upstream": upstream }))
        }
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }))
        }
    }
}

pub(crate) fn handle_secret_delete(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = crate::with_human_id(runtime, |id| -> Result<bool, (u16, String)> {
        let payload = serde_json::from_slice::<SecretDeleteBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let secrets_path = runtime.home.join("secrets.ogv");
        if !secrets_path.is_file() {
            return Ok(false);
        }
        let _lock = lock_vault_file(&secrets_path)
            .map_err(|e| (500, format!("locking secrets.ogv: {e}")))?;
        let key = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Arca)
                .map_err(|e| (500, e.to_string()))?,
        );
        let existing =
            fs::read(&secrets_path).map_err(|e| (500, format!("reading secrets.ogv: {e}")))?;
        let mut store = SecretStore::load_from_bytes(&existing, &key)
            .map_err(|e| (500, e.to_string()))?;
        let removed = store.remove(payload.name.trim());
        if removed {
            let encoded = store
                .save_into_bytes(Some(&existing), &key)
                .map_err(|e| (500, e.to_string()))?;
            write_atomic_0600(&secrets_path, &encoded).map_err(|e| (500, e))?;
        }
        Ok(removed)
    }) else {
        write_human_disabled(stream, "unlock vault first to modify secrets.ogv");
        return;
    };

    match res {
        Ok(removed) => write_json_resp(stream, 200, "OK", &json!({ "removed": removed })),
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }))
        }
    }
}

pub(crate) fn handle_secret_import_dotenv(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = crate::with_human_id(runtime, |id| -> Result<Value, (u16, String)> {
        let payload = serde_json::from_slice::<SecretImportDotenvBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let default_upstream = payload
            .default_upstream
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(u) = default_upstream {
            validate_origin(u).map_err(|e| (400, e.to_string()))?;
        }

        let candidates = parse_dotenv(&payload.dotenv_text);
        if candidates.is_empty() {
            return Err((400, "no KEY=VALUE entries found in .env text".to_string()));
        }

        if payload.dry_run.unwrap_or(false) {
            let list: Vec<Value> = candidates
                .iter()
                .map(|c| {
                    json!({
                        "env_var": c.env_var,
                        "suggested_origin": default_upstream.or(c.suggested_origin),
                    })
                })
                .collect();
            return Ok(json!({ "dry_run": true, "candidates": list }));
        }

        let secrets_path = runtime.home.join("secrets.ogv");
        let _lock = lock_vault_file(&secrets_path)
            .map_err(|e| (500, format!("locking secrets.ogv: {e}")))?;
        let key = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Arca)
                .map_err(|e| (500, e.to_string()))?,
        );
        let existing = if secrets_path.is_file() {
            Some(
                fs::read(&secrets_path)
                    .map_err(|e| (500, format!("reading secrets.ogv: {e}")))?,
            )
        } else {
            None
        };
        let mut store = match existing.as_deref() {
            Some(raw) => SecretStore::load_from_bytes(raw, &key)
                .map_err(|e| (500, e.to_string()))?,
            None => SecretStore::default(),
        };

        let mut imported = 0usize;
        let mut skipped = 0usize;
        for c in candidates {
            let Some(origin) = default_upstream.or(c.suggested_origin) else {
                skipped += 1;
                continue;
            };
            if validate_secret_name(&c.env_var).is_err() {
                skipped += 1;
                continue;
            }
            if store
                .upsert(c.env_var.clone(), c.value, origin, Some(c.env_var), None)
                .is_ok()
            {
                imported += 1;
            } else {
                skipped += 1;
            }
        }

        if imported > 0 {
            let encoded = store
                .save_into_bytes(existing.as_deref(), &key)
                .map_err(|e| (500, e.to_string()))?;
            write_atomic_0600(&secrets_path, &encoded).map_err(|e| (500, e))?;
        }
        Ok(json!({ "dry_run": false, "imported": imported, "skipped": skipped }))
    }) else {
        write_human_disabled(stream, "unlock vault first to import .env credentials");
        return;
    };

    match res {
        Ok(val) => write_json_resp(stream, 200, "OK", &val),
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }))
        }
    }
}

// ── Runtime Approvals & Events ───────────────────────────────────────────

pub(crate) fn handle_approvals_list(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    match DaemonClient::connect(&runtime.home) {
        Ok(client) => match client.list_approvals() {
            Ok(pending) => write_json_resp(stream, 200, "OK", &json!({ "pending": pending })),
            Err(e) => {
                write_json_resp(stream, 502, "Bad Gateway", &json!({ "error": e.to_string() }))
            }
        },
        Err(_) => write_json_resp(stream, 200, "OK", &json!({ "pending": [] })),
    }
}

pub(crate) fn handle_approval_resolve(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(mac_res) = crate::with_human_id(runtime, |id| {
        let Ok(payload) = serde_json::from_slice::<ResolveApprovalBody>(&req.body) else {
            return Err((400, "invalid JSON body".to_string()));
        };
        let decision = match payload.decision.as_str() {
            "allow_once" => ApprovalDecision::AllowOnce,
            "allow_15m" => ApprovalDecision::AllowForSecs { secs: 900 },
            "deny" => ApprovalDecision::Deny,
            other => {
                return Err((
                    400,
                    format!(
                        "unknown approval decision '{other}' (expected allow_once | allow_15m | deny)"
                    ),
                ))
            }
        };
        let mac = compute_human_approval_mac(id.seed_bytes(), &payload.id, &decision);
        Ok((payload.id, decision, mac))
    }) else {
        write_human_disabled(
            stream,
            "human authority disabled; run `origin approve` or unlock Origin Shield",
        );
        return;
    };

    let (id, decision, mac) = match mac_res {
        Ok(v) => v,
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
    };

    match DaemonClient::connect(&runtime.home) {
        Ok(client) => match client.resolve_approval(&id, decision, &mac) {
            Ok(()) => write_json_resp(stream, 200, "OK", &json!({ "resolved": id })),
            Err(e) => {
                write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() }))
            }
        },
        Err(_) => write_json_resp(
            stream,
            409,
            "Conflict",
            &json!({ "error": "vault session is locked" }),
        ),
    }
}

pub(crate) fn handle_events_list(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    match DaemonClient::connect(&runtime.home) {
        Ok(client) => match client.events(0) {
            Ok(events) => write_json_resp(stream, 200, "OK", &json!({ "events": events })),
            Err(e) => {
                write_json_resp(stream, 502, "Bad Gateway", &json!({ "error": e.to_string() }))
            }
        },
        Err(_) => write_json_resp(stream, 200, "OK", &json!({ "events": [] })),
    }
}

// ── AI Memory Provenance Graph ───────────────────────────────────────────

pub(crate) fn handle_memory_quarantine(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let home = &runtime.home;
    match DaemonClient::connect(home) {
        Ok(client) => {
            let q = MemoryQuery {
                min_trust: TrustLevel::AgentQuarantined,
                include_revoked: false,
                limit: 200,
                ..Default::default()
            };
            match client.memory_query(&q) {
                Ok(hits) => {
                    let pending: Vec<_> = hits
                        .into_iter()
                        .filter(|h| h.effective_trust == TrustLevel::AgentQuarantined && !h.revoked)
                        .map(|h| h.node)
                        .collect();
                    write_json_resp(stream, 200, "OK", &json!({ "pending": pending }))
                }
                Err(e) => write_json_resp(
                    stream,
                    502,
                    "Bad Gateway",
                    &json!({ "error": e.to_string() }),
                ),
            }
        }
        Err(_) => {
            let pending: Vec<origin_memory::MemoryNode> = crate::with_human_id(runtime, |id| {
                load_memory_graph(home, id)
                    .map(|g| g.quarantined_pending().into_iter().cloned().collect())
                    .unwrap_or_default()
            })
            .unwrap_or_default();
            write_json_resp(stream, 200, "OK", &json!({ "pending": pending }))
        }
    }
}

pub(crate) fn handle_memory_list(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let query_str = req.target.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut text: Option<String> = None;
    let mut include_quarantined = true;
    let mut include_revoked = false;
    for pair in query_str.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let dec = percent_decode(v);
        match k {
            "q" if !dec.trim().is_empty() => text = Some(dec),
            "include_quarantined" => include_quarantined = dec != "false" && dec != "0",
            "include_revoked" => include_revoked = dec == "true" || dec == "1",
            _ => {}
        }
    }

    let q = MemoryQuery {
        text,
        topic: None,
        since: None,
        until: None,
        min_trust: if include_quarantined {
            TrustLevel::AgentQuarantined
        } else {
            TrustLevel::AgentApproved
        },
        include_revoked,
        // Authenticated human Shield operator can view Human-Only notes;
        // agent daemon IPC (`agent.sock`) remains fail-closed (`include_human_only: false`).
        include_human_only: true,
        limit: 200,
    };

    // S-02: make the authorization state explicit. RAM identity (unlocked) wins;
    // daemon fallback works but is BADGED; fully locked and daemon-less is 403,
    // not a silent empty list.
    let home = &runtime.home;
    if let Some(hits) = crate::with_human_id(runtime, |id| {
        load_memory_graph(home, id)
            .map(|g| g.query(&q))
            .unwrap_or_default()
    }) {
        write_json_resp(
            stream,
            200,
            "OK",
            &json!({ "hits": hits, "source": "shield_identity" }),
        );
        return;
    }
    if let Ok(client) = DaemonClient::connect(home) {
        let hits = client.memory_query(&q).unwrap_or_default();
        write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "hits": hits,
                "source": "daemon_fallback",
                "shield_locked": true,
                "filtered_by": "human_only_excluded_by_daemon",
            }),
        );
        return;
    }
    write_json_resp(
        stream,
        403,
        "Forbidden",
        &json!({ "error": "unlock vault first (no live session daemon)" }),
    );
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (
                (b[i + 1] as char).to_digit(16),
                (b[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
            out.push(b[i]);
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn load_memory_graph(home: &Path, id: &UnlockedIdentity) -> Option<MemoryGraph> {
    let mem_path = home.join("memory.ogm");
    if !mem_path.is_file() {
        return Some(MemoryGraph::default());
    }
    let raw = fs::read(&mem_path).ok()?;
    let key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Memory).ok()?);
    MemoryGraph::load_from_bytes(&raw, &key).ok()
}

pub(crate) fn handle_memory_add(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<MemoryAddBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let evidence = match payload
        .evidence
        .as_deref()
        .unwrap_or("documented")
        .to_ascii_lowercase()
        .as_str()
    {
        "documented" => EvidenceKind::Documented,
        "assertion" => EvidenceKind::Assertion,
        "summary" => EvidenceKind::Summary,
        "observation" => EvidenceKind::Observation,
        other => {
            write_json_resp(
                stream,
                400,
                "Bad Request",
                &json!({ "error": format!("unknown evidence kind '{other}'") }),
            );
            return;
        }
    };
    let Some(res) = crate::with_human_id(runtime, |id| -> Result<(String, String), String> {
        let fp = hex::encode(id.fingerprint());
        let mut node_id = String::new();
        mutate_human_memory(&runtime.home, id, |g| {
            let n = g.add_human_with_scope(
                payload.title.trim(),
                payload.body.clone(),
                payload.topics.clone(),
                Vec::new(),
                evidence,
                fp,
                now_unix_secs(),
                payload.human_only,
            )?;
            node_id = n.id.clone();
            Ok(())
        })?;
        Ok((node_id, payload.title))
    }) else {
        write_human_disabled(stream, "unlock vault first to add human_trusted memory");
        return;
    };
    match res {
        Ok((id, title)) => write_json_resp(
            stream,
            200,
            "OK",
            &json!({ "id": id, "title": title, "human_only": payload.human_only }),
        ),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

pub(crate) fn handle_memory_verify(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    match DaemonClient::connect(&runtime.home) {
        Ok(client) => match client.memory_verify() {
            Ok(rep) => write_json_resp(
                stream,
                200,
                "OK",
                &serde_json::to_value(rep).unwrap_or_default(),
            ),
            Err(e) => {
                write_json_resp(stream, 502, "Bad Gateway", &json!({ "error": e.to_string() }))
            }
        },
        Err(_) => write_json_resp(
            stream,
            409,
            "Conflict",
            &json!({ "error": "vault session is locked" }),
        ),
    }
}

pub(crate) fn handle_memory_approve(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<ApproveBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let Some(res) = crate::with_human_id(runtime, |id| {
        mutate_human_memory(&runtime.home, id, |g| {
            g.approve(&payload.node_id, now_unix_secs()).map(|_| ())
        })
    }) else {
        write_human_disabled(
            stream,
            "human authority disabled; run `origin memory approve` or unlock Origin Shield",
        );
        return;
    };
    match res {
        Ok(()) => write_json_resp(stream, 200, "OK", &json!({ "approved": payload.node_id })),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

pub(crate) fn handle_memory_revoke(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<RevokeBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let Some(res) = crate::with_human_id(runtime, |id| {
        mutate_human_memory(&runtime.home, id, |g| {
            g.revoke(&payload.node_id, &payload.reason, now_unix_secs())
                .map(|_| ())
        })
    }) else {
        write_human_disabled(
            stream,
            "human authority disabled; run `origin memory revoke` or unlock Origin Shield",
        );
        return;
    };
    match res {
        Ok(()) => write_json_resp(stream, 200, "OK", &json!({ "revoked": payload.node_id })),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

pub(crate) fn handle_memory_rollback(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<RollbackBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let Some(res) = crate::with_human_id(runtime, |id| {
        let mut count = 0usize;
        mutate_human_memory(&runtime.home, id, |g| {
            count = g.rollback_agent(&payload.agent_label, &payload.reason, now_unix_secs())?;
            Ok(())
        })
        .map(|()| count)
    }) else {
        write_human_disabled(
            stream,
            "human authority disabled; run `origin memory rollback` or unlock Origin Shield",
        );
        return;
    };
    match res {
        Ok(count) => write_json_resp(
            stream,
            200,
            "OK",
            &json!({ "agent_label": payload.agent_label, "revoked_count": count }),
        ),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

fn mutate_human_memory(
    home: &Path,
    id: &UnlockedIdentity,
    op: impl FnOnce(&mut MemoryGraph) -> Result<(), origin_memory::MemoryError>,
) -> Result<(), String> {
    let mem_path = home.join("memory.ogm");
    let _lock = lock_vault_file(&mem_path).map_err(|e| format!("locking memory.ogm: {e}"))?;
    let key = Zeroizing::new(
        id.derive_domain_seed(SubkeyDomain::Memory)
            .map_err(|e| e.to_string())?,
    );
    let existing_raw = if mem_path.exists() {
        Some(fs::read(&mem_path).map_err(|e| format!("reading memory.ogm: {e}"))?)
    } else {
        None
    };
    let mut graph = match existing_raw.as_deref() {
        Some(raw) => MemoryGraph::load_from_bytes(raw, &key).map_err(|e| e.to_string())?,
        None => MemoryGraph::default(),
    };

    op(&mut graph).map_err(|e| e.to_string())?;

    let notary_seed = Zeroizing::new(
        id.derive_domain_seed(SubkeyDomain::Notary)
            .map_err(|e| e.to_string())?,
    );
    let signing_id = SigningIdentity::from_seed(&notary_seed, &SubkeyDomain::Notary.as_label())
        .map_err(|e| e.to_string())?;
    let sig_keys = id
        .derive_signing_keys(SubkeyDomain::Notary)
        .map_err(|e| e.to_string())?;
    graph
        .seal_signature(&signing_id, ArchivalSignerKey::Slh128f(&sig_keys.slh_128f_sk))
        .map_err(|e| e.to_string())?;

    let encoded = graph
        .save_into_bytes(existing_raw.as_deref(), &key)
        .map_err(|e| e.to_string())?;
    write_atomic_0600(&mem_path, &encoded)
}

// ── Vallum PQ Tunnel Identity (`SubkeyDomain::Vallum`) ───────────────────

pub(crate) fn handle_tunnel_identity(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let Some(res) = crate::with_human_id(runtime, |id| -> Result<Value, String> {
        let fp_hex = hex::encode(id.fingerprint());
        let acct = id.derive_account().map_err(|e| e.to_string())?;
        let oip1_service_hash = acct.service_hash_hex();
        let kem = id.derive_kem_keys(SubkeyDomain::Vallum).map_err(|e| e.to_string())?;
        let sig = id.derive_signing_keys(SubkeyDomain::Vallum).map_err(|e| e.to_string())?;

        let recip = RecipientPublicKey::X25519NtruHqc(kem.suite_0004_pk);
        let key_id_hex = hex::encode(recip.key_id());
        let b64 = base64::engine::general_purpose::STANDARD;
        let kem_pk_b64 = b64.encode(recip.to_wire_bytes());
        let peer_line = format!("vallum-pq:0x0004:{key_id_hex}:{kem_pk_b64}");

        Ok(json!({
            "format": "origin-vallum-peer-v1",
            "domain": SubkeyDomain::Vallum.as_label(),
            "suite": "x25519+sntrup761+hqc-128",
            "suite_hex": "0x0004",
            "fingerprint_hex": fp_hex,
            "oip1_service_hash": oip1_service_hash,
            "key_id_hex": key_id_hex,
            "kem_pk_b64": kem_pk_b64,
            "ed25519_pk_b64": b64.encode(sig.hybrid.ed25519_pk().to_bytes()),
            "falcon1024_pk_b64": b64.encode(sig.hybrid.falcon1024_pk().as_bytes()),
            "peer_line": peer_line,
        }))
    }) else {
        write_human_disabled(stream, "unlock vault first to derive PQ tunnel identity");
        return;
    };

    match res {
        Ok(val) => write_json_resp(stream, 200, "OK", &val),
        Err(e) => write_json_resp(stream, 500, "Internal Server Error", &json!({ "error": e })),
    }
}

// ── AI Harnesses Detection & Non-Destructive Wiring ──────────────────────

pub(crate) fn handle_harnesses_list(stream: &mut TcpStream) {
    let list = origin_app::harness::list_harnesses();
    write_json_resp(stream, 200, "OK", &json!({ "harnesses": list }));
}

pub(crate) fn handle_harness_wire(stream: &mut TcpStream, req: &ParsedHttpReq) {
    let Ok(payload) = serde_json::from_slice::<WireHarnessBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let target_dir = payload
        .target_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|dir| crate::safe_external_path(dir, "target_dir"));
    let target_dir = match target_dir {
        Some(Ok(p)) => Some(p),
        Some(Err((code, msg))) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
        None => None,
    };
    match origin_app::harness::wire_harness(&payload.harness, target_dir.as_deref()) {
        Ok((id, cfg_path)) => write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "harness": id,
                "path": cfg_path.display().to_string(),
                "written": true,
            }),
        ),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_ssh_test(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let sock_path = runtime.home.join(SSH_AGENT_SOCKET_NAME);
    let sock_str = sock_path.display().to_string();
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let Ok(mut conn) = UnixStream::connect(&sock_path) else {
            write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "ok": false,
                    "key_count": 0,
                    "socket_path": sock_str,
                    "error": "SSH agent socket not listening (unlock daemon with SSH enabled)",
                }),
            );
            return;
        };
        let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = conn.set_write_timeout(Some(Duration::from_secs(2)));
        // RFC SSH agent protocol: SSH_AGENTC_REQUEST_IDENTITIES (11)
        if conn.write_all(&[0, 0, 0, 1, 11]).is_err() || conn.flush().is_err() {
            write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "ok": false,
                    "key_count": 0,
                    "socket_path": sock_str,
                    "error": "Failed sending SSH_AGENTC_REQUEST_IDENTITIES",
                }),
            );
            return;
        }
        let mut len_buf = [0u8; 4];
        if conn.read_exact(&mut len_buf).is_err() {
            write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "ok": false,
                    "key_count": 0,
                    "socket_path": sock_str,
                    "error": "No response from ssh-agent socket",
                }),
            );
            return;
        }
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if !(5..=1024 * 1024).contains(&frame_len) {
            write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "ok": false,
                    "key_count": 0,
                    "socket_path": sock_str,
                    "error": "Invalid SSH agent frame size",
                }),
            );
            return;
        }
        let mut payload = vec![0u8; frame_len];
        if conn.read_exact(&mut payload).is_err() || payload[0] != 12 {
            write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "ok": false,
                    "key_count": 0,
                    "socket_path": sock_str,
                    "error": "Unexpected SSH agent reply type",
                }),
            );
            return;
        }
        let key_count = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
        write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "ok": true,
                "key_count": key_count,
                "socket_path": sock_str,
            }),
        );
    }
    #[cfg(not(unix))]
    {
        write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "ok": false,
                "key_count": 0,
                "socket_path": sock_str,
                "error": "SSH Unix domain agent requires Unix OS",
            }),
        );
    }
}

pub(crate) fn handle_harness_test(stream: &mut TcpStream, req: &ParsedHttpReq) {
    let Ok(payload) = serde_json::from_slice::<WireHarnessBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let target_dir = payload
        .target_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|dir| crate::safe_external_path(dir, "target_dir"));
    let target_dir = match target_dir {
        Some(Ok(p)) => Some(p),
        Some(Err((code, msg))) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
        None => None,
    };
    let report = origin_app::harness::test_harness_connection(&payload.harness, target_dir.as_deref());
    write_json_resp(
        stream,
        200,
        "OK",
        &serde_json::to_value(report).unwrap_or_default(),
    );
}
