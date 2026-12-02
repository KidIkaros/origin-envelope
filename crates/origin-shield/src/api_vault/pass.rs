// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Stdio};

use origin_app::bitwarden::{check_bw_status, fetch_from_bw_cli, merge_bitwarden_into_vault};
use origin_guard::now_unix_secs;
use origin_identity::{SubkeyDomain, UnlockedIdentity};
use origin_identity_fs::lock_vault_file;
use origin_pass::{
    generate_password, import_bitwarden_json, import_csv, CardDetails, ContactEntry, ContactsBook,
    CustomField, IdentityDetails, ImportFormat, PassEntry, PassItemKind, PassMetadata, PassVault,
};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{
    http_reason, public_bundle_from_json, write_atomic_0600, write_human_disabled, write_json_resp,
    ParsedHttpReq, ShieldRuntime,
};

#[derive(Deserialize)]
struct ContactUpsertBody {
    name: String,
    public_bundle_json: String,
    #[serde(default)]
    notes: Option<String>,
}

#[derive(Deserialize)]
struct ContactDeleteBody {
    name: String,
}

#[derive(Deserialize)]
struct PassCustomFieldBody {
    name: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    hidden: bool,
}

#[derive(Deserialize)]
struct PassCardBody {
    #[serde(default)]
    cardholder_name: String,
    #[serde(default)]
    brand: String,
    #[serde(default)]
    number: String,
    #[serde(default)]
    exp_month: String,
    #[serde(default)]
    exp_year: String,
    #[serde(default)]
    code: String,
}

#[derive(Deserialize)]
struct PassIdentityBody {
    #[serde(default)]
    title: String,
    #[serde(default)]
    first_name: String,
    #[serde(default)]
    last_name: String,
    #[serde(default)]
    company: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    phone: String,
    #[serde(default)]
    address1: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    postal_code: String,
    #[serde(default)]
    country: String,
}

#[derive(Deserialize)]
struct PassUpsertBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    kind: Option<PassItemKind>,
    name: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    uris: Option<Vec<String>>,
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    favorite: Option<bool>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    totp_secret_b32: Option<String>,
    #[serde(default)]
    custom_fields: Option<Vec<PassCustomFieldBody>>,
    #[serde(default)]
    card: Option<PassCardBody>,
    #[serde(default)]
    identity: Option<PassIdentityBody>,
}

#[derive(Deserialize)]
struct PassDeleteBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct PassGenerateBody {
    #[serde(default)]
    length: Option<usize>,
    #[serde(default)]
    symbols: Option<bool>,
}

#[derive(Deserialize)]
struct PassCopyBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    field: String,
}

#[derive(Deserialize)]
struct PassRevealBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    include_secrets: bool,
}

#[derive(Deserialize)]
struct PassMatchOriginBody {
    origin: String,
}

#[derive(Deserialize)]
struct PassFillBody {
    id: String,
    #[serde(default)]
    origin: Option<String>,
}

#[derive(Deserialize)]
struct PassImportCsvBody {
    format: String,
    csv_text: String,
}

#[derive(Deserialize)]
struct PassImportJsonBody {
    json_text: String,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Deserialize)]
struct PassBwSyncBody {
    bw_session: String,
    #[serde(default)]
    dry_run: bool,
}

pub(crate) fn load_contacts_list(
    home: &Path,
    id: &UnlockedIdentity,
) -> Result<Vec<ContactEntry>, String> {
    let path = home.join("contacts.ogc");
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read(&path).map_err(|e| format!("reading contacts.ogc: {e}"))?;
    let key = Zeroizing::new(
        id.derive_domain_seed(SubkeyDomain::Contacts)
            .map_err(|e| e.to_string())?,
    );
    let book = ContactsBook::load_from_bytes(&raw, &key).map_err(|e| e.to_string())?;
    Ok(book.list().into_iter().cloned().collect())
}

pub(crate) fn handle_contacts_list(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let Some(res) = crate::with_human_id(runtime, |id| load_contacts_list(&runtime.home, id)) else {
        write_human_disabled(stream, "unlock vault first to access contacts.ogc");
        return;
    };
    match res {
        Ok(contacts) => write_json_resp(stream, 200, "OK", &json!({ "contacts": contacts })),
        Err(e) => write_json_resp(stream, 500, "Internal Server Error", &json!({ "error": e })),
    }
}

pub(crate) fn handle_contacts_upsert(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = crate::with_human_id(runtime, |id| -> Result<(String, String), (u16, String)> {
        let payload = serde_json::from_slice::<ContactUpsertBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let bundle = public_bundle_from_json(&payload.public_bundle_json).map_err(|e| (400, e))?;
        let name = payload.name.trim().to_string();
        let entry = ContactEntry {
            name: name.clone(),
            fingerprint_hex: bundle.fingerprint_hex.clone(),
            public_bundle_json: payload.public_bundle_json.trim().to_string(),
            notes: payload
                .notes
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            added_at: now_unix_secs(),
        };

        let path = runtime.home.join("contacts.ogc");
        let _lock = lock_vault_file(&path).map_err(|e| (500, format!("locking contacts.ogc: {e}")))?;
        let key = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Contacts)
                .map_err(|e| (500, e.to_string()))?,
        );
        let existing = if path.is_file() {
            Some(fs::read(&path).map_err(|e| (500, format!("reading contacts.ogc: {e}")))?)
        } else {
            None
        };
        let mut book = match existing.as_deref() {
            Some(raw) => {
                ContactsBook::load_from_bytes(raw, &key).map_err(|e| (500, e.to_string()))?
            }
            None => ContactsBook::default(),
        };
        book.upsert(entry).map_err(|e| (400, e.to_string()))?;
        let encoded = book
            .save_into_bytes(existing.as_deref(), &key)
            .map_err(|e| (500, e.to_string()))?;
        write_atomic_0600(&path, &encoded).map_err(|e| (500, e))?;
        Ok((name, bundle.fingerprint_hex))
    }) else {
        write_human_disabled(stream, "unlock vault first to modify contacts.ogc");
        return;
    };

    match res {
        Ok((name, fp)) => {
            write_json_resp(stream, 200, "OK", &json!({ "saved": name, "fingerprint_hex": fp }))
        }
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_contacts_delete(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = crate::with_human_id(runtime, |id| -> Result<bool, (u16, String)> {
        let payload = serde_json::from_slice::<ContactDeleteBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let path = runtime.home.join("contacts.ogc");
        if !path.is_file() {
            return Ok(false);
        }
        let _lock = lock_vault_file(&path).map_err(|e| (500, format!("locking contacts.ogc: {e}")))?;
        let key = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Contacts)
                .map_err(|e| (500, e.to_string()))?,
        );
        let existing = fs::read(&path).map_err(|e| (500, format!("reading contacts.ogc: {e}")))?;
        let mut book =
            ContactsBook::load_from_bytes(&existing, &key).map_err(|e| (500, e.to_string()))?;
        let removed = book.remove(payload.name.trim());
        if removed {
            let encoded = book
                .save_into_bytes(Some(&existing), &key)
                .map_err(|e| (500, e.to_string()))?;
            write_atomic_0600(&path, &encoded).map_err(|e| (500, e))?;
        }
        Ok(removed)
    }) else {
        write_human_disabled(stream, "unlock vault first to modify contacts.ogc");
        return;
    };

    match res {
        Ok(removed) => write_json_resp(stream, 200, "OK", &json!({ "removed": removed })),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

/// Number of vault items (for the status checklist).
pub(crate) fn pass_entry_count(home: &Path, id: &UnlockedIdentity) -> usize {
    let pass_path = home.join("pass.ogp");
    let Ok(raw) = fs::read(&pass_path) else {
        return 0;
    };
    let Ok(key) = id.derive_domain_seed(SubkeyDomain::Pass) else {
        return 0;
    };
    PassVault::load_from_bytes(&raw, &Zeroizing::new(key))
        .map(|v| v.list_meta().len())
        .unwrap_or(0)
}

fn read_pass_vault<R>(
    runtime: &ShieldRuntime,
    f: impl FnOnce(&PassVault) -> Result<R, (u16, String)>,
) -> Option<Result<R, (u16, String)>> {
    crate::with_human_id(runtime, |id| {
        let pass_path = runtime.home.join("pass.ogp");
        if !pass_path.exists() {
            return f(&PassVault::default());
        }
        let raw = fs::read(&pass_path).map_err(|e| (500, format!("reading pass.ogp: {e}")))?;
        let key = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Pass)
                .map_err(|e| (500, e.to_string()))?,
        );
        let vault = PassVault::load_from_bytes(&raw, &key).map_err(|e| (500, e.to_string()))?;
        f(&vault)
    })
}

fn mutate_pass_vault<R>(
    runtime: &ShieldRuntime,
    f: impl FnOnce(&mut PassVault) -> Result<(bool, R), (u16, String)>,
) -> Option<Result<R, (u16, String)>> {
    crate::with_human_id(runtime, |id| {
        let pass_path = runtime.home.join("pass.ogp");
        let _lock =
            lock_vault_file(&pass_path).map_err(|e| (500, format!("locking pass.ogp: {e}")))?;
        let key = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Pass)
                .map_err(|e| (500, e.to_string()))?,
        );
        let existing = if pass_path.is_file() {
            Some(fs::read(&pass_path).map_err(|e| (500, format!("reading pass.ogp: {e}")))?)
        } else {
            None
        };
        let mut vault = match existing.as_deref() {
            Some(raw) => PassVault::load_from_bytes(raw, &key).map_err(|e| (500, e.to_string()))?,
            None => PassVault::default(),
        };
        let (dirty, out) = f(&mut vault)?;
        if dirty {
            let encoded = vault
                .save_into_bytes(existing.as_deref(), &key)
                .map_err(|e| (500, e.to_string()))?;
            write_atomic_0600(&pass_path, &encoded).map_err(|e| (500, e))?;
        }
        Ok(out)
    })
}

fn meta_to_json(vault: &PassVault, m: &PassMetadata, now: u64) -> Value {
    let (totp_code, totp_rem) = if m.has_totp {
        vault
            .totp_code(&m.id, now)
            .map(|(c, r)| (Some(c), Some(r)))
            .unwrap_or((None, None))
    } else {
        (None, None)
    };
    json!({
        "id": m.id,
        "kind": m.kind,
        "name": m.name,
        "username": m.username,
        "url": m.url,
        "uris": m.uris,
        "folder": m.folder,
        "tags": m.tags,
        "favorite": m.favorite,
        "has_password": m.has_password,
        "has_notes": m.has_notes,
        "has_totp": m.has_totp,
        "totp_code": totp_code,
        "totp_remaining_secs": totp_rem,
        "custom_field_count": m.custom_field_count,
        "card_brand": m.card_brand,
        "card_last4": m.card_last4,
        "identity_email": m.identity_email,
        "password_weak": m.password_weak,
        "password_reused_count": m.password_reused_count,
        "updated_at": m.updated_at,
    })
}

fn clean_opt_str(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub(crate) fn handle_pass_list(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let Some(res) = read_pass_vault(runtime, |vault| {
        let now = now_unix_secs();
        let meta = vault.list_meta();
        let entries: Vec<Value> = meta.iter().map(|m| meta_to_json(vault, m, now)).collect();
        let folders = vault.folders();
        let counts = json!({
            "all": meta.len(),
            "favorites": meta.iter().filter(|m| m.favorite).count(),
            "login": meta.iter().filter(|m| m.kind == PassItemKind::Login).count(),
            "secure_note": meta.iter().filter(|m| m.kind == PassItemKind::SecureNote).count(),
            "card": meta.iter().filter(|m| m.kind == PassItemKind::Card).count(),
            "identity": meta.iter().filter(|m| m.kind == PassItemKind::Identity).count(),
            "ssh_key": meta.iter().filter(|m| m.kind == PassItemKind::SshKey).count(),
            "totp": meta.iter().filter(|m| m.has_totp).count(),
            "weak": meta.iter().filter(|m| m.password_weak).count(),
            "reused": meta.iter().filter(|m| m.password_reused_count > 0).count(),
        });
        Ok(json!({
            "entries": entries,
            "folders": folders,
            "counts": counts,
        }))
    }) else {
        write_human_disabled(
            stream,
            "human authority disabled; run `origin pass` or unlock Origin Shield",
        );
        return;
    };
    match res {
        Ok(payload) => write_json_resp(stream, 200, "OK", &payload),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_pass_upsert(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = mutate_pass_vault(runtime, |vault| {
        let payload = serde_json::from_slice::<PassUpsertBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let name = payload.name.trim().to_string();
        let lookup_key = payload
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&name);
        let existing_entry = vault.get(lookup_key).cloned();

        let kind = payload
            .kind
            .unwrap_or_else(|| existing_entry.as_ref().map(|e| e.kind).unwrap_or(PassItemKind::Login));
        // I-1 secret-field contract: omitted = keep current; empty string =
        // clear (same rule the TOTP field already follows). Previously an empty
        // password silently kept the old one, so a user could never remove it.
        let password = match payload.password {
            Some(pw) => Zeroizing::new(pw),
            None => existing_entry
                .as_ref()
                .map(|e| e.password.clone())
                .unwrap_or_else(|| Zeroizing::new(String::new())),
        };
        let totp_secret_b32 = match payload.totp_secret_b32 {
            Some(raw) => {
                let t = raw.trim().to_string();
                if t.is_empty() {
                    None
                } else {
                    Some(Zeroizing::new(t))
                }
            }
            None => existing_entry
                .as_ref()
                .and_then(|e| e.totp_secret_b32.clone()),
        };

        let uris: Vec<String> = if let Some(u_list) = payload.uris {
            u_list
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        } else if let Some(single) = clean_opt_str(payload.url.clone()) {
            vec![single]
        } else if payload.url.is_none() {
            existing_entry
                .as_ref()
                .map(|e| e.uris.clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let card = payload.card.map(|c| {
            let prev = existing_entry.as_ref().and_then(|e| e.card.as_ref());
            CardDetails {
                cardholder_name: c.cardholder_name.trim().to_string(),
                brand: c.brand.trim().to_string(),
                number: if !c.number.trim().is_empty() {
                    Zeroizing::new(c.number.trim().to_string())
                } else {
                    prev.map(|p| p.number.clone())
                        .unwrap_or_else(|| Zeroizing::new(String::new()))
                },
                exp_month: c.exp_month.trim().to_string(),
                exp_year: c.exp_year.trim().to_string(),
                code: if !c.code.trim().is_empty() {
                    Zeroizing::new(c.code.trim().to_string())
                } else {
                    prev.map(|p| p.code.clone())
                        .unwrap_or_else(|| Zeroizing::new(String::new()))
                },
            }
        }).or_else(|| existing_entry.as_ref().and_then(|e| e.card.clone()));

        let identity = payload.identity.map(|i| IdentityDetails {
            title: i.title.trim().to_string(),
            first_name: i.first_name.trim().to_string(),
            last_name: i.last_name.trim().to_string(),
            company: i.company.trim().to_string(),
            email: i.email.trim().to_string(),
            phone: i.phone.trim().to_string(),
            address1: i.address1.trim().to_string(),
            city: i.city.trim().to_string(),
            state: i.state.trim().to_string(),
            postal_code: i.postal_code.trim().to_string(),
            country: i.country.trim().to_string(),
        }).or_else(|| existing_entry.as_ref().and_then(|e| e.identity.clone()));

        let custom_fields = match payload.custom_fields {
            Some(fields) => fields
                .into_iter()
                .filter_map(|f| {
                    let fname = f.name.trim().to_string();
                    if fname.is_empty() {
                        None
                    } else {
                        Some(CustomField {
                            name: fname,
                            value: Zeroizing::new(f.value),
                            hidden: f.hidden,
                        })
                    }
                })
                .collect(),
            None => existing_entry
                .as_ref()
                .map(|e| e.custom_fields.clone())
                .unwrap_or_default(),
        };

        let entry = PassEntry {
            id: existing_entry
                .as_ref()
                .map(|e| e.id.clone())
                .or_else(|| clean_opt_str(payload.id))
                .unwrap_or_default(),
            kind,
            name: name.clone(),
            username: payload
                .username
                .or_else(|| existing_entry.as_ref().map(|e| e.username.clone()))
                .unwrap_or_default()
                .trim()
                .to_string(),
            password,
            url: clean_opt_str(payload.url).or_else(|| uris.first().cloned()),
            uris,
            notes: match payload.notes {
                Some(n) => clean_opt_str(Some(n)),
                None => existing_entry.as_ref().and_then(|e| e.notes.clone()),
            },
            folder: match payload.folder {
                Some(f) => clean_opt_str(Some(f)),
                None => existing_entry.as_ref().and_then(|e| e.folder.clone()),
            },
            tags: payload
                .tags
                .unwrap_or_else(|| existing_entry.as_ref().map(|e| e.tags.clone()).unwrap_or_default()),
            favorite: payload
                .favorite
                .unwrap_or_else(|| existing_entry.as_ref().is_some_and(|e| e.favorite)),
            custom_fields,
            totp_secret_b32,
            totp_digits: existing_entry.as_ref().map(|e| e.totp_digits).unwrap_or(6),
            totp_period: existing_entry.as_ref().map(|e| e.totp_period).unwrap_or(30),
            totp_algo: existing_entry
                .as_ref()
                .map(|e| e.totp_algo.clone())
                .unwrap_or_else(|| "SHA1".to_string()),
            card,
            identity,
            source_bw_id: existing_entry.and_then(|e| e.source_bw_id),
            updated_at: now_unix_secs(),
        };

        // F-15: mint a server-side random id for new items instead of keying by
        // name, so same-named items can coexist and name lookups stay unambiguous
        // for the entries that actually share a name.
        let saved_id = if entry.id.trim().is_empty() {
            let mut id_bytes = [0u8; 12];
            origin_crypto_sdk::fill_random(&mut id_bytes).map_err(|e| (500, e.to_string()))?;
            hex::encode(id_bytes)
        } else {
            entry.id.clone()
        };
        let mut entry = entry;
        entry.id = saved_id.clone();
        vault.upsert(entry).map_err(|e| (400, e.to_string()))?;
        Ok((true, (saved_id, name)))
    }) else {
        write_human_disabled(stream, "unlock vault first to modify pass.ogp");
        return;
    };

    match res {
        Ok((id, name)) => write_json_resp(stream, 200, "OK", &json!({ "id": id, "saved": name })),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_pass_delete(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = mutate_pass_vault(runtime, |vault| {
        let payload = serde_json::from_slice::<PassDeleteBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let target = clean_opt_str(payload.id)
            .or_else(|| clean_opt_str(payload.name))
            .ok_or_else(|| (400, "missing id or name".to_string()))?;
        let removed = vault.remove(&target);
        Ok((removed, removed))
    }) else {
        write_human_disabled(stream, "unlock vault first to modify pass.ogp");
        return;
    };

    match res {
        Ok(removed) => write_json_resp(stream, 200, "OK", &json!({ "removed": removed })),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_pass_generate(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let is_unlocked = runtime.human_id.read().map(|g| g.is_some()).unwrap_or(false);
    if !is_unlocked {
        write_human_disabled(stream, "unlock vault first to generate passwords");
        return;
    }
    let body: PassGenerateBody = serde_json::from_slice(&req.body).unwrap_or(PassGenerateBody {
        length: None,
        symbols: None,
    });
    let len = body.length.unwrap_or(24);
    let syms = body.symbols.unwrap_or(true);
    match generate_password(len, syms) {
        Ok(pw) => write_json_resp(stream, 200, "OK", &json!({ "password": pw.as_str() })),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() })),
    }
}

pub(crate) fn handle_pass_import_csv(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = mutate_pass_vault(runtime, |vault| {
        let payload = serde_json::from_slice::<PassImportCsvBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let fmt = match payload.format.trim().to_ascii_lowercase().as_str() {
            "bitwarden" | "bw" => ImportFormat::BitwardenCsv,
            "1password" | "1p" | "onepassword" => ImportFormat::OnePasswordCsv,
            other => {
                return Err((
                    400,
                    format!("unknown CSV format '{other}' (expected bitwarden | 1password)"),
                ))
            }
        };
        let entries = import_csv(fmt, &payload.csv_text, now_unix_secs())
            .map_err(|e| (400, e.to_string()))?;
        if entries.is_empty() {
            return Err((400, "no password entries parsed from CSV".to_string()));
        }
        let mut imported = 0usize;
        for entry in entries {
            if vault.upsert(entry).is_ok() {
                imported += 1;
            }
        }
        Ok((imported > 0, imported))
    }) else {
        write_human_disabled(stream, "unlock vault first to import passwords");
        return;
    };

    match res {
        Ok(imported) => write_json_resp(stream, 200, "OK", &json!({ "imported": imported })),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_pass_import_json(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<PassImportJsonBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let summary = match import_bitwarden_json(&payload.json_text, now_unix_secs()) {
        Ok(s) => s,
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() }));
            return;
        }
    };
    if payload.dry_run {
        let is_unlocked = runtime.human_id.read().map(|g| g.is_some()).unwrap_or(false);
        if !is_unlocked {
            write_human_disabled(stream, "unlock vault first to import Bitwarden JSON");
            return;
        }
        write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "dry_run": true,
                "total": summary.entries.len(),
                "logins": summary.logins,
                "secure_notes": summary.secure_notes,
                "cards": summary.cards,
                "identities": summary.identities,
                "skipped": summary.skipped,
                "folders": summary.folders,
            }),
        );
        return;
    }

    let logins = summary.logins;
    let secure_notes = summary.secure_notes;
    let cards = summary.cards;
    let identities = summary.identities;
    let skipped = summary.skipped;
    let folders = summary.folders.clone();
    let Some(res) = mutate_pass_vault(runtime, |vault| {
        let (added, updated) = merge_bitwarden_into_vault(vault, summary.entries);
        Ok((
            added + updated > 0,
            json!({
                "imported": added + updated,
                "added": added,
                "updated": updated,
                "logins": logins,
                "secure_notes": secure_notes,
                "cards": cards,
                "identities": identities,
                "skipped": skipped,
                "folders": folders,
            }),
        ))
    }) else {
        write_human_disabled(stream, "unlock vault first to import Bitwarden JSON");
        return;
    };

    match res {
        Ok(resp) => write_json_resp(stream, 200, "OK", &resp),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_pass_bw_status(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let Some(status) = crate::with_human_id(runtime, |_| check_bw_status(None)) else {
        write_human_disabled(stream, "unlock vault first to inspect Bitwarden CLI status");
        return;
    };
    write_json_resp(stream, 200, "OK", &serde_json::to_value(status).unwrap_or(Value::Null));
}

pub(crate) fn handle_pass_bw_sync(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = mutate_pass_vault(runtime, |vault| {
        let payload = serde_json::from_slice::<PassBwSyncBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let summary = fetch_from_bw_cli(&payload.bw_session, now_unix_secs())
            .map_err(|e| (400, e))?;
        if payload.dry_run {
            return Ok((
                false,
                json!({
                    "dry_run": true,
                    "total": summary.entries.len(),
                    "logins": summary.logins,
                    "secure_notes": summary.secure_notes,
                    "cards": summary.cards,
                    "identities": summary.identities,
                    "skipped": summary.skipped,
                    "folders": summary.folders,
                }),
            ));
        }
        let logins = summary.logins;
        let secure_notes = summary.secure_notes;
        let cards = summary.cards;
        let identities = summary.identities;
        let skipped = summary.skipped;
        let folders = summary.folders;
        let (added, updated) = merge_bitwarden_into_vault(vault, summary.entries);
        Ok((
            added + updated > 0,
            json!({
                "imported": added + updated,
                "added": added,
                "updated": updated,
                "logins": logins,
                "secure_notes": secure_notes,
                "cards": cards,
                "identities": identities,
                "skipped": skipped,
                "folders": folders,
            }),
        ))
    }) else {
        write_human_disabled(stream, "unlock vault first to sync from Bitwarden CLI");
        return;
    };

    match res {
        Ok(resp) => write_json_resp(stream, 200, "OK", &resp),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_pass_reveal(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = read_pass_vault(runtime, |vault| {
        let payload = serde_json::from_slice::<PassRevealBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let target = clean_opt_str(payload.id)
            .or_else(|| clean_opt_str(payload.name))
            .ok_or_else(|| (400, "missing id or name".to_string()))?;
        let entry = vault
            .get(&target)
            .ok_or_else(|| (404, format!("entry '{target}' not found")))?;
        let now = now_unix_secs();
        let (totp_code, totp_rem) = if entry.totp_secret_b32.is_some() {
            vault
                .totp_code(&entry.id, now)
                .map(|(c, r)| (Some(c), Some(r)))
                .unwrap_or((None, None))
        } else {
            (None, None)
        };
        let fields: Vec<Value> = entry
            .custom_fields
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                let val = if f.hidden && !payload.include_secrets {
                    "••••••••".to_string()
                } else {
                    f.value.as_str().to_string()
                };
                json!({
                    "index": idx,
                    "name": f.name,
                    "value": val,
                    "hidden": f.hidden,
                })
            })
            .collect();
        let card = entry.card.as_ref().map(|c| {
            let digits: String = c.number.chars().filter(|ch| ch.is_ascii_digit()).collect();
            let last4 = if digits.len() >= 4 {
                digits[digits.len() - 4..].to_string()
            } else {
                String::new()
            };
            json!({
                "cardholder_name": c.cardholder_name,
                "brand": c.brand,
                "last4": last4,
                "number": if payload.include_secrets { Some(c.number.as_str()) } else { None },
                "exp_month": c.exp_month,
                "exp_year": c.exp_year,
                "code": if payload.include_secrets { Some(c.code.as_str()) } else { None },
            })
        });
        Ok(json!({
            "id": entry.id,
            "kind": entry.kind,
            "name": entry.name,
            "username": entry.username,
            "has_password": !entry.password.is_empty(),
            "password": if payload.include_secrets { Some(entry.password.as_str()) } else { None },
            "url": entry.url,
            "uris": entry.uris,
            "folder": entry.folder,
            "tags": entry.tags,
            "favorite": entry.favorite,
            // Notes are a common recovery-code/PIN dump (same class as the
            // structured secrets above): only surface them on explicit reveal.
            "notes": if payload.include_secrets { entry.notes.clone() } else { None },
            "has_notes": entry.notes.as_deref().is_some_and(|s| !s.trim().is_empty()),
            "has_totp": entry.totp_secret_b32.is_some(),
            // Live OTP codes are secrets: never emit them in masked views.
            "totp_code": if payload.include_secrets { totp_code } else { None },
            "totp_remaining_secs": if payload.include_secrets { totp_rem } else { None },
            "custom_fields": fields,
            "card": card,
            "identity": entry.identity,
            "updated_at": entry.updated_at,
        }))
    }) else {
        write_human_disabled(stream, "unlock vault first to inspect item details");
        return;
    };

    match res {
        Ok(detail) => write_json_resp(stream, 200, "OK", &detail),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_pass_match_origin(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = read_pass_vault(runtime, |vault| {
        let payload = serde_json::from_slice::<PassMatchOriginBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let now = now_unix_secs();
        let meta = vault.list_meta();
        let matched = vault.match_entries_for_origin(&payload.origin);
        let items: Vec<Value> = matched
            .into_iter()
            .filter_map(|e| meta.iter().find(|m| m.id == e.id))
            .map(|m| meta_to_json(vault, m, now))
            .collect();
        Ok(json!({ "matches": items }))
    }) else {
        write_human_disabled(stream, "vault is locked");
        return;
    };

    match res {
        Ok(v) => write_json_resp(stream, 200, "OK", &v),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_pass_fill(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = read_pass_vault(runtime, |vault| {
        let payload = serde_json::from_slice::<PassFillBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let entry = vault
            .get(payload.id.trim())
            .ok_or_else(|| (404, format!("entry '{}' not found", payload.id.trim())))?;
        if let Some(ref origin) = payload.origin {
            let trimmed = origin.trim();
            if !trimmed.is_empty() {
                let matched = vault.match_entries_for_origin(trimmed);
                if !matched.iter().any(|m| m.id == entry.id) {
                    return Err((
                        403,
                        format!("entry '{}' does not match active origin '{}'", entry.name, trimmed),
                    ));
                }
            }
        }
        let (totp_code, totp_rem) = if entry.totp_secret_b32.is_some() {
            vault
                .totp_code(&entry.id, now_unix_secs())
                .map(|(c, r)| (Some(c), Some(r)))
                .unwrap_or((None, None))
        } else {
            (None, None)
        };
        // Observable residual (F-01): fill trusts the requester-asserted origin
        // — record every fill + its origin so misuse is visible even when it
        // cannot be prevented.
        if let Ok(mut hub) = runtime.telemetry.lock() {
            hub.record_shield_event(
                "vault",
                if payload.origin.is_some() { "warn" } else { "ok" },
                "vault.credential_fill",
                format!(
                    "Credential '{}' filled for origin '{}'",
                    entry.name,
                    payload.origin.as_deref().unwrap_or("(none)")
                ),
                0,
                false,
            );
        }
        Ok(json!({
            "id": entry.id,
            "name": entry.name,
            "username": entry.username,
            "password": entry.password.as_str(),
            "totp_code": totp_code,
            "totp_remaining_secs": totp_rem,
        }))
    }) else {
        write_human_disabled(stream, "vault is locked");
        return;
    };

    match res {
        Ok(v) => write_json_resp(stream, 200, "OK", &v),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_pass_copy(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Some(res) = read_pass_vault(runtime, |vault| {
        let payload = serde_json::from_slice::<PassCopyBody>(&req.body)
            .map_err(|_| (400, "invalid JSON body".to_string()))?;
        let target = clean_opt_str(payload.id)
            .or_else(|| clean_opt_str(payload.name))
            .ok_or_else(|| (400, "missing id or name".to_string()))?;
        let entry = vault
            .get(&target)
            .ok_or_else(|| (404, format!("entry '{target}' not found")))?;
        match payload.field.as_str() {
            "password" => {
                if entry.password.is_empty() {
                    Err((400, format!("entry '{}' has no password stored", entry.name)))
                } else {
                    Ok(entry.password.clone())
                }
            }
            "username" => Ok(Zeroizing::new(entry.username.clone())),
            "notes" => entry
                .notes
                .clone()
                .map(Zeroizing::new)
                .ok_or_else(|| (400, format!("entry '{}' has no notes stored", entry.name))),
            "card_number" => entry
                .card
                .as_ref()
                .filter(|c| !c.number.is_empty())
                .map(|c| c.number.clone())
                .ok_or_else(|| (400, format!("entry '{}' has no card number", entry.name))),
            "card_code" => entry
                .card
                .as_ref()
                .filter(|c| !c.code.is_empty())
                .map(|c| c.code.clone())
                .ok_or_else(|| (400, format!("entry '{}' has no card CVV", entry.name))),
            "totp" => {
                let (code, _) = vault
                    .totp_code(&entry.id, now_unix_secs())
                    .map_err(|e| (400, e.to_string()))?;
                Ok(Zeroizing::new(code))
            }
            other if other.starts_with("field:") => {
                let idx: usize = other[6..]
                    .parse()
                    .map_err(|_| (400, "invalid custom field index".to_string()))?;
                entry
                    .custom_fields
                    .get(idx)
                    .map(|f| f.value.clone())
                    .ok_or_else(|| (404, "custom field not found".to_string()))
            }
            other => Err((
                400,
                format!("unknown copy field '{other}'"),
            )),
        }
    }) else {
        write_human_disabled(stream, "unlock vault first to copy credentials");
        return;
    };

    let secret = match res {
        Ok(s) => s,
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
    };

    if let Some(bin) = try_host_clipboard_copy(secret.as_str()) {
        write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "copied_via": bin,
                "message": format!("Copied via {bin} (auto-clears in 25s)"),
            }),
        );
    } else {
        write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "copied_via": "browser",
                "value": secret.as_str(),
                "message": "Copied via browser clipboard",
            }),
        );
    }
}

fn try_host_clipboard_copy(secret: &str) -> Option<&'static str> {
    let candidates: &[(&str, &[&str], &str)] = &[
        ("wl-copy", &[], "wl-copy --clear"),
        (
            "xclip",
            &["-selection", "clipboard"],
            "xclip -selection clipboard /dev/null",
        ),
        ("xsel", &["--clipboard", "--input"], "xsel --clipboard --clear"),
    ];
    for &(bin, args, clear_cmd) in candidates {
        if let Ok(mut child) = Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(secret.as_bytes());
            }
            if child.wait().is_ok_and(|s| s.success()) {
                let _ = Command::new("sh")
                    .args(["-c", &format!("sleep 25 && {clear_cmd} >/dev/null 2>&1")])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
                return Some(bin);
            }
        }
    }
    None
}
