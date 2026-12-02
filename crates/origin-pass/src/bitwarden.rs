// SPDX-License-Identifier: Apache-2.0

//! Bitwarden JSON & CLI (`bw list items` / `bw list folders`) importer.
//!
//! Parses Bitwarden Vault JSON exports (`{ "folders": [...], "items": [...] }`)
//! and raw `bw` CLI JSON arrays into [`PassEntry`] items across all four
//! item types (`Login`, `SecureNote`, `Card`, `Identity`), folders, favorites,
//! multi-URIs, TOTP secrets, and custom fields without touching disk.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    normalize_base32, parse_totp_spec, serde_opt_zeroizing, CardDetails, CustomField,
    IdentityDetails, PassEntry, PassError, PassItemKind,
};

/// Result of importing a Bitwarden Vault JSON export or `bw` CLI stream.
#[derive(Debug, Clone)]
pub struct BitwardenImportSummary {
    pub entries: Vec<PassEntry>,
    pub folders: Vec<String>,
    pub logins: usize,
    pub secure_notes: usize,
    pub cards: usize,
    pub identities: usize,
    pub skipped: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwExport {
    #[serde(default)]
    folders: Vec<RawBwFolder>,
    #[serde(default)]
    items: Vec<RawBwItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwFolder {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwUri {
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default, with = "serde_opt_zeroizing")]
    password: Option<Zeroizing<String>>,
    #[serde(default, with = "serde_opt_zeroizing")]
    totp: Option<Zeroizing<String>>,
    #[serde(default)]
    uris: Vec<RawBwUri>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwCard {
    #[serde(default)]
    cardholder_name: Option<String>,
    #[serde(default)]
    brand: Option<String>,
    #[serde(default, with = "serde_opt_zeroizing")]
    number: Option<Zeroizing<String>>,
    #[serde(default)]
    exp_month: Option<String>,
    #[serde(default)]
    exp_year: Option<String>,
    #[serde(default, with = "serde_opt_zeroizing")]
    code: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwIdentity {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    first_name: Option<String>,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default)]
    company: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    address1: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    postal_code: Option<String>,
    #[serde(default)]
    country: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, with = "serde_opt_zeroizing")]
    value: Option<Zeroizing<String>>,
    #[serde(default, rename = "type")]
    field_type: u8,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwItem {
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "type")]
    item_type: u8,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    fields: Vec<RawBwField>,
    #[serde(default)]
    login: Option<RawBwLogin>,
    #[serde(default)]
    card: Option<RawBwCard>,
    #[serde(default)]
    identity: Option<RawBwIdentity>,
}

/// Import an official Bitwarden unencrypted Vault JSON export (`{ "folders": [...], "items": [...] }`).
pub fn import_bitwarden_json(
    json_text: &str,
    now_unix_secs: u64,
) -> Result<BitwardenImportSummary, PassError> {
    let parsed: RawBwExport = serde_json::from_str(json_text.trim())
        .map_err(|e| PassError::InvalidInput(format!("invalid Bitwarden JSON export: {e}")))?;
    if parsed.items.is_empty() && parsed.folders.is_empty() {
        return Err(PassError::InvalidInput(
            "Bitwarden JSON contains no items or folders".into(),
        ));
    }
    convert_bw_data(parsed.folders, parsed.items, now_unix_secs)
}

/// Import items + folders parsed directly from `bw list items` and `bw list folders`.
pub fn import_bitwarden_cli_lists(
    items_json: &str,
    folders_json: Option<&str>,
    now_unix_secs: u64,
) -> Result<BitwardenImportSummary, PassError> {
    let items: Vec<RawBwItem> = serde_json::from_str(items_json.trim())
        .map_err(|e| PassError::InvalidInput(format!("invalid `bw list items` JSON: {e}")))?;
    let folders: Vec<RawBwFolder> = match folders_json {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw.trim())
            .map_err(|e| PassError::InvalidInput(format!("invalid `bw list folders` JSON: {e}")))?,
        _ => Vec::new(),
    };
    convert_bw_data(folders, items, now_unix_secs)
}

fn clean_opt(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn convert_bw_data(
    folders: Vec<RawBwFolder>,
    items: Vec<RawBwItem>,
    now_unix_secs: u64,
) -> Result<BitwardenImportSummary, PassError> {
    let mut folder_map: BTreeMap<String, String> = BTreeMap::new();
    let mut folder_names: BTreeSet<String> = BTreeSet::new();
    for f in folders {
        let fname = f.name.trim().to_string();
        if fname.is_empty() || fname.eq_ignore_ascii_case("no folder") {
            continue;
        }
        folder_names.insert(fname.clone());
        if let Some(fid) = clean_opt(f.id) {
            folder_map.insert(fid, fname);
        }
    }

    let mut summary = BitwardenImportSummary {
        entries: Vec::with_capacity(items.len()),
        folders: Vec::new(),
        logins: 0,
        secure_notes: 0,
        cards: 0,
        identities: 0,
        skipped: 0,
    };
    let mut used_ids: BTreeSet<String> = BTreeSet::new();

    for (idx, item) in items.into_iter().enumerate() {
        let name = item.name.trim().to_string();
        if name.is_empty() {
            summary.skipped += 1;
            continue;
        }

        let folder = item
            .folder_id
            .as_deref()
            .and_then(|fid| folder_map.get(fid.trim()).cloned());
        if let Some(ref fname) = folder {
            folder_names.insert(fname.clone());
        }

        let source_bw_id = clean_opt(item.id);
        let mut id = source_bw_id.clone().unwrap_or_else(|| {
            if !used_ids.contains(&name) {
                name.clone()
            } else {
                format!("{name}#{}", idx + 1)
            }
        });
        let base_id = id.clone();
        let mut suffix = 2usize;
        while used_ids.contains(&id) {
            id = format!("{base_id}#{suffix}");
            suffix += 1;
        }
        used_ids.insert(id.clone());

        let custom_fields: Vec<CustomField> = item
            .fields
            .into_iter()
            .filter_map(|f| {
                let fname = clean_opt(f.name)?;
                let val = f.value.unwrap_or_else(|| Zeroizing::new(String::new()));
                Some(CustomField {
                    name: fname,
                    value: val,
                    hidden: f.field_type == 1,
                })
            })
            .collect();

        let notes = clean_opt(item.notes);

        match item.item_type {
            1 => {
                // Login
                let Some(login) = item.login else {
                    summary.skipped += 1;
                    continue;
                };
                let uris: Vec<String> = login
                    .uris
                    .into_iter()
                    .filter_map(|u| clean_opt(u.uri))
                    .collect();
                let url = uris.first().cloned();
                let password = login
                    .password
                    .unwrap_or_else(|| Zeroizing::new(String::new()));
                let (totp_secret, totp_digits, totp_period, totp_algo) = match login.totp {
                    Some(raw_t) if !raw_t.trim().is_empty() => {
                        match parse_totp_spec(raw_t.as_str()) {
                            Ok(parsed) => parsed,
                            Err(_) => (
                                Some(normalize_base32(raw_t.as_str())),
                                6,
                                30,
                                "SHA1".to_string(),
                            ),
                        }
                    }
                    _ => (None, 6, 30, "SHA1".to_string()),
                };
                if password.is_empty()
                    && totp_secret.is_none()
                    && notes.is_none()
                    && custom_fields.is_empty()
                {
                    summary.skipped += 1;
                    continue;
                }
                summary.logins += 1;
                summary.entries.push(PassEntry {
                    id,
                    kind: PassItemKind::Login,
                    name,
                    username: clean_opt(login.username).unwrap_or_default(),
                    password,
                    url,
                    uris,
                    notes,
                    folder,
                    tags: Vec::new(),
                    favorite: item.favorite,
                    custom_fields,
                    totp_secret_b32: totp_secret.map(Zeroizing::new),
                    totp_digits,
                    totp_period,
                    totp_algo,
                    card: None,
                    identity: None,
                    source_bw_id,
                    updated_at: now_unix_secs,
                });
            }
            2 => {
                // SecureNote
                if notes.is_none() && custom_fields.is_empty() {
                    summary.skipped += 1;
                    continue;
                }
                summary.secure_notes += 1;
                summary.entries.push(PassEntry {
                    id,
                    kind: PassItemKind::SecureNote,
                    name,
                    notes,
                    folder,
                    favorite: item.favorite,
                    custom_fields,
                    source_bw_id,
                    updated_at: now_unix_secs,
                    ..Default::default()
                });
            }
            3 => {
                // Card
                let Some(c) = item.card else {
                    summary.skipped += 1;
                    continue;
                };
                summary.cards += 1;
                summary.entries.push(PassEntry {
                    id,
                    kind: PassItemKind::Card,
                    name,
                    notes,
                    folder,
                    favorite: item.favorite,
                    custom_fields,
                    card: Some(CardDetails {
                        cardholder_name: clean_opt(c.cardholder_name).unwrap_or_default(),
                        brand: clean_opt(c.brand).unwrap_or_default(),
                        number: c.number.unwrap_or_else(|| Zeroizing::new(String::new())),
                        exp_month: clean_opt(c.exp_month).unwrap_or_default(),
                        exp_year: clean_opt(c.exp_year).unwrap_or_default(),
                        code: c.code.unwrap_or_else(|| Zeroizing::new(String::new())),
                    }),
                    source_bw_id,
                    updated_at: now_unix_secs,
                    ..Default::default()
                });
            }
            4 => {
                // Identity
                let Some(ident) = item.identity else {
                    summary.skipped += 1;
                    continue;
                };
                summary.identities += 1;
                summary.entries.push(PassEntry {
                    id,
                    kind: PassItemKind::Identity,
                    name,
                    notes,
                    folder,
                    favorite: item.favorite,
                    custom_fields,
                    identity: Some(IdentityDetails {
                        title: clean_opt(ident.title).unwrap_or_default(),
                        first_name: clean_opt(ident.first_name).unwrap_or_default(),
                        last_name: clean_opt(ident.last_name).unwrap_or_default(),
                        company: clean_opt(ident.company).unwrap_or_default(),
                        email: clean_opt(ident.email).unwrap_or_default(),
                        phone: clean_opt(ident.phone).unwrap_or_default(),
                        address1: clean_opt(ident.address1).unwrap_or_default(),
                        city: clean_opt(ident.city).unwrap_or_default(),
                        state: clean_opt(ident.state).unwrap_or_default(),
                        postal_code: clean_opt(ident.postal_code).unwrap_or_default(),
                        country: clean_opt(ident.country).unwrap_or_default(),
                    }),
                    source_bw_id,
                    updated_at: now_unix_secs,
                    ..Default::default()
                });
            }
            _ => {
                summary.skipped += 1;
            }
        }
    }

    summary.folders = folder_names.into_iter().collect();
    Ok(summary)
}
