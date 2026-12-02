// SPDX-License-Identifier: Apache-2.0

//! Daily-driver human QoL commands:
//! - `origin pass` (passwords, TOTP/2FA codes, CSPRNG generator, Bitwarden/1P CSV import, auto-wipe clipboard)
//! - `origin contacts` (encrypted petname book in `contacts.ogc`)
//! - `origin backup` / `origin restore` (Suite `0x0004` full-state encrypted snapshot)
//! - `origin doctor` (vault permissions, daemon socket, harness & workspace hygiene check)

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use origin_app::bitwarden::{fetch_from_bw_cli, merge_bitwarden_into_vault};
use origin_guard::daemon::DaemonClient;
use origin_guard::{hygiene, now_unix_secs};
use origin_identity::{SubkeyDomain, UnlockedIdentity};
use origin_identity_fs::{default_home_dir, default_vault_path, lock_vault_file, VaultLockGuard};
use origin_pass::{
    generate_password, import_bitwarden_json, import_csv, ContactsBook, ContactEntry, ImportFormat,
    PassEntry, PassVault,
};
use origin_shield::SHIELD_RUNTIME_FILE;
use zeroize::Zeroizing;

use crate::bundle::{
    home_bundle_path, home_contacts_path, home_memory_path, home_pass_path, home_secrets_path,
    read_secret_input, unlock_home_identity, write_file_atomic, CliError, PublicIdentityBundle,
};
use crate::session_cmd::detect_installed_harnesses;

// ── Shared Vault Load/Save Helpers ───────────────────────────────────────

struct UnlockedPass {
    key: Zeroizing<[u8; 32]>,
    existing_raw: Option<Vec<u8>>,
    vault: PassVault,
    _lock: VaultLockGuard,
}

fn load_pass_vault(passphrase_file: Option<&Path>) -> Result<UnlockedPass, CliError> {
    let id = unlock_home_identity(passphrase_file)?;
    let key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Pass)?);
    let path = home_pass_path()?;
    let lock = lock_vault_file(&path).map_err(|e| CliError::err(format!("locking {}: {e}", path.display())))?;
    if path.exists() {
        let raw = fs::read(&path)
            .map_err(|e| CliError::err(format!("cannot read {}: {e}", path.display())))?;
        let vault = PassVault::load_from_bytes(&raw, &key)?;
        Ok(UnlockedPass {
            key,
            existing_raw: Some(raw),
            vault,
            _lock: lock,
        })
    } else {
        Ok(UnlockedPass {
            key,
            existing_raw: None,
            vault: PassVault::default(),
            _lock: lock,
        })
    }
}

fn save_pass_vault(u: &UnlockedPass) -> Result<(), CliError> {
    let encoded = u.vault.save_into_bytes(u.existing_raw.as_deref(), &u.key)?;
    write_file_atomic(&home_pass_path()?, &encoded, true)
}

struct UnlockedContacts {
    key: Zeroizing<[u8; 32]>,
    existing_raw: Option<Vec<u8>>,
    book: ContactsBook,
    _lock: VaultLockGuard,
}

fn load_contacts(passphrase_file: Option<&Path>) -> Result<UnlockedContacts, CliError> {
    let id = unlock_home_identity(passphrase_file)?;
    let key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Contacts)?);
    let path = home_contacts_path()?;
    let lock = lock_vault_file(&path).map_err(|e| CliError::err(format!("locking {}: {e}", path.display())))?;
    if path.exists() {
        let raw = fs::read(&path)
            .map_err(|e| CliError::err(format!("cannot read {}: {e}", path.display())))?;
        let book = ContactsBook::load_from_bytes(&raw, &key)?;
        Ok(UnlockedContacts {
            key,
            existing_raw: Some(raw),
            book,
            _lock: lock,
        })
    } else {
        Ok(UnlockedContacts {
            key,
            existing_raw: None,
            book: ContactsBook::default(),
            _lock: lock,
        })
    }
}

fn save_contacts(u: &UnlockedContacts) -> Result<(), CliError> {
    let encoded = u.book.save_into_bytes(u.existing_raw.as_deref(), &u.key)?;
    write_file_atomic(&home_contacts_path()?, &encoded, true)
}

/// Resolve a recipient/signer argument as either a file path OR a petname in `contacts.ogc`.
pub fn resolve_bundle_path_or_contact(
    target: &Path,
    passphrase_file: Option<&Path>,
) -> Result<PublicIdentityBundle, CliError> {
    if target.exists() {
        return PublicIdentityBundle::load(target);
    }
    let name = target
        .to_str()
        .ok_or_else(|| CliError::err("invalid UTF-8 recipient/contact name"))?;
    let contacts_path = home_contacts_path()?;
    if !contacts_path.exists() {
        return Err(CliError::err(format!(
            "cannot find public bundle '{}' and contacts book does not exist",
            target.display()
        )));
    }
    let unlocked = load_contacts(passphrase_file)?;
    let entry = unlocked.book.get(name).ok_or_else(|| {
        CliError::err(format!(
            "neither file '{}' nor contact petname '{name}' was found",
            target.display()
        ))
    })?;
    serde_json::from_str(&entry.public_bundle_json)
        .map_err(|e| CliError::err(format!("corrupt stored contact bundle for '{name}': {e}")))
}

// ── Clipboard Helper with 25s Auto-Clear ─────────────────────────────────

pub(crate) fn copy_with_auto_clear_quiet(secret: &str) -> Result<String, String> {
    let candidates: &[(&str, &[&str], &str)] = &[
        ("wl-copy", &[], "wl-copy --clear"),
        ("xclip", &["-selection", "clipboard"], "xclip -selection clipboard /dev/null"),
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
                return Ok(format!("copied to clipboard via {bin} (auto-clears in 25s)"));
            }
        }
    }
    Err("no clipboard helper found (install wl-copy, xclip, or xsel)".to_string())
}

pub(crate) fn copy_with_auto_clear(secret: &str) {
    match copy_with_auto_clear_quiet(secret) {
        Ok(msg) => eprintln!("{msg}"),
        Err(msg) => eprintln!("note: {msg} for --clip"),
    }
}

// ── `origin pass` ────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
pub fn cmd_pass_add(
    name: &str,
    username: &str,
    url: Option<&str>,
    notes: Option<&str>,
    totp_secret: Option<&str>,
    totp_digits: u32,
    totp_period: u64,
    totp_algo: &str,
    password_file: Option<&Path>,
    generate_len: Option<usize>,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let password = if let Some(len) = generate_len {
        generate_password(len, true)?
    } else {
        read_secret_input(
            password_file,
            "ORIGIN_PASS_VALUE",
            &format!("Password for '{name}': "),
            true,
        )?
    };
    let mut u = load_pass_vault(passphrase_file)?;
    u.vault.upsert(PassEntry {
        name: name.to_string(),
        username: username.to_string(),
        password,
        url: url.map(str::to_string),
        notes: notes.map(str::to_string),
        totp_secret_b32: totp_secret.map(|s| Zeroizing::new(s.to_string())),
        totp_digits,
        totp_period,
        totp_algo: totp_algo.to_string(),
        updated_at: now_unix_secs(),
        ..Default::default()
    })?;
    save_pass_vault(&u)?;
    println!("stored entry '{name}' in pass.ogp");
    Ok(())
}

pub fn cmd_pass_get(
    name: &str,
    clip: bool,
    json_out: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let u = load_pass_vault(passphrase_file)?;
    let entry = u
        .vault
        .get(name)
        .ok_or_else(|| CliError::err(format!("password entry '{name}' not found")))?;
    let totp_pair = if entry.totp_secret_b32.is_some() {
        Some(u.vault.totp_code(name, now_unix_secs())?)
    } else {
        None
    };

    if clip {
        copy_with_auto_clear(entry.password.as_str());
    }
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "name": entry.name,
                "username": entry.username,
                "password": if clip { "[COPIED_TO_CLIPBOARD]" } else { entry.password.as_str() },
                "url": entry.url,
                "notes": entry.notes,
                "totp_code": totp_pair.as_ref().map(|(c, _)| c),
                "totp_remaining_secs": totp_pair.as_ref().map(|(_, r)| r),
            }))
            .map_err(|e| CliError::err(e.to_string()))?
        );
        return Ok(());
    }
    println!("Entry: {}", entry.name);
    if !entry.username.is_empty() {
        println!("  username: {}", entry.username);
    }
    if !clip {
        println!("  password: {}", entry.password.as_str());
    }
    if let Some(ref url) = entry.url {
        println!("  url:      {url}");
    }
    if let Some((code, rem)) = totp_pair {
        println!("  totp:     {code} ({rem}s remaining)");
    }
    Ok(())
}

pub fn cmd_pass_list(json_out: bool, passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let u = load_pass_vault(passphrase_file)?;
    let meta = u.vault.list_meta();
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&meta).map_err(|e| CliError::err(e.to_string()))?
        );
        return Ok(());
    }
    if meta.is_empty() {
        println!("no entries in pass.ogp");
        return Ok(());
    }
    for m in meta {
        println!(
            "  {}  (user={}, totp={}, url={})",
            m.name,
            if m.username.is_empty() { "—" } else { &m.username },
            if m.has_totp { "yes" } else { "no" },
            m.url.as_deref().unwrap_or("—")
        );
    }
    Ok(())
}

pub fn cmd_pass_rm(name: &str, passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let mut u = load_pass_vault(passphrase_file)?;
    if !u.vault.remove(name) {
        return Err(CliError::err(format!("password entry '{name}' not found")));
    }
    save_pass_vault(&u)?;
    println!("removed '{name}' from pass.ogp");
    Ok(())
}

pub fn cmd_pass_code(
    name: &str,
    clip: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let u = load_pass_vault(passphrase_file)?;
    let (code, rem) = u.vault.totp_code(name, now_unix_secs())?;
    if clip {
        copy_with_auto_clear(&code);
    }
    println!("{code} (valid for {rem}s)");
    Ok(())
}

pub fn cmd_pass_gen(length: usize, no_symbols: bool, clip: bool) -> Result<(), CliError> {
    let pw = generate_password(length, !no_symbols)?;
    if clip {
        copy_with_auto_clear(pw.as_str());
    } else {
        println!("{}", pw.as_str());
    }
    Ok(())
}

pub fn cmd_pass_import_csv(
    format_str: &str,
    csv_path: &Path,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let fmt = match format_str.to_ascii_lowercase().as_str() {
        "bitwarden" | "bw" => ImportFormat::BitwardenCsv,
        "1password" | "1p" | "onepassword" => ImportFormat::OnePasswordCsv,
        other => {
            return Err(CliError::err(format!(
                "unknown CSV format '{other}' (expected bitwarden | 1password)"
            )))
        }
    };
    let text = fs::read_to_string(csv_path)
        .map_err(|e| CliError::err(format!("cannot read {}: {e}", csv_path.display())))?;
    let imported = import_csv(fmt, &text, now_unix_secs())?;
    let mut u = load_pass_vault(passphrase_file)?;
    let count = imported.len();
    for entry in imported {
        u.vault.upsert(entry)?;
    }
    save_pass_vault(&u)?;
    println!("imported {count} credential(s) into pass.ogp");
    Ok(())
}

pub fn cmd_pass_import_bw(
    session: Option<&str>,
    dry_run: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let sess_buf = match session.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            eprintln!("warning: prefer passing BW_SESSION via environment rather than --session");
            Zeroizing::new(s.to_string())
        }
        None => Zeroizing::new(
            std::env::var("BW_SESSION")
                .map_err(|_| CliError::err("BW_SESSION env var not set and --session not provided"))?,
        ),
    };
    let summary = fetch_from_bw_cli(&sess_buf, now_unix_secs()).map_err(CliError::err)?;
    if dry_run {
        println!(
            "dry-run Bitwarden CLI sync: {} item(s) ({} logins, {} notes, {} cards, {} identities, {} skipped) across {} folder(s)",
            summary.entries.len(),
            summary.logins,
            summary.secure_notes,
            summary.cards,
            summary.identities,
            summary.skipped,
            summary.folders.len(),
        );
        return Ok(());
    }
    let mut u = load_pass_vault(passphrase_file)?;
    let (added, updated) = merge_bitwarden_into_vault(&mut u.vault, summary.entries);
    save_pass_vault(&u)?;
    println!(
        "synced Bitwarden CLI into pass.ogp ({added} added, {updated} updated, {} skipped)",
        summary.skipped
    );
    Ok(())
}

pub fn cmd_pass_import_json(
    json_path: &Path,
    dry_run: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let raw = Zeroizing::new(
        fs::read_to_string(json_path)
            .map_err(|e| CliError::err(format!("cannot read {}: {e}", json_path.display())))?,
    );
    let summary = import_bitwarden_json(&raw, now_unix_secs())?;
    if dry_run {
        println!(
            "dry-run Bitwarden JSON import: {} item(s) ({} logins, {} notes, {} cards, {} identities, {} skipped) across {} folder(s)",
            summary.entries.len(),
            summary.logins,
            summary.secure_notes,
            summary.cards,
            summary.identities,
            summary.skipped,
            summary.folders.len(),
        );
        return Ok(());
    }
    let mut u = load_pass_vault(passphrase_file)?;
    let (added, updated) = merge_bitwarden_into_vault(&mut u.vault, summary.entries);
    save_pass_vault(&u)?;
    println!(
        "imported Bitwarden JSON into pass.ogp ({added} added, {updated} updated, {} skipped)",
        summary.skipped
    );
    Ok(())
}

pub fn cmd_pass_match(
    origin: &str,
    json_out: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let u = load_pass_vault(passphrase_file)?;
    let matched = u.vault.match_entries_for_origin(origin);
    let meta = u.vault.list_meta();
    let matched_meta: Vec<_> = matched
        .into_iter()
        .filter_map(|e| meta.iter().find(|m| m.id == e.id))
        .collect();
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&matched_meta).map_err(|e| CliError::err(e.to_string()))?
        );
        return Ok(());
    }
    if matched_meta.is_empty() {
        println!("no matching logins for '{origin}'");
        return Ok(());
    }
    for m in matched_meta {
        println!(
            "  {} [{}]  user={}  url={}",
            m.name,
            m.id,
            if m.username.is_empty() { "—" } else { &m.username },
            m.url.as_deref().unwrap_or("—")
        );
    }
    Ok(())
}

// ── Native Messaging Host (`origin pass native-host`) ────────────────────

fn load_shield_runtime(home: &Path) -> Result<(SocketAddr, String), String> {
    let p = home.join(SHIELD_RUNTIME_FILE);
    if !p.is_file() {
        return Err("Origin Shield is not running (`origin shield` to unlock)".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&p)
            .map_err(|e| format!("reading runtime file: {e}"))?
            .permissions()
            .mode();
        if (mode & 0o077) != 0 {
            return Err("refusing .shield-runtime.json with overly broad permissions".to_string());
        }
    }
    let raw = fs::read_to_string(&p).map_err(|e| format!("reading {}: {e}", p.display()))?;
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("parsing runtime file: {e}"))?;
    let addr_str = val["addr"].as_str().ok_or("missing runtime addr")?;
    let addr: SocketAddr = addr_str
        .parse()
        .map_err(|e| format!("invalid runtime addr: {e}"))?;
    if !addr.ip().is_loopback() {
        return Err("refusing non-loopback Origin Shield address".to_string());
    }
    let tok = val["token"]
        .as_str()
        .ok_or("missing runtime token")?
        .to_string();
    Ok((addr, tok))
}

fn call_shield_loopback(
    home: &Path,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
) -> Result<(u16, serde_json::Value), String> {
    let (addr, tok) = load_shield_runtime(home)?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|_| "Origin Shield is not reachable (start `origin shield`)".to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let body_bytes = match body {
        Some(v) => serde_json::to_vec(v).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Origin-Shield-Token: {tok}\r\nConnection: close\r\n",
        addr.port()
    );
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(&body_bytes))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("writing to Origin Shield: {e}"))?;

    let mut resp_raw = String::new();
    stream
        .read_to_string(&mut resp_raw)
        .map_err(|e| format!("reading from Origin Shield: {e}"))?;
    let (head, rest) = resp_raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from Origin Shield".to_string())?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "malformed HTTP status line".to_string())?;
    let val = serde_json::from_str::<serde_json::Value>(rest)
        .unwrap_or_else(|_| serde_json::json!({ "error": "invalid JSON response" }));
    Ok((status, val))
}

fn dispatch_native_host_msg(home: &Path, req: serde_json::Value) -> serde_json::Value {
    let action = req["action"].as_str().unwrap_or("");
    let wrap_err = |status: u16, val: &serde_json::Value, fallback: &str| {
        serde_json::json!({
            "ok": false,
            "locked": status == 403,
            "error": val["error"].as_str().unwrap_or(fallback),
        })
    };

    match action {
        "ping" => match call_shield_loopback(home, "GET", "/api/status", None) {
            Ok((200, v)) => serde_json::json!({
                "ok": true,
                "unlocked": v["unlocked"],
                "human_controls_enabled": v["human_controls_enabled"],
                "version": v["version"],
            }),
            Ok((st, v)) => wrap_err(st, &v, "Origin Shield status error"),
            Err(e) => serde_json::json!({ "ok": false, "locked": true, "error": e }),
        },
        "match_origin" => {
            let body = serde_json::json!({ "origin": req["origin"].as_str().unwrap_or("") });
            match call_shield_loopback(home, "POST", "/api/pass/match-origin", Some(&body)) {
                Ok((200, v)) => serde_json::json!({ "ok": true, "matches": v["matches"] }),
                Ok((st, v)) => wrap_err(st, &v, "vault is locked"),
                Err(e) => serde_json::json!({ "ok": false, "locked": true, "error": e }),
            }
        }
        "list_items" => match call_shield_loopback(home, "GET", "/api/pass/list", None) {
            Ok((200, v)) => serde_json::json!({
                "ok": true,
                "entries": v["entries"],
                "folders": v["folders"],
            }),
            Ok((st, v)) => wrap_err(st, &v, "vault is locked"),
            Err(e) => serde_json::json!({ "ok": false, "locked": true, "error": e }),
        },
        "fill_credential" => {
            let body = serde_json::json!({
                "id": req["id"].as_str().unwrap_or(""),
                "origin": req["origin"],
            });
            match call_shield_loopback(home, "POST", "/api/pass/fill", Some(&body)) {
                Ok((200, v)) => serde_json::json!({
                    "ok": true,
                    "id": v["id"],
                    "name": v["name"],
                    "username": v["username"],
                    "password": v["password"],
                    "totp_code": v["totp_code"],
                    "totp_remaining_secs": v["totp_remaining_secs"],
                }),
                Ok((st, v)) => wrap_err(st, &v, "unable to fill credential"),
                Err(e) => serde_json::json!({ "ok": false, "locked": true, "error": e }),
            }
        }
        "copy_totp" => {
            let body = serde_json::json!({
                "id": req["id"].as_str().unwrap_or(""),
                "field": "totp",
            });
            match call_shield_loopback(home, "POST", "/api/pass/copy", Some(&body)) {
                Ok((200, v)) => serde_json::json!({
                    "ok": true,
                    "copied_via": v["copied_via"],
                    "value": v["value"],
                    "message": v["message"],
                }),
                Ok((st, v)) => wrap_err(st, &v, "unable to copy TOTP"),
                Err(e) => serde_json::json!({ "ok": false, "locked": true, "error": e }),
            }
        }
        other => serde_json::json!({
            "ok": false,
            "error": format!("unknown native-host action '{other}'"),
        }),
    }
}

/// Read/write 4-byte little-endian Native Messaging JSON frames cleanly until stdin EOF.
pub(crate) fn run_native_host_io(
    home: &Path,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(), CliError> {
    const MAX_NATIVE_MSG: usize = 1024 * 1024;
    loop {
        let mut len_buf = [0u8; 4];
        match input.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(CliError::err(format!("reading native frame length: {e}"))),
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_NATIVE_MSG {
            return Err(CliError::err("invalid native messaging frame length"));
        }
        let mut payload = vec![0u8; len];
        input
            .read_exact(&mut payload)
            .map_err(|e| CliError::err(format!("reading native frame body: {e}")))?;

        let resp = match serde_json::from_slice::<serde_json::Value>(&payload) {
            Ok(val) => dispatch_native_host_msg(home, val),
            Err(e) => serde_json::json!({ "ok": false, "error": format!("invalid JSON: {e}") }),
        };
        let encoded =
            serde_json::to_vec(&resp).map_err(|e| CliError::err(e.to_string()))?;
        let out_len = u32::try_from(encoded.len())
            .map_err(|_| CliError::err("native response too large"))?;
        output
            .write_all(&out_len.to_le_bytes())
            .and_then(|_| output.write_all(&encoded))
            .and_then(|_| output.flush())
            .map_err(|e| CliError::err(format!("writing native response: {e}")))?;
    }
}

pub fn cmd_pass_native_host() -> Result<(), CliError> {
    let home = default_home_dir()?;
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut in_lock = stdin.lock();
    let mut out_lock = stdout.lock();
    run_native_host_io(&home, &mut in_lock, &mut out_lock)
}

pub fn cmd_pass_install_native_host(browser: &str, extension_id: &str) -> Result<(), CliError> {
    let trimmed_id = extension_id.trim();
    if trimmed_id.is_empty() {
        return Err(CliError::err("extension_id cannot be empty"));
    }
    let home = default_home_dir()?;
    let user_home = std::env::var("HOME")
        .map(PathBuf::from)
        .map_err(|_| CliError::err("HOME environment variable is not set"))?;
    let exe = std::env::current_exe()
        .map_err(|e| CliError::err(format!("resolving current origin binary: {e}")))?;

    let bin_dir = home.join("bin");
    fs::create_dir_all(&bin_dir)
        .map_err(|e| CliError::err(format!("creating {}: {e}", bin_dir.display())))?;
    let wrapper_path = bin_dir.join("origin-pass-native-host");
    let escaped_exe = exe.display().to_string().replace('\'', "'\\''");
    let script = format!("#!/bin/sh\nexec '{escaped_exe}' pass native-host \"$@\"\n");
    write_file_atomic(&wrapper_path, script.as_bytes(), true)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o700))
            .map_err(|e| CliError::err(format!("chmod {}: {e}", wrapper_path.display())))?;
    }

    let browser_norm = browser.trim().to_ascii_lowercase();
    let (host_dir, manifest_val) = match browser_norm.as_str() {
        "chrome" | "chromium" | "brave" => {
            let dir = match browser_norm.as_str() {
                "chrome" => user_home.join(".config/google-chrome/NativeMessagingHosts"),
                "chromium" => user_home.join(".config/chromium/NativeMessagingHosts"),
                _ => user_home.join(".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"),
            };
            let origin_uri = if trimmed_id.starts_with("chrome-extension://") {
                if trimmed_id.ends_with('/') {
                    trimmed_id.to_string()
                } else {
                    format!("{trimmed_id}/")
                }
            } else {
                format!("chrome-extension://{trimmed_id}/")
            };
            (
                dir,
                serde_json::json!({
                    "name": "io.origin.shield.pass",
                    "description": "Origin Shield Sovereign Password Native Messaging Host",
                    "path": wrapper_path.display().to_string(),
                    "type": "stdio",
                    "allowed_origins": [origin_uri],
                }),
            )
        }
        "firefox" => (
            user_home.join(".mozilla/native-messaging-hosts"),
            serde_json::json!({
                "name": "io.origin.shield.pass",
                "description": "Origin Shield Sovereign Password Native Messaging Host",
                "path": wrapper_path.display().to_string(),
                "type": "stdio",
                "allowed_extensions": [trimmed_id],
            }),
        ),
        other => {
            return Err(CliError::err(format!(
                "unsupported browser '{other}' (expected chrome | chromium | brave | firefox)"
            )))
        }
    };

    fs::create_dir_all(&host_dir)
        .map_err(|e| CliError::err(format!("creating {}: {e}", host_dir.display())))?;
    let manifest_path = host_dir.join("io.origin.shield.pass.json");
    let encoded =
        serde_json::to_vec_pretty(&manifest_val).map_err(|e| CliError::err(e.to_string()))?;
    write_file_atomic(&manifest_path, &encoded, false)?;
    println!("installed native messaging wrapper: {}", wrapper_path.display());
    println!("installed {browser_norm} host manifest: {}", manifest_path.display());
    Ok(())
}

// ── `origin contacts` ────────────────────────────────────────────────────

pub fn cmd_contacts_add(
    name: &str,
    bundle_path: &Path,
    notes: Option<&str>,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let bundle = PublicIdentityBundle::load(bundle_path)?;
    let bundle_json =
        serde_json::to_string_pretty(&bundle).map_err(|e| CliError::err(e.to_string()))?;
    let mut u = load_contacts(passphrase_file)?;
    let fp = bundle.fingerprint_hex.clone();
    u.book.upsert(ContactEntry {
        name: name.to_string(),
        fingerprint_hex: fp.clone(),
        public_bundle_json: bundle_json,
        notes: notes.map(str::to_string),
        added_at: now_unix_secs(),
    })?;
    save_contacts(&u)?;
    println!("saved contact '{name}' (fingerprint {fp}) -> contacts.ogc");
    Ok(())
}

pub fn cmd_contacts_list(json_out: bool, passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let u = load_contacts(passphrase_file)?;
    let list = u.book.list();
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&list).map_err(|e| CliError::err(e.to_string()))?
        );
        return Ok(());
    }
    if list.is_empty() {
        println!("contacts book is empty");
        return Ok(());
    }
    for c in list {
        println!("  {}  ->  {}", c.name, c.fingerprint_hex);
    }
    Ok(())
}

pub fn cmd_contacts_show(name: &str, passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let u = load_contacts(passphrase_file)?;
    let c = u
        .book
        .get(name)
        .ok_or_else(|| CliError::err(format!("contact '{name}' not found")))?;
    println!("{}", c.public_bundle_json);
    Ok(())
}

pub fn cmd_contacts_rm(name: &str, passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let mut u = load_contacts(passphrase_file)?;
    if !u.book.remove(name) {
        return Err(CliError::err(format!("contact '{name}' not found")));
    }
    save_contacts(&u)?;
    println!("removed contact '{name}'");
    Ok(())
}

// ── `origin backup` & `origin restore` ───────────────────────────────────

/// Create an encrypted Suite `0x0004` + 3-family OENV backup of `home` state into `out_path` without printing.
pub(crate) fn create_encrypted_backup_in_home(
    home: &Path,
    id: &UnlockedIdentity,
    out_path: &Path,
) -> Result<usize, CliError> {
    origin_app::backup::create_encrypted_backup(home, id, out_path)
        .map(|created| created.file_count)
        .map_err(|e| CliError::err(e.to_string()))
}

pub fn cmd_backup(out_path: &Path, passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let id = unlock_home_identity(passphrase_file)?;
    let home = default_home_dir()?;
    let count = create_encrypted_backup_in_home(&home, &id, out_path)?;
    println!(
        "encrypted backup of {count} file(s) -> {} (Suite 0x0004 + 3-family OENV)",
        out_path.display()
    );
    Ok(())
}

pub fn cmd_restore(
    backup_path: &Path,
    force: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let raw = fs::read(backup_path)
        .map_err(|e| CliError::err(format!("reading {}: {e}", backup_path.display())))?;
    let id: UnlockedIdentity = unlock_home_identity(passphrase_file)?;
    let home = default_home_dir()?;
    let restored = origin_app::backup::restore_encrypted_backup(&home, &id, &raw, force)
        .map_err(|e| CliError::err(e.to_string()))?;
    println!(
        "restored {} verified vault file(s) into {}",
        restored.len(),
        home.display()
    );
    Ok(())
}

// ── `origin doctor` ──────────────────────────────────────────────────────

const LEGACY_HOME_ARTIFACTS: &[&str] = &[
    "master.bin",
    "identity.seed",
    "keyring",
    "grants.json",
    "sub-identities.json",
    "crls",
    "identities",
    "mesh",
    "payments",
    "provenance",
    "tokens",
    "trust-anchors",
    "config.toml",
];

const LEGACY_SECRET_FILES: &[&str] = &["master.bin", "identity.seed", "keyring", "config.toml"];

const BACKUP_STALE_SECS: u64 = 7 * 86_400;

/// Detect legacy pre-v0.4 (`origin-tools` / `stoa`) entries inside `home`.
pub fn detect_legacy_home_entries(home: &Path) -> Vec<String> {
    LEGACY_HOME_ARTIFACTS
        .iter()
        .filter(|name| home.join(name).exists())
        .map(|name| (*name).to_string())
        .collect()
}

pub fn cmd_doctor(json_out: bool) -> Result<(), CliError> {
    let home = default_home_dir()?;
    let mut warnings: Vec<String> = Vec::new();
    let mut info_lines: Vec<String> = Vec::new();

    let oidb = home_bundle_path()?;
    let orgb = default_vault_path()?;
    let has_vault = oidb.exists() || orgb.exists();
    let vault_kind = if oidb.exists() {
        "OIDB (primary+decoy)"
    } else if orgb.exists() {
        "ORGB (single vault)"
    } else {
        "missing"
    };
    let vault_status_line = if has_vault {
        format!("  [OK] identity vault: {vault_kind}")
    } else {
        warnings.push("identity vault missing (run `origin setup`)".to_string());
        "  [WARN] identity vault: missing (run `origin setup`)".to_string()
    };

    let legacy_entries = detect_legacy_home_entries(&home);
    if !legacy_entries.is_empty() {
        warnings.push(format!(
            "detected {} legacy pre-v0.4 state item(s): {}",
            legacy_entries.len(),
            legacy_entries.join(", ")
        ));
    }

    let mut home_mode_ok = true;
    #[allow(unused_mut)]
    let mut home_mode_line: Option<String> = None;
    let mut perm_warn_lines: Vec<String> = Vec::new();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = fs::metadata(&home) {
            let mode = m.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                home_mode_ok = false;
                let msg = format!("home dir permissions are {:03o} (recommend 700)", mode);
                warnings.push(msg.clone());
                home_mode_line = Some(format!("  [WARN] {msg}"));
            } else {
                home_mode_line = Some(format!("  [OK] home dir mode {:03o}", mode));
            }
        }
        for p in [
            home_secrets_path()?,
            home_memory_path()?,
            home_pass_path()?,
            home_contacts_path()?,
        ] {
            if let Ok(m) = fs::metadata(&p) {
                let mode = m.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    let msg = format!("{} permissions are {:03o} (recommend 600)", p.display(), mode);
                    warnings.push(msg.clone());
                    perm_warn_lines.push(format!("  [WARN] {msg}"));
                }
            }
        }
        for name in LEGACY_SECRET_FILES {
            let p = home.join(name);
            if let Ok(m) = fs::metadata(&p) {
                let mode = m.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    let msg = format!(
                        "legacy {} permissions are {:03o} (recommend `chmod 600`)",
                        p.display(),
                        mode
                    );
                    warnings.push(msg.clone());
                    perm_warn_lines.push(format!("  [WARN] {msg}"));
                }
            }
        }
    }

    let mut backup_age_secs: Option<u64> = None;
    let mut backup_stale = false;
    let mut backup_line: Option<String> = None;
    if has_vault {
        let ts_path = home.join(".last_backup_ts");
        let last_ts = fs::read_to_string(&ts_path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        match last_ts {
            Some(ts) => {
                let age = now_unix_secs().saturating_sub(ts);
                backup_age_secs = Some(age);
                if age > BACKUP_STALE_SECS {
                    backup_stale = true;
                    let msg = format!(
                        "last encrypted backup is {} day(s) old — run `origin backup --out <file>.oenv`",
                        age / 86_400
                    );
                    warnings.push(msg.clone());
                    backup_line = Some(format!("  [WARN] {msg}"));
                } else {
                    backup_line = Some(format!("  [OK] last encrypted backup {}h ago", age / 3600));
                }
            }
            None => {
                backup_stale = true;
                let msg = "no backup recorded yet — run `origin backup --out <file>.oenv`".to_string();
                warnings.push(msg.clone());
                backup_line = Some(format!("  [WARN] {msg}"));
            }
        }
    }

    let ping_opt = DaemonClient::connect(&home).ok().and_then(|c| c.ping().ok());
    let unlocked = ping_opt.as_ref().is_some_and(|p| p.unlocked);
    let ssh_agent_active = ping_opt.as_ref().is_some_and(|p| p.ssh_agent_active);
    let ssh_confirm_required = ping_opt.as_ref().is_some_and(|p| p.ssh_confirm_required);
    let pending_approvals = ping_opt.as_ref().map_or(0, |p| p.pending_approvals);

    if let Some(ref ping) = ping_opt {
        info_lines.push(format!(
            "  [OK] agent.sock unlocked ({}s TTL remaining, {} secrets, {} memory nodes)",
            ping.remaining_secs, ping.secret_count, ping.memory_count
        ));
        let ssh_desc = if ping.ssh_agent_active {
            if ping.ssh_confirm_required {
                "active (confirm required)"
            } else {
                "active (auto-sign)"
            }
        } else {
            "disabled"
        };
        info_lines.push(format!(
            "  [INFO] ssh-agent: {ssh_desc}; pending approvals: {}",
            ping.pending_approvals
        ));
    } else {
        info_lines.push(
            "  [INFO] agent.sock locked (`origin unlock` to activate background harnesses)"
                .to_string(),
        );
    }

    let harnesses = detect_installed_harnesses();
    info_lines.push(format!(
        "  [INFO] local harnesses on PATH: {}",
        if harnesses.is_empty() {
            "none".to_string()
        } else {
            harnesses.join(", ")
        }
    ));

    let mut hygiene_findings_count = 0usize;
    let mut hygiene_line: Option<(usize, String)> = None;
    if let Ok(cwd) = std::env::current_dir() {
        if let Ok(findings) = hygiene::scan_workspace(&cwd) {
            if findings.is_empty() {
                hygiene_line = Some((
                    0,
                    format!("  [OK] workspace hygiene clean in {}", cwd.display()),
                ));
            } else {
                let extra = findings.len();
                hygiene_findings_count = extra;
                let msg = format!(
                    "{extra} credential hygiene item(s) in {} (run `origin scan .`)",
                    cwd.display()
                );
                warnings.push(msg.clone());
                hygiene_line = Some((extra.saturating_sub(1), format!("  [WARN] {msg}")));
            }
        }
    }

    let warning_count = warnings.len() + hygiene_line.as_ref().map_or(0, |(extra, _)| *extra);

    if json_out {
        let payload = serde_json::json!({
            "home": home.display().to_string(),
            "has_vault": has_vault,
            "vault_kind": vault_kind,
            "legacy_entries": legacy_entries,
            "home_mode_ok": home_mode_ok,
            "backup_age_secs": backup_age_secs,
            "backup_stale": backup_stale,
            "unlocked": unlocked,
            "ssh_agent_active": ssh_agent_active,
            "ssh_confirm_required": ssh_confirm_required,
            "pending_approvals": pending_approvals,
            "harnesses": harnesses,
            "hygiene_findings_count": hygiene_findings_count,
            "warnings": warnings,
            "warning_count": warning_count,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| CliError::err(e.to_string()))?
        );
        return Ok(());
    }

    println!("Origin Sovereign Doctor ({})", home.display());
    println!("{vault_status_line}");
    if !legacy_entries.is_empty() {
        println!(
            "  [WARN] detected {} legacy pre-v0.4 state item(s) ({}) — archive before `origin init` or set ORIGIN_HOME for a clean sovereign home",
            legacy_entries.len(),
            legacy_entries.join(", ")
        );
    }
    if let Some(line) = home_mode_line {
        println!("{line}");
    }
    for line in perm_warn_lines {
        println!("{line}");
    }
    if let Some(line) = backup_line {
        println!("{line}");
    }
    for line in info_lines {
        println!("{line}");
    }
    if let Some((_, line)) = hygiene_line {
        println!("{line}");
    }
    println!("doctor completed ({warning_count} warning(s))");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(v: &serde_json::Value) -> Vec<u8> {
        let bytes = serde_json::to_vec(v).unwrap();
        let mut out = (bytes.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&bytes);
        out
    }

    fn decode_frames(mut raw: &[u8]) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        while !raw.is_empty() {
            let len = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
            raw = &raw[4..];
            out.push(serde_json::from_slice(&raw[..len]).unwrap());
            raw = &raw[len..];
        }
        out
    }

    #[test]
    fn native_host_framing_and_shield_roundtrip() {
        let tmp = tempfile::TempDir::new().unwrap();
        let id = UnlockedIdentity::from_seed_unchecked([0x88u8; 32]);
        let shield = origin_shield::spawn_shield(origin_shield::ShieldConfig {
            home: tmp.path().to_path_buf(),
            port: 0,
            human_identity: Some(UnlockedIdentity::from_seed_unchecked([0x88u8; 32])),
        })
        .unwrap();

        // Seed pass.ogp directly via UnlockedIdentity
        let pass_key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Pass).unwrap());
        let mut vault = PassVault::default();
        vault
            .upsert(PassEntry {
                id: "gh-1".into(),
                name: "GitHub".into(),
                username: "octocat".into(),
                password: Zeroizing::new("native-host-secret-pw".into()),
                uris: vec!["https://github.com/login".into()],
                ..Default::default()
            })
            .unwrap();
        fs::write(
            tmp.path().join("pass.ogp"),
            vault.save_into_bytes(None, &pass_key).unwrap(),
        )
        .unwrap();

        let mut reqs = Vec::new();
        reqs.extend_from_slice(&frame(&serde_json::json!({ "action": "ping" })));
        reqs.extend_from_slice(&frame(
            &serde_json::json!({ "action": "match_origin", "origin": "https://gist.github.com" }),
        ));
        reqs.extend_from_slice(&frame(
            &serde_json::json!({ "action": "fill_credential", "id": "gh-1", "origin": "https://gist.github.com" }),
        ));

        let mut out = Vec::new();
        run_native_host_io(tmp.path(), &mut Cursor::new(reqs), &mut out).unwrap();
        let resps = decode_frames(&out);
        assert_eq!(resps.len(), 3);
        assert_eq!(resps[0]["ok"], true);
        assert_eq!(resps[0]["human_controls_enabled"], true);
        assert_eq!(resps[1]["matches"].as_array().unwrap().len(), 1);
        assert_eq!(resps[1]["matches"][0]["id"], "gh-1");
        assert_eq!(resps[2]["username"], "octocat");
        assert_eq!(resps[2]["password"], "native-host-secret-pw");

        shield.shutdown();

        // After Shield shuts down, ping cleanly reports locked: true
        let mut out_locked = Vec::new();
        run_native_host_io(
            tmp.path(),
            &mut Cursor::new(frame(&serde_json::json!({ "action": "ping" }))),
            &mut out_locked,
        )
        .unwrap();
        let locked_resps = decode_frames(&out_locked);
        assert_eq!(locked_resps[0]["ok"], false);
        assert_eq!(locked_resps[0]["locked"], true);
    }
}
