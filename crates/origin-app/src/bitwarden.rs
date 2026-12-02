// SPDX-License-Identifier: Apache-2.0

//! Zero-disk Bitwarden CLI (`bw`) detection, status probing, and RAM-piped vault sync.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use origin_pass::{import_bitwarden_cli_lists, BitwardenImportSummary, PassEntry, PassVault};
use serde::Serialize;
use serde_json::Value;
use zeroize::Zeroizing;

/// Status returned by probing the local `bw` Bitwarden CLI.
#[derive(Debug, Clone, Serialize)]
pub struct BwStatus {
    pub bw_installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bw_path: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
}

/// Locate the `bw` Bitwarden CLI executable across `PATH` and common user locations (`nvm`, `~/.local/bin`).
pub fn find_bw_binary() -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join("bw");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        let home_dir = PathBuf::from(home);
        let nvm_dir = home_dir.join(".nvm/versions/node");
        if let Ok(entries) = fs::read_dir(&nvm_dir) {
            let mut versions: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.join("bin/bw").is_file())
                .collect();
            versions.sort();
            versions.reverse();
            if let Some(newest) = versions.into_iter().next() {
                return Some(newest.join("bin/bw"));
            }
        }
        let local_bin = home_dir.join(".local/bin/bw");
        if local_bin.is_file() {
            return Some(local_bin);
        }
    }

    for sys_path in ["/usr/local/bin/bw", "/usr/bin/bw"] {
        let p = Path::new(sys_path);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

fn path_with_bw_dir(bw_bin: &Path) -> OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(parent) = bw_bin.parent() {
        dirs.push(parent.to_path_buf());
    }
    if let Some(existing) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(dirs).unwrap_or_default()
}

fn run_bw_cmd(bw_bin: &Path, args: &[&str], session: Option<&str>) -> Result<Zeroizing<String>, String> {
    let mut cmd = Command::new(bw_bin);
    cmd.args(args)
        .env("PATH", path_with_bw_dir(bw_bin))
        .env("BW_NOINTERACTION", "true")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(tok) = session.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.env("BW_SESSION", tok);
    }

    let mut out = cmd
        .output()
        .map_err(|e| format!("failed to execute `bw`: {e}"))?;
    let stdout = Zeroizing::new(String::from_utf8_lossy(&out.stdout).to_string());
    // Ensure raw stdout bytes are cleared immediately after UTF-8 conversion.
    out.stdout.iter_mut().for_each(|b| *b = 0);

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!("`bw {}` exited with {}", args.join(" "), out.status)
        } else {
            stderr
        };
        return Err(detail);
    }
    Ok(stdout)
}

/// Probe `bw status` cleanly without writing any files or leaking session tokens.
pub fn check_bw_status(session: Option<&str>) -> BwStatus {
    let Some(bw_bin) = find_bw_binary() else {
        return BwStatus {
            bw_installed: false,
            bw_path: None,
            status: "not_installed".to_string(),
            user_email: None,
            server_url: None,
        };
    };
    let bw_path_str = Some(bw_bin.display().to_string());
    let Ok(raw) = run_bw_cmd(&bw_bin, &["status", "--raw"], session) else {
        return BwStatus {
            bw_installed: true,
            bw_path: bw_path_str,
            status: "unknown".to_string(),
            user_email: None,
            server_url: None,
        };
    };
    let parsed: Value = serde_json::from_str(raw.trim()).unwrap_or(Value::Null);
    BwStatus {
        bw_installed: true,
        bw_path: bw_path_str,
        status: parsed["status"].as_str().unwrap_or("locked").to_string(),
        user_email: parsed["userEmail"].as_str().map(str::to_string),
        server_url: parsed["serverUrl"].as_str().map(str::to_string),
    }
}

/// Pipe `bw list folders --raw` and `bw list items --raw` through stdout into zeroized RAM.
///
/// Never writes unencrypted JSON or CSV exports to disk.
pub fn fetch_from_bw_cli(
    session: &str,
    now_unix_secs: u64,
) -> Result<BitwardenImportSummary, String> {
    let trimmed = session.trim();
    if trimmed.is_empty() {
        return Err("BW_SESSION token cannot be empty (run `bw unlock --raw` first)".to_string());
    }
    let bw_bin = find_bw_binary()
        .ok_or_else(|| "Bitwarden CLI (`bw`) was not found on PATH or ~/.nvm".to_string())?;

    let folders_json = run_bw_cmd(&bw_bin, &["list", "folders", "--raw"], Some(trimmed))?;
    let items_json = run_bw_cmd(&bw_bin, &["list", "items", "--raw"], Some(trimmed))?;

    import_bitwarden_cli_lists(items_json.as_str(), Some(folders_json.as_str()), now_unix_secs)
        .map_err(|e| e.to_string())
}

/// Merge Bitwarden entries into `vault`, updating matching `source_bw_id`/`id` rows and returning `(added, updated)`.
pub fn merge_bitwarden_into_vault(vault: &mut PassVault, entries: Vec<PassEntry>) -> (usize, usize) {
    let mut added = 0usize;
    let mut updated = 0usize;
    for mut entry in entries {
        if let Some(ref bw_id) = entry.source_bw_id {
            if let Some((existing_key, _)) = vault
                .entries
                .iter()
                .find(|(_, cur)| cur.source_bw_id.as_deref() == Some(bw_id.as_str()))
            {
                entry.id = existing_key.clone();
            }
        }
        let exists = (!entry.id.trim().is_empty() && vault.entries.contains_key(entry.id.trim()))
            || vault.entries.contains_key(entry.name.trim());
        if vault.upsert(entry).is_ok() {
            if exists {
                updated += 1;
            } else {
                added += 1;
            }
        }
    }
    (added, updated)
}
