// SPDX-License-Identifier: Apache-2.0

//! Strategy-driven AI coding harness registry, non-destructive wiring, and health check.

use std::fs;
use std::path::{Path, PathBuf};

use origin_identity_fs::write_file_atomic;
use serde::Serialize;
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum McpConfigSchema {
    McpServersObject,
    OpenCodeMcpObject,
}

#[derive(Clone, Copy)]
pub struct HarnessSpec {
    pub id: &'static str,
    pub bins: &'static [&'static str],
    pub label: &'static str,
    pub schema: McpConfigSchema,
    pub global_rel_path: &'static str,
    pub project_rel_path: &'static str,
}

pub const HARNESS_SPECS: &[HarnessSpec] = &[
    HarnessSpec {
        id: "claude",
        bins: &["claude"],
        label: "Claude Code",
        schema: McpConfigSchema::McpServersObject,
        global_rel_path: ".claude.json",
        project_rel_path: ".mcp.json",
    },
    HarnessSpec {
        id: "cursor",
        bins: &["cursor"],
        label: "Cursor",
        schema: McpConfigSchema::McpServersObject,
        global_rel_path: ".cursor/mcp.json",
        project_rel_path: ".mcp.json",
    },
    HarnessSpec {
        id: "pi",
        bins: &["pi"],
        label: "Pi Coding Agent",
        schema: McpConfigSchema::McpServersObject,
        global_rel_path: ".pi/agent/mcp.json",
        project_rel_path: ".pi/mcp.json",
    },
    HarnessSpec {
        id: "opencode",
        bins: &["opencode"],
        label: "OpenCode",
        schema: McpConfigSchema::OpenCodeMcpObject,
        global_rel_path: ".config/opencode/opencode.json",
        project_rel_path: "opencode.json",
    },
    HarnessSpec {
        id: "kilocode",
        bins: &["kilocode", "kilo"],
        label: "KiloCode",
        schema: McpConfigSchema::McpServersObject,
        global_rel_path: ".kilocode/mcp.json",
        project_rel_path: ".kilocode/mcp.json",
    },
    HarnessSpec {
        id: "codex",
        bins: &["codex"],
        label: "Codex CLI",
        schema: McpConfigSchema::McpServersObject,
        global_rel_path: ".codex/mcp.json",
        project_rel_path: ".mcp.json",
    },
    HarnessSpec {
        id: "hermes",
        bins: &["hermes"],
        label: "Hermes",
        schema: McpConfigSchema::McpServersObject,
        global_rel_path: ".hermes/mcp.json",
        project_rel_path: ".mcp.json",
    },
    HarnessSpec {
        id: "antigravity",
        bins: &["antigravity"],
        label: "Antigravity",
        schema: McpConfigSchema::McpServersObject,
        global_rel_path: ".gemini/antigravity/mcp_config.json",
        project_rel_path: ".mcp.json",
    },
];

const EXTRA_CLI_CANDIDATES: &[(&str, &str)] = &[
    ("devin", "devin"),
    ("freebuff", "freebuff"),
    ("openclaw", "openclaw"),
    ("crush", "crush"),
    ("amp", "amp"),
    ("droid", "droid"),
];

#[derive(Serialize)]
pub struct HarnessStatus {
    pub id: &'static str,
    pub label: &'static str,
    pub installed: bool,
    pub config_path: String,
    pub snippet_json: String,
    pub wired: bool,
}

#[derive(Serialize)]
pub struct HarnessTestResult {
    pub harness: String,
    pub ok: bool,
    pub origin_on_path: bool,
    pub config_exists: bool,
    pub entry_valid: bool,
    pub config_path: String,
    pub detail: String,
}

pub fn find_spec(id: &str) -> Option<&'static HarnessSpec> {
    HARNESS_SPECS
        .iter()
        .find(|s| s.id.eq_ignore_ascii_case(id.trim()))
}

fn origin_binary_on_path() -> bool {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path_var).any(|d| d.join("origin").is_file() || d.join("origin.exe").is_file())
}

pub fn detect_installed_harness_ids(include_extra_clis: bool) -> Vec<String> {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();
    let mut out: Vec<String> = Vec::new();
    for spec in HARNESS_SPECS {
        if spec.bins.iter().any(|b| dirs.iter().any(|d| d.join(b).is_file())) {
            out.push(spec.id.to_string());
        }
    }
    if include_extra_clis {
        for &(bin, label) in EXTRA_CLI_CANDIDATES {
            if !out.iter().any(|x| x == label) && dirs.iter().any(|d| d.join(bin).is_file()) {
                out.push(label.to_string());
            }
        }
    }
    out
}

pub fn harness_config_path(id: &str, target_dir: Option<&Path>) -> Option<PathBuf> {
    let spec = find_spec(id)?;
    if let Some(dir) = target_dir {
        return Some(dir.join(spec.project_rel_path));
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    Some(home.join(spec.global_rel_path))
}

pub fn harness_snippet_value(id: &str) -> Value {
    match find_spec(id).map(|s| s.schema) {
        Some(McpConfigSchema::OpenCodeMcpObject) => json!({
            "mcp": {
                "origin": {
                    "type": "local",
                    "command": ["origin", "mcp"]
                }
            }
        }),
        _ => json!({
            "mcpServers": {
                "origin": {
                    "command": "origin",
                    "args": ["mcp"]
                }
            }
        }),
    }
}

pub fn is_harness_wired(id: &str, path: &Path) -> bool {
    let Some(spec) = find_spec(id) else {
        return false;
    };
    let Ok(txt) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&txt) else {
        return false;
    };
    match spec.schema {
        McpConfigSchema::OpenCodeMcpObject => val.get("mcp").and_then(|m| m.get("origin")).is_some(),
        McpConfigSchema::McpServersObject => {
            val.get("mcpServers").and_then(|m| m.get("origin")).is_some()
        }
    }
}

pub fn list_harnesses() -> Vec<HarnessStatus> {
    let installed_ids = detect_installed_harness_ids(false);
    HARNESS_SPECS
        .iter()
        .map(|spec| {
            let cfg_path = harness_config_path(spec.id, None);
            let wired = cfg_path
                .as_ref()
                .is_some_and(|p| is_harness_wired(spec.id, p));
            let snippet_json = serde_json::to_string_pretty(&harness_snippet_value(spec.id))
                .unwrap_or_else(|_| "{}".into());
            HarnessStatus {
                id: spec.id,
                label: spec.label,
                installed: installed_ids.iter().any(|x| x == spec.id),
                config_path: cfg_path.map(|p| p.display().to_string()).unwrap_or_default(),
                snippet_json,
                wired,
            }
        })
        .collect()
}

pub fn wire_harness(id: &str, target_dir: Option<&Path>) -> Result<(String, PathBuf), (u16, String)> {
    let Some(spec) = find_spec(id) else {
        return Err((400, format!("unknown harness '{}'", id.trim())));
    };
    let Some(cfg_path) = harness_config_path(spec.id, target_dir) else {
        return Err((400, format!("cannot resolve HOME config path for '{}'", spec.id)));
    };

    let mut root_obj = if cfg_path.exists() {
        let existing_txt = fs::read_to_string(&cfg_path)
            .map_err(|e| (500, format!("reading {}: {e}", cfg_path.display())))?;
        if existing_txt.trim().is_empty() {
            Map::new()
        } else {
            match serde_json::from_str::<Value>(&existing_txt) {
                Ok(Value::Object(map)) => map,
                Ok(_) => {
                    return Err((
                        400,
                        format!("{} is not a JSON object", cfg_path.display()),
                    ));
                }
                Err(e) => {
                    return Err((
                        400,
                        format!("invalid JSON in {}: {e}", cfg_path.display()),
                    ));
                }
            }
        }
    } else {
        Map::new()
    };

    match spec.schema {
        McpConfigSchema::OpenCodeMcpObject => {
            let mcp_entry = root_obj
                .entry("mcp")
                .or_insert_with(|| Value::Object(Map::new()));
            let Some(mcp_map) = mcp_entry.as_object_mut() else {
                return Err((400, "existing 'mcp' field is not a JSON object".into()));
            };
            mcp_map.insert(
                "origin".to_string(),
                json!({ "type": "local", "command": ["origin", "mcp"] }),
            );
        }
        McpConfigSchema::McpServersObject => {
            let servers_entry = root_obj
                .entry("mcpServers")
                .or_insert_with(|| Value::Object(Map::new()));
            let Some(servers_map) = servers_entry.as_object_mut() else {
                return Err((400, "existing 'mcpServers' field is not a JSON object".into()));
            };
            servers_map.insert(
                "origin".to_string(),
                json!({ "command": "origin", "args": ["mcp"] }),
            );
        }
    }

    if let Some(parent) = cfg_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| (500, format!("creating {}: {e}", parent.display())))?;
    }
    let mut out_bytes =
        serde_json::to_vec_pretty(&Value::Object(root_obj)).map_err(|e| (500, e.to_string()))?;
    out_bytes.push(b'\n');
    write_file_atomic(&cfg_path, &out_bytes, false).map_err(|e| (500, e.to_string()))?;

    if spec.id == "claude" {
        if let Some(dir) = target_dir {
            let hook_path = dir.join(".claude/settings.local.json");
            if !hook_path.exists() {
                if let Some(parent) = hook_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let hook_json = json!({
                    "hooks": {
                        "PreToolUse": [{
                            "matcher": "*",
                            "hooks": [{ "type": "command", "command": "origin guard hook" }]
                        }]
                    }
                });
                if let Ok(mut bytes) = serde_json::to_vec_pretty(&hook_json) {
                    bytes.push(b'\n');
                    let _ = write_file_atomic(&hook_path, &bytes, false);
                }
            }
        }
    }

    Ok((spec.id.to_string(), cfg_path))
}

pub fn test_harness_connection(id: &str, target_dir: Option<&Path>) -> HarnessTestResult {
    let origin_on_path = origin_binary_on_path();
    let Some(spec) = find_spec(id) else {
        return HarnessTestResult {
            harness: id.to_string(),
            ok: false,
            origin_on_path,
            config_exists: false,
            entry_valid: false,
            config_path: String::new(),
            detail: format!("unknown harness '{id}'"),
        };
    };
    let Some(cfg_path) = harness_config_path(spec.id, target_dir) else {
        return HarnessTestResult {
            harness: spec.id.to_string(),
            ok: false,
            origin_on_path,
            config_exists: false,
            entry_valid: false,
            config_path: String::new(),
            detail: "cannot resolve config path".into(),
        };
    };
    let config_exists = cfg_path.is_file();
    let entry_valid = is_harness_wired(spec.id, &cfg_path);
    let ok = origin_on_path && config_exists && entry_valid;
    let detail = if ok {
        format!("Verified: `origin` on PATH and `{}` MCP config valid", cfg_path.display())
    } else if !origin_on_path {
        "`origin` binary not found on PATH".into()
    } else if !config_exists {
        format!("Config file missing ({}); click Connect first", cfg_path.display())
    } else {
        format!("Config `{}` missing `origin` MCP entry", cfg_path.display())
    };
    HarnessTestResult {
        harness: spec.id.to_string(),
        ok,
        origin_on_path,
        config_exists,
        entry_valid,
        config_path: cfg_path.display().to_string(),
        detail,
    }
}
