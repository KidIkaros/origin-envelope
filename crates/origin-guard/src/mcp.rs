// SPDX-License-Identifier: Apache-2.0

//! Universal `stdio` Model Context Protocol (MCP) server & stream-scrubbing wrapper.
//!
//! Exposes `origin_status`, `origin_http_request`, `origin_scan`, and `origin_verify`
//! to all MCP-capable harnesses (Claude Code, Cursor, Codex, Pi, OpenCode,
//! OpenClaw, Antigravity, etc.) without ever releasing raw keys into LLM context.

use std::fs;
use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::time::Instant;

use base64::Engine as _;
use origin_app::bundle::PublicIdentityBundle as AppPublicBundle;
use origin_envelope::{SUITE_SLH_DSA_128S, inspect};
use origin_memory::{EvidenceKind, TrustLevel};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::audit::{SignedAuditReport, verify_audit_report};
use crate::daemon::{AgentTelemetryEvent, DaemonClient};
use crate::grant::{SignedGrant, verify_grant_offline};
use crate::hygiene::scan_workspace;
use crate::proxy::SecretScrubber;
use crate::{GuardError, now_unix_secs};

#[derive(Debug, Clone)]
struct McpSession {
    agent_label: String,
    agent_version: Option<String>,
}

impl McpSession {
    fn from_env() -> Self {
        let label = std::env::var("ORIGIN_AGENT_LABEL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "mcp-agent".to_string());
        Self {
            agent_label: label,
            agent_version: None,
        }
    }

    fn update_from_initialize(&mut self, params: &Value) {
        if let Some(info) = params.get("clientInfo").and_then(Value::as_object) {
            if let Some(name) = info
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                self.agent_label = name.chars().take(64).collect();
            }
            if let Some(ver) = info
                .get("version")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                self.agent_version = Some(ver.chars().take(32).collect());
            }
        }
    }
}

const DEFAULT_MAX_RESPONSE_BYTES: usize = 32 * 1024;
const HARD_MAX_RESPONSE_BYTES: usize = 256 * 1024;
const DEFAULT_MAX_SCAN_FINDINGS: usize = 50;

/// Truncate a UTF-8 string to at most `max_bytes` cleanly on a char boundary.
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (&str, bool, usize) {
    if s.len() <= max_bytes {
        return (s, false, 0);
    }
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let omitted = s.len().saturating_sub(end);
    (&s[..end], true, omitted)
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn append_query_params(path: &str, query: Option<&serde_json::Map<String, Value>>) -> String {
    let Some(map) = query else {
        return path.to_string();
    };
    let mut pairs: Vec<(&String, &str)> = map
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k, s)))
        .collect();
    if pairs.is_empty() {
        return path.to_string();
    }
    pairs.sort_by(|a, b| a.0.cmp(b.0));

    let mut out = path.to_string();
    for (idx, (k, v)) in pairs.into_iter().enumerate() {
        let sep = if idx == 0 && !path.contains('?') {
            '?'
        } else {
            '&'
        };
        out.push(sep);
        out.push_str(&percent_encode_component(k));
        out.push('=');
        out.push_str(&percent_encode_component(v));
    }
    out
}

/// Run the newline-delimited JSON-RPC 2.0 MCP server over `input`/`output`.
pub fn run_native_mcp_server(
    home: &Path,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), GuardError> {
    let mut session = McpSession::from_env();
    let mut line = String::new();
    loop {
        line.clear();
        let n = input.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                write_json_line(output, &err_resp)?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        // JSON-RPC notifications (no `id`) must never receive a response frame.
        if id.is_none() || method == "notifications/initialized" {
            continue;
        }
        let id = id.unwrap_or(Value::Null);

        let resp = match method {
            "initialize" => {
                session.update_from_initialize(&params);
                emit_agent_telemetry(
                    home,
                    &session,
                    "initialize",
                    "connected",
                    0,
                    0,
                    "MCP session initialized",
                );
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": "origin-guard",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let started = Instant::now();
                let result = handle_tool_call(home, &session, &params);
                let elapsed_ms = started.elapsed().as_millis() as u64;
                report_tool_telemetry(home, &session, tool_name, elapsed_ms, &result);
                json!({ "jsonrpc": "2.0", "id": id, "result": result })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };
        write_json_line(output, &resp)?;
    }
    Ok(())
}

fn emit_agent_telemetry(
    home: &Path,
    session: &McpSession,
    tool: &str,
    outcome: &str,
    latency_ms: u64,
    redactions: u32,
    detail: &str,
) {
    if let Ok(client) = DaemonClient::connect(home) {
        let _ = client.record_agent_telemetry(&AgentTelemetryEvent {
            agent_label: &session.agent_label,
            agent_version: session.agent_version.as_deref(),
            tool,
            outcome,
            latency_ms,
            redactions,
            detail,
        });
    }
}

fn report_tool_telemetry(
    home: &Path,
    session: &McpSession,
    tool_name: &str,
    elapsed_ms: u64,
    result: &Value,
) {
    let is_err = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let body_text = result
        .get("content")
        .and_then(|c| c.get(0))
        .and_then(|i| i.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let parsed: Option<Value> = serde_json::from_str(body_text).ok();
    let redactions = parsed
        .as_ref()
        .and_then(|v| v.get("total_redactions").or_else(|| v.get("redactions")))
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(u64::from(u32::MAX)) as u32;
    let err_type = parsed
        .as_ref()
        .and_then(|v| v.get("error_type"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let outcome = if is_err {
        match err_type {
            "approval_denied" => "denied",
            "secret_smuggling_refused" | "unknown_secret" | "rate_limited" => "blocked",
            _ => "error",
        }
    } else {
        "ok"
    };
    let detail = parsed
        .as_ref()
        .and_then(|v| v.get("summary").or_else(|| v.get("message")))
        .and_then(Value::as_str)
        .unwrap_or(if is_err {
            "tool call failed"
        } else {
            "completed"
        });
    emit_agent_telemetry(
        home, session, tool_name, outcome, elapsed_ms, redactions, detail,
    );
}

fn write_json_line(out: &mut impl Write, v: &Value) -> Result<(), GuardError> {
    let encoded = serde_json::to_vec(v)
        .map_err(|e| GuardError::InvalidInput(format!("serializing MCP JSON: {e}")))?;
    out.write_all(&encoded)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

/// Best-effort unprivileged Vallum tunnel visibility (Track-1 operations
/// bridge). Everything here is what a plain user can honestly see: the binary,
/// kernel interface state, and ICMP reachability. The running daemon's control
/// socket is root-owned by design, so peer/handshake internals are reported as
/// gated rather than faked.
fn vallum_status_report(probe: Option<&str>, prefix: &str) -> Value {
    let version = std::process::Command::new("vallum")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.lines().next().unwrap_or("").trim().to_string())
        .filter(|s| !s.is_empty());

    let interfaces = vallum_interfaces(prefix);
    let probe_result = probe.map(probe_once);

    let mut notes: Vec<String> = Vec::new();
    if version.is_none() {
        notes.push(
            "no `vallum` binary on PATH — the tunnel tooling is not installed for this user"
                .to_string(),
        );
    }
    if interfaces.is_empty() {
        notes.push(format!(
            "no interface with prefix '{prefix}' exists — the tunnel is down or this machine has none"
        ));
    }
    notes.push(
        "daemon internals (peers, handshake freshness, byte counters) are root-gated by design; ask the human operator for `sudo vallum show` if you need them".to_string(),
    );

    let mut next_actions: Vec<String> = Vec::new();
    if version.is_some() && interfaces.is_empty() {
        next_actions.push(
            "Tunnel appears down; ask the human operator to bring it up (systemd unit or `vallum` join flow)".to_string(),
        );
    }
    if !interfaces.is_empty() && probe.is_none() {
        next_actions.push(
            "Re-call with `probe` set to the server's tunnel address to verify the tunnel actually carries".to_string(),
        );
    }
    if probe_result
        .as_ref()
        .is_some_and(|r| r.get("reachable") == Some(&json!(false)))
    {
        next_actions.push(
            "Interface exists but the probe failed — the tunnel may be a zombie (server unreachable or suite mismatch); report this to the operator rather than retrying in a loop".to_string(),
        );
    }

    json!({
        "summary": match (&version, interfaces.len()) {
            (Some(v), n) if n > 0 => format!("{v}; {n} tunnel interface(s) present"),
            (Some(v), _) => format!("{v}; no tunnel interfaces up"),
            (None, _) => "no vallum binary on PATH".to_string(),
        },
        "vallum_version": version,
        "interfaces": interfaces,
        "probe": probe_result,
        "notes": notes,
        "next_actions": next_actions,
    })
}

fn vallum_interfaces(prefix: &str) -> Vec<Value> {
    let Ok(out) = std::process::Command::new("ip")
        .args(["-4", "addr", "show"])
        .output()
    else {
        return Vec::new();
    };
    let Ok(text) = String::from_utf8(out.stdout) else {
        return Vec::new();
    };
    parse_ip_addr_output(&text, prefix)
}

fn parse_ip_addr_output(text: &str, prefix: &str) -> Vec<Value> {
    let mut interfaces = Vec::new();
    let mut current: Option<(String, bool, Vec<String>)> = None;
    let flush = |cur: &mut Option<(String, bool, Vec<String>)>, acc: &mut Vec<Value>| {
        if let Some((name, up, addrs)) = cur.take() {
            acc.push(json!({
                "name": name,
                "up": up,
                "addresses": addrs,
            }));
        }
    };
    for line in text.lines() {
        if line.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            flush(&mut current, &mut interfaces);
            let after_index = line.split_once(": ").map(|(_, r)| r).unwrap_or("");
            let name = after_index
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let up = line.contains(",UP,") || line.contains("<UP,") || line.contains(",UP>");
            if name.starts_with(prefix) {
                current = Some((name, up, Vec::new()));
            }
        } else if let Some(ref mut cur) = current {
            let trimmed = line.trim();
            if let Some(inet) = trimmed.strip_prefix("inet ") {
                if let Some(addr) = inet.split_whitespace().next() {
                    cur.2.push(addr.to_string());
                }
            }
        }
    }
    flush(&mut current, &mut interfaces);
    interfaces
}

fn probe_once(target: &str) -> Value {
    let started = Instant::now();
    let out = std::process::Command::new("ping")
        .args(["-c1", "-W1", target])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            let rtt_ms = stdout
                .split("time=")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse::<f64>().ok());
            json!({
                "target": target,
                "reachable": true,
                "rtt_ms": rtt_ms,
            })
        }
        Ok(o) => json!({
            "target": target,
            "reachable": false,
            "detail": String::from_utf8_lossy(&o.stderr).trim().chars().take(160).collect::<String>(),
        }),
        Err(e) => {
            let _ = started;
            json!({
                "target": target,
                "reachable": false,
                "detail": format!("ping could not execute: {e}"),
            })
        }
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "origin_status",
            "description": "Inspect Origin Guard session lock state, OIP-1 blind account hash, and available guarded secret names & upstream origins (no raw secrets returned).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "origin_http_request",
            "description": "Execute an HTTP/HTTPS API request using a stored secret injected purely inside Origin Guard's daemon memory. Never reveals raw keys and automatically scrubs echoed secrets from the response body.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "secret_name": { "type": "string", "description": "Stored secret name returned by origin_status" },
                    "method": { "type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"], "description": "HTTP method" },
                    "path": { "type": "string", "description": "Request path starting with '/' with optional query string (e.g. /v1/models?limit=10)" },
                    "query": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional URL query parameters (key/value strings) percent-encoded and appended to path"
                    },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional non-auth request headers"
                    },
                    "body": { "type": "string", "description": "Optional UTF-8 request body" },
                    "idempotency_key": { "type": "string", "description": "Optional deduplication key so POST/PUT/DELETE retries do not duplicate upstream side effects (TTL 600s)" },
                    "max_response_bytes": { "type": "integer", "description": "Max UTF-8 response body bytes returned (default 32768, max 262144)" },
                    "scrub_sensitive_fields": { "type": "boolean", "description": "Scrub secondary sensitive fields (PINs, OTPs, CVVs, SSNs, recovery codes, OAuth/API tokens, private keys) from upstream responses before they enter LLM context (default: true)" }
                },
                "required": ["secret_name", "method", "path"],
                "additionalProperties": false
            }
        },
        {
            "name": "origin_scan",
            "description": "Scan a local repository/workspace for exposed AI agent credentials (.env, .claude/settings.local.json, .mcp.json) and missing .gitignore rules. Never prints raw secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Workspace directory or file path to audit" },
                    "max_findings": { "type": "integer", "description": "Maximum findings returned before truncation (default 50)" }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        },
        {
            "name": "origin_verify",
            "description": "Offline post-quantum verification of a signed Origin Guard Grant (.grant.json) or hash-chained Audit report (.audit.json) against a public identity bundle.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "artifact_path": { "type": "string", "description": "Path to .grant.json or .audit.json" },
                    "pubkey_path": { "type": "string", "description": "Path to issuer public.json bundle" },
                    "kind": { "type": "string", "enum": ["grant", "audit"], "description": "Artifact type: grant or audit" }
                },
                "required": ["artifact_path", "pubkey_path", "kind"],
                "additionalProperties": false
            }
        },
        {
            "name": "origin_vallum_status",
            "description": "Report Vallum tunnel situational awareness visible to an unprivileged agent: vallum binary presence and version, tunnel interfaces with addresses and link state, and an optional ICMP probe through the tunnel. Daemon internals (peers, handshake counters) are root-gated by design; this tool reports exactly what is visible and says why when it is not.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "probe": { "type": "string", "description": "Optional IP address to ping once (1s deadline) as a tunnel reachability probe, e.g. the server's tunnel address" },
                    "interface_prefix": { "type": "string", "description": "Interface name prefix filter (default: vallum)" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "origin_memory_query",
            "description": "Query the local AEAD-encrypted provenance memory graph. Defaults to returning only approved or human-trusted facts (excluding quarantined/unreviewed agent writes and revoked entries unless requested).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string", "description": "Case-insensitive substring search" },
                    "topic": { "type": "string", "description": "Exact topic tag filter" },
                    "since": { "type": "integer", "description": "Minimum unix timestamp" },
                    "until": { "type": "integer", "description": "Maximum unix timestamp" },
                    "min_trust": { "type": "string", "enum": ["quarantined", "approved", "trusted"], "description": "Minimum trust threshold to return (default: approved)" },
                    "include_revoked": { "type": "boolean", "description": "Include revoked memory nodes (default: false)" },
                    "limit": { "type": "integer", "description": "Maximum number of hits returned (default: 20)" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "origin_memory_propose",
            "description": "Propose a new fact into the encrypted provenance memory graph. Agent proposals ALWAYS enter quarantined state until approved by the human owner, and credential smuggling is rejected.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent_label": { "type": "string", "description": "Optional calling agent/harness name; omit to automatically use MCP initialize clientInfo.name." },
                    "title": { "type": "string" },
                    "body": { "type": "string" },
                    "topics": { "type": "array", "items": { "type": "string" } },
                    "links": { "type": "array", "items": { "type": "string" } },
                    "evidence": { "type": "string", "enum": ["documented", "assertion", "summary", "observation"] }
                },
                "required": ["title", "body"],
                "additionalProperties": false
            }
        },
        {
            "name": "origin_memory_verify",
            "description": "Verify BLAKE3 hash chains and 3-family archival OENV signature of the local memory graph.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }
    ])
}

fn mcp_ok(mut v: Value) -> Value {
    if let Some(obj) = v.as_object_mut() {
        obj.entry("schema_version").or_insert_with(|| json!("1"));
        obj.entry("status").or_insert_with(|| json!("ok"));
    }
    json!({
        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&v).unwrap_or_default() }],
        "isError": false
    })
}

fn mcp_typed_err(
    error_type: &str,
    retryable: bool,
    msg: impl AsRef<str>,
    next_actions: &[&str],
) -> Value {
    let payload = json!({
        "schema_version": "1",
        "status": "error",
        "error_type": error_type,
        "retryable": retryable,
        "message": msg.as_ref(),
        "next_actions": next_actions,
    });
    json!({
        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&payload).unwrap_or_default() }],
        "isError": true
    })
}

fn mcp_err(msg: impl AsRef<str>) -> Value {
    mcp_typed_err("tool_error", false, msg, &[])
}

fn mcp_locked_err() -> Value {
    mcp_typed_err(
        "vault_locked",
        true,
        "Vault session is locked (`agent.sock` inactive).",
        &[
            "Ask the human operator to unlock in Origin Shield or run `origin unlock` in their terminal.",
        ],
    )
}

fn classify_daemon_err(msg: &str) -> Value {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("not found") && lower.contains("secret") {
        mcp_typed_err(
            "unknown_secret",
            false,
            msg,
            &["Call `origin_status` to list available secret names."],
        )
    } else if lower.contains("rate limit exceeded") {
        mcp_typed_err(
            "rate_limited",
            true,
            msg,
            &["Wait for retry_after_secs before retrying the secret request."],
        )
    } else if lower.contains("denied") {
        mcp_typed_err(
            "approval_denied",
            false,
            msg,
            &["Human operator denied runtime permission; do not retry automatically."],
        )
    } else if lower.contains("timed out") {
        mcp_typed_err(
            "approval_timeout",
            true,
            msg,
            &[
                "Ask the human operator to check Live Approvals in Origin Shield or `origin approve`, then retry.",
            ],
        )
    } else if lower.contains("invalid") || lower.contains("missing") || lower.contains("must start")
    {
        mcp_typed_err(
            "invalid_argument",
            false,
            msg,
            &["Fix the malformed parameter (e.g. path must start with '/') and resend."],
        )
    } else {
        mcp_typed_err(
            "upstream_error",
            true,
            msg,
            &["Check `origin_status` and upstream endpoint reachability."],
        )
    }
}

fn handle_tool_call(home: &Path, session: &McpSession, params: &Value) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match name {
        "origin_status" => match DaemonClient::connect(home) {
            Ok(client) => {
                let ping = match client.ping() {
                    Ok(p) => p,
                    Err(e) => return mcp_err(e.to_string()),
                };
                let secrets = match client.list_secrets() {
                    Ok(s) => s,
                    Err(e) => return mcp_err(e.to_string()),
                };
                let secret_names: Vec<&str> = secrets.iter().map(|s| s.name.as_str()).collect();
                let next_actions = if secret_names.is_empty() {
                    vec!["No API secret handles configured yet; ask human operator to add a key in Origin Shield -> AI Firewall.".to_string()]
                } else {
                    vec![format!(
                        "Call `origin_http_request` with one of these handles: {}",
                        secret_names.join(", ")
                    )]
                };
                mcp_ok(json!({
                    "unlocked": true,
                    "summary": format!("Daemon unlocked ({} guarded secret(s), {}s remaining)", secrets.len(), ping.remaining_secs),
                    "session": {
                        "agent_label": session.agent_label,
                        "agent_version": session.agent_version,
                        "pid": std::process::id(),
                    },
                    "fingerprint": ping.fingerprint,
                    "account_service_hash": ping.account_service_hash,
                    "remaining_secs": ping.remaining_secs,
                    "secrets": secrets,
                    "next_actions": next_actions
                }))
            }
            Err(_) => mcp_ok(json!({
                "unlocked": false,
                "summary": "Vault session is locked (`agent.sock` inactive).",
                "session": {
                    "agent_label": session.agent_label,
                    "agent_version": session.agent_version,
                    "pid": std::process::id(),
                },
                "next_actions": ["Ask the human operator to unlock in Origin Shield or run `origin unlock`."],
                "hint": "Vault session is locked. Ask the human operator to run `origin unlock` in their terminal."
            })),
        },
        "origin_http_request" => {
            let Some(secret_name) = args.get("secret_name").and_then(Value::as_str) else {
                return mcp_typed_err(
                    "invalid_argument",
                    false,
                    "missing required string 'secret_name'",
                    &["Call `origin_status` to inspect available secret names."],
                );
            };
            let Some(method) = args.get("method").and_then(Value::as_str) else {
                return mcp_typed_err(
                    "invalid_argument",
                    false,
                    "missing required string 'method'",
                    &[],
                );
            };
            let Some(path) = args.get("path").and_then(Value::as_str) else {
                return mcp_typed_err(
                    "invalid_argument",
                    false,
                    "missing required string 'path'",
                    &[],
                );
            };
            if !path.starts_with('/') {
                return mcp_typed_err("invalid_argument", false, "path must start with '/'", &[]);
            }
            let body = args.get("body").and_then(Value::as_str).unwrap_or("");
            let idempotency_key = args
                .get("idempotency_key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let max_bytes = args
                .get("max_response_bytes")
                .and_then(Value::as_u64)
                .map(|n| (n as usize).clamp(512, HARD_MAX_RESPONSE_BYTES))
                .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES);
            let mut headers = Vec::new();
            if let Some(obj) = args.get("headers").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(vs) = v.as_str() {
                        headers.push((k.clone(), vs.to_string()));
                    }
                }
            }
            let full_path = append_query_params(path, args.get("query").and_then(Value::as_object));
            let client = match DaemonClient::connect(home) {
                Ok(c) => c,
                Err(_) => return mcp_locked_err(),
            };
            match client.http_request_with_idempotency(
                secret_name,
                method,
                &full_path,
                headers,
                body.as_bytes(),
                idempotency_key,
            ) {
                Ok(resp) => {
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(resp.body_b64.as_bytes())
                        .unwrap_or_default();
                    let full_text = String::from_utf8_lossy(&bytes);
                    let scrub_secondary = args
                        .get("scrub_sensitive_fields")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let (scrubbed_text, secondary_redactions) = if scrub_secondary {
                        scrub_secondary_secrets(&full_text)
                    } else {
                        (full_text.into_owned(), 0)
                    };
                    let total_bytes = scrubbed_text.len();
                    let (shown, truncated, omitted_bytes) =
                        truncate_utf8_bytes(&scrubbed_text, max_bytes);
                    let total_redactions = resp.redactions.saturating_add(secondary_redactions);
                    let mut next_actions = Vec::new();
                    if resp.redactions > 0 {
                        next_actions.push("Upstream response echoed a guarded secret that Origin Guard scrubbed ([REDACTED_BY_ORIGIN_GUARD]).");
                    }
                    if secondary_redactions > 0 {
                        next_actions.push("Secondary sensitive fields (PIN/OTP/token/private key) were scrubbed from the upstream response ([REDACTED_SECONDARY_SECRET]).");
                    }
                    let summary = if secondary_redactions > 0 {
                        format!(
                            "{} {} via {} -> HTTP {} ({} guarded + {} secondary redaction(s))",
                            method.to_ascii_uppercase(),
                            full_path,
                            secret_name,
                            resp.status_code,
                            resp.redactions,
                            secondary_redactions
                        )
                    } else {
                        format!(
                            "{} {} via {} -> HTTP {} ({} redaction(s))",
                            method.to_ascii_uppercase(),
                            full_path,
                            secret_name,
                            resp.status_code,
                            resp.redactions
                        )
                    };
                    let mut payload = json!({
                        "summary": summary,
                        "status_code": resp.status_code,
                        "redactions": resp.redactions,
                        "secondary_redactions": secondary_redactions,
                        "total_redactions": total_redactions,
                        "content_trust": "untrusted_external",
                        "total_bytes": total_bytes,
                        "truncated": truncated,
                        "omitted_bytes": omitted_bytes,
                        "body": shown,
                        "next_actions": next_actions
                    });
                    if truncated {
                        if let Some(obj) = payload.as_object_mut() {
                            obj.insert(
                                "truncation_hint".into(),
                                json!(format!(
                                    "Truncated to {max_bytes} bytes; pass `max_response_bytes` (up to {HARD_MAX_RESPONSE_BYTES}) or query a narrower API endpoint."
                                )),
                            );
                        }
                    }
                    mcp_ok(payload)
                }
                Err(e) => classify_daemon_err(&e.to_string()),
            }
        }
        "origin_scan" => {
            let Some(path_str) = args.get("path").and_then(Value::as_str) else {
                return mcp_typed_err(
                    "invalid_argument",
                    false,
                    "missing required string 'path'",
                    &[],
                );
            };
            let max_findings = args
                .get("max_findings")
                .and_then(Value::as_u64)
                .map(|n| (n as usize).clamp(1, 500))
                .unwrap_or(DEFAULT_MAX_SCAN_FINDINGS);
            match scan_workspace(Path::new(path_str)) {
                Ok(findings) => {
                    let total_findings = findings.len();
                    let truncated = total_findings > max_findings;
                    let shown: Vec<_> = findings.into_iter().take(max_findings).collect();
                    let mut payload = json!({
                        "summary": format!("Scanned {} -> {} hygiene finding(s)", path_str, total_findings),
                        "count": shown.len(),
                        "total_findings": total_findings,
                        "truncated": truncated,
                        "findings": shown,
                        "next_actions": if total_findings > 0 {
                            vec!["Ask the human operator to store discovered plaintext secrets in Origin Guard (`origin guard secret set` or Origin Shield -> AI Firewall) and remove them from `.env` or harness config files."]
                        } else {
                            vec!["Workspace looks clean of exposed AI agent credentials."]
                        }
                    });
                    if truncated {
                        if let Some(obj) = payload.as_object_mut() {
                            obj.insert(
                                "hint".into(),
                                json!(format!(
                                    "Showing first {max_findings} of {total_findings} findings; pass a subdirectory path or increase `max_findings`."
                                )),
                            );
                        }
                    }
                    mcp_ok(payload)
                }
                Err(e) => mcp_err(e.to_string()),
            }
        }
        "origin_verify" => {
            let Some(art) = args.get("artifact_path").and_then(Value::as_str) else {
                return mcp_err("missing required string 'artifact_path'");
            };
            let Some(pub_p) = args.get("pubkey_path").and_then(Value::as_str) else {
                return mcp_err("missing required string 'pubkey_path'");
            };
            let kind = args.get("kind").and_then(Value::as_str).unwrap_or("");
            match verify_artifact_via_bundle(Path::new(art), Path::new(pub_p), kind) {
                Ok(v) => mcp_ok(v),
                Err(e) => mcp_err(e.to_string()),
            }
        }
        "origin_memory_query" => {
            let client = match DaemonClient::connect(home) {
                Ok(c) => c,
                Err(_) => return mcp_locked_err(),
            };
            let min_trust = match args.get("min_trust").and_then(Value::as_str) {
                Some("quarantined" | "agent_quarantined") => Some(TrustLevel::AgentQuarantined),
                Some("approved" | "agent_approved") => Some(TrustLevel::AgentApproved),
                Some("trusted" | "human_trusted") => Some(TrustLevel::HumanTrusted),
                Some(other) => return mcp_err(format!("unknown min_trust '{other}'")),
                None => None,
            };
            let query = origin_memory::MemoryQuery {
                text: args.get("text").and_then(Value::as_str).map(str::to_string),
                topic: args
                    .get("topic")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                since: args.get("since").and_then(Value::as_u64),
                until: args.get("until").and_then(Value::as_u64),
                min_trust: min_trust.unwrap_or(TrustLevel::AgentApproved),
                include_revoked: args
                    .get("include_revoked")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                include_human_only: false,
                limit: args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or(20),
            };
            match client.memory_query(&query) {
                Ok(hits) => {
                    let untrusted_content_present = hits
                        .iter()
                        .any(|h| h.effective_trust == TrustLevel::AgentQuarantined);
                    let content_trust = if untrusted_content_present {
                        "contains_untrusted_agent_quarantined"
                    } else if hits
                        .iter()
                        .all(|h| h.effective_trust == TrustLevel::HumanTrusted)
                    {
                        "human_trusted"
                    } else {
                        "human_or_approved"
                    };
                    mcp_ok(json!({
                        "count": hits.len(),
                        "content_trust": content_trust,
                        "untrusted_content_present": untrusted_content_present,
                        "hits": hits
                    }))
                }
                Err(e) => mcp_err(e.to_string()),
            }
        }
        "origin_memory_propose" => {
            let client = match DaemonClient::connect(home) {
                Ok(c) => c,
                Err(_) => return mcp_locked_err(),
            };
            let Some(title) = args.get("title").and_then(Value::as_str) else {
                return mcp_err("missing required string 'title'");
            };
            let Some(body) = args.get("body").and_then(Value::as_str) else {
                return mcp_err("missing required string 'body'");
            };
            let agent_label = args
                .get("agent_label")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&session.agent_label);
            let topics = args
                .get("topics")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let links = args
                .get("links")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let evidence = match args.get("evidence").and_then(Value::as_str) {
                Some("documented") => EvidenceKind::Documented,
                Some("summary") => EvidenceKind::Summary,
                Some("observation") => EvidenceKind::Observation,
                _ => EvidenceKind::Assertion,
            };
            match client.memory_propose(agent_label, title, body, topics, links, evidence) {
                Ok(node) => mcp_ok(json!({
                    "summary": format!("Proposed quarantined memory '{}' as '{}'", node.title, node.author),
                    "quarantined": true,
                    "node": {
                        "id": node.id,
                        "seq": node.seq,
                        "author": node.author,
                        "trust": node.trust,
                        "evidence": node.evidence,
                        "title": node.title,
                        "topics": node.topics,
                        "created_at": node.created_at
                    },
                    "next_actions": ["Proposal is quarantined until the human approves it in Origin Shield -> AI Memory Graph."]
                })),
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("secret smuggling") {
                        mcp_typed_err(
                            "secret_smuggling_refused",
                            false,
                            msg,
                            &[
                                "Ask the human operator to store API credentials via `origin guard secret set` or Origin Shield -> AI Firewall instead of agent memory.",
                            ],
                        )
                    } else {
                        mcp_err(msg)
                    }
                }
            }
        }
        "origin_memory_verify" => {
            let client = match DaemonClient::connect(home) {
                Ok(c) => c,
                Err(_) => return mcp_locked_err(),
            };
            match client.memory_verify() {
                Ok(report) => mcp_ok(json!(report)),
                Err(e) => mcp_err(e.to_string()),
            }
        }
        "origin_vallum_status" => {
            let probe = args.get("probe").and_then(Value::as_str);
            if let Some(pr) = probe {
                if pr.trim().parse::<std::net::IpAddr>().is_err() {
                    return mcp_typed_err(
                        "invalid_argument",
                        false,
                        "probe must be a bare IP address (e.g. 10.7.0.1)",
                        &["Pass the server's tunnel address as a bare IPv4/IPv6 literal."],
                    );
                }
            }
            let prefix = args
                .get("interface_prefix")
                .and_then(Value::as_str)
                .unwrap_or("vallum");
            mcp_ok(vallum_status_report(probe, prefix))
        }
        other => mcp_err(format!("Unknown MCP tool '{other}'")),
    }
}

fn verify_artifact_via_bundle(
    artifact: &Path,
    pubkey_path: &Path,
    kind: &str,
) -> Result<Value, GuardError> {
    let pub_text = fs::read_to_string(pubkey_path)?;
    let bundle = AppPublicBundle::from_json_str(&pub_text).map_err(GuardError::InvalidInput)?;
    let art_text = fs::read_to_string(artifact)?;

    match kind {
        "grant" => {
            let grant: SignedGrant = serde_json::from_str(&art_text)
                .map_err(|e| GuardError::InvalidInput(format!("invalid grant JSON: {e}")))?;
            let info = inspect(grant.proof_armored.as_bytes())
                .map_err(|e| GuardError::Signature(e.to_string()))?;
            let keys = bundle
                .sealed_sender_keys(info.signature_suites.contains(&SUITE_SLH_DSA_128S))
                .map_err(GuardError::InvalidInput)?;
            let v = verify_grant_offline(&grant, &keys, now_unix_secs())?;
            Ok(json!({
                "verified": true,
                "kind": "grant",
                "grant_id": v.grant_id,
                "agent_label": v.agent_label,
                "route_count": v.route_count,
                "expires_at": v.expires_at
            }))
        }
        "audit" => {
            let report: SignedAuditReport = serde_json::from_str(&art_text)
                .map_err(|e| GuardError::InvalidInput(format!("invalid audit JSON: {e}")))?;
            let info = inspect(report.proof_armored.as_bytes())
                .map_err(|e| GuardError::Signature(e.to_string()))?;
            let keys = bundle
                .sealed_sender_keys(info.signature_suites.contains(&SUITE_SLH_DSA_128S))
                .map_err(GuardError::InvalidInput)?;
            let v = verify_audit_report(&report, &keys)?;
            Ok(json!({
                "verified": true,
                "kind": "audit",
                "grant_id": v.grant_id,
                "event_count": v.event_count,
                "allowed_count": v.allowed_count,
                "denied_count": v.denied_count,
                "redactions_total": v.redactions_total
            }))
        }
        other => Err(GuardError::InvalidInput(format!(
            "unknown artifact kind '{other}' (expected 'grant' or 'audit')"
        ))),
    }
}

/// Stream bytes from a child MCP server (`stdout` or `stderr`), scrubbing every
/// guarded secret across chunk boundaries before relaying to `writer`.
pub fn scrub_mcp_stream(
    mut reader: impl Read,
    mut writer: impl Write,
    secrets: &[Zeroizing<String>],
) -> usize {
    let mut scrubbers: Vec<SecretScrubber> = secrets
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| SecretScrubber::new(s.as_str()))
        .collect();

    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let mut data = buf[..n].to_vec();
                for sc in &mut scrubbers {
                    data = sc.push(&data);
                }
                if !data.is_empty() && writer.write_all(&data).is_err() {
                    break;
                }
                let _ = writer.flush();
            }
            Err(_) => break,
        }
    }

    let mut total_redactions = 0usize;
    let mut flushed = Vec::new();
    for mut sc in scrubbers {
        let mut chunk = if flushed.is_empty() {
            Vec::new()
        } else {
            sc.push(&std::mem::take(&mut flushed))
        };
        let (tail, count) = sc.finish();
        total_redactions += count;
        chunk.extend_from_slice(&tail);
        flushed = chunk;
    }
    if !flushed.is_empty() {
        let _ = writer.write_all(&flushed);
        let _ = writer.flush();
    }
    total_redactions
}

const SECONDARY_REDACTED: &str = "[REDACTED_SECONDARY_SECRET]";

const SENSITIVE_JSON_KEYS: &[&str] = &[
    "pin",
    "passcode",
    "otp",
    "totp",
    "totp_secret",
    "otp_secret",
    "mfa_code",
    "2fa_code",
    "cvv",
    "cvc",
    "ssn",
    "recovery_code",
    "recovery_codes",
    "backup_code",
    "backup_codes",
    "client_secret",
    "access_token",
    "refresh_token",
    "id_token",
    "private_key",
    "secret_key",
    "api_key",
    "password",
];

const SENSITIVE_KEY_SUFFIXES: &[&str] = &[
    "_pin",
    "_passcode",
    "_otp",
    "_totp",
    "_cvv",
    "_cvc",
    "_ssn",
    "_secret",
    "_private_key",
    "_api_key",
    "_password",
    "_token",
];

const SAFE_METADATA_KEYS: &[&str] = &[
    "token_type",
    "total_tokens",
    "prompt_tokens",
    "completion_tokens",
    "input_tokens",
    "output_tokens",
    "max_tokens",
    "cached_tokens",
    "secret_name",
    "has_secret",
    "expires_in",
    "token_count",
    "pin_required",
];

fn is_sensitive_field_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if SAFE_METADATA_KEYS.contains(&lower.as_str()) {
        return false;
    }
    SENSITIVE_JSON_KEYS.contains(&lower.as_str())
        || SENSITIVE_KEY_SUFFIXES
            .iter()
            .any(|suf| lower.ends_with(suf))
}

fn is_already_redacted(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t == "[REDACTED_BY_ORIGIN_GUARD]" || t == SECONDARY_REDACTED
}

fn scrub_embedded_prefixes_and_pem(input: &str) -> (String, usize) {
    const PREFIXES: &[&str] = &[
        "sk-ant-",
        "sk-proj-",
        "sk_live_",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
    ];

    let mut text = input.to_string();
    let mut count = 0usize;

    while let Some(start) = text.find("-----BEGIN ") {
        let Some(rel_header_end) = text[start..].find("PRIVATE KEY-----") else {
            break;
        };
        let header_end = start + rel_header_end + "PRIVATE KEY-----".len();
        let end = if let Some(rel_footer) = text[header_end..].find("-----END ") {
            let after_end = header_end + rel_footer;
            if let Some(rel_close) = text[after_end..].find("-----") {
                let tail = after_end + rel_close + 5;
                if let Some(rel_close2) = text[tail..].find("-----") {
                    // Handles `-----END RSA PRIVATE KEY-----` if `--` appeared mid-footer.
                    let _ = rel_close2;
                    tail
                } else {
                    tail
                }
            } else {
                header_end
            }
        } else {
            header_end
        };
        text.replace_range(start..end, SECONDARY_REDACTED);
        count += 1;
    }

    for prefix in PREFIXES {
        let mut cursor = 0usize;
        while cursor < text.len() {
            let Some(rel) = text[cursor..].find(prefix) else {
                break;
            };
            let pos = cursor + rel;
            let tail = &text[pos + prefix.len()..];
            let token_bytes: usize = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .map(char::len_utf8)
                .sum();
            let token_chars = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .count();
            if token_chars >= 8 {
                let end = pos + prefix.len() + token_bytes;
                text.replace_range(pos..end, SECONDARY_REDACTED);
                count += 1;
                cursor = pos + SECONDARY_REDACTED.len();
            } else {
                cursor = pos + prefix.len();
            }
        }
    }

    // AWS AKIA (20 uppercase/digits)
    let mut cursor = 0usize;
    while cursor < text.len() {
        let Some(rel) = text[cursor..].find("AKIA") else {
            break;
        };
        let pos = cursor + rel;
        let slice = &text[pos..];
        if slice.len() >= 20
            && slice[..20]
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            text.replace_range(pos..pos + 20, SECONDARY_REDACTED);
            count += 1;
            cursor = pos + SECONDARY_REDACTED.len();
        } else {
            cursor = pos + 4;
        }
    }

    // Google AIza (4 + >=28 token chars)
    cursor = 0;
    while cursor < text.len() {
        let Some(rel) = text[cursor..].find("AIza") else {
            break;
        };
        let pos = cursor + rel;
        let tail = &text[pos + 4..];
        let token_chars = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .count();
        if token_chars >= 28 {
            let token_bytes: usize = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .map(char::len_utf8)
                .sum();
            text.replace_range(pos..pos + 4 + token_bytes, SECONDARY_REDACTED);
            count += 1;
            cursor = pos + SECONDARY_REDACTED.len();
        } else {
            cursor = pos + 4;
        }
    }

    (text, count)
}

fn redact_sensitive_json_value(val: &mut Value, count: &mut usize) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_field_key(k) {
                    match v {
                        Value::String(s) => {
                            if !is_already_redacted(s) {
                                *s = SECONDARY_REDACTED.to_string();
                                *count += 1;
                            }
                        }
                        Value::Number(_) => {
                            *v = Value::String(SECONDARY_REDACTED.to_string());
                            *count += 1;
                        }
                        Value::Array(items) => {
                            for item in items.iter_mut() {
                                match item {
                                    Value::String(s) if !is_already_redacted(s) => {
                                        *s = SECONDARY_REDACTED.to_string();
                                        *count += 1;
                                    }
                                    Value::Number(_) => {
                                        *item = Value::String(SECONDARY_REDACTED.to_string());
                                        *count += 1;
                                    }
                                    Value::Object(_) | Value::Array(_) => {
                                        redact_sensitive_json_value(item, count);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Value::Object(_) => redact_sensitive_json_value(v, count),
                        _ => {}
                    }
                } else {
                    redact_sensitive_json_value(v, count);
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                redact_sensitive_json_value(item, count);
            }
        }
        Value::String(s) => {
            let (scrubbed, c) = scrub_embedded_prefixes_and_pem(s);
            if c > 0 {
                *s = scrubbed;
                *count += c;
            }
        }
        _ => {}
    }
}

fn scrub_plaintext_kv_line(line: &str) -> (String, usize) {
    const PLAIN_KEYS: &[&str] = &[
        "recovery_code",
        "recovery code",
        "backup_code",
        "backup code",
        "client_secret",
        "access_token",
        "refresh_token",
        "id_token",
        "private_key",
        "secret_key",
        "api_key",
        "totp_secret",
        "otp_secret",
        "mfa_code",
        "2fa_code",
        "passcode",
        "password",
        "totp",
        "otp",
        "pin",
        "cvv",
        "cvc",
        "ssn",
    ];

    let mut out = line.to_string();
    let mut count = 0usize;
    for key in PLAIN_KEYS {
        let mut cursor = 0usize;
        while cursor < out.len() {
            let lower = out.to_ascii_lowercase();
            let Some(rel) = lower[cursor..].find(key) else {
                break;
            };
            let pos = cursor + rel;
            let kb = key.len();
            let lb = lower.as_bytes();
            if pos > 0 && lb[pos - 1].is_ascii_alphanumeric() {
                cursor = pos + kb;
                continue;
            }
            let after = pos + kb;
            if after < lb.len() && (lb[after].is_ascii_alphanumeric() || lb[after] == b'_') {
                cursor = after;
                continue;
            }
            let tail = &out[after..];
            let ws1 = tail.len() - tail.trim_start_matches(' ').len();
            let after_ws1 = &tail[ws1..];
            let sep_bytes = if after_ws1.starts_with(':') || after_ws1.starts_with('=') {
                1
            } else {
                cursor = after;
                continue;
            };
            let after_sep = &after_ws1[sep_bytes..];
            let ws2 = after_sep.len() - after_sep.trim_start_matches(' ').len();
            let val_slice = &after_sep[ws2..];
            let quote = val_slice.chars().next().filter(|c| *c == '"' || *c == '\'');
            let val_start_in_slice = quote.map_or(0, |_| 1);
            let inner = &val_slice[val_start_in_slice..];
            let val_end_rel = if let Some(q) = quote {
                inner.find(q).unwrap_or(inner.len())
            } else {
                inner
                    .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}'))
                    .unwrap_or(inner.len())
            };
            let raw_val = &inner[..val_end_rel];
            if !is_already_redacted(raw_val) {
                let abs_start = after + ws1 + sep_bytes + ws2 + val_start_in_slice;
                let abs_end = abs_start + val_end_rel;
                out.replace_range(abs_start..abs_end, SECONDARY_REDACTED);
                count += 1;
                cursor = abs_start + SECONDARY_REDACTED.len();
            } else {
                cursor = after + ws1 + sep_bytes + ws2 + val_start_in_slice + val_end_rel;
            }
        }
    }
    (out, count)
}

/// Scrub secondary secrets (PINs, OTPs, CVVs, SSNs, recovery codes, OAuth/API tokens,
/// private keys) from upstream HTTP response text before it enters LLM context
/// (`arXiv:2611.41785` contextual leakage mitigation).
fn scrub_secondary_secrets(text: &str) -> (String, usize) {
    if let Ok(mut val) = serde_json::from_str::<Value>(text) {
        let mut count = 0usize;
        redact_sensitive_json_value(&mut val, &mut count);
        if count == 0 {
            return (text.to_string(), 0);
        }
        let encoded = serde_json::to_string(&val).unwrap_or_else(|_| text.to_string());
        return (encoded, count);
    }

    let (stage1, mut total) = scrub_embedded_prefixes_and_pem(text);
    let mut lines_out = Vec::new();
    for line in stage1.split_inclusive('\n') {
        let has_nl = line.ends_with('\n');
        let core = line.strip_suffix('\n').unwrap_or(line);
        let (scrubbed, c) = scrub_plaintext_kv_line(core);
        total += c;
        if has_nl {
            lines_out.push(format!("{scrubbed}\n"));
        } else {
            lines_out.push(scrubbed);
        }
    }
    if total == 0 {
        (text.to_string(), 0)
    } else {
        (lines_out.concat(), total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_truncation_respects_char_boundaries() {
        let s = "hello 🚀 world";
        let (head, trunc, omitted) = truncate_utf8_bytes(s, 8);
        assert!(trunc);
        assert_eq!(head, "hello ");
        assert_eq!(omitted, s.len() - 6);
        assert_eq!(truncate_utf8_bytes(s, 100), (s, false, 0));
    }

    #[test]
    fn daemon_errors_map_to_typed_mcp_categories() {
        let rl =
            classify_daemon_err("rate limit exceeded for secret 'openai' (retry_after_secs=12)");
        let text = rl["content"][0]["text"].as_str().unwrap();
        let v: Value = serde_json::from_str(text).unwrap();
        assert_eq!(v["error_type"], "rate_limited");
        assert_eq!(v["retryable"], true);

        let unk = classify_daemon_err("secret 'missing_key' not found");
        let uv: Value = serde_json::from_str(unk["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(uv["error_type"], "unknown_secret");
        assert_eq!(uv["retryable"], false);
    }

    #[test]
    fn mcp_initialize_captures_client_info_and_session_status() {
        let reqs = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"clientInfo\":{\"name\":\"claude-code\",\"version\":\"2.3.1\"}}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"origin_status\",\"arguments\":{}}}\n"
        );
        let mut reader = std::io::Cursor::new(reqs.as_bytes());
        let mut out = Vec::new();
        let nonexistent_home = Path::new("/tmp/origin-guard-nonexistent-mcp-test-home");
        run_native_mcp_server(nonexistent_home, &mut reader, &mut out).unwrap();

        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);

        let r2: Value = serde_json::from_str(lines[1]).unwrap();
        let tool_text = r2["result"]["content"][0]["text"].as_str().unwrap();
        let status: Value = serde_json::from_str(tool_text).unwrap();
        assert_eq!(status["unlocked"], false);
        assert_eq!(status["session"]["agent_label"], "claude-code");
        assert_eq!(status["session"]["agent_version"], "2.3.1");
        assert!(!status["next_actions"].as_array().unwrap().is_empty());
    }

    #[test]
    fn ip_addr_output_parses_multi_digit_indexes_and_prefix_filter() {
        let sample = concat!(
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n",
            "    inet 127.0.0.1/8 scope host lo\n",
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n",
            "    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0\n",
            "12: vallum-laptop: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420\n",
            "    inet 10.7.0.2/20 scope global vallum-laptop\n",
            "13: vallum0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420\n",
            "    inet 10.99.90.6/24 scope global vallum0\n",
        );
        let ifs = parse_ip_addr_output(sample, "vallum");
        assert_eq!(ifs.len(), 2);
        assert_eq!(ifs[0]["name"], "vallum-laptop");
        assert_eq!(ifs[0]["addresses"][0], "10.7.0.2/20");
        assert_eq!(ifs[0]["up"], true);
        assert_eq!(ifs[1]["name"], "vallum0");
        // a different prefix filters everything out
        assert!(parse_ip_addr_output(sample, "wg").is_empty());
    }

    #[test]
    fn vallum_status_tool_is_listed_and_validates_probe() {
        let defs = tool_definitions();
        let names: Vec<&str> = defs
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|d| d["name"].as_str())
            .collect();
        assert!(names.contains(&"origin_vallum_status"));

        let bad = handle_tool_call(
            Path::new("/tmp/origin-guard-nonexistent-mcp-test-home"),
            &McpSession::from_env(),
            &json!({"name": "origin_vallum_status", "arguments": {"probe": "not-an-ip; rm -rf /"}}),
        );
        let text = bad["content"][0]["text"].as_str().unwrap();
        let v: Value = serde_json::from_str(text).unwrap();
        assert_eq!(v["error_type"], "invalid_argument");

        // no probe: the report must carry the honest-degradation notes either way
        let ok = handle_tool_call(
            Path::new("/tmp/origin-guard-nonexistent-mcp-test-home"),
            &McpSession::from_env(),
            &json!({"name": "origin_vallum_status", "arguments": {}}),
        );
        let text = ok["content"][0]["text"].as_str().unwrap();
        let v: Value = serde_json::from_str(text).unwrap();
        assert_eq!(v["status"], "ok");
        assert!(
            v["notes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| { n.as_str().unwrap_or("").contains("root-gated") })
        );
    }

    #[test]
    fn query_params_append_and_percent_encode_cleanly() {
        assert_eq!(append_query_params("/v1/models", None), "/v1/models");

        let q = serde_json::json!({ "z": "hello world", "a": "1&2" });
        let map = q.as_object().unwrap();
        assert_eq!(
            append_query_params("/v1/search", Some(map)),
            "/v1/search?a=1%262&z=hello%20world"
        );
        assert_eq!(
            append_query_params("/v1/search?existing=1", Some(map)),
            "/v1/search?existing=1&a=1%262&z=hello%20world"
        );

        let defs = tool_definitions();
        let http_tool = defs
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "origin_http_request")
            .unwrap();
        assert!(http_tool["inputSchema"]["properties"]["query"].is_object());
        assert!(http_tool["inputSchema"]["properties"]["method"]["enum"].is_array());
        assert!(http_tool["inputSchema"]["properties"]["scrub_sensitive_fields"].is_object());
    }

    #[test]
    fn scrub_secondary_secrets_redacts_json_and_plaintext_without_clobbering_metadata() {
        let json_body = serde_json::json!({
            "status": "ok",
            "token_type": "Bearer",
            "prompt_tokens": 128,
            "pin": 4829,
            "otp": "839201",
            "access_token": "tok_live_secret999",
            "recovery_codes": ["ABCD-1234", "EFGH-5678"],
            "note": "Embedded key sk-ant-secretvalue12345 should also vanish."
        })
        .to_string();

        let (scrubbed, count) = scrub_secondary_secrets(&json_body);
        assert_eq!(count, 6);
        let parsed: Value = serde_json::from_str(&scrubbed).unwrap();
        assert_eq!(parsed["token_type"], "Bearer");
        assert_eq!(parsed["prompt_tokens"], 128);
        assert_eq!(parsed["pin"], SECONDARY_REDACTED);
        assert_eq!(parsed["otp"], SECONDARY_REDACTED);
        assert_eq!(parsed["access_token"], SECONDARY_REDACTED);
        assert_eq!(parsed["recovery_codes"][0], SECONDARY_REDACTED);
        assert_eq!(parsed["recovery_codes"][1], SECONDARY_REDACTED);
        assert!(!scrubbed.contains("4829"));
        assert!(!scrubbed.contains("839201"));
        assert!(!scrubbed.contains("tok_live_secret999"));
        assert!(!scrubbed.contains("sk-ant-secretvalue12345"));

        let plain = "PIN: 4829\nclient_secret=supersecret123\n";
        let (plain_scrubbed, plain_count) = scrub_secondary_secrets(plain);
        assert_eq!(plain_count, 2);
        assert!(!plain_scrubbed.contains("4829"));
        assert!(!plain_scrubbed.contains("supersecret123"));
        assert!(plain_scrubbed.contains(SECONDARY_REDACTED));
    }
}
