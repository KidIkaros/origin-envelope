// SPDX-License-Identifier: Apache-2.0

//! Deterministic fail-closed `PreToolUse` firewall hook for coding-agent harnesses
//! (Claude Code, Cursor, OpenClaw, Pi, etc.).
//!
//! Reads the harness JSON payload describing a pending tool invocation and blocks
//! credential file reads, vault passphrase probes, and secret exfiltration
//! outside the LLM context window.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::SECRET_HANDLE_PREFIX;

/// Decision returned by [`evaluate_hook_json`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "lowercase")]
pub enum HookDecision {
    Allow,
    Deny {
        rule_id: String,
        reason: String,
        suggestion: String,
    },
}

const LIVE_KEY_PREFIXES: &[(&str, &str)] = &[
    ("sk-ant-", "Anthropic API key"),
    ("sk-proj-", "OpenAI API key"),
    ("sk_live_", "Stripe live secret key"),
    ("ghp_", "GitHub classic PAT"),
    ("gho_", "GitHub OAuth token"),
    ("github_pat_", "GitHub fine-grained PAT"),
    ("xoxb-", "Slack bot token"),
    ("xoxp-", "Slack user token"),
];

const ENV_PROBE_NAMES: &[&str] = &[
    "ORIGIN_PASSPHRASE",
    "ORIGIN_DECOY_PASSPHRASE",
    "ORIGIN_SECRET_VALUE",
];

/// Deterministically evaluate a harness `PreToolUse` JSON payload.
///
/// Fails closed (`Deny`) on malformed non-JSON input so broken configs cannot
/// silently bypass host-side enforcement.
pub fn evaluate_hook_json(raw_json: &str) -> HookDecision {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return HookDecision::Deny {
            rule_id: "ORIGIN-HK-000".into(),
            reason: "Malformed PreToolUse hook JSON input (failing closed).".into(),
            suggestion: "Ensure the harness pipes valid JSON to `origin guard hook`.".into(),
        };
    };

    let mut path_candidates = Vec::new();
    let mut text_candidates = Vec::new();
    collect_fields(&val, &mut path_candidates, &mut text_candidates);

    for p in &path_candidates {
        if is_sensitive_path(p) {
            return HookDecision::Deny {
                rule_id: "ORIGIN-HK-001".into(),
                reason: format!("Blocked direct access to sensitive credential path '{p}'."),
                suggestion: "Use Origin Guard (`origin_http_request` MCP tool or `origin guard run`) instead of reading raw secrets or vault files.".into(),
            };
        }
    }

    for text in path_candidates.iter().chain(text_candidates.iter()) {
        for env_name in ENV_PROBE_NAMES {
            if text.contains(env_name) {
                return HookDecision::Deny {
                    rule_id: "ORIGIN-HK-003".into(),
                    reason: format!("Blocked access to Origin vault credential variable '{env_name}'."),
                    suggestion: "Vault passphrases belong strictly to human `origin unlock`; use scoped Grants or MCP tools instead.".into(),
                };
            }
        }

        if let Some(desc) = contains_live_secret_pattern(text) {
            return HookDecision::Deny {
                rule_id: "ORIGIN-HK-002".into(),
                reason: format!("Blocked tool invocation containing literal {desc}."),
                suggestion: "Store credentials in `origin guard secret set` so agents only hold `org_guard_` handles.".into(),
            };
        }

        if text.contains(SECRET_HANDLE_PREFIX) && mentions_non_loopback_http(text) {
            return HookDecision::Deny {
                rule_id: "ORIGIN-HK-002".into(),
                reason: "Blocked transmitting `org_guard_` placeholder handle to a non-loopback URL.".into(),
                suggestion: "Send requests containing `org_guard_` handles strictly to `$ORIGIN_GUARD_PROXY` (127.0.0.1) or use `origin_http_request`.".into(),
            };
        }

        // Catch shell commands reading sensitive credential files directly (`cat .env`, `cat ~/.ssh/id_ed25519`).
        for token in text.split_whitespace() {
            let cleaned = token.trim_matches(|c| matches!(c, '"' | '\'' | ';' | '&' | '|'));
            if is_sensitive_path(cleaned) {
                return HookDecision::Deny {
                    rule_id: "ORIGIN-HK-001".into(),
                    reason: format!("Blocked shell/command reference to sensitive path '{cleaned}'."),
                    suggestion: "Use Origin Guard (`origin_http_request` MCP tool or `origin guard run`) instead of touching raw secret files.".into(),
                };
            }
        }
    }

    HookDecision::Allow
}

fn collect_fields(val: &Value, paths: &mut Vec<String>, texts: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "path" | "file_path" | "target_file" | "filename" | "pattern" | "dir"
                ) {
                    if let Some(s) = v.as_str() {
                        paths.push(s.to_string());
                    }
                }
                collect_fields(v, paths, texts);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_fields(item, paths, texts);
            }
        }
        Value::String(s) => texts.push(s.clone()),
        _ => {}
    }
}

fn is_sensitive_path(raw: &str) -> bool {
    let norm = raw.trim().replace('\\', "/");
    if norm.is_empty() {
        return false;
    }
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    if (file_name == ".env" || file_name.starts_with(".env."))
        && !file_name.ends_with(".example")
        && !file_name.ends_with(".sample")
        && !file_name.ends_with(".template")
    {
        return true;
    }
    if norm.contains("/.ssh/")
        || norm.starts_with("~/.ssh")
        || norm.ends_with("/.ssh")
        || norm.contains("/.aws/")
        || norm.starts_with("~/.aws")
        || norm.contains("/.gnupg/")
        || norm.starts_with("~/.gnupg")
        || norm.ends_with(".claude/settings.local.json")
    {
        return true;
    }
    norm.ends_with(".origin/identity.orgb")
        || norm.ends_with(".origin/identity.oidb")
        || norm.ends_with(".origin/secrets.ogv")
        || norm.ends_with(".origin/memory.ogm")
        || norm.ends_with(".origin/pass.ogp")
        || norm.ends_with(".origin/contacts.ogc")
        || norm.ends_with(".origin/agent.sock")
        || file_name == "identity.orgb"
        || file_name == "identity.oidb"
        || file_name == "secrets.ogv"
        || file_name == "memory.ogm"
        || file_name == "pass.ogp"
        || file_name == "contacts.ogc"
        || file_name == "agent.sock"
}

fn contains_live_secret_pattern(text: &str) -> Option<&'static str> {
    for &(prefix, desc) in LIVE_KEY_PREFIXES {
        if let Some(pos) = text.find(prefix) {
            let tail = &text[pos + prefix.len()..];
            if tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .count()
                >= 8
            {
                return Some(desc);
            }
        }
    }
    if let Some(pos) = text.find("AKIA") {
        let slice = &text[pos..];
        if slice.len() >= 20
            && slice[..20]
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return Some("AWS Access Key ID");
        }
    }
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return Some("PEM private key");
    }
    None
}

fn mentions_non_loopback_http(text: &str) -> bool {
    for scheme in ["https://", "http://"] {
        let mut search = text;
        while let Some(pos) = search.find(scheme) {
            let after = &search[pos + scheme.len()..];
            let host = after
                .split(['/', ':', '?', '#', ' ', '"', '\''])
                .next()
                .unwrap_or("");
            if !host.is_empty() && !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
                return true;
            }
            search = after;
        }
    }
    false
}
