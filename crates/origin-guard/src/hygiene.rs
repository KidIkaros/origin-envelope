// SPDX-License-Identifier: Apache-2.0

//! Workspace credential-leak scanner for AI coding agents & MCP configurations.
//!
//! Never emits raw credential values; every finding reports only a safe prefix,
//! rule identifier, file/line, and actionable `origin guard` remediation.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::GuardError;

/// Risk tier for agent hygiene issues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HygieneSeverity {
    Critical,
    High,
    Medium,
}

impl std::fmt::Display for HygieneSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Critical => f.write_str("CRITICAL"),
            Self::High => f.write_str("HIGH"),
            Self::Medium => f.write_str("MEDIUM"),
        }
    }
}

/// One redacted credential-exposure or git-hygiene finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneFinding {
    pub severity: HygieneSeverity,
    pub rule_id: String,
    pub file: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub summary: String,
    pub remediation: String,
}

const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".venv", "dist", "build"];

const SECRET_PREFIX_RULES: &[(&str, &str, &str)] = &[
    ("ORIGIN-AG-001", "Anthropic API key", "sk-ant-"),
    ("ORIGIN-AG-002", "OpenAI API key", "sk-proj-"),
    ("ORIGIN-AG-003", "Stripe live secret key", "sk_live_"),
    ("ORIGIN-AG-004", "GitHub classic PAT", "ghp_"),
    ("ORIGIN-AG-005", "GitHub OAuth token", "gho_"),
    ("ORIGIN-AG-006", "GitHub fine-grained PAT", "github_pat_"),
    ("ORIGIN-AG-007", "Slack bot token", "xoxb-"),
    ("ORIGIN-AG-008", "Slack user token", "xoxp-"),
];

/// Scan `root` (or a single file) for exposed agent credentials and unsafe `.gitignore` gaps.
pub fn scan_workspace(root: &Path) -> Result<Vec<HygieneFinding>, GuardError> {
    let mut findings = Vec::new();
    let mut seen_agent_files = BTreeSet::new();

    if root.is_file() {
        let rel = root.file_name().map(PathBuf::from).unwrap_or_else(|| root.to_path_buf());
        scan_file(root, &rel, &mut findings);
        return Ok(findings);
    }
    if !root.is_dir() {
        return Ok(findings);
    }

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
        paths.sort();

        for path in paths {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // Never descend through symlinked directories: `path.is_dir()` follows links, so a
            // single `ln -s . loop` used to make this walk diverge forever (and each hung scan
            // permanently consumed one Shield worker slot). Symlinked *files* are still scanned.
            if let Ok(link_meta) = fs::symlink_metadata(&path) {
                if link_meta.file_type().is_symlink() {
                    if path.is_file() && is_agent_sensitive_file(&path, name) {
                        let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
                        scan_file(&path, &rel, &mut findings);
                    }
                    continue;
                }
            }
            if path.is_dir() {
                if !SKIP_DIRS.contains(&name) {
                    stack.push(path);
                }
                continue;
            }
            if is_agent_sensitive_file(&path, name) {
                let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
                scan_file(&path, &rel, &mut findings);
                if !is_test_or_fixture_path(&rel) {
                    seen_agent_files.insert((name.to_string(), rel));
                }
            }
        }
    }

    check_gitignore_coverage(root, &seen_agent_files, &mut findings);
    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
    Ok(findings)
}

fn is_agent_sensitive_file(path: &Path, file_name: &str) -> bool {
    if file_name == ".env" || file_name.starts_with(".env.") {
        return !file_name.ends_with(".example") && !file_name.ends_with(".sample");
    }
    if matches!(
        file_name,
        "settings.local.json" | ".mcp.json" | "mcp.json" | "claude_desktop_config.json"
    ) {
        return true;
    }
    let normalized = path.to_string_lossy();
    normalized.ends_with(".claude/settings.local.json") || normalized.ends_with(".cursor/mcp.json")
}

fn is_test_or_fixture_path(rel: &Path) -> bool {
    const TEST_DIR_NAMES: &[&str] = &[
        "tests",
        "test",
        "fixtures",
        "fixture",
        "examples",
        "example",
        "mocks",
        "__mocks__",
        "testdata",
        "spec",
        "specs",
    ];
    for comp in rel.components() {
        if let std::path::Component::Normal(seg) = comp {
            let s = seg.to_string_lossy().to_ascii_lowercase();
            if TEST_DIR_NAMES.contains(&s.as_str()) {
                return true;
            }
        }
    }
    if let Some(name) = rel.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower.contains(".test.")
            || lower.contains(".spec.")
            || lower.contains("_test.")
            || lower.starts_with("mock_")
        {
            return true;
        }
    }
    false
}

fn scan_file(path: &Path, rel: &Path, findings: &mut Vec<HygieneFinding>) {
    let Ok(bytes) = fs::read(path) else {
        return;
    };
    let text = String::from_utf8_lossy(&bytes);
    let is_dotenv = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == ".env" || n.starts_with(".env."));
    let in_test_tree = is_test_or_fixture_path(rel);
    let remediation = if is_dotenv {
        format!(
            "Import with `origin guard secret import {}` and remove plaintext from workspace",
            path.display()
        )
    } else {
        format!(
            "Rotate this credential, remove it from {}, store it via `origin guard secret set <NAME> --upstream <ORIGIN>`, and wrap your agent with `origin guard run`",
            path.display()
        )
    };

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if let Some((rule_id, desc, preview)) = detect_secret_in_line(line) {
            let (severity, suffix) = if is_obvious_placeholder(line) {
                (HygieneSeverity::Medium, " (likely placeholder)")
            } else if in_test_tree {
                (HygieneSeverity::Medium, " (test/fixture mock)")
            } else {
                (HygieneSeverity::Critical, "")
            };
            findings.push(HygieneFinding {
                severity,
                rule_id: rule_id.to_string(),
                file: path.to_path_buf(),
                line: Some(line_no),
                summary: format!("Plaintext {desc} ({preview}***) readable by local agents{suffix}"),
                remediation: remediation.clone(),
            });
        }
    }
}

fn is_obvious_placeholder(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "your_api_key",
        "your-api-key",
        "replace_me",
        "changeme",
        "placeholder",
        "example_key",
        "xxxxxxxx",
        "dummy_key",
        "dummy_token",
        "fake_key",
        "test_key",
        "sample_key",
        "not_a_real_key",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn detect_secret_in_line(line: &str) -> Option<(&'static str, &'static str, String)> {
    for &(rule_id, desc, prefix) in SECRET_PREFIX_RULES {
        if let Some(pos) = line.find(prefix) {
            let tail = &line[pos + prefix.len()..];
            let token_len = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .count();
            if token_len >= 8 {
                return Some((rule_id, desc, prefix.to_string()));
            }
        }
    }

    if let Some(pos) = line.find("AKIA") {
        let slice = &line[pos..];
        if slice.len() >= 20
            && slice[..20]
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return Some(("ORIGIN-AG-009", "AWS Access Key ID", "AKIA".into()));
        }
    }

    if let Some(pos) = line.find("AIza") {
        let tail = &line[pos + 4..];
        let token_len = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .count();
        if token_len >= 28 {
            return Some(("ORIGIN-AG-010", "Google / Gemini API key", "AIza".into()));
        }
    }

    if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
        return Some((
            "ORIGIN-AG-011",
            "PEM private key block",
            "-----BEGIN ".into(),
        ));
    }

    if let Some(hit) = detect_labeled_pin_otp_assignment(line) {
        return Some(hit);
    }

    None
}

fn detect_labeled_pin_otp_assignment(line: &str) -> Option<(&'static str, &'static str, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return None;
    }
    let sep_pos = trimmed.find('=').or_else(|| trimmed.find(':'))?;
    let raw_key = trimmed[..sep_pos].trim();
    let key = raw_key
        .strip_prefix("export ")
        .unwrap_or(raw_key)
        .trim()
        .trim_matches(['"', '\''])
        .to_ascii_uppercase();
    if key.is_empty() {
        return None;
    }

    let is_cvv = key == "CVV" || key == "CVC" || key.ends_with("_CVV") || key.ends_with("_CVC");
    let is_ssn = key == "SSN" || key.ends_with("_SSN");
    let is_pin_code = key == "PIN"
        || key.ends_with("_PIN")
        || key == "PASSCODE"
        || key.ends_with("_PASSCODE")
        || key == "PIN_CODE"
        || key.ends_with("_PIN_CODE")
        || key == "MFA_CODE"
        || key.ends_with("_MFA_CODE")
        || key == "2FA_CODE"
        || key.ends_with("_2FA_CODE");
    let is_otp_recovery = key == "OTP"
        || key.ends_with("_OTP")
        || key == "OTP_SECRET"
        || key.ends_with("_OTP_SECRET")
        || key == "TOTP"
        || key.ends_with("_TOTP")
        || key == "TOTP_SECRET"
        || key.ends_with("_TOTP_SECRET")
        || key == "RECOVERY_CODE"
        || key.ends_with("_RECOVERY_CODE")
        || key == "BACKUP_CODE"
        || key.ends_with("_BACKUP_CODE");

    if !is_cvv && !is_ssn && !is_pin_code && !is_otp_recovery {
        return None;
    }

    let mut raw_val = trimmed[sep_pos + 1..].trim();
    if let Some((before_comment, _)) = raw_val.split_once(" #") {
        raw_val = before_comment.trim();
    }
    let val = raw_val
        .trim_end_matches([',', ';'])
        .trim()
        .trim_matches(['"', '\'']);
    if val.is_empty()
        || val.starts_with('$')
        || (val.starts_with('%') && val.ends_with('%'))
        || val.eq_ignore_ascii_case("true")
        || val.eq_ignore_ascii_case("false")
        || val.contains('/')
    {
        return None;
    }

    let matches = if is_cvv {
        (3..=4).contains(&val.len()) && val.bytes().all(|b| b.is_ascii_digit())
    } else if is_ssn {
        let b = val.as_bytes();
        (b.len() == 9 && b.iter().all(|c| c.is_ascii_digit()))
            || (b.len() == 11
                && b[3] == b'-'
                && b[6] == b'-'
                && b.iter()
                    .enumerate()
                    .all(|(i, c)| i == 3 || i == 6 || c.is_ascii_digit()))
    } else {
        let is_digits = (4..=10).contains(&val.len()) && val.bytes().all(|b| b.is_ascii_digit());
        let is_segmented = is_segmented_code(val);
        let is_base32 = is_otp_recovery && is_base32_value(val);
        is_digits || is_segmented || is_base32
    };

    if matches {
        Some((
            "ORIGIN-AG-012",
            "Structured PIN / OTP / recovery code",
            format!("{key}="),
        ))
    } else {
        None
    }
}

fn is_segmented_code(s: &str) -> bool {
    if s.len() < 7 {
        return false;
    }
    let b = s.as_bytes();
    if b.len() == 10 && b[4] == b'-' && b[7] == b'-' {
        return false;
    }
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|p| (3..=6).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_alphanumeric()))
        && s.bytes().any(|c| c.is_ascii_digit())
}

fn is_base32_value(s: &str) -> bool {
    s.len() >= 12
        && s.bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'2'..=b'7'))
        && ((s.len() >= 16 && s.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7')))
            || s.bytes().any(|b| matches!(b, b'2'..=b'7')))
}

fn check_gitignore_coverage(
    root: &Path,
    seen_agent_files: &BTreeSet<(String, PathBuf)>,
    findings: &mut Vec<HygieneFinding>,
) {
    if seen_agent_files.is_empty() {
        return;
    }
    let gitignore_path = root.join(".gitignore");
    let gitignore = fs::read_to_string(&gitignore_path).unwrap_or_default();
    let rules: Vec<&str> = gitignore
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    for (name, rel) in seen_agent_files {
        let covered = if name == ".env" || name.starts_with(".env.") {
            rules.iter().any(|r| {
                *r == ".env"
                    || *r == ".env*"
                    || *r == ".env.*"
                    || *r == name
                    || r.trim_start_matches('/') == name
            })
        } else if rel.to_string_lossy().ends_with("settings.local.json") {
            rules.iter().any(|r| {
                r.contains("settings.local.json") || *r == ".claude" || *r == ".claude/"
            })
        } else if name == ".mcp.json" || name == "mcp.json" {
            rules.iter().any(|r| r.contains("mcp.json"))
        } else {
            true
        };

        if !covered {
            findings.push(HygieneFinding {
                severity: HygieneSeverity::High,
                rule_id: "ORIGIN-AG-020".into(),
                file: gitignore_path.clone(),
                line: None,
                summary: format!(
                    "Sensitive agent config '{}' exists without a matching .gitignore rule",
                    rel.display()
                ),
                remediation: format!(
                    "Add `{}` to {} and run `origin guard secret import`",
                    rel.display(),
                    gitignore_path.display()
                ),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_ag_012_detects_pin_and_totp_without_echoing_secret() {
        let dir = std::env::temp_dir().join(format!("origin-hygiene-ag012-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let env_path = dir.join(".env");
        fs::write(
            &env_path,
            "PORT=8080\nPIN=${VAULT_PIN}\nVAULT_PIN=4829\nTOTP_SECRET=JBSWY3DPEHPK3PXP\nBACKUP_CODE=ABCD-1234-EFGH\n",
        )
        .unwrap();
        fs::write(dir.join(".gitignore"), ".env\n").unwrap();

        let findings = scan_workspace(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
        let ag012: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "ORIGIN-AG-012")
            .collect();
        assert_eq!(ag012.len(), 3, "expected 3 ORIGIN-AG-012 findings: {ag012:?}");
        for f in &ag012 {
            assert_eq!(f.severity, HygieneSeverity::Critical);
            assert!(!f.summary.contains("4829"));
            assert!(!f.summary.contains("JBSWY3DPEHPK3PXP"));
            assert!(!f.summary.contains("ABCD-1234-EFGH"));
        }
    }
}
