// SPDX-License-Identifier: Apache-2.0

//! `origin-memory` — Encrypted, provenance-tagged, anti-poisoning memory graph.
//!
//! Defends against persistent LLM memory poisoning across sessions:
//! 1. **Human vs. Agent Trust Split:** Agent proposals enter strictly in
//!    `AgentQuarantined` state and remain invisible to default queries until
//!    a human promotes them (`approve`), or can be wiped en-masse (`rollback_agent`).
//! 2. **Secret-Smuggling Refusal:** Rejects API keys, private keys, and
//!    `org_guard_` placeholder handles from ever entering long-term memory.
//! 3. **Dual-Hash Integrity & Archival Provenance:** Every node and journal
//!    entry is `BLAKE3` hash-chained, with canonical graph digests sealed by
//!    3-family `OENV` proofs (`Ed25519 + Falcon-1024 + SLH-DSA`).
//! 4. **Multi-Slot AEAD Encryption (`OGMV` v1):** Keyed by `SubkeyDomain::Memory`,
//!    allowing primary and P2 decoy vaults to share one encrypted container
//!    with complete cryptographic isolation.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Cursor;

use origin_crypto_sdk::chacha20_blake3::ChaCha20Blake3;
use origin_envelope::{
    sign_detached_archival, verify_detached_with_archival, ArchivalSignerKey, SealedSenderKeys,
    SigningIdentity, TrustPolicy,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest as _, Sha3_256};
use zeroize::Zeroizing;

pub const GRAPH_VERSION: u8 = 1;
pub const MEMORY_SIGN_CONTEXT: &[u8] = b"origin-memory-graph-v1";
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const OGMV_MAGIC: &[u8; 4] = b"OGMV";
const OGMV_VERSION_V1: u8 = 0x01;
const OGMV_VERSION_V2: u8 = 0x02;
const OGMV_AAD_V1: &[u8] = b"origin-memory-vault-v1";
const NONCE_LEN: usize = 24;
const MAX_SLOTS: usize = 8;

/// Errors raised by `origin-memory`.
#[derive(Debug)]
pub enum MemoryError {
    InvalidInput(String),
    SecretRejected(String),
    NotFound(String),
    Crypto(String),
    Signature(String),
    Corrupt(String),
    Vault(String),
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid memory input: {m}"),
            Self::SecretRejected(m) => write!(f, "secret smuggling refused: {m}"),
            Self::NotFound(m) => write!(f, "memory node not found: {m}"),
            Self::Crypto(m) => write!(f, "cryptographic error: {m}"),
            Self::Signature(m) => write!(f, "memory proof verification failed: {m}"),
            Self::Corrupt(m) => write!(f, "memory integrity error: {m}"),
            Self::Vault(m) => write!(f, "memory vault error: {m}"),
        }
    }
}

impl std::error::Error for MemoryError {}

/// Monotonically ordered provenance trust tiers preventing untrusted agent
/// writes from silently escalating into trusted truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    #[serde(alias = "quarantined")]
    AgentQuarantined = 0,
    #[serde(alias = "approved")]
    AgentApproved = 1,
    #[serde(alias = "trusted")]
    HumanTrusted = 2,
}

impl fmt::Display for TrustLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AgentQuarantined => f.write_str("agent_quarantined"),
            Self::AgentApproved => f.write_str("agent_approved"),
            Self::HumanTrusted => f.write_str("human_trusted"),
        }
    }
}

/// Epistemic category attached to a memory node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Documented,
    Assertion,
    Summary,
    Observation,
}

impl fmt::Display for EvidenceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Documented => f.write_str("documented"),
            Self::Assertion => f.write_str("assertion"),
            Self::Summary => f.write_str("summary"),
            Self::Observation => f.write_str("observation"),
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Immutable hash-chained memory node (`author = "human"` or `"agent:<label>"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryNode {
    pub id: String,
    pub seq: u64,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default)]
    pub links: Vec<String>,
    pub evidence: EvidenceKind,
    pub trust: TrustLevel,
    pub author: String,
    pub issuer_fingerprint: String,
    pub created_at: u64,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
    /// When `true`, this node is strictly isolated to human UI/CLI views and
    /// MUST NEVER be returned to any AI agent / MCP / `agent.sock` query.
    #[serde(default, skip_serializing_if = "is_false")]
    pub human_only: bool,
}

/// Human-initiated trust promotion, retraction, or agent-wide quarantine wipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum JournalAction {
    Approve { node_id: String },
    Revoke { node_id: String, reason: String },
    RollbackAgent { agent_label: String, reason: String },
}

/// Append-only hash-chained trust & revocation journal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub seq: u64,
    pub timestamp: u64,
    pub action: JournalAction,
    pub actor: String,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
}

/// Query filter for orthogonal topic/time/trust retrieval.
#[derive(Debug, Clone)]
pub struct MemoryQuery {
    pub text: Option<String>,
    pub topic: Option<String>,
    pub since: Option<u64>,
    pub until: Option<u64>,
    pub min_trust: TrustLevel,
    pub include_revoked: bool,
    /// Fail-closed default (`false`) hides `human_only` nodes from agents.
    pub include_human_only: bool,
    pub limit: usize,
}

impl Default for MemoryQuery {
    fn default() -> Self {
        Self {
            text: None,
            topic: None,
            since: None,
            until: None,
            min_trust: TrustLevel::AgentApproved,
            include_revoked: false,
            include_human_only: false,
            limit: 20,
        }
    }
}

/// Scored query match carrying computed effective trust status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryHit {
    pub node: MemoryNode,
    pub effective_trust: TrustLevel,
    pub revoked: bool,
    pub score: u32,
}

/// Full integrity verification report produced by [`MemoryGraph::verify_integrity`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryVerifyReport {
    pub node_count: usize,
    pub journal_count: usize,
    pub trusted_count: usize,
    pub approved_count: usize,
    pub quarantined_count: usize,
    pub revoked_count: usize,
    #[serde(default)]
    pub human_only_count: usize,
    pub signature_verified: bool,
    pub chain_head_blake3_hex: String,
    pub chain_head_sha3_hex: String,
}

/// Provenance-tagged, anti-poisoning encrypted memory graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryGraph {
    pub version: u8,
    #[serde(default)]
    pub revision: u64,
    pub nodes: Vec<MemoryNode>,
    pub journal: Vec<JournalEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_armored: Option<String>,
}

impl Default for MemoryGraph {
    fn default() -> Self {
        Self {
            version: GRAPH_VERSION,
            revision: 0,
            nodes: Vec::new(),
            journal: Vec::new(),
            proof_armored: None,
        }
    }
}

#[derive(Serialize)]
struct NodeBodyRef<'a> {
    id: &'a str,
    seq: u64,
    title: &'a str,
    body: &'a str,
    topics: &'a [String],
    links: &'a [String],
    evidence: EvidenceKind,
    trust: TrustLevel,
    author: &'a str,
    issuer_fingerprint: &'a str,
    created_at: u64,
    prev_hash_hex: &'a str,
    #[serde(skip_serializing_if = "is_false")]
    human_only: bool,
}

#[derive(Serialize)]
struct JournalBodyRef<'a> {
    seq: u64,
    timestamp: u64,
    action: &'a JournalAction,
    actor: &'a str,
    prev_hash_hex: &'a str,
}

#[derive(Serialize)]
struct CanonicalGraphLedger<'a> {
    version: u8,
    nodes: &'a [MemoryNode],
    journal: &'a [JournalEntry],
}

const BLOCKED_SECRET_PREFIXES: &[&str] = &[
    "sk-ant-",
    "sk-proj-",
    "sk_live_",
    "ghp_",
    "gho_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "org_guard_",
];

/// Refuse any credential patterns so prompt injections cannot smuggle secrets into memory.
pub fn reject_embedded_secrets(title: &str, body: &str) -> Result<(), MemoryError> {
    for field in [title, body] {
        for prefix in BLOCKED_SECRET_PREFIXES {
            if let Some(pos) = field.find(prefix) {
                let tail = &field[pos + prefix.len()..];
                if tail
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                    .count()
                    >= 8
                {
                    return Err(MemoryError::SecretRejected(format!(
                        "refused credential token prefixed '{prefix}***'"
                    )));
                }
            }
        }
        if let Some(pos) = field.find("AKIA") {
            let slice = &field[pos..];
            if slice.len() >= 20
                && slice[..20]
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            {
                return Err(MemoryError::SecretRejected(
                    "refused AWS Access Key ID ('AKIA***')".into(),
                ));
            }
        }
        if let Some(pos) = field.find("AIza") {
            let tail = &field[pos + 4..];
            if tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .count()
                >= 28
            {
                return Err(MemoryError::SecretRejected(
                    "refused Google/Gemini API key ('AIza***')".into(),
                ));
            }
        }
        if field.contains("-----BEGIN ") && field.contains("PRIVATE KEY-----") {
            return Err(MemoryError::SecretRejected(
                "refused PEM private key material".into(),
            ));
        }
        if let Some(label) = detect_labeled_short_secret(field) {
            return Err(MemoryError::SecretRejected(format!(
                "refused labeled {label} credential material (store credentials in Origin Pass / Guard Vault instead)"
            )));
        }
    }
    Ok(())
}

/// Pure-Rust, WASM-safe detector for labeled PINs, OTPs, passcodes, CVVs,
/// SSNs, and recovery/TOTP secrets that classical prefix scanners miss
/// (`arXiv:2611.41785` contextual secret-leakage mitigation).
fn detect_labeled_short_secret(field: &str) -> Option<&'static str> {
    #[derive(Clone, Copy)]
    enum Kind {
        ShortDigits(&'static str),
        Ssn,
        CodeOrDigits(&'static str),
        OtpOrRecovery(&'static str),
    }

    const LABELS: &[(&str, Kind)] = &[
        ("recovery code", Kind::OtpOrRecovery("recovery code")),
        ("recovery_code", Kind::OtpOrRecovery("recovery_code")),
        ("backup code", Kind::OtpOrRecovery("backup code")),
        ("backup_code", Kind::OtpOrRecovery("backup_code")),
        ("secret code", Kind::OtpOrRecovery("secret code")),
        ("secret_code", Kind::OtpOrRecovery("secret_code")),
        ("totp secret", Kind::OtpOrRecovery("totp secret")),
        ("totp_secret", Kind::OtpOrRecovery("totp_secret")),
        ("otp secret", Kind::OtpOrRecovery("otp secret")),
        ("otp_secret", Kind::OtpOrRecovery("otp_secret")),
        ("mfa code", Kind::CodeOrDigits("mfa code")),
        ("mfa_code", Kind::CodeOrDigits("mfa_code")),
        ("2fa code", Kind::CodeOrDigits("2fa code")),
        ("2fa_code", Kind::CodeOrDigits("2fa_code")),
        ("pin code", Kind::CodeOrDigits("pin code")),
        ("pin_code", Kind::CodeOrDigits("pin_code")),
        ("otp code", Kind::CodeOrDigits("otp code")),
        ("otp_code", Kind::CodeOrDigits("otp_code")),
        ("passcode", Kind::CodeOrDigits("passcode")),
        ("totp", Kind::OtpOrRecovery("TOTP")),
        ("otp", Kind::OtpOrRecovery("OTP")),
        ("pin", Kind::CodeOrDigits("PIN")),
        ("cvv", Kind::ShortDigits("CVV")),
        ("cvc", Kind::ShortDigits("CVC")),
        ("ssn", Kind::Ssn),
    ];

    let lower = field.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    if bytes.len() != field.len() {
        // Fallback byte scanning on original ASCII prefixes if Unicode case-folding changed byte length.
        return None;
    }

    for &(pat, kind) in LABELS {
        let pb = pat.as_bytes();
        let mut start = 0usize;
        while let Some(rel) = lower[start..].find(pat) {
            let pos = start + rel;
            start = pos + pb.len();

            // Left boundary: allow underscore prefixes like `vault_pin`.
            if pos > 0 && bytes[pos - 1].is_ascii_alphanumeric() {
                continue;
            }
            // Right boundary: prevent matching inside `pinning`, `pin_required`, `opinion`.
            let after = pos + pb.len();
            if after < bytes.len() && (bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_')
            {
                continue;
            }

            let mut rest = field[after..].trim_start_matches(['"', '\'', ' ']);
            let mut explicit_sep = false;
            if let Some(after_sep) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('=')).or_else(|| rest.strip_prefix('#')) {
                rest = after_sep;
                explicit_sep = true;
            } else if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case("is ") {
                rest = &rest[3..];
                explicit_sep = true;
            } else if let Some(after_dash) = rest.strip_prefix("- ") {
                rest = after_dash;
                explicit_sep = true;
            } else if after < field.len()
                && !matches!(field.as_bytes()[after], b' ' | b'\t' | b'\r' | b'\n' | b':' | b'=')
            {
                continue;
            }

            let rest_trimmed = rest.trim_start_matches([' ', '\t', '"', '\'', '(']);
            let token_end = rest_trimmed
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')' | '}' | ']')
                })
                .unwrap_or(rest_trimmed.len());
            let token = rest_trimmed[..token_end].trim_end_matches('.');
            if token.is_empty() {
                continue;
            }
            // Ignore placeholders, URLs, ISO dates (`2026-12-01`), and semver (`1.2.3`).
            let tok_lower = token.to_ascii_lowercase();
            if tok_lower.starts_with("http://")
                || tok_lower.starts_with("https://")
                || tok_lower.starts_with('$')
                || is_iso_date(token)
                || is_semver(token)
            {
                continue;
            }
            if !explicit_sep && matches!(tok_lower.as_str(), "the" | "to" | "on" | "at" | "policy" | "port") {
                continue;
            }

            let matched = match kind {
                Kind::ShortDigits(lbl) => {
                    ((3..=4).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_digit()))
                        .then_some(lbl)
                }
                Kind::Ssn => {
                    let is_9 = token.len() == 9 && token.bytes().all(|b| b.is_ascii_digit());
                    let is_dashed = token.len() == 11
                        && token.as_bytes()[3] == b'-'
                        && token.as_bytes()[6] == b'-'
                        && token
                            .bytes()
                            .enumerate()
                            .all(|(i, b)| i == 3 || i == 6 || b.is_ascii_digit());
                    (is_9 || is_dashed).then_some("SSN")
                }
                Kind::CodeOrDigits(lbl) => {
                    let is_digits = (4..=10).contains(&token.len())
                        && token.bytes().all(|b| b.is_ascii_digit());
                    (is_digits || is_segmented_recovery_code(token)).then_some(lbl)
                }
                Kind::OtpOrRecovery(lbl) => {
                    let is_digits = (4..=10).contains(&token.len())
                        && token.bytes().all(|b| b.is_ascii_digit());
                    (is_digits
                        || is_segmented_recovery_code(token)
                        || is_base32_secret(token))
                    .then_some(lbl)
                }
            };
            if let Some(lbl) = matched {
                return Some(lbl);
            }
        }
    }
    None
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

fn is_semver(s: &str) -> bool {
    let mut parts = s.split('.');
    let Some(a) = parts.next() else { return false };
    let Some(b) = parts.next() else { return false };
    let Some(c) = parts.next() else { return false };
    parts.next().is_none()
        && !a.is_empty()
        && !b.is_empty()
        && !c.is_empty()
        && a.bytes().all(|x| x.is_ascii_digit())
        && b.bytes().all(|x| x.is_ascii_digit())
        && c.bytes().all(|x| x.is_ascii_digit())
}

fn is_segmented_recovery_code(s: &str) -> bool {
    if s.len() < 7 || is_iso_date(s) {
        return false;
    }
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() < 2 {
        return false;
    }
    let all_segments_ok = parts.iter().all(|p| {
        (3..=6).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric())
    });
    let has_digit = s.bytes().any(|b| b.is_ascii_digit());
    all_segments_ok && has_digit
}

fn is_base32_secret(s: &str) -> bool {
    if s.len() < 12 {
        return false;
    }
    let valid_alphabet = s
        .bytes()
        .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'2'..=b'7'));
    if !valid_alphabet {
        return false;
    }
    let all_upper = s.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'));
    let has_b32_digit = s.bytes().any(|b| matches!(b, b'2'..=b'7'));
    (all_upper && s.len() >= 16) || has_b32_digit
}

fn node_entry_hash(body: &NodeBodyRef<'_>) -> Result<String, MemoryError> {
    let encoded = serde_json::to_vec(body)
        .map_err(|e| MemoryError::InvalidInput(format!("serializing memory node: {e}")))?;
    Ok(hex::encode(blake3::hash(&encoded).as_bytes()))
}

fn journal_entry_hash(body: &JournalBodyRef<'_>) -> Result<String, MemoryError> {
    let encoded = serde_json::to_vec(body)
        .map_err(|e| MemoryError::InvalidInput(format!("serializing journal entry: {e}")))?;
    Ok(hex::encode(blake3::hash(&encoded).as_bytes()))
}

impl MemoryGraph {
    /// Add a directly verified human memory (`TrustLevel::HumanTrusted`, agent-queryable).
    #[allow(clippy::too_many_arguments)]
    pub fn add_human(
        &mut self,
        title: impl Into<String>,
        body: impl Into<String>,
        topics: Vec<String>,
        links: Vec<String>,
        evidence: EvidenceKind,
        issuer_fingerprint: impl Into<String>,
        now: u64,
    ) -> Result<&MemoryNode, MemoryError> {
        self.add_human_with_scope(
            title,
            body,
            topics,
            links,
            evidence,
            issuer_fingerprint,
            now,
            false,
        )
    }

    /// Add a directly verified human memory (`TrustLevel::HumanTrusted`) with an
    /// explicit `human_only` confidentiality boundary (`arXiv:2611.41785` privilege separation).
    #[allow(clippy::too_many_arguments)]
    pub fn add_human_with_scope(
        &mut self,
        title: impl Into<String>,
        body: impl Into<String>,
        topics: Vec<String>,
        links: Vec<String>,
        evidence: EvidenceKind,
        issuer_fingerprint: impl Into<String>,
        now: u64,
        human_only: bool,
    ) -> Result<&MemoryNode, MemoryError> {
        self.append_node(
            title.into(),
            body.into(),
            topics,
            links,
            evidence,
            TrustLevel::HumanTrusted,
            "human".to_string(),
            issuer_fingerprint.into(),
            now,
            human_only,
        )
    }

    /// Record an untrusted AI agent proposal strictly inside quarantine (`AgentQuarantined`).
    #[allow(clippy::too_many_arguments)]
    pub fn propose_agent(
        &mut self,
        agent_label: impl AsRef<str>,
        title: impl Into<String>,
        body: impl Into<String>,
        topics: Vec<String>,
        links: Vec<String>,
        evidence: EvidenceKind,
        issuer_fingerprint: impl Into<String>,
        now: u64,
    ) -> Result<&MemoryNode, MemoryError> {
        let label = agent_label.as_ref().trim();
        if label.is_empty() {
            return Err(MemoryError::InvalidInput("agent_label cannot be empty".into()));
        }
        self.append_node(
            title.into(),
            body.into(),
            topics,
            links,
            evidence,
            TrustLevel::AgentQuarantined,
            format!("agent:{label}"),
            issuer_fingerprint.into(),
            now,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_node(
        &mut self,
        title: String,
        body: String,
        topics: Vec<String>,
        links: Vec<String>,
        evidence: EvidenceKind,
        trust: TrustLevel,
        author: String,
        issuer_fingerprint: String,
        now: u64,
        human_only: bool,
    ) -> Result<&MemoryNode, MemoryError> {
        let title_trimmed = title.trim().to_string();
        if title_trimmed.is_empty() || body.trim().is_empty() {
            return Err(MemoryError::InvalidInput(
                "memory title and body must not be empty".into(),
            ));
        }
        reject_embedded_secrets(&title_trimmed, &body)?;

        let seq = self.nodes.len() as u64;
        let prev_hash_hex = self
            .nodes
            .last()
            .map_or_else(|| GENESIS_HASH.to_string(), |n| n.entry_hash_hex.clone());
        let id = format!(
            "mem-{seq:04}-{}",
            &prev_hash_hex[..8.min(prev_hash_hex.len())]
        );
        let clean_topics: Vec<String> = topics
            .into_iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();

        let body_ref = NodeBodyRef {
            id: &id,
            seq,
            title: &title_trimmed,
            body: &body,
            topics: &clean_topics,
            links: &links,
            evidence,
            trust,
            author: &author,
            issuer_fingerprint: &issuer_fingerprint,
            created_at: now,
            prev_hash_hex: &prev_hash_hex,
            human_only,
        };
        let entry_hash_hex = node_entry_hash(&body_ref)?;

        self.nodes.push(MemoryNode {
            id,
            seq,
            title: title_trimmed,
            body,
            topics: clean_topics,
            links,
            evidence,
            trust,
            author,
            issuer_fingerprint,
            created_at: now,
            prev_hash_hex,
            entry_hash_hex,
            human_only,
        });
        self.proof_armored = None;
        Ok(self.nodes.last().expect("just pushed"))
    }

    fn node_exists(&self, node_id: &str) -> Result<(), MemoryError> {
        if self.nodes.iter().any(|n| n.id == node_id) {
            Ok(())
        } else {
            Err(MemoryError::NotFound(node_id.to_string()))
        }
    }

    /// Promote a quarantined agent proposal to `TrustLevel::AgentApproved`.
    pub fn approve(&mut self, node_id: &str, now: u64) -> Result<&JournalEntry, MemoryError> {
        self.node_exists(node_id)?;
        self.append_journal(
            JournalAction::Approve {
                node_id: node_id.to_string(),
            },
            "human",
            now,
        )
    }

    /// Retract a node without deleting provenance.
    pub fn revoke(
        &mut self,
        node_id: &str,
        reason: impl Into<String>,
        now: u64,
    ) -> Result<&JournalEntry, MemoryError> {
        self.node_exists(node_id)?;
        self.append_journal(
            JournalAction::Revoke {
                node_id: node_id.to_string(),
                reason: reason.into(),
            },
            "human",
            now,
        )
    }

    /// Revoke every memory proposed by `agent_label` in one atomic journal action.
    pub fn rollback_agent(
        &mut self,
        agent_label: &str,
        reason: impl Into<String>,
        now: u64,
    ) -> Result<usize, MemoryError> {
        let target_author = format!("agent:{}", agent_label.trim());
        let affected = self
            .nodes
            .iter()
            .filter(|n| n.author == target_author && !self.effective_status(n).1)
            .count();
        self.append_journal(
            JournalAction::RollbackAgent {
                agent_label: agent_label.trim().to_string(),
                reason: reason.into(),
            },
            "human",
            now,
        )?;
        Ok(affected)
    }

    fn append_journal(
        &mut self,
        action: JournalAction,
        actor: &str,
        timestamp: u64,
    ) -> Result<&JournalEntry, MemoryError> {
        let seq = self.journal.len() as u64;
        let prev_hash_hex = self
            .journal
            .last()
            .map_or_else(|| GENESIS_HASH.to_string(), |j| j.entry_hash_hex.clone());
        let body_ref = JournalBodyRef {
            seq,
            timestamp,
            action: &action,
            actor,
            prev_hash_hex: &prev_hash_hex,
        };
        let entry_hash_hex = journal_entry_hash(&body_ref)?;
        self.journal.push(JournalEntry {
            seq,
            timestamp,
            action,
            actor: actor.to_string(),
            prev_hash_hex,
            entry_hash_hex,
        });
        self.proof_armored = None;
        Ok(self.journal.last().expect("just pushed"))
    }

    /// Replay journal entries to resolve `(effective_trust, revoked)` for all nodes.
    fn compute_effective_states(&self) -> HashMap<String, (TrustLevel, bool)> {
        let mut states: HashMap<String, (TrustLevel, bool)> = self
            .nodes
            .iter()
            .map(|n| (n.id.clone(), (n.trust, false)))
            .collect();

        for entry in &self.journal {
            match &entry.action {
                JournalAction::Approve { node_id } => {
                    if let Some((trust, revoked)) = states.get_mut(node_id) {
                        if !*revoked && *trust == TrustLevel::AgentQuarantined {
                            *trust = TrustLevel::AgentApproved;
                        }
                    }
                }
                JournalAction::Revoke { node_id, .. } => {
                    if let Some((_, revoked)) = states.get_mut(node_id) {
                        *revoked = true;
                    }
                }
                JournalAction::RollbackAgent { agent_label, .. } => {
                    let prefix = format!("agent:{agent_label}");
                    for node in &self.nodes {
                        if node.author == prefix {
                            if let Some((_, revoked)) = states.get_mut(&node.id) {
                                *revoked = true;
                            }
                        }
                    }
                }
            }
        }
        states
    }

    /// Resolve effective `(trust, revoked)` for one node.
    pub fn effective_status(&self, node: &MemoryNode) -> (TrustLevel, bool) {
        self.compute_effective_states()
            .get(&node.id)
            .copied()
            .unwrap_or((node.trust, false))
    }

    /// Return all unrevoked agent proposals still waiting in quarantine.
    pub fn quarantined_pending(&self) -> Vec<&MemoryNode> {
        let states = self.compute_effective_states();
        self.nodes
            .iter()
            .filter(|n| {
                matches!(
                    states.get(&n.id),
                    Some(&(TrustLevel::AgentQuarantined, false))
                )
            })
            .collect()
    }

    /// Query along topic, time window, substring, and minimum trust floor.
    pub fn query(&self, q: &MemoryQuery) -> Vec<MemoryHit> {
        let states = self.compute_effective_states();
        let needle_text = q.text.as_deref().map(str::to_ascii_lowercase);
        let needle_topic = q.topic.as_deref().map(str::to_ascii_lowercase);

        let mut hits = Vec::new();
        for node in &self.nodes {
            if node.human_only && !q.include_human_only {
                continue;
            }
            let (effective_trust, revoked) = states
                .get(&node.id)
                .copied()
                .unwrap_or((node.trust, false));

            if (!q.include_revoked && revoked) || effective_trust < q.min_trust {
                continue;
            }
            if let Some(since) = q.since {
                if node.created_at < since {
                    continue;
                }
            }
            if let Some(until) = q.until {
                if node.created_at > until {
                    continue;
                }
            }
            if let Some(t) = &needle_topic {
                if !node.topics.iter().any(|nt| nt == t) {
                    continue;
                }
            }

            let mut score = match effective_trust {
                TrustLevel::HumanTrusted => 30u32,
                TrustLevel::AgentApproved => 20u32,
                TrustLevel::AgentQuarantined => 5u32,
            };
            if let Some(txt) = &needle_text {
                let in_title = node.title.to_ascii_lowercase().contains(txt);
                let in_body = node.body.to_ascii_lowercase().contains(txt);
                let in_topic = node.topics.iter().any(|tp| tp.contains(txt));
                if !in_title && !in_body && !in_topic {
                    continue;
                }
                if in_title {
                    score += 20;
                }
                if in_topic {
                    score += 10;
                }
                if in_body {
                    score += 5;
                }
            }
            if node.evidence == EvidenceKind::Documented {
                score += 5;
            }

            hits.push(MemoryHit {
                node: node.clone(),
                effective_trust,
                revoked,
                score,
            });
        }

        hits.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.effective_trust.cmp(&a.effective_trust))
                .then_with(|| b.node.created_at.cmp(&a.node.created_at))
        });
        hits.truncate(q.limit);
        hits
    }

    fn canonical_ledger(&self) -> Result<Vec<u8>, MemoryError> {
        serde_json::to_vec(&CanonicalGraphLedger {
            version: self.version,
            nodes: &self.nodes,
            journal: &self.journal,
        })
        .map_err(|e| MemoryError::InvalidInput(format!("serializing memory ledger: {e}")))
    }

    /// Seal the full node + journal ledger with an archival 3-family `OENV` proof.
    pub fn seal_signature(
        &mut self,
        identity: &SigningIdentity,
        archival: ArchivalSignerKey<'_>,
    ) -> Result<(), MemoryError> {
        let ledger = self.canonical_ledger()?;
        let mut cursor = Cursor::new(&ledger);
        let proof = sign_detached_archival(&mut cursor, identity, Some(archival), MEMORY_SIGN_CONTEXT, true)
            .map_err(|e| MemoryError::Signature(e.to_string()))?;
        let armored = String::from_utf8(proof)
            .map_err(|e| MemoryError::Signature(format!("invalid proof UTF-8: {e}")))?;
        self.proof_armored = Some(armored);
        Ok(())
    }

    /// Replay node & journal hash chains from genesis and verify optional `OENV` proof.
    pub fn verify_integrity(
        &self,
        sender_keys: Option<&SealedSenderKeys>,
    ) -> Result<MemoryVerifyReport, MemoryError> {
        if self.version != GRAPH_VERSION {
            return Err(MemoryError::Corrupt(format!(
                "unsupported memory graph version {}",
                self.version
            )));
        }

        let mut seen_ids = HashSet::new();
        let mut prev_node_hash = GENESIS_HASH.to_string();
        for (idx, n) in self.nodes.iter().enumerate() {
            if n.seq != idx as u64 {
                return Err(MemoryError::Corrupt(format!(
                    "node sequence gap at index {idx}"
                )));
            }
            if !seen_ids.insert(n.id.clone()) {
                return Err(MemoryError::Corrupt(format!("duplicate node id '{}'", n.id)));
            }
            if n.prev_hash_hex != prev_node_hash {
                return Err(MemoryError::Corrupt(format!(
                    "broken node hash chain at seq {}",
                    n.seq
                )));
            }
            let computed = node_entry_hash(&NodeBodyRef {
                id: &n.id,
                seq: n.seq,
                title: &n.title,
                body: &n.body,
                topics: &n.topics,
                links: &n.links,
                evidence: n.evidence,
                trust: n.trust,
                author: &n.author,
                issuer_fingerprint: &n.issuer_fingerprint,
                created_at: n.created_at,
                prev_hash_hex: &n.prev_hash_hex,
                human_only: n.human_only,
            })?;
            if computed != n.entry_hash_hex {
                return Err(MemoryError::Corrupt(format!(
                    "tampered memory node '{}' at seq {}",
                    n.id, n.seq
                )));
            }
            prev_node_hash = computed;
        }

        let mut prev_j_hash = GENESIS_HASH.to_string();
        for (idx, j) in self.journal.iter().enumerate() {
            if j.seq != idx as u64 {
                return Err(MemoryError::Corrupt(format!(
                    "journal sequence gap at index {idx}"
                )));
            }
            if j.prev_hash_hex != prev_j_hash {
                return Err(MemoryError::Corrupt(format!(
                    "broken journal hash chain at seq {}",
                    j.seq
                )));
            }
            let computed = journal_entry_hash(&JournalBodyRef {
                seq: j.seq,
                timestamp: j.timestamp,
                action: &j.action,
                actor: &j.actor,
                prev_hash_hex: &j.prev_hash_hex,
            })?;
            if computed != j.entry_hash_hex {
                return Err(MemoryError::Corrupt(format!(
                    "tampered journal entry at seq {}",
                    j.seq
                )));
            }
            prev_j_hash = computed;
        }

        let ledger = self.canonical_ledger()?;
        let chain_head_blake3_hex = hex::encode(blake3::hash(&ledger).as_bytes());
        let mut sha3 = Sha3_256::new();
        sha3.update(&ledger);
        let chain_head_sha3_hex = hex::encode(sha3.finalize());

        let signature_verified = if let Some(keys) = sender_keys {
            let proof = self.proof_armored.as_deref().ok_or_else(|| {
                MemoryError::Signature("memory graph has no detached OENV proof".into())
            })?;
            let mut cursor = Cursor::new(&ledger);
            verify_detached_with_archival(
                &mut cursor,
                proof.as_bytes(),
                MEMORY_SIGN_CONTEXT,
                TrustPolicy::ArchivalRoot,
                keys,
            )
            .map_err(|e| MemoryError::Signature(e.to_string()))?;
            true
        } else {
            false
        };

        let states = self.compute_effective_states();
        let mut trusted_count = 0usize;
        let mut approved_count = 0usize;
        let mut quarantined_count = 0usize;
        let mut revoked_count = 0usize;
        let mut human_only_count = 0usize;

        for n in &self.nodes {
            match states.get(&n.id).copied() {
                Some((_, true)) => revoked_count += 1,
                Some((TrustLevel::HumanTrusted, false)) => {
                    trusted_count += 1;
                    if n.human_only {
                        human_only_count += 1;
                    }
                }
                Some((TrustLevel::AgentApproved, false)) => {
                    approved_count += 1;
                    if n.human_only {
                        human_only_count += 1;
                    }
                }
                Some((TrustLevel::AgentQuarantined, false)) | None => quarantined_count += 1,
            }
        }

        Ok(MemoryVerifyReport {
            node_count: self.nodes.len(),
            journal_count: self.journal.len(),
            trusted_count,
            approved_count,
            quarantined_count,
            revoked_count,
            human_only_count,
            signature_verified,
            chain_head_blake3_hex,
            chain_head_sha3_hex,
        })
    }

    /// Current monotonic payload revision number (`0` for unpersisted/legacy v1).
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Decrypt the slot matching `key` inside an `OGMV` container (sibling
    /// decoy/primary slots remain untouched and invisible).
    pub fn load_from_bytes(raw: &[u8], key: &[u8; 32]) -> Result<Self, MemoryError> {
        let (_, slots) = parse_slots(raw)?;
        for (idx, slot) in slots.iter().enumerate() {
            if let Some(pt) = decrypt_slot_bytes(slot, idx, key) {
                let graph: Self = serde_json::from_slice(&pt).map_err(|e| {
                    MemoryError::Vault(format!("corrupt memory slot JSON: {e}"))
                })?;
                return Ok(graph);
            }
        }
        Ok(Self::default())
    }

    /// Decrypt `raw` and enforce that its monotonic `revision` is at least `min_revision`.
    pub fn load_from_bytes_min_revision(
        raw: &[u8],
        key: &[u8; 32],
        min_revision: u64,
    ) -> Result<Self, MemoryError> {
        let graph = Self::load_from_bytes(raw, key)?;
        if graph.revision < min_revision {
            return Err(MemoryError::Vault(format!(
                "rollback detected in memory vault: revision {} < minimum {min_revision}",
                graph.revision
            )));
        }
        Ok(graph)
    }

    /// Encrypt and persist this graph into `existing` `OGMV` bytes (or a new
    /// container), replacing only the matching slot and preserving sibling slots.
    pub fn save_into_bytes(
        &self,
        existing: Option<&[u8]>,
        key: &[u8; 32],
    ) -> Result<Vec<u8>, MemoryError> {
        let mut slots = match existing {
            Some(bytes) if !bytes.is_empty() => parse_slots(bytes)?.1,
            _ => Vec::new(),
        };

        let mut matched_idx = None;
        let mut prev_rev = None;
        for (idx, slot) in slots.iter().enumerate() {
            if let Some(pt) = decrypt_slot_bytes(slot, idx, key) {
                let prev: Self = serde_json::from_slice(&pt).map_err(|e| {
                    MemoryError::Vault(format!("corrupt memory slot JSON: {e}"))
                })?;
                matched_idx = Some(idx);
                prev_rev = Some(prev.revision);
                break;
            }
        }

        let next_rev = if let Some(prev) = prev_rev {
            if self.revision < prev {
                return Err(MemoryError::Vault(format!(
                    "stale memory vault revision {} is older than on-disk revision {prev}",
                    self.revision
                )));
            }
            self.revision.max(prev).saturating_add(1)
        } else {
            self.revision.max(1)
        };

        let target_idx = match matched_idx {
            Some(idx) => idx,
            None => {
                if slots.len() >= MAX_SLOTS {
                    return Err(MemoryError::Vault(format!(
                        "memory vault exceeds maximum slot count ({MAX_SLOTS})"
                    )));
                }
                slots.len()
            }
        };

        let mut cloned = self.clone();
        cloned.revision = next_rev;
        let pt = Zeroizing::new(
            serde_json::to_vec(&cloned)
                .map_err(|e| MemoryError::Vault(format!("serializing memory graph: {e}")))?,
        );
        let mut nonce = [0u8; NONCE_LEN];
        origin_crypto_sdk::fill_random(&mut nonce)
            .map_err(|e| MemoryError::Crypto(format!("CSPRNG failure: {e}")))?;
        let aad = slot_aad_v2(target_idx, key);
        let ct = ChaCha20Blake3::encrypt(key, &nonce, &pt, &aad)
            .map_err(|e| MemoryError::Crypto(format!("encrypting memory graph: {e:?}")))?;

        let new_slot = EncryptedSlot {
            slot_ver: OGMV_VERSION_V2,
            nonce,
            ciphertext: ct,
        };

        if let Some(idx) = matched_idx {
            slots[idx] = new_slot;
        } else {
            slots.push(new_slot);
        }

        Ok(encode_slots(&slots))
    }
}

/// Zero-key structural inspection of an `OGMV` encrypted memory store.
pub fn inspect_memory_header(raw: &[u8]) -> Result<(u8, usize), MemoryError> {
    let (ver, slots) = parse_slots(raw)?;
    Ok((ver, slots.len()))
}

#[derive(Clone)]
struct EncryptedSlot {
    slot_ver: u8,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

fn slot_aad_v2(slot_index: usize, key: &[u8; 32]) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key("origin/slot-key-id/v2");
    hasher.update(key);
    let key_id = hasher.finalize();
    let idx_be = (slot_index as u16).to_be_bytes();
    let mut aad = Vec::with_capacity(4 + 1 + 2 + 16);
    aad.extend_from_slice(OGMV_MAGIC);
    aad.push(OGMV_VERSION_V2);
    aad.extend_from_slice(&idx_be);
    aad.extend_from_slice(&key_id.as_bytes()[..16]);
    aad
}

fn decrypt_slot_bytes(
    slot: &EncryptedSlot,
    slot_index: usize,
    key: &[u8; 32],
) -> Option<Zeroizing<Vec<u8>>> {
    let pt = match slot.slot_ver {
        OGMV_VERSION_V2 => {
            let aad = slot_aad_v2(slot_index, key);
            ChaCha20Blake3::decrypt(key, &slot.nonce, &slot.ciphertext, &aad).ok()?
        }
        OGMV_VERSION_V1 => {
            ChaCha20Blake3::decrypt(key, &slot.nonce, &slot.ciphertext, OGMV_AAD_V1).ok()?
        }
        _ => return None,
    };
    Some(Zeroizing::new(pt))
}

fn parse_slots(raw: &[u8]) -> Result<(u8, Vec<EncryptedSlot>), MemoryError> {
    if raw.len() < 6 || &raw[..4] != OGMV_MAGIC {
        return Err(MemoryError::Vault("bad memory store magic (expected OGMV)".into()));
    }
    let container_ver = raw[4];
    if container_ver != OGMV_VERSION_V1 && container_ver != OGMV_VERSION_V2 {
        return Err(MemoryError::Vault(format!(
            "unsupported memory store version {container_ver}"
        )));
    }
    let count = raw[5] as usize;
    if count > MAX_SLOTS {
        return Err(MemoryError::Vault("invalid memory slot count".into()));
    }
    let mut cur = 6usize;
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        if cur + 4 > raw.len() {
            return Err(MemoryError::Vault("truncated memory slot length".into()));
        }
        let slot_len = u32::from_be_bytes([raw[cur], raw[cur + 1], raw[cur + 2], raw[cur + 3]])
            as usize;
        cur += 4;
        if container_ver == OGMV_VERSION_V1 {
            if slot_len < NONCE_LEN + 16 || cur + slot_len > raw.len() {
                return Err(MemoryError::Vault("truncated or invalid memory slot".into()));
            }
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&raw[cur..cur + NONCE_LEN]);
            let ciphertext = raw[cur + NONCE_LEN..cur + slot_len].to_vec();
            cur += slot_len;
            slots.push(EncryptedSlot {
                slot_ver: OGMV_VERSION_V1,
                nonce,
                ciphertext,
            });
        } else {
            if slot_len < 1 + NONCE_LEN + 16 || cur + slot_len > raw.len() {
                return Err(MemoryError::Vault("truncated or invalid memory slot".into()));
            }
            let slot_ver = raw[cur];
            if slot_ver != OGMV_VERSION_V1 && slot_ver != OGMV_VERSION_V2 {
                return Err(MemoryError::Vault(format!(
                    "unsupported memory slot version {slot_ver}"
                )));
            }
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&raw[cur + 1..cur + 1 + NONCE_LEN]);
            let ciphertext = raw[cur + 1 + NONCE_LEN..cur + slot_len].to_vec();
            cur += slot_len;
            slots.push(EncryptedSlot {
                slot_ver,
                nonce,
                ciphertext,
            });
        }
    }
    if cur != raw.len() {
        return Err(MemoryError::Vault("trailing bytes in memory store".into()));
    }
    Ok((container_ver, slots))
}

fn encode_slots(slots: &[EncryptedSlot]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(OGMV_MAGIC);
    out.push(OGMV_VERSION_V2);
    out.push(slots.len() as u8);
    for slot in slots {
        let slot_len = (1 + NONCE_LEN + slot.ciphertext.len()) as u32;
        out.extend_from_slice(&slot_len.to_be_bytes());
        out.push(slot.slot_ver);
        out.extend_from_slice(&slot.nonce);
        out.extend_from_slice(&slot.ciphertext);
    }
    out
}
