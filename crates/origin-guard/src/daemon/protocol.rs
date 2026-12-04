// SPDX-License-Identifier: Apache-2.0

//! `OACP-1` IPC wire types, authorization MAC helpers, and public daemon DTOs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::peer::PeerInfo;
pub const DAEMON_SOCKET_NAME: &str = "agent.sock";
pub(super) const MAX_IPC_LINE_BYTES: usize = 4 * 1024 * 1024;

pub fn socket_path(home: &Path) -> PathBuf {
    home.join(DAEMON_SOCKET_NAME)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub name: String,
    pub allowed_origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_env_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_base_url_env: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingInfo {
    pub unlocked: bool,
    pub fingerprint: String,
    pub account_service_hash: String,
    pub expires_at: u64,
    pub remaining_secs: u64,
    pub secret_count: usize,
    #[serde(default)]
    pub memory_count: usize,
    pub active_sessions: usize,
    #[serde(default)]
    pub ssh_agent_active: bool,
    #[serde(default)]
    pub ssh_confirm_required: bool,
    #[serde(default)]
    pub pending_approvals: usize,
}

/// Human consent verdict for a runtime approval prompt (`SSH` sign or ungranted scope).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ApprovalDecision {
    AllowOnce,
    AllowForSecs { secs: u64 },
    Deny,
}

impl ApprovalDecision {
    /// Deterministic string tag bound into [`compute_human_approval_mac`].
    pub fn as_mac_tag(&self) -> String {
        match self {
            Self::AllowOnce => "allow_once".to_string(),
            Self::AllowForSecs { secs } => format!("allow_for_secs:{secs}"),
            Self::Deny => "deny".to_string(),
        }
    }
}

/// Compute the keyed BLAKE3 authentication tag authorizing a human approval resolution.
///
/// Even though AI agents run under the same OS UID and can connect to `agent.sock`,
/// they never hold `master_seed` and cannot forge a `ResolveApproval` MAC.
pub fn compute_human_approval_mac(
    master_seed: &[u8; 32],
    approval_id: &str,
    decision: &ApprovalDecision,
) -> String {
    let key = blake3::derive_key("origin/human-approval-auth/v1", master_seed);
    let msg = format!("{approval_id}:{}", decision.as_mac_tag());
    hex::encode(blake3::keyed_hash(&key, msg.as_bytes()).as_bytes())
}

/// Pending runtime approval surfaced to `Origin Shield` / `origin approve`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApproval {
    pub id: String,
    pub kind: String,
    pub scope_key: String,
    pub summary: String,
    pub detail: String,
    pub peer: PeerInfo,
    pub created_at: u64,
    pub expires_at: u64,
}

/// Session daemon configuration options (`unlock --no-ssh` / `--ssh-auto`).
#[derive(Debug, Clone)]
pub struct DaemonOptions {
    pub enable_ssh_agent: bool,
    pub ssh_confirm_required: bool,
    pub approval_timeout_secs: u64,
    pub max_http_requests_per_min: usize,
}

impl Default for DaemonOptions {
    fn default() -> Self {
        Self {
            enable_ssh_agent: true,
            ssh_confirm_required: true,
            approval_timeout_secs: 60,
            max_http_requests_per_min: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountInfo {
    pub account_grouped: String,
    pub service_hash: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyRouteMeta {
    pub route_name: String,
    pub env_var: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url_env: Option<String>,
    pub route_url: String,
    pub handle: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartedProxySession {
    pub session_id: String,
    pub proxy_url: String,
    pub expires_at: u64,
    pub routes: Vec<ProxyRouteMeta>,
    pub signed_grant_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoppedProxySession {
    pub signed_audit_json: String,
    pub event_count: usize,
    pub redactions_total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonEvent {
    pub seq: u64,
    pub timestamp: u64,
    pub kind: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerHttpResponse {
    pub status_code: u16,
    pub body_b64: String,
    pub redactions: usize,
}

/// Per-agent operational scorecard tracked inside the `OACP-1` session daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentTelemetrySummary {
    pub agent_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub total_calls: u64,
    pub ok_calls: u64,
    pub blocked_calls: u64,
    pub error_calls: u64,
    pub redactions_total: u64,
    pub avg_latency_ms: u64,
    pub last_tool: String,
    pub last_outcome: String,
    pub last_summary: String,
    pub tools_used: BTreeMap<String, u64>,
}

/// Borrowed telemetry payload reported by an MCP or CLI agent harness.
#[derive(Debug, Clone, Copy)]
pub struct AgentTelemetryEvent<'a> {
    pub agent_label: &'a str,
    pub agent_version: Option<&'a str>,
    pub tool: &'a str,
    pub outcome: &'a str,
    pub latency_ms: u64,
    pub redactions: u32,
    pub detail: &'a str,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum DaemonReq {
    Ping,
    /// Human-presence heartbeat from Origin Shield (hold-while-attended):
    /// fresh pings keep pending approvals alive instead of timing out.
    PresencePing,
    Lock,
    Account,
    ListSecrets,
    HttpRequest {
        secret_name: String,
        method: String,
        path: String,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body_b64: String,
        #[serde(default)]
        idempotency_key: Option<String>,
    },
    StartRouteProxy {
        secrets: Vec<String>,
        ttl_secs: Option<u64>,
        allow_long_lived: bool,
        agent_label: String,
        methods: Vec<String>,
        path_prefixes: Vec<String>,
    },
    StopRouteProxy {
        session_id: String,
    },
    MemoryQuery {
        #[serde(default)]
        text: Option<String>,
        #[serde(default)]
        topic: Option<String>,
        #[serde(default)]
        since: Option<u64>,
        #[serde(default)]
        until: Option<u64>,
        #[serde(default)]
        min_trust: Option<origin_memory::TrustLevel>,
        #[serde(default)]
        include_revoked: bool,
        #[serde(default)]
        limit: Option<usize>,
    },
    MemoryPropose {
        agent_label: String,
        title: String,
        body: String,
        #[serde(default)]
        topics: Vec<String>,
        #[serde(default)]
        links: Vec<String>,
        evidence: origin_memory::EvidenceKind,
    },
    MemoryVerify,
    Events {
        #[serde(default)]
        since_seq: u64,
    },
    ListApprovals,
    ResolveApproval {
        id: String,
        decision: ApprovalDecision,
        human_auth_mac: String,
    },
    RequestApproval {
        kind: String,
        scope_key: String,
        summary: String,
        detail: String,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    AgentTelemetry {
        agent_label: String,
        #[serde(default)]
        agent_version: Option<String>,
        tool: String,
        outcome: String,
        #[serde(default)]
        latency_ms: u64,
        #[serde(default)]
        redactions: u32,
        detail: String,
    },
    ListAgentStats,
    /// ADR-0055 custody bridge: derive the vault's `SubkeyDomain::Vallum` seed
    /// inside daemon memory and provision a native vallum key file by piping
    /// the seed straight into `vallum keygen --seed-stdin`. The seed never
    /// touches disk, never crosses the IPC boundary, and is zeroized in the
    /// daemon immediately after the pipe closes.
    ProvisionVallumKey {
        output: String,
        #[serde(default)]
        signing: bool,
    },
}

/// Public, non-secret result of a vallum key provisioning: everything an agent
/// may legitimately see. The seed and the key file contents are never part of
/// this structure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VallumKeyInfo {
    pub output: String,
    pub public_line: String,
    pub suite: u16,
    pub signing: bool,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct DaemonResp {
    pub(super) ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) ping: Option<PingInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) account: Option<AccountInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) secrets: Option<Vec<SecretMetadata>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) http: Option<BrokerHttpResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) started: Option<StartedProxySession>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) stopped: Option<StoppedProxySession>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) memory_hits: Option<Vec<origin_memory::MemoryHit>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) memory_node: Option<origin_memory::MemoryNode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) memory_verify: Option<origin_memory::MemoryVerifyReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) events: Option<Vec<DaemonEvent>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) vallum_key: Option<VallumKeyInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) approvals: Option<Vec<PendingApproval>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) approval_decision: Option<ApprovalDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) agent_stats: Option<Vec<AgentTelemetrySummary>>,
}

impl DaemonResp {
    pub(super) fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provision_vallum_key_round_trips_through_the_wire_shape() {
        // ADR-0055: the request carries only the output path and the signing
        // flag — never seed material — and the response carries only public
        // metadata. This test pins that contract so a future edit cannot
        // smuggle key bytes across the IPC boundary unnoticed.
        let req = DaemonReq::ProvisionVallumKey {
            output: "/tmp/peer.key".to_string(),
            signing: true,
        };
        let encoded = serde_json::to_string(&req).unwrap();
        assert!(
            !encoded.contains("seed"),
            "no seed field on the wire: {encoded}"
        );
        let decoded: DaemonReq = serde_json::from_str(&encoded).unwrap();
        match decoded {
            DaemonReq::ProvisionVallumKey { output, signing } => {
                assert_eq!(output, "/tmp/peer.key");
                assert!(signing);
            }
            _ => panic!("wrong variant"),
        }

        let resp = DaemonResp {
            ok: true,
            vallum_key: Some(VallumKeyInfo {
                output: "/tmp/peer.key".to_string(),
                public_line: "vallum1:0006:AAAA:-".to_string(),
                suite: 6,
                signing: true,
            }),
            ..Default::default()
        };
        let encoded = serde_json::to_string(&resp).unwrap();
        let decoded: DaemonResp = serde_json::from_str(&encoded).unwrap();
        let info = decoded.vallum_key.unwrap();
        assert_eq!(info.suite, 6);
        assert!(info.public_line.starts_with("vallum1:0006:"));
    }
}
