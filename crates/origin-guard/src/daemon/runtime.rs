// SPDX-License-Identifier: Apache-2.0

//! In-RAM daemon runtime state, rollback high-water tracking, rate limiter, and idempotency cache.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use origin_envelope::{ArchivalSignerKey, ArchivalVerifierKey, SealedSenderKeys, SigningIdentity};
use origin_identity::{DerivedSigningKeys, SubkeyDomain, UnlockedIdentity};
use zeroize::Zeroizing;

use super::protocol::{
    AgentTelemetryEvent, AgentTelemetrySummary, ApprovalDecision, BrokerHttpResponse, DaemonEvent,
    PendingApproval,
};
use crate::audit::AuditChain;
use crate::peer::PeerInfo;
use crate::proxy::GuardProxy;
use crate::vault::SecretStore;
use crate::{now_unix_secs, GuardError};

pub(super) const SOCKET_TIMEOUT: Duration = Duration::from_secs(20);
pub(super) const EVENT_RING_CAP: usize = 200;
pub(super) const MAX_IPC_WORKERS: usize = 32;
pub(super) const IDEMPOTENCY_CACHE_CAP: usize = 256;
pub(super) const IDEMPOTENCY_TTL_SECS: u64 = 600;
pub(super) const MAX_TRACKED_AGENTS: usize = 32;

#[derive(Clone)]
pub(super) struct CachedHttpOutcome {
    key: (String, String, String, String),
    pub(super) cached_at: u64,
    pub(super) resp: BrokerHttpResponse,
}

#[derive(Clone)]
pub(super) struct AgentStatsRecord {
    pub(super) summary: AgentTelemetrySummary,
    pub(super) total_latency_ms: u64,
    pub(super) latency_samples: u64,
}

pub(super) struct ApprovalWaiter {
    pub(super) meta: PendingApproval,
    pub(super) signal: Arc<(Mutex<Option<ApprovalDecision>>, Condvar)>,
}

pub(super) struct DaemonRuntime {
    pub(super) master_seed: Zeroizing<[u8; 32]>,
    pub(super) secrets_path: PathBuf,
    pub(super) memory_path: PathBuf,
    pub(super) secrets_hwm_rev: u64,
    pub(super) memory_hwm_rev: u64,
    pub(super) expires_at: u64,
    pub(super) expires_boottime: u64,
    pub(super) max_seen_wall_secs: u64,
    pub(super) clock_skew_logged: bool,
    pub(super) ssh_agent_active: bool,
    pub(super) ssh_confirm_required: bool,
    pub(super) approval_timeout_secs: u64,
    pub(super) max_http_requests_per_min: usize,
    pub(super) tls_config: Arc<rustls::ClientConfig>,
    pub(super) sessions: HashMap<String, GuardProxy>,
    pub(super) direct_audit: AuditChain,
    pub(super) events: VecDeque<DaemonEvent>,
    pub(super) next_event_seq: u64,
    pub(super) pending_approvals: Vec<ApprovalWaiter>,
    pub(super) temporary_grants: HashMap<String, u64>,
    pub(super) rate_windows: HashMap<String, VecDeque<u64>>,
    pub(super) idempotency_cache: VecDeque<CachedHttpOutcome>,
    pub(super) agent_stats: HashMap<String, AgentStatsRecord>,
    pub(super) stop: AtomicBool,
    /// Unix seconds of the last Origin Shield presence heartbeat
    /// (hold-while-attended). `0` = never pinged.
    pub(super) last_presence_ping: AtomicU64,
}

impl DaemonRuntime {
    pub(super) fn is_expired(&mut self, now_wall: u64, now_bt: u64) -> bool {
        if now_wall.saturating_add(5) < self.max_seen_wall_secs && !self.clock_skew_logged {
            self.clock_skew_logged = true;
            self.record_event(
                "clock.skew_detected",
                format!(
                    "Wall clock jumped backwards ({} -> {}); relying on CLOCK_BOOTTIME",
                    self.max_seen_wall_secs, now_wall
                ),
            );
        }
        self.max_seen_wall_secs = self.max_seen_wall_secs.max(now_wall);
        now_bt >= self.expires_boottime || now_wall >= self.expires_at
    }

    pub(super) fn remaining_secs(&self, now_wall: u64, now_bt: u64) -> u64 {
        let wall_rem = self.expires_at.saturating_sub(now_wall);
        let bt_rem = self.expires_boottime.saturating_sub(now_bt);
        wall_rem.min(bt_rem)
    }

    pub(super) fn cancel_all_pending_approvals(&mut self) {
        for waiter in self.pending_approvals.drain(..) {
            let (lock, cvar) = &*waiter.signal;
            if let Ok(mut slot) = lock.lock() {
                if slot.is_none() {
                    *slot = Some(ApprovalDecision::Deny);
                }
                cvar.notify_all();
            }
        }
    }

    pub(super) fn check_http_rate_limit(&mut self, secret_name: &str, now: u64) -> Result<(), GuardError> {
        let cap = self.max_http_requests_per_min;
        if cap == 0 {
            return Ok(());
        }
        let win = self.rate_windows.entry(secret_name.to_string()).or_default();
        while let Some(&front) = win.front() {
            if now.saturating_sub(front) >= 60 {
                win.pop_front();
            } else {
                break;
            }
        }
        if win.len() >= cap {
            let oldest = win.front().copied().unwrap_or(now);
            let retry_after = 60u64.saturating_sub(now.saturating_sub(oldest)).max(1);
            return Err(GuardError::RateLimited {
                secret_name: secret_name.to_string(),
                retry_after_secs: retry_after,
            });
        }
        win.push_back(now);
        Ok(())
    }

    pub(super) fn lookup_idempotency(
        &mut self,
        key: &(String, String, String, String),
        now: u64,
    ) -> Option<BrokerHttpResponse> {
        self.idempotency_cache
            .retain(|entry| now.saturating_sub(entry.cached_at) < IDEMPOTENCY_TTL_SECS);
        self.idempotency_cache
            .iter()
            .find(|entry| &entry.key == key)
            .map(|entry| entry.resp.clone())
    }

    pub(super) fn store_idempotency(
        &mut self,
        key: (String, String, String, String),
        now: u64,
        resp: BrokerHttpResponse,
    ) {
        self.idempotency_cache
            .retain(|entry| now.saturating_sub(entry.cached_at) < IDEMPOTENCY_TTL_SECS);
        if self.idempotency_cache.len() >= IDEMPOTENCY_CACHE_CAP {
            self.idempotency_cache.pop_front();
        }
        self.idempotency_cache.push_back(CachedHttpOutcome {
            key,
            cached_at: now,
            resp,
        });
    }

    pub(super) fn record_event(&mut self, kind: impl Into<String>, summary: impl Into<String>) {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        if self.events.len() >= EVENT_RING_CAP {
            self.events.pop_front();
        }
        self.events.push_back(DaemonEvent {
            seq,
            timestamp: now_unix_secs(),
            kind: kind.into(),
            summary: summary.into(),
        });
    }

    pub(super) fn record_agent_activity(&mut self, ev: &AgentTelemetryEvent<'_>, peer: &PeerInfo) {
        let now = now_unix_secs();
        let raw_label = ev.agent_label.trim();
        let mut label: String = if raw_label.is_empty() {
            "mcp-agent".to_string()
        } else {
            raw_label.chars().take(64).collect()
        };
        if label.is_empty() {
            label = "mcp-agent".to_string();
        }
        let pid_val = peer.pid.unwrap_or(0);
        let key = format!("{label}@{pid_val}");

        if !self.agent_stats.contains_key(&key) && self.agent_stats.len() >= MAX_TRACKED_AGENTS {
            if let Some(oldest) = self
                .agent_stats
                .iter()
                .min_by_key(|(_, rec)| rec.summary.last_seen)
                .map(|(k, _)| k.clone())
            {
                self.agent_stats.remove(&oldest);
            }
        }

        let clean_outcome = match ev.outcome.trim() {
            "ok" | "blocked" | "denied" | "error" | "connected" => ev.outcome.trim(),
            _ => "ok",
        };
        let is_connect = clean_outcome == "connected";
        let detail_trimmed: String = ev.detail.trim().chars().take(180).collect();

        let rec = self.agent_stats.entry(key).or_insert_with(|| AgentStatsRecord {
            summary: AgentTelemetrySummary {
                agent_label: label.clone(),
                agent_version: ev.agent_version.map(|s| s.trim().chars().take(32).collect()),
                pid: peer.pid,
                exe: peer.exe.clone(),
                first_seen: now,
                last_seen: now,
                total_calls: 0,
                ok_calls: 0,
                blocked_calls: 0,
                error_calls: 0,
                redactions_total: 0,
                avg_latency_ms: 0,
                last_tool: ev.tool.to_string(),
                last_outcome: clean_outcome.to_string(),
                last_summary: detail_trimmed.clone(),
                tools_used: BTreeMap::new(),
            },
            total_latency_ms: 0,
            latency_samples: 0,
        });

        rec.summary.last_seen = now;
        if rec.summary.agent_version.is_none() {
            rec.summary.agent_version = ev.agent_version.map(|s| s.trim().chars().take(32).collect());
        }
        if rec.summary.pid.is_none() {
            rec.summary.pid = peer.pid;
        }
        if rec.summary.exe.is_none() {
            rec.summary.exe = peer.exe.clone();
        }
        rec.summary.last_tool = ev.tool.to_string();
        rec.summary.last_outcome = clean_outcome.to_string();
        rec.summary.last_summary = detail_trimmed.clone();

        if !is_connect {
            rec.summary.total_calls = rec.summary.total_calls.saturating_add(1);
            match clean_outcome {
                "ok" => rec.summary.ok_calls = rec.summary.ok_calls.saturating_add(1),
                "blocked" | "denied" => {
                    rec.summary.blocked_calls = rec.summary.blocked_calls.saturating_add(1)
                }
                "error" => rec.summary.error_calls = rec.summary.error_calls.saturating_add(1),
                _ => {}
            }
            rec.summary.redactions_total = rec
                .summary
                .redactions_total
                .saturating_add(u64::from(ev.redactions));
            rec.total_latency_ms = rec.total_latency_ms.saturating_add(ev.latency_ms);
            rec.latency_samples = rec.latency_samples.saturating_add(1);
            rec.summary.avg_latency_ms = rec.total_latency_ms / rec.latency_samples.max(1);
            let tool_cnt = rec.summary.tools_used.entry(ev.tool.to_string()).or_insert(0);
            *tool_cnt = tool_cnt.saturating_add(1);
        }

        let red_suffix = if ev.redactions > 0 {
            format!(" [scrubbed={}]", ev.redactions)
        } else {
            String::new()
        };
        self.record_event(
            format!("agent.{clean_outcome}"),
            format!(
                "[{label} pid={}] {}: {}{red_suffix} ({}ms)",
                pid_val, ev.tool, detail_trimmed, ev.latency_ms
            ),
        );
    }

    pub(super) fn list_agent_summaries(&self) -> Vec<AgentTelemetrySummary> {
        let mut items: Vec<AgentTelemetrySummary> =
            self.agent_stats.values().map(|r| r.summary.clone()).collect();
        items.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| a.agent_label.cmp(&b.agent_label))
        });
        items
    }

    pub(super) fn identity(&self) -> UnlockedIdentity {
        UnlockedIdentity::from_seed_unchecked(*self.master_seed)
    }

    pub(super) fn signing_identity_and_keys(
        &self,
    ) -> Result<(SigningIdentity, DerivedSigningKeys, String), GuardError> {
        let id = self.identity();
        let fp = hex::encode(id.fingerprint());
        let notary_seed = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Notary)
                .map_err(|e| GuardError::Crypto(e.to_string()))?,
        );
        let signing_id =
            SigningIdentity::from_seed(&notary_seed, &SubkeyDomain::Notary.as_label())
                .map_err(|e| GuardError::Crypto(e.to_string()))?;
        let sig_keys = id
            .derive_signing_keys(SubkeyDomain::Notary)
            .map_err(|e| GuardError::Crypto(e.to_string()))?;
        Ok((signing_id, sig_keys, fp))
    }

    pub(super) fn load_store(&mut self) -> Result<SecretStore, GuardError> {
        if !self.secrets_path.exists() {
            if self.secrets_hwm_rev > 0 {
                self.record_event(
                    "vault.rollback_blocked",
                    format!(
                        "secrets.ogv disappeared after reaching revision {}",
                        self.secrets_hwm_rev
                    ),
                );
                return Err(GuardError::Vault(format!(
                    "rollback detected: secrets.ogv missing after revision {}",
                    self.secrets_hwm_rev
                )));
            }
            return Ok(SecretStore::default());
        }
        let raw = fs::read(&self.secrets_path)?;
        let id = self.identity();
        let key = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Arca)
                .map_err(|e| GuardError::Crypto(e.to_string()))?,
        );
        match SecretStore::load_from_bytes_min_revision(&raw, &key, self.secrets_hwm_rev) {
            Ok(store) => {
                self.secrets_hwm_rev = self.secrets_hwm_rev.max(store.revision());
                Ok(store)
            }
            Err(e) => {
                if e.to_string().contains("rollback detected") {
                    self.record_event("vault.rollback_blocked", e.to_string());
                }
                Err(e)
            }
        }
    }

    pub(super) fn load_memory(&mut self) -> Result<LoadedMemory, GuardError> {
        let id = self.identity();
        let key = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Memory)
                .map_err(|e| GuardError::Crypto(e.to_string()))?,
        );
        if !self.memory_path.exists() {
            if self.memory_hwm_rev > 0 {
                self.record_event(
                    "vault.rollback_blocked",
                    format!(
                        "memory.ogm disappeared after reaching revision {}",
                        self.memory_hwm_rev
                    ),
                );
                return Err(GuardError::Vault(format!(
                    "rollback detected: memory.ogm missing after revision {}",
                    self.memory_hwm_rev
                )));
            }
            return Ok(LoadedMemory {
                graph: origin_memory::MemoryGraph::default(),
                existing_raw: None,
                key,
            });
        }
        let raw = fs::read(&self.memory_path)?;
        match origin_memory::MemoryGraph::load_from_bytes_min_revision(
            &raw,
            &key,
            self.memory_hwm_rev,
        ) {
            Ok(graph) => {
                self.memory_hwm_rev = self.memory_hwm_rev.max(graph.revision());
                Ok(LoadedMemory {
                    graph,
                    existing_raw: Some(raw),
                    key,
                })
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("rollback detected") {
                    self.record_event("vault.rollback_blocked", msg.clone());
                }
                Err(GuardError::Vault(msg))
            }
        }
    }

    pub(super) fn save_memory(
        &mut self,
        graph: &mut origin_memory::MemoryGraph,
        existing_raw: Option<&[u8]>,
        key: &[u8; 32],
    ) -> Result<(), GuardError> {
        let (signing_id, sig_keys, _) = self.signing_identity_and_keys()?;
        graph
            .seal_signature(&signing_id, ArchivalSignerKey::Slh128f(&sig_keys.slh_128f_sk))
            .map_err(|e| GuardError::Signature(e.to_string()))?;
        let encoded = graph
            .save_into_bytes(existing_raw, key)
            .map_err(|e| GuardError::Vault(e.to_string()))?;
        write_atomic_0600(&self.memory_path, &encoded)?;
        if let Ok(reloaded) = origin_memory::MemoryGraph::load_from_bytes(&encoded, key) {
            self.memory_hwm_rev = self.memory_hwm_rev.max(reloaded.revision());
        }
        Ok(())
    }

    pub(super) fn memory_sender_keys(&self) -> Result<SealedSenderKeys, GuardError> {
        let (_, sig_keys, _) = self.signing_identity_and_keys()?;
        Ok(SealedSenderKeys {
            ed25519_pk: sig_keys.hybrid.ed25519_pk().to_bytes(),
            falcon_pk: sig_keys.hybrid.falcon1024_pk().as_bytes().to_vec(),
            archival_pk: Some(ArchivalVerifierKey::Slh128f(sig_keys.slh_128f_pk)),
        })
    }
}

pub(super) struct LoadedMemory {
    pub(super) graph: origin_memory::MemoryGraph,
    pub(super) existing_raw: Option<Vec<u8>>,
    pub(super) key: Zeroizing<[u8; 32]>,
}

pub(super) fn write_atomic_0600(path: &Path, data: &[u8]) -> Result<(), GuardError> {
    origin_identity_fs::write_file_atomic(path, data, true)
        .map_err(|e| GuardError::Vault(e.to_string()))
}
