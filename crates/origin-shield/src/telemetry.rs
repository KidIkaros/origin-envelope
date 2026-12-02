// SPDX-License-Identifier: Apache-2.0

//! Bounded 60-second telemetry ring buffer and live OACP-1 / Shield flow pulse hub.

use std::collections::VecDeque;
use std::path::Path;

use origin_guard::daemon::{AgentTelemetrySummary, DaemonClient, DaemonEvent, PingInfo};
use origin_guard::now_unix_secs;
use serde::Serialize;
use serde_json::{json, Value};

use crate::{DEFAULT_UNLOCK_TTL_SECS, MAX_SHIELD_WORKERS, MAX_SSE_CLIENTS};

pub const TELEMETRY_BUCKETS: usize = 60;
pub const MAX_FLOW_PULSES: usize = 64;

#[derive(Debug, Clone, Default, Serialize)]
pub struct TelemetryBucket {
    pub ts: u64,
    pub ops: u32,
    pub redactions: u32,
    pub blocked: u32,
    pub ssh: u32,
    pub memory: u32,
    pub vault: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowPulse {
    pub seq: u64,
    pub ts: u64,
    pub lane: String,
    pub severity: String,
    pub kind: String,
    pub summary: String,
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TelemetryTotals {
    pub ops: u64,
    pub redactions: u64,
    pub blocked: u64,
    pub ssh: u64,
    pub memory: u64,
    pub vault: u64,
}

pub(crate) struct NewFlowEvent<'a> {
    pub ts: u64,
    pub lane: &'a str,
    pub severity: &'a str,
    pub kind: &'a str,
    pub summary: String,
    pub source: &'a str,
    pub redactions: u32,
    pub blocked: bool,
}

/// Bounded in-memory time-series and flow pulse aggregator for Origin Shield's UI & SSE bus.
pub(crate) struct TelemetryHub {
    buckets: VecDeque<TelemetryBucket>,
    pulses: VecDeque<FlowPulse>,
    totals: TelemetryTotals,
    next_pulse_seq: u64,
    last_daemon_seq: u64,
}

impl TelemetryHub {
    pub(crate) fn new() -> Self {
        Self {
            buckets: VecDeque::with_capacity(TELEMETRY_BUCKETS + 4),
            pulses: VecDeque::with_capacity(MAX_FLOW_PULSES + 4),
            totals: TelemetryTotals::default(),
            next_pulse_seq: 0,
            last_daemon_seq: 0,
        }
    }

    pub(crate) fn record_event(&mut self, ev: NewFlowEvent<'_>) {
        self.prune_old_buckets(ev.ts);
        let bucket = self.ensure_bucket_mut(ev.ts);
        bucket.ops = bucket.ops.saturating_add(1);
        bucket.redactions = bucket.redactions.saturating_add(ev.redactions);
        if ev.blocked {
            bucket.blocked = bucket.blocked.saturating_add(1);
        }
        match ev.lane {
            "ssh" => bucket.ssh = bucket.ssh.saturating_add(1),
            "memory" => bucket.memory = bucket.memory.saturating_add(1),
            "vault" => bucket.vault = bucket.vault.saturating_add(1),
            _ => {}
        }

        self.totals.ops = self.totals.ops.saturating_add(1);
        self.totals.redactions = self.totals.redactions.saturating_add(u64::from(ev.redactions));
        if ev.blocked {
            self.totals.blocked = self.totals.blocked.saturating_add(1);
        }
        match ev.lane {
            "ssh" => self.totals.ssh = self.totals.ssh.saturating_add(1),
            "memory" => self.totals.memory = self.totals.memory.saturating_add(1),
            "vault" => self.totals.vault = self.totals.vault.saturating_add(1),
            _ => {}
        }

        self.next_pulse_seq = self.next_pulse_seq.saturating_add(1);
        let pulse = FlowPulse {
            seq: self.next_pulse_seq,
            ts: ev.ts,
            lane: ev.lane.to_string(),
            severity: ev.severity.to_string(),
            kind: ev.kind.to_string(),
            summary: ev.summary,
            source: ev.source.to_string(),
        };
        if self.pulses.len() >= MAX_FLOW_PULSES {
            self.pulses.pop_front();
        }
        self.pulses.push_back(pulse);
    }

    pub(crate) fn record_shield_event(
        &mut self,
        lane: &str,
        severity: &str,
        kind: &str,
        summary: impl Into<String>,
        redactions: u32,
        blocked: bool,
    ) {
        self.record_event(NewFlowEvent {
            ts: now_unix_secs(),
            lane,
            severity,
            kind,
            summary: summary.into(),
            source: "shield",
            redactions,
            blocked,
        });
    }

    /// Pull unseen `OACP-1` daemon events once per sequence number and classify them into lanes.
    pub(crate) fn sync_from_daemon(
        &mut self,
        home: &Path,
    ) -> (bool, Option<PingInfo>, Vec<AgentTelemetrySummary>) {
        let Ok(client) = DaemonClient::connect(home) else {
            return (false, None, Vec::new());
        };
        let ping = client.ping().ok();
        let agents = client.list_agent_stats().unwrap_or_default();
        let since = self.last_daemon_seq.saturating_add(1);
        if let Ok(events) = client.events(since) {
            for ev in events {
                if ev.seq <= self.last_daemon_seq {
                    continue;
                }
                self.last_daemon_seq = ev.seq;
                self.ingest_daemon_event(&ev);
            }
        }
        (true, ping, agents)
    }

    fn ingest_daemon_event(&mut self, ev: &DaemonEvent) {
        let (lane, severity, blocked) = classify_daemon_event(&ev.kind, &ev.summary);
        let redactions = if ev.kind.starts_with("agent.") {
            0
        } else {
            parse_redactions_count(&ev.summary)
        };
        let has_agent_scrub = ev.kind.starts_with("agent.") && ev.summary.contains("[scrubbed=");
        let eff_sev = if (redactions > 0 || has_agent_scrub) && severity == "ok" {
            "warn"
        } else {
            severity
        };
        self.record_event(NewFlowEvent {
            ts: ev.timestamp,
            lane,
            severity: eff_sev,
            kind: &ev.kind,
            summary: ev.summary.clone(),
            source: "daemon",
            redactions,
            blocked,
        });
    }

    pub(crate) fn last_daemon_seq(&self) -> u64 {
        self.last_daemon_seq
    }

    pub(crate) fn last_pulse_seq(&self) -> u64 {
        self.next_pulse_seq
    }

    /// Return a complete 60-second zero-filled bucket series, capacity gauges, and delta pulses.
    pub(crate) fn snapshot(
        &mut self,
        home: &Path,
        human_controls_enabled: bool,
        active_workers: usize,
        active_sse: usize,
        since_pulse_seq: u64,
        shield_session_remaining_secs: u64,
    ) -> (Value, bool, Option<PingInfo>) {
        let (unlocked, ping, agents) = self.sync_from_daemon(home);
        let now = now_unix_secs();
        self.prune_old_buckets(now);
        let active_agents = agents
            .iter()
            .filter(|a| now.saturating_sub(a.last_seen) <= 120)
            .count();

        let start_ts = now.saturating_sub((TELEMETRY_BUCKETS as u64).saturating_sub(1));
        let mut series = Vec::with_capacity(TELEMETRY_BUCKETS);
        for ts in start_ts..=now {
            if let Some(found) = self.buckets.iter().find(|b| b.ts == ts) {
                series.push(found.clone());
            } else {
                series.push(TelemetryBucket {
                    ts,
                    ..Default::default()
                });
            }
        }

        let recent_pulses: Vec<FlowPulse> = self.pulses.iter().rev().take(48).cloned().collect();
        let new_pulses: Vec<FlowPulse> = self
            .pulses
            .iter()
            .filter(|p| p.seq > since_pulse_seq)
            .cloned()
            .collect();

        let (ttl_remaining_secs, active_sessions, pending_approvals, ssh_active) = match &ping {
            Some(p) => (
                p.remaining_secs,
                p.active_sessions,
                p.pending_approvals,
                p.ssh_agent_active,
            ),
            None => (0, 0, 0, false),
        };

        let val = json!({
            "now": now,
            "human_controls_enabled": human_controls_enabled,
            "shield_session_remaining_secs": shield_session_remaining_secs,
            "unlocked": unlocked,
            "ssh_agent_active": ssh_active,
            "ttl_remaining_secs": ttl_remaining_secs,
            "ttl_total_secs": DEFAULT_UNLOCK_TTL_SECS,
            "active_sessions": active_sessions,
            "pending_approvals": pending_approvals,
            "active_workers": active_workers,
            "max_workers": MAX_SHIELD_WORKERS,
            "active_sse": active_sse,
            "max_sse": MAX_SSE_CLIENTS,
            "active_agents": active_agents,
            "agents": agents,
            "last_pulse_seq": self.next_pulse_seq,
            "totals": self.totals,
            "buckets": series,
            "pulses": recent_pulses,
            "new_pulses": new_pulses,
        });
        (val, unlocked, ping)
    }

    fn prune_old_buckets(&mut self, now: u64) {
        let cutoff = now.saturating_sub(TELEMETRY_BUCKETS as u64 + 4);
        while self.buckets.front().is_some_and(|b| b.ts < cutoff) {
            self.buckets.pop_front();
        }
    }

    fn ensure_bucket_mut(&mut self, ts: u64) -> &mut TelemetryBucket {
        if let Some(pos) = self.buckets.iter().position(|b| b.ts == ts) {
            return &mut self.buckets[pos];
        }
        self.buckets.push_back(TelemetryBucket {
            ts,
            ..Default::default()
        });
        self.buckets.back_mut().expect("pushed bucket exists")
    }
}

fn classify_daemon_event(kind: &str, summary: &str) -> (&'static str, &'static str, bool) {
    let blocked = kind.contains("denied")
        || kind.contains("error")
        || kind.contains("blocked")
        || kind.contains("failed")
        || kind.contains("expired")
        || kind.contains("rate_limited");
    let lane = if kind.starts_with("ssh.") || summary.contains("ssh.") {
        "ssh"
    } else if kind.starts_with("memory.") {
        "memory"
    } else if kind.starts_with("http.") || kind.starts_with("proxy.") || kind.starts_with("approval.") {
        "firewall"
    } else if kind.starts_with("agent.") {
        "agent"
    } else if kind.starts_with("vault.") || kind.starts_with("daemon.") {
        "vault"
    } else {
        "system"
    };
    let severity = if blocked {
        "bad"
    } else if kind.contains("quarantined") || kind.contains("requested") {
        "warn"
    } else {
        "ok"
    };
    (lane, severity, blocked)
}

fn parse_redactions_count(summary: &str) -> u32 {
    let Some(idx) = summary.find("redactions=") else {
        return 0;
    };
    let rest = &summary[idx + "redactions=".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().unwrap_or(0)
}
