// SPDX-License-Identifier: Apache-2.0

//! Tamper-evident, dual-hash chained audit log signed with `OENV` 3-family proofs.

use std::io::Cursor;

use origin_envelope::{
    sign_detached_archival, verify_detached_with_archival, ArchivalSignerKey, SealedSenderKeys,
    SigningIdentity, TrustPolicy, VerifiedMetadata,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest as _, Sha3_256};

use crate::GuardError;

pub const AUDIT_FORMAT_VERSION: u8 = 1;
pub const AUDIT_CONTEXT: &[u8] = b"origin-guard-audit-v1";
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Outcome recorded for each proxied agent request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditVerdict {
    Allowed,
    DeniedExpired,
    DeniedUnknownRoute,
    DeniedBadToken,
    DeniedMethodNotAllowed,
    DeniedPathNotAllowed,
    DeniedBadRequest,
    DeniedUpstreamError,
}

/// One hash-chained request record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp: u64,
    pub grant_id: String,
    pub route: String,
    pub method: String,
    pub path: String,
    pub upstream_origin: String,
    pub verdict: AuditVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub response_redactions: usize,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
}

/// Canonical subset hashed to bind each record to `prev_hash_hex`.
#[derive(Serialize)]
struct EventBodyRef<'a> {
    seq: u64,
    timestamp: u64,
    grant_id: &'a str,
    route: &'a str,
    method: &'a str,
    path: &'a str,
    upstream_origin: &'a str,
    verdict: AuditVerdict,
    status_code: Option<u16>,
    response_redactions: usize,
    prev_hash_hex: &'a str,
}

fn compute_event_hash(body: &EventBodyRef<'_>) -> Result<String, GuardError> {
    let encoded = serde_json::to_vec(body)
        .map_err(|e| GuardError::InvalidInput(format!("serializing audit event: {e}")))?;
    Ok(hex::encode(blake3::hash(&encoded).as_bytes()))
}

fn canonical_ledger_bytes(grant_id: &str, events: &[AuditEvent]) -> Result<Vec<u8>, GuardError> {
    #[derive(Serialize)]
    struct LedgerView<'a> {
        version: u8,
        grant_id: &'a str,
        events: &'a [AuditEvent],
    }
    serde_json::to_vec(&LedgerView {
        version: AUDIT_FORMAT_VERSION,
        grant_id,
        events,
    })
    .map_err(|e| GuardError::InvalidInput(format!("serializing audit ledger: {e}")))
}

/// Append-only in-memory hash chain built during a `GuardProxy` session.
#[derive(Debug, Clone)]
pub struct AuditChain {
    grant_id: String,
    events: Vec<AuditEvent>,
    head_hash_hex: String,
}

/// Unhashed fields for recording a new [`AuditEvent`].
pub struct NewAuditEvent<'a> {
    pub timestamp: u64,
    pub route: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub upstream_origin: &'a str,
    pub verdict: AuditVerdict,
    pub status_code: Option<u16>,
    pub response_redactions: usize,
}

impl AuditChain {
    pub fn new(grant_id: impl Into<String>) -> Self {
        Self {
            grant_id: grant_id.into(),
            events: Vec::new(),
            head_hash_hex: GENESIS_HASH.to_string(),
        }
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    /// Append a new event to the chain, computing and advancing `head_hash_hex`.
    pub fn record(&mut self, ev: NewAuditEvent<'_>) -> Result<&AuditEvent, GuardError> {
        let seq = self.events.len() as u64;
        let body = EventBodyRef {
            seq,
            timestamp: ev.timestamp,
            grant_id: &self.grant_id,
            route: ev.route,
            method: ev.method,
            path: ev.path,
            upstream_origin: ev.upstream_origin,
            verdict: ev.verdict,
            status_code: ev.status_code,
            response_redactions: ev.response_redactions,
            prev_hash_hex: &self.head_hash_hex,
        };
        let entry_hash_hex = compute_event_hash(&body)?;
        let prev_hash_hex = std::mem::replace(&mut self.head_hash_hex, entry_hash_hex.clone());
        self.events.push(AuditEvent {
            seq,
            timestamp: ev.timestamp,
            grant_id: self.grant_id.clone(),
            route: ev.route.to_string(),
            method: ev.method.to_string(),
            path: ev.path.to_string(),
            upstream_origin: ev.upstream_origin.to_string(),
            verdict: ev.verdict,
            status_code: ev.status_code,
            response_redactions: ev.response_redactions,
            prev_hash_hex,
            entry_hash_hex,
        });
        Ok(self.events.last().expect("just pushed"))
    }

    /// Seal the full chained event ledger into a signed [`SignedAuditReport`].
    pub fn finalize_signed(
        self,
        issuer_fingerprint: impl Into<String>,
        identity: &SigningIdentity,
        archival: ArchivalSignerKey<'_>,
    ) -> Result<SignedAuditReport, GuardError> {
        let ledger = canonical_ledger_bytes(&self.grant_id, &self.events)?;
        let chain_head_blake3_hex = hex::encode(blake3::hash(&ledger).as_bytes());
        let mut sha3 = Sha3_256::new();
        sha3.update(&ledger);
        let chain_head_sha3_hex = hex::encode(sha3.finalize());

        let mut cursor = Cursor::new(&ledger);
        let proof_bytes =
            sign_detached_archival(&mut cursor, identity, Some(archival), AUDIT_CONTEXT, true)
                .map_err(|e| GuardError::Signature(format!("signing audit report: {e}")))?;
        let proof_armored = String::from_utf8(proof_bytes)
            .map_err(|e| GuardError::Signature(format!("invalid UTF-8 armor: {e}")))?;

        Ok(SignedAuditReport {
            version: AUDIT_FORMAT_VERSION,
            grant_id: self.grant_id,
            issuer_fingerprint: issuer_fingerprint.into(),
            events: self.events,
            chain_head_blake3_hex,
            chain_head_sha3_hex,
            proof_armored,
        })
    }
}

/// Complete, offline-verifiable notarized audit report for a guarded session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAuditReport {
    pub version: u8,
    pub grant_id: String,
    pub issuer_fingerprint: String,
    pub events: Vec<AuditEvent>,
    pub chain_head_blake3_hex: String,
    pub chain_head_sha3_hex: String,
    pub proof_armored: String,
}

/// Output of offline audit report verification.
#[derive(Debug, Clone)]
pub struct VerifiedAuditReport {
    pub grant_id: String,
    pub issuer_fingerprint: String,
    pub event_count: usize,
    pub allowed_count: usize,
    pub denied_count: usize,
    pub redactions_total: usize,
    pub envelope: VerifiedMetadata,
}

/// Replay the hash chain from genesis and verify the dual-digest archival signature.
pub fn verify_audit_report(
    report: &SignedAuditReport,
    sender_keys: &SealedSenderKeys,
) -> Result<VerifiedAuditReport, GuardError> {
    if report.version != AUDIT_FORMAT_VERSION {
        return Err(GuardError::InvalidInput(format!(
            "unsupported audit report version {}",
            report.version
        )));
    }

    let mut expected_prev = GENESIS_HASH.to_string();
    let mut allowed_count = 0usize;
    let mut denied_count = 0usize;
    let mut redactions_total = 0usize;

    for (idx, ev) in report.events.iter().enumerate() {
        if ev.seq != idx as u64 || ev.grant_id != report.grant_id {
            return Err(GuardError::Signature(format!(
                "audit sequence/grant mismatch at index {idx}"
            )));
        }
        if ev.prev_hash_hex != expected_prev {
            return Err(GuardError::Signature(format!(
                "broken hash chain at seq {}: prev_hash_hex mismatch",
                ev.seq
            )));
        }
        let body = EventBodyRef {
            seq: ev.seq,
            timestamp: ev.timestamp,
            grant_id: &ev.grant_id,
            route: &ev.route,
            method: &ev.method,
            path: &ev.path,
            upstream_origin: &ev.upstream_origin,
            verdict: ev.verdict,
            status_code: ev.status_code,
            response_redactions: ev.response_redactions,
            prev_hash_hex: &ev.prev_hash_hex,
        };
        let computed = compute_event_hash(&body)?;
        if computed != ev.entry_hash_hex {
            return Err(GuardError::Signature(format!(
                "tampered audit event at seq {}: entry hash mismatch",
                ev.seq
            )));
        }
        expected_prev = computed;
        match ev.verdict {
            AuditVerdict::Allowed => allowed_count += 1,
            _ => denied_count += 1,
        }
        redactions_total += ev.response_redactions;
    }

    let ledger = canonical_ledger_bytes(&report.grant_id, &report.events)?;
    let blake_hex = hex::encode(blake3::hash(&ledger).as_bytes());
    let mut sha3 = Sha3_256::new();
    sha3.update(&ledger);
    let sha3_hex = hex::encode(sha3.finalize());

    if blake_hex != report.chain_head_blake3_hex || sha3_hex != report.chain_head_sha3_hex {
        return Err(GuardError::Signature(
            "audit ledger dual-digest mismatch".into(),
        ));
    }

    let mut cursor = Cursor::new(&ledger);
    let envelope = verify_detached_with_archival(
        &mut cursor,
        report.proof_armored.as_bytes(),
        AUDIT_CONTEXT,
        TrustPolicy::ArchivalRoot,
        sender_keys,
    )
    .map_err(|e| GuardError::Signature(e.to_string()))?;

    Ok(VerifiedAuditReport {
        grant_id: report.grant_id.clone(),
        issuer_fingerprint: report.issuer_fingerprint.clone(),
        event_count: report.events.len(),
        allowed_count,
        denied_count,
        redactions_total,
        envelope,
    })
}
