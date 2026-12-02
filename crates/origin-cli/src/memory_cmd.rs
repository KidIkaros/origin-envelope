// SPDX-License-Identifier: Apache-2.0

//! Command handlers for `origin memory` (encrypted provenance graph,
//! agent quarantine review, human promotion, revocation, agent rollback, and
//! offline BLAKE3/OENV verification).

use std::fs;
use std::path::Path;

use origin_guard::daemon::DaemonClient;
use origin_guard::now_unix_secs;
use origin_identity::{SubkeyDomain, UnlockedIdentity};
use origin_identity_fs::{default_home_dir, lock_vault_file, VaultLockGuard};
use origin_memory::{EvidenceKind, MemoryGraph, MemoryQuery, TrustLevel};
use zeroize::Zeroizing;

use crate::bundle::{
    archival_signer, derive_notary_identity, home_memory_path, unlock_home_identity,
    write_file_atomic, CliError,
};

struct UnlockedMemoryGraph {
    id: UnlockedIdentity,
    key: Zeroizing<[u8; 32]>,
    existing_raw: Option<Vec<u8>>,
    graph: MemoryGraph,
    _lock: VaultLockGuard,
}

fn load_memory_graph(passphrase_file: Option<&Path>) -> Result<UnlockedMemoryGraph, CliError> {
    let id = unlock_home_identity(passphrase_file)?;
    let key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Memory)?);
    let path = home_memory_path()?;
    let lock = lock_vault_file(&path).map_err(|e| CliError::err(format!("locking {}: {e}", path.display())))?;
    if path.exists() {
        let raw = fs::read(&path)
            .map_err(|e| CliError::err(format!("cannot read {}: {e}", path.display())))?;
        let graph = MemoryGraph::load_from_bytes(&raw, &key)?;
        Ok(UnlockedMemoryGraph {
            id,
            key,
            existing_raw: Some(raw),
            graph,
            _lock: lock,
        })
    } else {
        Ok(UnlockedMemoryGraph {
            id,
            key,
            existing_raw: None,
            graph: MemoryGraph::default(),
            _lock: lock,
        })
    }
}

fn save_signed_memory_graph(unlocked: &mut UnlockedMemoryGraph) -> Result<(), CliError> {
    let (signing_id, sig_keys) = derive_notary_identity(&unlocked.id)?;
    unlocked.graph.seal_signature(
        &signing_id,
        archival_signer(&sig_keys, false, false).expect("archival signer present"),
    )?;
    let encoded = unlocked
        .graph
        .save_into_bytes(unlocked.existing_raw.as_deref(), &unlocked.key)?;
    let path = home_memory_path()?;
    write_file_atomic(&path, &encoded, true)?;
    Ok(())
}

fn parse_evidence(s: &str) -> Result<EvidenceKind, CliError> {
    match s.to_ascii_lowercase().as_str() {
        "documented" => Ok(EvidenceKind::Documented),
        "assertion" => Ok(EvidenceKind::Assertion),
        "summary" => Ok(EvidenceKind::Summary),
        "observation" => Ok(EvidenceKind::Observation),
        other => Err(CliError::err(format!(
            "unknown evidence kind '{other}' (expected documented | assertion | summary | observation)"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_memory_add(
    title: &str,
    body: Option<&str>,
    file: Option<&Path>,
    topics: &[String],
    links: &[String],
    evidence_str: &str,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let body_text = match (body, file) {
        (Some(b), None) => b.to_string(),
        (None, Some(p)) => fs::read_to_string(p)
            .map_err(|e| CliError::err(format!("cannot read {}: {e}", p.display())))?,
        (Some(_), Some(_)) => return Err(CliError::err("pass only one of --body or --file")),
        (None, None) => return Err(CliError::err("provide either --body or --file")),
    };
    let evidence = parse_evidence(evidence_str)?;
    let mut unlocked = load_memory_graph(passphrase_file)?;
    let fp = hex::encode(unlocked.id.fingerprint());
    let node_id = unlocked
        .graph
        .add_human(
            title,
            body_text,
            topics.to_vec(),
            links.to_vec(),
            evidence,
            fp,
            now_unix_secs(),
        )?
        .id
        .clone();
    save_signed_memory_graph(&mut unlocked)?;
    println!("added human_trusted memory -> {node_id}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_memory_query(
    text: Option<&str>,
    topic: Option<&str>,
    since: Option<u64>,
    until: Option<u64>,
    include_quarantined: bool,
    include_revoked: bool,
    limit: usize,
    json_out: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let min_trust = if include_quarantined {
        TrustLevel::AgentQuarantined
    } else {
        TrustLevel::AgentApproved
    };
    let q = MemoryQuery {
        text: text.map(str::to_string),
        topic: topic.map(str::to_string),
        since,
        until,
        min_trust,
        include_revoked,
        include_human_only: false,
        limit,
    };

    let home = default_home_dir()?;
    let hits = if passphrase_file.is_none() {
        if let Ok(client) = DaemonClient::connect(&home) {
            client.memory_query(&q)?
        } else {
            load_memory_graph(passphrase_file)?.graph.query(&q)
        }
    } else {
        load_memory_graph(passphrase_file)?.graph.query(&q)
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&hits).map_err(|e| CliError::err(e.to_string()))?
        );
        return Ok(());
    }
    if hits.is_empty() {
        println!("no matching memories");
        return Ok(());
    }
    for hit in hits {
        let tag = if hit.revoked {
            "REVOKED".to_string()
        } else {
            hit.effective_trust.to_string()
        };
        println!(
            "[{}] {}  {}  (author={}, topics=[{}])",
            tag,
            hit.node.id,
            hit.node.title,
            hit.node.author,
            hit.node.topics.join(", ")
        );
        println!("    {}", hit.node.body.replace('\n', " "));
    }
    Ok(())
}

pub fn cmd_memory_review(json_out: bool, passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let unlocked = load_memory_graph(passphrase_file)?;
    let pending: Vec<_> = unlocked.graph.quarantined_pending().into_iter().cloned().collect();
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&pending).map_err(|e| CliError::err(e.to_string()))?
        );
        return Ok(());
    }
    if pending.is_empty() {
        println!("quarantine queue is empty");
        return Ok(());
    }
    println!("Quarantined AI Agent Proposals ({}):", pending.len());
    for n in &pending {
        println!(
            "  {}  {}  (author={}, evidence={}, topics=[{}])",
            n.id,
            n.title,
            n.author,
            n.evidence,
            n.topics.join(", ")
        );
        println!("      {}", n.body.replace('\n', " "));
        println!("      promote: `origin memory approve {}`  |  retract: `origin memory revoke {} --reason ...`", n.id, n.id);
    }
    Ok(())
}

pub fn cmd_memory_approve(node_id: &str, passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let mut unlocked = load_memory_graph(passphrase_file)?;
    unlocked.graph.approve(node_id, now_unix_secs())?;
    save_signed_memory_graph(&mut unlocked)?;
    println!("approved memory '{node_id}' -> agent_approved");
    Ok(())
}

pub fn cmd_memory_revoke(
    node_id: &str,
    reason: &str,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let mut unlocked = load_memory_graph(passphrase_file)?;
    unlocked.graph.revoke(node_id, reason, now_unix_secs())?;
    save_signed_memory_graph(&mut unlocked)?;
    println!("revoked memory '{node_id}' ({reason})");
    Ok(())
}

pub fn cmd_memory_rollback(
    agent_label: &str,
    reason: &str,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let mut unlocked = load_memory_graph(passphrase_file)?;
    let count = unlocked
        .graph
        .rollback_agent(agent_label, reason, now_unix_secs())?;
    save_signed_memory_graph(&mut unlocked)?;
    println!("rolled back agent '{agent_label}': revoked {count} memory node(s)");
    Ok(())
}

pub fn cmd_memory_verify(passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let unlocked = load_memory_graph(passphrase_file)?;
    let (_, sig_keys) = derive_notary_identity(&unlocked.id)?;
    let sender_keys = origin_envelope::SealedSenderKeys {
        ed25519_pk: sig_keys.hybrid.ed25519_pk().to_bytes(),
        falcon_pk: sig_keys.hybrid.falcon1024_pk().as_bytes().to_vec(),
        archival_pk: Some(origin_envelope::ArchivalVerifierKey::Slh128f(
            sig_keys.slh_128f_pk,
        )),
    };
    let report = unlocked.graph.verify_integrity(Some(&sender_keys))?;
    println!("OK");
    println!(
        "  nodes:       {} (trusted={}, approved={}, quarantined={}, revoked={})",
        report.node_count,
        report.trusted_count,
        report.approved_count,
        report.quarantined_count,
        report.revoked_count
    );
    println!("  journal:     {} entries", report.journal_count);
    println!("  blake3:      {}", report.chain_head_blake3_hex);
    println!("  sha3_256:    {}", report.chain_head_sha3_hex);
    println!(
        "  signature:   {}",
        if report.signature_verified {
            "Ed25519+Falcon-1024 + SLH-DSA SHAKE128f"
        } else {
            "unverified"
        }
    );
    Ok(())
}
