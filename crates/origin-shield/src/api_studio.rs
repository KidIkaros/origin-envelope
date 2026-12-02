// SPDX-License-Identifier: Apache-2.0

//! Crypto Studio API handlers for **Origin Shield**:
//! Suite `0x0004` Seal/Open, 3-Family Sign/Verify, Zero-Key Artifact Inspector,
//! CBOM/TLS & AI Credential Hygiene Scanner, Entropy Diagnostics, and
//! Pre-Collapse Dual-Hash Merkle Notary.

use std::fs;
use std::io::Cursor;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;

use base64::Engine as _;
use origin_crypto_sdk::blob::detect_blob_version;
use origin_crypto_sdk::entropy::{self, structural};
use origin_envelope::{
    inspect, open, seal, sign_detached_archival, verify_detached_with_archival, ArchivalSignerKey,
    EnvelopeKind, SealOptions, SigningIdentity, TrustPolicy as EnvelopePolicy, SUITE_SLH_DSA_128S,
};
use origin_guard::hygiene;
use origin_guard::now_unix_secs;
use origin_identity::{RecoveryShard, SubkeyDomain, VaultBundle};
use origin_inspector::{CryptoInspector, ReportFormat};
use origin_notary_core as notary_core;
use origin_policy::{
    TrustPolicy as PolicyEngine, VerificationClaim, SUITE_KEM_X25519_SNTRUP761,
    SUITE_KEM_X25519_SNTRUP761_HQC128,
};
use rand::SeedableRng;
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    http_reason, resolve_recipient_or_contact, resolve_sender_keys, select_recipient_secret,
    write_atomic_0600, write_human_disabled, write_json_resp, ParsedHttpReq, ShieldRuntime,
};

#[derive(Deserialize)]
struct SealBody {
    data_b64: String,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    recipients: Vec<String>,
    #[serde(default)]
    sign: Option<bool>,
    #[serde(default)]
    armor: Option<bool>,
    #[serde(default)]
    context: Option<String>,
}

#[derive(Deserialize)]
struct OpenBody {
    sealed_b64: String,
    #[serde(default)]
    sender: Option<String>,
    #[serde(default)]
    policy: Option<String>,
}

#[derive(Deserialize)]
struct SignBody {
    data_b64: String,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    compact: Option<bool>,
    #[serde(default)]
    armor: Option<bool>,
}

#[derive(Deserialize)]
struct VerifyBody {
    data_b64: String,
    proof_b64: String,
    #[serde(default)]
    signer: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    policy: Option<String>,
}

#[derive(Deserialize)]
struct InspectBody {
    data_b64: String,
    #[serde(default)]
    policy: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct ScanBody {
    #[serde(default)]
    mode: Option<String>,
    target: String,
    #[serde(default)]
    format: Option<String>,
    /// Run as a background job (poll /api/jobs?id=…, cancel /api/jobs/cancel).
    #[serde(default, alias = "async")]
    background: bool,
}

#[derive(Deserialize)]
struct EntropyBody {
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    data_b64: Option<String>,
}

#[derive(Deserialize)]
struct NotarySealBody {
    target_path: String,
    #[serde(default)]
    context: Option<String>,
}

#[derive(Deserialize)]
struct NotaryVerifyBody {
    target_path: String,
    checkpoint_json: String,
    proof_armored: String,
    #[serde(default)]
    pubkey_json: Option<String>,
}

pub(crate) fn handle_crypto_seal(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<SealBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let Ok(pt_vec) = b64.decode(payload.data_b64.trim().as_bytes()) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid base64 data" }));
        return;
    };
    let pt = Zeroizing::new(pt_vec);
    let recips_in = if payload.recipients.is_empty() {
        vec!["self".to_string()]
    } else {
        payload.recipients
    };

    let Some(res) = crate::with_human_id(runtime, |id| -> Result<Value, (u16, String)> {
        let mut recs = Vec::with_capacity(recips_in.len());
        for target in &recips_in {
            recs.push(
                resolve_recipient_or_contact(&runtime.home, id, target, SUITE_KEM_X25519_SNTRUP761_HQC128)
                    .map_err(|e| (400, e))?,
            );
        }

        let want_sign = payload.sign.unwrap_or(true);
        let notary_seed = if want_sign {
            Some(Zeroizing::new(
                id.derive_domain_seed(SubkeyDomain::Notary)
                    .map_err(|e| (500, e.to_string()))?,
            ))
        } else {
            None
        };
        let signer_bundle = if let Some(ref ns) = notary_seed {
            let sid = SigningIdentity::from_seed(ns, &SubkeyDomain::Notary.as_label())
                .map_err(|e| (500, e.to_string()))?;
            let keys = id
                .derive_signing_keys(SubkeyDomain::Notary)
                .map_err(|e| (500, e.to_string()))?;
            Some((sid, keys))
        } else {
            None
        };

        let mut rng_seed = [0u8; 32];
        origin_crypto_sdk::fill_random(&mut rng_seed)
            .map_err(|e| (500, format!("CSPRNG failed: {e}")))?;
        let mut rng = rand::rngs::StdRng::from_seed(rng_seed);
        rng_seed.zeroize();

        let ctx_str = payload
            .context
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("origin-shield-seal");
        let armor = payload.armor.unwrap_or(false);
        let opts = SealOptions {
            context: ctx_str.as_bytes(),
            psk: None,
            chunk_size: origin_envelope::DEFAULT_CHUNK_SIZE,
            armor,
        };
        let sender_ref = signer_bundle
            .as_ref()
            .map(|(sid, keys)| (sid, Some(ArchivalSignerKey::Slh128f(&keys.slh_128f_sk))));
        let mut sealed = Vec::new();
        let receipt = seal(
            &mut Cursor::new(pt.as_slice()),
            &mut sealed,
            &recs,
            sender_ref,
            &mut rng,
            &opts,
        )
        .map_err(|e| (500, e.to_string()))?;

        let base_name = payload
            .filename
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("payload.bin");
        Ok(json!({
            "sealed_b64": b64.encode(&sealed),
            "filename": format!("{base_name}.oenv"),
            "bytes_len": sealed.len(),
            "suite": format!("0x{:04x}", receipt.kem_suite_id),
            "recipient_count": receipt.recipient_count,
            "chunk_count": receipt.chunk_count,
            "signed": receipt.signed,
            "armored": armor,
        }))
    }) else {
        write_human_disabled(stream, "unlock vault first to seal envelopes");
        return;
    };

    match res {
        Ok(val) => write_json_resp(stream, 200, "OK", &val),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_crypto_open(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<OpenBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let Ok(raw) = b64.decode(payload.sealed_b64.trim().as_bytes()) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid base64 sealed data" }));
        return;
    };
    let info = match inspect(&raw) {
        Ok(i) if i.kind == EnvelopeKind::SealedPayload => i,
        Ok(_) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": "input is a detached proof, not a sealed envelope" }));
            return;
        }
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() }));
            return;
        }
    };
    let Some(kem_suite) = info.kem_suite_id else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "envelope missing KEM suite id" }));
        return;
    };
    let policy = match payload.policy.as_deref().unwrap_or("post-lattice") {
        "post-lattice" => PolicyEngine::post_lattice_confidentiality(),
        "hybrid" => PolicyEngine::tier_a_hybrid(),
        other => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": format!("unknown policy '{other}'") }));
            return;
        }
    };

    let Some(res) = crate::with_human_id(runtime, |id| -> Result<Value, (u16, String)> {
        let pre = VerificationClaim {
            kem_suite: Some(kem_suite),
            signature_suites: info.signature_suites.clone(),
            has_psk: false,
            ..Default::default()
        };
        policy.evaluate(&pre, 0).map_err(|v| (400, format!("policy refused: {v}")))?;

        let prefer_compact = info.signature_suites.contains(&SUITE_SLH_DSA_128S);
        let expected_sender = match payload.sender.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(
                resolve_sender_keys(&runtime.home, Some(id), s, prefer_compact)
                    .map_err(|e| (400, e))?,
            ),
            None => None,
        };
        let secret = select_recipient_secret(id, kem_suite).map_err(|e| (400, e))?;
        let mut pt = Zeroizing::new(Vec::new());
        let md = open(
            &mut Cursor::new(&raw),
            &mut *pt,
            &secret,
            None,
            expected_sender.as_ref(),
            &policy,
            0,
        )
        .map_err(|e| (400, e.to_string()))?;

        let utf8_preview = std::str::from_utf8(&pt).ok().map(str::to_string);
        let legs: Vec<&'static str> = md.sender_legs.iter().map(|l| l.name()).collect();
        Ok(json!({
            "plaintext_b64": b64.encode(pt.as_slice()),
            "plaintext_utf8": utf8_preview,
            "bytes_len": pt.len(),
            "kem_suite": format!("0x{kem_suite:04x}"),
            "verdict": md.verdict.summary,
            "evidence_tier": md.verdict.evidence_tier.to_string(),
            "sender_verified": md.sender_verified,
            "sender_legs": legs,
        }))
    }) else {
        write_human_disabled(stream, "unlock vault first to open encrypted envelopes");
        return;
    };

    match res {
        Ok(val) => write_json_resp(stream, 200, "OK", &val),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_crypto_sign(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<SignBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let Ok(data) = b64.decode(payload.data_b64.trim().as_bytes()) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid base64 data" }));
        return;
    };
    let Some(res) = crate::with_human_id(runtime, |id| -> Result<Value, (u16, String)> {
        let notary_seed = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Notary)
                .map_err(|e| (500, e.to_string()))?,
        );
        let signing_id =
            SigningIdentity::from_seed(&notary_seed, &SubkeyDomain::Notary.as_label())
                .map_err(|e| (500, e.to_string()))?;
        let keys = id
            .derive_signing_keys(SubkeyDomain::Notary)
            .map_err(|e| (500, e.to_string()))?;
        let compact = payload.compact.unwrap_or(false);
        let arch = if compact {
            Some(ArchivalSignerKey::Slh128s(&keys.slh_128s_sk))
        } else {
            Some(ArchivalSignerKey::Slh128f(&keys.slh_128f_sk))
        };
        let ctx = payload
            .context
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("origin-shield-sign");
        let armor = payload.armor.unwrap_or(true);
        let proof = sign_detached_archival(&mut Cursor::new(&data), &signing_id, arch, ctx.as_bytes(), armor)
            .map_err(|e| (500, e.to_string()))?;
        let proof_text = if armor {
            std::str::from_utf8(&proof).ok().map(str::to_string)
        } else {
            None
        };
        let base = payload
            .filename
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("document.bin");
        Ok(json!({
            "proof_b64": b64.encode(&proof),
            "proof_text": proof_text,
            "filename": format!("{base}.osig"),
            "bytes_len": proof.len(),
            "context": ctx,
            "suites": if compact { vec!["Ed25519", "Falcon-1024", "SLH-DSA-128s"] } else { vec!["Ed25519", "Falcon-1024", "SLH-DSA-128f"] },
        }))
    }) else {
        write_human_disabled(stream, "unlock vault first to sign files");
        return;
    };

    match res {
        Ok(val) => write_json_resp(stream, 200, "OK", &val),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_crypto_verify(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<VerifyBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let Ok(data) = b64.decode(payload.data_b64.trim().as_bytes()) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid base64 data" }));
        return;
    };
    let proof_bytes = if payload.proof_b64.trim_start().starts_with("-----BEGIN") {
        payload.proof_b64.as_bytes().to_vec()
    } else if let Ok(dec) = b64.decode(payload.proof_b64.trim().as_bytes()) {
        dec
    } else {
        payload.proof_b64.as_bytes().to_vec()
    };

    let info = match inspect(&proof_bytes) {
        Ok(i) if i.kind == EnvelopeKind::DetachedProof => i,
        Ok(_) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": "proof is not an OENV detached signature" }));
            return;
        }
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() }));
            return;
        }
    };

    let policy_str = payload.policy.as_deref().unwrap_or("archival");
    let (policy_engine, env_policy) = match policy_str {
        "archival" => (PolicyEngine::archival_three_family(), EnvelopePolicy::ArchivalRoot),
        "hybrid" => (PolicyEngine::tier_a_hybrid(), EnvelopePolicy::TierAHybrid),
        other => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": format!("unknown policy '{other}'") }));
            return;
        }
    };
    if let Err(v) = policy_engine.evaluate_signature_suites(&info.signature_suites) {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": format!("policy refused proof: {v}") }));
        return;
    }

    let prefer_compact = info.signature_suites.contains(&SUITE_SLH_DSA_128S);
    let signer_target = payload.signer.as_deref().unwrap_or("self");
    let ctx = payload
        .context
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("origin-shield-sign");

    let pks_res = {
        let guard = runtime.human_id.read().ok();
        let id_ref = guard.as_ref().and_then(|g| g.as_ref());
        resolve_sender_keys(&runtime.home, id_ref, signer_target, prefer_compact)
    };
    let pks = match pks_res {
        Ok(p) => p,
        Err(msg) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": msg }));
            return;
        }
    };

    match verify_detached_with_archival(
        &mut Cursor::new(&data),
        &proof_bytes,
        ctx.as_bytes(),
        env_policy,
        &pks,
    ) {
        Ok(md) => {
            let suites: Vec<u16> = md.legs.iter().map(|l| l.suite_id()).collect();
            let verdict = policy_engine.evaluate_signature_suites(&suites);
            let leg_names: Vec<&'static str> = md.legs.iter().map(|l| l.name()).collect();
            match verdict {
                Ok(v) => write_json_resp(
                    stream,
                    200,
                    "OK",
                    &json!({
                        "verified": true,
                        "verdict": v.summary,
                        "evidence_tier": v.evidence_tier.to_string(),
                        "legs": leg_names,
                        "sha3_256": md.sha3_256_hex,
                        "blake3": md.blake3_hex,
                        "context": String::from_utf8_lossy(&md.context),
                    }),
                ),
                Err(v) => write_json_resp(
                    stream,
                    200,
                    "OK",
                    &json!({
                        "verified": false,
                        "error": v.to_string(),
                    }),
                ),
            }
        }
        Err(e) => write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "verified": false,
                "error": e.to_string(),
            }),
        ),
    }
}

pub(crate) fn handle_crypto_inspect(stream: &mut TcpStream, req: &ParsedHttpReq) {
    let Ok(payload) = serde_json::from_slice::<InspectBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let raw = if payload.data_b64.trim_start().starts_with("-----BEGIN") {
        payload.data_b64.as_bytes().to_vec()
    } else if let Ok(dec) = b64.decode(payload.data_b64.trim().as_bytes()) {
        dec
    } else {
        payload.data_b64.as_bytes().to_vec()
    };

    if raw.len() >= 4 && &raw[..4] == b"ORGB" {
        let ver = detect_blob_version(&raw).unwrap_or(0);
        write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "artifact_kind": format!("ORGB encrypted identity vault (v{ver})"),
                "bytes": raw.len(),
                "details": { "version": ver },
            }),
        );
        return;
    }
    if raw.len() >= 4 && &raw[..4] == b"OIDB" {
        match VaultBundle::from_bytes(&raw) {
            Ok(b) => write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "artifact_kind": "OIDB primary + P2 decoy vault bundle",
                    "bytes": raw.len(),
                    "details": { "decoy_present": b.decoy.is_some() },
                }),
            ),
            Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() })),
        }
        return;
    }
    if raw.len() >= 4 && &raw[..4] == b"OSHD" {
        match RecoveryShard::from_bytes(&raw) {
            Ok(s) => write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "artifact_kind": "OSHD Threshold Recovery Shard",
                    "bytes": raw.len(),
                    "details": {
                        "version": s.version,
                        "index": s.index + 1,
                        "threshold": s.threshold,
                        "total": s.total,
                        "commitment": hex::encode(s.commitment),
                    },
                }),
            ),
            Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() })),
        }
        return;
    }
    if raw.len() >= 4 && &raw[..4] == b"OGVS" {
        match origin_guard::vault::inspect_store_header(&raw) {
            Ok((ver, slots)) => write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "artifact_kind": format!("OGVS Encrypted Secret Store (v{ver})"),
                    "bytes": raw.len(),
                    "details": { "version": ver, "slots": slots, "domain": "SubkeyDomain::Arca" },
                }),
            ),
            Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() })),
        }
        return;
    }
    if raw.len() >= 4 && &raw[..4] == b"OGMV" {
        match origin_memory::inspect_memory_header(&raw) {
            Ok((ver, slots)) => write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "artifact_kind": format!("OGMV Encrypted Memory Vault (v{ver})"),
                    "bytes": raw.len(),
                    "details": { "version": ver, "slots": slots, "domain": "SubkeyDomain::Memory" },
                }),
            ),
            Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() })),
        }
        return;
    }
    if raw.len() >= 4 && &raw[..4] == b"OGPV" {
        match origin_pass::inspect_pass_header(&raw) {
            Ok((ver, slots)) => write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "artifact_kind": format!("OGPV Encrypted Password & TOTP Vault (v{ver})"),
                    "bytes": raw.len(),
                    "details": { "version": ver, "slots": slots, "domain": "SubkeyDomain::Pass" },
                }),
            ),
            Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() })),
        }
        return;
    }
    if raw.len() >= 4 && &raw[..4] == b"OGCV" {
        match origin_pass::inspect_contacts_header(&raw) {
            Ok((ver, slots)) => write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "artifact_kind": format!("OGCV Encrypted Contacts Book (v{ver})"),
                    "bytes": raw.len(),
                    "details": { "version": ver, "slots": slots, "domain": "SubkeyDomain::Contacts" },
                }),
            ),
            Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() })),
        }
        return;
    }

    let info = match inspect(&raw) {
        Ok(i) => i,
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e.to_string() }));
            return;
        }
    };

    let policy_verdict = payload.policy.as_deref().filter(|s| !s.trim().is_empty()).map(|p_str| {
        let policy = match p_str {
            "post-lattice" => Some(PolicyEngine::post_lattice_confidentiality()),
            "archival" => Some(PolicyEngine::archival_three_family()),
            "hybrid" => Some(PolicyEngine::tier_a_hybrid()),
            _ => None,
        };
        let Some(policy) = policy else {
            return json!({ "pass": false, "summary": format!("unknown policy '{p_str}'") });
        };
        let claim = VerificationClaim {
            kem_suite: info.kem_suite_id,
            signature_suites: info.signature_suites.clone(),
            has_psk: info.has_psk,
            ..Default::default()
        };
        match policy.evaluate(&claim, 0) {
            Ok(v) => json!({ "pass": true, "summary": v.summary }),
            Err(v) => json!({ "pass": false, "summary": v.to_string() }),
        }
    });

    let kids: Vec<String> = info.recipient_key_ids.iter().map(hex::encode).collect();
    let sig_suites: Vec<String> = info
        .signature_suites
        .iter()
        .map(|s| format!("0x{s:04x}"))
        .collect();
    let kind_label = match info.kind {
        EnvelopeKind::DetachedProof => "OENV DetachedProof (v1)",
        EnvelopeKind::SealedPayload => "OENV SealedPayload (v1)",
    };
    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "artifact_kind": kind_label,
            "bytes": raw.len(),
            "details": {
                "armored": info.armored,
                "kem_suite": info.kem_suite_id.map(|k| format!("0x{k:04x}")),
                "aead": info.aead_id.map(|a| format!("0x{a:04x}")),
                "chunk_size": info.chunk_size,
                "recipients": kids,
                "has_psk": info.has_psk,
                "has_sender_sig": info.has_sender_sig,
                "signature_suites": sig_suites,
                "context": String::from_utf8_lossy(&info.context),
            },
            "policy_verdict": policy_verdict,
        }),
    );
}

/// Scan compute phase, shared by the synchronous route and background jobs.
/// Returns the JSON payload (or an error status + message) without touching
/// the socket, so the job registry can store the result.
pub(crate) fn execute_scan(payload: &ScanBody) -> Result<Value, (u16, String)> {
    let target = payload.target.trim();
    if target.is_empty() {
        return Err((400, "target cannot be empty".to_string()));
    }
    let mode = payload.mode.as_deref().unwrap_or("workspace");
    if mode == "binary" {
        let p = crate::safe_external_path(target, "target")?;
        return match origin_app::engines::run_knife_binary_audit(&p) {
            Ok(knife) => {
                let shroud = origin_app::engines::run_shroud_binary_audit(&p).ok();
                Ok(json!({
                    "mode": "binary",
                    "target": knife.target,
                    "knife": knife,
                    "shroud": shroud,
                }))
            }
            Err(e) => Err((400, e)),
        };
    }
    let inspector = CryptoInspector::new();
    let (scan_res, hygiene_findings) = if mode == "endpoint" {
        // F-12: single resolution, screened for private/reserved ranges, then
        // the probe reuses the exact screened address (no resolve-then-rebind).
        let pinned = resolve_screened_endpoint(target).map_err(|e| (400, e))?;
        let r = inspector
            .scan_endpoint_at(pinned, target)
            .map_err(|e| (400, e.to_string()))?;
        (r, Vec::new())
    } else {
        let p = crate::safe_external_path(target, "target")?;
        let r = inspector
            .scan_path(&p)
            .map_err(|e| (400, e.to_string()))?;
        let hyg = hygiene::scan_workspace(&p).unwrap_or_default();
        (r, hyg)
    };

    let fmt = match payload.format.as_deref().unwrap_or("json") {
        "cbom" => Some(ReportFormat::Cbom),
        "sarif" => Some(ReportFormat::Sarif),
        "html" => Some(ReportFormat::Html),
        _ => None,
    };
    let rendered = fmt.map(|f| {
        String::from_utf8_lossy(&CryptoInspector::render_report(
            std::slice::from_ref(&scan_res),
            f,
        ))
        .into_owned()
    });

    Ok(json!({
        "mode": mode,
        "target": scan_res.target,
        "files_scanned": scan_res.files_scanned,
        "crypto_findings": scan_res.findings,
        "warnings": scan_res.warnings,
        "hygiene_findings": hygiene_findings,
        "rendered_report": rendered,
    }))
}

pub(crate) fn handle_scan(stream: &mut TcpStream, req: &ParsedHttpReq, runtime: &Arc<ShieldRuntime>) {
    let Ok(payload) = serde_json::from_slice::<ScanBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    // R-1: long scans run as background jobs so the UI can poll progress and
    // cancel; the synchronous path remains for API/back-compat callers.
    if payload.background {
        match crate::spawn_scan_job(runtime, payload) {
            Ok(id) => write_json_resp(stream, 200, "OK", &json!({ "job_id": id, "background": true })),
            Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
        }
        return;
    }
    match execute_scan(&payload) {
        Ok(v) => write_json_resp(stream, 200, "OK", &v),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_entropy(stream: &mut TcpStream, req: &ParsedHttpReq) {
    let Ok(payload) = serde_json::from_slice::<EntropyBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let data = if let Some(ref b) = payload.data_b64 {
        match b64.decode(b.trim().as_bytes()) {
            Ok(v) => v,
            Err(_) => {
                write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid base64 data" }));
                return;
            }
        }
    } else if let Some(ref t) = payload.text {
        t.as_bytes().to_vec()
    } else {
        Vec::new()
    };
    if data.is_empty() {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "provide text or data_b64 to inspect" }));
        return;
    }

    let stats = entropy::analyze(&data);
    let sm = structural::analyze(&data);
    let bits = (data.len().min(u32::MAX as usize / 8) as u32) * 8;
    let (_, stat_warn) = entropy::check_quality(&stats, bits);
    let (struct_ok, struct_warn) = structural::check_quality(&sm, bits);
    let all_constant = data.iter().all(|&b| b == data[0]);
    let mut warnings: Vec<String> = Vec::new();
    if all_constant {
        warnings.push("input is constant / all identical bytes".to_string());
    }
    warnings.extend(struct_warn);
    warnings.extend(stat_warn);

    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "bytes": data.len(),
            "bits": bits,
            "shannon": stats.shannon_entropy,
            "min_entropy": stats.min_entropy,
            "chi_squared_p": stats.chi_squared_p,
            "bit_balance": sm.bit.bit_balance,
            "longest_run": sm.bit.max_run_length,
            "byte_uniqueness": sm.byte.byte_uniqueness,
            "avg_avalanche": sm.block.avg_avalanche,
            "pass": !all_constant && struct_ok,
            "warnings": warnings,
        }),
    );
}

pub(crate) fn handle_notary_seal(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<NotarySealBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let target = match crate::safe_external_path(payload.target_path.trim(), "target_path") {
        Ok(p) => p,
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
    };
    let files = match notary_core::collect_files(std::slice::from_ref(&target)) {
        Ok(f) if !f.is_empty() => f,
        Ok(_) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": "no files found at target_path" }));
            return;
        }
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e }));
            return;
        }
    };

    let Some(res) = crate::with_human_id(runtime, |id| -> Result<Value, (u16, String)> {
        let seed = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Notary)
                .map_err(|e| (500, e.to_string()))?,
        );
        let ctx = payload
            .context
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("origin-shield-checkpoint");
        let sealed = notary_core::seal_checkpoint(&files, &seed, ctx)
            .map_err(|e| (500, e))?;
        let pubkey_json = notary_core::pubkey_bundle_json(&seed).map_err(|e| (500, e))?;
        let _ = notary_core::manifest_to_json(&files);
        let ts = now_unix_secs();
        let saved_name = format!("checkpoint-{ts}.json");
        let notary_dir = runtime.home.join("notary");
        let _ = fs::create_dir_all(&notary_dir);
        let record = json!({
            "saved_file": saved_name,
            "created_at": ts,
            "target_path": target.display().to_string(),
            "context": ctx,
            "file_count": sealed.files,
            "merkle_root_sha3": sealed.root_sha3_hex,
            "merkle_root_blake3": sealed.root_blake3_hex,
            "sealed_at_utc": sealed.sealed_at_utc,
            "checkpoint_json": sealed.checkpoint_json,
            "proof_armored": sealed.proof_armored,
            "pubkey_json": pubkey_json,
        });
        let saved_path = notary_dir.join(&saved_name);
        if let Ok(bytes) = serde_json::to_vec_pretty(&record) {
            let _ = write_atomic_0600(&saved_path, &bytes);
        }
        Ok(record)
    }) else {
        write_human_disabled(stream, "unlock vault first to seal Merkle notary checkpoints");
        return;
    };

    match res {
        Ok(val) => write_json_resp(stream, 200, "OK", &val),
        Err((code, msg)) => write_json_resp(stream, code, http_reason(code), &json!({ "error": msg })),
    }
}

pub(crate) fn handle_notary_verify(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<NotaryVerifyBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let target = match crate::safe_external_path(payload.target_path.trim(), "target_path") {
        Ok(p) => p,
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
    };
    let files = match notary_core::collect_files(std::slice::from_ref(&target)) {
        Ok(f) if !f.is_empty() => f,
        Ok(_) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": "no files found at target_path" }));
            return;
        }
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e }));
            return;
        }
    };

    let pub_json = if let Some(ref pj) = payload.pubkey_json {
        if !pj.trim().is_empty() {
            Ok(pj.clone())
        } else {
            derive_notary_pubkey_json(runtime)
        }
    } else {
        derive_notary_pubkey_json(runtime)
    };
    let pks = match pub_json.and_then(|j| notary_core::parse_pubkey_bundle(&j)) {
        Ok(p) => p,
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e }));
            return;
        }
    };

    match notary_core::verify_checkpoint(
        &files,
        &payload.checkpoint_json,
        &payload.proof_armored,
        &pks,
    ) {
        Ok(verdict) => write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "verified": true,
                "legs": verdict.legs,
                "files": verdict.files,
                "root_sha3_hex": verdict.root_sha3_hex,
                "root_blake3_hex": verdict.root_blake3_hex,
                "sealed_at_utc": verdict.sealed_at_utc,
                "context": verdict.context,
            }),
        ),
        Err(e) => write_json_resp(
            stream,
            200,
            "OK",
            &json!({
                "verified": false,
                "error": e,
            }),
        ),
    }
}

pub(crate) fn handle_notary_list(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let dir = runtime.home.join("notary");
    let mut checkpoints = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        let mut files: Vec<_> = entries
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        files.sort();
        files.reverse();
        for p in files.into_iter().take(25) {
            if let Ok(txt) = fs::read_to_string(&p) {
                if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                    checkpoints.push(val);
                }
            }
        }
    }
    write_json_resp(stream, 200, "OK", &json!({ "checkpoints": checkpoints }));
}

fn derive_notary_pubkey_json(runtime: &ShieldRuntime) -> Result<String, String> {
    if let Some(res) = crate::with_human_id(runtime, |id| {
        let seed = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Notary)
                .map_err(|e| e.to_string())?,
        );
        notary_core::pubkey_bundle_json(&seed)
    }) {
        return res;
    }
    Err("provide pubkey_json or unlock vault to verify against self notary identity".to_string())
}

pub(crate) fn _keep_kem_0001_constant() -> u16 {
    SUITE_KEM_X25519_SNTRUP761
}

/// Extract the host portion of a `host[:port]` endpoint string.
fn host_of(host_port: &str) -> &str {
    host_port
        .rsplit_once(':')
        .map(|(h, _)| h.trim_matches(['[', ']']))
        .unwrap_or(host_port)
        .trim()
}

/// SSRF guard + single-resolution for `POST /api/scan {mode:"endpoint"}`:
/// reject loopback, link-local, unique-local, and RFC1918 targets — by literal
/// address or by DNS resolution — returning the pinned resolved address so the
/// probe reuses the exact address that was screened (no resolve-then-rebind).
fn resolve_screened_endpoint(host_port: &str) -> Result<std::net::SocketAddr, String> {
    let host = host_of(host_port).to_ascii_lowercase();
    if host.is_empty() {
        return Err("endpoint target cannot be empty".to_string());
    }
    let is_forbidden_ip = |ip: std::net::IpAddr| match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64 // CGNAT 100.64/10
                || v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 2 // TEST-NET
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    };
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err(format!("refusing private/reserved endpoint '{host}'"));
        }
        return Ok(std::net::SocketAddr::new(
            ip,
            host_port.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(443),
        ));
    }
    // Hostname: resolve once, check every answer, return the first screened one.
    let mut addrs = (host.as_str(), 0u16)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve endpoint '{host}': {e}"))?;
    let mut pinned = None;
    for addr in addrs.by_ref() {
        if is_forbidden_ip(addr.ip()) {
            return Err(format!(
                "refusing endpoint '{host}' (resolves to private/reserved address)"
            ));
        }
        if pinned.is_none() {
            pinned = Some(addr);
        }
    }
    pinned.ok_or_else(|| format!("endpoint '{host}' did not resolve"))
}
