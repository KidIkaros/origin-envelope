// SPDX-License-Identifier: Apache-2.0

//! HTTP API handlers for Flagship Suite Engines (`Arca`, `Vallum`, `Shroud`, `knife`)
//! and Air-Gapped RFC 6287 OCRA + 3-Family Key Ceremonies.

use std::io::Cursor;
use std::net::TcpStream;

use origin_app::bundle::PublicIdentityBundle;
use origin_app::engines::{
    probe_all_engines, run_arca_status, run_knife_binary_audit, run_shroud_binary_audit,
    run_shroud_verify, run_vallum_doctor,
};
use origin_app::ocra::{
    canonical_ceremony_transcript, compute_ocra_code, decode_custom_ocra_key,
    derive_vault_ocra_key, key_fingerprint_hex, mint_challenge, verify_ocra_code, OcraInputs,
    OcraSuite,
};
use origin_envelope::{
    inspect, sign_detached_archival, verify_detached_with_archival, ArchivalSignerKey,
    SigningIdentity, TrustPolicy as EnvelopePolicy,
};
use origin_guard::now_unix_secs;
use origin_identity::SubkeyDomain;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    http_reason, resolve_sender_keys_for_suites, with_human_id, write_human_disabled, write_json_resp,
    ParsedHttpReq, ShieldRuntime,
};

#[derive(Deserialize)]
struct ArcaStatusBody {
    #[serde(default)]
    arca_home: Option<String>,
}

#[derive(Deserialize)]
struct VallumDoctorBody {
    #[serde(default)]
    config_path: Option<String>,
}

#[derive(Deserialize)]
struct BinaryTargetBody {
    target_path: String,
}

#[derive(Deserialize)]
struct ShroudVerifyBody {
    manifest_path: String,
    suspect_path: String,
    #[serde(default)]
    public_mode: Option<bool>,
}

#[derive(Deserialize)]
struct OcraChallengeBody {
    #[serde(default)]
    suite: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    counter: Option<u64>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    include_timestamp: Option<bool>,
}

#[derive(Deserialize)]
struct OcraApproveBody {
    #[serde(default)]
    suite: Option<String>,
    challenge: String,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    counter: Option<u64>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    timestamp: Option<u64>,
    #[serde(default)]
    key_source: Option<String>,
    #[serde(default)]
    custom_key: Option<String>,
    #[serde(default)]
    custom_key_encoding: Option<String>,
    #[serde(default)]
    sign_proof: Option<bool>,
}

#[derive(Deserialize)]
struct OcraVerifyBody {
    #[serde(default)]
    suite: Option<String>,
    challenge: String,
    response_code: String,
    /// Optional trust-anchor pin (F-16): when provided, the ceremony key
    /// fingerprint must match (constant-time) or the verdict fails regardless
    /// of the OCRA code, so a caller-pasted `pubkey_json` cannot silently
    /// substitute a different key.
    #[serde(default)]
    expected_key_fingerprint: Option<String>,
    #[serde(default)]
    counter: Option<u64>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    timestamp: Option<u64>,
    #[serde(default)]
    key_source: Option<String>,
    #[serde(default)]
    custom_key: Option<String>,
    #[serde(default)]
    custom_key_encoding: Option<String>,
    #[serde(default)]
    ceremony_transcript: Option<String>,
    #[serde(default)]
    proof_armored: Option<String>,
    #[serde(default)]
    pubkey_json: Option<String>,
}

const DEFAULT_OCRA_SUITE: &str = "OCRA-1:HOTP-SHA256-8:QN08";
const OCRA_CEREMONY_CONTEXT: &[u8] = b"origin-ocra-ceremony-v1";

fn write_serializable<T: Serialize>(stream: &mut TcpStream, item: &T) {
    match serde_json::to_value(item) {
        Ok(val) => write_json_resp(stream, 200, "OK", &val),
        Err(e) => write_json_resp(
            stream,
            500,
            "Internal Server Error",
            &json!({ "error": e.to_string() }),
        ),
    }
}

pub(crate) fn handle_engines_status(stream: &mut TcpStream, runtime: &ShieldRuntime) {
    let ov = probe_all_engines(None, None);
    let bridge = with_human_id(runtime, |id| {
        let arca_fp = id
            .derive_signing_keys(SubkeyDomain::Arca)
            .ok()
            .map(|k| hex::encode(&k.hybrid.ed25519_pk().to_bytes()[..8]));
        let ocra_fp = derive_vault_ocra_key(id)
            .ok()
            .map(|k| key_fingerprint_hex(k.as_slice()));
        json!({
            "arca_bridge": {
                "domain": SubkeyDomain::Arca.as_label(),
                "fingerprint_hex": arca_fp,
                "ready": arca_fp.is_some(),
            },
            "ocra_ready": ocra_fp.is_some(),
            "ocra_key_fingerprint_hex": ocra_fp,
        })
    });

    let mut val = serde_json::to_value(&ov).unwrap_or_else(|_| json!({}));
    if let (Some(obj), Some(b)) = (val.as_object_mut(), bridge) {
        if let Some(b_obj) = b.as_object() {
            for (k, v) in b_obj {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
    write_json_resp(stream, 200, "OK", &val);
}

pub(crate) fn handle_arca_status(stream: &mut TcpStream, req: &ParsedHttpReq) {
    let arca_home = if req.body.is_empty() {
        None
    } else {
        let Ok(payload) = serde_json::from_slice::<ArcaStatusBody>(&req.body) else {
            write_json_resp(
                stream,
                400,
                "Bad Request",
                &json!({ "error": "invalid JSON body" }),
            );
            return;
        };
        payload
            .arca_home
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let arca_dir = match arca_home {
        Some(ref dir) => match crate::safe_external_path(dir, "arca_home") {
            Ok(p) => Some(p),
            Err((code, msg)) => {
                write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
                return;
            }
        },
        None => None,
    };
    let rep = run_arca_status(arca_dir.as_deref());
    write_serializable(stream, &rep);
}

pub(crate) fn handle_vallum_doctor(stream: &mut TcpStream, req: &ParsedHttpReq) {
    let config_path = if req.body.is_empty() {
        None
    } else {
        let Ok(payload) = serde_json::from_slice::<VallumDoctorBody>(&req.body) else {
            write_json_resp(
                stream,
                400,
                "Bad Request",
                &json!({ "error": "invalid JSON body" }),
            );
            return;
        };
        payload
            .config_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let cfg_file = match config_path {
        Some(ref path) => match crate::safe_external_path(path, "config_path") {
            Ok(p) => Some(p),
            Err((code, msg)) => {
                write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
                return;
            }
        },
        None => None,
    };
    let rep = run_vallum_doctor(cfg_file.as_deref());
    write_serializable(stream, &rep);
}

/// Parse + confine a mandatory path argument, writing the error and returning
/// `None` (caller returns) on failure.
fn confined_arg(
    stream: &mut TcpStream,
    raw: &str,
    what: &str,
) -> Option<std::path::PathBuf> {
    match crate::safe_external_path(raw, what) {
        Ok(p) => Some(p),
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            None
        }
    }
}

pub(crate) fn handle_knife_audit(stream: &mut TcpStream, req: &ParsedHttpReq) {
    let Ok(payload) = serde_json::from_slice::<BinaryTargetBody>(&req.body) else {
        write_json_resp(
            stream,
            400,
            "Bad Request",
            &json!({ "error": "invalid JSON body" }),
        );
        return;
    };
    let target = payload.target_path.trim();
    if target.is_empty() {
        write_json_resp(
            stream,
            400,
            "Bad Request",
            &json!({ "error": "target_path cannot be empty" }),
        );
        return;
    }
    let Some(target) = confined_arg(stream, target, "target_path") else {
        return;
    };
    match run_knife_binary_audit(&target) {
        Ok(rep) => write_serializable(stream, &rep),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

pub(crate) fn handle_shroud_audit(stream: &mut TcpStream, req: &ParsedHttpReq) {
    let Ok(payload) = serde_json::from_slice::<BinaryTargetBody>(&req.body) else {
        write_json_resp(
            stream,
            400,
            "Bad Request",
            &json!({ "error": "invalid JSON body" }),
        );
        return;
    };
    let target = payload.target_path.trim();
    if target.is_empty() {
        write_json_resp(
            stream,
            400,
            "Bad Request",
            &json!({ "error": "target_path cannot be empty" }),
        );
        return;
    }
    let Some(target) = confined_arg(stream, target, "target_path") else {
        return;
    };
    match run_shroud_binary_audit(&target) {
        Ok(rep) => write_serializable(stream, &rep),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

pub(crate) fn handle_shroud_verify(stream: &mut TcpStream, req: &ParsedHttpReq) {
    let Ok(payload) = serde_json::from_slice::<ShroudVerifyBody>(&req.body) else {
        write_json_resp(
            stream,
            400,
            "Bad Request",
            &json!({ "error": "invalid JSON body" }),
        );
        return;
    };
    let manifest = payload.manifest_path.trim();
    let suspect = payload.suspect_path.trim();
    if manifest.is_empty() || suspect.is_empty() {
        write_json_resp(
            stream,
            400,
            "Bad Request",
            &json!({ "error": "manifest_path and suspect_path are required" }),
        );
        return;
    }
    let (Some(manifest), Some(suspect)) = (
        confined_arg(stream, manifest, "manifest_path"),
        confined_arg(stream, suspect, "suspect_path"),
    ) else {
        return;
    };
    match run_shroud_verify(
        &manifest,
        &suspect,
        payload.public_mode.unwrap_or(false),
    ) {
        Ok(rep) => write_serializable(stream, &rep),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

pub(crate) fn handle_ocra_challenge(stream: &mut TcpStream, req: &ParsedHttpReq) {
    let payload: OcraChallengeBody = if req.body.is_empty() {
        OcraChallengeBody {
            suite: None,
            action: None,
            counter: None,
            session: None,
            include_timestamp: None,
        }
    } else {
        let Ok(p) = serde_json::from_slice::<OcraChallengeBody>(&req.body) else {
            write_json_resp(
                stream,
                400,
                "Bad Request",
                &json!({ "error": "invalid JSON body" }),
            );
            return;
        };
        p
    };

    let suite_raw = payload
        .suite
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_OCRA_SUITE);
    let suite = match OcraSuite::parse(suite_raw) {
        Ok(s) => s,
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e }));
            return;
        }
    };
    let challenge = mint_challenge(&suite);
    let action = payload
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Approve Sovereign Action");
    let counter = payload.counter.unwrap_or(0);
    let session = payload.session.as_deref().unwrap_or("");
    let include_ts = payload.include_timestamp.unwrap_or(suite.has_timestamp);
    let timestamp = if include_ts {
        Some(now_unix_secs() / 60)
    } else {
        None
    };
    let ceremony_transcript = canonical_ceremony_transcript(
        &suite.suite_string,
        action,
        &challenge,
        counter,
        session,
        timestamp,
    );
    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "suite": suite.suite_string,
            "digits": suite.digits,
            "challenge": challenge,
            "counter": counter,
            "session": session,
            "timestamp": timestamp,
            "action": action,
            "ceremony_transcript": ceremony_transcript,
        }),
    );
}

fn resolve_ocra_key_bytes(
    runtime: &ShieldRuntime,
    key_source: &str,
    custom_key: Option<&str>,
    custom_enc: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, (u16, String)> {
    if key_source == "custom" {
        let raw = custom_key.unwrap_or("");
        let enc = custom_enc.unwrap_or("utf8");
        decode_custom_ocra_key(raw, enc).map_err(|e| (400, e))
    } else {
        with_human_id(runtime, |id| {
            derive_vault_ocra_key(id)
                .map(|k| Zeroizing::new(k.to_vec()))
                .map_err(|e| (500, e))
        })
        .ok_or_else(|| {
            (
                403,
                "unlock vault first to use vault-derived OCRA ceremony key".to_string(),
            )
        })?
    }
}

pub(crate) fn handle_ocra_approve(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<OcraApproveBody>(&req.body) else {
        write_json_resp(
            stream,
            400,
            "Bad Request",
            &json!({ "error": "invalid JSON body" }),
        );
        return;
    };
    let suite_raw = payload
        .suite
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_OCRA_SUITE);
    let suite = match OcraSuite::parse(suite_raw) {
        Ok(s) => s,
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e }));
            return;
        }
    };

    let key_source = payload
        .key_source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("vault");
    let key = match resolve_ocra_key_bytes(
        runtime,
        key_source,
        payload.custom_key.as_deref(),
        payload.custom_key_encoding.as_deref(),
    ) {
        Ok(k) => k,
        Err((403, msg)) => {
            write_human_disabled(stream, &msg);
            return;
        }
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
    };

    let counter = payload.counter.unwrap_or(0);
    let session = payload.session.as_deref().unwrap_or("");
    let resp = match compute_ocra_code(
        key.as_slice(),
        &suite,
        OcraInputs {
            challenge: payload.challenge.trim(),
            counter,
            password: payload.password.as_deref(),
            session,
            timestamp: payload.timestamp,
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e }));
            return;
        }
    };

    let action = payload
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Approve Sovereign Action");
    let transcript = canonical_ceremony_transcript(
        &suite.suite_string,
        action,
        payload.challenge.trim(),
        counter,
        session,
        payload.timestamp,
    );

    let want_sig = payload.sign_proof.unwrap_or(true);
    let mut proof_armored: Option<String> = None;
    let mut pubkey_json: Option<String> = None;
    if want_sig {
        if let Some(res) = with_human_id(runtime, |id| -> Result<(String, String), String> {
            let notary_seed = Zeroizing::new(
                id.derive_domain_seed(SubkeyDomain::Notary)
                    .map_err(|e| e.to_string())?,
            );
            let signing_id =
                SigningIdentity::from_seed(&notary_seed, &SubkeyDomain::Notary.as_label())
                    .map_err(|e| e.to_string())?;
            let keys = id
                .derive_signing_keys(SubkeyDomain::Notary)
                .map_err(|e| e.to_string())?;
            let proof = sign_detached_archival(
                &mut Cursor::new(transcript.as_bytes()),
                &signing_id,
                Some(ArchivalSignerKey::Slh128f(&keys.slh_128f_sk)),
                OCRA_CEREMONY_CONTEXT,
                true,
            )
            .map_err(|e| e.to_string())?;
            let armored = String::from_utf8(proof).map_err(|e| e.to_string())?;
            let pub_bundle = PublicIdentityBundle::from_identity(id)?;
            let pub_str = serde_json::to_string(&pub_bundle).map_err(|e| e.to_string())?;
            Ok((armored, pub_str))
        }) {
            match res {
                Ok((p, pj)) => {
                    proof_armored = Some(p);
                    pubkey_json = Some(pj);
                }
                Err(e) => {
                    write_json_resp(stream, 500, "Internal Server Error", &json!({ "error": e }));
                    return;
                }
            }
        }
    }

    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "suite": suite.suite_string,
            "challenge": payload.challenge.trim(),
            "ocra_code": resp.format_code(),
            "digits": suite.digits,
            "key_source": key_source,
            "key_fingerprint_hex": key_fingerprint_hex(key.as_slice()),
            "counter": counter,
            "session": session,
            "timestamp": payload.timestamp,
            "action": action,
            "ceremony_transcript": transcript,
            "proof_armored": proof_armored,
            "pubkey_json": pubkey_json,
        }),
    );
}

pub(crate) fn handle_ocra_verify(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &ShieldRuntime,
) {
    let Ok(payload) = serde_json::from_slice::<OcraVerifyBody>(&req.body) else {
        write_json_resp(
            stream,
            400,
            "Bad Request",
            &json!({ "error": "invalid JSON body" }),
        );
        return;
    };
    let suite_raw = payload
        .suite
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_OCRA_SUITE);
    let suite = match OcraSuite::parse(suite_raw) {
        Ok(s) => s,
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e }));
            return;
        }
    };

    let key_source = payload
        .key_source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("vault");
    let key = match resolve_ocra_key_bytes(
        runtime,
        key_source,
        payload.custom_key.as_deref(),
        payload.custom_key_encoding.as_deref(),
    ) {
        Ok(k) => k,
        Err((403, msg)) => {
            write_human_disabled(stream, &msg);
            return;
        }
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
    };

    let counter = payload.counter.unwrap_or(0);
    let session = payload.session.as_deref().unwrap_or("");
    let ocra_valid = match verify_ocra_code(
        key.as_slice(),
        &suite,
        OcraInputs {
            challenge: payload.challenge.trim(),
            counter,
            password: payload.password.as_deref(),
            session,
            timestamp: payload.timestamp,
        },
        payload.response_code.trim(),
    ) {
        Ok(v) => v,
        Err(e) => {
            write_json_resp(stream, 400, "Bad Request", &json!({ "error": e }));
            return;
        }
    };

    let mut signature_valid: Option<bool> = None;
    let mut signature_legs: Vec<&'static str> = Vec::new();
    let mut signature_error: Option<String> = None;

    // F-16: constant-time fingerprint pin over the ceremony key.
    let computed_fp = key_fingerprint_hex(key.as_slice());
    if let Some(ref expected) = payload.expected_key_fingerprint {
        let expected_trim = expected.trim();
        let pin_ok = expected_trim.len() == computed_fp.len()
            && bool::from(expected_trim.as_bytes().ct_eq(computed_fp.as_bytes()));
        if !pin_ok {
            let summary = "OCRA verification failed: pinned key fingerprint does not match the ceremony key".to_string();
            write_json_resp(
                stream,
                200,
                "OK",
                &json!({
                    "ocra_valid": false,
                    "signature_valid": signature_valid,
                    "signature_legs": signature_legs,
                    "signature_error": signature_error,
                    "overall_pass": false,
                    "summary": summary,
                    "key_fingerprint_hex": computed_fp,
                }),
            );
            return;
        }
    }

    let transcript = payload.ceremony_transcript.as_deref().map(str::trim).unwrap_or("");
    let proof_armored = payload.proof_armored.as_deref().map(str::trim).unwrap_or("");
    if !transcript.is_empty() && !proof_armored.is_empty() {
        let signer_target = payload
            .pubkey_json
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("self");
        let guard = runtime.human_id.read().ok();
        let id_ref = guard.as_ref().and_then(|g| g.as_ref());
        let proof_suites = inspect(proof_armored.as_bytes())
            .map(|info| info.signature_suites)
            .unwrap_or_default();
        match resolve_sender_keys_for_suites(&runtime.home, id_ref, signer_target, &proof_suites) {
            Ok(pks) => match verify_detached_with_archival(
                &mut Cursor::new(transcript.as_bytes()),
                proof_armored.as_bytes(),
                OCRA_CEREMONY_CONTEXT,
                EnvelopePolicy::ArchivalRoot,
                &pks,
            ) {
                Ok(md) => {
                    signature_valid = Some(true);
                    signature_legs = md.legs.iter().map(|l| l.name()).collect();
                }
                Err(e) => {
                    signature_valid = Some(false);
                    signature_error = Some(e.to_string());
                }
            },
            Err(e) => {
                signature_valid = Some(false);
                signature_error = Some(e);
            }
        }
    }

    let overall_pass = ocra_valid && signature_valid.unwrap_or(true);
    let summary = match (ocra_valid, signature_valid) {
        (true, Some(true)) => format!(
            "OCRA code & 3-family proof verified ({})",
            signature_legs.join(" + ")
        ),
        (true, None) => "Constant-time OCRA code verified (no attached .osig proof)".to_string(),
        (false, Some(true)) => {
            "OCRA response mismatch (3-family signature intact — wrong code/counter/key)".to_string()
        }
        (false, _) => "OCRA verification failed (constant-time mismatch)".to_string(),
        (true, Some(false)) => format!(
            "OCRA code matched, but 3-family .osig proof failed: {}",
            signature_error.as_deref().unwrap_or("invalid signature")
        ),
    };

    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "ocra_valid": ocra_valid,
            "signature_valid": signature_valid,
            "signature_legs": signature_legs,
            "signature_error": signature_error,
            "overall_pass": overall_pass,
            "summary": summary,
            "key_fingerprint_hex": computed_fp,
        }),
    );
}
