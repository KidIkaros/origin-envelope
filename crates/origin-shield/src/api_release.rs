// SPDX-License-Identifier: Apache-2.0

//! Release-root ceremony API — the GUI surface over `origin-notary-core`.
//!
//! The release root is deliberately independent of the vault: a standalone
//! passphrase-encrypted ORGB blob with its own custody. Routes are therefore
//! `Session`-authority with the passphrase as intrinsic authentication —
//! except `sign`, the irreversible public act, which is `Presence`-gated.
//! The blob lives at `$ORIGIN_HOME/release/root.blob` with its public bundle
//! beside it; verification never needs secrets.

use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use origin_notary_core as notary_core;
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{http_reason, write_atomic_0600, write_json_resp, ParsedHttpReq, ShieldRuntime};

fn release_dir(runtime: &ShieldRuntime) -> PathBuf {
    runtime.home.join("release")
}

fn blob_path(runtime: &ShieldRuntime) -> PathBuf {
    release_dir(runtime).join("root.blob")
}

fn pubkey_path(runtime: &ShieldRuntime) -> PathBuf {
    release_dir(runtime).join("root.pubkey.json")
}

fn fingerprint_from_pubkey(pubkey_text: &str) -> Result<String, String> {
    let pks = notary_core::parse_pubkey_bundle(pubkey_text)?;
    let ed = pks.ed448_pk.as_ref().ok_or("pubkey bundle missing ed448_pk")?;
    let slh = pks
        .slh_dsa_128s_pk
        .as_ref()
        .ok_or("pubkey bundle missing slh_dsa_128s_pk")?;
    Ok(notary_core::release_root_fingerprint(ed, slh))
}

fn write_keypair_files(runtime: &ShieldRuntime, seed: &[u8; 32], blob: &[u8]) -> Result<(), String> {
    let dir = release_dir(runtime);
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    write_atomic_0600(&blob_path(runtime), blob)?;
    let pubkey = notary_core::pubkey_bundle_json(seed)?;
    fs::write(pubkey_path(runtime), &pubkey)
        .map_err(|e| format!("cannot write public bundle: {e}"))?;
    Ok(())
}

fn parse_tier(tier: Option<&str>) -> Result<origin_crypto_sdk::prelude::MemoryTier, String> {
    notary_core::parse_tier(tier.unwrap_or("sovereign"))
}

#[derive(Deserialize)]
struct KeygenBody {
    passphrase: String,
    #[serde(default)]
    tier: Option<String>,
}

#[derive(Deserialize)]
struct PassphraseBody {
    passphrase: String,
}

#[derive(Deserialize)]
struct RecoverBody {
    phrase: String,
    passphrase: String,
    #[serde(default)]
    tier: Option<String>,
}

#[derive(Deserialize)]
struct SignBody {
    passphrase: String,
    manifest_path: String,
}

#[derive(Deserialize)]
struct VerifyBody {
    manifest_path: String,
    #[serde(default)]
    proof_path: Option<String>,
    #[serde(default)]
    files_dir: Option<String>,
    #[serde(default)]
    grant_path: Option<String>,
    #[serde(default)]
    op_pubkey_path: Option<String>,
    #[serde(default)]
    revocation_paths: Vec<String>,
}

pub(crate) fn handle_status(stream: &mut TcpStream, runtime: &Arc<ShieldRuntime>) {
    let blob = blob_path(runtime);
    let pubkey = pubkey_path(runtime);
    let initialized = blob.exists() && pubkey.exists();
    let (fingerprint, pubkey_error) = if pubkey.exists() {
        match fs::read_to_string(&pubkey)
            .map_err(|e| e.to_string())
            .and_then(|t| fingerprint_from_pubkey(&t))
        {
            Ok(fp) => (Some(fp), None),
            Err(e) => (None, Some(e)),
        }
    } else {
        (None, None)
    };
    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "initialized": initialized,
            "blob_path": blob.display().to_string(),
            "pubkey_path": pubkey.display().to_string(),
            "fingerprint": fingerprint,
            "pubkey_error": pubkey_error,
        }),
    );
}

pub(crate) fn handle_keygen(stream: &mut TcpStream, req: &ParsedHttpReq, runtime: &Arc<ShieldRuntime>) {
    if blob_path(runtime).exists() {
        write_json_resp(stream, 409, "Conflict", &json!({
            "error": "a release root already exists — export its phrase or remove it deliberately first"
        }));
        return;
    }
    let Ok(payload) = serde_json::from_slice::<KeygenBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let pw = Zeroizing::new(payload.passphrase);
    if pw.len() < 8 {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "passphrase must be at least 8 characters" }));
        return;
    }
    let res = (|| -> Result<Value, String> {
        let tier = parse_tier(payload.tier.as_deref())?;
        use rand::RngCore as _;
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(&mut seed[..]);
        let blob = notary_core::key_blob_from_seed(tier, &pw, &seed)?;
        write_keypair_files(runtime, &seed, &blob)?;
        let phrase = notary_core::seed_to_recovery_phrase(&seed)?;
        let (ed_pk, _) = notary_core::ed448_keypair_from(&seed)?;
        let (slh_pk, _) = notary_core::slh128s_keypair_from(&seed)?;
        let fp = notary_core::release_root_fingerprint(&ed_pk, &slh_pk);
        Ok(json!({
            "phrase": phrase.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            "fingerprint": fp,
            "blob_path": blob_path(runtime).display().to_string(),
            "pubkey_path": pubkey_path(runtime).display().to_string(),
        }))
    })();
    match res {
        Ok(v) => write_json_resp(stream, 200, "OK", &v),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

pub(crate) fn handle_export_phrase(stream: &mut TcpStream, req: &ParsedHttpReq, runtime: &Arc<ShieldRuntime>) {
    let Ok(payload) = serde_json::from_slice::<PassphraseBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let pw = Zeroizing::new(payload.passphrase);
    let res = (|| -> Result<Value, String> {
        let seed = Zeroizing::new(notary_core::load_seed(&blob_path(runtime), Some(&pw))?);
        let phrase = notary_core::seed_to_recovery_phrase(&seed)?;
        Ok(json!({ "phrase": phrase.iter().map(|c| c.to_string()).collect::<Vec<_>>() }))
    })();
    match res {
        Ok(v) => write_json_resp(stream, 200, "OK", &v),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

pub(crate) fn handle_recover(stream: &mut TcpStream, req: &ParsedHttpReq, runtime: &Arc<ShieldRuntime>) {
    if blob_path(runtime).exists() {
        write_json_resp(stream, 409, "Conflict", &json!({
            "error": "a release root already exists — refusing to overwrite it during recovery"
        }));
        return;
    }
    let Ok(payload) = serde_json::from_slice::<RecoverBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let pw = Zeroizing::new(payload.passphrase);
    if pw.len() < 8 {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "passphrase must be at least 8 characters" }));
        return;
    }
    let res = (|| -> Result<Value, String> {
        let tier = parse_tier(payload.tier.as_deref())?;
        let symbols: Vec<char> = payload.phrase.chars().filter(|c| !c.is_whitespace()).collect();
        let seed = Zeroizing::new(notary_core::recovery_phrase_to_seed(&symbols)?);
        let blob = notary_core::key_blob_from_seed(tier, &pw, &seed)?;
        write_keypair_files(runtime, &seed, &blob)?;
        let (ed_pk, _) = notary_core::ed448_keypair_from(&seed)?;
        let (slh_pk, _) = notary_core::slh128s_keypair_from(&seed)?;
        let fp = notary_core::release_root_fingerprint(&ed_pk, &slh_pk);
        Ok(json!({
            "fingerprint": fp,
            "verify_hint": "compare this fingerprint against the published root fingerprint before trusting the recovery",
        }))
    })();
    match res {
        Ok(v) => write_json_resp(stream, 200, "OK", &v),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

pub(crate) fn handle_sign(stream: &mut TcpStream, req: &ParsedHttpReq, runtime: &Arc<ShieldRuntime>) {
    let Ok(payload) = serde_json::from_slice::<SignBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let manifest = match crate::safe_external_path(payload.manifest_path.trim(), "manifest_path") {
        Ok(p) => p,
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
    };
    let pw = Zeroizing::new(payload.passphrase);
    let res = (|| -> Result<Value, String> {
        let bytes = fs::read(&manifest).map_err(|e| format!("cannot read manifest: {e}"))?;
        let seed = Zeroizing::new(notary_core::load_seed(&blob_path(runtime), Some(&pw))?);
        let mut rng = rand::thread_rng();
        let proof = notary_core::sign_release_manifest(&bytes, &seed, &mut rng)?;
        let proof_path = default_proof_path(&manifest);
        fs::write(&proof_path, &proof).map_err(|e| format!("cannot write proof: {e}"))?;
        Ok(json!({
            "proof_path": proof_path.display().to_string(),
            "manifest_path": manifest.display().to_string(),
        }))
    })();
    match res {
        Ok(v) => write_json_resp(stream, 200, "OK", &v),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

fn default_proof_path(manifest: &Path) -> PathBuf {
    let s = manifest.as_os_str().to_string_lossy();
    match s.strip_suffix(".json") {
        Some(stem) => PathBuf::from(format!("{stem}.osig")),
        None => PathBuf::from(format!("{s}.osig")),
    }
}

pub(crate) fn handle_verify(stream: &mut TcpStream, req: &ParsedHttpReq, runtime: &Arc<ShieldRuntime>) {
    let Ok(payload) = serde_json::from_slice::<VerifyBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let manifest = match crate::safe_external_path(payload.manifest_path.trim(), "manifest_path") {
        Ok(p) => p,
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
    };
    let res = (|| -> Result<Value, String> {
        let bytes = fs::read(&manifest).map_err(|e| format!("cannot read manifest: {e}"))?;
        let proof_path = payload
            .proof_path
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| default_proof_path(&manifest));
        let proof_text = fs::read_to_string(&proof_path)
            .map_err(|e| format!("cannot read proof {}: {e}", proof_path.display()))?;
        let pubkey_text = fs::read_to_string(pubkey_path(runtime))
            .map_err(|e| format!("cannot read public bundle: {e}"))?;
        let pks = notary_core::parse_pubkey_bundle(&pubkey_text)?;
        let mut chain_info = Value::Null;
        let verdict = if let Some(gp) = payload.grant_path.as_deref().map(str::trim).filter(|x| !x.is_empty()) {
            let gp = crate::safe_external_path(gp, "grant_path").map_err(|(_, m)| m)?;
            let op = payload.op_pubkey_path.as_deref().map(str::trim).filter(|x| !x.is_empty())
                .ok_or("chain verification requires op_pubkey_path")?;
            let op = crate::safe_external_path(op, "op_pubkey_path").map_err(|(_, m)| m)?;
            let grant_bytes = fs::read(&gp).map_err(|e| format!("cannot read grant: {e}"))?;
            let gs = gp.as_os_str().to_string_lossy();
            let gproof_path = match gs.strip_suffix(".json") {
                Some(stem) => PathBuf::from(format!("{stem}.osig")),
                None => PathBuf::from(format!("{gs}.osig")),
            };
            let grant_proof = fs::read_to_string(&gproof_path)
                .map_err(|e| format!("cannot read grant proof: {e}"))?;
            let op_text = fs::read_to_string(&op).map_err(|e| format!("cannot read operational pubkey: {e}"))?;
            let op_pks = notary_core::parse_pubkey_bundle(&op_text)?;
            let mut revs = Vec::new();
            for r in &payload.revocation_paths {
                let rp = crate::safe_external_path(r.trim(), "revocation_paths").map_err(|(_, m)| m)?;
                let rb = fs::read(&rp).map_err(|e| format!("cannot read revocation: {e}"))?;
                let rs = rp.as_os_str().to_string_lossy();
                let rproof_path = match rs.strip_suffix(".json") {
                    Some(stem) => PathBuf::from(format!("{stem}.osig")),
                    None => PathBuf::from(format!("{rs}.osig")),
                };
                let rt = fs::read_to_string(&rproof_path).map_err(|e| format!("cannot read revocation proof: {e}"))?;
                revs.push((rb, rt));
            }
            let rev_refs: Vec<(&[u8], &str)> = revs.iter().map(|(b, t)| (b.as_slice(), t.as_str())).collect();
            let cv = notary_core::verify_release_chain(
                &bytes, &proof_text, &op_pks, &grant_bytes, &grant_proof, &pks, &rev_refs,
            )?;
            chain_info = json!({
                "grant_id": cv.grant_id,
                "operational_key_fingerprint": cv.operational_key_fingerprint,
                "grant_expires_at_utc": cv.grant_expires_at_utc,
            });
            cv.release
        } else {
            notary_core::verify_release_manifest(&bytes, &proof_text, &pks)?
        };

        let mut artifacts = Vec::new();
        let mut drifted = 0u32;
        let mut missing = 0u32;
        if let Some(dir) = payload.files_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let dir = crate::safe_external_path(dir, "files_dir").map_err(|(_, m)| m)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| "manifest is not UTF-8")?;
            let parsed = notary_core::release_manifest_from_json(text)?;
            for artifact in &parsed.artifacts {
                let path = dir.join(&artifact.name);
                let status = if !path.is_file() {
                    missing += 1;
                    "missing"
                } else {
                    match notary_core::dual_digest_file(&path) {
                        Ok((size, sha3, blake3))
                            if size == artifact.size && sha3 == artifact.sha3 && blake3 == artifact.blake3 =>
                        {
                            "match"
                        }
                        _ => {
                            drifted += 1;
                            "drifted"
                        }
                    }
                };
                artifacts.push(json!({ "name": artifact.name, "status": status }));
            }
        }
        Ok(json!({
            "ok": drifted == 0 && missing == 0,
            "chain": chain_info,
            "legs": verdict.legs,
            "project": verdict.project,
            "version": verdict.version,
            "tag": verdict.tag,
            "released_at_utc": verdict.released_at_utc,
            "root_key_fingerprint": verdict.root_key_fingerprint,
            "artifact_count": verdict.artifacts,
            "artifacts": artifacts,
            "drifted": drifted,
            "missing": missing,
        }))
    })();
    match res {
        Ok(v) => write_json_resp(stream, 200, "OK", &v),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

#[derive(Deserialize)]
struct GrantIssueBody {
    passphrase: String,
    project: String,
    op_pubkey_path: String,
    not_before: String,
    expires: String,
}

#[derive(Deserialize)]
struct GrantVerifyBody {
    grant_path: String,
}

fn now_z() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn fingerprint_from_seed(seed: &[u8; 32]) -> Result<String, String> {
    let (ed_pk, _) = notary_core::ed448_keypair_from(seed)?;
    let (slh_pk, _) = notary_core::slh128s_keypair_from(seed)?;
    Ok(notary_core::release_root_fingerprint(&ed_pk, &slh_pk))
}

/// Root ceremony: issue a grant delegating release authority to an
/// operational key. Presence-gated — this is root-key use.
pub(crate) fn handle_grant_issue(stream: &mut TcpStream, req: &ParsedHttpReq, runtime: &Arc<ShieldRuntime>) {
    let Ok(payload) = serde_json::from_slice::<GrantIssueBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let op_path = match crate::safe_external_path(payload.op_pubkey_path.trim(), "op_pubkey_path") {
        Ok(p) => p,
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
    };
    let pw = Zeroizing::new(payload.passphrase);
    let res = (|| -> Result<Value, String> {
        let bundle = fs::read_to_string(&op_path).map_err(|e| format!("cannot read operational pubkey: {e}"))?;
        let op_pks = notary_core::parse_pubkey_bundle(&bundle)?;
        let ed = op_pks.ed448_pk.as_ref().ok_or("op bundle missing ed448_pk")?;
        let slh = op_pks.slh_dsa_128s_pk.as_ref().ok_or("op bundle missing slh_dsa_128s_pk")?;
        let op_fp = notary_core::release_root_fingerprint(ed, slh);
        let seed = Zeroizing::new(notary_core::load_seed(&blob_path(runtime), Some(&pw))?);
        let root_fp = fingerprint_from_seed(&seed)?;
        let issued = now_z();
        let grant = notary_core::build_release_grant(
            &payload.project, &root_fp, &op_fp, &issued, &payload.not_before, &payload.expires,
        )?;
        let json = notary_core::release_grant_to_json(&grant)?;
        let mut rng = rand::thread_rng();
        let proof = notary_core::sign_release_grant(json.as_bytes(), &seed, &mut rng)?;
        let dir = release_dir(runtime);
        let gid_short = &grant.grant_id[..16];
        let gpath = dir.join(format!("grant-{gid_short}.json"));
        fs::write(&gpath, &json).map_err(|e| format!("cannot write grant: {e}"))?;
        let ppath = dir.join(format!("grant-{gid_short}.osig"));
        fs::write(&ppath, &proof).map_err(|e| format!("cannot write proof: {e}"))?;
        Ok(json!({
            "grant_id": grant.grant_id,
            "operational_key_fingerprint": op_fp,
            "grant_path": gpath.display().to_string(),
            "proof_path": ppath.display().to_string(),
            "window": format!("{} .. {}", payload.not_before, payload.expires),
        }))
    })();
    match res {
        Ok(v) => write_json_resp(stream, 200, "OK", &v),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}

/// Verify a grant against the local root public bundle — no secrets needed.
pub(crate) fn handle_grant_verify(stream: &mut TcpStream, req: &ParsedHttpReq, runtime: &Arc<ShieldRuntime>) {
    let Ok(payload) = serde_json::from_slice::<GrantVerifyBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let grant_path = match crate::safe_external_path(payload.grant_path.trim(), "grant_path") {
        Ok(p) => p,
        Err((code, msg)) => {
            write_json_resp(stream, code, http_reason(code), &json!({ "error": msg }));
            return;
        }
    };
    let res = (|| -> Result<Value, String> {
        let bytes = fs::read(&grant_path).map_err(|e| format!("cannot read grant: {e}"))?;
        let s = grant_path.as_os_str().to_string_lossy();
        let proof_path = match s.strip_suffix(".json") {
            Some(stem) => PathBuf::from(format!("{stem}.osig")),
            None => PathBuf::from(format!("{s}.osig")),
        };
        let proof = fs::read_to_string(&proof_path).map_err(|e| format!("cannot read proof: {e}"))?;
        let pubkey_text = fs::read_to_string(pubkey_path(runtime))
            .map_err(|e| format!("cannot read public bundle: {e}"))?;
        let pks = notary_core::parse_pubkey_bundle(&pubkey_text)?;
        let g = notary_core::verify_release_grant(&bytes, &proof, &pks)?;
        Ok(json!({
            "ok": true,
            "grant_id": g.grant_id,
            "project": g.project,
            "operational_key_fingerprint": g.operational_key_fingerprint,
            "window": format!("{} .. {}", g.not_before_utc, g.expires_at_utc),
        }))
    })();
    match res {
        Ok(v) => write_json_resp(stream, 200, "OK", &v),
        Err(e) => write_json_resp(stream, 400, "Bad Request", &json!({ "error": e })),
    }
}
