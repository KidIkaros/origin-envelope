//! # origin-notary-core
//!
//! The single definition of every origin-notary artifact: manifests,
//! checkpoints, proofs, public-key bundles, inclusion receipts, and key
//! loading. Both the `origin-notary` CLI and every verification surface
//! (WASM drop-zone included) compile **this** crate — there is no second
//! implementation of "what a valid receipt means" to drift out of sync.
//!
//! Terminal I/O, prompting, and process exit live in the CLI; everything
//! here is pure (fs reads only where a path is the input).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
#[cfg(feature = "fs")]
use std::fs;
#[cfg(feature = "fs")]
use std::io::Read;
#[cfg(feature = "fs")]
use std::path::{Path, PathBuf};

use blake3::Hasher as Blake3;
use origin_crypto_sdk::pqc::slhdsa;
use origin_crypto_sdk::prelude::MemoryTier;
use sha3::{Digest, Sha3_256};

use origin_envelope::{SigningIdentity, SignerPublicKeys, TrustPolicy};

pub const SLH_DERIVATION_DOMAIN: &[u8] = b"origin-notary-slh-v1";
pub const MANIFEST_FORMAT: &str = "origin-notary-manifest-v1";
pub const CHECKPOINT_FORMAT: &str = "origin-notary-checkpoint-v1";
pub const PUBKEY_FORMAT: &str = "origin-notary-pubkey-v1";
pub const RECEIPT_FORMAT: &str = "origin-notary-receipt-v1";
pub const NOTARY_DOMAIN: &str = "origin-notary";
pub const PASSPHRASE_ENV: &str = "ORIGIN_NOTARY_PASSPHRASE";

// ── Manifest ─────────────────────────────────────────────────────────────

/// One recorded file: path (as recorded), size, and both content digests.
#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub sha3: [u8; 32],
    pub blake3: [u8; 32],
}

/// Stream a file once through both digesters. Returns (size, sha3, blake3).
#[cfg(feature = "fs")]
pub fn dual_digest_file(path: &Path) -> Result<(u64, [u8; 32], [u8; 32]), String> {
    let mut f = fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut sha3 = Sha3_256::new();
    let mut blake = Blake3::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        sha3.update(&buf[..n]);
        blake.update(&buf[..n]);
        size += n as u64;
    }
    Ok((size, sha3.finalize().into(), blake.finalize().into()))
}

/// Walk files/directories into a deterministic (path-sorted) manifest map.
#[cfg(feature = "fs")]
pub fn collect_files(paths: &[PathBuf]) -> Result<BTreeMap<String, FileEntry>, String> {
    let mut map = BTreeMap::new();
    for p in paths {
        if p.is_file() {
            insert_file(&mut map, p, p)?;
        } else if p.is_dir() {
            for entry in walkdir::WalkDir::new(p).into_iter().filter_map(|e| e.ok()) {
                if entry.file_type().is_file() {
                    insert_file(&mut map, entry.path(), p)?;
                }
            }
        } else {
            return Err(format!("{} is not a file or directory", p.display()));
        }
    }
    Ok(map)
}

#[cfg(feature = "fs")]
fn insert_file(
    map: &mut BTreeMap<String, FileEntry>,
    path: &Path,
    root: &Path,
) -> Result<(), String> {
    let mut rel = path.strip_prefix(root).unwrap_or(path).to_string_lossy().into_owned();
    if rel.is_empty() {
        // Recording a bare file: the path equals the root, so use its name.
        rel = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    let (size, sha3, blake) = dual_digest_file(path)?;
    map.insert(rel.clone(), FileEntry { path: rel, size, sha3, blake3: blake });
    Ok(())
}

/// Canonical manifest JSON (deterministic key order; constructed, never
/// re-serialized through maps).
pub fn manifest_to_json(files: &BTreeMap<String, FileEntry>) -> String {
    let mut s = String::from("{\"format\":\"");
    s.push_str(MANIFEST_FORMAT);
    s.push_str("\",\"files\":[");
    for (i, e) in files.values().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(
            s,
            "{{\"path\":{},\"size\":{},\"sha3_256\":\"{}\",\"blake3\":\"{}\"}}",
            json_str(&e.path),
            e.size,
            hex::encode(e.sha3),
            hex::encode(e.blake3)
        );
    }
    s.push_str("]}");
    s
}

pub fn manifest_from_json(text: &str) -> Result<BTreeMap<String, FileEntry>, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("manifest is not valid JSON: {e}"))?;
    if v["format"] != MANIFEST_FORMAT {
        return Err("manifest format tag mismatch".into());
    }
    let arr = v["files"].as_array().ok_or("manifest has no files array")?;
    let mut map = BTreeMap::new();
    for f in arr {
        let path = f["path"].as_str().ok_or("manifest entry missing path")?.to_string();
        let size = f["size"].as_u64().ok_or("manifest entry missing size")?;
        let sha3 = hex_decode32(f["sha3_256"].as_str().ok_or("missing sha3_256")?, "sha3_256")?;
        let blake = hex_decode32(f["blake3"].as_str().ok_or("missing blake3")?, "blake3")?;
        map.insert(path.clone(), FileEntry { path, size, sha3, blake3: blake });
    }
    Ok(map)
}

pub fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
}

fn hex_decode32(s: &str, field: &str) -> Result<[u8; 32], String> {
    let b = hex::decode(s).map_err(|_| format!("{field} is not hex"))?;
    b.try_into().map_err(|_| format!("{field} is not 32 bytes"))
}

// ── Dual-hash Merkle tree ────────────────────────────────────────────────

/// A tree node: both digest families of the subtree it commits to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node {
    pub sha3: [u8; 32],
    pub blake: [u8; 32],
}

/// Leaf: domain-separated (0x00) from internal nodes (0x01) so a leaf can
/// never be confused with a subtree commitment. Size is bound — receipt
/// metadata cannot be tampered independently of content.
pub fn leaf_node(e: &FileEntry) -> Node {
    let mut b = Vec::with_capacity(1 + 8 + 64 + e.path.len());
    b.push(0x00);
    b.extend_from_slice(&e.size.to_be_bytes());
    b.extend_from_slice(&e.sha3);
    b.extend_from_slice(&e.blake3);
    b.extend_from_slice(e.path.as_bytes());
    Node { sha3: Sha3_256::digest(&b).into(), blake: *Blake3::new().update(&b).finalize().as_bytes() }
}

fn internal_node(left: &Node, right: &Node) -> Node {
    let mut b = Vec::with_capacity(1 + 128);
    b.push(0x01);
    b.extend_from_slice(&left.sha3);
    b.extend_from_slice(&left.blake);
    b.extend_from_slice(&right.sha3);
    b.extend_from_slice(&right.blake);
    Node { sha3: Sha3_256::digest(&b).into(), blake: *Blake3::new().update(&b).finalize().as_bytes() }
}

pub fn merkle_root(files: &BTreeMap<String, FileEntry>) -> Result<Node, String> {
    build_tree(files).map(|(root, _)| root)
}

/// One step on a leaf's path to the root: the sibling node and which side
/// it sits on relative to the current node.
#[derive(Debug, Clone)]
pub struct MerkleStep {
    pub sibling: Node,
    /// true = sibling is the RIGHT operand (current node is left).
    pub sibling_is_right: bool,
}

/// Build the tree, returning the root and, for each manifest leaf (in
/// sorted file order), its inclusion path.
pub fn build_tree(
    files: &BTreeMap<String, FileEntry>,
) -> Result<(Node, Vec<Vec<MerkleStep>>), String> {
    if files.is_empty() {
        return Err("refusing to seal an empty manifest".into());
    }
    let mut level: Vec<Node> = files.values().map(leaf_node).collect();
    // carry[node]: leaves (original index + steps so far) grouped under that
    // node. Every leaf under a node takes that node's sibling as its next
    // step when the node is folded upward.
    let mut carry: Vec<Vec<(usize, Vec<MerkleStep>)>> =
        level.iter().enumerate().map(|(i, _)| vec![(i, Vec::new())]).collect();

    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap());
            carry.push(Vec::new()); // duplicated node carries no original leaves
        }
        let mut next_level = Vec::with_capacity(level.len() / 2);
        let mut next_carry = Vec::with_capacity(level.len() / 2);
        for (j, pair) in level.chunks(2).enumerate() {
            next_level.push(internal_node(&pair[0], &pair[1]));
            let mut merged: Vec<(usize, Vec<MerkleStep>)> = carry[2 * j].clone();
            for (_, steps) in merged.iter_mut() {
                steps.push(MerkleStep { sibling: pair[1], sibling_is_right: true });
            }
            if 2 * j + 1 < level.len() {
                for (idx, steps) in carry[2 * j + 1].clone() {
                    let mut steps = steps;
                    steps.push(MerkleStep { sibling: pair[0], sibling_is_right: false });
                    merged.push((idx, steps));
                }
            }
            next_carry.push(merged);
        }
        level = next_level;
        carry = next_carry;
    }

    let mut paths = vec![Vec::new(); files.len()];
    if let Some(entries) = carry.first() {
        for (idx, steps) in entries {
            if *idx < paths.len() {
                paths[*idx] = steps.clone();
            }
        }
    }
    Ok((level[0], paths))
}

/// Fold a leaf and its sibling path up to the root.
pub fn fold_path(mut node: Node, steps: &[MerkleStep]) -> Node {
    for step in steps {
        node = if step.sibling_is_right {
            internal_node(&node, &step.sibling)
        } else {
            internal_node(&step.sibling, &node)
        };
    }
    node
}

// ── Keys ─────────────────────────────────────────────────────────────────

/// Load the 32-byte seed from a key file. Two formats:
/// - ORGB v2 encrypted blob (from `keygen`) — requires a passphrase.
/// - Legacy raw 64-hex-char seed file — deprecated; callers should surface
///   the warning (this crate stays I/O-pure and prompt-free).
///
/// Passphrase resolution order: `passphrase_file` → `ORIGIN_NOTARY_PASSPHRASE`
/// env → (None; the caller prompts if it can).
#[cfg(feature = "fs")]
pub fn load_seed_from_file(
    key: &Path,
    passphrase_file: Option<&Path>,
) -> Result<[u8; 32], String> {
    let passphrase = resolve_passphrase(passphrase_file)?;
    load_seed(key, passphrase.as_deref())
}

/// Load the seed with an explicit passphrase value (already resolved from
/// file/env/prompt by the caller).
#[cfg(feature = "fs")]
pub fn load_seed(key: &Path, passphrase: Option<&str>) -> Result<[u8; 32], String> {
    let raw = fs::read(key).map_err(|e| format!("cannot read key: {e}"))?;
    if raw.len() >= 4 && &raw[..4] == b"ORGB" {
        let passphrase = passphrase
            .ok_or("encrypted key requires a passphrase (--passphrase-file, ORIGIN_NOTARY_PASSPHRASE, or interactive prompt)")?;
        origin_crypto_sdk::blob::recover_seed(&raw, passphrase.as_bytes(), MemoryTier::Standard)
            .map_err(|_| "could not open the encrypted key: wrong passphrase or corrupted blob".to_string())
    } else {
        let text = String::from_utf8(raw).map_err(|_| "key file is not UTF-8".to_string())?;
        let bytes = hex::decode(text.trim()).map_err(|_| "key file is not hex".to_string())?;
        bytes.try_into().map_err(|_| "key must be exactly 64 hex chars (32 bytes)".to_string())
    }
}

/// Is this key file an encrypted blob (i.e. will it need a passphrase)?
#[cfg(feature = "fs")]
pub fn is_encrypted_blob(key: &Path) -> Result<bool, String> {
    let head = fs::read(key).map_err(|e| format!("cannot read key: {e}"))?;
    Ok(head.len() >= 4 && &head[..4] == b"ORGB")
}

/// Resolve a passphrase: file → env → None (caller prompts if it can).
#[cfg(feature = "fs")]
pub fn resolve_passphrase(passphrase_file: Option<&Path>) -> Result<Option<String>, String> {
    if let Some(p) = passphrase_file {
        let text = fs::read_to_string(p).map_err(|e| format!("cannot read passphrase file: {e}"))?;
        return Ok(Some(text.trim_end_matches(['\n', '\r']).to_string()));
    }
    if let Ok(env_pw) = std::env::var(PASSPHRASE_ENV) {
        if !env_pw.is_empty() {
            return Ok(Some(env_pw));
        }
    }
    Ok(None)
}

pub fn parse_tier(s: &str) -> Result<MemoryTier, String> {
    match s {
        "nano" => Ok(MemoryTier::Nano),
        "standard" => Ok(MemoryTier::Standard),
        "sovereign" => Ok(MemoryTier::Sovereign),
        other => Err(format!("unknown tier '{other}' (nano | standard | sovereign)")),
    }
}

/// Create a new encrypted key blob (ORGB v2) with a fresh random seed.
pub fn new_key_blob(tier: MemoryTier, passphrase: &str) -> Result<Vec<u8>, String> {
    origin_crypto_sdk::blob::create_blob(passphrase.as_bytes(), tier, None)
        .map_err(|e| format!("key generation failed: {e:?}"))
}

/// Deterministically derive the SLH-DSA subkey from the master seed so one
/// key controls both signature families (no second key to back up).
pub fn slh_keypair_from(
    seed: &[u8; 32],
) -> Result<(slhdsa::SlhDsaPublicKey, slhdsa::SlhDsaPrivateKey), String> {
    let mut h = Blake3::new();
    h.update(SLH_DERIVATION_DOMAIN);
    h.update(seed);
    let sub = *h.finalize().as_bytes();
    slhdsa::generate_keypair_from_seed(&sub).map_err(|e| format!("SLH-DSA keygen: {e:?}"))
}

/// The identity derivation domain used for all notary keys.
pub const fn signing_domain() -> &'static str {
    NOTARY_DOMAIN
}

/// Build the public-key bundle JSON for a seed. Contains NO secret material.
pub fn pubkey_bundle_json(seed: &[u8; 32]) -> Result<String, String> {
    let identity = SigningIdentity::from_seed(seed, signing_domain())
        .map_err(|e| format!("identity: {e}"))?;
    let (slh_pk, _sk) = slh_keypair_from(seed)?;
    Ok(format!(
        "{{\"format\":\"{PUBKEY_FORMAT}\",\"domain\":\"{NOTARY_DOMAIN}\",\"ed25519_pk\":\"{}\",\"falcon1024_pk\":\"{}\",\"slh_dsa_pk\":\"{}\"}}",
        hex::encode(identity.ed25519_pk()),
        hex::encode(identity.falcon_pk()),
        hex::encode(slh_pk.as_bytes()),
    ))
}

/// Load `SignerPublicKeys` from a key file or a public bundle file.
/// Exactly one must be present.
#[cfg(feature = "fs")]
pub fn load_signer_pks(
    key: Option<&Path>,
    passphrase_file: Option<&Path>,
    pubkey: Option<&Path>,
) -> Result<SignerPublicKeys, String> {
    match (key, pubkey) {
        (Some(k), None) => {
            let seed = load_seed_from_file(k, passphrase_file)?;
            let identity = SigningIdentity::from_seed(&seed, signing_domain())
                .map_err(|e| format!("identity: {e}"))?;
            let (slh_pk, _sk) = slh_keypair_from(&seed)?;
            Ok(SignerPublicKeys::from_identity(&identity).with_slh_pk(slh_pk))
        }
        (None, Some(p)) => {
            let text = fs::read_to_string(p).map_err(|e| format!("cannot read pubkey bundle: {e}"))?;
            parse_pubkey_bundle(&text)
        }
        _ => Err("provide exactly one of --key or --pubkey".into()),
    }
}

pub fn parse_pubkey_bundle(text: &str) -> Result<SignerPublicKeys, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("pubkey bundle is not valid JSON: {e}"))?;
    if v["format"] != PUBKEY_FORMAT {
        return Err("pubkey bundle format tag mismatch".into());
    }
    let ed = hex::decode(v["ed25519_pk"].as_str().ok_or("missing ed25519_pk")?)
        .map_err(|_| "ed25519_pk is not hex")?;
    let ed_pk: [u8; 32] = ed.try_into().map_err(|_| "ed25519_pk is not 32 bytes")?;
    let falcon = hex::decode(v["falcon1024_pk"].as_str().ok_or("missing falcon1024_pk")?)
        .map_err(|_| "falcon1024_pk is not hex")?;
    let slh = hex::decode(v["slh_dsa_pk"].as_str().ok_or("missing slh_dsa_pk")?)
        .map_err(|_| "slh_dsa_pk is not hex")?;
    let slh_pk =
        slhdsa::SlhDsaPublicKey::from_bytes(&slh).map_err(|_| "slh_dsa_pk is invalid")?;
    Ok(SignerPublicKeys { ed25519_pk: ed_pk, falcon_pk: falcon, slh_pk: Some(slh_pk) })
}

/// Canonical bytes of a bundle for pinning comparison: trimmed text.
pub fn bundle_text_for_pinning(text: &str) -> String {
    text.trim().to_string()
}

// ── Sealing ──────────────────────────────────────────────────────────────

/// A sealed checkpoint: the canonical JSON, the armored detached proof, and
/// the root digests.
pub struct SealedCheckpoint {
    pub checkpoint_json: String,
    pub proof_armored: String,
    pub root_sha3_hex: String,
    pub root_blake3_hex: String,
    pub files: usize,
    /// RFC 3339 UTC timestamp recorded in the checkpoint (wall-clock
    /// honesty: informational only — anchoring makes time provable).
    pub sealed_at_utc: String,
}

/// Seal a manifest into a dual-hash Merkle checkpoint with an explicit UTC timestamp
/// (pure/WASM-safe helper).
pub fn seal_checkpoint_with_ts(
    files: &BTreeMap<String, FileEntry>,
    seed: &[u8; 32],
    context: &str,
    sealed_at_utc: &str,
) -> Result<SealedCheckpoint, String> {
    let root = merkle_root(files)?;
    let identity = SigningIdentity::from_seed(seed, signing_domain())
        .map_err(|e| format!("identity: {e}"))?;
    let (_slh_pk, slh_sk) = slh_keypair_from(seed)?;

    let checkpoint = format!(
        "{{\"format\":\"{}\",\"files\":{},\"root_sha3_256\":\"{}\",\"root_blake3\":\"{}\",\"context\":{},\"sealed_at_utc\":{}}}",
        CHECKPOINT_FORMAT,
        files.len(),
        hex::encode(root.sha3),
        hex::encode(root.blake),
        json_str(context),
        json_str(sealed_at_utc),
    );

    let proof = origin_envelope::sign_detached(
        &mut checkpoint.as_bytes(),
        &identity,
        Some(&slh_sk),
        context.as_bytes(),
        true,
    )
    .map_err(|e| format!("seal: {e}"))?;

    Ok(SealedCheckpoint {
        checkpoint_json: checkpoint,
        proof_armored: String::from_utf8(proof).expect("armor is ASCII"),
        root_sha3_hex: hex::encode(root.sha3),
        root_blake3_hex: hex::encode(root.blake),
        files: files.len(),
        sealed_at_utc: sealed_at_utc.to_string(),
    })
}

/// Seal a manifest into a dual-hash Merkle checkpoint with a three-family
/// proof (Ed25519+Falcon-1024 hybrid + SLH-DSA) under the ArchivalRoot
/// policy. The checkpoint embeds the context so verifiers recover it.
#[cfg(feature = "fs")]
pub fn seal_checkpoint(
    files: &BTreeMap<String, FileEntry>,
    seed: &[u8; 32],
    context: &str,
) -> Result<SealedCheckpoint, String> {
    let ts = chrono::Utc::now().to_rfc3339();
    seal_checkpoint_with_ts(files, seed, context, &ts)
}

/// Verify a checkpoint + armored proof against a manifest. Context is
/// recovered from the checkpoint itself.
pub fn verify_checkpoint(
    manifest: &BTreeMap<String, FileEntry>,
    checkpoint_json: &str,
    proof_armored: &str,
    pks: &SignerPublicKeys,
) -> Result<CheckpointVerdict, String> {
    let v: serde_json::Value = serde_json::from_str(checkpoint_json)
        .map_err(|e| format!("checkpoint is not valid JSON: {e}"))?;
    if v["format"] != CHECKPOINT_FORMAT {
        return Err("checkpoint format tag mismatch".into());
    }
    let ctx = v["context"].as_str().unwrap_or("").to_string();
    let md = origin_envelope::verify_detached(
        &mut checkpoint_json.as_bytes(),
        proof_armored.as_bytes(),
        ctx.as_bytes(),
        TrustPolicy::ArchivalRoot,
        pks,
    )
    .map_err(|e| format!("PROOF DOES NOT VERIFY: {e}"))?;

    let root = merkle_root(manifest)?;
    let root_ok = hex::encode(root.sha3) == v["root_sha3_256"].as_str().unwrap_or("")
        && hex::encode(root.blake) == v["root_blake3"].as_str().unwrap_or("");
    if !root_ok {
        return Err("MERKLE ROOT MISMATCH: manifest does not match the sealed checkpoint".into());
    }
    let declared = v["files"].as_u64().ok_or("checkpoint missing file count")? as usize;
    if declared != manifest.len() {
        return Err(format!(
            "checkpoint declares {declared} files, manifest has {}",
            manifest.len()
        ));
    }
    Ok(CheckpointVerdict {
        legs: md.legs.iter().map(|l| l.name().to_string()).collect(),
        root_sha3_hex: md.sha3_256_hex,
        root_blake3_hex: md.blake3_hex,
        sealed_at_utc: v["sealed_at_utc"].as_str().unwrap_or("?").to_string(),
        files: manifest.len(),
        context: ctx,
    })
}

/// What a successful checkpoint verification reports.
#[derive(Debug, Clone)]
pub struct CheckpointVerdict {
    pub legs: Vec<String>,
    pub root_sha3_hex: String,
    pub root_blake3_hex: String,
    pub sealed_at_utc: String,
    pub files: usize,
    pub context: String,
}

// ── Inclusion receipts ───────────────────────────────────────────────────

/// Build a self-contained inclusion receipt for one file: embeds the file
/// entry, its Merkle path, the checkpoint JSON, the armored proof, and the
/// public-key bundle. A third party verifies it with nothing else.
pub fn build_receipt(
    files: &BTreeMap<String, FileEntry>,
    checkpoint_json: &str,
    proof_armored: &str,
    seed: &[u8; 32],
    file: &str,
) -> Result<String, String> {
    // Sanity: the checkpoint must match this manifest before issuing receipts.
    let root = merkle_root(files)?;
    let v: serde_json::Value = serde_json::from_str(checkpoint_json)
        .map_err(|e| format!("checkpoint is not valid JSON: {e}"))?;
    if v["format"] != CHECKPOINT_FORMAT {
        return Err("checkpoint format tag mismatch".into());
    }
    if hex::encode(root.sha3) != v["root_sha3_256"].as_str().unwrap_or("")
        || hex::encode(root.blake) != v["root_blake3"].as_str().unwrap_or("")
    {
        return Err("manifest does not match the sealed checkpoint".into());
    }

    let entry = files.get(file).ok_or_else(|| format!("file '{file}' is not in the manifest"))?;
    let (_, paths) = build_tree(files)?;
    let idx = files.values().position(|e| e.path == *file).unwrap();
    let steps = &paths[idx];
    let pubkey_text = pubkey_bundle_json(seed)?;

    let mut receipt = String::from("{\"format\":\"");
    receipt.push_str(RECEIPT_FORMAT);
    let _ = write!(
        receipt,
        "\",\"file\":{{\"path\":{},\"size\":{},\"sha3_256\":\"{}\",\"blake3\":\"{}\"}},\"merkle_path\":[",
        json_str(&entry.path),
        entry.size,
        hex::encode(entry.sha3),
        hex::encode(entry.blake3)
    );
    for (i, step) in steps.iter().enumerate() {
        if i > 0 {
            receipt.push(',');
        }
        let _ = write!(
            receipt,
            "{{\"sha3\":\"{}\",\"blake3\":\"{}\",\"side\":\"{}\"}}",
            hex::encode(step.sibling.sha3),
            hex::encode(step.sibling.blake),
            if step.sibling_is_right { "right" } else { "left" }
        );
    }
    let _ = write!(
        receipt,
        "],\"checkpoint\":{},\"proof\":{},\"pubkey_bundle\":{}}}",
        json_str(checkpoint_json),
        json_str(proof_armored),
        json_str(&pubkey_text),
    );
    Ok(receipt)
}

/// What a successful receipt verification reports.
#[derive(Debug, Clone)]
pub struct ReceiptVerdict {
    pub entry: FileEntry,
    pub merkle_steps: usize,
    pub root_sha3_hex: String,
    pub root_blake3_hex: String,
    pub sealed_at_utc: String,
    pub legs: Vec<String>,
    /// The receipt's embedded public bundle (trimmed) — a verifier holding a
    /// pinned bundle must compare against this before trusting the verdict.
    pub embedded_pubkey_bundle: String,
}

/// Verify a self-contained receipt. `pinned_bundle` (optional) must match
/// the receipt's embedded bundle exactly when given — protects against
/// sealer substitution. No disk I/O; callers check on-disk drift themselves.
pub fn verify_receipt(
    receipt_text: &str,
    pinned_bundle: Option<&str>,
) -> Result<ReceiptVerdict, String> {
    let v: serde_json::Value = serde_json::from_str(receipt_text)
        .map_err(|e| format!("receipt is not valid JSON: {e}"))?;
    if v["format"] != RECEIPT_FORMAT {
        return Err("receipt format tag mismatch".into());
    }

    let f = &v["file"];
    let entry = FileEntry {
        path: f["path"].as_str().ok_or("receipt missing file.path")?.to_string(),
        size: f["size"].as_u64().ok_or("receipt missing file.size")?,
        sha3: hex_decode32(f["sha3_256"].as_str().ok_or("missing sha3_256")?, "sha3_256")?,
        blake3: hex_decode32(f["blake3"].as_str().ok_or("missing blake3")?, "blake3")?,
    };

    // 1. Fold the merkle path from the leaf to the root.
    let mut node = leaf_node(&entry);
    let mut steps = 0usize;
    for step in v["merkle_path"].as_array().ok_or("receipt missing merkle_path")? {
        let sha3 = hex::decode(step["sha3"].as_str().ok_or("step missing sha3")?)
            .map_err(|_| "step sha3 not hex")?;
        let blake = hex::decode(step["blake3"].as_str().ok_or("step missing blake3")?)
            .map_err(|_| "step blake3 not hex")?;
        let sibling = Node {
            sha3: sha3.try_into().map_err(|_| "step sha3 not 32 bytes")?,
            blake: blake.try_into().map_err(|_| "step blake3 not 32 bytes")?,
        };
        let side = step["side"].as_str().ok_or("step missing side")?;
        node = match side {
            "right" => internal_node(&node, &sibling),
            "left" => internal_node(&sibling, &node),
            _ => return Err("step side must be 'left' or 'right'".into()),
        };
        steps += 1;
    }

    // 2. Compare against the embedded checkpoint's root.
    let cp_str = v["checkpoint"].as_str().ok_or("receipt missing checkpoint")?;
    let cp: serde_json::Value = serde_json::from_str(cp_str)
        .map_err(|e| format!("embedded checkpoint is not valid JSON: {e}"))?;
    if cp["format"] != CHECKPOINT_FORMAT {
        return Err("embedded checkpoint format tag mismatch".into());
    }
    let root_ok = hex::encode(node.sha3) == cp["root_sha3_256"].as_str().unwrap_or("")
        && hex::encode(node.blake) == cp["root_blake3"].as_str().unwrap_or("");
    if !root_ok {
        return Err("MERKLE PATH DOES NOT REACH THE CHECKPOINT ROOT".into());
    }

    // 3. Public keys: embedded bundle, optionally pinned.
    let embedded = v["pubkey_bundle"].as_str().ok_or("receipt missing pubkey_bundle")?;
    if let Some(pin) = pinned_bundle {
        if bundle_text_for_pinning(embedded) != bundle_text_for_pinning(pin) {
            return Err("PUBKEY MISMATCH: receipt bundle does not match the pinned bundle".into());
        }
    }
    let pks = parse_pubkey_bundle(embedded)?;

    // 4. Verify the envelope proof over the checkpoint bytes.
    let proof_str = v["proof"].as_str().ok_or("receipt missing proof")?;
    let md = origin_envelope::verify_detached(
        &mut cp_str.as_bytes(),
        proof_str.as_bytes(),
        cp["context"].as_str().unwrap_or("").as_bytes(),
        TrustPolicy::ArchivalRoot,
        &pks,
    )
    .map_err(|e| format!("EMBEDDED PROOF DOES NOT VERIFY: {e}"))?;

    Ok(ReceiptVerdict {
        entry,
        merkle_steps: steps,
        root_sha3_hex: cp["root_sha3_256"].as_str().unwrap_or("?").to_string(),
        root_blake3_hex: cp["root_blake3"].as_str().unwrap_or("?").to_string(),
        sealed_at_utc: cp["sealed_at_utc"].as_str().unwrap_or("?").to_string(),
        legs: md.legs.iter().map(|l| l.name().to_string()).collect(),
        embedded_pubkey_bundle: bundle_text_for_pinning(embedded),
    })
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(n: usize) -> BTreeMap<String, FileEntry> {
        let mut m = BTreeMap::new();
        for i in 0..n {
            let p = format!("file{i:04}.txt");
            let data = format!("data {i}");
            m.insert(
                p.clone(),
                FileEntry {
                    path: p,
                    size: data.len() as u64,
                    sha3: Sha3_256::digest(data.as_bytes()).into(),
                    blake3: *Blake3::new().update(data.as_bytes()).finalize().as_bytes(),
                },
            );
        }
        m
    }

    #[test]
    fn tree_paths_reach_root() {
        for n in 1..=9usize {
            let files = sample(n);
            let (root, paths) = build_tree(&files).unwrap();
            assert_eq!(paths.len(), n);
            assert_eq!(merkle_root(&files).unwrap(), root, "n={n}");
            for (e, steps) in files.values().zip(paths.iter()) {
                let reached = fold_path(leaf_node(e), steps);
                assert_eq!(reached, root, "leaf {} failed at n={n}", e.path);
                let mut bad = e.clone();
                bad.size += 1;
                assert_ne!(fold_path(leaf_node(&bad), steps), root, "n={n}");
            }
        }
    }

    fn test_seed() -> [u8; 32] {
        [0x42u8; 32]
    }

    #[test]
    fn seal_receipt_verify_roundtrip() {
        let files = sample(5);
        let sealed = seal_checkpoint(&files, &test_seed(), "ctx-1").unwrap();
        let manifest_json = manifest_to_json(&files);
        let parsed = manifest_from_json(&manifest_json).unwrap();
        assert_eq!(manifest_json, manifest_to_json(&parsed), "manifest must round-trip byte-exact");

        // Third-party path: verify with ONLY the public bundle.
        let bundle = pubkey_bundle_json(&test_seed()).unwrap();
        let pks = parse_pubkey_bundle(&bundle).unwrap();
        let cv = verify_checkpoint(&parsed, &sealed.checkpoint_json, &sealed.proof_armored, &pks)
            .unwrap();
        assert_eq!(cv.files, 5);
        assert_eq!(cv.legs.len(), 2, "ArchivalRoot requires both families");

        // Receipt path.
        let receipt =
            build_receipt(&parsed, &sealed.checkpoint_json, &sealed.proof_armored, &test_seed(), "file0002.txt")
                .unwrap();
        let rv = verify_receipt(&receipt, Some(&bundle)).unwrap();
        assert_eq!(rv.entry.path, "file0002.txt");
        assert_eq!(rv.legs.len(), 2);
    }

    #[test]
    fn tampered_receipt_metadata_rejected() {
        let files = sample(3);
        let sealed = seal_checkpoint(&files, &test_seed(), "c").unwrap();
        let bundle = pubkey_bundle_json(&test_seed()).unwrap();
        let receipt =
            build_receipt(&files, &sealed.checkpoint_json, &sealed.proof_armored, &test_seed(), "file0000.txt")
                .unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&receipt).unwrap();
        v["file"]["size"] = (v["file"]["size"].as_u64().unwrap() + 1).into();
        let err = verify_receipt(&v.to_string(), Some(&bundle)).unwrap_err();
        assert!(err.contains("MERKLE PATH"), "size tamper must break the leaf: {err}");
    }

    #[test]
    fn pinned_pubkey_mismatch_rejected() {
        let files = sample(2);
        let sealed = seal_checkpoint(&files, &test_seed(), "c").unwrap();
        let receipt =
            build_receipt(&files, &sealed.checkpoint_json, &sealed.proof_armored, &test_seed(), "file0000.txt")
                .unwrap();
        let other_seed = [0xEEu8; 32];
        let other_bundle = pubkey_bundle_json(&other_seed).unwrap();
        let err = verify_receipt(&receipt, Some(&other_bundle)).unwrap_err();
        assert!(err.contains("PUBKEY MISMATCH"), "{err}");
        // Without pinning, the embedded bundle is used and verification passes.
        verify_receipt(&receipt, None).unwrap();
    }

    #[test]
    fn manifest_checkpoint_mismatch_rejected() {
        let files = sample(2);
        let sealed = seal_checkpoint(&files, &test_seed(), "c").unwrap();
        // Different content, same size → root mismatch.
        let mut other = files.clone();
        let e0 = other.get_mut("file0000.txt").unwrap();
        e0.sha3 = Sha3_256::digest(b"different").into();
        e0.blake3 = *Blake3::new().update(b"different").finalize().as_bytes();
        let bundle = pubkey_bundle_json(&test_seed()).unwrap();
        let pks = parse_pubkey_bundle(&bundle).unwrap();
        let err = verify_checkpoint(&other, &sealed.checkpoint_json, &sealed.proof_armored, &pks)
            .unwrap_err();
        assert!(err.contains("MERKLE ROOT MISMATCH"), "{err}");
    }

    #[test]
    fn empty_manifest_refused() {
        let files = sample(0);
        assert!(seal_checkpoint(&files, &test_seed(), "c").is_err());
    }
}
