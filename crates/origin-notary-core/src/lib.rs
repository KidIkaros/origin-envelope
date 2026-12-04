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
use origin_crypto_sdk::pqc::{ed448, slhdsa};
use origin_crypto_sdk::prelude::MemoryTier;
use sha3::{Digest, Sha3_256};

use origin_envelope::{
    sign_detached_archival_hedged, verify_detached_with_archival,
    ArchivalSignerKey, ArchivalVerifierKey, SealedSenderKeys, SigningIdentity, TrustPolicy,
};

pub const SLH_DERIVATION_DOMAIN: &[u8] = b"origin-notary-slh-v1";
pub const ED448_DERIVATION_DOMAIN: &[u8] = b"origin-notary-ed448-zero-lattice-v1";
pub const SLH128S_DERIVATION_DOMAIN: &[u8] = b"origin-notary-slh128s-zero-lattice-v1";
pub const MANIFEST_FORMAT: &str = "origin-notary-manifest-v1";
pub const CHECKPOINT_FORMAT: &str = "origin-notary-checkpoint-v1";
pub const PUBKEY_FORMAT: &str = "origin-notary-pubkey-v1";
pub const RECEIPT_FORMAT: &str = "origin-notary-receipt-v1";
pub const RELEASE_MANIFEST_FORMAT: &str = "origin-release-manifest-v1";
pub const RELEASE_ROOT_FINGERPRINT_DOMAIN: &[u8] = b"origin-release-root-fingerprint-v1";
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

/// Create an encrypted key blob around a caller-supplied seed. The recovery
/// path uses this: a seed reconstructed from a paper phrase is re-encrypted
/// into a fresh operational blob.
pub fn key_blob_from_seed(tier: MemoryTier, passphrase: &str, seed: &[u8; 32]) -> Result<Vec<u8>, String> {
    origin_crypto_sdk::blob::create_blob(passphrase.as_bytes(), tier, Some(seed))
        .map_err(|e| format!("key encryption failed: {e:?}"))
}

/// Encode a seed as a 24-symbol recovery phrase (frozen v1 unicode codec).
///
/// The phrase IS the seed — handle it with the same discipline as the seed
/// itself. v1 is deliberate: the format is frozen ("decodes every phrase it
/// ever produced"), the paper artifact carries no alphabet-dependency
/// degrees of freedom, and the published root-key fingerprint backstops the
/// truncated checksum at recovery time.
pub fn seed_to_recovery_phrase(seed: &[u8; 32]) -> Result<Vec<char>, String> {
    #[allow(deprecated)]
    origin_crypto_sdk::recovery::encode_phrase(
        seed,
        &origin_crypto_sdk::recovery::UnicodeWordlist::default(),
        origin_crypto_sdk::recovery::PhraseLength::Words24,
    )
    .map_err(|e| format!("phrase encoding failed: {e:?}"))
}

/// Decode a 24-symbol recovery phrase back into its seed. Input may be
/// space-separated or concatenated; whitespace is ignored.
pub fn recovery_phrase_to_seed(symbols: &[char]) -> Result<[u8; 32], String> {
    if symbols.len() != 24 {
        return Err(format!(
            "recovery phrase must be 24 symbols, got {}",
            symbols.len()
        ));
    }
    #[allow(deprecated)]
    let bytes = origin_crypto_sdk::recovery::decode_phrase(
        symbols,
        &origin_crypto_sdk::recovery::UnicodeWordlist::default(),
    )
    .map_err(|e| format!("phrase does not decode (wrong symbols or checksum failure): {e:?}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "decoded phrase is not 32 bytes".to_string())?;
    Ok(arr)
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

fn derive_bytes_57(domain: &[u8], seed: &[u8; 32]) -> [u8; 57] {
    let mut h = Blake3::new();
    h.update(domain);
    h.update(seed);
    let mut out = [0u8; 57];
    h.finalize_xof().fill(&mut out);
    out
}

/// Deterministically derive the Ed448 half of the zero-lattice release/notary root.
pub fn ed448_keypair_from(seed: &[u8; 32]) -> Result<(ed448::VerifyingKey, ed448::SigningKey), String> {
    let raw = derive_bytes_57(ED448_DERIVATION_DOMAIN, seed);
    let sk = ed448::SigningKey::from_bytes(&raw).map_err(|e| format!("Ed448 keygen: {e:?}"))?;
    Ok((sk.verifying_key(), sk))
}

/// Deterministically derive the compact SLH-DSA-128s half of the zero-lattice root.
pub fn slh128s_keypair_from(
    seed: &[u8; 32],
) -> Result<(slhdsa::SlhDsa128sPublicKey, slhdsa::SlhDsa128sPrivateKey), String> {
    let mut h = Blake3::new();
    h.update(SLH128S_DERIVATION_DOMAIN);
    h.update(seed);
    let sub = *h.finalize().as_bytes();
    slhdsa::generate_keypair_128s_from_seed(&sub).map_err(|e| format!("SLH-DSA-128s keygen: {e:?}"))
}

/// Complete public key set for notary verification. Legacy bundles carry only
/// the SLH-DSA-128f key; current bundles also carry both zero-lattice keys.
#[derive(Debug, Clone)]
pub struct NotaryPublicKeys {
    pub ed25519_pk: [u8; 32],
    pub falcon_pk: Vec<u8>,
    pub slh_dsa_pk: slhdsa::SlhDsaPublicKey,
    pub ed448_pk: Option<ed448::VerifyingKey>,
    pub slh_dsa_128s_pk: Option<slhdsa::SlhDsa128sPublicKey>,
}

impl NotaryPublicKeys {
    /// Select the archival verifier matching the suites actually present in a proof.
    pub fn sender_keys_for_suites(&self, suites: &[u16]) -> Result<SealedSenderKeys, String> {
        let archival_pk = if suites.contains(&origin_envelope::SUITE_ED448_SLH_DSA_128S) {
            let ed = self.ed448_pk.clone().ok_or("pubkey bundle missing ed448_pk")?;
            let slh = self
                .slh_dsa_128s_pk
                .clone()
                .ok_or("pubkey bundle missing slh_dsa_128s_pk")?;
            Some(ArchivalVerifierKey::Ed448Slh128s(ed, slh))
        } else if suites.contains(&origin_envelope::SUITE_SLH_DSA) {
            Some(ArchivalVerifierKey::Slh128f(self.slh_dsa_pk.clone()))
        } else if suites.contains(&origin_envelope::SUITE_SLH_DSA_128S) {
            let slh = self
                .slh_dsa_128s_pk
                .clone()
                .ok_or("pubkey bundle missing slh_dsa_128s_pk")?;
            Some(ArchivalVerifierKey::Slh128s(slh))
        } else {
            None
        };
        Ok(SealedSenderKeys {
            ed25519_pk: self.ed25519_pk,
            falcon_pk: self.falcon_pk.clone(),
            archival_pk,
        })
    }
}

/// Archival proof leg selected for newly sealed checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotaryArchivalMode {
    /// Legacy SLH-DSA-128f third family (the historical notary format).
    Slh128f,
    /// Ratified zero-lattice Ed448+SLH-DSA-128s archival leg.
    Ed448Slh128s,
}

impl NotaryArchivalMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "slh128f" => Ok(Self::Slh128f),
            "ed448-slh128s" => Ok(Self::Ed448Slh128s),
            other => Err(format!("unknown archival mode '{other}' (slh128f | ed448-slh128s)")),
        }
    }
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
    let (ed448_pk, _ed_sk) = ed448_keypair_from(seed)?;
    let (slh128s_pk, _slh128s_sk) = slh128s_keypair_from(seed)?;
    Ok(format!(
        "{{\"format\":\"{PUBKEY_FORMAT}\",\"domain\":\"{NOTARY_DOMAIN}\",\"ed25519_pk\":\"{}\",\"falcon1024_pk\":\"{}\",\"slh_dsa_pk\":\"{}\",\"ed448_pk\":\"{}\",\"slh_dsa_128s_pk\":\"{}\"}}",
        hex::encode(identity.ed25519_pk()),
        hex::encode(identity.falcon_pk()),
        hex::encode(slh_pk.as_bytes()),
        hex::encode(ed448_pk.to_bytes()),
        hex::encode(slh128s_pk.as_bytes()),
    ))
}

/// Load `SignerPublicKeys` from a key file or a public bundle file.
/// Exactly one must be present.
#[cfg(feature = "fs")]
pub fn load_signer_pks(
    key: Option<&Path>,
    passphrase_file: Option<&Path>,
    pubkey: Option<&Path>,
) -> Result<NotaryPublicKeys, String> {
    match (key, pubkey) {
        (Some(k), None) => {
            let seed = load_seed_from_file(k, passphrase_file)?;
            let identity = SigningIdentity::from_seed(&seed, signing_domain())
                .map_err(|e| format!("identity: {e}"))?;
            let (slh_pk, _sk) = slh_keypair_from(&seed)?;
            let (ed448_pk, _ed_sk) = ed448_keypair_from(&seed)?;
            let (slh128s_pk, _slh128s_sk) = slh128s_keypair_from(&seed)?;
            Ok(NotaryPublicKeys {
                ed25519_pk: identity.ed25519_pk(),
                falcon_pk: identity.falcon_pk(),
                slh_dsa_pk: slh_pk,
                ed448_pk: Some(ed448_pk),
                slh_dsa_128s_pk: Some(slh128s_pk),
            })
        }
        (None, Some(p)) => {
            let text = fs::read_to_string(p).map_err(|e| format!("cannot read pubkey bundle: {e}"))?;
            parse_pubkey_bundle(&text)
        }
        _ => Err("provide exactly one of --key or --pubkey".into()),
    }
}

pub fn parse_pubkey_bundle(text: &str) -> Result<NotaryPublicKeys, String> {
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

    let ed448_pk = match v["ed448_pk"].as_str() {
        Some(hex_pk) => {
            let raw = hex::decode(hex_pk).map_err(|_| "ed448_pk is not hex")?;
            let raw: [u8; 57] = raw.try_into().map_err(|_| "ed448_pk is not 57 bytes")?;
            Some(ed448::VerifyingKey::from_bytes(&raw).map_err(|_| "ed448_pk is invalid")?)
        }
        None => None,
    };
    let slh128s_pk = match v["slh_dsa_128s_pk"].as_str() {
        Some(hex_pk) => {
            let raw = hex::decode(hex_pk).map_err(|_| "slh_dsa_128s_pk is not hex")?;
            Some(slhdsa::SlhDsa128sPublicKey::from_bytes(&raw).map_err(|_| "slh_dsa_128s_pk is invalid")?)
        }
        None => None,
    };
    Ok(NotaryPublicKeys {
        ed25519_pk: ed_pk,
        falcon_pk: falcon,
        slh_dsa_pk: slh_pk,
        ed448_pk,
        slh_dsa_128s_pk: slh128s_pk,
    })
}

/// Canonical bytes of a bundle for pinning comparison: trimmed text.
pub fn bundle_text_for_pinning(text: &str) -> String {
    text.trim().to_string()
}

/// Serialize a public-key bundle in canonical byte form. Key order is fixed,
/// whitespace-free, and optional zero-lattice keys appear only when present.
pub fn pubkey_bundle_canonical_json(pks: &NotaryPublicKeys) -> Result<String, String> {
    let mut s = format!(
        "{{\"format\":\"{PUBKEY_FORMAT}\",\"domain\":\"{NOTARY_DOMAIN}\",\"ed25519_pk\":\"{}\",\"falcon1024_pk\":\"{}\",\"slh_dsa_pk\":\"{}\"",
        hex::encode(pks.ed25519_pk),
        hex::encode(&pks.falcon_pk),
        hex::encode(pks.slh_dsa_pk.as_bytes()),
    );
    if let Some(ed448_pk) = &pks.ed448_pk {
        let _ = write!(s, ",\"ed448_pk\":\"{}\"", hex::encode(ed448_pk.to_bytes()));
    }
    if let Some(slh128s_pk) = &pks.slh_dsa_128s_pk {
        let _ = write!(s, ",\"slh_dsa_128s_pk\":\"{}\"", hex::encode(slh128s_pk.as_bytes()));
    }
    s.push('}');
    Ok(s)
}

/// Canonical bytes of a public-key bundle. Input must already be in canonical
/// byte form (fixed key order, no whitespace, no unknown keys); reserialized or
/// reformatted JSON is refused, matching the other v1 wire formats.
pub fn canonical_pubkey_bundle_bytes(text: &str) -> Result<Vec<u8>, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("pubkey bundle is not valid JSON: {e}"))?;
    if v["domain"] != NOTARY_DOMAIN {
        return Err("pubkey bundle domain mismatch".into());
    }
    let pks = parse_pubkey_bundle(text)?;
    let canonical = pubkey_bundle_canonical_json(&pks)?;
    if canonical != text {
        return Err("pubkey bundle is not in canonical byte form".into());
    }
    Ok(text.as_bytes().to_vec())
}

// ── Canonical release manifests ─────────────────────────────────────────

/// One release artifact entry. Names are flat, portable archive member names:
/// relative UTF-8 paths using `/`, with no empty segments, `.`/`..`, or `\\`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseArtifact {
    pub name: String,
    pub size: u64,
    pub sha3: [u8; 32],
    pub blake3: [u8; 32],
}

/// Canonical release manifest signed by the offline release root.
///
/// Canonicalization rules are part of the wire contract: no whitespace, fixed
/// object key order, artifacts sorted by byte-wise name order, lowercase hex
/// digests, and no duplicate artifact names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub project: String,
    pub version: String,
    pub tag: String,
    pub released_at_utc: String,
    pub root_key_fingerprint: String,
    pub artifacts: Vec<ReleaseArtifact>,
}

/// Domain-separated fingerprint of the hybrid release root public keys.
pub fn release_root_fingerprint(
    ed448_pk: &ed448::VerifyingKey,
    slh_pk: &slhdsa::SlhDsa128sPublicKey,
) -> String {
    let mut h = Blake3::new();
    h.update(RELEASE_ROOT_FINGERPRINT_DOMAIN);
    h.update(&ed448_pk.to_bytes());
    h.update(slh_pk.as_bytes());
    hex::encode(h.finalize().as_bytes())
}

fn valid_release_artifact_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains('\\')
        && name.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
}

fn validate_release_manifest(manifest: &ReleaseManifest) -> Result<(), String> {
    if manifest.project.is_empty()
        || manifest.version.is_empty()
        || manifest.tag.is_empty()
        || manifest.released_at_utc.is_empty()
    {
        return Err("release manifest metadata fields must be non-empty".into());
    }
    if !valid_iso_utc(&manifest.released_at_utc) {
        return Err("released_at_utc must be ISO UTC `YYYY-MM-DDTHH:MM:SSZ`".into());
    }
    if manifest.root_key_fingerprint.len() != 64
        || !manifest
            .root_key_fingerprint
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("root_key_fingerprint must be 64 lowercase hex characters".into());
    }
    let fp = hex::decode(&manifest.root_key_fingerprint)
        .map_err(|_| "root_key_fingerprint is not hex")?;
    if fp.len() != 32 {
        return Err("root_key_fingerprint is not 32 bytes".into());
    }
    if manifest.artifacts.is_empty() {
        return Err("release manifest must contain at least one artifact".into());
    }
    let mut previous: Option<&str> = None;
    for artifact in &manifest.artifacts {
        if !valid_release_artifact_name(&artifact.name) {
            return Err(format!("invalid release artifact name '{}'", artifact.name));
        }
        if let Some(prev) = previous {
            if artifact.name.as_str() == prev {
                return Err(format!("duplicate release artifact '{}'", artifact.name));
            }
            if artifact.name.as_str() < prev {
                return Err("release artifacts are not in canonical sorted order".into());
            }
        }
        previous = Some(&artifact.name);
    }
    Ok(())
}

/// Serialize a release manifest in canonical frozen form.
pub fn release_manifest_to_json(manifest: &ReleaseManifest) -> Result<String, String> {
    validate_release_manifest(manifest)?;
    let mut s = String::from("{\"format\":\"");
    s.push_str(RELEASE_MANIFEST_FORMAT);
    let _ = write!(
        s,
        "\",\"project\":{},\"version\":{},\"tag\":{},\"released_at_utc\":{},\"root_key_fingerprint\":{},\"artifacts\":[",
        json_str(&manifest.project),
        json_str(&manifest.version),
        json_str(&manifest.tag),
        json_str(&manifest.released_at_utc),
        json_str(&manifest.root_key_fingerprint),
    );
    for (i, artifact) in manifest.artifacts.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(
            s,
            "{{\"name\":{},\"size\":{},\"sha3_256\":\"{}\",\"blake3\":\"{}\"}}",
            json_str(&artifact.name),
            artifact.size,
            hex::encode(artifact.sha3),
            hex::encode(artifact.blake3),
        );
    }
    s.push_str("]}");
    Ok(s)
}

/// Parse and validate a canonical release manifest. Input must already be in
/// canonical byte form; semantically equivalent but reserialized JSON is refused.
pub fn release_manifest_from_json(text: &str) -> Result<ReleaseManifest, String> {
    let v: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| format!("release manifest is not valid JSON: {e}"))?;
    if v["format"] != RELEASE_MANIFEST_FORMAT {
        return Err("release manifest format tag mismatch".into());
    }
    let artifacts = v["artifacts"]
        .as_array()
        .ok_or("release manifest missing artifacts array")?
        .iter()
        .map(|f| {
            Ok(ReleaseArtifact {
                name: f["name"].as_str().ok_or("artifact missing name")?.to_string(),
                size: f["size"].as_u64().ok_or("artifact missing size")?,
                sha3: hex_decode32(f["sha3_256"].as_str().ok_or("artifact missing sha3_256")?, "sha3_256")?,
                blake3: hex_decode32(f["blake3"].as_str().ok_or("artifact missing blake3")?, "blake3")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let manifest = ReleaseManifest {
        project: v["project"].as_str().ok_or("release manifest missing project")?.to_string(),
        version: v["version"].as_str().ok_or("release manifest missing version")?.to_string(),
        tag: v["tag"].as_str().ok_or("release manifest missing tag")?.to_string(),
        released_at_utc: v["released_at_utc"]
            .as_str()
            .ok_or("release manifest missing released_at_utc")?
            .to_string(),
        root_key_fingerprint: v["root_key_fingerprint"]
            .as_str()
            .ok_or("release manifest missing root_key_fingerprint")?
            .to_string(),
        artifacts,
    };
    let canonical = release_manifest_to_json(&manifest)?;
    if canonical != text {
        return Err("release manifest is not in canonical byte form".into());
    }
    Ok(manifest)
}

// ── Release-manifest signing ─────────────────────────────────────────────

/// Fixed detached-proof context for release-manifest signatures. The context
/// is part of the format contract, not an operator input: the canonical
/// manifest is self-describing (project/version/tag/fingerprint), so a fixed
/// domain separator removes operator fat-fingering from the ceremony.
pub const RELEASE_SIGN_CONTEXT: &str = "origin-release-manifest-v1";

/// Construct a validated release manifest. Artifacts are sorted into canonical
/// byte-wise name order; duplicates and invalid names are refused.
pub fn build_release_manifest(
    project: &str,
    version: &str,
    tag: &str,
    released_at_utc: &str,
    root_key_fingerprint: &str,
    mut artifacts: Vec<ReleaseArtifact>,
) -> Result<ReleaseManifest, String> {
    artifacts.sort_by(|a, b| a.name.cmp(&b.name));
    let manifest = ReleaseManifest {
        project: project.to_string(),
        version: version.to_string(),
        tag: tag.to_string(),
        released_at_utc: released_at_utc.to_string(),
        root_key_fingerprint: root_key_fingerprint.to_string(),
        artifacts,
    };
    validate_release_manifest(&manifest)?;
    Ok(manifest)
}

/// Sign canonical release-manifest bytes with the release root: Ed25519+Falcon
/// hybrid leg plus the hedged Ed448+SLH-DSA-128s zero-lattice archival leg.
///
/// Fails closed before signing unless the bytes are a canonical
/// `origin-release-manifest-v1` AND the manifest's `root_key_fingerprint`
/// matches the zero-lattice public keys derived from `seed` — the ceremony
/// cannot sign a manifest naming a different root by mistake.
pub fn sign_release_manifest<R: rand::RngCore + rand::CryptoRng>(
    mut manifest_bytes: &[u8],
    seed: &[u8; 32],
    rng: &mut R,
) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(manifest_bytes).map_err(|_| "release manifest is not UTF-8")?;
    let manifest = release_manifest_from_json(text)?;
    let (ed_pk, ed_sk) = ed448_keypair_from(seed)?;
    let (slh_pk, slh_sk) = slh128s_keypair_from(seed)?;
    let fp = release_root_fingerprint(&ed_pk, &slh_pk);
    if fp != manifest.root_key_fingerprint {
        return Err(
            "release root key does not match manifest root_key_fingerprint — refusing to sign"
                .into(),
        );
    }
    let identity = SigningIdentity::from_seed(seed, signing_domain())
        .map_err(|e| format!("identity: {e}"))?;
    sign_detached_archival_hedged(
        &mut manifest_bytes,
        &identity,
        Some(ArchivalSignerKey::Ed448Slh128s(&ed_sk, &slh_sk)),
        RELEASE_SIGN_CONTEXT.as_bytes(),
        true,
        rng,
    )
    .map_err(|e| format!("seal: {e}"))
}

/// What successful release-manifest verification reports.
#[derive(Debug, Clone)]
pub struct ReleaseVerdict {
    pub legs: Vec<String>,
    pub project: String,
    pub version: String,
    pub tag: String,
    pub released_at_utc: String,
    pub root_key_fingerprint: String,
    pub artifacts: usize,
}

/// Verify a detached proof over canonical release-manifest bytes.
///
/// Fails closed unless: the manifest is in canonical byte form, the public
/// bundle carries zero-lattice keys whose fingerprint equals the manifest's
/// `root_key_fingerprint` (root pinning), and the proof verifies under the
/// ArchivalRoot policy with the fixed release-signing context.
pub fn verify_release_manifest(
    mut manifest_bytes: &[u8],
    proof_armored: &str,
    pks: &NotaryPublicKeys,
) -> Result<ReleaseVerdict, String> {
    let text = std::str::from_utf8(manifest_bytes).map_err(|_| "release manifest is not UTF-8")?;
    let manifest = release_manifest_from_json(text)?;
    let ed = pks.ed448_pk.as_ref().ok_or("pubkey bundle missing ed448_pk")?;
    let slh = pks
        .slh_dsa_128s_pk
        .as_ref()
        .ok_or("pubkey bundle missing slh_dsa_128s_pk")?;
    let fp = release_root_fingerprint(ed, slh);
    if fp != manifest.root_key_fingerprint {
        return Err(
            "ROOT KEY MISMATCH: pubkey bundle does not match manifest root_key_fingerprint".into(),
        );
    }
    let legs = verify_release_proof(&mut manifest_bytes, proof_armored, pks)?;
    Ok(ReleaseVerdict {
        legs,
        project: manifest.project,
        version: manifest.version,
        tag: manifest.tag,
        released_at_utc: manifest.released_at_utc,
        root_key_fingerprint: fp,
        artifacts: manifest.artifacts.len(),
    })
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

/// Seal a checkpoint with the ratified zero-lattice archival leg using hedged signing.
/// This is the release-signing/root-artifact path; legacy `seal_checkpoint` remains
/// byte-compatible with existing SLH-DSA-128f checkpoints.
#[cfg(feature = "fs")]
pub fn seal_checkpoint_zero_lattice_hedged<R: rand::RngCore + rand::CryptoRng>(
    files: &BTreeMap<String, FileEntry>,
    seed: &[u8; 32],
    context: &str,
    rng: &mut R,
) -> Result<SealedCheckpoint, String> {
    let ts = chrono::Utc::now().to_rfc3339();
    seal_checkpoint_zero_lattice_hedged_with_ts(files, seed, context, &ts, rng)
}

/// Pure/WASM-safe timestamped variant of [`seal_checkpoint_zero_lattice_hedged`].
pub fn seal_checkpoint_zero_lattice_hedged_with_ts<R: rand::RngCore + rand::CryptoRng>(
    files: &BTreeMap<String, FileEntry>,
    seed: &[u8; 32],
    context: &str,
    sealed_at_utc: &str,
    rng: &mut R,
) -> Result<SealedCheckpoint, String> {
    let root = merkle_root(files)?;
    let identity = SigningIdentity::from_seed(seed, signing_domain())
        .map_err(|e| format!("identity: {e}"))?;
    let (_ed_pk, ed_sk) = ed448_keypair_from(seed)?;
    let (_slh_pk, slh_sk) = slh128s_keypair_from(seed)?;

    let checkpoint = format!(
        "{{\"format\":\"{}\",\"files\":{},\"root_sha3_256\":\"{}\",\"root_blake3\":\"{}\",\"context\":{},\"sealed_at_utc\":{}}}",
        CHECKPOINT_FORMAT,
        files.len(),
        hex::encode(root.sha3),
        hex::encode(root.blake),
        json_str(context),
        json_str(sealed_at_utc),
    );

    let proof = sign_detached_archival_hedged(
        &mut checkpoint.as_bytes(),
        &identity,
        Some(ArchivalSignerKey::Ed448Slh128s(&ed_sk, &slh_sk)),
        context.as_bytes(),
        true,
        rng,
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

/// Verify a checkpoint + armored proof against a manifest. Context is
/// recovered from the checkpoint itself.
pub fn verify_checkpoint(
    manifest: &BTreeMap<String, FileEntry>,
    checkpoint_json: &str,
    proof_armored: &str,
    pks: &NotaryPublicKeys,
) -> Result<CheckpointVerdict, String> {
    let v: serde_json::Value = serde_json::from_str(checkpoint_json)
        .map_err(|e| format!("checkpoint is not valid JSON: {e}"))?;
    if v["format"] != CHECKPOINT_FORMAT {
        return Err("checkpoint format tag mismatch".into());
    }
    let ctx = v["context"].as_str().unwrap_or("").to_string();
    let info = origin_envelope::inspect(proof_armored.as_bytes())
        .map_err(|e| format!("proof is structurally invalid: {e}"))?;
    let sender_keys = pks.sender_keys_for_suites(&info.signature_suites)?;
    let md = verify_detached_with_archival(
        &mut checkpoint_json.as_bytes(),
        proof_armored.as_bytes(),
        ctx.as_bytes(),
        TrustPolicy::ArchivalRoot,
        &sender_keys,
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
        root_sha3_hex: hex::encode(root.sha3),
        root_blake3_hex: hex::encode(root.blake),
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
    let info = origin_envelope::inspect(proof_str.as_bytes())
        .map_err(|e| format!("embedded proof is structurally invalid: {e}"))?;
    let sender_keys = pks.sender_keys_for_suites(&info.signature_suites)?;
    let md = verify_detached_with_archival(
        &mut cp_str.as_bytes(),
        proof_str.as_bytes(),
        cp["context"].as_str().unwrap_or("").as_bytes(),
        TrustPolicy::ArchivalRoot,
        &sender_keys,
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
        assert_eq!(cv.root_sha3_hex, sealed.root_sha3_hex);
        assert_eq!(cv.root_blake3_hex, sealed.root_blake3_hex);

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
    fn release_manifest_canonical_golden_vector() {
        let manifest = ReleaseManifest {
            project: "origin-crypto-sdk".into(),
            version: "0.12.0".into(),
            tag: "v0.12.0".into(),
            released_at_utc: "2026-12-04T00:00:00Z".into(),
            root_key_fingerprint: hex::encode([0x11u8; 32]),
            artifacts: vec![
                ReleaseArtifact {
                    name: "SHA256SUMS".into(),
                    size: 1234,
                    sha3: [0x22u8; 32],
                    blake3: [0x33u8; 32],
                },
                ReleaseArtifact {
                    name: "origin-crypto-sdk-v0.12.0.tar.gz".into(),
                    size: 567890,
                    sha3: [0x44u8; 32],
                    blake3: [0x55u8; 32],
                },
            ],
        };
        let json = release_manifest_to_json(&manifest).unwrap();
        let expected = concat!(
            r#"{"format":"origin-release-manifest-v1","project":"origin-crypto-sdk","#,
            r#""version":"0.12.0","tag":"v0.12.0","released_at_utc":"2026-12-04T00:00:00Z","#,
            r#""root_key_fingerprint":"1111111111111111111111111111111111111111111111111111111111111111","#,
            r#""artifacts":[{"name":"SHA256SUMS","size":1234,"#,
            r#""sha3_256":"2222222222222222222222222222222222222222222222222222222222222222","#,
            r#""blake3":"3333333333333333333333333333333333333333333333333333333333333333"},"#,
            r#"{"name":"origin-crypto-sdk-v0.12.0.tar.gz","size":567890,"#,
            r#""sha3_256":"4444444444444444444444444444444444444444444444444444444444444444","#,
            r#""blake3":"5555555555555555555555555555555555555555555555555555555555555555"}]}"#
        );
        assert_eq!(json, expected);
        assert_eq!(release_manifest_from_json(expected).unwrap(), manifest);

        let mut reordered = manifest.clone();
        reordered.artifacts.reverse();
        assert!(release_manifest_to_json(&reordered).is_err());
        assert!(release_manifest_from_json(&format!(" {expected}")).is_err());
    }

    fn release_test_manifest(seed: &[u8; 32]) -> ReleaseManifest {
        let (ed_pk, _) = ed448_keypair_from(seed).unwrap();
        let (slh_pk, _) = slh128s_keypair_from(seed).unwrap();
        build_release_manifest(
            "origin-crypto-sdk",
            "0.12.0",
            "v0.12.0",
            "2026-12-04T00:00:00Z",
            &release_root_fingerprint(&ed_pk, &slh_pk),
            vec![
                ReleaseArtifact {
                    name: "origin-crypto-sdk-v0.12.0.tar.gz".into(),
                    size: 10,
                    sha3: [0x44u8; 32],
                    blake3: [0x55u8; 32],
                },
                ReleaseArtifact {
                    name: "SHA256SUMS".into(),
                    size: 20,
                    sha3: [0x22u8; 32],
                    blake3: [0x33u8; 32],
                },
            ],
        )
        .unwrap()
    }

    #[test]
    fn build_release_manifest_sorts_artifacts_and_validates() {
        let m = release_test_manifest(&test_seed());
        assert_eq!(m.artifacts[0].name, "SHA256SUMS", "artifacts must be canonically sorted");
        assert_eq!(m.artifacts[1].name, "origin-crypto-sdk-v0.12.0.tar.gz");
        let json = release_manifest_to_json(&m).unwrap();
        assert_eq!(release_manifest_from_json(&json).unwrap(), m);

        // duplicate names after sorting must be refused
        let dup = build_release_manifest(
            "p", "1", "v1", "2026-12-04T00:00:00Z",
            &hex::encode([0x11u8; 32]),
            vec![
                ReleaseArtifact { name: "a".into(), size: 1, sha3: [0u8; 32], blake3: [0u8; 32] },
                ReleaseArtifact { name: "a".into(), size: 2, sha3: [0u8; 32], blake3: [0u8; 32] },
            ],
        );
        assert!(dup.is_err(), "duplicate artifact names must be refused");
    }

    #[test]
    fn release_sign_rejects_noncanonical_manifest() {
        use rand::SeedableRng;
        let m = release_test_manifest(&test_seed());
        let canonical = release_manifest_to_json(&m).unwrap();
        let padded = format!(" {canonical}");
        let mut rng = rand::rngs::StdRng::from_seed([0x71u8; 32]);
        let err = sign_release_manifest(padded.as_bytes(), &test_seed(), &mut rng).unwrap_err();
        assert!(err.contains("canonical"), "{err}");
    }

    #[test]
    fn release_sign_rejects_root_fingerprint_mismatch() {
        use rand::SeedableRng;
        let mut m = release_test_manifest(&test_seed());
        // Valid canonical manifest, but fingerprint belongs to a different root.
        m.root_key_fingerprint = hex::encode([0xAAu8; 32]);
        let canonical = release_manifest_to_json(&m).unwrap();
        let mut rng = rand::rngs::StdRng::from_seed([0x71u8; 32]);
        let err = sign_release_manifest(canonical.as_bytes(), &test_seed(), &mut rng).unwrap_err();
        assert!(err.contains("fingerprint"), "{err}");
    }

    #[test]
    fn release_verify_rejects_missing_zero_lattice_pubkeys() {
        let m = release_test_manifest(&test_seed());
        let canonical = release_manifest_to_json(&m).unwrap();
        // Legacy bundle shape: zero-lattice keys absent.
        let pks = NotaryPublicKeys {
            ed25519_pk: [0u8; 32],
            falcon_pk: vec![],
            slh_dsa_pk: slh_keypair_from(&test_seed()).unwrap().0,
            ed448_pk: None,
            slh_dsa_128s_pk: None,
        };
        let err = verify_release_manifest(canonical.as_bytes(), "dummy-proof", &pks).unwrap_err();
        assert!(err.contains("ed448"), "{err}");
    }

    #[test]
    fn release_verify_rejects_root_fingerprint_mismatch() {
        let m = release_test_manifest(&test_seed());
        let canonical = release_manifest_to_json(&m).unwrap();
        // Well-formed bundle for a DIFFERENT seed: fingerprint will not match.
        let other = [0xEEu8; 32];
        let bundle = pubkey_bundle_json(&other).unwrap();
        let pks = parse_pubkey_bundle(&bundle).unwrap();
        let err = verify_release_manifest(canonical.as_bytes(), "dummy-proof", &pks).unwrap_err();
        assert!(err.contains("ROOT KEY MISMATCH"), "{err}");
    }

    #[test]
    #[ignore = "debug-profile SLH-DSA-128s signing is minutes-scale; run in release mode"]
    fn release_manifest_sign_verify_roundtrip_zero_lattice() {
        use rand::SeedableRng;
        let seed = test_seed();
        let m = release_test_manifest(&seed);
        let canonical = release_manifest_to_json(&m).unwrap();
        let mut rng = rand::rngs::StdRng::from_seed([0x71u8; 32]);
        let proof = sign_release_manifest(canonical.as_bytes(), &seed, &mut rng).unwrap();
        let proof_text = String::from_utf8(proof).unwrap();

        let bundle = pubkey_bundle_json(&seed).unwrap();
        let pks = parse_pubkey_bundle(&bundle).unwrap();
        let verdict = verify_release_manifest(canonical.as_bytes(), &proof_text, &pks).unwrap();
        assert_eq!(verdict.project, "origin-crypto-sdk");
        assert_eq!(verdict.tag, "v0.12.0");
        assert_eq!(verdict.artifacts, 2);
        assert_eq!(verdict.legs.len(), 2, "hybrid + zero-lattice legs");

        // Wrong key must fail closed.
        let wrong_bundle = pubkey_bundle_json(&[0xEEu8; 32]).unwrap();
        let wrong = parse_pubkey_bundle(&wrong_bundle).unwrap();
        assert!(verify_release_manifest(canonical.as_bytes(), &proof_text, &wrong).is_err());

        // Tampered manifest bytes must fail closed.
        let mut tampered = canonical.clone().into_bytes();
        let i = tampered.len() / 2;
        tampered[i] = if tampered[i] == b'A' { b'B' } else { b'A' };
        assert!(verify_release_manifest(&tampered, &proof_text, &pks).is_err());
    }

    #[test]
    fn recovery_phrase_roundtrip_and_fail_closed() {
        let seed = test_seed();
        let phrase = seed_to_recovery_phrase(&seed).unwrap();
        assert_eq!(phrase.len(), 24);
        let back = recovery_phrase_to_seed(&phrase).unwrap();
        assert_eq!(back, seed);

        // Wrong length is refused before decoding.
        assert!(recovery_phrase_to_seed(&phrase[..23]).is_err());
        // A corrupted symbol must fail the checksum (or be invalid) — never a wrong seed.
        let mut bad = phrase.clone();
        bad[7] = if bad[7] == '\u{25b2}' { '\u{25b3}' } else { '\u{25b2}' };
        if let Ok(decoded) = recovery_phrase_to_seed(&bad) {
            assert_ne!(decoded, seed, "corrupted phrase must not decode to the original seed");
        }

        // The recovered seed must re-encrypt into a blob that unlocks to the same seed.
        let blob = key_blob_from_seed(MemoryTier::Nano, "pw", &back).unwrap();
        let unlocked = origin_crypto_sdk::blob::recover_seed(&blob, b"pw", MemoryTier::Nano).unwrap();
        assert_eq!(unlocked, seed);
    }

    #[test]
    #[ignore = "debug-profile SLH-DSA-128s signing is minutes-scale; run explicitly before ceremony changes"]
    fn zero_lattice_checkpoint_roundtrip_and_bundle_selection() {
        use rand::SeedableRng;
        let files = sample(3);
        let mut rng = rand::rngs::StdRng::from_seed([0x71u8; 32]);
        let sealed = seal_checkpoint_zero_lattice_hedged_with_ts(
            &files,
            &test_seed(),
            "release-zero-lattice-test",
            "2026-12-04T00:00:00+00:00",
            &mut rng,
        )
        .unwrap();
        let bundle = pubkey_bundle_json(&test_seed()).unwrap();
        assert!(bundle.contains("\"ed448_pk\""));
        assert!(bundle.contains("\"slh_dsa_128s_pk\""));
        let pks = parse_pubkey_bundle(&bundle).unwrap();
        let cv = verify_checkpoint(&files, &sealed.checkpoint_json, &sealed.proof_armored, &pks).unwrap();
        assert_eq!(cv.legs.len(), 2);
        assert!(cv.legs.iter().any(|l| l.contains("Ed448+SLH-DSA-SHAKE-128s")), "legs: {:?}", cv.legs);
    }

    #[test]
    fn empty_manifest_refused() {
        let files = sample(0);
        assert!(seal_checkpoint(&files, &test_seed(), "c").is_err());
    }
}


// ── Two-tier release signing: root-signed Agent Grants ──────────────────
//
// The release root is cold and signs rarely; operational keys sign releases
// under a root-signed grant. See note 24 §14 for the ratified design.

pub const RELEASE_GRANT_CONTEXT: &str = "origin-release-grant-v1";
pub const RELEASE_REVOCATION_CONTEXT: &str = "origin-release-revocation-v1";
const GRANT_FORMAT: &str = "origin-release-grant-v1";
const REVOCATION_FORMAT: &str = "origin-release-revocation-v1";
const GRANT_ID_DOMAIN: &[u8] = b"origin-release-grant-id-v1";

/// Verify a detached release proof over canonical bytes WITHOUT fingerprint
/// pinning — the caller is responsible for anchoring the key (directly for
/// root-signed releases, or via a grant chain for operational keys).
pub fn verify_release_proof(
    mut bytes: &[u8],
    proof_armored: &str,
    pks: &NotaryPublicKeys,
) -> Result<Vec<String>, String> {
    verify_release_proof_ctx(&mut bytes, proof_armored, pks, RELEASE_SIGN_CONTEXT.as_bytes())
}

fn verify_release_proof_ctx(
    bytes: &mut &[u8],
    proof_armored: &str,
    pks: &NotaryPublicKeys,
    context: &[u8],
) -> Result<Vec<String>, String> {
    let info = origin_envelope::inspect(proof_armored.as_bytes())
        .map_err(|e| format!("proof is structurally invalid: {e}"))?;
    let sender_keys = pks.sender_keys_for_suites(&info.signature_suites)?;
    let md = verify_detached_with_archival(
        bytes,
        proof_armored.as_bytes(),
        context,
        TrustPolicy::ArchivalRoot,
        &sender_keys,
    )
    .map_err(|e| format!("PROOF DOES NOT VERIFY: {e}"))?;
    Ok(md.legs.iter().map(|l| l.name().to_string()).collect())
}

fn sign_canonical_doc<R: rand::RngCore + rand::CryptoRng>(
    mut bytes: &[u8],
    seed: &[u8; 32],
    context: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, String> {
    let identity = SigningIdentity::from_seed(seed, signing_domain())
        .map_err(|e| format!("identity: {e}"))?;
    let (ed_sk, slh_sk) = (ed448_keypair_from(seed)?.1, slh128s_keypair_from(seed)?.1);
    sign_detached_archival_hedged(
        &mut bytes,
        &identity,
        Some(ArchivalSignerKey::Ed448Slh128s(&ed_sk, &slh_sk)),
        context,
        true,
        rng,
    )
    .map_err(|e| format!("seal: {e}"))
}

fn valid_iso_utc(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b[4] == b'-' && b[7] == b'-' && b[10] == b'T'
        && b[13] == b':' && b[16] == b':' && b[19] == b'Z'
        && b.iter().enumerate().all(|(i, c)| {
            matches!(i, 4 | 7 | 10 | 13 | 16 | 19) || c.is_ascii_digit()
        })
}

fn key_fingerprint_of(pks: &NotaryPublicKeys) -> Result<String, String> {
    let ed = pks.ed448_pk.as_ref().ok_or("pubkey bundle missing ed448_pk")?;
    let slh = pks
        .slh_dsa_128s_pk
        .as_ref()
        .ok_or("pubkey bundle missing slh_dsa_128s_pk")?;
    Ok(release_root_fingerprint(ed, slh))
}

/// A root-signed delegation of release-signing authority to an operational key.
#[derive(Debug, Clone)]
pub struct ReleaseGrant {
    pub grant_id: String,
    pub project: String,
    pub root_key_fingerprint: String,
    pub operational_key_fingerprint: String,
    pub issued_at_utc: String,
    pub not_before_utc: String,
    pub expires_at_utc: String,
}

fn grant_body_json(g: &ReleaseGrant, include_id: bool) -> String {
    let mut s = String::from("{\"format\":");
    s.push_str(&json_str(GRANT_FORMAT));
    if include_id {
        s.push_str(",\"grant_id\":");
        s.push_str(&json_str(&g.grant_id));
    }
    let _ = write!(
        s,
        ",\"project\":{},\"root_key_fingerprint\":{},\"operational_key_fingerprint\":{},\"issued_at_utc\":{},\"not_before_utc\":{},\"expires_at_utc\":{}}}",
        json_str(&g.project),
        json_str(&g.root_key_fingerprint),
        json_str(&g.operational_key_fingerprint),
        json_str(&g.issued_at_utc),
        json_str(&g.not_before_utc),
        json_str(&g.expires_at_utc),
    );
    s
}

fn compute_grant_id(g: &ReleaseGrant) -> String {
    let mut h = Blake3::new();
    h.update(GRANT_ID_DOMAIN);
    h.update(grant_body_json(g, false).as_bytes());
    hex::encode(h.finalize().as_bytes())
}

pub fn build_release_grant(
    project: &str,
    root_key_fingerprint: &str,
    operational_key_fingerprint: &str,
    issued_at_utc: &str,
    not_before_utc: &str,
    expires_at_utc: &str,
) -> Result<ReleaseGrant, String> {
    for (t, what) in [(issued_at_utc, "issued_at_utc"), (not_before_utc, "not_before_utc"), (expires_at_utc, "expires_at_utc")] {
        if !valid_iso_utc(t) {
            return Err(format!("{what} must be ISO UTC `YYYY-MM-DDTHH:MM:SSZ`"));
        }
    }
    if expires_at_utc <= not_before_utc {
        return Err("expires_at_utc must be after not_before_utc".into());
    }
    let mut g = ReleaseGrant {
        grant_id: String::new(),
        project: project.to_string(),
        root_key_fingerprint: root_key_fingerprint.to_string(),
        operational_key_fingerprint: operational_key_fingerprint.to_string(),
        issued_at_utc: issued_at_utc.to_string(),
        not_before_utc: not_before_utc.to_string(),
        expires_at_utc: expires_at_utc.to_string(),
    };
    g.grant_id = compute_grant_id(&g);
    Ok(g)
}

pub fn release_grant_to_json(g: &ReleaseGrant) -> Result<String, String> {
    if compute_grant_id(g) != g.grant_id {
        return Err("grant_id does not match grant body".into());
    }
    Ok(grant_body_json(g, true))
}

/// Parse a canonical grant; refuses non-canonical byte form and id mismatches.
pub fn release_grant_from_json(text: &str) -> Result<ReleaseGrant, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("grant is not valid JSON: {e}"))?;
    if v["format"] != GRANT_FORMAT {
        return Err("grant format tag mismatch".into());
    }
    let get = |k: &str| v[k].as_str().map(str::to_string).ok_or(format!("grant missing {k}"));
    let g = ReleaseGrant {
        grant_id: get("grant_id")?,
        project: get("project")?,
        root_key_fingerprint: get("root_key_fingerprint")?,
        operational_key_fingerprint: get("operational_key_fingerprint")?,
        issued_at_utc: get("issued_at_utc")?,
        not_before_utc: get("not_before_utc")?,
        expires_at_utc: get("expires_at_utc")?,
    };
    if compute_grant_id(&g) != g.grant_id {
        return Err("grant_id does not match grant body".into());
    }
    if grant_body_json(&g, true) != text {
        return Err("grant is not in canonical byte form".into());
    }
    for (t, what) in [
        (&g.issued_at_utc, "issued_at_utc"),
        (&g.not_before_utc, "not_before_utc"),
        (&g.expires_at_utc, "expires_at_utc"),
    ] {
        if !valid_iso_utc(t) {
            return Err(format!("grant {what} must be ISO UTC `YYYY-MM-DDTHH:MM:SSZ`"));
        }
    }
    if g.expires_at_utc <= g.not_before_utc {
        return Err("grant expires_at_utc must be after not_before_utc".into());
    }
    Ok(g)
}

/// Sign canonical grant bytes with the ROOT key. Fails closed before signing
/// if the seed's fingerprint does not match the grant's root_key_fingerprint.
pub fn sign_release_grant<R: rand::RngCore + rand::CryptoRng>(
    grant_bytes: &[u8],
    root_seed: &[u8; 32],
    rng: &mut R,
) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(grant_bytes).map_err(|_| "grant is not UTF-8")?;
    let g = release_grant_from_json(text)?;
    let (ed_pk, _) = ed448_keypair_from(root_seed)?;
    let (slh_pk, _) = slh128s_keypair_from(root_seed)?;
    if release_root_fingerprint(&ed_pk, &slh_pk) != g.root_key_fingerprint {
        return Err("root key does not match grant root_key_fingerprint — refusing to sign".into());
    }
    sign_canonical_doc(grant_bytes, root_seed, RELEASE_GRANT_CONTEXT.as_bytes(), rng)
}

/// Sign a canonical release manifest with an OPERATIONAL key under a grant.
/// Fails closed before signing unless the manifest is canonical, its project
/// is in grant scope, its `released_at_utc` falls inside the grant window,
/// and the seed's fingerprint matches the grant's operational key.
pub fn sign_release_manifest_operational<R: rand::RngCore + rand::CryptoRng>(
    manifest_bytes: &[u8],
    op_seed: &[u8; 32],
    grant: &ReleaseGrant,
    rng: &mut R,
) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(manifest_bytes).map_err(|_| "release manifest is not UTF-8")?;
    let manifest = release_manifest_from_json(text)?;
    if manifest.project != grant.project {
        return Err("SCOPE VIOLATION: manifest project outside grant scope — refusing to sign".into());
    }
    if manifest.released_at_utc < grant.not_before_utc || manifest.released_at_utc > grant.expires_at_utc {
        return Err("GRANT NOT VALID at release time — refusing to sign".into());
    }
    let (ed_pk, _) = ed448_keypair_from(op_seed)?;
    let (slh_pk, _) = slh128s_keypair_from(op_seed)?;
    if release_root_fingerprint(&ed_pk, &slh_pk) != grant.operational_key_fingerprint {
        return Err("operational key does not match grant — refusing to sign".into());
    }
    sign_canonical_doc(manifest_bytes, op_seed, RELEASE_SIGN_CONTEXT.as_bytes(), rng)
}

/// Verify a signed grant: canonical form, root pinning, proof.
pub fn verify_release_grant(
    grant_bytes: &[u8],
    proof_armored: &str,
    root_pks: &NotaryPublicKeys,
) -> Result<ReleaseGrant, String> {
    let text = std::str::from_utf8(grant_bytes).map_err(|_| "grant is not UTF-8")?;
    let g = release_grant_from_json(text)?;
    if key_fingerprint_of(root_pks)? != g.root_key_fingerprint {
        return Err("ROOT KEY MISMATCH: pubkey bundle does not match grant root_key_fingerprint".into());
    }
    verify_release_proof_ctx(&mut &*grant_bytes, proof_armored, root_pks, RELEASE_GRANT_CONTEXT.as_bytes())?;
    Ok(g)
}

/// A root-signed revocation of a grant.
#[derive(Debug, Clone)]
pub struct ReleaseRevocation {
    pub grant_id: String,
    pub revoked_at_utc: String,
    pub reason: String,
}

pub fn release_revocation_to_json(r: &ReleaseRevocation) -> String {
    format!(
        "{{\"format\":{},\"grant_id\":{},\"revoked_at_utc\":{},\"reason\":{}}}",
        json_str(REVOCATION_FORMAT),
        json_str(&r.grant_id),
        json_str(&r.revoked_at_utc),
        json_str(&r.reason),
    )
}

pub fn release_revocation_from_json(text: &str) -> Result<ReleaseRevocation, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("revocation is not valid JSON: {e}"))?;
    if v["format"] != REVOCATION_FORMAT {
        return Err("revocation format tag mismatch".into());
    }
    let r = ReleaseRevocation {
        grant_id: v["grant_id"].as_str().ok_or("revocation missing grant_id")?.to_string(),
        revoked_at_utc: v["revoked_at_utc"].as_str().ok_or("revocation missing revoked_at_utc")?.to_string(),
        reason: v["reason"].as_str().unwrap_or("").to_string(),
    };
    if release_revocation_to_json(&r) != text {
        return Err("revocation is not in canonical byte form".into());
    }
    if !valid_iso_utc(&r.revoked_at_utc) {
        return Err("revocation revoked_at_utc must be ISO UTC `YYYY-MM-DDTHH:MM:SSZ`".into());
    }
    Ok(r)
}

pub fn sign_release_revocation<R: rand::RngCore + rand::CryptoRng>(
    rev_bytes: &[u8],
    root_seed: &[u8; 32],
    rng: &mut R,
) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(rev_bytes).map_err(|_| "revocation is not UTF-8")?;
    release_revocation_from_json(text)?;
    sign_canonical_doc(rev_bytes, root_seed, RELEASE_REVOCATION_CONTEXT.as_bytes(), rng)
}

pub fn verify_release_revocation(
    rev_bytes: &[u8],
    proof_armored: &str,
    root_pks: &NotaryPublicKeys,
) -> Result<ReleaseRevocation, String> {
    let text = std::str::from_utf8(rev_bytes).map_err(|_| "revocation is not UTF-8")?;
    let r = release_revocation_from_json(text)?;
    verify_release_proof_ctx(&mut &*rev_bytes, proof_armored, root_pks, RELEASE_REVOCATION_CONTEXT.as_bytes())?;
    Ok(r)
}

/// What successful chain verification reports.
#[derive(Debug, Clone)]
pub struct ChainVerdict {
    pub release: ReleaseVerdict,
    pub grant_id: String,
    pub operational_key_fingerprint: String,
    pub grant_expires_at_utc: String,
}

/// Full chain verification for operationally-signed releases:
/// root pin → grant (root-signed, canonical, unrevoked, project + time in
/// scope) → operational key fingerprint match → manifest proof.
///
/// Time scope uses the manifest's `released_at_utc`: grants bound *issuance*,
/// not verification, so old releases keep verifying after the grant expires.
pub fn verify_release_chain(
    manifest_bytes: &[u8],
    manifest_proof: &str,
    op_pks: &NotaryPublicKeys,
    grant_bytes: &[u8],
    grant_proof: &str,
    root_pks: &NotaryPublicKeys,
    revocations: &[(&[u8], &str)],
) -> Result<ChainVerdict, String> {
    let grant = verify_release_grant(grant_bytes, grant_proof, root_pks)?;

    for (rev_bytes, rev_proof) in revocations {
        // The consumer explicitly presented this file as a revocation:
        // anything that does not verify cleanly is corruption or tampering,
        // not absence — fail closed rather than silently skipping it.
        let rev = verify_release_revocation(rev_bytes, rev_proof, root_pks)
            .map_err(|e| format!("presented revocation is invalid: {e}"))?;
        if rev.grant_id == grant.grant_id {
            return Err(format!("GRANT REVOKED at {} — refusing chain", rev.revoked_at_utc));
        }
    }

    let op_fp = key_fingerprint_of(op_pks)?;
    if op_fp != grant.operational_key_fingerprint {
        return Err("OPERATIONAL KEY MISMATCH: key does not match grant".into());
    }

    let text = std::str::from_utf8(manifest_bytes).map_err(|_| "release manifest is not UTF-8")?;
    let manifest = release_manifest_from_json(text)?;
    if manifest.project != grant.project {
        return Err(format!(
            "SCOPE VIOLATION: grant covers `{}` but manifest is `{}`",
            grant.project, manifest.project
        ));
    }
    if manifest.root_key_fingerprint != grant.root_key_fingerprint {
        return Err(
            "ROOT INCONSISTENCY: manifest root_key_fingerprint does not match the grant's root"
                .into(),
        );
    }
    if manifest.released_at_utc < grant.not_before_utc || manifest.released_at_utc > grant.expires_at_utc {
        return Err(format!(
            "GRANT NOT VALID at release time {} (window {}..{})",
            manifest.released_at_utc, grant.not_before_utc, grant.expires_at_utc
        ));
    }

    let legs = verify_release_proof(&mut &*manifest_bytes, manifest_proof, op_pks)?;
    Ok(ChainVerdict {
        release: ReleaseVerdict {
            legs,
            project: manifest.project,
            version: manifest.version,
            tag: manifest.tag,
            released_at_utc: manifest.released_at_utc,
            root_key_fingerprint: grant.root_key_fingerprint.clone(),
            artifacts: manifest.artifacts.len(),
        },
        grant_id: grant.grant_id,
        operational_key_fingerprint: op_fp,
        grant_expires_at_utc: grant.expires_at_utc,
    })
}


#[cfg(test)]
mod grant_tests {
    use super::*;

    #[test]
    fn grant_canonical_roundtrip_and_rejection() {
        let g = build_release_grant(
            "origin-crypto-sdk", &"a".repeat(64), &"b".repeat(64),
            "2026-12-04T00:00:00Z", "2026-12-04T00:00:00Z", "2027-06-01T00:00:00Z",
        ).unwrap();
        assert_eq!(g.grant_id.len(), 64);
        let json = release_grant_to_json(&g).unwrap();
        assert!(!json.contains(": ") && !json.contains(", "), "no structural whitespace");
        let parsed = release_grant_from_json(&json).unwrap();
        assert_eq!(parsed.grant_id, g.grant_id);
        // non-canonical whitespace refused
        assert!(release_grant_from_json(&json.replace("{\"format\"", "{ \"format\"")).is_err());
        // tampered body breaks id binding
        let tampered = json.replace("origin-crypto-sdk", "origin-other-sdk");
        assert!(release_grant_from_json(&tampered).is_err());
        // bad window ordering refused at build time
        assert!(build_release_grant(
            "p", &"a".repeat(64), &"b".repeat(64),
            "2026-12-04T00:00:00Z", "2027-06-01T00:00:00Z", "2026-12-04T00:00:00Z",
        ).is_err());
    }

    #[test]
    fn revocation_canonical_roundtrip() {
        let r = ReleaseRevocation {
            grant_id: "c".repeat(64),
            revoked_at_utc: "2027-01-01T00:00:00Z".into(),
            reason: "key compromise".into(),
        };
        let json = release_revocation_to_json(&r);
        let parsed = release_revocation_from_json(&json).unwrap();
        assert_eq!(parsed.grant_id, r.grant_id);
        assert!(release_revocation_from_json(&json.replace("\"grant_id\"", " \"grant_id\"")).is_err());
    }

    /// Full two-tier crypto roundtrip — slow (SLH-DSA), run release-mode.
    #[test]
    #[ignore]
    fn chain_roundtrip_release_mode() {
        let mut rng = rand::thread_rng();
        let root_seed = [0x42u8; 32];
        let op_seed = [0x77u8; 32];
        let root_pks = parse_pubkey_bundle(&pubkey_bundle_json(&root_seed).unwrap()).unwrap();
        let op_pks = parse_pubkey_bundle(&pubkey_bundle_json(&op_seed).unwrap()).unwrap();
        let root_fp = key_fingerprint_of(&root_pks).unwrap();
        let op_fp = key_fingerprint_of(&op_pks).unwrap();

        let grant = build_release_grant(
            "origin-crypto-sdk", &root_fp, &op_fp,
            "2026-12-04T00:00:00Z", "2026-12-01T00:00:00Z", "2027-06-01T00:00:00Z",
        ).unwrap();
        let grant_json = release_grant_to_json(&grant).unwrap();
        let grant_proof = String::from_utf8(sign_release_grant(grant_json.as_bytes(), &root_seed, &mut rng).unwrap()).unwrap();
        // root pinning: grant verifies under root
        verify_release_grant(grant_json.as_bytes(), &grant_proof, &root_pks).unwrap();
        // operational key cannot forge a grant naming itself
        assert!(sign_release_grant(grant_json.as_bytes(), &op_seed, &mut rng).is_err());

        // operational key signs a release manifest naming the ROOT fp
        let dir = std::env::temp_dir().join(format!("chain-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let art = dir.join("a.bin");
        std::fs::write(&art, b"artifact").unwrap();
        let (size, sha3, blake3) = dual_digest_file(&art).unwrap();
        let manifest = build_release_manifest(
            "origin-crypto-sdk", "0.13.0", "v0.13.0", "2026-12-04T12:00:00Z", &root_fp,
            vec![ReleaseArtifact { name: "a.bin".into(), size, sha3, blake3 }],
        ).unwrap();
        let mjson = release_manifest_to_json(&manifest).unwrap();
        let mproof = String::from_utf8(sign_release_manifest_operational(mjson.as_bytes(), &op_seed, &grant, &mut rng).unwrap()).unwrap();

        // green chain
        let verdict = verify_release_chain(
            mjson.as_bytes(), &mproof, &op_pks,
            grant_json.as_bytes(), &grant_proof, &root_pks, &[],
        ).unwrap();
        assert_eq!(verdict.grant_id, grant.grant_id);
        assert!(verdict.release.legs.iter().any(|l| l.contains("Ed448")));

        // wrong operational key fails
        let other_seed = [0x99u8; 32];
        let other_pks = parse_pubkey_bundle(&pubkey_bundle_json(&other_seed).unwrap()).unwrap();
        assert!(verify_release_chain(
            mjson.as_bytes(), &mproof, &other_pks,
            grant_json.as_bytes(), &grant_proof, &root_pks, &[],
        ).is_err());

        // out-of-scope project fails
        let wrong_project = mjson.replace("origin-crypto-sdk", "stoa");
        assert!(verify_release_chain(
            wrong_project.as_bytes(), &mproof, &op_pks,
            grant_json.as_bytes(), &grant_proof, &root_pks, &[],
        ).is_err());

        // revocation kills the chain
        let rev = ReleaseRevocation {
            grant_id: grant.grant_id.clone(),
            revoked_at_utc: "2026-12-05T00:00:00Z".into(),
            reason: "test".into(),
        };
        let rev_json = release_revocation_to_json(&rev);
        let rev_proof = String::from_utf8(sign_release_revocation(rev_json.as_bytes(), &root_seed, &mut rng).unwrap()).unwrap();
        let err = verify_release_chain(
            mjson.as_bytes(), &mproof, &op_pks,
            grant_json.as_bytes(), &grant_proof, &root_pks,
            &[(rev_json.as_bytes(), rev_proof.as_str())],
        ).unwrap_err();
        assert!(err.contains("REVOKED"), "{err}");

        // F2 regression: a presented revocation that does NOT verify must
        // fail closed, not be silently skipped.
        let garbage_rev_doc = br#"{"format":"origin-release-revocation-v1","grant_id":"x","revoked_at_utc":"2026-12-05T00:00:00Z","reason":""}"#;
        let err = verify_release_chain(
            mjson.as_bytes(), &mproof, &op_pks,
            grant_json.as_bytes(), &grant_proof, &root_pks,
            &[(garbage_rev_doc.as_slice(), "not-a-proof")],
        ).unwrap_err();
        assert!(err.contains("presented revocation is invalid"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "debug-profile SLH-DSA signing is minutes-scale; run in release mode"]
    fn chain_rejects_manifest_root_inconsistent_with_grant() {
        // F1 regression: a manifest whose declared root differs from the
        // grant's root must fail in chain mode even when the op-key proof
        // itself verifies over those exact bytes.
        let mut rng = rand::thread_rng();
        let root_seed = [0x31u8; 32];
        let op_seed = [0x32u8; 32];
        let foreign_seed = [0x33u8; 32];
        let root_pks = parse_pubkey_bundle(&pubkey_bundle_json(&root_seed).unwrap()).unwrap();
        let op_pks = parse_pubkey_bundle(&pubkey_bundle_json(&op_seed).unwrap()).unwrap();
        let foreign_pks = parse_pubkey_bundle(&pubkey_bundle_json(&foreign_seed).unwrap()).unwrap();
        let root_fp = key_fingerprint_of(&root_pks).unwrap();
        let foreign_fp = key_fingerprint_of(&foreign_pks).unwrap();

        let grant = build_release_grant(
            "origin-crypto-sdk", &root_fp, &key_fingerprint_of(&op_pks).unwrap(),
            "2026-12-04T00:00:00Z", "2026-12-04T00:00:00Z", "2027-06-04T00:00:00Z",
        ).unwrap();
        let grant_json = release_grant_to_json(&grant).unwrap();
        let grant_proof = String::from_utf8(
            sign_release_grant(grant_json.as_bytes(), &root_seed, &mut rng).unwrap()
        ).unwrap();

        let dir = std::env::temp_dir().join(format!("f1-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let art = dir.join("a.bin");
        std::fs::write(&art, b"artifact").unwrap();
        let (size, sha3, blake3) = dual_digest_file(&art).unwrap();
        let manifest = build_release_manifest(
            "origin-crypto-sdk", "0.13.0", "v0.13.0", "2026-12-04T12:00:00Z", &foreign_fp,
            vec![ReleaseArtifact { name: "a.bin".into(), size, sha3, blake3 }],
        ).unwrap();
        let mjson = release_manifest_to_json(&manifest).unwrap();
        let mproof = String::from_utf8(
            sign_release_manifest_operational(mjson.as_bytes(), &op_seed, &grant, &mut rng).unwrap()
        ).unwrap();

        let err = verify_release_chain(
            mjson.as_bytes(), &mproof, &op_pks,
            grant_json.as_bytes(), &grant_proof, &root_pks, &[],
        ).unwrap_err();
        assert!(err.contains("ROOT INCONSISTENCY"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn iso_shape_enforced_on_all_timestamp_fields() {
        // F3 regression: non-ISO timestamps must be rejected in every
        // canonical document type, at build AND parse time.
        let fp = hex::encode([0x11u8; 32]);
        let zeros = hex::encode([0u8; 32]);
        let art = ReleaseArtifact { name: "a".into(), size: 1, sha3: [0u8; 32], blake3: [0u8; 32] };

        assert!(build_release_manifest("p", "1", "v1", "not-a-date", &fp, vec![art]).is_err());
        let bad_manifest = format!(
            r#"{{"format":"origin-release-manifest-v1","project":"p","version":"1","tag":"v1","released_at_utc":"not-a-date","root_key_fingerprint":"{fp}","artifacts":[{{"name":"a","size":1,"sha3_256":"{zeros}","blake3":"{zeros}"}}]}}"#
        );
        assert!(release_manifest_from_json(&bad_manifest).is_err(), "non-ISO manifest must fail parse");

        let body = format!(
            r#"{{"format":"origin-release-grant-v1","project":"p","root_key_fingerprint":"{fp}","operational_key_fingerprint":"{fp}","issued_at_utc":"x","not_before_utc":"2026-12-04T00:00:00Z","expires_at_utc":"2027-06-04T00:00:00Z"}}"#
        );
        let mut h = Blake3::new();
        h.update(GRANT_ID_DOMAIN);
        h.update(body.as_bytes());
        let gid = hex::encode(h.finalize().as_bytes());
        let grant_text = format!(
            r#"{{"format":"origin-release-grant-v1","grant_id":"{gid}","project":"p","root_key_fingerprint":"{fp}","operational_key_fingerprint":"{fp}","issued_at_utc":"x","not_before_utc":"2026-12-04T00:00:00Z","expires_at_utc":"2027-06-04T00:00:00Z"}}"#
        );
        assert!(release_grant_from_json(&grant_text).is_err(), "non-ISO grant must fail parse");

        let rev_text = r#"{"format":"origin-release-revocation-v1","grant_id":"x","revoked_at_utc":"x","reason":""}"#;
        assert!(release_revocation_from_json(rev_text).is_err());

        let cont_text = format!(
            r#"{{"format":"origin-release-continuity-v1","root_key_fingerprint":"{fp}","successor_key_fingerprint":"{fp}","declared_at_utc":"x","note":""}}"#
        );
        assert!(release_continuity_from_json(&cont_text).is_err());
    }
}


// ── Root continuity precommitment ────────────────────────────────────────
//
// OpenBSD's lesson applied at the root tier: rotation is preplanned, never
// improvised. The cold root precommits to its successor in a signed
// document published long before rotation — consumers learn the chain of
// trust from signed history, not from any single channel at rotation time.

pub const RELEASE_CONTINUITY_CONTEXT: &str = "origin-release-continuity-v1";
const CONTINUITY_FORMAT: &str = "origin-release-continuity-v1";

/// A root-signed precommitment to a successor root key.
#[derive(Debug, Clone)]
pub struct ReleaseContinuity {
    pub root_key_fingerprint: String,
    pub successor_key_fingerprint: String,
    pub declared_at_utc: String,
    /// Optional free-form note (e.g. planned rotation window).
    pub note: String,
}

pub fn release_continuity_to_json(c: &ReleaseContinuity) -> String {
    format!(
        "{{\"format\":{},\"root_key_fingerprint\":{},\"successor_key_fingerprint\":{},\"declared_at_utc\":{},\"note\":{}}}",
        json_str(CONTINUITY_FORMAT),
        json_str(&c.root_key_fingerprint),
        json_str(&c.successor_key_fingerprint),
        json_str(&c.declared_at_utc),
        json_str(&c.note),
    )
}

pub fn release_continuity_from_json(text: &str) -> Result<ReleaseContinuity, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("continuity document is not valid JSON: {e}"))?;
    if v["format"] != CONTINUITY_FORMAT {
        return Err("continuity document format tag mismatch".into());
    }
    let c = ReleaseContinuity {
        root_key_fingerprint: v["root_key_fingerprint"].as_str().ok_or("missing root_key_fingerprint")?.to_string(),
        successor_key_fingerprint: v["successor_key_fingerprint"].as_str().ok_or("missing successor_key_fingerprint")?.to_string(),
        declared_at_utc: v["declared_at_utc"].as_str().ok_or("missing declared_at_utc")?.to_string(),
        note: v["note"].as_str().unwrap_or("").to_string(),
    };
    if release_continuity_to_json(&c) != text {
        return Err("continuity document is not in canonical byte form".into());
    }
    if !valid_iso_utc(&c.declared_at_utc) {
        return Err("continuity declared_at_utc must be ISO UTC `YYYY-MM-DDTHH:MM:SSZ`".into());
    }
    Ok(c)
}

/// Sign a continuity document with the CURRENT root — fails closed if the
/// seed is not the root the document speaks for. A continuity statement is
/// only meaningful signed by the key being succeeded.
pub fn sign_release_continuity<R: rand::RngCore + rand::CryptoRng>(
    doc_bytes: &[u8],
    root_seed: &[u8; 32],
    rng: &mut R,
) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(doc_bytes).map_err(|_| "continuity document is not UTF-8")?;
    let c = release_continuity_from_json(text)?;
    let (ed_pk, _) = ed448_keypair_from(root_seed)?;
    let (slh_pk, _) = slh128s_keypair_from(root_seed)?;
    if release_root_fingerprint(&ed_pk, &slh_pk) != c.root_key_fingerprint {
        return Err("root key does not match document root_key_fingerprint — refusing to sign".into());
    }
    sign_canonical_doc(doc_bytes, root_seed, RELEASE_CONTINUITY_CONTEXT.as_bytes(), rng)
}

pub fn verify_release_continuity(
    doc_bytes: &[u8],
    proof_armored: &str,
    root_pks: &NotaryPublicKeys,
) -> Result<ReleaseContinuity, String> {
    let text = std::str::from_utf8(doc_bytes).map_err(|_| "continuity document is not UTF-8")?;
    let c = release_continuity_from_json(text)?;
    if key_fingerprint_of(root_pks)? != c.root_key_fingerprint {
        return Err("ROOT KEY MISMATCH: pubkey bundle does not match document root_key_fingerprint".into());
    }
    verify_release_proof_ctx(&mut &*doc_bytes, proof_armored, root_pks, RELEASE_CONTINUITY_CONTEXT.as_bytes())?;
    Ok(c)
}

#[cfg(test)]
mod continuity_tests {
    use super::*;

    #[test]
    fn continuity_canonical_roundtrip_and_rejection() {
        let c = ReleaseContinuity {
            root_key_fingerprint: "a".repeat(64),
            successor_key_fingerprint: "b".repeat(64),
            declared_at_utc: "2026-12-04T00:00:00Z".into(),
            note: "planned rotation 2027-H2".into(),
        };
        let json = release_continuity_to_json(&c);
        assert!(!json.contains(": ") && !json.contains(", "), "no structural whitespace");
        let parsed = release_continuity_from_json(&json).unwrap();
        assert_eq!(parsed.successor_key_fingerprint, c.successor_key_fingerprint);
        assert!(release_continuity_from_json(&json.replace("\"note\"", " \"note\"")).is_err());
        assert!(release_continuity_from_json(&json.replace("\"format\"", "\"fmt\"")).is_err());
    }
}

// ── Sovereign attestation fabric ─────────────────────────────────────────
//
// A signed append-only hash chain over authority events. The chain is not a
// blockchain and not version control: exactly the key named by an entry could
// have written that entry, and the hash linkage proves the order of those
// attestations. Git distributes the files; the proofs are the evidence layer.
// See note 25 for the ratified design.

pub const RELEASE_LOG_ENTRY_FORMAT: &str = "origin-release-log-entry-v1";
pub const RELEASE_LOG_ENTRY_CONTEXT: &str = "origin-release-log-entry-v1";
pub const RELEASE_LOG_EVENT_GENESIS: &str = "genesis";
pub const RELEASE_LOG_EVENT_GRANT: &str = "grant";
pub const RELEASE_LOG_EVENT_RELEASE: &str = "release";
pub const RELEASE_LOG_EVENT_REVOCATION: &str = "revocation";
pub const RELEASE_LOG_EVENT_CONTINUITY: &str = "continuity";

/// v1 registered event types. Unknown types are deliberately valid at the
/// chain layer: future lanes can extend the registry without breaking mirrors.
pub const RELEASE_LOG_EVENT_TYPES_V1: &[&str] = &[
    RELEASE_LOG_EVENT_GENESIS,
    RELEASE_LOG_EVENT_GRANT,
    RELEASE_LOG_EVENT_RELEASE,
    RELEASE_LOG_EVENT_REVOCATION,
    RELEASE_LOG_EVENT_CONTINUITY,
];

/// BLAKE3 hex digest of arbitrary bytes. Attestation entries commit to event
/// documents by this digest; the documents themselves stay out of the chain.
pub fn blake3_hex(bytes: &[u8]) -> String {
    let mut h = Blake3::new();
    h.update(bytes);
    hex::encode(h.finalize().as_bytes())
}

/// Canonical filename stem for a chain entry. Six digits keep the files
/// lexicographically sortable while remaining human-readable (`000000.json`).
pub fn release_log_file_stem(seq: u64) -> String {
    format!("{seq:06}")
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// One canonical attestation-chain entry. Hash fields are lowercase hex.
/// `event_time_claim` is explicitly a claim: sequence ordering is the real
/// evidence, wall-clock time is informational.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseLogEntry {
    pub seq: u64,
    pub prev_hash: String,
    pub event_type: String,
    pub event_hash: String,
    pub event_time_claim: String,
    pub signer_fingerprint: String,
}

fn validate_release_log_entry(entry: &ReleaseLogEntry) -> Result<(), String> {
    if entry.event_type.is_empty() {
        return Err("log entry event_type must be non-empty".into());
    }
    if !valid_hex64(&entry.prev_hash) {
        return Err("log entry prev_hash must be 64 lowercase hex characters".into());
    }
    if !valid_hex64(&entry.event_hash) {
        return Err("log entry event_hash must be 64 lowercase hex characters".into());
    }
    if !valid_hex64(&entry.signer_fingerprint) {
        return Err("log entry signer_fingerprint must be 64 lowercase hex characters".into());
    }
    if !valid_iso_utc(&entry.event_time_claim) {
        return Err("log entry event_time_claim must be ISO UTC `YYYY-MM-DDTHH:MM:SSZ`".into());
    }
    Ok(())
}

/// Serialize an attestation entry in canonical frozen form.
pub fn release_log_entry_to_json(entry: &ReleaseLogEntry) -> Result<String, String> {
    validate_release_log_entry(entry)?;
    Ok(format!(
        "{{\"format\":\"{}\",\"seq\":{},\"prev_hash\":{},\"event_type\":{},\"event_hash\":{},\"event_time_claim\":{},\"signer_fingerprint\":{}}}",
        RELEASE_LOG_ENTRY_FORMAT,
        entry.seq,
        json_str(&entry.prev_hash),
        json_str(&entry.event_type),
        json_str(&entry.event_hash),
        json_str(&entry.event_time_claim),
        json_str(&entry.signer_fingerprint),
    ))
}

/// Parse and validate a canonical attestation entry. Non-canonical byte form,
/// unknown fields, wrong key order, malformed hashes, and malformed time
/// claims are all refused.
pub fn release_log_entry_from_json(text: &str) -> Result<ReleaseLogEntry, String> {
    let v: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| format!("log entry is not valid JSON: {e}"))?;
    if v["format"] != RELEASE_LOG_ENTRY_FORMAT {
        return Err("log entry format tag mismatch".into());
    }
    let entry = ReleaseLogEntry {
        seq: v["seq"].as_u64().ok_or("log entry missing seq")?,
        prev_hash: v["prev_hash"].as_str().ok_or("log entry missing prev_hash")?.to_string(),
        event_type: v["event_type"].as_str().ok_or("log entry missing event_type")?.to_string(),
        event_hash: v["event_hash"].as_str().ok_or("log entry missing event_hash")?.to_string(),
        event_time_claim: v["event_time_claim"]
            .as_str()
            .ok_or("log entry missing event_time_claim")?
            .to_string(),
        signer_fingerprint: v["signer_fingerprint"]
            .as_str()
            .ok_or("log entry missing signer_fingerprint")?
            .to_string(),
    };
    let canonical = release_log_entry_to_json(&entry)?;
    if canonical != text {
        return Err("log entry is not in canonical byte form".into());
    }
    Ok(entry)
}

/// Construct and validate a log entry from already-formed fields.
pub fn build_release_log_entry(
    seq: u64,
    prev_hash: &str,
    event_type: &str,
    event_hash: &str,
    event_time_claim: &str,
    signer_fingerprint: &str,
) -> Result<ReleaseLogEntry, String> {
    let entry = ReleaseLogEntry {
        seq,
        prev_hash: prev_hash.to_string(),
        event_type: event_type.to_string(),
        event_hash: event_hash.to_string(),
        event_time_claim: event_time_claim.to_string(),
        signer_fingerprint: signer_fingerprint.to_string(),
    };
    validate_release_log_entry(&entry)?;
    Ok(entry)
}

/// Hash of a validated entry's canonical bytes.
pub fn release_log_entry_hash(entry: &ReleaseLogEntry) -> Result<String, String> {
    let json = release_log_entry_to_json(entry)?;
    Ok(blake3_hex(json.as_bytes()))
}

/// Hash of canonical entry bytes exactly as they appear on disk.
pub fn release_log_entry_hash_bytes(canonical_entry_bytes: &[u8]) -> String {
    blake3_hex(canonical_entry_bytes)
}

/// Zero-lattice fingerprint of a notary public-key bundle. This fingerprint
/// names both roots and operational keys inside the attestation chain.
pub fn release_key_fingerprint(pks: &NotaryPublicKeys) -> Result<String, String> {
    key_fingerprint_of(pks)
}

/// Zero-lattice fingerprint of the public keys derived from a seed.
pub fn release_key_fingerprint_from_seed(seed: &[u8; 32]) -> Result<String, String> {
    let (ed_pk, _) = ed448_keypair_from(seed)?;
    let (slh_pk, _) = slh128s_keypair_from(seed)?;
    Ok(release_root_fingerprint(&ed_pk, &slh_pk))
}

/// Build the genesis entry: seq 0, zero prev_hash, and an event commitment to
/// the canonical root public-key bundle. The entry hash is the value embedded
/// in RELEASE-KEYS.md as the chain's trust anchor.
pub fn build_release_log_genesis(
    root_pks: &NotaryPublicKeys,
    event_time_claim: &str,
) -> Result<ReleaseLogEntry, String> {
    let signer_fingerprint = key_fingerprint_of(root_pks)?;
    let bundle = pubkey_bundle_canonical_json(root_pks)?;
    let event_hash = blake3_hex(bundle.as_bytes());
    build_release_log_entry(
        0,
        &"0".repeat(64),
        RELEASE_LOG_EVENT_GENESIS,
        &event_hash,
        event_time_claim,
        &signer_fingerprint,
    )
}

/// Build the successor entry after a validated chain head. `event_hash` must
/// already be the BLAKE3 hex digest of the canonical event document bytes.
pub fn build_release_log_successor(
    head: &ReleaseLogEntry,
    event_type: &str,
    event_hash: &str,
    event_time_claim: &str,
    signer_fingerprint: &str,
) -> Result<ReleaseLogEntry, String> {
    let seq = head.seq.checked_add(1).ok_or("log sequence number overflow")?;
    let prev_hash = release_log_entry_hash(head)?;
    build_release_log_entry(seq, &prev_hash, event_type, event_hash, event_time_claim, signer_fingerprint)
}

/// Sign a canonical attestation entry. Fails closed unless the seed's
/// zero-lattice fingerprint is the entry's declared signer fingerprint.
pub fn sign_release_log_entry<R: rand::RngCore + rand::CryptoRng>(
    entry_bytes: &[u8],
    seed: &[u8; 32],
    rng: &mut R,
) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(entry_bytes).map_err(|_| "log entry is not UTF-8")?;
    let entry = release_log_entry_from_json(text)?;
    if release_key_fingerprint_from_seed(seed)? != entry.signer_fingerprint {
        return Err("signing key does not match log entry signer_fingerprint — refusing to sign".into());
    }
    sign_canonical_doc(entry_bytes, seed, RELEASE_LOG_ENTRY_CONTEXT.as_bytes(), rng)
}

/// Verify one canonical attestation entry against the public keys of its
/// declared signer. This validates self-authentication only; chain linkage is
/// verified by `verify_release_log_chain`.
pub fn verify_release_log_entry(
    entry_bytes: &[u8],
    proof_armored: &str,
    pks: &NotaryPublicKeys,
) -> Result<ReleaseLogEntry, String> {
    let text = std::str::from_utf8(entry_bytes).map_err(|_| "log entry is not UTF-8")?;
    let entry = release_log_entry_from_json(text)?;
    if key_fingerprint_of(pks)? != entry.signer_fingerprint {
        return Err("SIGNER KEY MISMATCH: pubkey bundle does not match log entry signer_fingerprint".into());
    }
    verify_release_proof_ctx(
        &mut &*entry_bytes,
        proof_armored,
        pks,
        RELEASE_LOG_ENTRY_CONTEXT.as_bytes(),
    )?;
    Ok(entry)
}

/// Validate the non-cryptographic chain invariant over canonical entry bytes:
/// contiguous sequence numbers, prev_hash linkage, exactly one genesis at seq
/// 0, and no later genesis entries. Unknown non-genesis event types are
/// preserved by construction.
pub fn verify_release_log_chain_structure(entry_bytes: &[&[u8]]) -> Result<Vec<ReleaseLogEntry>, String> {
    if entry_bytes.is_empty() {
        return Err("attestation chain is empty".into());
    }
    let mut entries = Vec::with_capacity(entry_bytes.len());
    let mut expected_prev = "0".repeat(64);
    for (index, bytes) in entry_bytes.iter().enumerate() {
        let expected_seq = u64::try_from(index).map_err(|_| "chain length exceeds u64")?;
        let text = std::str::from_utf8(bytes).map_err(|_| format!("log entry {expected_seq} is not UTF-8"))?;
        let entry = release_log_entry_from_json(text)
            .map_err(|e| format!("log entry {expected_seq}: {e}"))?;
        if entry.seq != expected_seq {
            return Err(format!(
                "log entry sequence mismatch: expected {expected_seq}, found {}",
                entry.seq
            ));
        }
        if entry.prev_hash != expected_prev {
            return Err(format!("log entry {expected_seq} prev_hash linkage mismatch"));
        }
        if expected_seq == 0 && entry.event_type != RELEASE_LOG_EVENT_GENESIS {
            return Err("attestation chain must begin with a genesis entry".into());
        }
        if expected_seq != 0 && entry.event_type == RELEASE_LOG_EVENT_GENESIS {
            return Err(format!("genesis event repeated at log entry {expected_seq}"));
        }
        expected_prev = release_log_entry_hash_bytes(bytes);
        entries.push(entry);
    }
    Ok(entries)
}

/// What successful attestation-chain verification reports.
#[derive(Debug, Clone)]
pub struct ReleaseLogChainVerdict {
    pub entry_count: usize,
    pub genesis_entry_hash: String,
    pub head_seq: u64,
    pub head_entry_hash: String,
    pub root_key_fingerprint: String,
    pub event_counts: BTreeMap<String, usize>,
    pub signer_counts: BTreeMap<String, usize>,
    pub log_entries: Vec<ReleaseLogEntry>,
}

/// Verify a complete attestation chain against a keyring of trusted public
/// bundles. Every entry must be signed by the key its `signer_fingerprint`
/// names, and genesis must commit to the canonical public bundle of the
/// genesis signer.
///
/// This deliberately does not interpret event payloads or signer roles: the
/// chain proves who attested to which event hash in what order. Semantic
/// checks (grant scope, windows, artifact digests, root succession) remain in
/// `release-verify` and consumer policy.
pub fn verify_release_log_chain(
    entries: &[(&[u8], &str)],
    keyring: &[NotaryPublicKeys],
) -> Result<ReleaseLogChainVerdict, String> {
    if keyring.is_empty() {
        return Err("attestation-chain verification requires at least one public-key bundle".into());
    }
    let byte_refs: Vec<&[u8]> = entries.iter().map(|(bytes, _)| *bytes).collect();
    let parsed = verify_release_log_chain_structure(&byte_refs)?;

    let mut keys: Vec<(String, &NotaryPublicKeys, String)> = Vec::with_capacity(keyring.len());
    for (index, pks) in keyring.iter().enumerate() {
        let fp = key_fingerprint_of(pks).map_err(|e| format!("keyring entry {index}: {e}"))?;
        let canonical = pubkey_bundle_canonical_json(pks)?;
        keys.push((fp, pks, canonical));
    }

    let root_fp = parsed[0].signer_fingerprint.clone();
    let mut event_counts = BTreeMap::new();
    let mut signer_counts = BTreeMap::new();
    for (index, entry) in parsed.iter().enumerate() {
        let (bytes, proof) = entries[index];
        let Some((_, signer_pks, signer_bundle)) =
            keys.iter().find(|(fp, _, _)| fp == &entry.signer_fingerprint)
        else {
            return Err(format!(
                "log entry {index} signer {} is not in the supplied keyring",
                entry.signer_fingerprint
            ));
        };
        verify_release_log_entry(bytes, proof, signer_pks)
            .map_err(|e| format!("log entry {index}: {e}"))?;
        if index == 0 {
            let expected_genesis_event_hash = blake3_hex(signer_bundle.as_bytes());
            if entry.event_hash != expected_genesis_event_hash {
                return Err("genesis entry does not commit to the canonical root public-key bundle".into());
            }
        }
        *event_counts.entry(entry.event_type.clone()).or_insert(0) += 1;
        *signer_counts.entry(entry.signer_fingerprint.clone()).or_insert(0) += 1;
    }

    let genesis_entry_hash = release_log_entry_hash_bytes(entries[0].0);
    let (head_bytes, _) = entries[entries.len() - 1];
    let head_entry_hash = release_log_entry_hash_bytes(head_bytes);
    Ok(ReleaseLogChainVerdict {
        entry_count: parsed.len(),
        genesis_entry_hash,
        head_seq: parsed[parsed.len() - 1].seq,
        head_entry_hash,
        root_key_fingerprint: root_fp,
        event_counts,
        signer_counts,
        log_entries: parsed,
    })
}

#[cfg(test)]
mod release_log_tests {
    use super::*;

    fn hex64(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn genesis_entry() -> ReleaseLogEntry {
        build_release_log_entry(
            0,
            &"0".repeat(64),
            RELEASE_LOG_EVENT_GENESIS,
            &hex64(0xab),
            "2026-12-04T00:00:00Z",
            &hex64(0x22),
        )
        .unwrap()
    }

    #[test]
    fn log_entry_canonical_roundtrip_and_rejection() {
        let entry = genesis_entry();
        let json = release_log_entry_to_json(&entry).unwrap();
        assert!(!json.contains(": ") && !json.contains(", "), "no structural whitespace");
        assert_eq!(release_log_entry_from_json(&json).unwrap(), entry);
        assert!(release_log_entry_from_json(&json.replace("{\"format\"", "{ \"format\"")).is_err());
        assert!(release_log_entry_from_json(&json.replace("\"seq\":0", "\"seq\":00")).is_err());
        assert!(release_log_entry_from_json(&json.replace("\"event_type\"", "\"eventType\"")).is_err());
        let uppercase = json.replace(&hex64(0xab), &hex64(0xab).to_uppercase());
        assert!(release_log_entry_from_json(&uppercase).is_err());
    }

    #[test]
    fn log_entry_validation_rejects_bad_time_and_empty_type() {
        assert!(build_release_log_entry(
            0, &"0".repeat(64), "", &hex64(1), "2026-12-04T00:00:00Z", &hex64(2),
        ).is_err());
        assert!(build_release_log_entry(
            0, &"0".repeat(64), "genesis", &hex64(1), "2026-12-04T00:00:00+00:00", &hex64(2),
        ).is_err());
    }

    #[test]
    fn chain_structure_links_entries_and_preserves_unknown_types() {
        let genesis = genesis_entry();
        let genesis_json = release_log_entry_to_json(&genesis).unwrap();
        let release = build_release_log_successor(
            &genesis,
            RELEASE_LOG_EVENT_RELEASE,
            &hex64(0x33),
            "2026-12-04T00:01:00Z",
            &hex64(0x44),
        )
        .unwrap();
        let release_json = release_log_entry_to_json(&release).unwrap();
        let unknown = build_release_log_successor(
            &release,
            "future-lane-event",
            &hex64(0x55),
            "2026-12-04T00:02:00Z",
            &hex64(0x44),
        )
        .unwrap();
        let unknown_json = release_log_entry_to_json(&unknown).unwrap();
        let chain = [genesis_json.as_bytes(), release_json.as_bytes(), unknown_json.as_bytes()];
        let parsed = verify_release_log_chain_structure(&chain).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[2].event_type, "future-lane-event");
    }

    #[test]
    fn chain_structure_fails_closed_on_ordering_tampering() {
        let genesis = genesis_entry();
        let genesis_json = release_log_entry_to_json(&genesis).unwrap();
        let release = build_release_log_successor(
            &genesis,
            RELEASE_LOG_EVENT_RELEASE,
            &hex64(0x33),
            "2026-12-04T00:01:00Z",
            &hex64(0x44),
        )
        .unwrap();
        let release_json = release_log_entry_to_json(&release).unwrap();

        let mut wrong_seq = release.clone();
        wrong_seq.seq = 7;
        let wrong_seq_json = release_log_entry_to_json(&wrong_seq).unwrap();
        assert!(verify_release_log_chain_structure(&[genesis_json.as_bytes(), wrong_seq_json.as_bytes()]).is_err());

        let mut wrong_prev = release.clone();
        wrong_prev.prev_hash = hex64(0x99);
        let wrong_prev_json = release_log_entry_to_json(&wrong_prev).unwrap();
        assert!(verify_release_log_chain_structure(&[genesis_json.as_bytes(), wrong_prev_json.as_bytes()]).is_err());
        assert!(verify_release_log_chain_structure(&[release_json.as_bytes()]).is_err());
    }

    #[test]
    fn pubkey_bundle_canonical_bytes_are_strict() {
        let bundle = pubkey_bundle_json(&[0x42u8; 32]).unwrap();
        let canonical = canonical_pubkey_bundle_bytes(&bundle).unwrap();
        assert_eq!(canonical, bundle.as_bytes());
        let value: serde_json::Value = serde_json::from_str(&bundle).unwrap();
        let pretty = serde_json::to_string_pretty(&value).unwrap();
        assert!(canonical_pubkey_bundle_bytes(&pretty).is_err());
        assert!(canonical_pubkey_bundle_bytes(&format!("{bundle}\n")).is_err());
    }

    /// Full cryptographic chain roundtrip — slow (SLH-DSA), run release-mode.
    #[test]
    #[ignore = "debug-profile SLH-DSA-128s signing is minutes-scale; run in release mode"]
    fn release_log_chain_roundtrip_release_mode() {
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::from_seed([0x71u8; 32]);
        let root_seed = [0x42u8; 32];
        let op_seed = [0x77u8; 32];
        let root_pks = parse_pubkey_bundle(&pubkey_bundle_json(&root_seed).unwrap()).unwrap();
        let op_pks = parse_pubkey_bundle(&pubkey_bundle_json(&op_seed).unwrap()).unwrap();
        let root_fp = key_fingerprint_of(&root_pks).unwrap();
        let op_fp = key_fingerprint_of(&op_pks).unwrap();

        let genesis = build_release_log_genesis(&root_pks, "2026-12-04T00:00:00Z").unwrap();
        let genesis_json = release_log_entry_to_json(&genesis).unwrap();
        let genesis_proof = String::from_utf8(
            sign_release_log_entry(genesis_json.as_bytes(), &root_seed, &mut rng).unwrap(),
        )
        .unwrap();

        let grant = build_release_log_successor(
            &genesis,
            RELEASE_LOG_EVENT_GRANT,
            &blake3_hex(b"grant-event"),
            "2026-12-04T00:01:00Z",
            &root_fp,
        )
        .unwrap();
        let grant_json = release_log_entry_to_json(&grant).unwrap();
        let grant_proof = String::from_utf8(
            sign_release_log_entry(grant_json.as_bytes(), &root_seed, &mut rng).unwrap(),
        )
        .unwrap();

        let release = build_release_log_successor(
            &grant,
            RELEASE_LOG_EVENT_RELEASE,
            &blake3_hex(b"release-event"),
            "2026-12-04T00:02:00Z",
            &op_fp,
        )
        .unwrap();
        let release_json = release_log_entry_to_json(&release).unwrap();
        let release_proof = String::from_utf8(
            sign_release_log_entry(release_json.as_bytes(), &op_seed, &mut rng).unwrap(),
        )
        .unwrap();

        let chain = [
            (genesis_json.as_bytes(), genesis_proof.as_str()),
            (grant_json.as_bytes(), grant_proof.as_str()),
            (release_json.as_bytes(), release_proof.as_str()),
        ];
        let keyring = [root_pks.clone(), op_pks.clone()];
        let verdict = verify_release_log_chain(&chain, &keyring).unwrap();
        assert_eq!(verdict.entry_count, 3);
        assert_eq!(verdict.head_seq, 2);
        assert_eq!(verdict.event_counts[RELEASE_LOG_EVENT_RELEASE], 1);
        assert_eq!(verdict.signer_counts[&op_fp], 1);

        // Missing the operational key makes the stream unverifiable.
        let root_only = [root_pks.clone()];
        assert!(verify_release_log_chain(&chain, &root_only).is_err());
    }
}
