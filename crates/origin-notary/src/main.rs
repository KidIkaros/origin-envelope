//! # origin-notary — Pre-Collapse Re-Notarization (Note 06 Play 3)
//!
//! Records dual-hash (SHA3-256 + BLAKE3) digests of files, seals a Merkle
//! checkpoint with an `OriginEnvelope` detached proof
//! (Ed25519 + Falcon-1024 + SLH-DSA — three independent signature families),
//! and verifies fully offline.
//!
//! Wall-clock honesty: the checkpoint carries a timestamp, but the tool
//! proves integrity and relative sequence only. Non-equivocation of time
//! requires publishing the printed root hash to an external anchor (git
//! commit, DNS TXT, transparency log). The tool says so; it does not pretend.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::exit;

use blake3::Hasher as Blake3;
use chrono::Utc;
use clap::{Parser, Subcommand};
use origin_crypto_sdk::pqc::slhdsa;
use origin_crypto_sdk::prelude::MemoryTier;
use sha3::{Digest, Sha3_256};

use origin_envelope::{SigningIdentity, SignerPublicKeys, TrustPolicy};

const SLH_DERIVATION_DOMAIN: &[u8] = b"origin-notary-slh-v1";
const CHECKPOINT_FORMAT: &str = "origin-notary-checkpoint-v1";

#[derive(Parser)]
#[command(name = "origin-notary", version, about = "Pre-collapse re-notarization: dual-hash Merkle checkpoints over your files.")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a new notary key as a passphrase-encrypted blob (ORGB v2,
    /// Argon2id + XChaCha20-Poly1305). This is the recommended key format;
    /// raw hex seed files are legacy.
    Keygen {
        /// Where to write the encrypted key blob.
        #[arg(short, long, default_value = "key.blob")]
        out: PathBuf,
        /// Argon2id memory tier: nano (8 MiB) | standard (64 MiB) | sovereign (256 MiB).
        #[arg(short, long, default_value = "standard")]
        tier: String,
        /// Read the passphrase from this file instead of a hidden prompt.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Digest files/directories into a manifest (never modifies originals).
    Record {
        /// Files or directories to record.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Where to write the manifest JSON.
        #[arg(short, long, default_value = "manifest.json")]
        out: PathBuf,
    },
    /// Seal a manifest into a Merkle checkpoint + detached hybrid proof.
    Seal {
        /// Manifest produced by `record`.
        #[arg(short, long)]
        manifest: PathBuf,
        /// Key file: an encrypted key blob (from `keygen`) or a legacy raw
        /// 32-byte hex seed file.
        #[arg(short, long)]
        key: PathBuf,
        /// Read the key passphrase from this file instead of a hidden prompt
        /// (encrypted blobs only).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Human-readable context bound into the proof (e.g. "contracts-2026").
        #[arg(short, long, default_value = "")]
        context: String,
        /// Output stem: writes <stem>.checkpoint.json + <stem>.proof (armored).
        #[arg(short, long, default_value = "checkpoint")]
        out: PathBuf,
    },
    /// Verify a checkpoint + proof against a manifest, fully offline.
    /// Verification needs only PUBLIC key material: pass --pubkey, or --key
    /// if you are the sealer (the public bundle is derived from it).
    Verify {
        #[arg(short, long)]
        manifest: PathBuf,
        #[arg(short, long)]
        checkpoint: PathBuf,
        #[arg(short, long)]
        proof: PathBuf,
        /// Sealer's key file (encrypted blob or legacy hex seed) — derives
        /// the public bundle.
        #[arg(short, long, conflicts_with = "pubkey")]
        key: Option<PathBuf>,
        /// Read the key passphrase from this file instead of a hidden prompt
        /// (encrypted blobs only).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Public-key bundle from `export-key` — safe to hold, enables
        /// verification without any secret material.
        #[arg(long, conflicts_with = "key")]
        pubkey: Option<PathBuf>,
        /// Also re-digest the local files and confirm they still match the
        /// manifest. Paths resolve under this root (default: manifest paths
        /// as recorded).
        #[arg(long)]
        files: Option<Option<PathBuf>>,
    },
    /// Export the public-key bundle for a key. Give this file to anyone who
    /// should be able to VERIFY your checkpoints — it contains no secrets.
    ExportKey {
        #[arg(short, long)]
        key: PathBuf,
        /// Read the key passphrase from this file instead of a hidden prompt
        /// (encrypted blobs only).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(short, long, default_value = "pubkey.json")]
        out: PathBuf,
    },
    /// Produce a per-file inclusion receipt: proves ONE file was in the
    /// sealed checkpoint. Self-contained — embeds the checkpoint, the
    /// armored envelope proof, and the public-key bundle, so a third party
    /// can verify it with no other files.
    Prove {
        #[arg(short, long)]
        manifest: PathBuf,
        #[arg(short, long)]
        checkpoint: PathBuf,
        #[arg(short, long)]
        proof: PathBuf,
        #[arg(short, long)]
        key: PathBuf,
        /// Read the key passphrase from this file instead of a hidden prompt
        /// (encrypted blobs only).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// The file to prove (path as recorded in the manifest).
        #[arg(long)]
        file: String,
        #[arg(short, long, default_value = "receipt.json")]
        out: PathBuf,
    },
    /// Verify a self-contained inclusion receipt. Optionally confirm the
    /// file's current on-disk content still matches.
    VerifyProof {
        #[arg(short, long)]
        receipt: PathBuf,
        /// Pinned public-key bundle: if given, the receipt's embedded bundle
        /// must match it exactly (protects against sealer substitution).
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Current on-disk location of the file, to confirm content matches.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Print the checkpoint's Merkle root for external anchoring
    /// (git commit message, DNS TXT, transparency log).
    Anchor {
        #[arg(short, long)]
        checkpoint: PathBuf,
    },
}

fn main() {
    // Piping to `head` etc. must not panic on EPIPE; restore default SIGPIPE.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    if let Err(e) = run(cli.cmd) {
        eprintln!("error: {e}");
        exit(1);
    }
}

fn run(cmd: Cmd) -> Result<(), String> {
    match cmd {
        Cmd::Keygen { out, tier, passphrase_file } => {
            cmd_keygen(&out, &tier, passphrase_file.as_deref())
        }
        Cmd::Record { paths, out } => cmd_record(&paths, &out),
        Cmd::Seal { manifest, key, passphrase_file, context, out } => {
            cmd_seal(&manifest, &key, passphrase_file.as_deref(), &context, &out)
        }
        Cmd::Verify { manifest, checkpoint, proof, key, passphrase_file, pubkey, files } => {
            cmd_verify(
                &manifest,
                &checkpoint,
                &proof,
                key,
                passphrase_file.as_deref(),
                pubkey,
                files.flatten(),
            )
        }
        Cmd::ExportKey { key, passphrase_file, out } => {
            cmd_export_key(&key, passphrase_file.as_deref(), &out)
        }
        Cmd::Prove { manifest, checkpoint, proof, key, passphrase_file, file, out } => {
            cmd_prove(&manifest, &checkpoint, &proof, &key, passphrase_file.as_deref(), &file, &out)
        }
        Cmd::VerifyProof { receipt, pubkey, file } => {
            cmd_verify_proof(&receipt, pubkey, file)
        }
        Cmd::Anchor { checkpoint } => cmd_anchor(&checkpoint),
    }
}

// ── Manifest ─────────────────────────────────────────────────────────────

#[derive(Clone)]
struct FileEntry {
    path: String,
    size: u64,
    sha3: [u8; 32],
    blake3: [u8; 32],
}

fn dual_digest_file(path: &Path) -> Result<(u64, [u8; 32], [u8; 32]), String> {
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

fn collect_files(paths: &[PathBuf]) -> Result<BTreeMap<String, FileEntry>, String> {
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

fn insert_file(
    map: &mut BTreeMap<String, FileEntry>,
    path: &Path,
    root: &Path,
) -> Result<(), String> {
    let mut rel = path.strip_prefix(root).unwrap_or(path).to_string_lossy().into_owned();
    if rel.is_empty() {
        // Recording a bare file: the path equals the root, so use its name.
        rel = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    }
    let (size, sha3, blake) = dual_digest_file(path)?;
    map.insert(rel.clone(), FileEntry { path: rel, size, sha3, blake3: blake });
    Ok(())
}

fn manifest_to_json(files: &BTreeMap<String, FileEntry>) -> String {
    let mut s = String::from("{\"format\":\"origin-notary-manifest-v1\",\"files\":[");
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

fn manifest_from_json(text: &str) -> Result<BTreeMap<String, FileEntry>, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("manifest is not valid JSON: {e}"))?;
    if v["format"] != "origin-notary-manifest-v1" {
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

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
}

fn hex_decode32(s: &str, field: &str) -> Result<[u8; 32], String> {
    let b = hex::decode(s).map_err(|_| format!("{field} is not hex"))?;
    b.try_into().map_err(|_| format!("{field} is not 32 bytes"))
}

// ── Dual-hash Merkle tree ────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Node {
    sha3: [u8; 32],
    blake: [u8; 32],
}

fn leaf_node(e: &FileEntry) -> Node {
    // Domain-separate leaves (0x00) from internal nodes (0x01) so a leaf can
    // never be confused with a subtree commitment. Size is bound too, so
    // receipt metadata cannot be tampered independently of content.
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

fn merkle_root(files: &BTreeMap<String, FileEntry>) -> Result<Node, String> {
    build_tree(files).map(|(root, _)| root)
}

/// One step on a leaf's path to the root: the sibling node and which side
/// it sits on relative to the current node.
#[derive(Clone)]
struct MerkleStep {
    sibling: Node,
    /// true = sibling is the RIGHT operand (current node is left).
    sibling_is_right: bool,
}

/// Build the full tree, returning the root and, for each manifest leaf
/// (in sorted file order), its inclusion path.
fn build_tree(
    files: &BTreeMap<String, FileEntry>,
) -> Result<(Node, Vec<Vec<MerkleStep>>), String> {
    build_tree_with_paths(files)
}

/// Full implementation used by build_tree; kept separate so the folding
/// logic stays testable.
fn build_tree_with_paths(
    files: &BTreeMap<String, FileEntry>,
) -> Result<(Node, Vec<Vec<MerkleStep>>), String> {
    if files.is_empty() {
        return Err("refusing to seal an empty manifest".into());
    }
    let mut level: Vec<Node> = files.values().map(leaf_node).collect();
    // carry[node]: the leaves (original index + steps so far) grouped under
    // that node. Every leaf under a node takes that node's sibling as its
    // next step when the node is folded upward.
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
#[cfg(test)]
fn fold_path(mut node: Node, steps: &[MerkleStep]) -> Node {
    for step in steps {
        node = if step.sibling_is_right {
            internal_node(&node, &step.sibling)
        } else {
            internal_node(&step.sibling, &node)
        };
    }
    node
}

// ── Commands ─────────────────────────────────────────────────────────────

/// Load the 32-byte seed from a key file. Two formats:
/// - ORGB v2 encrypted blob (from `keygen`) — requires a passphrase
///   (`--passphrase-file` or a hidden prompt).
/// - Legacy raw 64-hex-char seed file — works but is deprecated; a warning
///   is printed because plaintext keys at rest undermine the custody story.
fn load_seed_with_passphrase(key: &Path, passphrase_file: Option<&Path>) -> Result<[u8; 32], String> {
    let raw = fs::read(key).map_err(|e| format!("cannot read key: {e}"))?;
    if raw.len() >= 4 && &raw[..4] == b"ORGB" {
        let passphrase = resolve_passphrase(passphrase_file)?;
        origin_crypto_sdk::blob::recover_seed(&raw, passphrase.as_bytes(), MemoryTier::Standard)
            .map_err(|_| {
                "could not open the encrypted key: wrong passphrase or corrupted blob".to_string()
            })
    } else {
        println!("WARNING: key file is a RAW HEX SEED (unencrypted at rest).");
        println!("  Generate an encrypted key instead: origin-notary keygen --out key.blob");
        let text = String::from_utf8(raw).map_err(|_| "key file is not UTF-8".to_string())?;
        let bytes = hex::decode(text.trim()).map_err(|_| "key file is not hex".to_string())?;
        bytes.try_into().map_err(|_| "key must be exactly 64 hex chars (32 bytes)".to_string())
    }
}

fn resolve_passphrase(passphrase_file: Option<&Path>) -> Result<String, String> {
    if let Some(p) = passphrase_file {
        let text = fs::read_to_string(p).map_err(|e| format!("cannot read passphrase file: {e}"))?;
        // Trailing newline is tolerated; interior content is verbatim.
        Ok(text.trim_end_matches(['\n', '\r']).to_string())
    } else {
        rpassword::prompt_password("Key passphrase: ")
            .map_err(|e| format!("passphrase prompt failed: {e}"))
    }
}

fn parse_tier(s: &str) -> Result<MemoryTier, String> {
    match s {
        "nano" => Ok(MemoryTier::Nano),
        "standard" => Ok(MemoryTier::Standard),
        "sovereign" => Ok(MemoryTier::Sovereign),
        other => Err(format!("unknown tier '{other}' (nano | standard | sovereign)")),
    }
}

fn cmd_keygen(out: &Path, tier: &str, passphrase_file: Option<&Path>) -> Result<(), String> {
    let tier = parse_tier(tier)?;
    let passphrase = if let Some(p) = passphrase_file {
        let text = fs::read_to_string(p).map_err(|e| format!("cannot read passphrase file: {e}"))?;
        text.trim_end_matches(['\n', '\r']).to_string()
    } else {
        let pw = rpassword::prompt_password("New key passphrase: ")
            .map_err(|e| format!("passphrase prompt failed: {e}"))?;
        if pw.len() < 8 {
            return Err("passphrase must be at least 8 characters".into());
        }
        let confirm = rpassword::prompt_password("Confirm passphrase: ")
            .map_err(|e| format!("passphrase prompt failed: {e}"))?;
        if pw != confirm {
            return Err("passphrases do not match".into());
        }
        pw
    };
    if out.exists() {
        return Err(format!("refusing to overwrite existing key: {}", out.display()));
    }
    let blob = origin_crypto_sdk::blob::create_blob(passphrase.as_bytes(), tier, None)
        .map_err(|e| format!("key generation failed: {e:?}"))?;
    fs::write(out, &blob).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!("encrypted key written → {} ({} bytes, Argon2id {:?} tier)", out.display(), blob.len(), tier);
    println!("BACK THIS FILE UP SECURELY — losing it means losing every checkpoint sealed with it.");
    println!("Share only the public bundle: origin-notary export-key --key {} --out pubkey.json", out.display());
    Ok(())
}

/// Deterministically derive the SLH-DSA subkey from the master seed so one
/// key file controls both signature families (no second key to back up).
fn slh_keypair_from(seed: &[u8; 32]) -> Result<(slhdsa::SlhDsaPublicKey, slhdsa::SlhDsaPrivateKey), String> {
    let mut h = Blake3::new();
    h.update(SLH_DERIVATION_DOMAIN);
    h.update(seed);
    let sub = *h.finalize().as_bytes();
    slhdsa::generate_keypair_from_seed(&sub).map_err(|e| format!("SLH-DSA keygen: {e:?}"))
}

// ── Public-key bundle ────────────────────────────────────────────────────

const PUBKEY_FORMAT: &str = "origin-notary-pubkey-v1";

/// Build the public-key bundle JSON for a seed. Contains NO secret material.
fn pubkey_bundle_json(seed: &[u8; 32]) -> Result<String, String> {
    let identity = SigningIdentity::from_seed(seed, "origin-notary")
        .map_err(|e| format!("identity: {e}"))?;
    let (slh_pk, _sk) = slh_keypair_from(seed)?;
    Ok(format!(
        "{{\"format\":\"{}\",\"domain\":\"origin-notary\",\"ed25519_pk\":\"{}\",\"falcon1024_pk\":\"{}\",\"slh_dsa_pk\":\"{}\"}}",
        PUBKEY_FORMAT,
        hex::encode(identity.ed25519_pk()),
        hex::encode(identity.falcon_pk()),
        hex::encode(slh_pk.as_bytes()),
    ))
}

/// Load a `SignerPublicKeys` from a bundle JSON file, or derive it from a
/// seed file. Exactly one must be present.
fn load_signer_pks(
    key: Option<&Path>,
    passphrase_file: Option<&Path>,
    pubkey: Option<&Path>,
) -> Result<SignerPublicKeys, String> {
    match (key, pubkey) {
        (Some(k), None) => {
            let seed = load_seed_with_passphrase(k, passphrase_file)?;
            let identity = SigningIdentity::from_seed(&seed, "origin-notary")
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

fn parse_pubkey_bundle(text: &str) -> Result<SignerPublicKeys, String> {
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
    let slh_pk = slhdsa::SlhDsaPublicKey::from_bytes(&slh)
        .map_err(|_| "slh_dsa_pk is invalid")?;
    Ok(SignerPublicKeys { ed25519_pk: ed_pk, falcon_pk: falcon, slh_pk: Some(slh_pk) })
}

/// Canonical bytes of a bundle (for receipt pinning comparison): the exact
/// file text, trimmed.
fn bundle_text_for_pinning(text: &str) -> String {
    text.trim().to_string()
}

fn cmd_export_key(key: &Path, passphrase_file: Option<&Path>, out: &Path) -> Result<(), String> {
    let seed = load_seed_with_passphrase(key, passphrase_file)?;
    let json = pubkey_bundle_json(&seed)?;
    fs::write(out, &json).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!("public-key bundle written → {} (safe to share — no secrets inside)", out.display());
    Ok(())
}

fn cmd_record(paths: &[PathBuf], out: &Path) -> Result<(), String> {
    let files = collect_files(paths)?;
    let json = manifest_to_json(&files);
    fs::write(out, &json).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!("recorded {} files → {}", files.len(), out.display());
    Ok(())
}

fn cmd_seal(
    manifest: &Path,
    key: &Path,
    passphrase_file: Option<&Path>,
    context: &str,
    out_stem: &Path,
) -> Result<(), String> {
    let text = fs::read_to_string(manifest).map_err(|e| format!("cannot read manifest: {e}"))?;
    let files = manifest_from_json(&text)?;
    let root = merkle_root(&files)?;

    let seed = load_seed_with_passphrase(key, passphrase_file)?;
    let identity = SigningIdentity::from_seed(&seed, "origin-notary")
        .map_err(|e| format!("identity: {e}"))?;
    let (_slh_pk, slh_sk) = slh_keypair_from(&seed)?;

    // Canonical checkpoint bytes: constructed, not re-serialized, so sign and
    // verify see identical bytes.
    let checkpoint = format!(
        "{{\"format\":\"{}\",\"files\":{},\"root_sha3_256\":\"{}\",\"root_blake3\":\"{}\",\"context\":{},\"sealed_at_utc\":\"{}\"}}",
        CHECKPOINT_FORMAT,
        files.len(),
        hex::encode(root.sha3),
        hex::encode(root.blake),
        json_str(context),
        Utc::now().to_rfc3339(),
    );

    let proof = origin_envelope::sign_detached(
        &mut checkpoint.as_bytes(),
        &identity,
        Some(&slh_sk),
        context.as_bytes(),
        true,
    )
    .map_err(|e| format!("seal: {e}"))?;

    // Append, don't replace the extension: stems like "sdk-v0.8.0" would
    // otherwise truncate to "sdk-v0.8" via with_extension().
    let mut cp_os = out_stem.as_os_str().to_owned();
    cp_os.push(".checkpoint.json");
    let cp_path = PathBuf::from(cp_os);
    let mut proof_os = out_stem.as_os_str().to_owned();
    proof_os.push(".proof");
    let proof_path = PathBuf::from(proof_os);
    fs::write(&cp_path, &checkpoint).map_err(|e| format!("write checkpoint: {e}"))?;
    fs::write(&proof_path, &proof).map_err(|e| format!("write proof: {e}"))?;

    println!("sealed {} files → {} + {}", files.len(), cp_path.display(), proof_path.display());
    println!("root_sha3_256: {}", hex::encode(root.sha3));
    println!("root_blake3:   {}", hex::encode(root.blake));
    println!("anchor this root externally (git commit / DNS TXT / transparency log) —");
    println!("the proof binds content and context, not wall-clock truth.");
    Ok(())
}

fn cmd_verify(
    manifest: &Path,
    checkpoint: &Path,
    proof: &Path,
    key: Option<PathBuf>,
    passphrase_file: Option<&Path>,
    pubkey: Option<PathBuf>,
    files_root: Option<PathBuf>,
) -> Result<(), String> {
    let files = manifest_from_json(
        &fs::read_to_string(manifest).map_err(|e| format!("cannot read manifest: {e}"))?,
    )?;
    let cp_bytes = fs::read(checkpoint).map_err(|e| format!("cannot read checkpoint: {e}"))?;
    let proof_bytes = fs::read(proof).map_err(|e| format!("cannot read proof: {e}"))?;
    let pks = load_signer_pks(key.as_deref(), passphrase_file, pubkey.as_deref())?;

    // 1. Envelope: proof must verify against the checkpoint bytes as payload.
    //    The bound context lives inside the checkpoint itself (public metadata).
    let ctx = v_context_of(&cp_bytes)?;
    let md = origin_envelope::verify_detached(
        &mut &cp_bytes[..],
        &proof_bytes,
        ctx.as_bytes(),
        TrustPolicy::ArchivalRoot,
        &pks,
    )
    .map_err(|e| format!("PROOF DOES NOT VERIFY: {e}"))?;

    // 2. Checkpoint structure.
    let v: serde_json::Value = serde_json::from_slice(&cp_bytes)
        .map_err(|e| format!("checkpoint is not valid JSON: {e}"))?;
    if v["format"] != CHECKPOINT_FORMAT {
        return Err("checkpoint format tag mismatch".into());
    }
    let declared_files = v["files"].as_u64().ok_or("checkpoint missing file count")? as usize;

    // 3. Recompute the Merkle root from the manifest and compare.
    let root = merkle_root(&files)?;
    let root_ok = hex::encode(root.sha3)
        == v["root_sha3_256"].as_str().unwrap_or("")
        && hex::encode(root.blake) == v["root_blake3"].as_str().unwrap_or("");
    if !root_ok {
        return Err("MERKLE ROOT MISMATCH: manifest does not match the sealed checkpoint".into());
    }
    if declared_files != files.len() {
        return Err(format!(
            "checkpoint declares {declared_files} files, manifest has {}",
            files.len()
        ));
    }

    // 4. Optional: local files still match the manifest.
    let mut drifted = 0usize;
    let mut missing = 0usize;
    if let Some(at) = &files_root {
        let root: &Path = at;
        for e in files.values() {
            let p = root.join(&e.path);
            match dual_digest_file(&p) {
                Ok((size, sha3, blake)) if size == e.size && sha3 == e.sha3 && blake == e.blake3 => {}
                Ok(_) => {
                    drifted += 1;
                    println!("DRIFT:  {} (content changed after sealing)", e.path);
                }
                Err(_) => {
                    missing += 1;
                    println!("MISSING: {}", p.display());
                }
            }
        }
    }

    let legs: Vec<&str> = md.legs.iter().map(|l| l.name()).collect();
    println!("OK");
    println!("  legs:        {}", legs.join(" + "));
    println!("  root_sha3:   {}", md.sha3_256_hex);
    println!("  root_blake3: {}", md.blake3_hex);
    println!("  sealed_at:   {}", v["sealed_at_utc"].as_str().unwrap_or("?"));
    println!("  files:       {}", files.len());
    if files_root.is_some() {
        if drifted == 0 && missing == 0 {
            println!("  local files: all match the manifest");
        } else {
            if drifted > 0 {
                println!("  local files: {drifted} DRIFTED — content changed after sealing");
            }
            if missing > 0 {
                println!("  local files: {missing} MISSING — cannot confirm");
            }
            exit(2);
        }
    }
    Ok(())
}

// ── Inclusion receipts ───────────────────────────────────────────────────

const RECEIPT_FORMAT: &str = "origin-notary-receipt-v1";

fn cmd_prove(
    manifest: &Path,
    checkpoint: &Path,
    proof: &Path,
    key: &Path,
    passphrase_file: Option<&Path>,
    file: &str,
    out: &Path,
) -> Result<(), String> {
    let files = manifest_from_json(
        &fs::read_to_string(manifest).map_err(|e| format!("cannot read manifest: {e}"))?,
    )?;
    let cp_bytes = fs::read(checkpoint).map_err(|e| format!("cannot read checkpoint: {e}"))?;
    let proof_bytes = fs::read(proof).map_err(|e| format!("cannot read proof: {e}"))?;
    let seed = load_seed_with_passphrase(key, passphrase_file)?;

    let entry = files
        .get(file)
        .ok_or_else(|| format!("file '{file}' is not in the manifest"))?;

    // Sanity: the checkpoint must match this manifest before we issue receipts.
    let root = merkle_root(&files)?;
    let v: serde_json::Value = serde_json::from_slice(&cp_bytes)
        .map_err(|e| format!("checkpoint is not valid JSON: {e}"))?;
    if hex::encode(root.sha3) != v["root_sha3_256"].as_str().unwrap_or("")
        || hex::encode(root.blake) != v["root_blake3"].as_str().unwrap_or("")
    {
        return Err("manifest does not match the sealed checkpoint".into());
    }

    let (_, paths) = build_tree(&files)?;
    let idx = files.values().position(|e| e.path == *file).unwrap();
    let steps = &paths[idx];

    let pubkey_text = pubkey_bundle_json(&seed)?;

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
        json_str(&String::from_utf8_lossy(&cp_bytes)),
        json_str(&String::from_utf8_lossy(&proof_bytes)),
        json_str(&pubkey_text),
    );

    fs::write(out, &receipt).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!(
        "receipt written → {} (self-contained: a third party can verify it with nothing else)",
        out.display()
    );
    Ok(())
}

fn cmd_verify_proof(
    receipt: &Path,
    pubkey_pin: Option<PathBuf>,
    file_on_disk: Option<PathBuf>,
) -> Result<(), String> {
    let text = fs::read_to_string(receipt).map_err(|e| format!("cannot read receipt: {e}"))?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("receipt is not valid JSON: {e}"))?;
    if v["format"] != RECEIPT_FORMAT {
        return Err("receipt format tag mismatch".into());
    }

    // 1. Rebuild the leaf from the receipt's file entry.
    let f = &v["file"];
    let entry = FileEntry {
        path: f["path"].as_str().ok_or("receipt missing file.path")?.to_string(),
        size: f["size"].as_u64().ok_or("receipt missing file.size")?,
        sha3: hex_decode32(f["sha3_256"].as_str().ok_or("missing sha3_256")?, "sha3_256")?,
        blake3: hex_decode32(f["blake3"].as_str().ok_or("missing blake3")?, "blake3")?,
    };
    let leaf = leaf_node(&entry);

    // 2. Fold the merkle path up to the root.
    let mut node = leaf;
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

    // 3. Compare against the embedded checkpoint's root.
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

    // 4. Verify the envelope proof over the checkpoint bytes. Public keys
    //    come from the receipt's embedded bundle — pinned --pubkey must match.
    let embedded_bundle = v["pubkey_bundle"].as_str().ok_or("receipt missing pubkey_bundle")?;
    let pks = parse_pubkey_bundle(embedded_bundle)?;
    if let Some(pin_path) = pubkey_pin {
        let pin_text = fs::read_to_string(&pin_path)
            .map_err(|e| format!("cannot read pinned pubkey: {e}"))?;
        if bundle_text_for_pinning(embedded_bundle) != bundle_text_for_pinning(&pin_text) {
            return Err("PUBKEY MISMATCH: receipt bundle does not match the pinned bundle".into());
        }
    }
    let proof_str = v["proof"].as_str().ok_or("receipt missing proof")?;
    origin_envelope::verify_detached(
        &mut &cp_str.as_bytes()[..],
        proof_str.as_bytes(),
        cp["context"].as_str().unwrap_or("").as_bytes(),
        TrustPolicy::ArchivalRoot,
        &pks,
    )
    .map_err(|e| format!("EMBEDDED PROOF DOES NOT VERIFY: {e}"))?;

    println!("OK");
    println!("  file:    {} ({} bytes)", entry.path, entry.size);
    println!("  sha3:    {}", hex::encode(entry.sha3));
    println!("  blake3:  {}", hex::encode(entry.blake3));
    println!("  merkle:  {steps} step(s) → checkpoint root verified");
    println!("  proof:   Ed25519+Falcon-1024 + SLH-DSA verified (ArchivalRoot policy)");

    // 5. Optional: confirm current on-disk content matches the receipt.
    if let Some(p) = file_on_disk {
        match dual_digest_file(&p) {
            Ok((size, sha3, blake))
                if size == entry.size && sha3 == entry.sha3 && blake == entry.blake3 =>
            {
                println!("  on-disk: {} matches the receipt", p.display());
            }
            Ok(_) => {
                println!("  on-disk: {} DRIFTED — current content differs from the receipt", p.display());
                exit(2);
            }
            Err(e) => return Err(format!("on-disk {}: {e}", p.display())),
        }
    }
    Ok(())
}

/// Extract the sealed `context` field from checkpoint bytes without trusting
/// any other field (everything else is checked after verification).
fn v_context_of(cp_bytes: &[u8]) -> Result<String, String> {
    let v: serde_json::Value = serde_json::from_slice(cp_bytes)
        .map_err(|e| format!("checkpoint is not valid JSON: {e}"))?;
    Ok(v["context"].as_str().unwrap_or("").to_string())
}

fn cmd_anchor(checkpoint: &Path) -> Result<(), String> {
    let v: serde_json::Value = serde_json::from_slice(
        &fs::read(checkpoint).map_err(|e| format!("cannot read checkpoint: {e}"))?,
    )
    .map_err(|e| format!("checkpoint is not valid JSON: {e}"))?;
    let sha3 = v["root_sha3_256"].as_str().ok_or("checkpoint missing root_sha3_256")?;
    let blake = v["root_blake3"].as_str().ok_or("checkpoint missing root_blake3")?;
    println!("origin-notary root: sha3:{sha3} blake3:{blake}");
    Ok(())
}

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
                // Tampered leaf must NOT reach the same root.
                let mut bad = e.clone();
                bad.size += 1;
                assert_ne!(fold_path(leaf_node(&bad), steps), root, "n={n}");
            }
        }
    }
}
