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
        /// 32-byte signing seed as a hex file (64 hex chars).
        #[arg(short, long)]
        key: PathBuf,
        /// Human-readable context bound into the proof (e.g. "contracts-2026").
        #[arg(short, long, default_value = "")]
        context: String,
        /// Output stem: writes <stem>.checkpoint.json + <stem>.proof (armored).
        #[arg(short, long, default_value = "checkpoint")]
        out: PathBuf,
    },
    /// Verify a checkpoint + proof against a manifest, fully offline.
    Verify {
        #[arg(short, long)]
        manifest: PathBuf,
        #[arg(short, long)]
        checkpoint: PathBuf,
        #[arg(short, long)]
        proof: PathBuf,
        #[arg(short, long)]
        key: PathBuf,
        /// Also re-digest the local files and confirm they still match the
        /// manifest. Paths resolve under this root (default: manifest paths
        /// as recorded).
        #[arg(long)]
        files: Option<Option<PathBuf>>,
    },
    /// Print the checkpoint's Merkle root for external anchoring
    /// (git commit message, DNS TXT, transparency log).
    Anchor {
        #[arg(short, long)]
        checkpoint: PathBuf,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli.cmd) {
        eprintln!("error: {e}");
        exit(1);
    }
}

fn run(cmd: Cmd) -> Result<(), String> {
    match cmd {
        Cmd::Record { paths, out } => cmd_record(&paths, &out),
        Cmd::Seal { manifest, key, context, out } => cmd_seal(&manifest, &key, &context, &out),
        Cmd::Verify { manifest, checkpoint, proof, key, files } => {
            cmd_verify(&manifest, &checkpoint, &proof, &key, files.flatten())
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
    // never be confused with a subtree commitment.
    let mut b = Vec::with_capacity(1 + 64 + e.path.len());
    b.push(0x00);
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
    if files.is_empty() {
        return Err("refusing to seal an empty manifest".into());
    }
    let mut level: Vec<Node> = files.values().map(leaf_node).collect();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap()); // duplicate last (Bitcoin-style)
        }
        level = level.chunks(2).map(|c| internal_node(&c[0], &c[1])).collect();
    }
    Ok(level[0])
}

// ── Commands ─────────────────────────────────────────────────────────────

fn load_seed(key: &Path) -> Result<[u8; 32], String> {
    let text = fs::read_to_string(key).map_err(|e| format!("cannot read key: {e}"))?;
    let bytes = hex::decode(text.trim()).map_err(|_| "key file is not hex".to_string())?;
    bytes.try_into().map_err(|_| "key must be exactly 64 hex chars (32 bytes)".to_string())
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

fn cmd_record(paths: &[PathBuf], out: &Path) -> Result<(), String> {
    let files = collect_files(paths)?;
    let json = manifest_to_json(&files);
    fs::write(out, &json).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!("recorded {} files → {}", files.len(), out.display());
    Ok(())
}

fn cmd_seal(manifest: &Path, key: &Path, context: &str, out_stem: &Path) -> Result<(), String> {
    let text = fs::read_to_string(manifest).map_err(|e| format!("cannot read manifest: {e}"))?;
    let files = manifest_from_json(&text)?;
    let root = merkle_root(&files)?;

    let seed = load_seed(key)?;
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
    key: &Path,
    files_root: Option<PathBuf>,
) -> Result<(), String> {
    let files = manifest_from_json(
        &fs::read_to_string(manifest).map_err(|e| format!("cannot read manifest: {e}"))?,
    )?;
    let cp_bytes = fs::read(checkpoint).map_err(|e| format!("cannot read checkpoint: {e}"))?;
    let proof_bytes = fs::read(proof).map_err(|e| format!("cannot read proof: {e}"))?;
    let seed = load_seed(key)?;
    let identity = SigningIdentity::from_seed(&seed, "origin-notary")
        .map_err(|e| format!("identity: {e}"))?;
    let (slh_pk, _slh_sk) = slh_keypair_from(&seed)?;
    let pks = SignerPublicKeys::from_identity(&identity).with_slh_pk(slh_pk);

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
