//! # origin-notary — CLI shell
//!
//! Thin orchestration over `origin-notary-core` (formats, tree, keys, seal,
//! receipts all live there — this binary owns only the terminal: argument
//! parsing, prompts, printing, exit codes).
//!
//! `notarize` is the compound command covering the common case in one shot;
//! the subcommands below it are the primitives for unusual workflows.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::exit;

use clap::{Parser, Subcommand};


use origin_notary_core as core;
use rpassword::prompt_password;

#[derive(Parser)]
#[command(name = "origin-notary", version, about = "Pre-collapse re-notarization: dual-hash Merkle checkpoints over your files.")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// One-shot: record files, seal a checkpoint, issue receipts. The
    /// common case; use the subcommands below for unusual workflows.
    Notarize {
        /// Files or directories to notarize.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Key file: an encrypted key blob (from `keygen`) or a legacy raw
        /// 32-byte hex seed file.
        #[arg(short, long)]
        key: PathBuf,
        /// Read the key passphrase from this file instead of a hidden prompt
        /// or the ORIGIN_NOTARY_PASSPHRASE environment variable.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Human-readable context bound into the proof
        /// (default: "notarized <UTC date>").
        #[arg(short, long)]
        context: Option<String>,
        /// Archival leg: slh128f (legacy) | ed448-slh128s (zero-lattice root).
        #[arg(long, default_value = "slh128f", value_parser = ["slh128f", "ed448-slh128s"])]
        archival: String,
        /// Output stem: writes <stem>.manifest.json, <stem>.checkpoint.json,
        /// <stem>.proof, and a public-key bundle at <stem>.pubkey.json.
        #[arg(short, long, default_value = "checkpoint")]
        out: PathBuf,
        /// Also issue a self-contained receipt for each of these files
        /// (paths as recorded in the manifest). Repeatable.
        #[arg(long = "receipt")]
        receipts: Vec<String>,
    },
    /// Generate a new notary key as a passphrase-encrypted blob (ORGB v2,
    /// Argon2id + XChaCha20-Poly1305). Recommended key format.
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
        /// or the ORIGIN_NOTARY_PASSPHRASE environment variable.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Human-readable context bound into the proof (e.g. "contracts-2026").
        #[arg(short, long, default_value = "")]
        context: String,
        /// Archival leg: slh128f (legacy) | ed448-slh128s (zero-lattice root).
        #[arg(long, default_value = "slh128f", value_parser = ["slh128f", "ed448-slh128s"])]
        archival: String,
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
        /// Sealer's key file (encrypted blob or legacy hex seed).
        #[arg(short, long, conflicts_with = "pubkey")]
        key: Option<PathBuf>,
        /// Read the key passphrase from this file instead of a hidden prompt
        /// or the ORIGIN_NOTARY_PASSPHRASE environment variable.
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
        /// or the ORIGIN_NOTARY_PASSPHRASE environment variable.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(short, long, default_value = "pubkey.json")]
        out: PathBuf,
    },
    /// Produce a per-file inclusion receipt: proves ONE file was in the
    /// sealed checkpoint. Self-contained — embeds the checkpoint, the
    /// armored envelope proof, and the public-key bundle.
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
        /// or the ORIGIN_NOTARY_PASSPHRASE environment variable.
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
    /// Build a canonical `origin-release-manifest-v1` from release artifact
    /// files. Artifacts are recorded by basename and sorted canonically;
    /// the root fingerprint is computed from the exported public bundle.
    ReleaseManifest {
        /// Release artifact files to include.
        #[arg(required = true)]
        artifacts: Vec<PathBuf>,
        #[arg(long)]
        project: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        tag: String,
        /// Exported root public-key bundle (from `export-key`) — the
        /// root_key_fingerprint is computed from its zero-lattice keys.
        #[arg(long)]
        root_pubkey: PathBuf,
        /// RFC3339 UTC timestamp (default: now). Pass a fixed value to make
        /// rehearsal output reproducible.
        #[arg(long)]
        released_at: Option<String>,
        /// Where to write the canonical manifest JSON.
        #[arg(short, long, default_value = "release-manifest.json")]
        out: PathBuf,
    },
    /// Sign a canonical release manifest with the release root key
    /// (hybrid + hedged Ed448+SLH-DSA-128s zero-lattice legs). Fails closed
    /// if the manifest is non-canonical or names a different root key.
    ReleaseSign {
        /// Canonical release manifest file (exact bytes are signed).
        manifest: PathBuf,
        /// Key file: the encrypted release-root blob (from `keygen`).
        #[arg(short, long)]
        key: PathBuf,
        /// Read the key passphrase from this file instead of a hidden prompt
        /// or the ORIGIN_NOTARY_PASSPHRASE environment variable.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Output proof path (default: manifest path with `.json` → `.osig`).
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Verify a signed release manifest fully offline: canonical byte form,
    /// root-key pinning, proof under the ArchivalRoot policy, and (with
    /// --files) artifact digests on disk.
    ReleaseVerify {
        /// Canonical release manifest file.
        manifest: PathBuf,
        /// Detached proof path (default: manifest path with `.json` → `.osig`).
        #[arg(short, long)]
        proof: Option<PathBuf>,
        /// Exported root public-key bundle — verification needs no secrets.
        #[arg(long)]
        pubkey: PathBuf,
        /// Directory containing the release artifacts; every artifact in the
        /// manifest is re-digested and compared. Exit 2 on drift/missing.
        #[arg(long)]
        files: Option<PathBuf>,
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
        Cmd::Notarize { paths, key, passphrase_file, context, archival, out, receipts } => cmd_notarize(
            &paths,
            &key,
            passphrase_file.as_deref(),
            context.as_deref(),
            &archival,
            &out,
            &receipts,
        ),
        Cmd::Keygen { out, tier, passphrase_file } => {
            cmd_keygen(&out, &tier, passphrase_file.as_deref())
        }
        Cmd::Record { paths, out } => cmd_record(&paths, &out),
        Cmd::Seal { manifest, key, passphrase_file, context, archival, out } => {
            cmd_seal(&manifest, &key, passphrase_file.as_deref(), &context, &archival, &out)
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
        Cmd::ReleaseManifest { artifacts, project, version, tag, root_pubkey, released_at, out } => {
            cmd_release_manifest(
                &artifacts,
                &project,
                &version,
                &tag,
                &root_pubkey,
                released_at.as_deref(),
                &out,
            )
        }
        Cmd::ReleaseSign { manifest, key, passphrase_file, out } => {
            cmd_release_sign(&manifest, &key, passphrase_file.as_deref(), out)
        }
        Cmd::ReleaseVerify { manifest, proof, pubkey, files } => {
            cmd_release_verify(&manifest, proof, &pubkey, files)
        }
    }
}

// ── Thin wrappers (prompts + printing only; logic in core) ───────────────

fn prompt_passphrase() -> Result<String, String> {
    prompt_password("Key passphrase: ")
        .map_err(|e| format!("passphrase prompt failed: {e}"))
}

/// Resolve the seed: file > env > interactive prompt (blobs only).
fn load_seed_interactive(key: &Path, passphrase_file: Option<&Path>) -> Result<[u8; 32], String> {
    let mut passphrase = core::resolve_passphrase(passphrase_file)?;
    if passphrase.is_none() && core::is_encrypted_blob(key)? {
        passphrase = Some(prompt_passphrase()?);
    }
    core::load_seed(key, passphrase.as_deref())
}

fn warn_if_legacy(key: &Path) {
    if let Ok(raw) = fs::read(key) {
        if !(raw.len() >= 4 && &raw[..4] == b"ORGB") {
            println!("WARNING: key file is a RAW HEX SEED (unencrypted at rest).");
            println!("  Generate an encrypted key instead: origin-notary keygen --out key.blob");
        }
    }
}

fn write_new_secret_file(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.write_all(data)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn cmd_keygen(out: &Path, tier: &str, passphrase_file: Option<&Path>) -> Result<(), String> {
    let tier = core::parse_tier(tier)?;
    let passphrase = if let Some(p) = passphrase_file {
        let text = fs::read_to_string(p).map_err(|e| format!("cannot read passphrase file: {e}"))?;
        text.trim_end_matches(['\n', '\r']).to_string()
    } else {
        let pw = prompt_password("New key passphrase: ")
            .map_err(|e| format!("passphrase prompt failed: {e}"))?;
        if pw.len() < 8 {
            return Err("passphrase must be at least 8 characters".into());
        }
        let confirm = prompt_password("Confirm passphrase: ")
            .map_err(|e| format!("passphrase prompt failed: {e}"))?;
        if pw != confirm {
            return Err("passphrases do not match".into());
        }
        pw
    };
    if out.exists() {
        return Err(format!("refusing to overwrite existing key: {}", out.display()));
    }
    let blob = core::new_key_blob(tier, &passphrase)?;
    write_new_secret_file(out, &blob)?;
    println!(
        "encrypted key written → {} ({} bytes, Argon2id {:?} tier)",
        out.display(),
        blob.len(),
        tier
    );
    println!("BACK THIS FILE UP SECURELY — losing it means losing every checkpoint sealed with it.");
    println!(
        "Share only the public bundle: origin-notary export-key --key {} --out pubkey.json",
        out.display()
    );
    Ok(())
}

fn cmd_notarize(
    paths: &[PathBuf],
    key: &Path,
    passphrase_file: Option<&Path>,
    context: Option<&str>,
    archival: &str,
    out_stem: &Path,
    receipts: &[String],
) -> Result<(), String> {
    warn_if_legacy(key);
    let files = core::collect_files(paths)?;
    if files.is_empty() {
        return Err("no files found to notarize".into());
    }
    let seed = load_seed_interactive(key, passphrase_file)?;
    let context = context
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("notarized {}", chrono::Utc::now().format("%Y-%m-%d")));

    let manifest_path = {
        let mut os = out_stem.as_os_str().to_owned();
        os.push(".manifest.json");
        PathBuf::from(os)
    };
    let manifest_json = core::manifest_to_json(&files);
    fs::write(&manifest_path, &manifest_json)
        .map_err(|e| format!("cannot write {}: {e}", manifest_path.display()))?;

    let mode = core::NotaryArchivalMode::parse(archival)?;
    let sealed = match mode {
        core::NotaryArchivalMode::Slh128f => core::seal_checkpoint(&files, &seed, &context)?,
        core::NotaryArchivalMode::Ed448Slh128s => {
            let mut rng = rand::thread_rng();
            core::seal_checkpoint_zero_lattice_hedged(&files, &seed, &context, &mut rng)?
        }
    };
    let cp_path = {
        let mut os = out_stem.as_os_str().to_owned();
        os.push(".checkpoint.json");
        PathBuf::from(os)
    };
    let proof_path = {
        let mut os = out_stem.as_os_str().to_owned();
        os.push(".proof");
        PathBuf::from(os)
    };
    fs::write(&cp_path, &sealed.checkpoint_json)
        .map_err(|e| format!("cannot write {}: {e}", cp_path.display()))?;
    fs::write(&proof_path, &sealed.proof_armored)
        .map_err(|e| format!("cannot write {}: {e}", proof_path.display()))?;

    let bundle_path = {
        let mut os = out_stem.as_os_str().to_owned();
        os.push(".pubkey.json");
        PathBuf::from(os)
    };
    let bundle = core::pubkey_bundle_json(&seed)?;
    fs::write(&bundle_path, &bundle).map_err(|e| format!("cannot write {}: {e}", bundle_path.display()))?;

    for file in receipts {
        let receipt = core::build_receipt(&files, &sealed.checkpoint_json, &sealed.proof_armored, &seed, file)?;
        let receipt_path = {
            let mut os = out_stem.as_os_str().to_owned();
            let stem = file.replace(['/', '\\', ':'], "_");
            os.push(format!(".{stem}.receipt.json"));
            PathBuf::from(os)
        };
        fs::write(&receipt_path, &receipt)
            .map_err(|e| format!("cannot write {}: {e}", receipt_path.display()))?;
        println!("receipt: {}", receipt_path.display());
    }

    println!("notarized {} files → {}", files.len(), out_stem.display());
    println!("  manifest:    {}", manifest_path.display());
    println!("  checkpoint:  {}", cp_path.display());
    println!("  proof:       {}", proof_path.display());
    println!("  pubkey:      {} (share freely — no secrets)", bundle_path.display());
    println!("  root_sha3:   {}", sealed.root_sha3_hex);
    println!("  root_blake3: {}", sealed.root_blake3_hex);
    println!("anchor this root externally (git commit / DNS TXT / transparency log) —");
    println!("the proof binds content and context, not wall-clock truth.");
    Ok(())
}

fn cmd_record(paths: &[PathBuf], out: &Path) -> Result<(), String> {
    let files = core::collect_files(paths)?;
    let json = core::manifest_to_json(&files);
    fs::write(out, &json).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!("recorded {} files → {}", files.len(), out.display());
    Ok(())
}

fn cmd_seal(
    manifest: &Path,
    key: &Path,
    passphrase_file: Option<&Path>,
    context: &str,
    archival: &str,
    out_stem: &Path,
) -> Result<(), String> {
    warn_if_legacy(key);
    let text = fs::read_to_string(manifest).map_err(|e| format!("cannot read manifest: {e}"))?;
    let files = core::manifest_from_json(&text)?;
    let seed = load_seed_interactive(key, passphrase_file)?;
    let mode = core::NotaryArchivalMode::parse(archival)?;
    let sealed = match mode {
        core::NotaryArchivalMode::Slh128f => core::seal_checkpoint(&files, &seed, context)?,
        core::NotaryArchivalMode::Ed448Slh128s => {
            let mut rng = rand::thread_rng();
            core::seal_checkpoint_zero_lattice_hedged(&files, &seed, context, &mut rng)?
        }
    };

    let cp_path = {
        let mut os = out_stem.as_os_str().to_owned();
        os.push(".checkpoint.json");
        PathBuf::from(os)
    };
    let proof_path = {
        let mut os = out_stem.as_os_str().to_owned();
        os.push(".proof");
        PathBuf::from(os)
    };
    fs::write(&cp_path, &sealed.checkpoint_json)
        .map_err(|e| format!("write checkpoint: {e}"))?;
    fs::write(&proof_path, &sealed.proof_armored).map_err(|e| format!("write proof: {e}"))?;

    println!("sealed {} files → {} + {}", sealed.files, cp_path.display(), proof_path.display());
    println!("  root_sha3:   {}", sealed.root_sha3_hex);
    println!("  root_blake3: {}", sealed.root_blake3_hex);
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
    if let Some(k) = &key {
        warn_if_legacy(k);
    }
    let files = core::manifest_from_json(
        &fs::read_to_string(manifest).map_err(|e| format!("cannot read manifest: {e}"))?,
    )?;
    let cp_bytes = fs::read(checkpoint).map_err(|e| format!("cannot read checkpoint: {e}"))?;
    let proof_bytes = fs::read(proof).map_err(|e| format!("cannot read proof: {e}"))?;
    let pks = core::load_signer_pks(key.as_deref(), passphrase_file, pubkey.as_deref())?;

    let cv = core::verify_checkpoint(&files, &String::from_utf8_lossy(&cp_bytes), &String::from_utf8_lossy(&proof_bytes), &pks)?;

    println!("OK");
    println!("  legs:        {}", cv.legs.join(" + "));
    println!("  root_sha3:   {}", cv.root_sha3_hex);
    println!("  root_blake3: {}", cv.root_blake3_hex);
    println!("  context:     {}", cv.context);
    println!("  sealed_at:   {}", cv.sealed_at_utc);
    println!("  files:       {}", cv.files);

    if let Some(at) = files_root {
        let root: &Path = at.as_path();
        let mut drifted = 0usize;
        let mut missing = 0usize;
        for e in files.values() {
            let p = root.join(&e.path);
            match core::dual_digest_file(&p) {
                Ok((size, sha3, blake))
                    if size == e.size && sha3 == e.sha3 && blake == e.blake3 => {}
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

fn cmd_export_key(key: &Path, passphrase_file: Option<&Path>, out: &Path) -> Result<(), String> {
    warn_if_legacy(key);
    let seed = load_seed_interactive(key, passphrase_file)?;
    let json = core::pubkey_bundle_json(&seed)?;
    fs::write(out, &json).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!(
        "public-key bundle written → {} (safe to share — no secrets inside)",
        out.display()
    );
    Ok(())
}

fn cmd_prove(
    manifest: &Path,
    checkpoint: &Path,
    proof: &Path,
    key: &Path,
    passphrase_file: Option<&Path>,
    file: &str,
    out: &Path,
) -> Result<(), String> {
    warn_if_legacy(key);
    let files = core::manifest_from_json(
        &fs::read_to_string(manifest).map_err(|e| format!("cannot read manifest: {e}"))?,
    )?;
    let cp_bytes = fs::read(checkpoint).map_err(|e| format!("cannot read checkpoint: {e}"))?;
    let proof_bytes = fs::read(proof).map_err(|e| format!("cannot read proof: {e}"))?;
    let seed = load_seed_interactive(key, passphrase_file)?;
    let receipt = core::build_receipt(
        &files,
        &String::from_utf8_lossy(&cp_bytes),
        &String::from_utf8_lossy(&proof_bytes),
        &seed,
        file,
    )?;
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
    let pinned = match &pubkey_pin {
        Some(p) => Some(
            fs::read_to_string(p).map_err(|e| format!("cannot read pinned pubkey: {e}"))?,
        ),
        None => None,
    };
    let rv = core::verify_receipt(&text, pinned.as_deref())?;

    println!("OK");
    println!("  file:    {} ({} bytes)", rv.entry.path, rv.entry.size);
    println!("  sha3:    {}", hex::encode(rv.entry.sha3));
    println!("  blake3:  {}", hex::encode(rv.entry.blake3));
    println!("  merkle:  {} step(s) → checkpoint root verified", rv.merkle_steps);
    println!("  proof:   {} verified (ArchivalRoot policy)", rv.legs.join(" + "));
    println!("  sealed_at: {}", rv.sealed_at_utc);

    if let Some(p) = file_on_disk {
        match core::dual_digest_file(&p) {
            Ok((size, sha3, blake))
                if size == rv.entry.size && sha3 == rv.entry.sha3 && blake == rv.entry.blake3 =>
            {
                println!("  on-disk: {} matches the receipt", p.display());
            }
            Ok(_) => {
                println!(
                    "  on-disk: {} DRIFTED — current content differs from the receipt",
                    p.display()
                );
                exit(2);
            }
            Err(e) => return Err(format!("on-disk {}: {e}", p.display())),
        }
    }
    Ok(())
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

// ── Release-manifest commands ────────────────────────────────────────────

/// Default proof path: `release-manifest.json` → `release-manifest.osig`;
/// any other name gets `.osig` appended.
fn default_proof_path(manifest: &Path) -> PathBuf {
    let s = manifest.as_os_str().to_string_lossy();
    match s.strip_suffix(".json") {
        Some(stem) => PathBuf::from(format!("{stem}.osig")),
        None => PathBuf::from(format!("{s}.osig")),
    }
}

fn cmd_release_manifest(
    artifacts: &[PathBuf],
    project: &str,
    version: &str,
    tag: &str,
    root_pubkey: &Path,
    released_at: Option<&str>,
    out: &Path,
) -> Result<(), String> {
    let bundle_text = fs::read_to_string(root_pubkey)
        .map_err(|e| format!("cannot read root pubkey bundle: {e}"))?;
    let pks = core::parse_pubkey_bundle(&bundle_text)?;
    let ed = pks
        .ed448_pk
        .as_ref()
        .ok_or("root pubkey bundle missing ed448_pk — re-export with a zero-lattice-capable version")?;
    let slh = pks
        .slh_dsa_128s_pk
        .as_ref()
        .ok_or("root pubkey bundle missing slh_dsa_128s_pk — re-export with a zero-lattice-capable version")?;
    let fp = core::release_root_fingerprint(ed, slh);

    let mut entries = Vec::new();
    for path in artifacts {
        if !path.is_file() {
            return Err(format!("{} is not a file", path.display()));
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("{} has a non-UTF-8 file name", path.display()))?
            .to_string();
        let (size, sha3, blake3) = core::dual_digest_file(path)?;
        entries.push(core::ReleaseArtifact { name, size, sha3, blake3 });
    }

    let ts = match released_at {
        Some(t) => {
            chrono::DateTime::parse_from_rfc3339(t)
                .map_err(|e| format!("--released-at is not valid RFC3339: {e}"))?;
            t.to_string()
        }
        None => chrono::Utc::now().to_rfc3339(),
    };

    let manifest = core::build_release_manifest(project, version, tag, &ts, &fp, entries)?;
    let json = core::release_manifest_to_json(&manifest)?;
    fs::write(out, &json).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!("release manifest → {} ({} artifacts)", out.display(), manifest.artifacts.len());
    println!("  project:   {project} {version} ({tag})");
    println!("  root_fp:   {fp}");
    println!("  sign with: origin-notary release-sign {} --key <root.blob>", out.display());
    Ok(())
}

fn cmd_release_sign(
    manifest: &Path,
    key: &Path,
    passphrase_file: Option<&Path>,
    out: Option<PathBuf>,
) -> Result<(), String> {
    warn_if_legacy(key);
    let bytes = fs::read(manifest).map_err(|e| format!("cannot read manifest: {e}"))?;
    let seed = load_seed_interactive(key, passphrase_file)?;
    let mut rng = rand::thread_rng();
    let proof = core::sign_release_manifest(&bytes, &seed, &mut rng)?;
    let out = out.unwrap_or_else(|| default_proof_path(manifest));
    fs::write(&out, &proof).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!("signed {} → {}", manifest.display(), out.display());
    println!("  publish the manifest and proof byte-exact — never reformat the JSON.");
    println!(
        "  verify with: origin-notary release-verify {} --pubkey <root.pubkey.json> --files <dir>",
        manifest.display()
    );
    Ok(())
}

fn cmd_release_verify(
    manifest: &Path,
    proof: Option<PathBuf>,
    pubkey: &Path,
    files_root: Option<PathBuf>,
) -> Result<(), String> {
    let bytes = fs::read(manifest).map_err(|e| format!("cannot read manifest: {e}"))?;
    let proof_path = proof.unwrap_or_else(|| default_proof_path(manifest));
    let proof_text = fs::read_to_string(&proof_path)
        .map_err(|e| format!("cannot read proof {}: {e}", proof_path.display()))?;
    let bundle_text = fs::read_to_string(pubkey)
        .map_err(|e| format!("cannot read pubkey bundle: {e}"))?;
    let pks = core::parse_pubkey_bundle(&bundle_text)?;
    let verdict = core::verify_release_manifest(&bytes, &proof_text, &pks)?;
    println!("OK");
    println!("  legs:      {}", verdict.legs.join(" + "));
    println!("  project:   {} {} ({})", verdict.project, verdict.version, verdict.tag);
    println!("  released:  {}", verdict.released_at_utc);
    println!("  root_fp:   {}", verdict.root_key_fingerprint);
    println!("  artifacts: {}", verdict.artifacts);

    if let Some(dir) = files_root {
        let text = std::str::from_utf8(&bytes).map_err(|_| "manifest is not UTF-8")?;
        let parsed = core::release_manifest_from_json(text)?;
        let mut drifted = 0usize;
        let mut missing = 0usize;
        for artifact in &parsed.artifacts {
            // Names are validated portable relative paths — no `..` segments.
            let path = dir.join(&artifact.name);
            if !path.is_file() {
                println!("MISSING: {}", artifact.name);
                missing += 1;
                continue;
            }
            let (size, sha3, blake3) = core::dual_digest_file(&path)?;
            if size != artifact.size || sha3 != artifact.sha3 || blake3 != artifact.blake3 {
                println!("DRIFT:   {} (content differs from the signed manifest)", artifact.name);
                drifted += 1;
            }
        }
        if drifted > 0 || missing > 0 {
            println!("  local files: {drifted} DRIFTED, {missing} MISSING — do not trust this artifact set");
            exit(2);
        }
        println!("  local files: all {} artifacts match the signed manifest", parsed.artifacts.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{default_proof_path, write_new_secret_file};
    use std::fs;
    use std::path::Path;

    #[test]
    fn test_default_proof_path() {
        assert_eq!(
            default_proof_path(Path::new("dist/release-manifest.json")),
            Path::new("dist/release-manifest.osig")
        );
        assert_eq!(
            default_proof_path(Path::new("manifest")),
            Path::new("manifest.osig")
        );
    }

    #[test]
    fn test_write_new_secret_file_uses_0600_and_refuses_overwrite() {
        let path = std::env::temp_dir().join(format!(
            "origin-notary-secret-write-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        write_new_secret_file(&path, b"secret").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(write_new_secret_file(&path, b"overwrite").is_err());
        let _ = fs::remove_file(path);
    }
}
