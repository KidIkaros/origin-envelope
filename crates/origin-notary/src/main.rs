//! # origin-notary — CLI shell
//!
//! Thin orchestration over `origin-notary-core` (formats, tree, keys, seal,
//! receipts all live there — this binary owns only the terminal: argument
//! parsing, prompts, printing, exit codes).
//!
//! `notarize` is the compound command covering the common case in one shot;
//! the subcommands below it are the primitives for unusual workflows.

use std::collections::BTreeMap;
use std::fs;
use std::io::{IsTerminal as _, Write as _};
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
        /// Do not emit a recovery phrase. The seed becomes unrecoverable if
        /// both blob and passphrase are lost — choose consciously.
        #[arg(long)]
        no_phrase: bool,
        /// Write the recovery phrase to this file (0600, create-new) instead
        /// of the interactive ceremony display. For rehearsal/automation.
        #[arg(long)]
        phrase_file: Option<PathBuf>,
    },
    /// Rebuild an encrypted key blob from a 24-symbol recovery phrase.
    /// This is the disaster-recovery path — run it on a machine you trust,
    /// then compare the printed fingerprint against the published root key
    /// fingerprint before trusting the recovery.
    RecoverKey {
        /// Where to write the re-encrypted key blob.
        #[arg(short, long, default_value = "key.blob")]
        out: PathBuf,
        /// Argon2id memory tier: nano (8 MiB) | standard (64 MiB) | sovereign (256 MiB).
        #[arg(short, long, default_value = "standard")]
        tier: String,
        /// Read the NEW passphrase from this file instead of a hidden prompt.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Read the recovery phrase from this file instead of interactive
        /// entry. For rehearsal/automation.
        #[arg(long)]
        phrase_file: Option<PathBuf>,
    },
    /// Display (or export) the recovery phrase for an existing key blob.
    /// The phrase is derivable whenever you hold blob + passphrase — nothing
    /// is lost if you skipped it at keygen time.
    ExportPhrase {
        #[arg(short, long)]
        key: PathBuf,
        /// Read the key passphrase from this file instead of a hidden prompt
        /// or the ORIGIN_NOTARY_PASSPHRASE environment variable.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Write the phrase to this file (0600, create-new) instead of the
        /// interactive ceremony display.
        #[arg(long)]
        phrase_file: Option<PathBuf>,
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
        /// Operational mode: sign under this grant with the operational key
        /// (the blob given by --key is then the operational key, not the root).
        #[arg(long)]
        grant: Option<PathBuf>,
        /// Append the release attestation to this chain directory in the same ceremony.
        #[arg(long)]
        log_chain: Option<PathBuf>,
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
        /// Chain verification: verify the grant chain instead of direct root
        /// pinning. Requires --grant and --op-pubkey.
        #[arg(long)]
        chain: bool,
        /// Canonical grant file for chain verification (proof at <file with .json→.osig>).
        #[arg(long)]
        grant: Option<PathBuf>,
        /// Operational public-key bundle for chain verification.
        #[arg(long)]
        op_pubkey: Option<PathBuf>,
        /// Revocation files to check (repeatable); a validly-signed revocation
        /// of the grant fails the chain closed.
        #[arg(long)]
        revocation: Vec<PathBuf>,
        /// Require the manifest hash to be present as a valid release event in
        /// the attestation chain. Opt-in strictness, never implicit.
        #[arg(long)]
        require_log_entry: bool,
        /// Attestation chain directory for --require-log-entry (default: release-chain).
        #[arg(long)]
        log_chain: Option<PathBuf>,
        /// Additional public-key bundle for attestation-chain verification
        /// (repeatable; root and current operational bundles are included automatically).
        #[arg(long)]
        log_pubkey: Vec<PathBuf>,
    },
    /// Issue a root-signed grant delegating release-signing authority to an
    /// operational key. This is a ROOT ceremony — run it cold.
    GrantIssue {
        /// Project scope (must match manifests exactly).
        #[arg(long)]
        project: String,
        /// Operational public-key bundle being authorized.
        #[arg(long)]
        op_pubkey: PathBuf,
        /// Window start, strict ISO UTC YYYY-MM-DDTHH:MM:SSZ.
        #[arg(long)]
        not_before: String,
        /// Window end, strict ISO UTC YYYY-MM-DDTHH:MM:SSZ.
        #[arg(long)]
        expires: String,
        /// Issue time (default: now, UTC).
        #[arg(long)]
        issued_at: Option<String>,
        /// Root key blob (cold).
        #[arg(short, long)]
        key: PathBuf,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Where to write the canonical grant JSON.
        #[arg(short, long)]
        out: PathBuf,
        /// Append the grant attestation to this chain directory in the same ceremony.
        #[arg(long)]
        log_chain: Option<PathBuf>,
    },
    /// Declare a successor root key: the current root signs a continuity
    /// precommitment. ROOT ceremony — run it cold, publish it early.
    ContinuityDeclare {
        /// Successor root public-key bundle.
        #[arg(long)]
        successor_pubkey: PathBuf,
        /// Free-form note (e.g. planned rotation window).
        #[arg(long, default_value = "")]
        note: String,
        /// Declaration time (default: now, UTC).
        #[arg(long)]
        declared_at: Option<String>,
        /// Current root key blob (cold).
        #[arg(short, long)]
        key: PathBuf,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Where to write the canonical continuity document.
        #[arg(short, long)]
        out: PathBuf,
        /// Append the continuity attestation to this chain directory in the same ceremony.
        #[arg(long)]
        log_chain: Option<PathBuf>,
    },
    /// Verify a continuity document against the current root public-key bundle.
    ContinuityVerify {
        /// Canonical continuity document.
        document: PathBuf,
        /// Proof (default: document path with `.json` → `.osig`).
        #[arg(short, long)]
        proof: Option<PathBuf>,
        /// Exported current-root public-key bundle.
        #[arg(long)]
        pubkey: PathBuf,
    },
    /// Verify a signed grant against the root public-key bundle.
    GrantVerify {
        /// Canonical grant file.
        grant: PathBuf,
        /// Grant proof (default: grant path with `.json` → `.osig`).
        #[arg(short, long)]
        proof: Option<PathBuf>,
        /// Exported ROOT public-key bundle.
        #[arg(long)]
        pubkey: PathBuf,
    },
    /// Issue a root-signed revocation of a grant. ROOT ceremony — run it cold.
    RevokeGrant {
        /// Canonical grant file being revoked (its id is extracted).
        #[arg(long)]
        grant: PathBuf,
        /// Human-readable reason.
        #[arg(long, default_value = "")]
        reason: String,
        /// Revocation time (default: now, UTC).
        #[arg(long)]
        revoked_at: Option<String>,
        /// Root key blob (cold).
        #[arg(short, long)]
        key: PathBuf,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Where to write the canonical revocation JSON.
        #[arg(short, long)]
        out: PathBuf,
        /// Append the revocation attestation to this chain directory in the same ceremony.
        #[arg(long)]
        log_chain: Option<PathBuf>,
    },
    /// Create the genesis entry of an attestation chain. ROOT ceremony — the
    /// genesis hash belongs in RELEASE-KEYS.md beside the root fingerprint.
    LogGenesis {
        /// Chain directory to receive 000000.json and 000000.osig.
        chain: PathBuf,
        /// Exported root public-key bundle committed to by the genesis entry.
        #[arg(long)]
        root_pubkey: PathBuf,
        /// Root key blob (cold).
        #[arg(short, long)]
        key: PathBuf,
        /// Read the key passphrase from this file instead of a hidden prompt
        /// or the ORIGIN_NOTARY_PASSPHRASE environment variable.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Genesis time claim, strict ISO UTC (default: now).
        #[arg(long)]
        at: Option<String>,
    },
    /// Append an existing canonical event document to an attestation chain.
    /// Prefer the --log-chain option on the issuance/signing commands so the
    /// event and its chain entry are produced in the same ceremony.
    LogAppend {
        /// Existing chain directory.
        chain: PathBuf,
        /// Event type: grant | release | revocation | continuity (unknown future
        /// types are accepted and preserved; genesis is refused here).
        #[arg(long)]
        event_type: String,
        /// Canonical event document bytes to commit to by hash.
        #[arg(long)]
        event: PathBuf,
        /// Signing key blob: root for grant/revocation/continuity, operational
        /// key for normal release events.
        #[arg(short, long)]
        key: PathBuf,
        /// Read the key passphrase from this file instead of a hidden prompt
        /// or the ORIGIN_NOTARY_PASSPHRASE environment variable.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Entry time claim, strict ISO UTC. Defaults to the event document's
        /// own timestamp for v1 event types, otherwise now.
        #[arg(long)]
        at: Option<String>,
    },
    /// Verify an attestation chain: canonical entries, sequence/hash linkage,
    /// genesis commitment, and signer self-authentication.
    LogVerify {
        /// Chain directory containing numbered .json/.osig pairs.
        chain: PathBuf,
        /// Trusted public-key bundle (repeatable). Must include every signer
        /// present in the chain being verified.
        #[arg(long = "pubkey", required = true)]
        pubkeys: Vec<PathBuf>,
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
        Cmd::Keygen { out, tier, passphrase_file, no_phrase, phrase_file } => {
            cmd_keygen(&out, &tier, passphrase_file.as_deref(), no_phrase, phrase_file)
        }
        Cmd::RecoverKey { out, tier, passphrase_file, phrase_file } => {
            cmd_recover_key(&out, &tier, passphrase_file.as_deref(), phrase_file)
        }
        Cmd::ExportPhrase { key, passphrase_file, phrase_file } => {
            cmd_export_phrase(&key, passphrase_file.as_deref(), phrase_file)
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
        Cmd::ReleaseSign { manifest, key, passphrase_file, out, grant, log_chain } => {
            cmd_release_sign(&manifest, &key, passphrase_file.as_deref(), out, grant, log_chain)
        }
        Cmd::ReleaseVerify { manifest, proof, pubkey, files, chain, grant, op_pubkey, revocation, require_log_entry, log_chain, log_pubkey } => {
            cmd_release_verify(
                &manifest,
                proof,
                &pubkey,
                files,
                chain,
                grant,
                op_pubkey,
                revocation,
                require_log_entry,
                log_chain,
                log_pubkey,
            )
        }
        Cmd::GrantIssue { project, op_pubkey, not_before, expires, issued_at, key, passphrase_file, out, log_chain } => {
            cmd_grant_issue(&project, &op_pubkey, &not_before, &expires, issued_at.as_deref(), &key, passphrase_file.as_deref(), &out, log_chain)
        }
        Cmd::GrantVerify { grant, proof, pubkey } => cmd_grant_verify(&grant, proof, &pubkey),
        Cmd::ContinuityDeclare { successor_pubkey, note, declared_at, key, passphrase_file, out, log_chain } => {
            cmd_continuity_declare(&successor_pubkey, &note, declared_at.as_deref(), &key, passphrase_file.as_deref(), &out, log_chain)
        }
        Cmd::ContinuityVerify { document, proof, pubkey } => cmd_continuity_verify(&document, proof, &pubkey),
        Cmd::RevokeGrant { grant, reason, revoked_at, key, passphrase_file, out, log_chain } => {
            cmd_revoke_grant(&grant, &reason, revoked_at.as_deref(), &key, passphrase_file.as_deref(), &out, log_chain)
        }
        Cmd::LogGenesis { chain, root_pubkey, key, passphrase_file, at } => {
            cmd_log_genesis(&chain, &root_pubkey, &key, passphrase_file.as_deref(), at.as_deref())
        }
        Cmd::LogAppend { chain, event_type, event, key, passphrase_file, at } => {
            cmd_log_append(&chain, &event_type, &event, &key, passphrase_file.as_deref(), at.as_deref())
        }
        Cmd::LogVerify { chain, pubkeys } => cmd_log_verify(&chain, &pubkeys),
    }
}

fn now_z() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn write_new_public_file(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("cannot create {} (refusing to overwrite): {e}", path.display()))?;
    file.write_all(data).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn chain_numeric_entry_files(chain: &Path) -> Result<BTreeMap<u64, PathBuf>, String> {
    if !chain.is_dir() {
        return Err(format!("{} is not an attestation-chain directory", chain.display()));
    }
    let mut files = BTreeMap::new();
    for item in fs::read_dir(chain).map_err(|e| format!("cannot read {}: {e}", chain.display()))? {
        let path = item.map_err(|e| format!("cannot read chain directory entry: {e}"))?.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        let Some(stem) = name.strip_suffix(".json") else { continue };
        if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let seq: u64 = stem.parse().map_err(|_| format!("chain entry filename {name} sequence overflows u64"))?;
        if stem != core::release_log_file_stem(seq) {
            return Err(format!(
                "chain entry filename {name} is not canonical zero-padded form {}",
                core::release_log_file_stem(seq)
            ));
        }
        files.insert(seq, path);
    }
    Ok(files)
}

fn read_log_chain(chain: &Path) -> Result<Vec<(Vec<u8>, String)>, String> {
    let files = chain_numeric_entry_files(chain)?;
    if files.is_empty() {
        return Err(format!("{} contains no attestation-chain entries", chain.display()));
    }
    let mut out = Vec::with_capacity(files.len());
    for (seq, path) in files {
        let bytes = fs::read(&path).map_err(|e| format!("cannot read chain entry {}: {e}", path.display()))?;
        let proof_path = path.with_extension("osig");
        let proof = fs::read_to_string(&proof_path)
            .map_err(|e| format!("cannot read proof for chain entry {seq:06} at {}: {e}", proof_path.display()))?;
        out.push((bytes, proof));
    }
    Ok(out)
}

fn load_pubkey_bundle(path: &Path) -> Result<core::NotaryPublicKeys, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("cannot read pubkey bundle {}: {e}", path.display()))?;
    core::parse_pubkey_bundle(&text)
}

fn validate_log_event_document(event_type: &str, bytes: &[u8]) -> Result<(), String> {
    if event_type == core::RELEASE_LOG_EVENT_GENESIS {
        return Err("genesis entries are created only by log-genesis".into());
    }
    // Unknown future event types are opaque commitments: hash their exact
    // bytes without assuming a UTF-8/JSON representation. Known v1 types are
    // canonical JSON documents and are validated before chaining.
    if matches!(
        event_type,
        core::RELEASE_LOG_EVENT_RELEASE
            | core::RELEASE_LOG_EVENT_GRANT
            | core::RELEASE_LOG_EVENT_REVOCATION
            | core::RELEASE_LOG_EVENT_CONTINUITY
    ) {
        let text = std::str::from_utf8(bytes).map_err(|_| "event document is not UTF-8")?;
        match event_type {
            core::RELEASE_LOG_EVENT_RELEASE => {
                core::release_manifest_from_json(text)?;
            }
            core::RELEASE_LOG_EVENT_GRANT => {
                core::release_grant_from_json(text)?;
            }
            core::RELEASE_LOG_EVENT_REVOCATION => {
                core::release_revocation_from_json(text)?;
            }
            core::RELEASE_LOG_EVENT_CONTINUITY => {
                core::release_continuity_from_json(text)?;
            }
            _ => unreachable!(),
        }
    }
    Ok(())
}

fn event_time_claim_for(event_type: &str, bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    match event_type {
        core::RELEASE_LOG_EVENT_RELEASE => core::release_manifest_from_json(text).ok().map(|d| d.released_at_utc),
        core::RELEASE_LOG_EVENT_GRANT => core::release_grant_from_json(text).ok().map(|d| d.issued_at_utc),
        core::RELEASE_LOG_EVENT_REVOCATION => {
            core::release_revocation_from_json(text).ok().map(|d| d.revoked_at_utc)
        }
        core::RELEASE_LOG_EVENT_CONTINUITY => {
            core::release_continuity_from_json(text).ok().map(|d| d.declared_at_utc)
        }
        _ => None,
    }
}

fn append_log_entry(
    chain: &Path,
    event_type: &str,
    event_bytes: &[u8],
    event_time_claim: &str,
    seed: &[u8; 32],
) -> Result<(core::ReleaseLogEntry, String, PathBuf, PathBuf), String> {
    if event_type == core::RELEASE_LOG_EVENT_GENESIS {
        return Err("genesis entries are created only by log-genesis".into());
    }
    let stored = read_log_chain(chain)?;
    let byte_refs: Vec<&[u8]> = stored.iter().map(|(bytes, _)| bytes.as_slice()).collect();
    let entries = core::verify_release_log_chain_structure(&byte_refs)?;
    let head = entries.last().ok_or("attestation chain is empty")?;
    let signer_fp = core::release_key_fingerprint_from_seed(seed)?;

    let event_hash = core::blake3_hex(event_bytes);
    let entry = core::build_release_log_successor(head, event_type, &event_hash, event_time_claim, &signer_fp)?;
    let json = core::release_log_entry_to_json(&entry)?;
    let mut rng = rand::thread_rng();
    let proof = core::sign_release_log_entry(json.as_bytes(), seed, &mut rng)?;
    let stem = core::release_log_file_stem(entry.seq);
    let entry_path = chain.join(format!("{stem}.json"));
    let proof_path = chain.join(format!("{stem}.osig"));
    // Write the proof first: an orphan proof is ignored, while an orphan entry
    // would make the chain fail verification. Multi-file issuance still is not
    // transactional; the ordering keeps interruption damage inspectable.
    write_new_public_file(&proof_path, &proof)?;
    write_new_public_file(&entry_path, json.as_bytes())?;
    let entry_hash = core::blake3_hex(json.as_bytes());
    Ok((entry, entry_hash, entry_path, proof_path))
}

fn cmd_log_genesis(
    chain: &Path,
    root_pubkey: &Path,
    key: &Path,
    passphrase_file: Option<&Path>,
    at: Option<&str>,
) -> Result<(), String> {
    warn_if_legacy(key);
    if chain.exists() {
        if !chain.is_dir() {
            return Err(format!("{} exists and is not a directory", chain.display()));
        }
        if !chain_numeric_entry_files(chain)?.is_empty() {
            return Err("attestation chain already has entries — genesis cannot be rewritten".into());
        }
    } else {
        fs::create_dir_all(chain).map_err(|e| format!("cannot create {}: {e}", chain.display()))?;
    }

    let bundle_text = fs::read_to_string(root_pubkey)
        .map_err(|e| format!("cannot read root pubkey bundle: {e}"))?;
    core::canonical_pubkey_bundle_bytes(&bundle_text)?;
    let pks = core::parse_pubkey_bundle(&bundle_text)?;
    let seed = load_seed_interactive(key, passphrase_file)?;
    let seed_fp = core::release_key_fingerprint_from_seed(&seed)?;
    let bundle_fp = core::release_key_fingerprint(&pks)?;
    if seed_fp != bundle_fp {
        return Err("root key does not match the public bundle — refusing genesis".into());
    }

    let time = at.map(str::to_string).unwrap_or_else(now_z);
    let entry = core::build_release_log_genesis(&pks, &time)?;
    let json = core::release_log_entry_to_json(&entry)?;
    let mut rng = rand::thread_rng();
    let proof = core::sign_release_log_entry(json.as_bytes(), &seed, &mut rng)?;
    let entry_path = chain.join("000000.json");
    let proof_path = chain.join("000000.osig");
    write_new_public_file(&proof_path, &proof)?;
    write_new_public_file(&entry_path, json.as_bytes())?;
    let genesis_hash = core::blake3_hex(json.as_bytes());
    println!("attestation-chain genesis created");
    println!("  root_fp:  {seed_fp}");
    println!("  genesis:  {genesis_hash}");
    println!("  files:    {} (+ {})", entry_path.display(), proof_path.display());
    println!("  embed the genesis hash in RELEASE-KEYS.md beside the root fingerprint.");
    Ok(())
}

fn cmd_log_append(
    chain: &Path,
    event_type: &str,
    event: &Path,
    key: &Path,
    passphrase_file: Option<&Path>,
    at: Option<&str>,
) -> Result<(), String> {
    warn_if_legacy(key);
    let event_bytes = fs::read(event).map_err(|e| format!("cannot read event document: {e}"))?;
    validate_log_event_document(event_type, &event_bytes)?;
    let seed = load_seed_interactive(key, passphrase_file)?;
    let time = at
        .map(str::to_string)
        .or_else(|| event_time_claim_for(event_type, &event_bytes))
        .unwrap_or_else(now_z);
    let (entry, hash, entry_path, proof_path) =
        append_log_entry(chain, event_type, &event_bytes, &time, &seed)?;
    println!("attestation event appended");
    println!("  seq:       {}", entry.seq);
    println!("  type:      {}", entry.event_type);
    println!("  event:     {}", entry.event_hash);
    println!("  entry:     {hash}");
    println!("  files:     {} (+ {})", entry_path.display(), proof_path.display());
    Ok(())
}

fn cmd_log_verify(chain: &Path, pubkey_paths: &[PathBuf]) -> Result<(), String> {
    let stored = read_log_chain(chain)?;
    let refs: Vec<(&[u8], &str)> = stored
        .iter()
        .map(|(bytes, proof)| (bytes.as_slice(), proof.as_str()))
        .collect();
    let mut keyring = Vec::with_capacity(pubkey_paths.len());
    for path in pubkey_paths {
        keyring.push(load_pubkey_bundle(path)?);
    }
    let verdict = core::verify_release_log_chain(&refs, &keyring)?;
    println!("OK");
    println!("  entries:   {}", verdict.entry_count);
    println!("  root_fp:   {}", verdict.root_key_fingerprint);
    println!("  genesis:   {}", verdict.genesis_entry_hash);
    println!("  head:      seq {} / {}", verdict.head_seq, verdict.head_entry_hash);
    for (event_type, count) in &verdict.event_counts {
        println!("  event:     {event_type} × {count}");
    }
    Ok(())
}

fn cmd_grant_issue(
    project: &str,
    op_pubkey: &Path,
    not_before: &str,
    expires: &str,
    issued_at: Option<&str>,
    key: &Path,
    passphrase_file: Option<&Path>,
    out: &Path,
    log_chain: Option<PathBuf>,
) -> Result<(), String> {
    warn_if_legacy(key);
    let bundle_text = fs::read_to_string(op_pubkey)
        .map_err(|e| format!("cannot read operational pubkey bundle: {e}"))?;
    let op_pks = core::parse_pubkey_bundle(&bundle_text)?;
    let ed = op_pks.ed448_pk.as_ref().ok_or("op pubkey bundle missing ed448_pk")?;
    let slh = op_pks.slh_dsa_128s_pk.as_ref().ok_or("op pubkey bundle missing slh_dsa_128s_pk")?;
    let op_fp = core::release_root_fingerprint(ed, slh);
    let seed = load_seed_interactive(key, passphrase_file)?;
    let (red_pk, _) = core::ed448_keypair_from(&seed)?;
    let (rslh_pk, _) = core::slh128s_keypair_from(&seed)?;
    let root_fp = core::release_root_fingerprint(&red_pk, &rslh_pk);
    let issued = issued_at.map(str::to_string).unwrap_or_else(now_z);
    let grant = core::build_release_grant(project, &root_fp, &op_fp, &issued, not_before, expires)?;
    let json = core::release_grant_to_json(&grant)?;
    let mut rng = rand::thread_rng();
    let proof = core::sign_release_grant(json.as_bytes(), &seed, &mut rng)?;
    fs::write(out, &json).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    let proof_path = default_proof_path(out);
    fs::write(&proof_path, &proof).map_err(|e| format!("cannot write {}: {e}", proof_path.display()))?;
    if let Some(chain) = log_chain.as_deref() {
        let (entry, entry_hash, entry_path, _) = append_log_entry(
            chain,
            core::RELEASE_LOG_EVENT_GRANT,
            json.as_bytes(),
            &grant.issued_at_utc,
            &seed,
        )?;
        println!("  log:       seq {} / {} ({})", entry.seq, entry_hash, entry_path.display());
    }
    println!("grant issued for project `{project}`");
    println!("  grant_id:  {}", grant.grant_id);
    println!("  op_fp:     {op_fp}");
    println!("  window:    {not_before} .. {expires}");
    println!("  grant:     {} (+ {})", out.display(), proof_path.display());
    println!("  publish the grant and proof byte-exact alongside RELEASE-KEYS.md.");
    Ok(())
}

fn cmd_continuity_declare(
    successor_pubkey: &Path,
    note: &str,
    declared_at: Option<&str>,
    key: &Path,
    passphrase_file: Option<&Path>,
    out: &Path,
    log_chain: Option<PathBuf>,
) -> Result<(), String> {
    warn_if_legacy(key);
    let succ_text = fs::read_to_string(successor_pubkey)
        .map_err(|e| format!("cannot read successor pubkey bundle: {e}"))?;
    let succ_pks = core::parse_pubkey_bundle(&succ_text)?;
    let ed = succ_pks.ed448_pk.as_ref().ok_or("successor bundle missing ed448_pk")?;
    let slh = succ_pks.slh_dsa_128s_pk.as_ref().ok_or("successor bundle missing slh_dsa_128s_pk")?;
    let succ_fp = core::release_root_fingerprint(ed, slh);
    let seed = load_seed_interactive(key, passphrase_file)?;
    let (red_pk, _) = core::ed448_keypair_from(&seed)?;
    let (rslh_pk, _) = core::slh128s_keypair_from(&seed)?;
    let root_fp = core::release_root_fingerprint(&red_pk, &rslh_pk);
    let doc = core::ReleaseContinuity {
        root_key_fingerprint: root_fp,
        successor_key_fingerprint: succ_fp.clone(),
        declared_at_utc: declared_at.map(str::to_string).unwrap_or_else(now_z),
        note: note.to_string(),
    };
    let json = core::release_continuity_to_json(&doc);
    let mut rng = rand::thread_rng();
    let proof = core::sign_release_continuity(json.as_bytes(), &seed, &mut rng)?;
    fs::write(out, &json).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    let proof_path = default_proof_path(out);
    fs::write(&proof_path, &proof).map_err(|e| format!("cannot write {}: {e}", proof_path.display()))?;
    if let Some(chain) = log_chain.as_deref() {
        let (entry, entry_hash, entry_path, _) = append_log_entry(
            chain,
            core::RELEASE_LOG_EVENT_CONTINUITY,
            json.as_bytes(),
            &doc.declared_at_utc,
            &seed,
        )?;
        println!("  log:       seq {} / {} ({})", entry.seq, entry_hash, entry_path.display());
    }
    println!("continuity precommitment declared");
    println!("  successor: {succ_fp}");
    println!("  publish byte-exact alongside RELEASE-KEYS.md — an unprecommitted");
    println!("  successor announcement is the signature of compromise, not rotation.");
    Ok(())
}

fn cmd_continuity_verify(document: &Path, proof: Option<PathBuf>, pubkey: &Path) -> Result<(), String> {
    let bytes = fs::read(document).map_err(|e| format!("cannot read document: {e}"))?;
    let proof_path = proof.unwrap_or_else(|| default_proof_path(document));
    let proof_text = fs::read_to_string(&proof_path)
        .map_err(|e| format!("cannot read proof {}: {e}", proof_path.display()))?;
    let bundle_text = fs::read_to_string(pubkey)
        .map_err(|e| format!("cannot read root pubkey bundle: {e}"))?;
    let pks = core::parse_pubkey_bundle(&bundle_text)?;
    let c = core::verify_release_continuity(&bytes, &proof_text, &pks)?;
    println!("OK");
    println!("  root:      {}", c.root_key_fingerprint);
    println!("  successor: {}", c.successor_key_fingerprint);
    println!("  declared:  {}", c.declared_at_utc);
    if !c.note.is_empty() {
        println!("  note:      {}", c.note);
    }
    Ok(())
}

fn cmd_grant_verify(grant: &Path, proof: Option<PathBuf>, pubkey: &Path) -> Result<(), String> {
    let bytes = fs::read(grant).map_err(|e| format!("cannot read grant: {e}"))?;
    let proof_path = proof.unwrap_or_else(|| default_proof_path(grant));
    let proof_text = fs::read_to_string(&proof_path)
        .map_err(|e| format!("cannot read proof {}: {e}", proof_path.display()))?;
    let bundle_text = fs::read_to_string(pubkey)
        .map_err(|e| format!("cannot read root pubkey bundle: {e}"))?;
    let pks = core::parse_pubkey_bundle(&bundle_text)?;
    let g = core::verify_release_grant(&bytes, &proof_text, &pks)?;
    println!("OK");
    println!("  grant_id:  {}", g.grant_id);
    println!("  project:   {}", g.project);
    println!("  op_fp:     {}", g.operational_key_fingerprint);
    println!("  window:    {} .. {}", g.not_before_utc, g.expires_at_utc);
    Ok(())
}

fn cmd_revoke_grant(
    grant: &Path,
    reason: &str,
    revoked_at: Option<&str>,
    key: &Path,
    passphrase_file: Option<&Path>,
    out: &Path,
    log_chain: Option<PathBuf>,
) -> Result<(), String> {
    warn_if_legacy(key);
    let text = fs::read_to_string(grant).map_err(|e| format!("cannot read grant: {e}"))?;
    let g = core::release_grant_from_json(&text)?;
    let rev = core::ReleaseRevocation {
        grant_id: g.grant_id.clone(),
        revoked_at_utc: revoked_at.map(str::to_string).unwrap_or_else(now_z),
        reason: reason.to_string(),
    };
    let json = core::release_revocation_to_json(&rev);
    let seed = load_seed_interactive(key, passphrase_file)?;
    let mut rng = rand::thread_rng();
    let proof = core::sign_release_revocation(json.as_bytes(), &seed, &mut rng)?;
    fs::write(out, &json).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    let proof_path = default_proof_path(out);
    fs::write(&proof_path, &proof).map_err(|e| format!("cannot write {}: {e}", proof_path.display()))?;
    if let Some(chain) = log_chain.as_deref() {
        let (entry, entry_hash, entry_path, _) = append_log_entry(
            chain,
            core::RELEASE_LOG_EVENT_REVOCATION,
            json.as_bytes(),
            &rev.revoked_at_utc,
            &seed,
        )?;
        println!("  log:       seq {} / {} ({})", entry.seq, entry_hash, entry_path.display());
    }
    println!("revocation issued for grant {}", g.grant_id);
    println!("  distribute byte-exact with the proof — verifiers fail closed on it.");
    Ok(())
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

// ── Recovery-phrase ceremony ─────────────────────────────────────────────

/// RAII guard for the terminal alternate screen (the vim/less mechanism):
/// content shown inside never enters scrollback and is erased on exit.
/// If the process is killed with the guard live the terminal may need
/// `reset` — degraded but harmless.
struct AltScreen;

impl AltScreen {
    fn enter() -> Self {
        print!("\x1b[?1049h");
        let _ = std::io::stdout().flush();
        AltScreen
    }
}

impl Drop for AltScreen {
    fn drop(&mut self) {
        print!("\x1b[?1049l");
        let _ = std::io::stdout().flush();
    }
}

fn read_line() -> Result<String, String> {
    let mut buf = String::new();
    std::io::stdin()
        .read_line(&mut buf)
        .map_err(|e| format!("cannot read input: {e}"))?;
    Ok(buf.trim_end_matches(['\n', '\r']).to_string())
}

fn print_phrase_grid(symbols: &[char]) {
    for (row, chunk) in symbols.chunks(4).enumerate() {
        let mut line = String::from("  ");
        for (i, c) in chunk.iter().enumerate() {
            line.push_str(&format!("{:>2}.{}   ", row * 4 + i + 1, c));
        }
        println!("{line}");
    }
}

/// Interactive transcription ceremony: display once in the alternate screen,
/// then force positional re-entry so a transcription error is caught NOW,
/// not at disaster time years later.
fn ceremony_display_phrase(symbols: &[char]) -> Result<(), String> {
    let _alt = AltScreen::enter();
    println!("================ RECOVERY PHRASE — THIS IS THE KEY ITSELF ================");
    println!();
    print_phrase_grid(symbols);
    println!();
    println!("Whoever holds these 24 symbols holds this key, in full, forever.");
    println!();
    println!("  COPY:  print this screen, or write the symbols by hand, numbers");
    println!("         included, in order. Geometric symbols are hand-copyable;");
    println!("         printing is the reliable method for most people.");
    println!("  STORE: paper where only you control it. No photographs, no cloud,");
    println!("         no digital copies — the encrypted blob is the digital copy.");
    println!("  NOTE:  nothing is stored. This screen is your only sighting, and it");
    println!("         never enters terminal scrollback.");
    println!();
    println!("Press Enter when your copy is ready for confirmation…");
    read_line()?;

    use rand::seq::SliceRandom;
    let mut rng = rand::thread_rng();
    let mut positions: Vec<usize> = (0..symbols.len()).collect();
    positions.shuffle(&mut rng);
    positions.truncate(3);
    positions.sort_unstable();

    for attempt in 1..=3u32 {
        let mut all_ok = true;
        for &pos in &positions {
            print!("symbol {} of {}: ", pos + 1, symbols.len());
            let _ = std::io::stdout().flush();
            let answer = read_line()?;
            let mut chars = answer.chars().filter(|c| !c.is_whitespace());
            if chars.next() == Some(symbols[pos]) && chars.next().is_none() {
                println!("  correct");
            } else {
                println!("  does not match");
                all_ok = false;
            }
        }
        if all_ok {
            println!();
            println!("Recovery phrase confirmed. Compare your paper once more, then press Enter —");
            println!("this screen will be erased.");
            read_line()?;
            return Ok(());
        }
        if attempt < 3 {
            println!();
            println!("Check the copy against the original, carefully:");
            println!();
            print_phrase_grid(symbols);
            println!();
            println!("Press Enter to retry confirmation (attempt {attempt} of 3 failed)…");
            read_line()?;
        }
    }
    Err("phrase confirmation failed 3 times — the key blob still exists and          `export-phrase` can restart the transcription at any time"
        .into())
}

/// Emit the phrase through the right channel for the environment: interactive
/// ceremony on a terminal, strict 0600 file when requested, or a notice that
/// nothing was emitted (recoverable later via `export-phrase`).
fn emit_phrase(
    seed: &[u8; 32],
    no_phrase: bool,
    phrase_file: Option<PathBuf>,
) -> Result<(), String> {
    let symbols = core::seed_to_recovery_phrase(seed)?;
    if let Some(path) = phrase_file {
        let text: String = symbols
            .iter()
            .map(char::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        write_new_secret_file(&path, text.as_bytes())?;
        println!("recovery phrase written → {} (0600 — treat it as the key itself)", path.display());
        return Ok(());
    }
    if no_phrase {
        println!("NOTE: --no-phrase given — no recovery phrase emitted. If blob AND passphrase");
        println!("are both lost, this key is unrecoverable. `export-phrase` works while both live.");
        return Ok(());
    }
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        return ceremony_display_phrase(&symbols);
    }
    println!("NOTE: non-interactive session — no recovery phrase emitted. Nothing is lost:");
    println!("run `origin-notary export-phrase --key <blob>` on a terminal whenever ready.");
    Ok(())
}

fn cmd_keygen(
    out: &Path,
    tier: &str,
    passphrase_file: Option<&Path>,
    no_phrase: bool,
    phrase_file: Option<PathBuf>,
) -> Result<(), String> {
    let tier = core::parse_tier(tier)?;
    let interactive = passphrase_file.is_none() && std::io::stdin().is_terminal();
    let passphrase = if let Some(p) = passphrase_file {
        core::resolve_passphrase(Some(p))?.ok_or("passphrase file empty")?
    } else if let Ok(env_pw) = std::env::var(core::PASSPHRASE_ENV) {
        env_pw
    } else {
        let p1 = prompt_password("Key passphrase: ")
            .map_err(|e| format!("passphrase prompt failed: {e}"))?;
        if p1.is_empty() {
            return Err("passphrase must not be empty".into());
        }
        if interactive {
            let p2 = prompt_password("Confirm passphrase: ")
                .map_err(|e| format!("passphrase prompt failed: {e}"))?;
            if p1 != p2 {
                return Err("passphrases do not match".into());
            }
        }
        p1
    };
    if out.exists() {
        return Err(format!("refusing to overwrite existing key: {}", out.display()));
    }
    use rand::RngCore as _;
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let blob = core::key_blob_from_seed(tier, &passphrase, &seed)?;
    write_new_secret_file(out, &blob)?;
    println!(
        "encrypted key written → {} ({} bytes, Argon2id {:?} tier)",
        out.display(),
        blob.len(),
        tier
    );
    emit_phrase(&seed, no_phrase, phrase_file)?;
    println!("BACK THIS FILE UP SECURELY — losing it means losing every checkpoint sealed with it.");
    println!("Share only the public bundle: origin-notary export-key --key {} --out pubkey.json", out.display());
    Ok(())
}

fn cmd_recover_key(
    out: &Path,
    tier: &str,
    passphrase_file: Option<&Path>,
    phrase_file: Option<PathBuf>,
) -> Result<(), String> {
    let tier = core::parse_tier(tier)?;
    if out.exists() {
        return Err(format!("refusing to overwrite existing key: {}", out.display()));
    }
    let symbols: Vec<char> = if let Some(pf) = &phrase_file {
        let text = fs::read_to_string(pf).map_err(|e| format!("cannot read phrase file: {e}"))?;
        text.chars().filter(|c| !c.is_whitespace()).collect()
    } else {
        if !std::io::stdin().is_terminal() {
            return Err("interactive recovery needs a terminal (or --phrase-file for automation)".into());
        }
        let _alt = AltScreen::enter();
        println!("Enter the 24 recovery symbols on one line (spaces optional).");
        println!("This screen is erased after use and never enters scrollback.");
        println!();
        print!("phrase: ");
        let _ = std::io::stdout().flush();
        let line = read_line()?;
        line.chars().filter(|c| !c.is_whitespace()).collect()
    };
    let seed = core::recovery_phrase_to_seed(&symbols)?;
    let passphrase = if let Some(p) = passphrase_file {
        core::resolve_passphrase(Some(p))?.ok_or("passphrase file empty")?
    } else if let Ok(env_pw) = std::env::var(core::PASSPHRASE_ENV) {
        env_pw
    } else {
        let p1 = prompt_password("New key passphrase: ")
            .map_err(|e| format!("passphrase prompt failed: {e}"))?;
        if p1.is_empty() {
            return Err("passphrase must not be empty".into());
        }
        let p2 = prompt_password("Confirm passphrase: ")
            .map_err(|e| format!("passphrase prompt failed: {e}"))?;
        if p1 != p2 {
            return Err("passphrases do not match".into());
        }
        p1
    };
    let blob = core::key_blob_from_seed(tier, &passphrase, &seed)?;
    write_new_secret_file(out, &blob)?;

    // Print the zero-lattice root fingerprint: recovery is only trustworthy
    // when it reproduces the published fingerprint.
    let (ed_pk, _) = core::ed448_keypair_from(&seed)?;
    let (slh_pk, _) = core::slh128s_keypair_from(&seed)?;
    let fp = core::release_root_fingerprint(&ed_pk, &slh_pk);
    println!("recovered key written → {} (0600)", out.display());
    println!("root_key_fingerprint: {fp}");
    println!("VERIFY this against the published fingerprint (RELEASE-KEYS.md / signed manifests)");
    println!("before trusting the recovery — a perfect transcription reproduces it exactly.");
    Ok(())
}

fn cmd_export_phrase(
    key: &Path,
    passphrase_file: Option<&Path>,
    phrase_file: Option<PathBuf>,
) -> Result<(), String> {
    let seed = load_seed_interactive(key, passphrase_file)?;
    emit_phrase(&seed, false, phrase_file)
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
        None => chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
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
    grant: Option<PathBuf>,
    log_chain: Option<PathBuf>,
) -> Result<(), String> {
    warn_if_legacy(key);
    let bytes = fs::read(manifest).map_err(|e| format!("cannot read manifest: {e}"))?;
    let seed = load_seed_interactive(key, passphrase_file)?;
    let mut rng = rand::thread_rng();
    let proof = match grant {
        Some(grant_path) => {
            let gtext = fs::read_to_string(&grant_path)
                .map_err(|e| format!("cannot read grant: {e}"))?;
            let g = core::release_grant_from_json(&gtext)?;
            core::sign_release_manifest_operational(&bytes, &seed, &g, &mut rng)?
        }
        None => core::sign_release_manifest(&bytes, &seed, &mut rng)?,
    };
    let out = out.unwrap_or_else(|| default_proof_path(manifest));
    fs::write(&out, &proof).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    if let Some(chain_dir) = log_chain.as_deref() {
        let text = std::str::from_utf8(&bytes).map_err(|_| "release manifest is not UTF-8")?;
        let parsed = core::release_manifest_from_json(text)?;
        let (entry, entry_hash, entry_path, _) = append_log_entry(
            chain_dir,
            core::RELEASE_LOG_EVENT_RELEASE,
            &bytes,
            &parsed.released_at_utc,
            &seed,
        )?;
        println!("  log:       seq {} / {} ({})", entry.seq, entry_hash, entry_path.display());
    }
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
    chain: bool,
    grant: Option<PathBuf>,
    op_pubkey: Option<PathBuf>,
    revocations: Vec<PathBuf>,
    require_log_entry: bool,
    log_chain: Option<PathBuf>,
    log_pubkey: Vec<PathBuf>,
) -> Result<(), String> {
    let bytes = fs::read(manifest).map_err(|e| format!("cannot read manifest: {e}"))?;
    let proof_path = proof.unwrap_or_else(|| default_proof_path(manifest));
    let proof_text = fs::read_to_string(&proof_path)
        .map_err(|e| format!("cannot read proof {}: {e}", proof_path.display()))?;
    let bundle_text = fs::read_to_string(pubkey)
        .map_err(|e| format!("cannot read pubkey bundle: {e}"))?;
    let pks = core::parse_pubkey_bundle(&bundle_text)?;
    let (verdict, expected_log_signer) = if chain {
        let grant_path = grant.as_ref().ok_or("--chain requires --grant")?;
        let op_pubkey_path = op_pubkey.as_ref().ok_or("--chain requires --op-pubkey")?;
        let grant_bytes = fs::read(&grant_path).map_err(|e| format!("cannot read grant: {e}"))?;
        let grant_proof_path = default_proof_path(&grant_path);
        let grant_proof = fs::read_to_string(&grant_proof_path)
            .map_err(|e| format!("cannot read grant proof {}: {e}", grant_proof_path.display()))?;
        let op_text = fs::read_to_string(&op_pubkey_path)
            .map_err(|e| format!("cannot read operational pubkey bundle: {e}"))?;
        let op_pks = core::parse_pubkey_bundle(&op_text)?;
        let mut revs = Vec::new();
        for r in &revocations {
            let rb = fs::read(r).map_err(|e| format!("cannot read revocation {}: {e}", r.display()))?;
            let rp = default_proof_path(r);
            let rt = fs::read_to_string(&rp)
                .map_err(|e| format!("cannot read revocation proof {}: {e}", rp.display()))?;
            revs.push((rb, rt));
        }
        let rev_refs: Vec<(&[u8], &str)> = revs.iter().map(|(b, t)| (b.as_slice(), t.as_str())).collect();
        let cv = core::verify_release_chain(
            &bytes, &proof_text, &op_pks, &grant_bytes, &grant_proof, &pks, &rev_refs,
        )?;
        println!("  chain:     grant {} (expires {})", cv.grant_id, cv.grant_expires_at_utc);
        println!("  op_fp:     {}", cv.operational_key_fingerprint);
        let op_fp = cv.operational_key_fingerprint.clone();
        (cv.release, op_fp)
    } else {
        let direct = core::verify_release_manifest(&bytes, &proof_text, &pks)?;
        let root_fp = direct.root_key_fingerprint.clone();
        (direct, root_fp)
    };
    let mut log_line = None;
    if require_log_entry {
        let chain_dir = log_chain.unwrap_or_else(|| PathBuf::from("release-chain"));
        let stored = read_log_chain(&chain_dir)?;
        let refs: Vec<(&[u8], &str)> = stored
            .iter()
            .map(|(entry_bytes, entry_proof)| (entry_bytes.as_slice(), entry_proof.as_str()))
            .collect();
        let mut keyring = vec![pks.clone()];
        if let Some(op_path) = op_pubkey.as_ref() {
            keyring.push(load_pubkey_bundle(op_path)?);
        }
        for path in &log_pubkey {
            keyring.push(load_pubkey_bundle(path)?);
        }
        let log_verdict = core::verify_release_log_chain(&refs, &keyring)?;
        let event_hash = core::blake3_hex(&bytes);
        let matches: Vec<&core::ReleaseLogEntry> = log_verdict
            .log_entries
            .iter()
            .filter(|entry| entry.event_type == core::RELEASE_LOG_EVENT_RELEASE && entry.event_hash == event_hash)
            .collect();
        if matches.is_empty() {
            return Err("release manifest hash is not present in the attestation chain".into());
        }
        let expected_signer = expected_log_signer.as_str();
        let Some(entry) = matches
            .iter()
            .copied()
            .find(|entry| entry.signer_fingerprint == expected_signer)
        else {
            return Err("attestation chain contains the release hash, but not signed by the verified release key".into());
        };
        log_line = Some(format!("  log:       release entry seq {} (chain head {})", entry.seq, log_verdict.head_seq));
    }

    let mut files_line = None;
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
        files_line = Some(format!("  local files: all {} artifacts match the signed manifest", parsed.artifacts.len()));
    }

    println!("OK");
    println!("  legs:      {}", verdict.legs.join(" + "));
    println!("  project:   {} {} ({})", verdict.project, verdict.version, verdict.tag);
    println!("  released:  {}", verdict.released_at_utc);
    println!("  root_fp:   {}", verdict.root_key_fingerprint);
    println!("  artifacts: {}", verdict.artifacts);
    if let Some(line) = log_line {
        println!("{line}");
    }
    if let Some(line) = files_line {
        println!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    fn unique_temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "origin-notary-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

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

    #[test]
    fn chain_numeric_entry_files_orders_and_rejects_noncanonical_names() {
        let dir = unique_temp_dir("chain-scan");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("000002.json"), b"{}").unwrap();
        fs::write(dir.join("000000.json"), b"{}").unwrap();
        fs::write(dir.join("notes.json"), b"ignored").unwrap();
        let files = chain_numeric_entry_files(&dir).unwrap();
        let keys: Vec<u64> = files.keys().copied().collect();
        assert_eq!(keys, vec![0, 2]);

        fs::write(dir.join("1.json"), b"{}").unwrap();
        let err = chain_numeric_entry_files(&dir).unwrap_err();
        assert!(err.contains("zero-padded"), "{err}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn event_time_claim_comes_from_canonical_event_documents() {
        let manifest = core::build_release_manifest(
            "origin-test",
            "1.0.0",
            "v1.0.0",
            "2026-12-04T12:00:00Z",
            &"a".repeat(64),
            vec![core::ReleaseArtifact {
                name: "artifact.bin".into(),
                size: 1,
                sha3: [0x11u8; 32],
                blake3: [0x22u8; 32],
            }],
        )
        .unwrap();
        let json = core::release_manifest_to_json(&manifest).unwrap();
        assert_eq!(
            event_time_claim_for(core::RELEASE_LOG_EVENT_RELEASE, json.as_bytes()),
            Some("2026-12-04T12:00:00Z".to_string())
        );
        assert!(validate_log_event_document(core::RELEASE_LOG_EVENT_RELEASE, json.as_bytes()).is_ok());
        assert!(validate_log_event_document(core::RELEASE_LOG_EVENT_GRANT, json.as_bytes()).is_err());
        assert!(validate_log_event_document("future-lane-event", b"opaque future bytes").is_ok());
        assert!(validate_log_event_document("future-lane-event", &[0xff, 0x00, 0xfe]).is_ok());
    }
}
