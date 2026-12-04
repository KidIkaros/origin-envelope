// SPDX-License-Identifier: Apache-2.0

//! Command implementations for the unified `origin` CLI.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use origin_crypto_sdk::blob::detect_blob_version;
use origin_crypto_sdk::entropy::{self, structural};
use origin_envelope::{
    inspect, open, seal, sign_detached_archival, sign_detached_archival_hedged,
    verify_detached_with_archival, EnvelopeKind, SealOptions, TrustPolicy as EnvelopePolicy,
};
use origin_identity::{RecoveryShard, SubkeyDomain, UnlockedIdentity, VaultBundle};
use origin_identity_fs::default_home_dir;
use origin_guard::hygiene;
use origin_inspector::{CryptoInspector, ReportFormat, Severity};
use origin_notary_core as notary_core;
use origin_policy::{
    TrustPolicy as PolicyEngine, VerificationClaim, SUITE_KEM_X25519_SNTRUP761,
    SUITE_KEM_X25519_SNTRUP761_HQC128,
};
use rand::SeedableRng;
use zeroize::{Zeroize, Zeroizing};

use crate::bundle::{
    archival_signer, derive_notary_identity, home_bundle_path, home_pubkey_path, parse_kdf_tier,
    persist_home_vault, read_psk_file, resolve_passphrase, select_recipient_secret,
    unlock_home_identity, write_file_atomic, zero_lattice_archival_signer, CliError,
    PublicIdentityBundle,
};

const MAX_STDIO_INPUT_BYTES: usize = 128 * 1024 * 1024;

// ── 1. init ──────────────────────────────────────────────────────────────

pub fn cmd_init(
    tier_str: &str,
    decoy: bool,
    force: bool,
    passphrase_file: Option<&Path>,
    decoy_passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let tier = parse_kdf_tier(tier_str)?;
    let home = default_home_dir()?;
    let orgb = home.join("identity.orgb");
    let oidb = home_bundle_path()?;
    if !force && (orgb.exists() || oidb.exists()) {
        return Err(CliError::err(format!(
            "identity vault already exists in {} (pass --force to replace)",
            home.display()
        )));
    }

    let primary_pw = resolve_passphrase(passphrase_file, "New vault passphrase: ")?;
    if primary_pw.len() < 8 {
        return Err(CliError::err("passphrase must be at least 8 characters"));
    }
    if passphrase_file.is_none()
        && std::env::var(crate::bundle::PASSPHRASE_ENV)
            .unwrap_or_default()
            .is_empty()
    {
        let confirm =
            Zeroizing::new(rpassword::prompt_password("Confirm vault passphrase: ").map_err(
                |e| CliError::err(format!("passphrase prompt failed: {e}")),
            )?);
        if *primary_pw != *confirm {
            return Err(CliError::err("passphrases do not match"));
        }
    }

    let primary = generate_gated_identity()?;

    let decoy_pair: Option<(UnlockedIdentity, Zeroizing<String>)> = if decoy {
        let dp = resolve_decoy_passphrase(decoy_passphrase_file)?;
        if *dp == *primary_pw {
            return Err(CliError::err(
                "decoy passphrase must differ from primary passphrase",
            ));
        }
        if dp.len() < 8 {
            return Err(CliError::err(
                "decoy passphrase must be at least 8 characters",
            ));
        }
        Some((generate_gated_identity()?, dp))
    } else {
        None
    };

    let vault_path = match &decoy_pair {
        Some((d_id, d_pw)) => {
            persist_home_vault(&primary, primary_pw.as_bytes(), Some((d_id, d_pw.as_bytes())), tier)?
        }
        None => persist_home_vault(&primary, primary_pw.as_bytes(), None, tier)?,
    };

    let pub_bundle = PublicIdentityBundle::from_identity(&primary)?;
    println!("initialized Origin identity in {}", home.display());
    println!("  vault:       {} (0600, {:?} tier)", vault_path.display(), tier);
    if decoy {
        println!("  p2 decoy:    enabled (indistinguishable dual-vault)");
    }
    println!("  public file: {}", home_pubkey_path()?.display());
    println!("  fingerprint: {}", pub_bundle.fingerprint_hex);
    println!("  kem (0x0004): kid {}", pub_bundle.kem_0004_key_id_hex);
    println!("  signatures:  Ed25519 + Falcon-1024 + SLH-DSA-128f/128s");
    let legacy = crate::pass_cmd::detect_legacy_home_entries(&home);
    if !legacy.is_empty() {
        println!(
            "  [NOTE] preserved {} legacy item(s) untouched ({}); run `origin doctor` to review permissions",
            legacy.len(),
            legacy.join(", ")
        );
    }
    Ok(())
}

fn resolve_decoy_passphrase(file: Option<&Path>) -> Result<Zeroizing<String>, CliError> {
    if let Some(p) = file {
        return resolve_passphrase(Some(p), "Decoy passphrase: ");
    }
    if let Ok(env_val) = std::env::var("ORIGIN_DECOY_PASSPHRASE") {
        if !env_val.is_empty() {
            return Ok(Zeroizing::new(env_val));
        }
    }
    let pw = rpassword::prompt_password("Decoy passphrase (P2 plausible deniability): ")
        .map_err(|e| CliError::err(format!("passphrase prompt failed: {e}")))?;
    Ok(Zeroizing::new(pw))
}

fn generate_gated_identity() -> Result<UnlockedIdentity, CliError> {
    for _ in 0..8 {
        let mut entropy = [0u8; 32];
        origin_crypto_sdk::fill_random(&mut entropy)
            .map_err(|e| CliError::err(format!("OS CSPRNG failed: {e}")))?;
        match UnlockedIdentity::from_entropy(entropy) {
            Ok(id) => {
                entropy.zeroize();
                return Ok(id);
            }
            Err(_) => entropy.zeroize(),
        }
    }
    Err(CliError::err(
        "entropy quality gate rejected 8 consecutive CSPRNG draws; aborting",
    ))
}

// ── 2. pubkey ────────────────────────────────────────────────────────────

pub fn cmd_pubkey(
    out: Option<&Path>,
    from_vault: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let json = if from_vault || !home_pubkey_path()?.exists() {
        let id = unlock_home_identity(passphrase_file)?;
        let bundle = PublicIdentityBundle::from_identity(&id)?;
        serde_json::to_string_pretty(&bundle).map_err(|e| CliError::err(e.to_string()))?
    } else {
        fs::read_to_string(home_pubkey_path()?)
            .map_err(|e| CliError::err(format!("cannot read public.json: {e}")))?
    };

    if let Some(path) = out {
        write_file_atomic(path, json.as_bytes(), false)?;
        eprintln!("wrote public identity bundle -> {}", path.display());
    } else {
        println!("{json}");
    }
    Ok(())
}

// ── 3. seal / 4. open ────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
pub fn cmd_seal(
    input: &Path,
    to: &[PathBuf],
    suite_str: &str,
    psk_file: Option<&Path>,
    sign: bool,
    compact_slh: bool,
    zero_lattice: bool,
    no_slh: bool,
    context: &str,
    armor: bool,
    out: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    if to.is_empty() {
        return Err(CliError::err(
            "at least one --to <PUBKEY_JSON> recipient bundle is required",
        ));
    }
    let suite = parse_kem_suite(suite_str)?;
    let mut recipients = Vec::with_capacity(to.len());
    for path in to {
        let bundle = crate::pass_cmd::resolve_bundle_path_or_contact(path, passphrase_file)?;
        recipients.push(bundle.recipient_key(suite)?);
    }

    let psk = match psk_file {
        Some(p) => Some(read_psk_file(p)?),
        None => None,
    };

    let signer_state = if sign {
        let id = unlock_home_identity(passphrase_file)?;
        Some(derive_notary_identity(&id)?)
    } else {
        None
    };
    let sender_ref = signer_state.as_ref().map(|(sid, keys)| {
        let archival = if zero_lattice {
            zero_lattice_archival_signer(keys, no_slh)
        } else {
            archival_signer(keys, compact_slh, no_slh)
        };
        (sid, archival)
    });

    let pt = Zeroizing::new(read_input_bytes(input)?);
    let mut rng_seed = [0u8; 32];
    origin_crypto_sdk::fill_random(&mut rng_seed)
        .map_err(|e| CliError::err(format!("OS CSPRNG failed: {e}")))?;
    let mut rng = rand::rngs::StdRng::from_seed(rng_seed);
    rng_seed.zeroize();

    let opts = SealOptions {
        context: context.as_bytes(),
        psk: psk.as_ref().map(|v| v.as_slice()),
        chunk_size: origin_envelope::DEFAULT_CHUNK_SIZE,
        armor,
    };

    let mut sealed = Vec::new();
    let receipt = seal(
        &mut io::Cursor::new(pt.as_slice()),
        &mut sealed,
        &recipients,
        sender_ref,
        &mut rng,
        &opts,
    )?;

    let write_stdout = out.is_some_and(|p| p == Path::new("-"))
        || (out.is_none() && input == Path::new("-"));
    if write_stdout {
        io::stdout()
            .write_all(&sealed)
            .map_err(|e| CliError::err(format!("writing stdout: {e}")))?;
    } else {
        let dest = match out {
            Some(p) => p.to_path_buf(),
            None => default_extension_path(input, "oenv"),
        };
        write_file_atomic(&dest, &sealed, false)?;
        eprintln!("sealed -> {}", dest.display());
    }

    eprintln!(
        "  suite:      0x{:04x} · recipients: {} · chunks: {} · signed: {} · psk: {}",
        receipt.kem_suite_id,
        receipt.recipient_count,
        receipt.chunk_count,
        receipt.signed,
        psk.is_some()
    );
    Ok(())
}

pub fn cmd_open(
    input: &Path,
    psk_file: Option<&Path>,
    from: Option<&Path>,
    policy_str: &str,
    out: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let raw_in = read_input_bytes(input)?;
    let info = inspect(&raw_in)?;
    if info.kind != EnvelopeKind::SealedPayload {
        return Err(CliError::err(
            "input is a detached proof (use `origin verify`), not a sealed payload",
        ));
    }
    let kem_suite = info
        .kem_suite_id
        .ok_or_else(|| CliError::err("sealed envelope missing KEM suite id"))?;

    let policy = parse_seal_policy(policy_str)?;
    let pre_claim = VerificationClaim {
        kem_suite: Some(kem_suite),
        signature_suites: info.signature_suites.clone(),
        has_psk: psk_file.is_some(),
        ..Default::default()
    };
    if let Err(v) = policy.evaluate(&pre_claim, 0) {
        return Err(CliError::policy(format!("policy refused envelope: {v}")));
    }

    let psk = match psk_file {
        Some(p) => Some(read_psk_file(p)?),
        None => None,
    };

    let expected_sender = match from {
        Some(p) => {
            let bundle = crate::pass_cmd::resolve_bundle_path_or_contact(p, passphrase_file)?;
            Some(bundle.sealed_sender_keys_for_suites(&info.signature_suites)?)
        }
        None => None,
    };

    let id = unlock_home_identity(passphrase_file)?;
    let secret = select_recipient_secret(&id, kem_suite)?;

    // Decrypt completely in zeroizing memory before touching `out` on disk.
    let mut pt = Zeroizing::new(Vec::new());
    let md = open(
        &mut io::Cursor::new(&raw_in),
        &mut *pt,
        &secret,
        psk.as_ref().map(|v| v.as_slice()),
        expected_sender.as_ref(),
        &policy,
        0,
    )?;

    let write_stdout = out.is_some_and(|p| p == Path::new("-"))
        || (out.is_none() && input == Path::new("-"));
    if write_stdout {
        io::stdout()
            .write_all(&pt)
            .map_err(|e| CliError::err(format!("writing stdout: {e}")))?;
    } else {
        let dest = match out {
            Some(p) => p.to_path_buf(),
            None => strip_suffix_or_default(input, ".oenv", ".opened"),
        };
        write_file_atomic(&dest, &pt, false)?;
        eprintln!("opened -> {} ({} bytes)", dest.display(), pt.len());
    }

    eprintln!("  verdict:    {}", md.verdict.summary);
    eprintln!("  evidence:   {}", md.verdict.evidence_tier);
    if md.sender_verified {
        let legs: Vec<&'static str> = md.sender_legs.iter().map(|l| l.name()).collect();
        eprintln!("  sender:     verified ({})", legs.join(" + "));
    } else {
        eprintln!("  sender:     unsigned or unpinned");
    }
    Ok(())
}

// ── 5. sign / 6. verify ──────────────────────────────────────────────────

pub fn cmd_sign(
    input: &Path,
    hybrid_only: bool,
    compact: bool,
    zero_lattice: bool,
    context: &str,
    no_armor: bool,
    out: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let payload = read_input_bytes(input)?;
    let id = unlock_home_identity(passphrase_file)?;
    let (signing_id, keys) = derive_notary_identity(&id)?;
    let proof = if zero_lattice {
        let mut rng_seed = [0u8; 32];
        origin_crypto_sdk::fill_random(&mut rng_seed)
            .map_err(|e| CliError::err(format!("OS CSPRNG failed: {e}")))?;
        let mut rng = rand::rngs::StdRng::from_seed(rng_seed);
        rng_seed.zeroize();
        sign_detached_archival_hedged(
            &mut io::Cursor::new(&payload),
            &signing_id,
            zero_lattice_archival_signer(&keys, false),
            context.as_bytes(),
            !no_armor,
            &mut rng,
        )?
    } else {
        sign_detached_archival(
            &mut io::Cursor::new(&payload),
            &signing_id,
            archival_signer(&keys, compact, hybrid_only),
            context.as_bytes(),
            !no_armor,
        )?
    };

    let write_stdout = out.is_some_and(|p| p == Path::new("-"))
        || (out.is_none() && input == Path::new("-"));
    if write_stdout {
        io::stdout()
            .write_all(&proof)
            .map_err(|e| CliError::err(format!("writing stdout: {e}")))?;
    } else {
        let dest = match out {
            Some(p) => p.to_path_buf(),
            None => default_extension_path(input, "osig"),
        };
        write_file_atomic(&dest, &proof, false)?;
        eprintln!("signed -> {}", dest.display());
    }
    Ok(())
}

pub fn cmd_verify(
    input: &Path,
    sig_path: &Path,
    from: &Path,
    context: &str,
    policy_str: &str,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let payload = read_input_bytes(input)?;
    let proof = fs::read(sig_path)
        .map_err(|e| CliError::err(format!("cannot read proof {}: {e}", sig_path.display())))?;
    let info = inspect(&proof)?;
    if info.kind != EnvelopeKind::DetachedProof {
        return Err(CliError::err("signature file is not an OENV detached proof"));
    }

    let policy_engine = parse_sig_policy(policy_str)?;
    if let Err(v) = policy_engine.evaluate_signature_suites(&info.signature_suites) {
        return Err(CliError::policy(format!("policy refused proof: {v}")));
    }

    let env_policy = match policy_str {
        "archival" => EnvelopePolicy::ArchivalRoot,
        "hybrid" => EnvelopePolicy::TierAHybrid,
        _ => unreachable!(),
    };

    let bundle = crate::pass_cmd::resolve_bundle_path_or_contact(from, passphrase_file)?;
    let pks = bundle.sealed_sender_keys_for_suites(&info.signature_suites)?;

    let md = verify_detached_with_archival(
        &mut io::Cursor::new(&payload),
        &proof,
        context.as_bytes(),
        env_policy,
        &pks,
    )?;

    let suites: Vec<u16> = md.legs.iter().map(|l| l.suite_id()).collect();
    let verdict = policy_engine
        .evaluate_signature_suites(&suites)
        .map_err(|v| CliError::policy(v.to_string()))?;
    let leg_names: Vec<&'static str> = md.legs.iter().map(|l| l.name()).collect();

    println!("OK");
    println!("  verdict:    {}", verdict.summary);
    println!("  evidence:   {}", verdict.evidence_tier);
    println!("  legs:       {}", leg_names.join(" + "));
    println!("  sha3_256:   {}", md.sha3_256_hex);
    println!("  blake3:     {}", md.blake3_hex);
    println!("  context:    {}", String::from_utf8_lossy(&md.context));
    Ok(())
}

// ── 7. inspect ───────────────────────────────────────────────────────────

pub fn cmd_inspect(file: &Path, policy_str: Option<&str>) -> Result<(), CliError> {
    let raw = fs::read(file)
        .map_err(|e| CliError::err(format!("cannot read {}: {e}", file.display())))?;

    if raw.len() >= 4 && &raw[..4] == b"ORGB" {
        let ver = detect_blob_version(&raw).unwrap_or(0);
        println!("artifact: ORGB encrypted identity vault (format v{ver}, {} bytes)", raw.len());
        return Ok(());
    }
    if raw.len() >= 4 && &raw[..4] == b"OIDB" {
        let bundle = VaultBundle::from_bytes(&raw)?;
        println!(
            "artifact: OIDB vault bundle (decoy: {}, {} bytes)",
            if bundle.decoy.is_some() { "present" } else { "none" },
            raw.len()
        );
        return Ok(());
    }
    if raw.len() >= 4 && &raw[..4] == b"OSHD" {
        let shard = RecoveryShard::from_bytes(&raw)?;
        println!(
            "artifact: OSHD recovery shard (version {}, index {}/{}, threshold {}, commitment {})",
            shard.version,
            shard.index + 1,
            shard.total,
            shard.threshold,
            hex::encode(shard.commitment)
        );
        return Ok(());
    }
    if raw.len() >= 4 && &raw[..4] == b"OGVS" {
        let (ver, slots) = origin_guard::vault::inspect_store_header(&raw)?;
        println!("artifact:   OGVS Encrypted Secret Store (v{ver})");
        println!("  slots:    {slots} (ChaCha20-BLAKE3, SubkeyDomain::Arca)");
        println!("  size:     {} bytes", raw.len());
        return Ok(());
    }
    if raw.len() >= 4 && &raw[..4] == b"OGMV" {
        let (ver, slots) = origin_memory::inspect_memory_header(&raw)?;
        println!("artifact:   OGMV Encrypted Memory Vault (v{ver})");
        println!("  slots:    {slots} (ChaCha20-BLAKE3, SubkeyDomain::Memory)");
        println!("  size:     {} bytes", raw.len());
        return Ok(());
    }
    if raw.len() >= 4 && &raw[..4] == b"OGPV" {
        let (ver, slots) = origin_pass::inspect_pass_header(&raw)?;
        println!("artifact:   OGPV Encrypted Password & TOTP Vault (v{ver})");
        println!("  slots:    {slots} (ChaCha20-BLAKE3, SubkeyDomain::Pass)");
        println!("  size:     {} bytes", raw.len());
        return Ok(());
    }
    if raw.len() >= 4 && &raw[..4] == b"OGCV" {
        let (ver, slots) = origin_pass::inspect_contacts_header(&raw)?;
        println!("artifact:   OGCV Encrypted Contacts Book (v{ver})");
        println!("  slots:    {slots} (ChaCha20-BLAKE3, SubkeyDomain::Contacts)");
        println!("  size:     {} bytes", raw.len());
        return Ok(());
    }

    let info = inspect(&raw)?;
    let kind_label = match info.kind {
        EnvelopeKind::DetachedProof => "OENV DetachedProof (v1)",
        EnvelopeKind::SealedPayload => "OENV SealedPayload (v1)",
    };
    println!("artifact:   {kind_label}");
    println!("  armored:    {}", if info.armored { "yes" } else { "no" });
    if let Some(kem) = info.kem_suite_id {
        println!("  kem_suite:  0x{kem:04x}");
    }
    if let Some(aead) = info.aead_id {
        println!("  aead:       0x{aead:04x} (ChaCha20-BLAKE3)");
    }
    if let Some(cs) = info.chunk_size {
        println!("  chunk_size: {cs} bytes");
    }
    if !info.recipient_key_ids.is_empty() {
        let kids: Vec<String> = info.recipient_key_ids.iter().map(hex::encode).collect();
        println!("  recipients: {} ({})", kids.len(), kids.join(", "));
    }
    println!("  psk:        {}", if info.has_psk { "yes" } else { "no" });
    println!(
        "  sender_sig: {}",
        if info.has_sender_sig { "yes" } else { "no" }
    );
    if !info.signature_suites.is_empty() {
        let s: Vec<String> = info
            .signature_suites
            .iter()
            .map(|id| format!("0x{id:04x}"))
            .collect();
        println!("  sig_suites: {}", s.join(", "));
    }
    println!("  context:    \"{}\"", String::from_utf8_lossy(&info.context));

    if let Some(p_str) = policy_str {
        let policy = match p_str {
            "post-lattice" => PolicyEngine::post_lattice_confidentiality(),
            "archival" => PolicyEngine::archival_three_family(),
            "hybrid" => PolicyEngine::tier_a_hybrid(),
            other => {
                return Err(CliError::err(format!(
                    "unknown policy '{other}' (post-lattice | archival | hybrid)"
                )))
            }
        };
        let claim = VerificationClaim {
            kem_suite: info.kem_suite_id,
            signature_suites: info.signature_suites,
            has_psk: info.has_psk,
            ..Default::default()
        };
        match policy.evaluate(&claim, 0) {
            Ok(verdict) => {
                println!("  policy:     PASS ({p_str}) — {}", verdict.summary);
            }
            Err(v) => {
                return Err(CliError::policy(format!("policy REFUSED ({p_str}): {v}")));
            }
        }
    }
    Ok(())
}

// ── 8. shard export / recover ────────────────────────────────────────────

pub fn cmd_shard_export(
    threshold: u8,
    total: u8,
    out_dir: &Path,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let id = unlock_home_identity(passphrase_file)?;
    let shards = id.export_shards(threshold, total)?;
    fs::create_dir_all(out_dir)
        .map_err(|e| CliError::err(format!("cannot create {}: {e}", out_dir.display())))?;
    for s in &shards {
        let dest = out_dir.join(format!("shard-{}.oshd", s.index));
        write_file_atomic(&dest, &s.to_bytes(), true)?;
    }
    println!(
        "exported {total} authenticated OSHD shards (threshold {threshold}) -> {}",
        out_dir.display()
    );
    println!("  fingerprint: {}", hex::encode(id.fingerprint()));
    println!("  commitment:  {}", hex::encode(shards[0].commitment));
    Ok(())
}

pub fn cmd_shard_recover(
    shard_paths: &[PathBuf],
    tier_str: &str,
    force: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let tier = parse_kdf_tier(tier_str)?;
    let mut shards = Vec::with_capacity(shard_paths.len());
    for p in shard_paths {
        let raw = fs::read(p)
            .map_err(|e| CliError::err(format!("cannot read shard {}: {e}", p.display())))?;
        shards.push(RecoveryShard::from_bytes(&raw)?);
    }

    let recovered = UnlockedIdentity::recover_from_shards(&shards)?;
    let home = default_home_dir()?;
    let orgb = home.join("identity.orgb");
    let oidb = home_bundle_path()?;
    if !force && (orgb.exists() || oidb.exists()) {
        return Err(CliError::err(format!(
            "identity vault already exists in {} (pass --force to overwrite with recovered identity)",
            home.display()
        )));
    }

    let pw = resolve_passphrase(passphrase_file, "New passphrase for recovered vault: ")?;
    if pw.len() < 8 {
        return Err(CliError::err("passphrase must be at least 8 characters"));
    }
    let vault_path = persist_home_vault(&recovered, pw.as_bytes(), None, tier)?;
    println!("recovered identity from {} shards -> {}", shards.len(), vault_path.display());
    println!("  fingerprint: {}", hex::encode(recovered.fingerprint()));
    Ok(())
}

// ── 9. notary ────────────────────────────────────────────────────────────

pub fn cmd_notary_notarize(
    paths: &[PathBuf],
    key: Option<&Path>,
    passphrase_file: Option<&Path>,
    context: Option<&str>,
    archival: &str,
    out_stem: &Path,
    receipts: &[String],
) -> Result<(), CliError> {
    let files = notary_core::collect_files(paths).map_err(CliError::err)?;
    if files.is_empty() {
        return Err(CliError::err("no files found to notarize"));
    }
    let seed = Zeroizing::new(load_notary_seed(key, passphrase_file)?);
    let ctx = context
        .map(str::to_string)
        .unwrap_or_else(|| format!("notarized {}", origin_date_utc()));
    let mode = notary_core::NotaryArchivalMode::parse(archival).map_err(CliError::err)?;
    let sealed = match mode {
        notary_core::NotaryArchivalMode::Slh128f => {
            notary_core::seal_checkpoint(&files, &seed, &ctx).map_err(CliError::err)?
        }
        notary_core::NotaryArchivalMode::Ed448Slh128s => {
            let mut rng = rand::thread_rng();
            notary_core::seal_checkpoint_zero_lattice_hedged(&files, &seed, &ctx, &mut rng)
                .map_err(CliError::err)?
        }
    };
    let manifest_json = notary_core::manifest_to_json(&files);
    let pubkey_json = notary_core::pubkey_bundle_json(&seed).map_err(CliError::err)?;

    let m_path = notary_stem(out_stem, "manifest.json");
    let c_path = notary_stem(out_stem, "checkpoint.json");
    let p_path = notary_stem(out_stem, "proof");
    let k_path = notary_stem(out_stem, "pubkey.json");

    write_file_atomic(&m_path, manifest_json.as_bytes(), false)?;
    write_file_atomic(&c_path, sealed.checkpoint_json.as_bytes(), false)?;
    write_file_atomic(&p_path, sealed.proof_armored.as_bytes(), false)?;
    write_file_atomic(&k_path, pubkey_json.as_bytes(), false)?;

    println!("notarized {} files -> {}", files.len(), out_stem.display());
    println!("  manifest:    {}", m_path.display());
    println!("  checkpoint:  {}", c_path.display());
    println!("  proof:       {}", p_path.display());
    println!("  pubkey:      {}", k_path.display());
    println!("  root_sha3:   {}", sealed.root_sha3_hex);
    println!("  root_blake3: {}", sealed.root_blake3_hex);

    for (i, target) in receipts.iter().enumerate() {
        let receipt = notary_core::build_receipt(
            &files,
            &sealed.checkpoint_json,
            &sealed.proof_armored,
            &seed,
            target,
        )
        .map_err(CliError::err)?;
        let r_path = notary_stem(out_stem, &format!("receipt.{i}.json"));
        write_file_atomic(&r_path, receipt.as_bytes(), false)?;
        println!("  receipt[{target}]: {}", r_path.display());
    }
    Ok(())
}

pub fn cmd_notary_verify(
    manifest: &Path,
    checkpoint: &Path,
    proof: &Path,
    pubkey: Option<&Path>,
    key: Option<&Path>,
    passphrase_file: Option<&Path>,
    files_root: Option<&Path>,
) -> Result<(), CliError> {
    let m_text = fs::read_to_string(manifest)
        .map_err(|e| CliError::err(format!("cannot read {}: {e}", manifest.display())))?;
    let m_map = notary_core::manifest_from_json(&m_text).map_err(CliError::err)?;
    let c_text = fs::read_to_string(checkpoint)
        .map_err(|e| CliError::err(format!("cannot read {}: {e}", checkpoint.display())))?;
    let p_text = fs::read_to_string(proof)
        .map_err(|e| CliError::err(format!("cannot read {}: {e}", proof.display())))?;

    let pks = match (pubkey, key) {
        (Some(p), None) => {
            notary_core::load_signer_pks(None, passphrase_file, Some(p)).map_err(CliError::err)?
        }
        (None, Some(k)) => {
            notary_core::load_signer_pks(Some(k), passphrase_file, None).map_err(CliError::err)?
        }
        (None, None) => {
            let seed = Zeroizing::new(load_notary_seed(None, passphrase_file)?);
            let json = notary_core::pubkey_bundle_json(&seed).map_err(CliError::err)?;
            notary_core::parse_pubkey_bundle(&json).map_err(CliError::err)?
        }
        (Some(_), Some(_)) => return Err(CliError::err("pass only one of --pubkey or --key")),
    };

    let verdict = notary_core::verify_checkpoint(&m_map, &c_text, &p_text, &pks).map_err(CliError::err)?;

    if let Some(root) = files_root {
        for (rel, expected) in &m_map {
            let actual_path = if root == Path::new("") {
                PathBuf::from(rel)
            } else {
                root.join(rel)
            };
            let (sz, s3, b3) = notary_core::dual_digest_file(&actual_path).map_err(CliError::err)?;
            if sz != expected.size || s3 != expected.sha3 || b3 != expected.blake3 {
                return Err(CliError::err(format!(
                    "local file {} differs from notarized manifest",
                    actual_path.display()
                )));
            }
        }
    }

    println!("OK");
    println!("  legs:        {}", verdict.legs.join(" + "));
    println!("  root_sha3:   {}", verdict.root_sha3_hex);
    println!("  root_blake3: {}", verdict.root_blake3_hex);
    println!("  context:     {}", verdict.context);
    println!("  files:       {}", verdict.files);
    Ok(())
}

pub fn cmd_notary_verify_proof(
    receipt: &Path,
    pubkey: Option<&Path>,
    file: Option<&Path>,
) -> Result<(), CliError> {
    let text = fs::read_to_string(receipt)
        .map_err(|e| CliError::err(format!("cannot read {}: {e}", receipt.display())))?;
    let pinned = match pubkey {
        Some(p) => Some(
            fs::read_to_string(p)
                .map_err(|e| CliError::err(format!("cannot read {}: {e}", p.display())))?,
        ),
        None => None,
    };
    let verdict = notary_core::verify_receipt(&text, pinned.as_deref()).map_err(CliError::err)?;
    if let Some(disk_file) = file {
        let (sz, s3, b3) = notary_core::dual_digest_file(disk_file).map_err(CliError::err)?;
        if sz != verdict.entry.size || s3 != verdict.entry.sha3 || b3 != verdict.entry.blake3 {
            return Err(CliError::err(format!(
                "file {} does not match receipt digests",
                disk_file.display()
            )));
        }
    }
    println!("OK");
    println!("  file:        {}", verdict.entry.path);
    println!("  merkle_hops: {}", verdict.merkle_steps);
    println!("  legs:        {}", verdict.legs.join(" + "));
    Ok(())
}

pub fn cmd_notary_anchor(checkpoint: &Path) -> Result<(), CliError> {
    let text = fs::read_to_string(checkpoint)
        .map_err(|e| CliError::err(format!("cannot read {}: {e}", checkpoint.display())))?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| CliError::err(format!("invalid JSON: {e}")))?;
    println!(
        "origin-notary:v1 sha3={} blake3={}",
        v["root_sha3_256"].as_str().unwrap_or("?"),
        v["root_blake3"].as_str().unwrap_or("?")
    );
    Ok(())
}

fn load_notary_seed(
    key: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<[u8; 32], CliError> {
    if let Some(k) = key {
        return notary_core::load_seed_from_file(k, passphrase_file).map_err(CliError::err);
    }
    let id = unlock_home_identity(passphrase_file)?;
    Ok(id.derive_domain_seed(SubkeyDomain::Notary)?)
}

// ── 10. scan ─────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
pub fn cmd_scan(
    target: Option<&Path>,
    endpoint: Option<&str>,
    binary: bool,
    crypto_only: bool,
    format_str: &str,
    out: Option<&Path>,
    sign_cbom: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let inspector = CryptoInspector::new();
    let result = if let Some(host) = endpoint {
        inspector
            .scan_endpoint(host)
            .map_err(|e| CliError::err(e.to_string()))?
    } else if let Some(path) = target {
        if binary {
            inspector
                .scan_binary_file(path)
                .map_err(|e| CliError::err(e.to_string()))?
        } else {
            inspector
                .scan_path(path)
                .map_err(|e| CliError::err(e.to_string()))?
        }
    } else {
        return Err(CliError::err("provide either <TARGET> path or --endpoint <HOST:PORT>"));
    };

    let hygiene_findings = if !crypto_only && endpoint.is_none() && !binary {
        if let Some(path) = target {
            hygiene::scan_workspace(path)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let format = match format_str {
        "terminal" => ReportFormat::Terminal,
        "cbom" => ReportFormat::Cbom,
        "sarif" => ReportFormat::Sarif,
        "html" => ReportFormat::Html,
        other => {
            return Err(CliError::err(format!(
                "unknown scan format '{other}' (terminal | cbom | sarif | html)"
            )))
        }
    };

    let rendered = CryptoInspector::render_report(std::slice::from_ref(&result), format);
    if let Some(out_path) = out {
        write_file_atomic(out_path, &rendered, false)?;
        eprintln!(
            "wrote {} scan report -> {} ({} crypto findings, {} agent hygiene findings)",
            format_str,
            out_path.display(),
            result.findings.len(),
            hygiene_findings.len()
        );
        if sign_cbom {
            let id = unlock_home_identity(passphrase_file)?;
            let (signing_id, keys) = derive_notary_identity(&id)?;
            let sig_path = default_extension_path(out_path, "osig");
            let proof = sign_detached_archival(
                &mut io::Cursor::new(&rendered),
                &signing_id,
                archival_signer(&keys, false, false),
                format!("origin-scan:{format_str}").as_bytes(),
                true,
            )?;
            write_file_atomic(&sig_path, &proof, false)?;
            eprintln!("signed CBOM report -> {}", sig_path.display());
        }
    } else {
        if sign_cbom {
            return Err(CliError::err("--sign-cbom requires --out <PATH>"));
        }
        io::stdout()
            .write_all(&rendered)
            .map_err(|e| CliError::err(format!("writing report: {e}")))?;
        if format == ReportFormat::Terminal {
            print_hygiene_findings(&hygiene_findings);
            print_replacement_map(&result);
        }
    }
    Ok(())
}

fn print_hygiene_findings(findings: &[hygiene::HygieneFinding]) {
    if findings.is_empty() {
        return;
    }
    println!("\nAI Agent Credential Hygiene ({} findings):", findings.len());
    for f in findings {
        let loc = match f.line {
            Some(line) => format!("{}:{}", f.file.display(), line),
            None => f.file.display().to_string(),
        };
        println!("  [{}] {} ({}) — {}", f.severity, f.rule_id, loc, f.summary);
        println!("      remediation: {}", f.remediation);
    }
}

fn print_replacement_map(result: &origin_inspector::ScanResult) {
    let crit_or_high = result
        .findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Critical | Severity::High | Severity::Medium))
        .count();
    if crit_or_high == 0 {
        return;
    }
    println!("\nOrigin Post-RSA Replacement Map:");
    println!("  • RSA / PGP / GPG file & release signatures -> `origin sign` / `origin notary notarize` (Ed25519 + Falcon-1024 + SLH-DSA)");
    println!("  • RSA / ECDH / lattice-only encrypted files -> `origin seal --suite 0x0004` (X25519 + sntrup761 + HQC-128 + ChaCha20-BLAKE3)");
    println!("  • Legacy RS256 / static API credentials      -> `origin guard` (scoped PQ grants + proxy injection)");
    println!("  • Legacy TLS / VPN key exchange             -> `vallum` Suite 0x0004 tunnel");
}

// ── 11. entropy ──────────────────────────────────────────────────────────

pub fn cmd_entropy(file: Option<&Path>, text: Option<&str>) -> Result<(), CliError> {
    let data = if let Some(p) = file {
        fs::read(p).map_err(|e| CliError::err(format!("cannot read {}: {e}", p.display())))?
    } else if let Some(s) = text {
        s.as_bytes().to_vec()
    } else {
        let mut buf = Vec::new();
        io::stdin()
            .take((MAX_STDIO_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| CliError::err(format!("reading stdin: {e}")))?;
        buf
    };
    if data.is_empty() {
        return Err(CliError::err("cannot analyze empty input"));
    }

    let stats = entropy::analyze(&data);
    let sm = structural::analyze(&data);
    let bits = (data.len().min(u32::MAX as usize / 8) as u32) * 8;
    let (_, stat_warn) = entropy::check_quality(&stats, bits);
    let (struct_ok, struct_warn) = structural::check_quality(&sm, bits);

    println!("entropy analysis ({} bytes / {} bits):", data.len(), bits);
    println!("  shannon:            {:.4} bits/byte", stats.shannon_entropy);
    println!("  min_entropy:        {:.4} bits/byte", stats.min_entropy);
    println!("  chi_squared_p:      {:.4}", stats.chi_squared_p);
    println!("  bit_balance:        {:.4}", sm.bit.bit_balance);
    println!("  longest_run:        {}", sm.bit.max_run_length);
    println!("  byte_uniqueness:    {:.4}", sm.byte.byte_uniqueness);
    println!("  avg_avalanche:      {:.4}", sm.block.avg_avalanche);

    let all_constant = data.iter().all(|&b| b == data[0]);
    if all_constant || !struct_ok {
        eprintln!("FAIL — structural randomness check refused input:");
        if all_constant {
            eprintln!("  • input is constant / all identical bytes");
        }
        for w in struct_warn.iter().chain(stat_warn.iter()) {
            eprintln!("  • {w}");
        }
        return Err(CliError::err("entropy check failed"));
    }
    println!("  verdict:            PASS (structural checks clean)");
    Ok(())
}

// ── Shared Parsing & I/O Helpers ─────────────────────────────────────────

fn read_input_bytes(input: &Path) -> Result<Vec<u8>, CliError> {
    if input == Path::new("-") {
        let mut buf = Vec::new();
        io::stdin()
            .take((MAX_STDIO_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| CliError::err(format!("reading stdin: {e}")))?;
        if buf.len() > MAX_STDIO_INPUT_BYTES {
            return Err(CliError::err("stdin exceeds 128 MiB limit"));
        }
        Ok(buf)
    } else {
        fs::read(input)
            .map_err(|e| CliError::err(format!("cannot read {}: {e}", input.display())))
    }
}

fn parse_kem_suite(s: &str) -> Result<u16, CliError> {
    match s {
        "0x0004" | "hqc" | "post-lattice" => Ok(SUITE_KEM_X25519_SNTRUP761_HQC128),
        "0x0001" | "ntru" | "hybrid" => Ok(SUITE_KEM_X25519_SNTRUP761),
        other => Err(CliError::err(format!(
            "unknown KEM suite '{other}' (expected 0x0004 or 0x0001)"
        ))),
    }
}

fn parse_seal_policy(s: &str) -> Result<PolicyEngine, CliError> {
    match s {
        "post-lattice" => Ok(PolicyEngine::post_lattice_confidentiality()),
        "hybrid" => Ok(PolicyEngine::tier_a_hybrid()),
        other => Err(CliError::err(format!(
            "unknown open policy '{other}' (expected post-lattice | hybrid)"
        ))),
    }
}

fn parse_sig_policy(s: &str) -> Result<PolicyEngine, CliError> {
    match s {
        "archival" => Ok(PolicyEngine::archival_three_family()),
        "hybrid" => Ok(PolicyEngine::tier_a_hybrid()),
        other => Err(CliError::err(format!(
            "unknown verify policy '{other}' (expected archival | hybrid)"
        ))),
    }
}

fn default_extension_path(input: &Path, ext: &str) -> PathBuf {
    let mut os = input.as_os_str().to_os_string();
    os.push(format!(".{ext}"));
    PathBuf::from(os)
}

fn strip_suffix_or_default(input: &Path, suffix: &str, fallback_ext: &str) -> PathBuf {
    let s = input.to_string_lossy();
    if let Some(stripped) = s.strip_suffix(suffix) {
        if !stripped.is_empty() {
            return PathBuf::from(stripped);
        }
    }
    default_extension_path(input, fallback_ext.trim_start_matches('.'))
}

fn notary_stem(stem: &Path, suffix: &str) -> PathBuf {
    let mut os = stem.as_os_str().to_os_string();
    os.push(format!(".{suffix}"));
    PathBuf::from(os)
}

fn origin_date_utc() -> String {
    // Simple zero-extra-dep UTC date string not needed here since notary checkpoints record timestamp.
    "origin-cli".to_string()
}
