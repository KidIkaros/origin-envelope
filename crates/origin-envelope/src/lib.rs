//! # origin-envelope — DetachedProof v1
//!
//! Versioned, downgrade-resistant detached proofs over arbitrary byte
//! streams. v1 slice of the full OriginEnvelope design (Obsidian Note 09);
//! `seal`/`open` multi-recipient encryption is deliberately deferred.
//!
//! ## Wire format
//!
//! ```text
//! 0  4   magic b"OENV"
//! 4  1   format version (0x01)
//! 5  1   kind (0x01 = DetachedProof)
//! 6  1   leg count N (1..=3)
//! 7  1   flags (bit 0: armored; bits 1..=7 reserved, must be 0)
//! 8  ..  per leg: suite_id u16 BE || sig_len u32 BE || sig bytes
//! ..     context_len u32 BE || context bytes (opaque caller AAD)
//! ..     payload digest trailer: 32B SHA3-256 || 32B BLAKE3
//! ```
//!
//! Each leg signs
//! `b"origin-envelope-detached-proof-v1" || ctx_len BE || context || sha3 || blake3`
//! — so context, both digest families, and the envelope version are all
//! bound into every signature (H-1-style non-separability at the envelope
//! layer). Suite IDs are explicit on the wire; `TrustPolicy` fails closed on
//! unknown IDs. All verification failures collapse into one aggregated
//! `EnvelopeError::AuthenticationFailed` (no oracle about which leg or
//! digest failed).

use std::fmt;
use std::io::Read;

use blake3::Hasher as Blake3Hasher;
use origin_crypto_sdk::pqc::slhdsa;
use origin_crypto_sdk::signing::hybrid::{
    Ed25519Falcon1024, Ed448SlhDsa128s, HybridSigningKeyBundle,
};
use sha3::{Digest as _, Sha3_256};

pub mod sealed;
pub use sealed::{
    open, seal, ArchivalSignerKey, ArchivalVerifierKey, OpenedMetadata, RecipientPublicKey,
    RecipientSecretKey, SealOptions, SealedReceipt, SealedSenderKeys, AEAD_CHACHA20_BLAKE3,
    DEFAULT_CHUNK_SIZE, KIND_SEALED_PAYLOAD, MAX_CHUNK_SIZE, MAX_RECIPIENTS,
};

pub const MAGIC: &[u8; 4] = b"OENV";
pub const FORMAT_VERSION: u8 = 0x01;
pub const KIND_DETACHED_PROOF: u8 = 0x01;
/// Ed25519 + Falcon-1024 hybrid leg (AlgorithmId 0x0501).
pub const SUITE_ED25519_FALCON1024: u16 = 0x0501;
/// SLH-DSA hash-based leg (AlgorithmId 0x0405; SHAKE128f parameters).
pub const SUITE_SLH_DSA: u16 = 0x0405;
/// Compact SLH-DSA hash-based leg (AlgorithmId 0x0407; SHAKE128s parameters).
pub const SUITE_SLH_DSA_128S: u16 = 0x0407;
/// Ed448 + SLH-DSA-SHAKE-128s zero-lattice hybrid leg (AlgorithmId 0x0507).
pub const SUITE_ED448_SLH_DSA_128S: u16 = 0x0507;

const SIGNING_LABEL: &[u8] = b"origin-envelope-detached-proof-v1";
const ARMOR_BEGIN: &str = "-----BEGIN ORIGIN ENVELOPE-----";
const ARMOR_END: &str = "-----END ORIGIN ENVELOPE-----";
pub(crate) const MAX_LEG_SIG_BYTES: usize = 32 * 1024;
pub(crate) const MAX_CONTEXT_BYTES: usize = 64 * 1024;

// ── Errors ───────────────────────────────────────────────────────────────

/// Envelope errors. Verification failures are aggregated: callers learn
/// that something did not verify, never *which* byte or leg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Payload does not start with the OENV magic.
    BadMagic,
    /// Envelope version newer than this library understands.
    UnsupportedVersion(u8),
    /// Proof ends mid-field, exceeds declared sizes, or uses reserved flag bits.
    Malformed,
    /// Signing failed (generation side only).
    Signing(String),
    /// ANY verification failure: digest mismatch, failed signature leg,
    /// wrong context, truncated payload. Deliberately non-specific.
    AuthenticationFailed,
    /// Policy refused the proof *before* any cryptographic work. These are
    /// structural (unknown suite, missing required family), not oracles.
    Policy(PolicyViolation),
    /// Shared `origin-policy` refused the envelope suites or clock bounds.
    PolicyRefused(origin_policy::PolicyViolation),
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => write!(f, "not an OriginEnvelope (bad magic)"),
            Self::UnsupportedVersion(v) => {
                write!(f, "envelope version {v} is not supported by this build")
            }
            Self::Malformed => write!(f, "envelope structure is malformed"),
            Self::Signing(e) => write!(f, "signing failed: {e}"),
            Self::AuthenticationFailed => write!(f, "proof does not verify"),
            Self::Policy(p) => write!(f, "policy refused the proof: {p}"),
            Self::PolicyRefused(p) => write!(f, "policy refused the envelope: {p}"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// Structural policy refusals. Distinct from `AuthenticationFailed` because
/// they leak nothing about signature validity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyViolation {
    /// Suite ID not understood by this build — always fails closed.
    UnsupportedAlgorithm(u16),
    /// `TrustPolicy::archival_root()` requires the SLH-DSA leg.
    MissingRequiredFamily,
}

impl fmt::Display for PolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedAlgorithm(id) => {
                write!(f, "algorithm suite 0x{id:04x} is not accepted by this policy")
            }
            Self::MissingRequiredFamily => {
                write!(f, "archival-root policy requires the SLH-DSA (hash-based) leg")
            }
        }
    }
}

// ── Policy ───────────────────────────────────────────────────────────────

/// Which proof suites are acceptable. v1 keeps this to two named profiles —
/// no boolean knobs (see Note 04 red-flag sweep on config-knob creep).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustPolicy {
    /// Daily-driver profile: the Ed25519+Falcon-1024 hybrid leg is enough.
    /// (The hybrid composition itself is Tier C until AUDIT_PACKAGE clears —
    /// disclose that in product UIs.)
    TierAHybrid,
    /// Archival profile: requires the lattice-free hash-based SLH-DSA leg in
    /// addition to the hybrid, so no single signature-family break invalidates
    /// a long-horizon checkpoint.
    ArchivalRoot,
}

impl TrustPolicy {
    fn evaluate(&self, suites: &[u16]) -> Result<(), PolicyViolation> {
        for &s in suites {
            if s != SUITE_ED25519_FALCON1024
                && s != SUITE_SLH_DSA
                && s != SUITE_SLH_DSA_128S
                && s != SUITE_ED448_SLH_DSA_128S
            {
                // Fail closed on anything this build does not know.
                return Err(PolicyViolation::UnsupportedAlgorithm(s));
            }
        }
        if *self == TrustPolicy::ArchivalRoot
            && !suites.contains(&SUITE_SLH_DSA)
            && !suites.contains(&SUITE_SLH_DSA_128S)
            && !suites.contains(&SUITE_ED448_SLH_DSA_128S)
        {
            return Err(PolicyViolation::MissingRequiredFamily);
        }
        Ok(())
    }
}

// ── Keys ─────────────────────────────────────────────────────────────────

/// A hybrid signing identity: an SDK key bundle pinned to a derivation domain.
pub struct SigningIdentity {
    bundle: HybridSigningKeyBundle,
}

impl SigningIdentity {
    /// Derive the identity from a 32-byte master seed and a domain string
    /// (e.g. `"origin-notary"`). Same seed + domain ⇒ same keys.
    pub fn from_seed(master_seed: &[u8; 32], domain: &str) -> Result<Self, EnvelopeError> {
        HybridSigningKeyBundle::from_seed(master_seed, domain)
            .map(|bundle| Self { bundle })
            .map_err(|e| EnvelopeError::Signing(format!("key derivation failed: {e:?}")))
    }

    /// The Ed25519 public key (32 bytes), for pinning / `SignerPublicKeys`.
    pub fn ed25519_pk(&self) -> [u8; 32] {
        self.bundle.ed25519_pk().to_bytes()
    }

    /// The Falcon-1024 public key bytes, for pinning.
    pub fn falcon_pk(&self) -> Vec<u8> {
        self.bundle.falcon1024_pk().as_bytes().to_vec()
    }
}

/// The verifier's pinned view of who is allowed to have signed. Verification
/// is only meaningful against *expected* signer keys; there is no global
/// trust root in v1.
#[derive(Debug, Clone)]
pub struct SignerPublicKeys {
    pub ed25519_pk: [u8; 32],
    pub falcon_pk: Vec<u8>,
    /// Required (must be present) when the proof carries an SLH-DSA leg;
    /// ignored otherwise.
    pub slh_pk: Option<slhdsa::SlhDsaPublicKey>,
}

impl SignerPublicKeys {
    pub fn from_identity(identity: &SigningIdentity) -> Self {
        Self {
            ed25519_pk: identity.ed25519_pk(),
            falcon_pk: identity.falcon_pk(),
            slh_pk: None,
        }
    }

    pub fn with_slh_pk(mut self, pk: slhdsa::SlhDsaPublicKey) -> Self {
        self.slh_pk = Some(pk);
        self
    }
}

// ── Public API ───────────────────────────────────────────────────────────

/// Per-leg verdict returned on successful verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegVerdict {
    Ed25519Falcon1024,
    SlhDsa,
    Ed448SlhDsa128s,
}

impl LegVerdict {
    pub fn suite_id(self) -> u16 {
        match self {
            Self::Ed25519Falcon1024 => SUITE_ED25519_FALCON1024,
            Self::SlhDsa => SUITE_SLH_DSA,
            Self::Ed448SlhDsa128s => SUITE_ED448_SLH_DSA_128S,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ed25519Falcon1024 => "Ed25519+Falcon-1024 (hybrid)",
            Self::SlhDsa => "SLH-DSA SHAKE128f (hash-based)",
            Self::Ed448SlhDsa128s => "Ed448+SLH-DSA-SHAKE-128s (zero-lattice)",
        }
    }
}

/// What a successful `verify_detached` tells the caller.
#[derive(Debug, Clone)]
pub struct VerifiedMetadata {
    /// Verified legs, in wire order.
    pub legs: Vec<LegVerdict>,
    /// Payload SHA3-256, hex.
    pub sha3_256_hex: String,
    /// Payload BLAKE3, hex.
    pub blake3_hex: String,
    /// The bound context, returned so callers can confirm what they verified.
    pub context: Vec<u8>,
}

/// Top-level `OENV` wire kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeKind {
    DetachedProof,
    SealedPayload,
}

/// Zero-key structural metadata returned by [`inspect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeInspection {
    pub format_version: u8,
    pub kind: EnvelopeKind,
    pub armored: bool,
    pub kem_suite_id: Option<u16>,
    pub aead_id: Option<u16>,
    pub recipient_key_ids: Vec<[u8; 16]>,
    pub has_psk: bool,
    pub has_sender_sig: bool,
    pub signature_suites: Vec<u16>,
    pub context: Vec<u8>,
    pub chunk_size: Option<u32>,
}

/// Inspect an `OENV` artifact (`DetachedProof` or `SealedPayload`, raw binary
/// or ASCII-armored) **without any secret key**. Validates headers, field bounds,
/// and exact buffer length, returning the declared suites, recipient key IDs,
/// flags, and context.
pub fn inspect(input: &[u8]) -> Result<EnvelopeInspection, EnvelopeError> {
    let armored = std::str::from_utf8(input)
        .map(|s| s.trim_start().starts_with(ARMOR_BEGIN))
        .unwrap_or(false);
    let raw = dearmor_if_needed(input)?;
    if raw.len() < 8 || &raw[..4] != MAGIC {
        return Err(EnvelopeError::BadMagic);
    }
    let version = raw[4];
    if version != FORMAT_VERSION {
        return Err(EnvelopeError::UnsupportedVersion(version));
    }
    match raw[5] {
        KIND_DETACHED_PROOF => inspect_detached_bytes(&raw, armored),
        KIND_SEALED_PAYLOAD => sealed::inspect_sealed_bytes(&raw, armored),
        _ => Err(EnvelopeError::Malformed),
    }
}

fn inspect_detached_bytes(raw: &[u8], armored: bool) -> Result<EnvelopeInspection, EnvelopeError> {
    let leg_count = raw[6] as usize;
    if !(1..=3).contains(&leg_count) || (raw[7] & 0xFE) != 0 {
        return Err(EnvelopeError::Malformed);
    }
    let mut cur = 8usize;
    let mut signature_suites = Vec::with_capacity(leg_count);
    for _ in 0..leg_count {
        if cur + 6 > raw.len() {
            return Err(EnvelopeError::Malformed);
        }
        let suite = u16::from_be_bytes([raw[cur], raw[cur + 1]]);
        let len = u32::from_be_bytes([raw[cur + 2], raw[cur + 3], raw[cur + 4], raw[cur + 5]])
            as usize;
        if len == 0 || len > MAX_LEG_SIG_BYTES || cur + 6 + len > raw.len() {
            return Err(EnvelopeError::Malformed);
        }
        signature_suites.push(suite);
        cur += 6 + len;
    }
    if cur + 4 > raw.len() {
        return Err(EnvelopeError::Malformed);
    }
    let ctx_len = u32::from_be_bytes([raw[cur], raw[cur + 1], raw[cur + 2], raw[cur + 3]]) as usize;
    cur += 4;
    if ctx_len > MAX_CONTEXT_BYTES || cur + ctx_len + 64 != raw.len() {
        return Err(EnvelopeError::Malformed);
    }
    let context = raw[cur..cur + ctx_len].to_vec();

    Ok(EnvelopeInspection {
        format_version: FORMAT_VERSION,
        kind: EnvelopeKind::DetachedProof,
        armored,
        kem_suite_id: None,
        aead_id: None,
        recipient_key_ids: Vec::new(),
        has_psk: false,
        has_sender_sig: true,
        signature_suites,
        context,
        chunk_size: None,
    })
}

/// Produce a detached proof over `payload`.
///
/// - One Ed25519+Falcon-1024 hybrid leg is always produced.
/// - `slh_root` adds the hash-based SLH-DSA leg (use for archival roots).
/// - `context` is opaque caller metadata (artifact labels, domain tags)
///   cryptographically bound into every leg.
/// - `armor` wraps the proof in strict ASCII armor.
///
/// The payload is streamed exactly once.
/// Produce a detached proof over `payload` using either `SLH-DSA-128f` (`0x0405`)
/// or compact `SLH-DSA-128s` (`0x0407`) as the optional archival hash-based leg.
pub fn sign_detached_archival(
    payload: &mut impl Read,
    identity: &SigningIdentity,
    archival: Option<ArchivalSignerKey<'_>>,
    context: &[u8],
    armor: bool,
) -> Result<Vec<u8>, EnvelopeError> {
    sign_detached_inner::<rand::rngs::StdRng>(payload, identity, archival, context, armor, None)
}

/// Produce a detached proof like [`sign_detached_archival`], but use hedged
/// signing for the zero-lattice leg. High-value root artifacts should prefer
/// this entry point: the SLH-DSA leg receives fresh randomness rather than
/// relying only on deterministic signing.
pub fn sign_detached_archival_hedged<R: rand::RngCore + rand::CryptoRng>(
    payload: &mut impl Read,
    identity: &SigningIdentity,
    archival: Option<ArchivalSignerKey<'_>>,
    context: &[u8],
    armor: bool,
    rng: &mut R,
) -> Result<Vec<u8>, EnvelopeError> {
    sign_detached_inner(payload, identity, archival, context, armor, Some(rng))
}

pub fn sign_detached(
    payload: &mut impl Read,
    identity: &SigningIdentity,
    slh_root: Option<&slhdsa::SlhDsaPrivateKey>,
    context: &[u8],
    armor: bool,
) -> Result<Vec<u8>, EnvelopeError> {
    sign_detached_inner::<rand::rngs::StdRng>(
        payload,
        identity,
        slh_root.map(ArchivalSignerKey::Slh128f),
        context,
        armor,
        None,
    )
}

fn sign_detached_inner<R: rand::RngCore + rand::CryptoRng>(
    payload: &mut impl Read,
    identity: &SigningIdentity,
    archival: Option<ArchivalSignerKey<'_>>,
    context: &[u8],
    armor: bool,
    rng: Option<&mut R>,
) -> Result<Vec<u8>, EnvelopeError> {
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(EnvelopeError::Signing("context exceeds 64 KiB".into()));
    }

    let mut sha3 = Sha3_256::new();
    let mut blake = Blake3Hasher::new();
    stream_dual_digest(payload, &mut sha3, &mut blake)
        .map_err(|e| EnvelopeError::Signing(format!("reading payload: {e}")))?;
    let sha3_d: [u8; 32] = sha3.finalize().into();
    let blake_d: [u8; 32] = blake.finalize().into();

    let msg = signing_message(context, &sha3_d, &blake_d);

    // Leg 1: hybrid Ed25519 + Falcon-1024.
    let hybrid = identity
        .bundle
        .try_sign_hybrid(&msg)
        .map_err(|e| EnvelopeError::Signing(format!("hybrid sign: {e:?}")))?;
    let mut hybrid_bytes = Vec::with_capacity(64 + hybrid.falcon_sig.as_bytes().len());
    hybrid_bytes.extend_from_slice(&hybrid.ed25519_sig.to_bytes());
    hybrid_bytes.extend_from_slice(hybrid.falcon_sig.as_bytes());

    let mut legs: Vec<(u16, Vec<u8>)> = vec![(SUITE_ED25519_FALCON1024, hybrid_bytes)];

    // Optional leg 2: hash-based SLH-DSA (lattice-free archival family).
    if let Some(arch) = archival {
        match arch {
            ArchivalSignerKey::Slh128f(sk) => {
                let sig = slhdsa::sign(&msg, sk)
                    .map_err(|e| EnvelopeError::Signing(format!("slh-dsa sign: {e:?}")))?;
                legs.push((SUITE_SLH_DSA, sig));
            }
            ArchivalSignerKey::Slh128s(sk) => {
                let sig = slhdsa::sign_128s(&msg, sk)
                    .map_err(|e| EnvelopeError::Signing(format!("slh-dsa-128s sign: {e:?}")))?;
                legs.push((SUITE_SLH_DSA_128S, sig));
            }
            ArchivalSignerKey::Ed448Slh128s(ed_sk, slh_sk) => {
                let sig = match rng {
                    Some(rng) => Ed448SlhDsa128s::try_sign_hedged(ed_sk, slh_sk, &msg, rng)
                        .map_err(|e| EnvelopeError::Signing(format!("ed448-slh-dsa-128s hedged sign: {e:?}")))?,
                    None => Ed448SlhDsa128s::try_sign(ed_sk, slh_sk, &msg)
                        .map_err(|e| EnvelopeError::Signing(format!("ed448-slh-dsa-128s sign: {e:?}")))?,
                };
                legs.push((SUITE_ED448_SLH_DSA_128S, sig.to_bytes().to_vec()));
            }
        }
    }

    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(FORMAT_VERSION);
    out.push(KIND_DETACHED_PROOF);
    out.push(legs.len() as u8);
    out.push(0x00); // flags: unarmored body
    for (suite, sig) in &legs {
        out.extend_from_slice(&suite.to_be_bytes());
        out.extend_from_slice(&(sig.len() as u32).to_be_bytes());
        out.extend_from_slice(sig);
    }
    out.extend_from_slice(&(context.len() as u32).to_be_bytes());
    out.extend_from_slice(context);
    out.extend_from_slice(&sha3_d);
    out.extend_from_slice(&blake_d);

    if armor {
        Ok(armor_bytes(&out))
    } else {
        Ok(out)
    }
}

/// Verify a detached proof against `payload` and `policy`.
///
/// Order of operations (each fails closed):
/// 1. structural parse (magic, version, flags, lengths)
/// 2. `policy.evaluate` over the declared suite IDs
/// 3. dual digest of the payload, compared to the trailer
/// 4. every signature leg, against the pinned signer keys
///
/// Any failure in steps 3–4 is the single aggregated
/// [`EnvelopeError::AuthenticationFailed`].
pub fn verify_detached(
    payload: &mut impl Read,
    proof: &[u8],
    context: &[u8],
    policy: TrustPolicy,
    expected: &SignerPublicKeys,
) -> Result<VerifiedMetadata, EnvelopeError> {
    let keys = SealedSenderKeys {
        ed25519_pk: expected.ed25519_pk,
        falcon_pk: expected.falcon_pk.clone(),
        archival_pk: expected.slh_pk.clone().map(ArchivalVerifierKey::Slh128f),
    };
    verify_detached_with_archival(payload, proof, context, policy, &keys)
}

/// Verify a detached proof against `payload`, `policy`, and [`SealedSenderKeys`]
/// (supporting both `SLH-DSA-128f` and compact `SLH-DSA-128s`).
pub fn verify_detached_with_archival(
    payload: &mut impl Read,
    proof: &[u8],
    context: &[u8],
    policy: TrustPolicy,
    expected: &SealedSenderKeys,
) -> Result<VerifiedMetadata, EnvelopeError> {
    let raw = dearmor_if_needed(proof)?;

    if raw.len() < 8 || &raw[..4] != MAGIC {
        return Err(EnvelopeError::BadMagic);
    }
    let mut cur = 8usize;
    let version = raw[4];
    if version != FORMAT_VERSION {
        return Err(EnvelopeError::UnsupportedVersion(version));
    }
    let kind = raw[5];
    if kind != KIND_DETACHED_PROOF {
        return Err(EnvelopeError::Malformed);
    }
    let leg_count = raw[6] as usize;
    if !(1..=3).contains(&leg_count) {
        return Err(EnvelopeError::Malformed);
    }
    let flags = raw[7];
    if flags & 0xFE != 0 {
        return Err(EnvelopeError::Malformed);
    }
    let _ = flags; // bit 0 describes transport armor, already canonicalized

    let mut suites = Vec::with_capacity(leg_count);
    let mut leg_bytes = Vec::with_capacity(leg_count);
    for _ in 0..leg_count {
        if cur + 6 > raw.len() {
            return Err(EnvelopeError::Malformed);
        }
        let suite = u16::from_be_bytes([raw[cur], raw[cur + 1]]);
        let len = u32::from_be_bytes([raw[cur + 2], raw[cur + 3], raw[cur + 4], raw[cur + 5]])
            as usize;
        if len == 0 || len > MAX_LEG_SIG_BYTES {
            return Err(EnvelopeError::Malformed);
        }
        cur += 6;
        if cur + len > raw.len() {
            return Err(EnvelopeError::Malformed);
        }
        leg_bytes.push(raw[cur..cur + len].to_vec());
        cur += len;
        suites.push(suite);
    }

    // Policy gate BEFORE any cryptographic work; structural refusals only.
    policy.evaluate(&suites).map_err(EnvelopeError::Policy)?;

    if cur + 4 > raw.len() {
        return Err(EnvelopeError::Malformed);
    }
    let ctx_len =
        u32::from_be_bytes([raw[cur], raw[cur + 1], raw[cur + 2], raw[cur + 3]]) as usize;
    if ctx_len != context.len() || ctx_len > MAX_CONTEXT_BYTES {
        // Wrong-sized or oversized context cannot be the caller's context.
        return Err(EnvelopeError::AuthenticationFailed);
    }
    cur += 4;
    if cur + ctx_len > raw.len() {
        return Err(EnvelopeError::Malformed);
    }
    let wire_ctx = &raw[cur..cur + ctx_len];
    cur += ctx_len;
    // The caller's context bytes must match the wire context exactly —
    // length equality alone would let a same-length substitution through.
    if wire_ctx != context {
        return Err(EnvelopeError::AuthenticationFailed);
    }

    if cur + 64 != raw.len() {
        return Err(EnvelopeError::Malformed);
    }
    let mut sha3_d = [0u8; 32];
    sha3_d.copy_from_slice(&raw[cur..cur + 32]);
    let mut blake_d = [0u8; 32];
    blake_d.copy_from_slice(&raw[cur + 32..cur + 64]);

    // 3. dual digest over the payload (streamed exactly once).
    let mut sha3 = Sha3_256::new();
    let mut blake = Blake3Hasher::new();
    stream_dual_digest(payload, &mut sha3, &mut blake)
        .map_err(|_| EnvelopeError::AuthenticationFailed)?;
    let sha3_got: [u8; 32] = sha3.finalize().into();
    let blake_got: [u8; 32] = blake.finalize().into();
    if sha3_got != sha3_d || blake_got != blake_d {
        return Err(EnvelopeError::AuthenticationFailed);
    }

    // 4. verify every leg. Any single failure aggregates.
    let msg = signing_message(wire_ctx, &sha3_d, &blake_d);
    let mut legs = Vec::with_capacity(leg_count);
    for (&suite, sig) in suites.iter().zip(leg_bytes.iter()) {
        let ok = match suite {
            SUITE_ED25519_FALCON1024 => {
                // Falcon-1024 signature and public key have different sizes;
                // from_bytes() validates structure, so only require an Ed leg.
                if sig.len() <= 64 {
                    false
                } else {
                    let mut ed = [0u8; 64];
                    ed.copy_from_slice(&sig[..64]);
                    match (
                        origin_crypto_sdk::Ed25519VerifyingKey::from_bytes(&expected.ed25519_pk),
                        origin_crypto_sdk::pqc::falcon1024::FalconSignature::from_bytes(
                            &sig[64..],
                        ),
                        origin_crypto_sdk::pqc::falcon1024::FalconPublicKey::from_bytes(
                            &expected.falcon_pk,
                        ),
                    ) {
                        (Ok(vk), Ok(fs), Ok(fpk)) => Ed25519Falcon1024::verify(
                            &vk,
                            &fpk,
                            &msg,
                            &Ed25519Falcon1024 {
                                ed25519_sig: origin_crypto_sdk::Ed25519Signature::from_bytes(&ed),
                                falcon_sig: fs,
                            },
                        )
                        .is_ok(),
                        _ => false,
                    }
                }
            }
            SUITE_SLH_DSA => match &expected.archival_pk {
                Some(ArchivalVerifierKey::Slh128f(pk)) => slhdsa::verify(&msg, sig, pk).is_ok(),
                _ => false,
            },
            SUITE_SLH_DSA_128S => match &expected.archival_pk {
                Some(ArchivalVerifierKey::Slh128s(pk)) => slhdsa::verify_128s(&msg, sig, pk).is_ok(),
                _ => false,
            },
            SUITE_ED448_SLH_DSA_128S => match &expected.archival_pk {
                Some(ArchivalVerifierKey::Ed448Slh128s(ed_pk, slh_pk)) => {
                    Ed448SlhDsa128s::from_bytes(sig)
                        .ok()
                        .is_some_and(|hybrid| Ed448SlhDsa128s::verify(ed_pk, slh_pk, &msg, &hybrid).is_ok())
                }
                _ => false,
            },
            _ => false,
        };
        if !ok {
            return Err(EnvelopeError::AuthenticationFailed);
        }
        legs.push(match suite {
            SUITE_ED25519_FALCON1024 => LegVerdict::Ed25519Falcon1024,
            SUITE_ED448_SLH_DSA_128S => LegVerdict::Ed448SlhDsa128s,
            _ => LegVerdict::SlhDsa,
        });
    }

    Ok(VerifiedMetadata {
        legs,
        sha3_256_hex: hex::encode(sha3_d),
        blake3_hex: hex::encode(blake_d),
        context: wire_ctx.to_vec(),
    })
}

// ── Internals ────────────────────────────────────────────────────────────

struct TwinHasher<'a> {
    sha3: &'a mut Sha3_256,
    blake: &'a mut Blake3Hasher,
}

impl TwinHasher<'_> {
    fn update(&mut self, buf: &[u8]) {
        self.sha3.update(buf);
        self.blake.update(buf);
    }
}

/// Stream `payload` exactly once through both digesters.
fn stream_dual_digest(
    payload: &mut impl Read,
    sha3: &mut Sha3_256,
    blake: &mut Blake3Hasher,
) -> std::io::Result<()> {
    let mut twin = TwinHasher { sha3, blake };
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = payload.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        twin.update(&buf[..n]);
    }
}

fn signing_message(context: &[u8], sha3_d: &[u8; 32], blake_d: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNING_LABEL.len() + 4 + context.len() + 64);
    msg.extend_from_slice(SIGNING_LABEL);
    msg.extend_from_slice(&(context.len() as u32).to_be_bytes());
    msg.extend_from_slice(context);
    msg.extend_from_slice(sha3_d);
    msg.extend_from_slice(blake_d);
    msg
}

pub(crate) fn armor_bytes(raw: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
    let mut out = String::with_capacity(b64.len() + ARMOR_BEGIN.len() + ARMOR_END.len() + 8);
    out.push_str(ARMOR_BEGIN);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(ARMOR_END);
    out.push('\n');
    out.into_bytes()
}

/// Canonicalize armor on decode: strip the BEGIN/END markers, all whitespace
/// and CR/LF drift, then base64-decode. Non-armored input passes through.
pub(crate) fn dearmor_if_needed(proof: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    if proof.len() >= 4 && &proof[..4] == MAGIC {
        return Ok(proof.to_vec());
    }
    if let Ok(text) = std::str::from_utf8(proof) {
        let non_empty: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if non_empty.first() == Some(&ARMOR_BEGIN) {
            if non_empty.len() < 3 || non_empty.last() != Some(&ARMOR_END) {
                return Err(EnvelopeError::Malformed);
            }
            let inner = &non_empty[1..non_empty.len() - 1];
            if inner.iter().any(|l| l.starts_with("-----")) {
                return Err(EnvelopeError::Malformed);
            }
            use base64::Engine as _;
            let cleaned: String = inner
                .iter()
                .flat_map(|l| l.chars())
                .filter(|c| !c.is_whitespace())
                .collect();
            return base64::engine::general_purpose::STANDARD
                .decode(cleaned.as_bytes())
                .map_err(|_| EnvelopeError::Malformed);
        }
        // ASCII but not armored → not an envelope.
        return Err(EnvelopeError::BadMagic);
    }
    Ok(proof.to_vec())
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use slhdsa::generate_keypair_from_seed as slh_keypair;

    fn identity() -> SigningIdentity {
        SigningIdentity::from_seed(&[42u8; 32], "origin-envelope-test").unwrap()
    }

    fn payload(data: &[u8]) -> std::io::Cursor<Vec<u8>> {
        std::io::Cursor::new(data.to_vec())
    }

    #[test]
    fn sign_verify_roundtrip() {
        let id = identity();
        let pks = SignerPublicKeys::from_identity(&id);
        let proof = sign_detached(&mut payload(b"hello"), &id, None, b"ctx", false).unwrap();
        let md = verify_detached(&mut payload(b"hello"), &proof, b"ctx", TrustPolicy::TierAHybrid, &pks)
            .unwrap();
        assert_eq!(md.legs, vec![LegVerdict::Ed25519Falcon1024]);
        assert_eq!(md.context, b"ctx");
        assert_eq!(md.blake3_hex.len(), 64);
    }

    #[test]
    fn armored_roundtrip_survives_whitespace_drift() {
        let id = identity();
        let pks = SignerPublicKeys::from_identity(&id);
        let proof = sign_detached(&mut payload(b"data"), &id, None, b"", true).unwrap();
        let text = String::from_utf8(proof).unwrap();
        assert!(text.starts_with(ARMOR_BEGIN));
        // CRLF line endings, blank lines, trailing spaces, missing final
        // newline — all must canonicalize away.
        let mangled = text.replace('\n', "\r\n   \r\n");
        verify_detached(&mut payload(b"data"), mangled.as_bytes(), b"", TrustPolicy::TierAHybrid, &pks)
            .unwrap();
    }

    #[test]
    fn tampered_payload_rejects_aggregated() {
        let id = identity();
        let pks = SignerPublicKeys::from_identity(&id);
        let proof = sign_detached(&mut payload(b"original"), &id, None, b"c", false).unwrap();
        let err = verify_detached(
            &mut payload(b"tampered"), &proof, b"c", TrustPolicy::TierAHybrid, &pks,
        )
        .unwrap_err();
        assert_eq!(err, EnvelopeError::AuthenticationFailed);
    }

    #[test]
    fn tampered_leg_rejects_aggregated() {
        let id = identity();
        let pks = SignerPublicKeys::from_identity(&id);
        let mut proof = sign_detached(&mut payload(b"x"), &id, None, b"", false).unwrap();
        let mid = proof.len() / 2;
        proof[mid] ^= 0x01;
        let err = verify_detached(&mut payload(b"x"), &proof, b"", TrustPolicy::TierAHybrid, &pks)
            .unwrap_err();
        // Bit-flip anywhere (leg bytes, digests, lengths) must be *some*
        // authentication/structure failure — never a valid verdict.
        assert!(matches!(
            err,
            EnvelopeError::AuthenticationFailed | EnvelopeError::Malformed
        ));
    }

    #[test]
    fn wrong_context_rejects() {
        let id = identity();
        let pks = SignerPublicKeys::from_identity(&id);
        let proof = sign_detached(&mut payload(b"x"), &id, None, b"release-1", false).unwrap();
        let err = verify_detached(
            &mut payload(b"x"), &proof, b"release-2", TrustPolicy::TierAHybrid, &pks,
        )
        .unwrap_err();
        assert_eq!(err, EnvelopeError::AuthenticationFailed);
    }

    #[test]
    fn archival_policy_requires_slh_leg() {
        let id = identity();
        let pks = SignerPublicKeys::from_identity(&id);
        let proof = sign_detached(&mut payload(b"x"), &id, None, b"", false).unwrap();
        let err = verify_detached(
            &mut payload(b"x"), &proof, b"", TrustPolicy::ArchivalRoot, &pks,
        )
        .unwrap_err();
        assert_eq!(err, EnvelopeError::Policy(PolicyViolation::MissingRequiredFamily));
    }

    #[test]
    fn archival_policy_with_slh_leg_passes() {
        let id = identity();
        let (slh_pk, slh_sk) = slh_keypair(&[7u8; 32]).unwrap();
        let mut pks = SignerPublicKeys::from_identity(&id);
        pks.slh_pk = Some(slh_pk);
        let proof = sign_detached(&mut payload(b"archive"), &id, Some(&slh_sk), b"", false).unwrap();
        let md = verify_detached(
            &mut payload(b"archive"), &proof, b"", TrustPolicy::ArchivalRoot, &pks,
        )
        .unwrap();
        assert_eq!(
            md.legs,
            vec![LegVerdict::Ed25519Falcon1024, LegVerdict::SlhDsa]
        );
    }

    #[test]
    fn unknown_suite_fails_closed() {
        let mut raw = Vec::new();
        raw.extend_from_slice(MAGIC);
        raw.push(0x01);
        raw.push(0x01);
        raw.push(1);
        raw.push(0);
        raw.extend_from_slice(&0xDEADu16.to_be_bytes());
        raw.extend_from_slice(&4u32.to_be_bytes());
        raw.extend_from_slice(&[0xAA; 4]);
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw.extend_from_slice(&[0u8; 64]);
        let err = verify_detached(
            &mut payload(b""), &raw, b"", TrustPolicy::TierAHybrid,
            &SignerPublicKeys { ed25519_pk: [0; 32], falcon_pk: vec![], slh_pk: None },
        )
        .unwrap_err();
        assert_eq!(
            err,
            EnvelopeError::Policy(PolicyViolation::UnsupportedAlgorithm(0xDEAD))
        );
    }

    #[test]
    fn wrong_signer_keys_reject() {
        let id = identity();
        let other = SigningIdentity::from_seed(&[99u8; 32], "origin-envelope-test").unwrap();
        let pks = SignerPublicKeys::from_identity(&other);
        let proof = sign_detached(&mut payload(b"x"), &id, None, b"", false).unwrap();
        let err = verify_detached(&mut payload(b"x"), &proof, b"", TrustPolicy::TierAHybrid, &pks)
            .unwrap_err();
        assert_eq!(err, EnvelopeError::AuthenticationFailed);
    }

    #[test]
    fn large_payload_streams_correctly() {
        let id = identity();
        let pks = SignerPublicKeys::from_identity(&id);
        let data: Vec<u8> = (0..256_000u32).map(|i| (i % 251) as u8).collect();
        let proof = sign_detached(&mut payload(&data), &id, None, b"", false).unwrap();
        verify_detached(&mut payload(&data), &proof, b"", TrustPolicy::TierAHybrid, &pks).unwrap();
        // One-byte truncation must fail.
        let err = verify_detached(
            &mut payload(&data[..data.len() - 1]), &proof, b"", TrustPolicy::TierAHybrid, &pks,
        )
        .unwrap_err();
        assert_eq!(err, EnvelopeError::AuthenticationFailed);
    }

    #[test]
    fn different_contexts_give_different_signatures() {
        let id = identity();
        let p1 = sign_detached(&mut payload(b"x"), &id, None, b"a", false).unwrap();
        let p2 = sign_detached(&mut payload(b"x"), &id, None, b"b", false).unwrap();
        assert_ne!(p1, p2, "context must be bound into signatures");
    }

    #[test]
    fn archival_policy_with_compact_slh_128s_passes() {
        let id = identity();
        let (slh_pk, slh_sk) = slhdsa::generate_keypair_128s_from_seed(&[8u8; 32]).unwrap();
        let pks = SealedSenderKeys::from_identity(&id)
            .with_archival(ArchivalVerifierKey::Slh128s(slh_pk));
        let proof = sign_detached_archival(
            &mut payload(b"compact-archive"),
            &id,
            Some(ArchivalSignerKey::Slh128s(&slh_sk)),
            b"v1",
            false,
        )
        .unwrap();
        let md = verify_detached_with_archival(
            &mut payload(b"compact-archive"),
            &proof,
            b"v1",
            TrustPolicy::ArchivalRoot,
            &pks,
        )
        .unwrap();
        assert_eq!(
            md.legs,
            vec![LegVerdict::Ed25519Falcon1024, LegVerdict::SlhDsa]
        );
    }

    fn ed448_test_key(tag: u8) -> origin_crypto_sdk::pqc::ed448::SigningKey {
        let mut bytes = [0u8; 57];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = tag ^ (i as u8);
        }
        origin_crypto_sdk::pqc::ed448::SigningKey::from_bytes(&bytes).unwrap()
    }

    #[test]
    fn zero_lattice_detached_roundtrip_exact_leg_and_verdict() {
        let id = identity();
        let ed_sk = ed448_test_key(0x42);
        let (slh_pk, slh_sk) = slhdsa::generate_keypair_128s_from_seed(&[0x43u8; 32]).unwrap();
        let pks = SealedSenderKeys::from_identity(&id).with_archival(
            ArchivalVerifierKey::Ed448Slh128s(ed_sk.verifying_key(), slh_pk),
        );
        let proof = sign_detached_archival(
            &mut payload(b"release-manifest"),
            &id,
            Some(ArchivalSignerKey::Ed448Slh128s(&ed_sk, &slh_sk)),
            b"release-v0.12.0",
            false,
        )
        .unwrap();

        // Wire shape: leg two is suite 0x0507 with the fixed 7,970-byte hybrid body.
        assert_eq!(proof[6], 2);
        let first_len = u32::from_be_bytes([proof[10], proof[11], proof[12], proof[13]]) as usize;
        let second = 8 + 6 + first_len;
        assert_eq!(u16::from_be_bytes([proof[second], proof[second + 1]]), 0x0507);
        let second_len = u32::from_be_bytes([
            proof[second + 2],
            proof[second + 3],
            proof[second + 4],
            proof[second + 5],
        ]) as usize;
        assert_eq!(second_len, origin_crypto_sdk::signing::hybrid::Ed448SlhDsa128s::BYTE_SIZE);

        let md = verify_detached_with_archival(
            &mut payload(b"release-manifest"),
            &proof,
            b"release-v0.12.0",
            TrustPolicy::ArchivalRoot,
            &pks,
        )
        .unwrap();
        assert_eq!(
            md.legs,
            vec![LegVerdict::Ed25519Falcon1024, LegVerdict::Ed448SlhDsa128s]
        );
        assert_eq!(md.legs[1].suite_id(), 0x0507);

        let info = inspect(&proof).unwrap();
        assert_eq!(
            info.signature_suites,
            vec![SUITE_ED25519_FALCON1024, SUITE_ED448_SLH_DSA_128S]
        );
    }

    #[test]
    fn zero_lattice_leg_refuses_nonexact_length() {
        let id = identity();
        let ed_sk = ed448_test_key(0x52);
        let (slh_pk, slh_sk) = slhdsa::generate_keypair_128s_from_seed(&[0x53u8; 32]).unwrap();
        let pks = SealedSenderKeys::from_identity(&id).with_archival(
            ArchivalVerifierKey::Ed448Slh128s(ed_sk.verifying_key(), slh_pk),
        );
        let mut proof = sign_detached_archival(
            &mut payload(b"x"),
            &id,
            Some(ArchivalSignerKey::Ed448Slh128s(&ed_sk, &slh_sk)),
            b"",
            false,
        )
        .unwrap();
        let first_len = u32::from_be_bytes([proof[10], proof[11], proof[12], proof[13]]) as usize;
        let second = 8 + 6 + first_len;
        let sig_start = second + 6;
        let sig_end = sig_start + origin_crypto_sdk::signing::hybrid::Ed448SlhDsa128s::BYTE_SIZE;
        proof[second + 2..second + 6].copy_from_slice(
            &((origin_crypto_sdk::signing::hybrid::Ed448SlhDsa128s::BYTE_SIZE - 1) as u32)
                .to_be_bytes(),
        );
        proof.splice(sig_end - 1..sig_end, []);
        let err = verify_detached_with_archival(
            &mut payload(b"x"),
            &proof,
            b"",
            TrustPolicy::ArchivalRoot,
            &pks,
        )
        .unwrap_err();
        assert_eq!(err, EnvelopeError::AuthenticationFailed);
    }

    #[test]
    fn inspect_detached_and_sealed_without_secret_keys() {
        let id = identity();
        let (_slh_pk, slh_sk) = slh_keypair(&[9u8; 32]).unwrap();
        let proof = sign_detached(&mut payload(b"release"), &id, Some(&slh_sk), b"v0.4", true).unwrap();
        let info = inspect(&proof).unwrap();
        assert_eq!(info.kind, EnvelopeKind::DetachedProof);
        assert!(info.armored);
        assert_eq!(info.signature_suites, vec![SUITE_ED25519_FALCON1024, SUITE_SLH_DSA]);
        assert_eq!(info.context, b"v0.4");
        assert!(info.kem_suite_id.is_none());

        // Sealed Suite 0x0004 with PSK and 3-family sender sig
        let (pk, _sk) =
            origin_crypto_sdk::kem::hybrid::X25519NtruHqcKem::generate_keypair_from_seed(&[5u8; 32])
                .unwrap();
        let mut sealed_bytes = Vec::new();
        let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::from_seed([4u8; 32]);
        let opts = SealOptions {
            context: b"seal-ctx",
            psk: Some(b"psk"),
            chunk_size: 64,
            armor: true,
        };
        seal(
            &mut payload(b"top secret"),
            &mut sealed_bytes,
            &[RecipientPublicKey::X25519NtruHqc(pk)],
            Some((&id, Some(ArchivalSignerKey::Slh128f(&slh_sk)))),
            &mut rng,
            &opts,
        )
        .unwrap();

        let sealed_info = inspect(&sealed_bytes).unwrap();
        assert_eq!(sealed_info.kind, EnvelopeKind::SealedPayload);
        assert!(sealed_info.armored);
        assert_eq!(sealed_info.kem_suite_id, Some(0x0004));
        assert_eq!(sealed_info.aead_id, Some(AEAD_CHACHA20_BLAKE3));
        assert_eq!(sealed_info.recipient_key_ids.len(), 1);
        assert!(sealed_info.has_psk);
        assert!(sealed_info.has_sender_sig);
        assert_eq!(
            sealed_info.signature_suites,
            vec![SUITE_ED25519_FALCON1024, SUITE_SLH_DSA]
        );
        assert_eq!(sealed_info.context, b"seal-ctx");

        // Truncated armored and raw inputs rejected
        assert!(inspect(&sealed_bytes[..sealed_bytes.len() - 10]).is_err());
        let raw_sealed = dearmor_if_needed(&sealed_bytes).unwrap();
        assert!(inspect(&raw_sealed[..raw_sealed.len() - 10]).is_err());
    }
}
