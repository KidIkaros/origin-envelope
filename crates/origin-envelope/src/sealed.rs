// SPDX-License-Identifier: Apache-2.0

//! # `OriginEnvelope` v1 — `SealedPayload` (`kind = 0x02`)
//!
//! Streaming, multi-recipient hybrid PQ authenticated encryption with optional
//! 3-family sender signatures, optional symmetric PSK mixing, and ASCII armor.
//!
//! Supported KEM suites:
//! - `0x0001`: `X25519 + sntrup761` (classical ECC + non-cyclotomic NTRU lattice)
//! - `0x0004`: `X25519 + sntrup761 + HQC-128` (post-lattice default: ECC + NTRU + code-based)
//!
//! Supported AEAD:
//! - `0x0103`: `ChaCha20-BLAKE3` (256-bit key, 192-bit nonce, committing 32-byte tag)

use std::io::{Read, Write};

use blake3::Hasher as Blake3Hasher;
use origin_crypto_sdk::chacha20_blake3::{
    ChaCha20Blake3, NONCE_SIZE as AEAD_NONCE_SIZE, TAG_SIZE as AEAD_TAG_SIZE,
};
use origin_crypto_sdk::kem::hybrid::{
    combine_shared_secrets_v2, X25519NtruCiphertext, X25519NtruHqcCiphertext, X25519NtruHqcKem,
    X25519NtruHqcPublicKey, X25519NtruHqcSecretKey, X25519NtruKem, X25519NtruPublicKey,
    X25519NtruSecretKey, SUITE_X25519_SNTRUP761,
};
use origin_crypto_sdk::pqc::hqc::CT_SIZE as HQC_CT_SIZE;
use origin_crypto_sdk::pqc::ntru_prime::Ciphertext as NtruCiphertext;
use origin_crypto_sdk::pqc::ed448;
use origin_crypto_sdk::pqc::slhdsa::{self, SlhDsa128sPublicKey};
use origin_crypto_sdk::signing::hybrid::{Ed25519Falcon1024, Ed448SlhDsa128s};
use origin_policy::{
    TrustPolicy as PolicyEngine, TrustVerdict, VerificationClaim, SUITE_AEAD_CHACHA20_BLAKE3,
    SUITE_KEM_X25519_SNTRUP761, SUITE_KEM_X25519_SNTRUP761_HQC128, SUITE_SIG_ED25519_FALCON1024,
    SUITE_SIG_ED448_SLH_DSA_128S, SUITE_SIG_SLH_DSA_128F, SUITE_SIG_SLH_DSA_128S,
};
use rand::{CryptoRng, RngCore};
use sha3::{Digest as _, Sha3_256};
use zeroize::Zeroize;

use crate::{
    armor_bytes, dearmor_if_needed, EnvelopeError, LegVerdict, SigningIdentity, FORMAT_VERSION,
    MAGIC, MAX_CONTEXT_BYTES, MAX_LEG_SIG_BYTES,
};

/// Wire kind byte for multi-recipient `SealedPayload` (`OENV` v1).
pub const KIND_SEALED_PAYLOAD: u8 = 0x02;
/// Canonical committing AEAD identifier (`ChaCha20-BLAKE3`).
pub const AEAD_CHACHA20_BLAKE3: u16 = SUITE_AEAD_CHACHA20_BLAKE3;
/// Default streaming chunk size (64 KiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;
/// Maximum permitted chunk size (4 MiB).
pub const MAX_CHUNK_SIZE: u32 = 4 * 1024 * 1024;
/// Maximum recipients per sealed envelope.
pub const MAX_RECIPIENTS: usize = 64;

const KID_LABEL: &[u8] = b"origin-envelope-kid-v1";
const WRAP_AAD_LABEL: &[u8] = b"origin-envelope-wrap-v1";
const CHUNK_AAD_LABEL: &[u8] = b"origin-envelope-chunk-v1";
const SEALED_SIG_LABEL: &[u8] = b"origin-envelope-sealed-v1";

pub(crate) const FLAG_HAS_SENDER_SIG: u8 = 0b0000_0010;
pub(crate) const FLAG_PSK_MIXED: u8 = 0b0000_0100;
const ALLOWED_FLAGS_MASK: u8 = FLAG_HAS_SENDER_SIG | FLAG_PSK_MIXED;
pub(crate) const CHUNK_MORE: u8 = 0x00;
pub(crate) const CHUNK_FINAL: u8 = 0x01;

const MAX_KEM_CT_BYTES: usize = 16 * 1024;
const WRAPPED_CEK_LEN: usize = 32 + AEAD_TAG_SIZE; // 64 bytes

// ── Keys & Options ───────────────────────────────────────────────────────

/// Recipient public key for [`seal`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum RecipientPublicKey {
    /// Suite `0x0001`: `X25519 + sntrup761`.
    X25519Ntru(X25519NtruPublicKey),
    /// Suite `0x0004`: `X25519 + sntrup761 + HQC-128` (post-lattice default).
    X25519NtruHqc(X25519NtruHqcPublicKey),
}

impl RecipientPublicKey {
    /// Wire KEM suite ID (`0x0001` or `0x0004`).
    pub fn suite_id(&self) -> u16 {
        match self {
            Self::X25519Ntru(_) => SUITE_KEM_X25519_SNTRUP761,
            Self::X25519NtruHqc(_) => SUITE_KEM_X25519_SNTRUP761_HQC128,
        }
    }

    /// Canonical wire bytes for this recipient public key.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        match self {
            Self::X25519Ntru(pk) => {
                let mut out = Vec::with_capacity(32 + pk.ntru.len());
                out.extend_from_slice(&pk.x25519);
                out.extend_from_slice(&pk.ntru);
                out
            }
            Self::X25519NtruHqc(pk) => {
                let mut out = Vec::with_capacity(32 + pk.ntru.len() + pk.hqc.len());
                out.extend_from_slice(&pk.x25519);
                out.extend_from_slice(&pk.ntru);
                out.extend_from_slice(&pk.hqc);
                out
            }
        }
    }

    /// Stable 16-byte key identifier (`SHA3-256(KID_LABEL || suite_id || pk_bytes)[..16]`).
    pub fn key_id(&self) -> [u8; 16] {
        compute_key_id(self.suite_id(), &self.to_wire_bytes())
    }
}

/// Recipient secret keypair for [`open`].
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub enum RecipientSecretKey {
    /// Suite `0x0001`: `X25519 + sntrup761`.
    X25519Ntru {
        public: X25519NtruPublicKey,
        secret: X25519NtruSecretKey,
    },
    /// Suite `0x0004`: `X25519 + sntrup761 + HQC-128`.
    X25519NtruHqc {
        public: X25519NtruHqcPublicKey,
        secret: X25519NtruHqcSecretKey,
    },
}

impl std::fmt::Debug for RecipientSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecipientSecretKey")
            .field("suite_id", &self.suite_id())
            .finish_non_exhaustive()
    }
}

impl RecipientSecretKey {
    /// Wire KEM suite ID (`0x0001` or `0x0004`).
    pub fn suite_id(&self) -> u16 {
        match self {
            Self::X25519Ntru { .. } => SUITE_KEM_X25519_SNTRUP761,
            Self::X25519NtruHqc { .. } => SUITE_KEM_X25519_SNTRUP761_HQC128,
        }
    }

    /// Corresponding public key handle.
    pub fn public_key(&self) -> RecipientPublicKey {
        match self {
            Self::X25519Ntru { public, .. } => RecipientPublicKey::X25519Ntru(public.clone()),
            Self::X25519NtruHqc { public, .. } => {
                RecipientPublicKey::X25519NtruHqc(public.clone())
            }
        }
    }

    /// Matching 16-byte key identifier.
    pub fn key_id(&self) -> [u8; 16] {
        self.public_key().key_id()
    }
}

/// Optional sender `SLH-DSA` signing key (`128f` default or `128s` compact).
#[derive(Clone, Copy)]
pub enum ArchivalSignerKey<'a> {
    /// `SLH-DSA-SHAKE-128f` (17,088-byte signature, fast sign).
    Slh128f(&'a slhdsa::SlhDsaPrivateKey),
    /// `SLH-DSA-SHAKE-128s` (7,856-byte signature, compact wire output).
    Slh128s(&'a slhdsa::SlhDsa128sPrivateKey),
    /// `Ed448 + SLH-DSA-SHAKE-128s` zero-lattice hybrid (fixed 7,970-byte output).
    Ed448Slh128s(&'a ed448::SigningKey, &'a slhdsa::SlhDsa128sPrivateKey),
}

/// Optional sender `SLH-DSA` verification key matching [`ArchivalSignerKey`].
#[derive(Debug, Clone)]
pub enum ArchivalVerifierKey {
    /// `SLH-DSA-SHAKE-128f` public key.
    Slh128f(slhdsa::SlhDsaPublicKey),
    /// `SLH-DSA-SHAKE-128s` public key.
    Slh128s(SlhDsa128sPublicKey),
    /// `Ed448 + SLH-DSA-SHAKE-128s` zero-lattice hybrid public keys.
    Ed448Slh128s(ed448::VerifyingKey, SlhDsa128sPublicKey),
}

/// Pinned sender public keys accepted when opening a signed [`SealedPayload`].
#[derive(Debug, Clone)]
pub struct SealedSenderKeys {
    pub ed25519_pk: [u8; 32],
    pub falcon_pk: Vec<u8>,
    pub archival_pk: Option<ArchivalVerifierKey>,
}

impl SealedSenderKeys {
    /// Build verification keys from a `SigningIdentity` (hybrid Ed25519 + Falcon-1024 only).
    pub fn from_identity(identity: &SigningIdentity) -> Self {
        Self {
            ed25519_pk: identity.ed25519_pk(),
            falcon_pk: identity.falcon_pk(),
            archival_pk: None,
        }
    }

    /// Attach an optional archival `SLH-DSA` public key (`128f` or `128s`).
    pub fn with_archival(mut self, pk: ArchivalVerifierKey) -> Self {
        self.archival_pk = Some(pk);
        self
    }
}

/// Configuration for [`seal`].
#[derive(Debug, Clone, Copy)]
pub struct SealOptions<'a> {
    /// Opaque context/AAD bound into the KEM combiner and chunk authentication.
    pub context: &'a [u8],
    /// Optional symmetric pre-shared key mixed into the KEM combiner.
    pub psk: Option<&'a [u8]>,
    /// Plaintext chunk size in bytes (`1..=MAX_CHUNK_SIZE`).
    pub chunk_size: u32,
    /// Wrap output in ASCII armor (`-----BEGIN ORIGIN ENVELOPE-----`).
    pub armor: bool,
}

impl Default for SealOptions<'_> {
    fn default() -> Self {
        Self {
            context: b"",
            psk: None,
            chunk_size: DEFAULT_CHUNK_SIZE,
            armor: false,
        }
    }
}

/// Summary returned by [`seal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedReceipt {
    pub kem_suite_id: u16,
    pub recipient_count: usize,
    pub chunk_count: u64,
    pub ciphertext_sha3_256_hex: String,
    pub ciphertext_blake3_hex: String,
    pub signed: bool,
}

/// Metadata and verified policy verdict returned by [`open`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedMetadata {
    pub kem_suite_id: u16,
    pub aead_id: u16,
    pub verdict: TrustVerdict,
    pub context: Vec<u8>,
    pub sender_verified: bool,
    pub sender_legs: Vec<LegVerdict>,
}

// ── Public seal / open API ───────────────────────────────────────────────

/// Encrypt and optionally sign a stream into an `OENV` v1 `SealedPayload`.
pub fn seal<R: RngCore + CryptoRng>(
    plaintext: &mut impl Read,
    out: &mut impl Write,
    recipients: &[RecipientPublicKey],
    sender: Option<(&SigningIdentity, Option<ArchivalSignerKey<'_>>)>,
    rng: &mut R,
    options: &SealOptions<'_>,
) -> Result<SealedReceipt, EnvelopeError> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(EnvelopeError::Signing(format!(
            "recipient count must be 1..={MAX_RECIPIENTS}"
        )));
    }
    if options.chunk_size == 0 || options.chunk_size > MAX_CHUNK_SIZE {
        return Err(EnvelopeError::Signing(format!(
            "chunk_size must be 1..={MAX_CHUNK_SIZE}"
        )));
    }
    if options.context.len() > MAX_CONTEXT_BYTES {
        return Err(EnvelopeError::Signing("context exceeds 64 KiB".into()));
    }

    let kem_suite_id = recipients[0].suite_id();
    if recipients.iter().any(|r| r.suite_id() != kem_suite_id) {
        return Err(EnvelopeError::Signing(
            "all recipients in an envelope must share one KEM suite".into(),
        ));
    }

    let mut flags = 0u8;
    if sender.is_some() {
        flags |= FLAG_HAS_SENDER_SIG;
    }
    if options.psk.is_some() {
        flags |= FLAG_PSK_MIXED;
    }

    let mut cek = [0u8; 32];
    rng.fill_bytes(&mut cek);
    let mut base_nonce = [0u8; AEAD_NONCE_SIZE];
    rng.fill_bytes(&mut base_nonce);

    let seal_res = (|| -> Result<SealedReceipt, EnvelopeError> {
        let mut header = Vec::new();
        header.extend_from_slice(MAGIC);
        header.push(FORMAT_VERSION);
        header.push(KIND_SEALED_PAYLOAD);
        header.push(flags);
        header.extend_from_slice(&kem_suite_id.to_be_bytes());
        header.extend_from_slice(&AEAD_CHACHA20_BLAKE3.to_be_bytes());
        header.extend_from_slice(&options.chunk_size.to_be_bytes());
        header.extend_from_slice(&base_nonce);
        header.extend_from_slice(&(options.context.len() as u32).to_be_bytes());
        header.extend_from_slice(options.context);
        header.extend_from_slice(&(recipients.len() as u16).to_be_bytes());

        for rec in recipients {
            let key_id = rec.key_id();
            let (kem_ct_bytes, mut wrap_key) =
                encaps_recipient(rec, options.context, options.psk, rng)?;
            let mut wrap_nonce = [0u8; AEAD_NONCE_SIZE];
            rng.fill_bytes(&mut wrap_nonce);
            let wrap_aad = wrap_aad(kem_suite_id, &key_id, &kem_ct_bytes);
            let wrapped_cek = ChaCha20Blake3::encrypt(&wrap_key, &wrap_nonce, &cek, &wrap_aad)
                .map_err(|e| EnvelopeError::Signing(format!("cek wrap failed: {e}")));
            wrap_key.zeroize();
            let wrapped_cek = wrapped_cek?;
            if wrapped_cek.len() != WRAPPED_CEK_LEN {
                return Err(EnvelopeError::Signing(
                    "unexpected wrapped CEK length".into(),
                ));
            }

            header.extend_from_slice(&key_id);
            header.extend_from_slice(&(kem_ct_bytes.len() as u32).to_be_bytes());
            header.extend_from_slice(&kem_ct_bytes);
            header.extend_from_slice(&wrap_nonce);
            header.extend_from_slice(&wrapped_cek);
        }

        let header_hash: [u8; 32] = Sha3_256::digest(&header).into();

        // Stream directly to `out` unless ASCII armor requires buffering.
        let mut armored_buf: Option<Vec<u8>> = if options.armor { Some(Vec::new()) } else { None };
        let mut emit = |bytes: &[u8]| -> Result<(), EnvelopeError> {
            if let Some(buf) = armored_buf.as_mut() {
                buf.extend_from_slice(bytes);
                Ok(())
            } else {
                out.write_all(bytes)
                    .map_err(|e| EnvelopeError::Signing(format!("writing envelope: {e}")))
            }
        };

        emit(&header)?;
        let mut sha3 = Sha3_256::new();
        let mut blake = Blake3Hasher::new();
        sha3.update(&header);
        blake.update(&header);

        let chunk_cap = options.chunk_size as usize;
        let mut chunk_buf = vec![0u8; chunk_cap + 1];
        let mut carry: Option<u8> = None;
        let mut chunk_index: u64 = 0;

        loop {
            let mut filled = 0usize;
            if let Some(byte) = carry.take() {
                chunk_buf[0] = byte;
                filled = 1;
            }
            while filled < chunk_cap + 1 {
                let n = plaintext
                    .read(&mut chunk_buf[filled..chunk_cap + 1])
                    .map_err(|e| EnvelopeError::Signing(format!("reading plaintext: {e}")))?;
                if n == 0 {
                    break;
                }
                filled += n;
            }

            let is_final = filled <= chunk_cap;
            let pt_len = if is_final {
                filled
            } else {
                carry = Some(chunk_buf[chunk_cap]);
                chunk_cap
            };
            let chunk_flag = if is_final { CHUNK_FINAL } else { CHUNK_MORE };

            let chunk_nonce = derive_chunk_nonce(&base_nonce, chunk_index);
            let aad = chunk_aad(&header_hash, chunk_index, chunk_flag);
            let ct = ChaCha20Blake3::encrypt(&cek, &chunk_nonce, &chunk_buf[..pt_len], &aad)
                .map_err(|e| EnvelopeError::Signing(format!("chunk encrypt failed: {e}")))?;

            let mut rec_header = [0u8; 5];
            rec_header[0] = chunk_flag;
            rec_header[1..5].copy_from_slice(&(ct.len() as u32).to_be_bytes());
            emit(&rec_header)?;
            emit(&ct)?;
            sha3.update(rec_header);
            sha3.update(&ct);
            blake.update(&rec_header);
            blake.update(&ct);

            chunk_index += 1;
            if is_final {
                break;
            }
        }
        chunk_buf.zeroize();

        let stream_sha3: [u8; 32] = sha3.finalize().into();
        let stream_blake: [u8; 32] = blake.finalize().into();

        if let Some((signer, archival)) = sender {
            let sig_msg = sealed_signing_message(&header_hash, &stream_sha3, &stream_blake);
            let hybrid = signer
                .bundle
                .try_sign_hybrid(&sig_msg)
                .map_err(|e| EnvelopeError::Signing(format!("hybrid sign: {e:?}")))?;
            let mut hybrid_bytes = Vec::with_capacity(64 + hybrid.falcon_sig.as_bytes().len());
            hybrid_bytes.extend_from_slice(&hybrid.ed25519_sig.to_bytes());
            hybrid_bytes.extend_from_slice(hybrid.falcon_sig.as_bytes());

            let mut legs: Vec<(u16, Vec<u8>)> = vec![(SUITE_SIG_ED25519_FALCON1024, hybrid_bytes)];
            if let Some(arch) = archival {
                match arch {
                    ArchivalSignerKey::Slh128f(sk) => {
                        let sig = slhdsa::sign_hedged(&sig_msg, sk, rng)
                            .map_err(|e| EnvelopeError::Signing(format!("slh-128f sign: {e:?}")))?;
                        legs.push((SUITE_SIG_SLH_DSA_128F, sig));
                    }
                    ArchivalSignerKey::Slh128s(sk) => {
                        let sig = slhdsa::sign_128s_hedged(&sig_msg, sk, rng)
                            .map_err(|e| EnvelopeError::Signing(format!("slh-128s sign: {e:?}")))?;
                        legs.push((SUITE_SIG_SLH_DSA_128S, sig));
                    }
                    ArchivalSignerKey::Ed448Slh128s(ed_sk, slh_sk) => {
                        let sig = Ed448SlhDsa128s::try_sign_hedged(ed_sk, slh_sk, &sig_msg, rng)
                            .map_err(|e| EnvelopeError::Signing(format!("ed448-slh-128s sign: {e:?}")))?;
                        legs.push((SUITE_SIG_ED448_SLH_DSA_128S, sig.to_bytes().to_vec()));
                    }
                }
            }

            let mut trailer = Vec::new();
            trailer.push(legs.len() as u8);
            for (suite, sig) in &legs {
                trailer.extend_from_slice(&suite.to_be_bytes());
                trailer.extend_from_slice(&(sig.len() as u32).to_be_bytes());
                trailer.extend_from_slice(sig);
            }
            emit(&trailer)?;
        }

        if let Some(buf) = armored_buf {
            let armored = armor_bytes(&buf);
            out.write_all(&armored)
                .map_err(|e| EnvelopeError::Signing(format!("writing armored envelope: {e}")))?;
        }

        Ok(SealedReceipt {
            kem_suite_id,
            recipient_count: recipients.len(),
            chunk_count: chunk_index,
            ciphertext_sha3_256_hex: hex::encode(stream_sha3),
            ciphertext_blake3_hex: hex::encode(stream_blake),
            signed: sender.is_some(),
        })
    })();

    cek.zeroize();
    seal_res
}

/// Policy-gated decryption and optional sender verification of an `OENV` v1 `SealedPayload`.
pub fn open(
    ciphertext: &mut impl Read,
    out: &mut impl Write,
    recipient: &RecipientSecretKey,
    psk: Option<&[u8]>,
    expected_sender: Option<&SealedSenderKeys>,
    policy: &PolicyEngine,
    now_unix: u64,
) -> Result<OpenedMetadata, EnvelopeError> {
    let mut input = Vec::new();
    ciphertext
        .read_to_end(&mut input)
        .map_err(|_| EnvelopeError::Malformed)?;
    let raw = dearmor_if_needed(&input)?;

    let parsed = parse_sealed_header(&raw)?;

    if parsed.kem_suite_id != recipient.suite_id() {
        return Err(EnvelopeError::AuthenticationFailed);
    }

    // Policy gate BEFORE asymmetric decapsulation or CEK unwrapping.
    let pre_claim = VerificationClaim {
        kem_suite: Some(parsed.kem_suite_id),
        has_psk: psk.is_some(),
        ..Default::default()
    };
    let mut verdict = policy
        .evaluate(&pre_claim, now_unix)
        .map_err(EnvelopeError::PolicyRefused)?;

    let has_sender_sig = (parsed.flags & FLAG_HAS_SENDER_SIG) != 0;
    if expected_sender.is_some() && !has_sender_sig {
        return Err(EnvelopeError::AuthenticationFailed);
    }

    // Locate recipient entry matching our `key_id` and unwrap CEK.
    let our_kid = recipient.key_id();
    let entry = parsed
        .recipients
        .iter()
        .find(|r| r.key_id == our_kid)
        .ok_or(EnvelopeError::AuthenticationFailed)?;

    let mut cek = unwrap_cek(
        recipient,
        parsed.kem_suite_id,
        &parsed.context,
        psk,
        &entry.key_id,
        entry.kem_ct,
        &entry.wrap_nonce,
        &entry.wrapped_cek,
    )?;

    let open_res = (|| -> Result<OpenedMetadata, EnvelopeError> {
        let header_bytes = &raw[..parsed.chunks_start];
        let header_hash: [u8; 32] = Sha3_256::digest(header_bytes).into();

        let mut sha3 = Sha3_256::new();
        let mut blake = Blake3Hasher::new();
        sha3.update(header_bytes);
        blake.update(header_bytes);

        let mut cur = parsed.chunks_start;
        let mut chunk_index: u64 = 0;
        // Stage plaintext before writing to `out` when a sender signature trailer
        // must also verify before any caller sees decrypted output.
        let mut staged_pt: Option<Vec<u8>> = if has_sender_sig {
            Some(Vec::new())
        } else {
            None
        };

        loop {
            if cur + 5 > raw.len() {
                cek.zeroize();
                return Err(EnvelopeError::Malformed);
            }
            let chunk_flag = raw[cur];
            if chunk_flag != CHUNK_MORE && chunk_flag != CHUNK_FINAL {
                cek.zeroize();
                return Err(EnvelopeError::Malformed);
            }
            let ct_len = u32::from_be_bytes([
                raw[cur + 1],
                raw[cur + 2],
                raw[cur + 3],
                raw[cur + 4],
            ]) as usize;
            let max_ct = parsed.chunk_size as usize + AEAD_TAG_SIZE;
            if ct_len < AEAD_TAG_SIZE || ct_len > max_ct {
                cek.zeroize();
                return Err(EnvelopeError::Malformed);
            }
            if cur + 5 + ct_len > raw.len() {
                cek.zeroize();
                return Err(EnvelopeError::Malformed);
            }
            let rec_header = &raw[cur..cur + 5];
            let ct = &raw[cur + 5..cur + 5 + ct_len];
            cur += 5 + ct_len;

            sha3.update(rec_header);
            sha3.update(ct);
            blake.update(rec_header);
            blake.update(ct);

            let chunk_nonce = derive_chunk_nonce(&parsed.base_nonce, chunk_index);
            let aad = chunk_aad(&header_hash, chunk_index, chunk_flag);
            let mut pt = ChaCha20Blake3::decrypt(&cek, &chunk_nonce, ct, &aad)
                .map_err(|_| EnvelopeError::AuthenticationFailed)?;

            if let Some(buf) = staged_pt.as_mut() {
                buf.extend_from_slice(&pt);
            } else {
                out.write_all(&pt)
                    .map_err(|_| EnvelopeError::AuthenticationFailed)?;
            }
            pt.zeroize();

            chunk_index += 1;
            if chunk_flag == CHUNK_FINAL {
                break;
            }
        }

        cek.zeroize();

        let stream_sha3: [u8; 32] = sha3.finalize().into();
        let stream_blake: [u8; 32] = blake.finalize().into();

        let mut sender_legs = Vec::new();
        let mut sender_verified = false;

        if has_sender_sig {
            let parsed_sigs = parse_signature_trailer(&raw, cur)?;
            let sig_suites: Vec<u16> = parsed_sigs.iter().map(|(s, _)| *s).collect();

            // Re-evaluate combined KEM + signature suites against policy before verifying sigs.
            let full_claim = VerificationClaim {
                kem_suite: Some(parsed.kem_suite_id),
                signature_suites: sig_suites,
                has_psk: psk.is_some(),
                ..Default::default()
            };
            verdict = policy
                .evaluate(&full_claim, now_unix)
                .map_err(EnvelopeError::PolicyRefused)?;

            if let Some(sender_pks) = expected_sender {
                let sig_msg = sealed_signing_message(&header_hash, &stream_sha3, &stream_blake);
                for (suite, sig) in parsed_sigs {
                    let leg = verify_sealed_leg(suite, sig, &sig_msg, sender_pks)?;
                    sender_legs.push(leg);
                }
                sender_verified = true;
            }
        } else if cur != raw.len() {
            return Err(EnvelopeError::Malformed);
        }

        if let Some(mut buf) = staged_pt {
            let write_res = out.write_all(&buf);
            buf.zeroize();
            write_res.map_err(|_| EnvelopeError::AuthenticationFailed)?;
        }

        Ok(OpenedMetadata {
            kem_suite_id: parsed.kem_suite_id,
            aead_id: parsed.aead_id,
            verdict,
            context: parsed.context,
            sender_verified,
            sender_legs,
        })
    })();

    cek.zeroize();
    open_res
}

// ── Internal Wire & Crypto Helpers ───────────────────────────────────────

pub(crate) struct ParsedRecipient<'a> {
    pub(crate) key_id: [u8; 16],
    pub(crate) kem_ct: &'a [u8],
    pub(crate) wrap_nonce: [u8; AEAD_NONCE_SIZE],
    pub(crate) wrapped_cek: [u8; WRAPPED_CEK_LEN],
}

pub(crate) struct ParsedHeader<'a> {
    pub(crate) flags: u8,
    pub(crate) kem_suite_id: u16,
    pub(crate) aead_id: u16,
    pub(crate) chunk_size: u32,
    pub(crate) base_nonce: [u8; AEAD_NONCE_SIZE],
    pub(crate) context: Vec<u8>,
    pub(crate) recipients: Vec<ParsedRecipient<'a>>,
    pub(crate) chunks_start: usize,
}

fn parse_signature_trailer(raw: &[u8], mut cur: usize) -> Result<Vec<(u16, &[u8])>, EnvelopeError> {
    if cur >= raw.len() {
        return Err(EnvelopeError::Malformed);
    }
    let leg_count = raw[cur] as usize;
    cur += 1;
    if !(1..=2).contains(&leg_count) {
        return Err(EnvelopeError::Malformed);
    }
    let mut legs = Vec::with_capacity(leg_count);
    for _ in 0..leg_count {
        if cur + 6 > raw.len() {
            return Err(EnvelopeError::Malformed);
        }
        let suite = u16::from_be_bytes([raw[cur], raw[cur + 1]]);
        let sig_len =
            u32::from_be_bytes([raw[cur + 2], raw[cur + 3], raw[cur + 4], raw[cur + 5]]) as usize;
        if sig_len == 0 || sig_len > MAX_LEG_SIG_BYTES || cur + 6 + sig_len > raw.len() {
            return Err(EnvelopeError::Malformed);
        }
        cur += 6;
        legs.push((suite, &raw[cur..cur + sig_len]));
        cur += sig_len;
    }
    if cur != raw.len() {
        return Err(EnvelopeError::Malformed);
    }
    Ok(legs)
}

/// Inspect structural metadata of a `SealedPayload` (`kind = 0x02`) without any secret key.
pub(crate) fn inspect_sealed_bytes(
    raw: &[u8],
    armored: bool,
) -> Result<crate::EnvelopeInspection, EnvelopeError> {
    let parsed = parse_sealed_header(raw)?;
    let has_sender_sig = (parsed.flags & FLAG_HAS_SENDER_SIG) != 0;
    let has_psk = (parsed.flags & FLAG_PSK_MIXED) != 0;

    let mut cur = parsed.chunks_start;
    let max_ct = parsed.chunk_size as usize + AEAD_TAG_SIZE;
    loop {
        if cur + 5 > raw.len() {
            return Err(EnvelopeError::Malformed);
        }
        let chunk_flag = raw[cur];
        if chunk_flag != CHUNK_MORE && chunk_flag != CHUNK_FINAL {
            return Err(EnvelopeError::Malformed);
        }
        let ct_len = u32::from_be_bytes([raw[cur + 1], raw[cur + 2], raw[cur + 3], raw[cur + 4]])
            as usize;
        if ct_len < AEAD_TAG_SIZE || ct_len > max_ct || cur + 5 + ct_len > raw.len() {
            return Err(EnvelopeError::Malformed);
        }
        cur += 5 + ct_len;
        if chunk_flag == CHUNK_FINAL {
            break;
        }
    }

    let signature_suites = if has_sender_sig {
        parse_signature_trailer(raw, cur)?
            .into_iter()
            .map(|(suite, _)| suite)
            .collect()
    } else if cur != raw.len() {
        return Err(EnvelopeError::Malformed);
    } else {
        Vec::new()
    };

    Ok(crate::EnvelopeInspection {
        format_version: FORMAT_VERSION,
        kind: crate::EnvelopeKind::SealedPayload,
        armored,
        kem_suite_id: Some(parsed.kem_suite_id),
        aead_id: Some(parsed.aead_id),
        recipient_key_ids: parsed.recipients.iter().map(|r| r.key_id).collect(),
        has_psk,
        has_sender_sig,
        signature_suites,
        context: parsed.context,
        chunk_size: Some(parsed.chunk_size),
    })
}

pub(crate) fn parse_sealed_header<'a>(raw: &'a [u8]) -> Result<ParsedHeader<'a>, EnvelopeError> {
    // 43 bytes minimum up through context_len
    if raw.len() < 4 || &raw[..4] != MAGIC {
        return Err(EnvelopeError::BadMagic);
    }
    if raw.len() < 45 {
        return Err(EnvelopeError::Malformed);
    }
    let version = raw[4];
    if version != FORMAT_VERSION {
        return Err(EnvelopeError::UnsupportedVersion(version));
    }
    let kind = raw[5];
    if kind != KIND_SEALED_PAYLOAD {
        return Err(EnvelopeError::Malformed);
    }
    let flags = raw[6];
    if (flags & !ALLOWED_FLAGS_MASK) != 0 {
        return Err(EnvelopeError::Malformed);
    }
    let kem_suite_id = u16::from_be_bytes([raw[7], raw[8]]);
    let aead_id = u16::from_be_bytes([raw[9], raw[10]]);
    if aead_id != AEAD_CHACHA20_BLAKE3 {
        return Err(EnvelopeError::Malformed);
    }
    let chunk_size = u32::from_be_bytes([raw[11], raw[12], raw[13], raw[14]]);
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(EnvelopeError::Malformed);
    }
    let mut base_nonce = [0u8; AEAD_NONCE_SIZE];
    base_nonce.copy_from_slice(&raw[15..39]);

    let ctx_len = u32::from_be_bytes([raw[39], raw[40], raw[41], raw[42]]) as usize;
    if ctx_len > MAX_CONTEXT_BYTES || 43 + ctx_len + 2 > raw.len() {
        return Err(EnvelopeError::Malformed);
    }
    let mut cur = 43usize;
    let context = raw[cur..cur + ctx_len].to_vec();
    cur += ctx_len;

    let recipient_count = u16::from_be_bytes([raw[cur], raw[cur + 1]]) as usize;
    cur += 2;
    if recipient_count == 0 || recipient_count > MAX_RECIPIENTS {
        return Err(EnvelopeError::Malformed);
    }

    let mut recipients = Vec::with_capacity(recipient_count);
    for _ in 0..recipient_count {
        if cur + 20 > raw.len() {
            return Err(EnvelopeError::Malformed);
        }
        let mut key_id = [0u8; 16];
        key_id.copy_from_slice(&raw[cur..cur + 16]);
        let kem_ct_len =
            u32::from_be_bytes([raw[cur + 16], raw[cur + 17], raw[cur + 18], raw[cur + 19]])
                as usize;
        cur += 20;
        if kem_ct_len == 0
            || kem_ct_len > MAX_KEM_CT_BYTES
            || cur + kem_ct_len + AEAD_NONCE_SIZE + WRAPPED_CEK_LEN > raw.len()
        {
            return Err(EnvelopeError::Malformed);
        }
        let kem_ct = &raw[cur..cur + kem_ct_len];
        cur += kem_ct_len;

        let mut wrap_nonce = [0u8; AEAD_NONCE_SIZE];
        wrap_nonce.copy_from_slice(&raw[cur..cur + AEAD_NONCE_SIZE]);
        cur += AEAD_NONCE_SIZE;

        let mut wrapped_cek = [0u8; WRAPPED_CEK_LEN];
        wrapped_cek.copy_from_slice(&raw[cur..cur + WRAPPED_CEK_LEN]);
        cur += WRAPPED_CEK_LEN;

        recipients.push(ParsedRecipient {
            key_id,
            kem_ct,
            wrap_nonce,
            wrapped_cek,
        });
    }

    Ok(ParsedHeader {
        flags,
        kem_suite_id,
        aead_id,
        chunk_size,
        base_nonce,
        context,
        recipients,
        chunks_start: cur,
    })
}

fn encaps_recipient<R: RngCore + CryptoRng>(
    rec: &RecipientPublicKey,
    context: &[u8],
    psk: Option<&[u8]>,
    rng: &mut R,
) -> Result<(Vec<u8>, [u8; 32]), EnvelopeError> {
    match rec {
        RecipientPublicKey::X25519Ntru(pk) => {
            let (ct, mut ss) = X25519NtruKem::encapsulate(pk, rng)
                .map_err(|e| EnvelopeError::Signing(format!("kem 0x0001 encap: {e}")))?;
            let mut ct_bytes = Vec::with_capacity(32 + ct.ntru.len());
            ct_bytes.extend_from_slice(&ct.x25519);
            ct_bytes.extend_from_slice(&ct.ntru);
            let pk_bytes = rec.to_wire_bytes();
            let mut wrap_key = [0u8; 32];
            let res = combine_shared_secrets_v2(
                SUITE_X25519_SNTRUP761,
                context,
                &[&pk_bytes],
                &[&ct_bytes],
                &[&ss],
                psk,
                &mut wrap_key,
            );
            ss.zeroize();
            res.map_err(|e| EnvelopeError::Signing(format!("kem combiner v2: {e}")))?;
            Ok((ct_bytes, wrap_key))
        }
        RecipientPublicKey::X25519NtruHqc(pk) => {
            let (ct, wrap_key) = X25519NtruHqcKem::encapsulate_with_psk(pk, context, psk, rng)
                .map_err(|e| EnvelopeError::Signing(format!("kem 0x0004 encap: {e}")))?;
            let mut ct_bytes = Vec::with_capacity(32 + ct.ntru.len() + ct.hqc.len());
            ct_bytes.extend_from_slice(&ct.x25519);
            ct_bytes.extend_from_slice(&ct.ntru);
            ct_bytes.extend_from_slice(&ct.hqc);
            Ok((ct_bytes, wrap_key))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn unwrap_cek(
    recipient: &RecipientSecretKey,
    suite_id: u16,
    context: &[u8],
    psk: Option<&[u8]>,
    key_id: &[u8; 16],
    kem_ct: &[u8],
    wrap_nonce: &[u8; AEAD_NONCE_SIZE],
    wrapped_cek: &[u8; WRAPPED_CEK_LEN],
) -> Result<[u8; 32], EnvelopeError> {
    let mut wrap_key = match recipient {
        RecipientSecretKey::X25519Ntru { secret, .. } => {
            if kem_ct.len() != 32 + 1039 {
                return Err(EnvelopeError::AuthenticationFailed);
            }
            let mut x = [0u8; 32];
            x.copy_from_slice(&kem_ct[..32]);
            let ntru: NtruCiphertext = kem_ct[32..]
                .try_into()
                .map_err(|_| EnvelopeError::AuthenticationFailed)?;
            let ct = X25519NtruCiphertext { x25519: x, ntru };
            let mut ss = X25519NtruKem::decapsulate(secret, &ct)
                .map_err(|_| EnvelopeError::AuthenticationFailed)?;
            let pk_bytes = recipient.public_key().to_wire_bytes();
            let mut out_key = [0u8; 32];
            let res = combine_shared_secrets_v2(
                SUITE_X25519_SNTRUP761,
                context,
                &[&pk_bytes],
                &[kem_ct],
                &[&ss],
                psk,
                &mut out_key,
            );
            ss.zeroize();
            res.map_err(|_| EnvelopeError::AuthenticationFailed)?;
            out_key
        }
        RecipientSecretKey::X25519NtruHqc { secret, .. } => {
            if kem_ct.len() != 32 + 1039 + HQC_CT_SIZE {
                return Err(EnvelopeError::AuthenticationFailed);
            }
            let mut x = [0u8; 32];
            x.copy_from_slice(&kem_ct[..32]);
            let ntru: NtruCiphertext = kem_ct[32..32 + 1039]
                .try_into()
                .map_err(|_| EnvelopeError::AuthenticationFailed)?;
            let mut hqc = [0u8; HQC_CT_SIZE];
            hqc.copy_from_slice(&kem_ct[32 + 1039..]);
            let ct = X25519NtruHqcCiphertext {
                x25519: x,
                ntru,
                hqc,
            };
            X25519NtruHqcKem::decapsulate_with_psk(secret, &ct, context, psk)
                .map_err(|_| EnvelopeError::AuthenticationFailed)?
        }
    };

    let aad = wrap_aad(suite_id, key_id, kem_ct);
    let cek_res = ChaCha20Blake3::decrypt(&wrap_key, wrap_nonce, wrapped_cek, &aad);
    wrap_key.zeroize();

    let mut cek_vec = cek_res.map_err(|_| EnvelopeError::AuthenticationFailed)?;
    if cek_vec.len() != 32 {
        cek_vec.zeroize();
        return Err(EnvelopeError::AuthenticationFailed);
    }
    let mut cek = [0u8; 32];
    cek.copy_from_slice(&cek_vec);
    cek_vec.zeroize();
    Ok(cek)
}

fn verify_sealed_leg(
    suite: u16,
    sig: &[u8],
    sig_msg: &[u8],
    sender_pks: &SealedSenderKeys,
) -> Result<LegVerdict, EnvelopeError> {
    let ok = match suite {
        SUITE_SIG_ED25519_FALCON1024 => {
            if sig.len() <= 64 {
                false
            } else {
                let mut ed = [0u8; 64];
                ed.copy_from_slice(&sig[..64]);
                match (
                    origin_crypto_sdk::Ed25519VerifyingKey::from_bytes(&sender_pks.ed25519_pk),
                    origin_crypto_sdk::pqc::falcon1024::FalconSignature::from_bytes(&sig[64..]),
                    origin_crypto_sdk::pqc::falcon1024::FalconPublicKey::from_bytes(
                        &sender_pks.falcon_pk,
                    ),
                ) {
                    (Ok(vk), Ok(fs), Ok(fpk)) => Ed25519Falcon1024::verify(
                        &vk,
                        &fpk,
                        sig_msg,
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
        SUITE_SIG_SLH_DSA_128F => match &sender_pks.archival_pk {
            Some(ArchivalVerifierKey::Slh128f(pk)) => slhdsa::verify(sig_msg, sig, pk).is_ok(),
            _ => false,
        },
        SUITE_SIG_SLH_DSA_128S => match &sender_pks.archival_pk {
            Some(ArchivalVerifierKey::Slh128s(pk)) => {
                slhdsa::verify_128s(sig_msg, sig, pk).is_ok()
            }
            _ => false,
        },
        SUITE_SIG_ED448_SLH_DSA_128S => match &sender_pks.archival_pk {
            Some(ArchivalVerifierKey::Ed448Slh128s(ed_pk, slh_pk)) => {
                Ed448SlhDsa128s::from_bytes(sig)
                    .ok()
                    .is_some_and(|hybrid| Ed448SlhDsa128s::verify(ed_pk, slh_pk, sig_msg, &hybrid).is_ok())
            }
            _ => false,
        },
        _ => return Err(EnvelopeError::PolicyRefused(
            origin_policy::PolicyViolation::UnsupportedAlgorithm(suite),
        )),
    };
    if !ok {
        return Err(EnvelopeError::AuthenticationFailed);
    }
    Ok(match suite {
        SUITE_SIG_ED25519_FALCON1024 => LegVerdict::Ed25519Falcon1024,
        SUITE_SIG_ED448_SLH_DSA_128S => LegVerdict::Ed448SlhDsa128s,
        _ => LegVerdict::SlhDsa,
    })
}

fn compute_key_id(suite_id: u16, wire_pk: &[u8]) -> [u8; 16] {
    let mut h = Sha3_256::new();
    h.update(KID_LABEL);
    h.update(suite_id.to_be_bytes());
    h.update(wire_pk);
    let d: [u8; 32] = h.finalize().into();
    let mut kid = [0u8; 16];
    kid.copy_from_slice(&d[..16]);
    kid
}

fn wrap_aad(suite_id: u16, key_id: &[u8; 16], kem_ct: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WRAP_AAD_LABEL.len() + 2 + 16 + 4 + kem_ct.len());
    aad.extend_from_slice(WRAP_AAD_LABEL);
    aad.extend_from_slice(&suite_id.to_be_bytes());
    aad.extend_from_slice(key_id);
    aad.extend_from_slice(&(kem_ct.len() as u32).to_be_bytes());
    aad.extend_from_slice(kem_ct);
    aad
}

fn derive_chunk_nonce(base_nonce: &[u8; AEAD_NONCE_SIZE], chunk_index: u64) -> [u8; AEAD_NONCE_SIZE] {
    let mut nonce = *base_nonce;
    let idx = chunk_index.to_be_bytes();
    for i in 0..8 {
        nonce[16 + i] ^= idx[i];
    }
    nonce
}

fn chunk_aad(header_hash: &[u8; 32], chunk_index: u64, chunk_flag: u8) -> Vec<u8> {
    let mut aad = Vec::with_capacity(CHUNK_AAD_LABEL.len() + 32 + 8 + 1);
    aad.extend_from_slice(CHUNK_AAD_LABEL);
    aad.extend_from_slice(header_hash);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(chunk_flag);
    aad
}

fn sealed_signing_message(
    header_hash: &[u8; 32],
    stream_sha3: &[u8; 32],
    stream_blake: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SEALED_SIG_LABEL.len() + 96);
    msg.extend_from_slice(SEALED_SIG_LABEL);
    msg.extend_from_slice(header_hash);
    msg.extend_from_slice(stream_sha3);
    msg.extend_from_slice(stream_blake);
    msg
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use origin_policy::{CryptoFamily, PolicyViolation as EngineViolation};
    use proptest::prelude::*;
    use rand::SeedableRng;

    fn rng(seed_byte: u8) -> rand::rngs::StdRng {
        rand::rngs::StdRng::from_seed([seed_byte; 32])
    }

    fn keypair_0004(tag: u8) -> (RecipientPublicKey, RecipientSecretKey) {
        let (pk, sk) = X25519NtruHqcKem::generate_keypair_from_seed(&[tag; 32]).unwrap();
        (
            RecipientPublicKey::X25519NtruHqc(pk.clone()),
            RecipientSecretKey::X25519NtruHqc {
                public: pk,
                secret: sk,
            },
        )
    }

    fn keypair_0001(tag: u8) -> (RecipientPublicKey, RecipientSecretKey) {
        let (pk, sk) = X25519NtruKem::generate_keypair_from_seed(&[tag; 32]).unwrap();
        (
            RecipientPublicKey::X25519Ntru(pk.clone()),
            RecipientSecretKey::X25519Ntru {
                public: pk,
                secret: sk,
            },
        )
    }

    #[test]
    fn seal_open_suite_0004_multi_recipient_psk_and_sender_sig() {
        let (pk1, sk1) = keypair_0004(1);
        let (pk2, sk2) = keypair_0004(2);
        let (pk3, sk3) = keypair_0004(3);
        let (_other_pk, other_sk) = keypair_0004(99);

        let sender_id = SigningIdentity::from_seed(&[10u8; 32], "seal-sender").unwrap();
        let (slh_pk, slh_sk) = slhdsa::generate_keypair_128s_from_seed(&[11u8; 32]).unwrap();
        let expected_sender = SealedSenderKeys::from_identity(&sender_id)
            .with_archival(ArchivalVerifierKey::Slh128s(slh_pk));

        let plaintext = b"Confidential Post-Lattice Migration Payload Across 3 KEMs + 3 Sig Families";
        let mut sealed = Vec::new();
        let opts = SealOptions {
            context: b"origin/seal/v1/doc",
            psk: Some(b"team-shared-psk-001"),
            chunk_size: 24,
            armor: true,
        };
        let receipt = seal(
            &mut std::io::Cursor::new(plaintext),
            &mut sealed,
            &[pk1, pk2, pk3],
            Some((&sender_id, Some(ArchivalSignerKey::Slh128s(&slh_sk)))),
            &mut rng(7),
            &opts,
        )
        .unwrap();
        assert_eq!(receipt.kem_suite_id, SUITE_KEM_X25519_SNTRUP761_HQC128);
        assert_eq!(receipt.recipient_count, 3);
        assert!(receipt.chunk_count >= 3);
        assert!(receipt.signed);

        // CRLF / whitespace drift must canonicalize away on armor
        let text = String::from_utf8(sealed).unwrap().replace('\n', "\r\n  \r\n");

        for sk in [&sk1, &sk2, &sk3] {
            let mut out = Vec::new();
            let md = open(
                &mut std::io::Cursor::new(text.as_bytes()),
                &mut out,
                sk,
                Some(b"team-shared-psk-001"),
                Some(&expected_sender),
                &PolicyEngine::post_lattice_confidentiality(),
                1_700_000_000,
            )
            .unwrap();
            assert_eq!(out, plaintext);
            assert!(md.sender_verified);
            assert_eq!(md.sender_legs.len(), 2);
            assert!(md.verdict.families.contains(&CryptoFamily::CodeBased));
            assert!(md.verdict.families.contains(&CryptoFamily::HashBased));
            assert!(md.verdict.families.contains(&CryptoFamily::SymmetricPsk));
        }

        // Wrong recipient fails closed
        let mut out = Vec::new();
        assert_eq!(
            open(
                &mut std::io::Cursor::new(text.as_bytes()),
                &mut out,
                &other_sk,
                Some(b"team-shared-psk-001"),
                Some(&expected_sender),
                &PolicyEngine::post_lattice_confidentiality(),
                1_700_000_000,
            )
            .unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );

        // Wrong PSK fails closed
        let mut out = Vec::new();
        assert_eq!(
            open(
                &mut std::io::Cursor::new(text.as_bytes()),
                &mut out,
                &sk1,
                Some(b"wrong-psk"),
                Some(&expected_sender),
                &PolicyEngine::post_lattice_confidentiality(),
                1_700_000_000,
            )
            .unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );
    }

    #[test]
    fn policy_rejects_suite_0001_under_post_lattice_profile() {
        let (pk, sk) = keypair_0001(5);
        let mut sealed = Vec::new();
        seal(
            &mut std::io::Cursor::new(b"lattice-only-kem"),
            &mut sealed,
            &[pk],
            None,
            &mut rng(9),
            &SealOptions::default(),
        )
        .unwrap();

        let mut out = Vec::new();
        let err = open(
            &mut std::io::Cursor::new(&sealed),
            &mut out,
            &sk,
            None,
            None,
            &PolicyEngine::post_lattice_confidentiality(),
            0,
        )
        .unwrap_err();
        assert_eq!(
            err,
            EnvelopeError::PolicyRefused(EngineViolation::MissingRequiredFamily(
                CryptoFamily::CodeBased
            ))
        );

        // TierAHybrid accepts Suite 0x0001 cleanly
        let mut out_ok = Vec::new();
        let md = open(
            &mut std::io::Cursor::new(&sealed),
            &mut out_ok,
            &sk,
            None,
            None,
            &PolicyEngine::tier_a_hybrid(),
            0,
        )
        .unwrap();
        assert_eq!(out_ok, b"lattice-only-kem");
        assert_eq!(md.kem_suite_id, SUITE_KEM_X25519_SNTRUP761);
    }

    #[test]
    fn empty_plaintext_exact_chunk_boundary_and_tamper_detection() {
        let (pk, sk) = keypair_0004(12);
        for msg in [b"".as_slice(), b"exact16bytechunk", b"exact16bytechunk+"].iter() {
            let mut sealed = Vec::new();
            let opts = SealOptions {
                chunk_size: 16,
                ..Default::default()
            };
            seal(
                &mut std::io::Cursor::new(msg),
                &mut sealed,
                std::slice::from_ref(&pk),
                None,
                &mut rng(3),
                &opts,
            )
            .unwrap();

            let mut out = Vec::new();
            open(
                &mut std::io::Cursor::new(&sealed),
                &mut out,
                &sk,
                None,
                None,
                &PolicyEngine::post_lattice_confidentiality(),
                0,
            )
            .unwrap();
            assert_eq!(out.as_slice(), *msg);

            // Corrupt final byte (ciphertext or tag) -> must reject, never succeed
            let mut corrupted = sealed.clone();
            let last = corrupted.len() - 1;
            corrupted[last] ^= 0x01;
            let mut bad_out = Vec::new();
            assert!(open(
                &mut std::io::Cursor::new(&corrupted),
                &mut bad_out,
                &sk,
                None,
                None,
                &PolicyEngine::post_lattice_confidentiality(),
                0,
            )
            .is_err());
        }
    }

    fn ed448_test_key(tag: u8) -> ed448::SigningKey {
        let mut bytes = [0u8; 57];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = tag ^ (i as u8);
        }
        ed448::SigningKey::from_bytes(&bytes).unwrap()
    }

    #[test]
    #[ignore = "debug-profile hedged SLH-DSA-128s signing is minutes-scale; the detached zero-lattice path is covered in fast tests"]
    fn seal_open_with_zero_lattice_archival_sender_leg() {
        let (pk, sk) = keypair_0001(31);
        let sender_id = SigningIdentity::from_seed(&[32u8; 32], "seal-zero-lattice").unwrap();
        let ed_sk = ed448_test_key(0x33);
        let (slh_pk, slh_sk) = slhdsa::generate_keypair_128s_from_seed(&[34u8; 32]).unwrap();
        let expected_sender = SealedSenderKeys::from_identity(&sender_id).with_archival(
            ArchivalVerifierKey::Ed448Slh128s(ed_sk.verifying_key(), slh_pk),
        );

        let plaintext = b"sealed payload with zero-lattice archival sender proof";
        let mut sealed = Vec::new();
        seal(
            &mut std::io::Cursor::new(plaintext),
            &mut sealed,
            &[pk],
            Some((&sender_id, Some(ArchivalSignerKey::Ed448Slh128s(&ed_sk, &slh_sk)))),
            &mut rng(35),
            &SealOptions { armor: false, ..Default::default() },
        )
        .unwrap();

        let info = crate::inspect(&sealed).unwrap();
        assert_eq!(
            info.signature_suites,
            vec![SUITE_SIG_ED25519_FALCON1024, SUITE_SIG_ED448_SLH_DSA_128S]
        );

        let mut out = Vec::new();
        let md = open(
            &mut std::io::Cursor::new(&sealed),
            &mut out,
            &sk,
            None,
            Some(&expected_sender),
            &PolicyEngine::tier_a_hybrid(),
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(out, plaintext);
        assert!(md.sender_verified);
        assert_eq!(
            md.sender_legs,
            vec![LegVerdict::Ed25519Falcon1024, LegVerdict::Ed448SlhDsa128s]
        );
    }

    proptest! {
        #[test]
        fn proptest_seal_open_roundtrip_and_truncation_rejection(
            payload in proptest::collection::vec(any::<u8>(), 0..512),
            chunk_size in 1u32..128,
            cut in 1usize..32,
        ) {
            let (pk, sk) = keypair_0004(21);
            let mut sealed = Vec::new();
            let opts = SealOptions {
                context: b"proptest-ctx",
                psk: None,
                chunk_size,
                armor: false,
            };
            seal(
                &mut std::io::Cursor::new(&payload),
                &mut sealed,
                &[pk],
                None,
                &mut rng(15),
                &opts,
            ).unwrap();

            let mut out = Vec::new();
            open(
                &mut std::io::Cursor::new(&sealed),
                &mut out,
                &sk,
                None,
                None,
                &PolicyEngine::post_lattice_confidentiality(),
                0,
            ).unwrap();
            prop_assert_eq!(out, payload);

            // Truncating anywhere must fail closed
            let trunc_len = sealed.len().saturating_sub(cut);
            let mut bad = Vec::new();
            prop_assert!(open(
                &mut std::io::Cursor::new(&sealed[..trunc_len]),
                &mut bad,
                &sk,
                None,
                None,
                &PolicyEngine::post_lattice_confidentiality(),
                0,
            ).is_err());
        }
    }
}
