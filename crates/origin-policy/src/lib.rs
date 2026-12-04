// SPDX-License-Identifier: Apache-2.0

//! # origin-policy
//!
//! Pure, zero-I/O cryptographic policy engine for the Origin Post-RSA stack.
//!
//! One strength-lattice and evidence-tier table governs `origin-envelope`,
//! `origin-identity`, `origin-notary`, `origin-web`, `arca`, `vallum`, and
//! `origin-cbom` in lockstep. Every decision takes immutable claims and an
//! explicit Unix timestamp, failing closed on any unknown algorithm suite ID.

use std::fmt;

// ── Canonical wire suite IDs (aligned with origin-crypto-sdk) ───────────

/// Ed25519 + Falcon-1024 hybrid signature (`AlgorithmId::Ed25519Falcon1024`).
pub const SUITE_SIG_ED25519_FALCON1024: u16 = 0x0501;
/// Ed25519 + Falcon-512 hybrid signature (`AlgorithmId::Ed25519Falcon512`).
/// Deprecated for archival signatures (`Falcon-512` is NIST Level 1 / ~128-bit).
pub const SUITE_SIG_ED25519_FALCON512: u16 = 0x0502;
/// Falcon-512 standalone signature (`AlgorithmId::Falcon512`).
/// Deprecated for archival signatures.
pub const SUITE_SIG_FALCON512: u16 = 0x0403;
/// SLH-DSA-SHAKE-128f hash-based signature (`AlgorithmId::SlhDsa`, 17,088 B).
pub const SUITE_SIG_SLH_DSA_128F: u16 = 0x0405;
/// SLH-DSA-SHAKE-128s compact hash-based signature (`AlgorithmId::SlhDsa128s`, 7,856 B).
pub const SUITE_SIG_SLH_DSA_128S: u16 = 0x0407;
/// Ed448 + SLH-DSA-SHAKE-128s zero-lattice hybrid signature
/// (`AlgorithmId::Ed448SlhDsa128s`, fixed 7,970 B).
pub const SUITE_SIG_ED448_SLH_DSA_128S: u16 = 0x0507;

/// X25519 + sntrup761 hybrid KEM (`kem::hybrid::SUITE_X25519_SNTRUP761`).
pub const SUITE_KEM_X25519_SNTRUP761: u16 = 0x0001;
/// X25519 + ML-KEM-768 hybrid KEM (`kem::hybrid::SUITE_X25519_MLKEM768`).
pub const SUITE_KEM_X25519_MLKEM768: u16 = 0x0002;
/// X25519 + sntrup761 + ML-KEM-768 tri-hybrid KEM (`kem::hybrid::SUITE_X25519_SNTRUP761_MLKEM768`).
pub const SUITE_KEM_X25519_SNTRUP761_MLKEM768: u16 = 0x0003;
/// X25519 + sntrup761 + HQC-128 post-lattice KEM (`kem::hybrid::SUITE_X25519_SNTRUP761_HQC128`).
pub const SUITE_KEM_X25519_SNTRUP761_HQC128: u16 = 0x0004;

/// ChaCha20-BLAKE3 committing AEAD (`AlgorithmId::ChaCha20Blake3`).
pub const SUITE_AEAD_CHACHA20_BLAKE3: u16 = 0x0103;

// ── Domain Vocabulary ────────────────────────────────────────────────────

/// Independent mathematical foundations tracked for anti-monoculture enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CryptoFamily {
    /// Classical elliptic-curve Diffie-Hellman / EdDSA (Ed25519, X25519).
    ClassicalEcc,
    /// Power-of-two cyclotomic structured lattice (Falcon, ML-KEM, ML-DSA).
    StructuredLattice,
    /// Non-cyclotomic NTRU lattice (`sntrup761` over Z_q[x]/(x^761-x-1)).
    NonCyclotomicLattice,
    /// Quasi-cyclic error-correcting code syndrome decoding (`HQC-128`).
    CodeBased,
    /// Stateless hash-based Merkle hyper-tree signatures (`SLH-DSA`).
    HashBased,
    /// Symmetric pre-shared key mixed into the KEM combiner.
    SymmetricPsk,
}

impl fmt::Display for CryptoFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::ClassicalEcc => "classical ECC",
            Self::StructuredLattice => "structured lattice",
            Self::NonCyclotomicLattice => "non-cyclotomic lattice",
            Self::CodeBased => "code-based (HQC)",
            Self::HashBased => "hash-based (SLH-DSA)",
            Self::SymmetricPsk => "symmetric PSK",
        };
        f.write_str(name)
    }
}

/// Implementation/composition assurance tier per SDK `STABILITY.md` & `AUDIT_PACKAGE.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceTier {
    /// Novel composition or unreviewed primitive implementation.
    TierC = 0,
    /// Audited upstream crates composed under SDK combiners awaiting Phase-1 review.
    TierB = 1,
    /// Independently audited upstream + composition core.
    TierA = 2,
}

impl fmt::Display for EvidenceTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TierC => f.write_str("Tier C (experimental)"),
            Self::TierB => f.write_str("Tier B (audited components, unreviewed composition)"),
            Self::TierA => f.write_str("Tier A (independently audited)"),
        }
    }
}

/// Structural policy refusals evaluated *before* trusting cryptographic material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyViolation {
    /// Suite ID not recognized by this policy version — always fails closed.
    UnsupportedAlgorithm(u16),
    /// Recognized suite explicitly deprecated for long-lived / archival use (e.g. Falcon-512).
    DeprecatedAlgorithm(u16),
    /// Policy requires an independent mathematical family absent from the claim.
    MissingRequiredFamily(CryptoFamily),
    /// Claimed suites do not meet the required evidence tier floor.
    InsufficientEvidenceTier {
        required: EvidenceTier,
        actual: EvidenceTier,
    },
    /// Artifact timestamp has passed its expiry (`now_unix >= expired_at`).
    Expired { expired_at: u64, now_unix: u64 },
    /// Artifact is not valid yet (`now_unix < not_before`).
    NotYetValid { not_before: u64, now_unix: u64 },
    /// Claim contained neither signature suites nor a KEM suite.
    EmptyClaim,
}

impl fmt::Display for PolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedAlgorithm(id) => {
                write!(f, "algorithm suite 0x{id:04x} is not supported by this policy")
            }
            Self::DeprecatedAlgorithm(id) => {
                write!(
                    f,
                    "algorithm suite 0x{id:04x} is deprecated for archival/high-assurance use"
                )
            }
            Self::MissingRequiredFamily(fam) => {
                write!(f, "policy requires missing cryptographic family: {fam}")
            }
            Self::InsufficientEvidenceTier { required, actual } => {
                write!(
                    f,
                    "evidence tier {actual} does not meet required floor {required}"
                )
            }
            Self::Expired {
                expired_at,
                now_unix,
            } => write!(
                f,
                "artifact expired at unix {expired_at} (current clock {now_unix})"
            ),
            Self::NotYetValid {
                not_before,
                now_unix,
            } => write!(
                f,
                "artifact not valid until unix {not_before} (current clock {now_unix})"
            ),
            Self::EmptyClaim => f.write_str("policy evaluation requires at least one suite"),
        }
    }
}

impl std::error::Error for PolicyViolation {}

/// Input claim submitted to [`TrustPolicy::evaluate`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerificationClaim {
    /// Signature suite IDs present (e.g. `[0x0501, 0x0407]`).
    pub signature_suites: Vec<u16>,
    /// Hybrid KEM suite ID if confidentiality / key establishment was performed.
    pub kem_suite: Option<u16>,
    /// Whether an independent symmetric PSK was mixed into the KEM combiner.
    pub has_psk: bool,
    /// Optional validity start (Unix seconds).
    pub not_before: Option<u64>,
    /// Optional expiry boundary (Unix seconds).
    pub expires_at: Option<u64>,
}

/// Successful policy evaluation summary for UIs, CLI output, and receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustVerdict {
    /// Deduplicated set of independent cryptographic families proven by the claim.
    pub families: Vec<CryptoFamily>,
    /// Lowest evidence tier across the evaluated suites.
    pub evidence_tier: EvidenceTier,
    /// All suite IDs verified against the policy.
    pub suites: Vec<u16>,
    /// Human-readable summary suitable for progressive-disclosure UIs.
    pub summary: &'static str,
}

// ── Policy Profiles ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    TierAHybrid,
    ArchivalThreeFamily,
    PostLatticeConfidentiality,
}

/// Named cryptographic acceptance profile governing suite verification across the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustPolicy {
    profile: Profile,
    evidence_floor: EvidenceTier,
}

impl TrustPolicy {
    /// Daily-driver hybrid profile: accepts `Ed25519 + Falcon-1024` (`0x0501`)
    /// plus optional `SLH-DSA` (`0x0405` / `0x0407`) for signing, and non-cyclotomic
    /// or post-lattice hybrid KEMs (`0x0001`, `0x0003`, `0x0004`). Rejects standalone
    /// `ML-KEM`-only (`0x0002`) unless paired with `sntrup761`/`HQC-128`, and fails closed
    /// on all unknown suite IDs.
    pub const fn tier_a_hybrid() -> Self {
        Self {
            profile: Profile::TierAHybrid,
            evidence_floor: EvidenceTier::TierB,
        }
    }

    /// Long-horizon archival profile: requires all three independent signature
    /// families (`ClassicalEcc + StructuredLattice + HashBased`, i.e.,
    /// `Ed25519 + Falcon-1024` AND `SLH-DSA`), or post-lattice KEMs when sealing.
    /// Explicitly deprecates `Falcon-512` (`0x0403`, `0x0502`).
    pub const fn archival_three_family() -> Self {
        Self {
            profile: Profile::ArchivalThreeFamily,
            evidence_floor: EvidenceTier::TierB,
        }
    }

    /// Post-lattice confidentiality profile: mandates a code-based PQ leg (`HQC-128`,
    /// `Suite 0x0004`: `X25519 + sntrup761 + HQC-128`) so confidentiality survives a
    /// full structured-lattice break. If signature suites are also present, requires
    /// a hash-based leg (`SLH-DSA`).
    pub const fn post_lattice_confidentiality() -> Self {
        Self {
            profile: Profile::PostLatticeConfidentiality,
            evidence_floor: EvidenceTier::TierB,
        }
    }

    /// Require at least `tier` evidence across evaluated suites (builder-style).
    pub const fn with_evidence_floor(mut self, tier: EvidenceTier) -> Self {
        self.evidence_floor = tier;
        self
    }

    /// Convenience helper for detached signature envelopes without KEM/clock metadata.
    pub fn evaluate_signature_suites(&self, suites: &[u16]) -> Result<TrustVerdict, PolicyViolation> {
        let claim = VerificationClaim {
            signature_suites: suites.to_vec(),
            ..Default::default()
        };
        self.evaluate(&claim, 0)
    }

    /// Convenience helper for KEM establishment / key-wrapping paths.
    pub fn evaluate_kem_suite(
        &self,
        kem_suite: u16,
        has_psk: bool,
    ) -> Result<TrustVerdict, PolicyViolation> {
        let claim = VerificationClaim {
            kem_suite: Some(kem_suite),
            has_psk,
            ..Default::default()
        };
        self.evaluate(&claim, 0)
    }

    /// Evaluate a full cryptographic claim against this policy using explicit clock `now_unix`.
    pub fn evaluate(
        &self,
        claim: &VerificationClaim,
        now_unix: u64,
    ) -> Result<TrustVerdict, PolicyViolation> {
        if let Some(nb) = claim.not_before {
            if now_unix < nb {
                return Err(PolicyViolation::NotYetValid {
                    not_before: nb,
                    now_unix,
                });
            }
        }
        if let Some(exp) = claim.expires_at {
            if now_unix >= exp {
                return Err(PolicyViolation::Expired {
                    expired_at: exp,
                    now_unix,
                });
            }
        }

        if claim.signature_suites.is_empty() && claim.kem_suite.is_none() {
            return Err(PolicyViolation::EmptyClaim);
        }

        let mut families: Vec<CryptoFamily> = Vec::new();
        let mut suites: Vec<u16> = Vec::new();
        let mut actual_tier = EvidenceTier::TierA;

        for &sig in &claim.signature_suites {
            let (fams, tier) = classify_sig_suite(sig)?;
            push_unique(&mut families, fams);
            suites.push(sig);
            actual_tier = actual_tier.min(tier);
        }

        if let Some(kem) = claim.kem_suite {
            let (fams, tier) = classify_kem_suite(kem)?;
            // TierAHybrid accepts 0x0001 / 0x0003 / 0x0004 (rejects 0x0002 X25519+ML-KEM-only)
            if self.profile == Profile::TierAHybrid && kem == SUITE_KEM_X25519_MLKEM768 {
                return Err(PolicyViolation::MissingRequiredFamily(
                    CryptoFamily::NonCyclotomicLattice,
                ));
            }
            push_unique(&mut families, fams);
            if claim.has_psk {
                push_unique(&mut families, &[CryptoFamily::SymmetricPsk]);
            }
            suites.push(kem);
            actual_tier = actual_tier.min(tier);
        }

        if actual_tier < self.evidence_floor {
            return Err(PolicyViolation::InsufficientEvidenceTier {
                required: self.evidence_floor,
                actual: actual_tier,
            });
        }

        // Enforce profile-level family diversity invariants.
        match self.profile {
            Profile::TierAHybrid => {
                if !claim.signature_suites.is_empty()
                    && (!families.contains(&CryptoFamily::ClassicalEcc)
                        || !families.contains(&CryptoFamily::StructuredLattice))
                    && !families.contains(&CryptoFamily::HashBased)
                {
                    return Err(PolicyViolation::MissingRequiredFamily(
                        CryptoFamily::ClassicalEcc,
                    ));
                }
            }
            Profile::ArchivalThreeFamily => {
                if !claim.signature_suites.is_empty() {
                    for req in [
                        CryptoFamily::ClassicalEcc,
                        CryptoFamily::StructuredLattice,
                        CryptoFamily::HashBased,
                    ] {
                        if !families.contains(&req) {
                            return Err(PolicyViolation::MissingRequiredFamily(req));
                        }
                    }
                }
                if claim.kem_suite.is_some() && !families.contains(&CryptoFamily::CodeBased) {
                    return Err(PolicyViolation::MissingRequiredFamily(
                        CryptoFamily::CodeBased,
                    ));
                }
            }
            Profile::PostLatticeConfidentiality => {
                if let Some(_kem) = claim.kem_suite {
                    if !families.contains(&CryptoFamily::CodeBased) {
                        return Err(PolicyViolation::MissingRequiredFamily(
                            CryptoFamily::CodeBased,
                        ));
                    }
                    if !families.contains(&CryptoFamily::NonCyclotomicLattice) {
                        return Err(PolicyViolation::MissingRequiredFamily(
                            CryptoFamily::NonCyclotomicLattice,
                        ));
                    }
                }
                if !claim.signature_suites.is_empty()
                    && !families.contains(&CryptoFamily::HashBased)
                {
                    return Err(PolicyViolation::MissingRequiredFamily(
                        CryptoFamily::HashBased,
                    ));
                }
            }
        }

        families.sort();

        let summary = match (claim.kem_suite, !claim.signature_suites.is_empty()) {
            (Some(SUITE_KEM_X25519_SNTRUP761_HQC128), true)
                if families.contains(&CryptoFamily::HashBased) =>
            {
                "Verified across classical, non-cyclotomic lattice, code-based (HQC), and hash-based (SLH-DSA) families"
            }
            (Some(SUITE_KEM_X25519_SNTRUP761_HQC128), _) => {
                "Protected across 3 independent KEM families (X25519 + sntrup761 + HQC-128)"
            }
            (_, true) if families.contains(&CryptoFamily::HashBased) => {
                "Verified across 3 independent signature families (Ed25519 + Falcon-1024 + SLH-DSA)"
            }
            _ => "Verified across dual classical + post-quantum hybrid families",
        };

        Ok(TrustVerdict {
            families,
            evidence_tier: actual_tier,
            suites,
            summary,
        })
    }
}

fn push_unique(dest: &mut Vec<CryptoFamily>, items: &[CryptoFamily]) {
    for &item in items {
        if !dest.contains(&item) {
            dest.push(item);
        }
    }
}

fn classify_sig_suite(
    suite: u16,
) -> Result<(&'static [CryptoFamily], EvidenceTier), PolicyViolation> {
    match suite {
        SUITE_SIG_ED25519_FALCON1024 => Ok((
            &[CryptoFamily::ClassicalEcc, CryptoFamily::StructuredLattice],
            EvidenceTier::TierB,
        )),
        SUITE_SIG_SLH_DSA_128F | SUITE_SIG_SLH_DSA_128S => {
            Ok((&[CryptoFamily::HashBased], EvidenceTier::TierB))
        }
        SUITE_SIG_ED448_SLH_DSA_128S => Ok((
            &[CryptoFamily::ClassicalEcc, CryptoFamily::HashBased],
            EvidenceTier::TierB,
        )),
        SUITE_SIG_ED25519_FALCON512 | SUITE_SIG_FALCON512 => {
            Err(PolicyViolation::DeprecatedAlgorithm(suite))
        }
        other => Err(PolicyViolation::UnsupportedAlgorithm(other)),
    }
}

fn classify_kem_suite(
    suite: u16,
) -> Result<(&'static [CryptoFamily], EvidenceTier), PolicyViolation> {
    match suite {
        SUITE_KEM_X25519_SNTRUP761 => Ok((
            &[
                CryptoFamily::ClassicalEcc,
                CryptoFamily::NonCyclotomicLattice,
            ],
            EvidenceTier::TierB,
        )),
        SUITE_KEM_X25519_MLKEM768 => Ok((
            &[CryptoFamily::ClassicalEcc, CryptoFamily::StructuredLattice],
            EvidenceTier::TierB,
        )),
        SUITE_KEM_X25519_SNTRUP761_MLKEM768 => Ok((
            &[
                CryptoFamily::ClassicalEcc,
                CryptoFamily::NonCyclotomicLattice,
                CryptoFamily::StructuredLattice,
            ],
            EvidenceTier::TierB,
        )),
        SUITE_KEM_X25519_SNTRUP761_HQC128 => Ok((
            &[
                CryptoFamily::ClassicalEcc,
                CryptoFamily::NonCyclotomicLattice,
                CryptoFamily::CodeBased,
            ],
            EvidenceTier::TierB,
        )),
        other => Err(PolicyViolation::UnsupportedAlgorithm(other)),
    }
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn tier_a_hybrid_accepts_ed25519_falcon1024() {
        let verdict = TrustPolicy::tier_a_hybrid()
            .evaluate_signature_suites(&[SUITE_SIG_ED25519_FALCON1024])
            .unwrap();
        assert!(verdict.families.contains(&CryptoFamily::ClassicalEcc));
        assert!(verdict.families.contains(&CryptoFamily::StructuredLattice));
        assert_eq!(verdict.evidence_tier, EvidenceTier::TierB);
    }

    #[test]
    fn archival_requires_three_signature_families() {
        let err = TrustPolicy::archival_three_family()
            .evaluate_signature_suites(&[SUITE_SIG_ED25519_FALCON1024])
            .unwrap_err();
        assert_eq!(
            err,
            PolicyViolation::MissingRequiredFamily(CryptoFamily::HashBased)
        );

        let ok = TrustPolicy::archival_three_family()
            .evaluate_signature_suites(&[SUITE_SIG_ED25519_FALCON1024, SUITE_SIG_SLH_DSA_128S])
            .unwrap();
        assert!(ok.families.contains(&CryptoFamily::HashBased));
    }

    #[test]
    fn falcon_512_is_rejected_as_deprecated() {
        for suite in [SUITE_SIG_FALCON512, SUITE_SIG_ED25519_FALCON512] {
            let err = TrustPolicy::tier_a_hybrid()
                .evaluate_signature_suites(&[suite])
                .unwrap_err();
            assert_eq!(err, PolicyViolation::DeprecatedAlgorithm(suite));
        }
    }

    #[test]
    fn post_lattice_confidentiality_accepts_suite_0004_and_rejects_lattice_only() {
        let ok = TrustPolicy::post_lattice_confidentiality()
            .evaluate_kem_suite(SUITE_KEM_X25519_SNTRUP761_HQC128, true)
            .unwrap();
        assert!(ok.families.contains(&CryptoFamily::CodeBased));
        assert!(ok.families.contains(&CryptoFamily::SymmetricPsk));

        for lattice_only in [
            SUITE_KEM_X25519_SNTRUP761,
            SUITE_KEM_X25519_MLKEM768,
            SUITE_KEM_X25519_SNTRUP761_MLKEM768,
        ] {
            let err = TrustPolicy::post_lattice_confidentiality()
                .evaluate_kem_suite(lattice_only, false)
                .unwrap_err();
            assert_eq!(
                err,
                PolicyViolation::MissingRequiredFamily(CryptoFamily::CodeBased)
            );
        }
    }

    #[test]
    fn explicit_clock_bounds_enforced() {
        let claim = VerificationClaim {
            kem_suite: Some(SUITE_KEM_X25519_SNTRUP761_HQC128),
            not_before: Some(100),
            expires_at: Some(200),
            ..Default::default()
        };
        assert_eq!(
            TrustPolicy::post_lattice_confidentiality()
                .evaluate(&claim, 99)
                .unwrap_err(),
            PolicyViolation::NotYetValid {
                not_before: 100,
                now_unix: 99
            }
        );
        assert!(TrustPolicy::post_lattice_confidentiality()
            .evaluate(&claim, 150)
            .is_ok());
        assert_eq!(
            TrustPolicy::post_lattice_confidentiality()
                .evaluate(&claim, 200)
                .unwrap_err(),
            PolicyViolation::Expired {
                expired_at: 200,
                now_unix: 200
            }
        );
    }

    #[test]
    fn strict_tier_a_floor_rejects_tier_b_suites() {
        let err = TrustPolicy::tier_a_hybrid()
            .with_evidence_floor(EvidenceTier::TierA)
            .evaluate_signature_suites(&[SUITE_SIG_ED25519_FALCON1024])
            .unwrap_err();
        assert_eq!(
            err,
            PolicyViolation::InsufficientEvidenceTier {
                required: EvidenceTier::TierA,
                actual: EvidenceTier::TierB
            }
        );
    }

    proptest! {
        #[test]
        fn unknown_suites_always_fail_closed(id in any::<u16>()) {
            let known = [
                SUITE_SIG_ED25519_FALCON1024,
                SUITE_SIG_ED25519_FALCON512,
                SUITE_SIG_FALCON512,
                SUITE_SIG_SLH_DSA_128F,
                SUITE_SIG_SLH_DSA_128S,
                SUITE_KEM_X25519_SNTRUP761,
                SUITE_KEM_X25519_MLKEM768,
                SUITE_KEM_X25519_SNTRUP761_MLKEM768,
                SUITE_KEM_X25519_SNTRUP761_HQC128,
            ];
            if !known.contains(&id) {
                prop_assert_eq!(
                    TrustPolicy::tier_a_hybrid().evaluate_signature_suites(&[id]).unwrap_err(),
                    PolicyViolation::UnsupportedAlgorithm(id)
                );
                prop_assert_eq!(
                    TrustPolicy::post_lattice_confidentiality().evaluate_kem_suite(id, false).unwrap_err(),
                    PolicyViolation::UnsupportedAlgorithm(id)
                );
            }
        }
    }
}
