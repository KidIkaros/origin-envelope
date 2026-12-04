use origin_crypto_sdk::pqc::{ed448, slhdsa};
use origin_envelope::{
    inspect, verify_detached_with_archival, ArchivalVerifierKey, LegVerdict, SealedSenderKeys,
    SigningIdentity, TrustPolicy, SUITE_ED25519_FALCON1024, SUITE_ED448_SLH_DSA_128S,
};

const GOLDEN_PROOF: &str = include_str!("golden/zero-lattice-detached.oenv.asc");
const GOLDEN_PAYLOAD: &[u8] = b"origin envelope zero-lattice golden vector v1\n";
const GOLDEN_CONTEXT: &[u8] = b"golden/zero-lattice-detached/v1";

#[test]
fn zero_lattice_detached_golden_vector_remains_verifiable() {
    let identity = SigningIdentity::from_seed(&[0x24u8; 32], "origin-envelope-golden/v1").unwrap();
    let mut ed_bytes = [0u8; 57];
    for (i, b) in ed_bytes.iter_mut().enumerate() {
        *b = 0x48 ^ (i as u8);
    }
    let ed_sk = ed448::SigningKey::from_bytes(&ed_bytes).unwrap();
    let (slh_pk, _slh_sk) = slhdsa::generate_keypair_128s_from_seed(&[0x49u8; 32]).unwrap();
    let pks = SealedSenderKeys::from_identity(&identity).with_archival(
        ArchivalVerifierKey::Ed448Slh128s(ed_sk.verifying_key(), slh_pk),
    );

    let info = inspect(GOLDEN_PROOF.as_bytes()).unwrap();
    assert!(info.armored);
    assert_eq!(
        info.signature_suites,
        vec![SUITE_ED25519_FALCON1024, SUITE_ED448_SLH_DSA_128S]
    );
    assert_eq!(info.context, GOLDEN_CONTEXT);

    let md = verify_detached_with_archival(
        &mut &GOLDEN_PAYLOAD[..],
        GOLDEN_PROOF.as_bytes(),
        GOLDEN_CONTEXT,
        TrustPolicy::ArchivalRoot,
        &pks,
    )
    .unwrap();
    assert_eq!(
        md.legs,
        vec![LegVerdict::Ed25519Falcon1024, LegVerdict::Ed448SlhDsa128s]
    );
}

#[test]
fn zero_lattice_golden_vector_fails_closed_on_payload_tamper() {
    let identity = SigningIdentity::from_seed(&[0x24u8; 32], "origin-envelope-golden/v1").unwrap();
    let mut ed_bytes = [0u8; 57];
    for (i, b) in ed_bytes.iter_mut().enumerate() {
        *b = 0x48 ^ (i as u8);
    }
    let ed_sk = ed448::SigningKey::from_bytes(&ed_bytes).unwrap();
    let (slh_pk, _slh_sk) = slhdsa::generate_keypair_128s_from_seed(&[0x49u8; 32]).unwrap();
    let pks = SealedSenderKeys::from_identity(&identity).with_archival(
        ArchivalVerifierKey::Ed448Slh128s(ed_sk.verifying_key(), slh_pk),
    );

    assert!(verify_detached_with_archival(
        &mut &b"origin envelope zero-lattice golden vector v1 tampered\n"[..],
        GOLDEN_PROOF.as_bytes(),
        GOLDEN_CONTEXT,
        TrustPolicy::ArchivalRoot,
        &pks,
    )
    .is_err());
}
