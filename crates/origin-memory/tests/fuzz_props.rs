// SPDX-License-Identifier: Apache-2.0

//! Adversarial property & fuzz tests for `origin-memory` (`OGMV` containers and
//! anti-secret-smuggling enforcement).

use origin_identity::UnlockedIdentity;
use origin_memory::{
    inspect_memory_header, EvidenceKind, MemoryError, MemoryGraph,
};
use proptest::prelude::*;

fn sample_memory_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut g = MemoryGraph::default();
    g.add_human(
        "Fuzz Node",
        "Deterministic memory entry for adversarial container tests.",
        vec!["fuzz".into()],
        vec![],
        EvidenceKind::Documented,
        hex::encode([0x11u8; 32]),
        1_700_000_000,
    )
    .unwrap();
    g.save_into_bytes(None, key).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn fuzz_ogmv_arbitrary_bytes_and_truncation_never_panic(
        raw in prop::collection::vec(any::<u8>(), 0..2048),
        ver in 0u8..5,
        slot_count in 0u8..16,
        cut_seed in any::<usize>(),
        flip_seed in any::<usize>(),
        flip_mask in 1u8..=255u8,
    ) {
        let key = [0x31u8; 32];
        let _ = MemoryGraph::load_from_bytes(&raw, &key);
        let _ = inspect_memory_header(&raw);

        let mut crafted = Vec::with_capacity(raw.len() + 6);
        crafted.extend_from_slice(b"OGMV");
        crafted.push(ver);
        crafted.push(slot_count);
        crafted.extend_from_slice(&raw);
        let _ = MemoryGraph::load_from_bytes(&crafted, &key);
        let _ = inspect_memory_header(&crafted);

        let valid = sample_memory_blob(&key);
        let cut = cut_seed % valid.len();
        if let Ok(g) = MemoryGraph::load_from_bytes(&valid[..cut], &key) {
            prop_assert!(g.nodes.is_empty());
        }

        let mut flipped = valid;
        let idx = flip_seed % flipped.len();
        flipped[idx] ^= flip_mask;
        if let Ok(g) = MemoryGraph::load_from_bytes(&flipped, &key) {
            prop_assert!(g.nodes.is_empty());
        }
    }

    #[test]
    fn fuzz_secret_smuggling_always_refused(
        prefix in "[a-zA-Z0-9 _:\\n]{0,64}",
        suffix in "[a-zA-Z0-9 _:\\n]{0,64}",
        token_idx in 0usize..6,
        tail in "[a-zA-Z0-9]{12,24}",
    ) {
        let prefixes = [
            "sk-ant-api03-",
            "sk-proj-",
            "sk_live_",
            "ghp_",
            "org_guard_",
            "-----BEGIN RSA PRIVATE KEY-----",
        ];
        let token = format!("{}{}", prefixes[token_idx], tail);
        let body = format!("{prefix}{token}{suffix}");
        let fp = hex::encode(UnlockedIdentity::from_seed_unchecked([0x22u8; 32]).fingerprint());

        let mut g = MemoryGraph::default();
        let err_h = g
            .add_human(
                "Attempt",
                body.clone(),
                vec![],
                vec![],
                EvidenceKind::Assertion,
                fp.clone(),
                1_700_000_000,
            )
            .unwrap_err();
        prop_assert!(matches!(err_h, MemoryError::SecretRejected(_)));

        let err_a = g
            .propose_agent(
                "pi",
                "Attempt",
                body,
                vec![],
                vec![],
                EvidenceKind::Observation,
                fp,
                1_700_000_001,
            )
            .unwrap_err();
        prop_assert!(matches!(err_a, MemoryError::SecretRejected(_)));
    }
}
