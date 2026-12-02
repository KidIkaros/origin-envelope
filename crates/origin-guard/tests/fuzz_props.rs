// SPDX-License-Identifier: Apache-2.0

//! Adversarial property & fuzz tests for `origin-guard` (`OGVS` store, OpenSSH
//! wire frames, `PreToolUse` hook JSON fail-closed checks, origin SSRF
//! validation, `.env` parsing, and chunk-boundary secret scrubbing).

use std::io::Cursor;

use origin_guard::hook::{evaluate_hook_json, HookDecision};
use origin_guard::proxy::SecretScrubber;
use origin_guard::ssh_agent::{
    handle_agent_packet, read_agent_frame, SshIdentityKey, SSH_AGENT_SIGN_RESPONSE,
};
use origin_guard::vault::{inspect_store_header, parse_dotenv, validate_origin, SecretStore};
use origin_guard::REDACTED_MARKER;
use origin_identity::UnlockedIdentity;
use proptest::prelude::*;
use zeroize::Zeroizing;

fn sample_store_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut store = SecretStore::default();
    store
        .upsert(
            "anthropic",
            Zeroizing::new("sk-ant-fuzz-value-123456".into()),
            "https://api.anthropic.com",
            Some("ANTHROPIC_API_KEY".into()),
            None,
        )
        .unwrap();
    store.save_into_bytes(None, key).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn fuzz_ogvs_arbitrary_bytes_and_truncation_never_panic(
        raw in prop::collection::vec(any::<u8>(), 0..2048),
        ver in 0u8..5,
        slot_count in 0u8..16,
        cut_seed in any::<usize>(),
    ) {
        let key = [0x63u8; 32];
        let _ = SecretStore::load_from_bytes(&raw, &key);
        let _ = inspect_store_header(&raw);

        let mut crafted = Vec::with_capacity(raw.len() + 6);
        crafted.extend_from_slice(b"OGVS");
        crafted.push(ver);
        crafted.push(slot_count);
        crafted.extend_from_slice(&raw);
        let _ = SecretStore::load_from_bytes(&crafted, &key);
        let _ = inspect_store_header(&crafted);

        let valid = sample_store_blob(&key);
        let cut = cut_seed % valid.len();
        if let Ok(s) = SecretStore::load_from_bytes(&valid[..cut], &key) {
            prop_assert!(s.is_empty());
        }
    }

    #[test]
    fn fuzz_ssh_agent_frame_and_packet_never_panic(
        raw in prop::collection::vec(any::<u8>(), 0..1024),
        huge_prefix in prop::collection::vec(any::<u8>(), 0..32),
    ) {
        let id = UnlockedIdentity::from_seed_unchecked([0x77u8; 32]);
        let key = SshIdentityKey::from_identity(&id).unwrap();

        // 1. Frame reader never OOMs or panics, including 0xFFFF_FFFF prefix.
        let _ = read_agent_frame(&mut Cursor::new(&raw));
        let mut oom_attempt = vec![0xFFu8, 0xFF, 0xFF, 0xFF];
        oom_attempt.extend_from_slice(&huge_prefix);
        prop_assert!(read_agent_frame(&mut Cursor::new(&oom_attempt)).is_err());

        // 2. Packet handler always responds cleanly and never signs for mismatched key blobs.
        let resp = handle_agent_packet(&key, &raw);
        prop_assert!(!resp.is_empty());
        if resp[0] == SSH_AGENT_SIGN_RESPONSE {
            // Only valid SignRequest carrying exact `key.key_blob()` may ever yield SIGN_RESPONSE.
            prop_assert!(raw.len() > 9 && raw[0] == 13);
            let klen = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
            prop_assert!(raw.len() >= 5 + klen);
            let expected_blob = key.key_blob();
            prop_assert_eq!(&raw[5..5 + klen], expected_blob.as_slice());
        }
    }

    #[test]
    fn fuzz_hook_json_fail_closed_and_nested_detection(
        junk in "\\PC{0,256}",
        depth in 1usize..8usize,
        token in "[a-zA-Z0-9]{12,24}",
        mode in 0u8..3u8,
    ) {
        // Non-JSON fails closed with ORIGIN-HK-000.
        if serde_json::from_str::<serde_json::Value>(&junk).is_err() {
            let blocked = matches!(
                evaluate_hook_json(&junk),
                HookDecision::Deny { ref rule_id, .. } if rule_id == "ORIGIN-HK-000"
            );
            prop_assert!(blocked, "non-JSON input did not fail closed");
        }

        // Arbitrarily nested valid JSON carrying passphrases, live tokens, or `.origin/pass.ogp` blocks.
        let mut leaf = match mode {
            0 => serde_json::json!({ "command": format!("echo $ORIGIN_PASSPHRASE_{token}") }),
            1 => serde_json::json!({ "body": format!("token=sk-ant-{token}") }),
            _ => serde_json::json!({ "file_path": "/home/user/.origin/pass.ogp" }),
        };
        for d in 0..depth {
            leaf = if d % 2 == 0 {
                serde_json::json!({ "nested": [leaf] })
            } else {
                serde_json::json!({ "tool_input": leaf })
            };
        }
        let encoded = serde_json::to_string(&leaf).unwrap();
        let denied = matches!(evaluate_hook_json(&encoded), HookDecision::Deny { .. });
        prop_assert!(denied, "nested sensitive payload was not blocked");
    }

    #[test]
    fn fuzz_validate_origin_and_dotenv_never_panic(
        raw in "\\PC{0,256}",
    ) {
        if let Ok(parsed) = validate_origin(&raw) {
            prop_assert!(parsed.port > 0);
            prop_assert!(parsed.canonical.starts_with("http://") || parsed.canonical.starts_with("https://"));
            prop_assert!(!parsed.host.is_empty());
            prop_assert!(!parsed.canonical.chars().any(char::is_whitespace));
            prop_assert!(!parsed.canonical.contains('@'));
            prop_assert!(!parsed.canonical.contains('?'));
            prop_assert!(!parsed.canonical.contains('#'));
        }
        let _ = parse_dotenv(&raw);
    }

    #[test]
    fn fuzz_secret_scrubber_chunk_boundaries(
        secret in "[A-Za-z0-9_\\-]{8,32}",
        pad1 in "[a-z0-9 ]{0,40}",
        pad2 in "[a-z0-9 ]{0,40}",
        repeats in 1usize..=4usize,
        chunk_size in 1usize..=12usize,
    ) {
        let mut payload = String::new();
        for _ in 0..repeats {
            payload.push_str(&pad1);
            payload.push_str(&secret);
            payload.push_str(&pad2);
        }
        let mut scrubber = SecretScrubber::new(&secret);
        let mut out = Vec::new();
        for chunk in payload.as_bytes().chunks(chunk_size) {
            out.extend_from_slice(&scrubber.push(chunk));
        }
        let (tail, total_redactions) = scrubber.finish();
        out.extend_from_slice(&tail);

        let rendered = String::from_utf8_lossy(&out);
        prop_assert!(total_redactions >= repeats);
        prop_assert!(!rendered.contains(&secret));
        prop_assert!(rendered.contains(REDACTED_MARKER));
    }
}
