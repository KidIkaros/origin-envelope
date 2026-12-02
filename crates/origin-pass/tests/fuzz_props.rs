// SPDX-License-Identifier: Apache-2.0

//! Adversarial property & fuzz tests for `origin-pass` containers (`OGPV`/`OGCV`),
//! Bitwarden/1Password CSV & `otpauth://` parsers, and password generator invariants.

use origin_pass::{
    generate_password, import_csv, inspect_contacts_header, inspect_pass_header, ContactsBook,
    ImportFormat, PassEntry, PassVault,
};
use proptest::prelude::*;
use zeroize::Zeroizing;

fn sample_pass_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut vault = PassVault::default();
    vault
        .upsert(PassEntry {
            name: "sample".into(),
            username: "alice@example.com".into(),
            password: Zeroizing::new("S3cret-Fuzz-Pass!".into()),
            url: Some("https://example.com".into()),
            notes: None,
            totp_secret_b32: Some(Zeroizing::new("GEZDGNBVGY3TQOJQ".into())),
            totp_digits: 6,
            totp_period: 30,
            totp_algo: "SHA1".into(),
            updated_at: 1_700_000_000,
            ..Default::default()
        })
        .unwrap();
    vault.save_into_bytes(None, key).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn fuzz_ogpv_ogcv_arbitrary_bytes_never_panic(
        raw in prop::collection::vec(any::<u8>(), 0..2048),
        magic_mode in 0u8..4,
        ver in 0u8..5,
        slot_count in 0u8..16,
    ) {
        let key = [0x42u8; 32];
        let _ = PassVault::load_from_bytes(&raw, &key);
        let _ = ContactsBook::load_from_bytes(&raw, &key);
        let _ = inspect_pass_header(&raw);
        let _ = inspect_contacts_header(&raw);

        // Adversarial container-header fuzzing with valid magic prefixes.
        let mut crafted = Vec::with_capacity(raw.len() + 8);
        match magic_mode {
            0 => crafted.extend_from_slice(b"OGPV"),
            1 => crafted.extend_from_slice(b"OGCV"),
            _ => crafted.extend_from_slice(&raw[..raw.len().min(4)]),
        }
        crafted.push(ver);
        crafted.push(slot_count);
        crafted.extend_from_slice(&raw);
        let _ = PassVault::load_from_bytes(&crafted, &key);
        let _ = ContactsBook::load_from_bytes(&crafted, &key);
        let _ = inspect_pass_header(&crafted);
        let _ = inspect_contacts_header(&crafted);
    }

    #[test]
    fn fuzz_ogpv_truncation_and_bitflip_rejected(
        cut_seed in any::<usize>(),
        flip_idx_seed in any::<usize>(),
        flip_mask in 1u8..=255u8,
    ) {
        let key = [0x17u8; 32];
        let valid = sample_pass_blob(&key);
        let cut = cut_seed % valid.len();
        let _ = PassVault::load_from_bytes(&valid[..cut], &key);
        if cut < valid.len() {
            // Any truncated slice cannot return the stored entry cleanly.
            if let Ok(v) = PassVault::load_from_bytes(&valid[..cut], &key) {
                prop_assert!(v.get("sample").is_none());
            }
        }

        let mut flipped = valid.clone();
        let idx = flip_idx_seed % flipped.len();
        flipped[idx] ^= flip_mask;
        if let Ok(v) = PassVault::load_from_bytes(&flipped, &key) {
            // If flipped in unauthenticated padding/version/length it errors; if somehow
            // outer frame stayed valid, AEAD mismatch ensures slot does not decrypt.
            prop_assert!(v.get("sample").is_none());
        }
    }

    #[test]
    fn fuzz_csv_and_otpauth_parsers_never_panic(
        raw in "\\PC{0,1024}",
        name in "\\PC{0,64}",
        otp in "\\PC{0,128}",
    ) {
        let _ = import_csv(ImportFormat::BitwardenCsv, &raw, 1_700_000_000);
        let _ = import_csv(ImportFormat::OnePasswordCsv, &raw, 1_700_000_000);

        let bw = format!(
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
             ,,login,\"{}\",, ,0,https://example.com,user,\"pw123\",\"otpauth://totp/Issuer:u?secret={}\"\n",
            name.replace('"', "\"\""),
            otp.replace('"', "")
        );
        let _ = import_csv(ImportFormat::BitwardenCsv, &bw, 1_700_000_000);
    }

    #[test]
    fn fuzz_password_generator_invariants(
        len in 8usize..=128usize,
        include_symbols in any::<bool>(),
    ) {
        let pw = generate_password(len, include_symbols).unwrap();
        prop_assert_eq!(pw.len(), len);
        prop_assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
        prop_assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
        prop_assert!(pw.chars().any(|c| c.is_ascii_digit()));
        if include_symbols {
            prop_assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
        } else {
            prop_assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()));
        }
    }
}
