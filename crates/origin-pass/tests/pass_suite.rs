// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `origin-pass` multi-slot `OGPV`/`OGCV` isolation,
//! RFC 6238 TOTP generation, password generation, and Bitwarden/1Password CSV import.

use origin_identity::{SubkeyDomain, UnlockedIdentity};
use origin_pass::{
    generate_password, import_bitwarden_cli_lists, import_bitwarden_json, import_csv,
    inspect_contacts_header, inspect_pass_header, ContactEntry, ContactsBook, ImportFormat,
    PassEntry, PassError, PassItemKind, PassVault,
};
use zeroize::Zeroizing;

#[test]
fn ogpv_decoy_slot_isolation_and_totp() {
    let primary = UnlockedIdentity::from_seed_unchecked([0x11u8; 32]);
    let decoy = UnlockedIdentity::from_seed_unchecked([0x22u8; 32]);
    let p_key = primary.derive_domain_seed(SubkeyDomain::Pass).unwrap();
    let d_key = decoy.derive_domain_seed(SubkeyDomain::Pass).unwrap();

    // RFC 6238 Appendix B test vector for SHA1 at t=59s ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") -> 287082 (6 digits) or 94287082 (8 digits).
    let mut p_vault = PassVault::default();
    p_vault
        .upsert(PassEntry {
            name: "github".into(),
            username: "alice@example.com".into(),
            password: Zeroizing::new("primary-secret-pass!".into()),
            url: Some("https://github.com".into()),
            notes: None,
            totp_secret_b32: Some(Zeroizing::new("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into())),
            totp_digits: 8,
            totp_period: 30,
            totp_algo: "SHA1".into(),
            updated_at: 1_700_000_000,
            ..Default::default()
        })
        .unwrap();

    let (code, rem) = p_vault.totp_code("github", 59).unwrap();
    assert_eq!(code, "94287082");
    assert_eq!(rem, 1);

    let blob1 = p_vault.save_into_bytes(None, &p_key).unwrap();

    let mut d_vault = PassVault::load_from_bytes(&blob1, &d_key).unwrap();
    assert!(d_vault.entries.is_empty());
    d_vault
        .upsert(PassEntry {
            name: "decoy-mail".into(),
            username: "decoy@example.com".into(),
            password: Zeroizing::new("decoy-pass-only".into()),
            url: None,
            notes: None,
            totp_secret_b32: None,
            totp_digits: 6,
            totp_period: 30,
            totp_algo: "SHA1".into(),
            updated_at: 1_700_000_001,
            ..Default::default()
        })
        .unwrap();
    let blob2 = d_vault.save_into_bytes(Some(&blob1), &d_key).unwrap();

    assert_eq!(inspect_pass_header(&blob2).unwrap(), (2, 2));

    let loaded_p = PassVault::load_from_bytes(&blob2, &p_key).unwrap();
    let loaded_d = PassVault::load_from_bytes(&blob2, &d_key).unwrap();
    assert!(loaded_p.get("github").is_some());
    assert!(loaded_p.get("decoy-mail").is_none());
    assert!(loaded_d.get("decoy-mail").is_some());
    assert!(loaded_d.get("github").is_none());

    // Safe metadata omits passwords/TOTP secrets, and Debug redacts them.
    let meta = loaded_p.list_meta();
    assert_eq!(meta.len(), 1);
    assert!(meta[0].has_totp);
    let dbg = format!("{:?}", loaded_p.get("github").unwrap());
    assert!(!dbg.contains("primary-secret-pass!"));
    assert!(!dbg.contains("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));

    // Unrelated key sees an empty vault; malformed bytes fail.
    assert!(PassVault::load_from_bytes(&blob2, &[0x99u8; 32])
        .unwrap()
        .entries
        .is_empty());
    assert!(matches!(
        PassVault::load_from_bytes(b"NOPE123", &[0x99u8; 32]).unwrap_err(),
        PassError::Vault(_)
    ));
}

#[test]
fn password_generator_and_bitwarden_1password_csv_import() {
    let pw = generate_password(24, true).unwrap();
    assert_eq!(pw.len(), 24);
    assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pw.chars().any(|c| c.is_ascii_digit()));

    let bw_csv = "\
folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
work,,login,\"Cloudflare, Inc.\",\"prod,dns\",,0,https://dash.cloudflare.com,ops@ex.com,\"p@ss,word!\",otpauth://totp/CF:ops?secret=JBSWY3DPEHPK3PXP&digits=6&period=30\n";
    let bw = import_csv(ImportFormat::BitwardenCsv, bw_csv, 1_700_000_000).unwrap();
    assert_eq!(bw.len(), 1);
    assert_eq!(bw[0].name, "Cloudflare, Inc.");
    assert_eq!(bw[0].password.as_str(), "p@ss,word!");
    assert_eq!(
        bw[0].totp_secret_b32.as_ref().unwrap().as_str(),
        "JBSWY3DPEHPK3PXP"
    );

    let op_csv = "\
Title,Url,Username,Password,OTPAuth,Notes\n\
GitLab,https://gitlab.com,alice,gl-secret-pw,JBSWY3DPEHPK3PXP,ci\n";
    let op = import_csv(ImportFormat::OnePasswordCsv, op_csv, 1_700_000_000).unwrap();
    assert_eq!(op.len(), 1);
    assert_eq!(op[0].name, "GitLab");
    assert_eq!(op[0].username, "alice");
}

#[test]
fn ogcv_contacts_book_decoy_isolation_and_inspect() {
    let primary = UnlockedIdentity::from_seed_unchecked([0x33u8; 32]);
    let decoy = UnlockedIdentity::from_seed_unchecked([0x44u8; 32]);
    let p_key = primary.derive_domain_seed(SubkeyDomain::Contacts).unwrap();
    let d_key = decoy.derive_domain_seed(SubkeyDomain::Contacts).unwrap();

    let mut p_book = ContactsBook::default();
    p_book
        .upsert(ContactEntry {
            name: "alice".into(),
            fingerprint_hex: "aa".repeat(32),
            public_bundle_json: "{\"format\":\"origin-pubkey-v1\"}".into(),
            notes: Some("team lead".into()),
            added_at: 1_700_000_100,
        })
        .unwrap();
    let raw1 = p_book.save_into_bytes(None, &p_key).unwrap();

    let mut d_book = ContactsBook::load_from_bytes(&raw1, &d_key).unwrap();
    assert!(d_book.list().is_empty());
    d_book
        .upsert(ContactEntry {
            name: "bob-decoy".into(),
            fingerprint_hex: "bb".repeat(32),
            public_bundle_json: "{\"format\":\"origin-pubkey-v1\"}".into(),
            notes: None,
            added_at: 1_700_000_200,
        })
        .unwrap();
    let raw2 = d_book.save_into_bytes(Some(&raw1), &d_key).unwrap();

    assert_eq!(inspect_contacts_header(&raw2).unwrap(), (2, 2));
    assert!(ContactsBook::load_from_bytes(&raw2, &p_key)
        .unwrap()
        .get("alice")
        .is_some());
    assert!(ContactsBook::load_from_bytes(&raw2, &p_key)
        .unwrap()
        .get("bob-decoy")
        .is_none());
    assert!(ContactsBook::load_from_bytes(&raw2, &d_key)
        .unwrap()
        .get("bob-decoy")
        .is_some());
}

#[test]
fn v2_slot_aad_swap_transplant_rollback_and_v1_upgrade() {
    use origin_crypto_sdk::chacha20_blake3::ChaCha20Blake3;

    let primary = UnlockedIdentity::from_seed_unchecked([0x55u8; 32]);
    let decoy = UnlockedIdentity::from_seed_unchecked([0x66u8; 32]);
    let p_key = primary.derive_domain_seed(SubkeyDomain::Pass).unwrap();
    let d_key = decoy.derive_domain_seed(SubkeyDomain::Pass).unwrap();

    // 1. Hand-craft a legacy OGPV v1 container containing two slots (primary at idx 0, decoy at idx 1).
    let mut p_v1 = PassVault::default();
    p_v1.upsert(PassEntry {
        name: "p1".into(),
        username: "u1".into(),
        password: Zeroizing::new("secret-one".into()),
        url: None,
        notes: None,
        totp_secret_b32: None,
        totp_digits: 6,
        totp_period: 30,
        totp_algo: "SHA1".into(),
        updated_at: 1_700_000_000,
        ..Default::default()
    })
    .unwrap();
    let mut d_v1 = PassVault::default();
    d_v1.upsert(PassEntry {
        name: "d1".into(),
        username: "du1".into(),
        password: Zeroizing::new("decoy-one".into()),
        url: None,
        notes: None,
        totp_secret_b32: None,
        totp_digits: 6,
        totp_period: 30,
        totp_algo: "SHA1".into(),
        updated_at: 1_700_000_001,
        ..Default::default()
    })
    .unwrap();
    let nonce1 = [0x11u8; 24];
    let nonce2 = [0x22u8; 24];
    let pt1 = serde_json::to_vec(&p_v1).unwrap();
    let pt2 = serde_json::to_vec(&d_v1).unwrap();
    let ct1 = ChaCha20Blake3::encrypt(&p_key, &nonce1, &pt1, b"origin-pass-vault-v1").unwrap();
    let ct2 = ChaCha20Blake3::encrypt(&d_key, &nonce2, &pt2, b"origin-pass-vault-v1").unwrap();
    let mut v1_blob = Vec::new();
    v1_blob.extend_from_slice(b"OGPV");
    v1_blob.push(1);
    v1_blob.push(2);
    for (n, c) in [(nonce1, ct1), (nonce2, ct2)] {
        v1_blob.extend_from_slice(&((24 + c.len()) as u32).to_be_bytes());
        v1_blob.extend_from_slice(&n);
        v1_blob.extend_from_slice(&c);
    }
    assert_eq!(inspect_pass_header(&v1_blob).unwrap(), (1, 2));

    // Upgrading primary's slot writes v2 while preserving untouched decoy v1 sibling slot verbatim.
    let mut loaded_p = PassVault::load_from_bytes(&v1_blob, &p_key).unwrap();
    assert_eq!(loaded_p.revision(), 0);
    loaded_p
        .upsert(PassEntry {
            name: "p2".into(),
            username: "u2".into(),
            password: Zeroizing::new("secret-two".into()),
            url: None,
            notes: None,
            totp_secret_b32: None,
            totp_digits: 6,
            totp_period: 30,
            totp_algo: "SHA1".into(),
            updated_at: 1_700_000_010,
            ..Default::default()
        })
        .unwrap();
    let upgraded = loaded_p.save_into_bytes(Some(&v1_blob), &p_key).unwrap();
    assert_eq!(inspect_pass_header(&upgraded).unwrap(), (2, 2));
    assert!(PassVault::load_from_bytes(&upgraded, &d_key).unwrap().get("d1").is_some());
    let upgraded_p = PassVault::load_from_bytes(&upgraded, &p_key).unwrap();
    assert_eq!(upgraded_p.revision(), 1);
    assert!(upgraded_p.get("p2").is_some());

    // 2. Slot-swap attack on v2 container fails AEAD slot-index AAD binding.
    let d_upgraded = PassVault::load_from_bytes(&upgraded, &d_key)
        .unwrap()
        .save_into_bytes(Some(&upgraded), &d_key)
        .unwrap();
    // Parse raw v2 slots (len0 | body0, len1 | body1) and swap their positions.
    let s0_len = u32::from_be_bytes(d_upgraded[6..10].try_into().unwrap()) as usize;
    let s0_end = 10 + s0_len;
    let s1_len = u32::from_be_bytes(d_upgraded[s0_end..s0_end + 4].try_into().unwrap()) as usize;
    let mut swapped = Vec::from(&d_upgraded[..6]);
    swapped.extend_from_slice(&(s1_len as u32).to_be_bytes());
    swapped.extend_from_slice(&d_upgraded[s0_end + 4..s0_end + 4 + s1_len]);
    swapped.extend_from_slice(&(s0_len as u32).to_be_bytes());
    swapped.extend_from_slice(&d_upgraded[10..s0_end]);
    assert!(PassVault::load_from_bytes(&swapped, &p_key).unwrap().entries.is_empty());
    assert!(PassVault::load_from_bytes(&swapped, &d_key).unwrap().entries.is_empty());

    // 3. Cross-container transplant OGPV -> OGCV fails AEAD magic AAD binding.
    let mut transplanted = d_upgraded.clone();
    transplanted[..4].copy_from_slice(b"OGCV");
    assert!(ContactsBook::load_from_bytes(&transplanted, &p_key).unwrap().contacts.is_empty());

    // 4. Monotonic revision increments and rejects stale/rollback containers.
    let rev2 = upgraded_p.save_into_bytes(Some(&d_upgraded), &p_key).unwrap();
    let loaded_rev2 = PassVault::load_from_bytes_min_revision(&rev2, &p_key, 2).unwrap();
    assert_eq!(loaded_rev2.revision(), 2);
    assert!(PassVault::load_from_bytes_min_revision(&upgraded, &p_key, 2).is_err());
    // Saving stale `loaded_p` (rev=0) over `rev2` (rev=2) fails conflict check.
    assert!(loaded_p.save_into_bytes(Some(&rev2), &p_key).is_err());
}

#[test]
fn bitwarden_json_cli_lists_origin_matching_and_hygiene() {
    let bw_export = r#"{
      "folders": [
        { "id": "f-work", "name": "Work" },
        { "id": "f-fin", "name": "Finance" }
      ],
      "items": [
        {
          "id": "bw-1",
          "type": 1,
          "folderId": "f-work",
          "name": "Google",
          "favorite": true,
          "notes": "primary workspace",
          "fields": [
            { "name": "org", "value": "Acme", "type": 0 },
            { "name": "pin", "value": "9988", "type": 1 }
          ],
          "login": {
            "username": "alice@acme.io",
            "password": "shortpw",
            "totp": "JBSWY3DPEHPK3PXP",
            "uris": [
              { "uri": "https://accounts.google.com/signin" },
              { "uri": "https://mail.google.com" }
            ]
          }
        },
        {
          "id": "bw-2",
          "type": 1,
          "folderId": "f-work",
          "name": "Google",
          "favorite": false,
          "login": {
            "username": "personal@gmail.com",
            "password": "shortpw",
            "uris": [{ "uri": "https://drive.google.com" }]
          }
        },
        {
          "id": "bw-3",
          "type": 2,
          "folderId": "f-fin",
          "name": "Recovery Seed Memo",
          "notes": "stored in safe deposit box"
        },
        {
          "id": "bw-4",
          "type": 3,
          "folderId": "f-fin",
          "name": "Corporate Visa",
          "card": {
            "cardholderName": "Alice Smith",
            "brand": "Visa",
            "number": "4111111111114242",
            "expMonth": "12",
            "expYear": "2029",
            "code": "888"
          }
        },
        {
          "id": "bw-5",
          "type": 4,
          "name": "Work Identity",
          "identity": {
            "title": "Ms",
            "firstName": "Alice",
            "lastName": "Smith",
            "email": "alice@acme.io",
            "company": "Acme Corp"
          }
        }
      ]
    }"#;

    let summary = import_bitwarden_json(bw_export, 1_700_000_500).unwrap();
    assert_eq!(summary.logins, 2);
    assert_eq!(summary.secure_notes, 1);
    assert_eq!(summary.cards, 1);
    assert_eq!(summary.identities, 1);
    assert_eq!(summary.folders, vec!["Finance".to_string(), "Work".to_string()]);

    let mut vault = PassVault::default();
    for entry in summary.entries {
        vault.upsert(entry).unwrap();
    }
    assert_eq!(vault.entries.len(), 5);
    assert_eq!(vault.folders(), vec!["Finance".to_string(), "Work".to_string()]);

    // Duplicate-named logins stay distinct by id (`bw-1`, `bw-2`) and match by eTLD+1 / exact host.
    let matches = vault.match_entries_for_origin("https://mail.google.com/mail/u/0/");
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0].id, "bw-1");
    assert_eq!(matches[1].id, "bw-2");

    // Weak + reused detection across logins without revealing passwords, plus card last-4 masking.
    let meta = vault.list_meta();
    let g1 = meta.iter().find(|m| m.id == "bw-1").unwrap();
    assert_eq!(g1.kind, PassItemKind::Login);
    assert_eq!(g1.folder.as_deref(), Some("Work"));
    assert!(g1.favorite);
    assert!(g1.password_weak);
    assert_eq!(g1.password_reused_count, 1);
    assert_eq!(g1.custom_field_count, 2);

    let card_meta = meta.iter().find(|m| m.id == "bw-4").unwrap();
    assert_eq!(card_meta.kind, PassItemKind::Card);
    assert_eq!(card_meta.card_last4.as_deref(), Some("4242"));
    assert!(!card_meta.password_weak);

    // `bw list items` + `bw list folders` array format parses identically.
    let cli_items = r#"[{"id":"cli-1","type":1,"folderId":"f1","name":"GitHub","login":{"username":"octocat","password":"very-strong-unique-passphrase-2026!","uris":[{"uri":"https://github.com/login"}]}}]"#;
    let cli_folders = r#"[{"id":"f1","name":"DevOps"}]"#;
    let cli_sum = import_bitwarden_cli_lists(cli_items, Some(cli_folders), 1_700_000_600).unwrap();
    assert_eq!(cli_sum.logins, 1);
    assert_eq!(cli_sum.entries[0].folder.as_deref(), Some("DevOps"));
}

/// F-03: shared-hosting tenants must never match via eTLD+1.
#[test]
fn shared_host_tenants_never_match_on_etld() {
    use origin_pass::{extract_host, etld_plus_one, is_shared_host, PassEntry, PassItemKind, PassVault};
    use zeroize::Zeroizing as Z2;
    let _ = extract_host("https://myapp.github.io");
    assert!(is_shared_host("myapp.github.io"));
    assert!(is_shared_host("evil.github.io"));
    assert!(!is_shared_host("mail.example.com"));

    let mut vault = PassVault::default();
    vault
        .upsert(PassEntry {
            name: "pages".into(),
            kind: PassItemKind::Login,
            username: "deployer".into(),
            password: Z2::new("pw-12".into()),
            url: Some("https://myapp.github.io".into()),
            ..Default::default()
        })
        .unwrap();

    let _ = extract_host("https://myapp.github.io");
    let _ = etld_plus_one("calendar.example.com");
    // Exact host matches (path/query ignored).
    assert_eq!(vault.match_entries_for_origin("https://myapp.github.io/x").len(), 1);
    // Foreign tenant: NO match.
    assert!(vault.match_entries_for_origin("https://evil.github.io").is_empty());
    // Different shared suffix: NO match.
    assert!(vault.match_entries_for_origin("https://myapp.herokuapp.com").is_empty());
    // Normal domains keep eTLD+1 behaviour.
    vault
        .upsert(PassEntry {
            name: "mail".into(),
            kind: PassItemKind::Login,
            username: "u".into(),
            password: Z2::new("pw-13".into()),
            url: Some("https://mail.example.com".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(vault.match_entries_for_origin("https://calendar.example.com").len(), 1);
}
