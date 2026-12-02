// SPDX-License-Identifier: Apache-2.0

//! Adversarial unit & integration tests for `origin-guard`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use origin_envelope::ArchivalSignerKey;
use origin_guard::audit::{verify_audit_report, AuditChain, AuditVerdict};
use origin_guard::grant::{
    generate_grant_id, generate_handle, mint_grant, parse_ttl_secs, verify_grant_offline,
    GrantRoute, GuardGrantPayload, GRANT_FORMAT_VERSION,
};
use origin_guard::hygiene::{scan_workspace, HygieneSeverity};
use origin_guard::proxy::{GuardProxy, ProxyRouteConfig, SecretScrubber};
use origin_guard::vault::{parse_dotenv, validate_origin, SecretStore};
use origin_guard::{now_unix_secs, GuardError, REDACTED_MARKER, SECRET_HANDLE_PREFIX};
use origin_identity::{SubkeyDomain, UnlockedIdentity};
use zeroize::Zeroizing;

#[test]
fn secret_store_decoy_slot_isolation_and_dotenv_parse() {
    let primary = UnlockedIdentity::from_seed_unchecked([0x11u8; 32]);
    let decoy = UnlockedIdentity::from_seed_unchecked([0x22u8; 32]);
    let key_p = primary.derive_domain_seed(SubkeyDomain::Arca).unwrap();
    let key_d = decoy.derive_domain_seed(SubkeyDomain::Arca).unwrap();

    let mut store_p = SecretStore::default();
    store_p
        .upsert(
            "anthropic",
            Zeroizing::new("sk-ant-real-primary-1234567890".to_string()),
            "https://api.anthropic.com",
            Some("ANTHROPIC_API_KEY".into()),
            Some("ANTHROPIC_BASE_URL".into()),
        )
        .unwrap();
    let blob1 = store_p.save_into_bytes(None, &key_p).unwrap();

    // Decoy key sees an empty store on blob1, and adds its own isolated slot.
    let mut store_d = SecretStore::load_from_bytes(&blob1, &key_d).unwrap();
    assert!(store_d.is_empty());
    store_d
        .upsert(
            "openai",
            Zeroizing::new("sk-proj-decoy-value-999999999".to_string()),
            "https://api.openai.com",
            Some("OPENAI_API_KEY".into()),
            None,
        )
        .unwrap();
    let blob2 = store_d.save_into_bytes(Some(&blob1), &key_d).unwrap();

    // Reloading both proves neither slot clobbered or leaked into the other.
    let reloaded_p = SecretStore::load_from_bytes(&blob2, &key_p).unwrap();
    let reloaded_d = SecretStore::load_from_bytes(&blob2, &key_d).unwrap();
    assert_eq!(reloaded_p.len(), 1);
    assert_eq!(
        reloaded_p.get("anthropic").unwrap().value.as_str(),
        "sk-ant-real-primary-1234567890"
    );
    assert!(reloaded_p.get("openai").is_none());

    assert_eq!(reloaded_d.len(), 1);
    assert_eq!(
        reloaded_d.get("openai").unwrap().value.as_str(),
        "sk-proj-decoy-value-999999999"
    );
    assert!(reloaded_d.get("anthropic").is_none());

    // Origin validation rejects SSRF / userinfo / paths / whitespace.
    assert!(validate_origin("https://api.anthropic.com").is_ok());
    assert!(validate_origin("http://127.0.0.1:8080").is_ok());
    assert!(validate_origin("https://user@api.anthropic.com").is_err());
    assert!(validate_origin("https://api.anthropic.com/v1").is_err());
    assert!(validate_origin("ftp://example.com").is_err());

    // Dotenv parser extracts provider hints.
    let parsed = parse_dotenv(
        "# comment\nANTHROPIC_API_KEY=\"sk-ant-abc12345\"\nGITHUB_TOKEN=ghp_xyz # inline\n",
    );
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].suggested_origin, Some("https://api.anthropic.com"));
    assert_eq!(parsed[1].suggested_origin, Some("https://api.github.com"));
}

#[test]
fn scrubber_handles_secrets_split_across_chunks() {
    let secret = "sk-ant-split-secret-0123456789";
    let mut scrubber = SecretScrubber::new(secret);

    let full = format!("prefix|{secret}|middle|{secret}|suffix");
    let bytes = full.as_bytes();
    let mut reconstructed = Vec::new();
    // Push 3 bytes at a time so every match spans multiple chunk boundaries.
    for chunk in bytes.chunks(3) {
        reconstructed.extend_from_slice(&scrubber.push(chunk));
    }
    let (tail, count) = scrubber.finish();
    reconstructed.extend_from_slice(&tail);

    let text = String::from_utf8(reconstructed).unwrap();
    assert_eq!(count, 2);
    assert_eq!(text, format!("prefix|{REDACTED_MARKER}|middle|{REDACTED_MARKER}|suffix"));
    assert!(!text.contains(secret));
}

#[test]
fn grant_and_audit_chain_offline_verification_and_tamper_rejection() {
    let id = UnlockedIdentity::from_seed_unchecked([0x33u8; 32]);
    let (signing_id, keys) = id.derive_notary_identity_for_test();
    let pks = keys.sender_keys();

    let (handle, handle_hash) = generate_handle().unwrap();
    assert!(handle.starts_with(SECRET_HANDLE_PREFIX));
    assert_eq!(parse_ttl_secs(Some("30m"), false).unwrap(), 1800);
    assert!(parse_ttl_secs(Some("48h"), false).is_err());

    let issued_at = 1_800_000_000u64;
    let payload = GuardGrantPayload {
        version: GRANT_FORMAT_VERSION,
        grant_id: generate_grant_id().unwrap(),
        issuer_fingerprint: hex::encode(id.fingerprint()),
        agent_label: "claude-test".into(),
        issued_at,
        expires_at: issued_at + 600,
        routes: vec![GrantRoute {
            route_name: "anthropic".into(),
            secret_name: "anthropic".into(),
            env_var: "ANTHROPIC_API_KEY".into(),
            base_url_env: Some("ANTHROPIC_BASE_URL".into()),
            upstream_origin: "https://api.anthropic.com".into(),
            allowed_methods: vec!["POST".into()],
            allowed_path_prefixes: vec!["/v1/".into()],
            handle_hash_hex: handle_hash,
        }],
    };
    let grant = mint_grant(
        payload,
        &signing_id,
        ArchivalSignerKey::Slh128f(&keys.slh_128f_sk),
    )
    .unwrap();

    // Valid before expiry.
    let ok = verify_grant_offline(&grant, &pks, issued_at + 100).unwrap();
    assert_eq!(ok.route_count, 1);

    // Rejected at/after expiry.
    let exp = verify_grant_offline(&grant, &pks, issued_at + 600).unwrap_err();
    assert!(matches!(exp, GuardError::GrantExpired { .. }));

    // Tampered route rejected.
    let mut bad_grant = grant.clone();
    bad_grant.payload.routes[0].upstream_origin = "https://evil.example".into();
    assert!(verify_grant_offline(&bad_grant, &pks, issued_at + 100).is_err());

    // Audit chain tamper rejection.
    let mut chain = AuditChain::new(&grant.payload.grant_id);
    chain
        .record(origin_guard::audit::NewAuditEvent {
            timestamp: issued_at + 5,
            route: "anthropic",
            method: "POST",
            path: "/v1/messages",
            upstream_origin: "https://api.anthropic.com",
            verdict: AuditVerdict::Allowed,
            status_code: Some(200),
            response_redactions: 1,
        })
        .unwrap();
    chain
        .record(origin_guard::audit::NewAuditEvent {
            timestamp: issued_at + 6,
            route: "anthropic",
            method: "GET",
            path: "/v1/models",
            upstream_origin: "https://api.anthropic.com",
            verdict: AuditVerdict::DeniedMethodNotAllowed,
            status_code: Some(403),
            response_redactions: 0,
        })
        .unwrap();
    let report = chain
        .finalize_signed(
            hex::encode(id.fingerprint()),
            &signing_id,
            ArchivalSignerKey::Slh128f(&keys.slh_128f_sk),
        )
        .unwrap();

    let verified = verify_audit_report(&report, &pks).unwrap();
    assert_eq!(verified.allowed_count, 1);
    assert_eq!(verified.denied_count, 1);
    assert_eq!(verified.redactions_total, 1);

    // Mutate single event field -> rejected.
    let mut tampered = report.clone();
    tampered.events[0].response_redactions = 0;
    assert!(verify_audit_report(&tampered, &pks).is_err());

    // Delete second event -> rejected.
    let mut truncated = report.clone();
    truncated.events.pop();
    assert!(verify_audit_report(&truncated, &pks).is_err());
}

trait TestKeysExt {
    fn derive_notary_identity_for_test(
        &self,
    ) -> (origin_envelope::SigningIdentity, TestSigningKeys);
}

struct TestSigningKeys {
    ed25519_pk: [u8; 32],
    falcon_pk: Vec<u8>,
    slh_128f_pk: origin_crypto_sdk::pqc::slhdsa::SlhDsaPublicKey,
    slh_128f_sk: origin_crypto_sdk::pqc::slhdsa::SlhDsaPrivateKey,
}

impl TestSigningKeys {
    fn sender_keys(&self) -> origin_envelope::SealedSenderKeys {
        origin_envelope::SealedSenderKeys {
            ed25519_pk: self.ed25519_pk,
            falcon_pk: self.falcon_pk.clone(),
            archival_pk: Some(origin_envelope::ArchivalVerifierKey::Slh128f(
                self.slh_128f_pk.clone(),
            )),
        }
    }
}

impl TestKeysExt for UnlockedIdentity {
    fn derive_notary_identity_for_test(
        &self,
    ) -> (origin_envelope::SigningIdentity, TestSigningKeys) {
        let seed = self.derive_domain_seed(SubkeyDomain::Notary).unwrap();
        let signing_id =
            origin_envelope::SigningIdentity::from_seed(&seed, &SubkeyDomain::Notary.as_label())
                .unwrap();
        let sk = self.derive_signing_keys(SubkeyDomain::Notary).unwrap();
        (
            signing_id,
            TestSigningKeys {
                ed25519_pk: sk.hybrid.ed25519_pk().to_bytes(),
                falcon_pk: sk.hybrid.falcon1024_pk().as_bytes().to_vec(),
                slh_128f_pk: sk.slh_128f_pk,
                slh_128f_sk: sk.slh_128f_sk,
            },
        )
    }
}

fn spawn_mock_upstream(observed_headers: Arc<Mutex<Vec<String>>>) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for stream in listener.incoming().take(1) {
            let mut s = stream.unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            observed_headers.lock().unwrap().push(req_text.clone());
            // Echo back the x-api-key header value to prove response secret scrubbing works!
            let key_line = req_text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("x-api-key:"))
                .unwrap_or("x-api-key: none")
                .trim();
            let body = format!("{{\"echo\":\"{key_line}\"}}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).unwrap();
            s.flush().unwrap();
        }
    });
    (addr, handle)
}

fn send_raw_http(addr: std::net::SocketAddr, raw: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut resp = String::new();
    let _ = s.read_to_string(&mut resp);
    resp
}

#[test]
fn live_proxy_injects_scrubs_and_enforces_route_boundaries() {
    let id = UnlockedIdentity::from_seed_unchecked([0x44u8; 32]);
    let (signing_id, keys) = id.derive_notary_identity_for_test();
    let pks = keys.sender_keys();

    let observed = Arc::new(Mutex::new(Vec::new()));
    let (upstream_addr, upstream_thread) = spawn_mock_upstream(Arc::clone(&observed));
    let upstream_origin = validate_origin(&format!("http://{upstream_addr}")).unwrap();

    let real_a = "sk-ant-REAL-TOP-SECRET-VALUE-777";
    let (handle_a, _) = generate_handle().unwrap();
    let (handle_b, _) = generate_handle().unwrap();

    let routes = vec![
        ProxyRouteConfig {
            route_name: "anthropic".into(),
            handle: handle_a.clone(),
            real_secret: Zeroizing::new(real_a.into()),
            upstream: upstream_origin.clone(),
            allowed_methods: vec!["POST".into()],
            allowed_path_prefixes: vec!["/v1/".into()],
        },
        ProxyRouteConfig {
            route_name: "github".into(),
            handle: handle_b.clone(),
            real_secret: Zeroizing::new("ghp_REALGITHUBSECRET999999".into()),
            upstream: upstream_origin,
            allowed_methods: vec!["GET".into()],
            allowed_path_prefixes: vec!["/repos/".into()],
        },
    ];

    let expires_at = now_unix_secs() + 600;
    let proxy = GuardProxy::start(expires_at, routes, AuditChain::new("grant-live-test")).unwrap();
    let paddr = proxy.listen_addr();

    // 1. Wrong token / cross-route token -> 403, upstream NOT contacted.
    let cross_route = send_raw_http(
        paddr,
        &format!(
            "GET /github/repos/org/repo HTTP/1.1\r\nHost: {paddr}\r\nAuthorization: Bearer {}\r\n\r\n",
            handle_a.as_str()
        ),
    );
    assert!(cross_route.starts_with("HTTP/1.1 403"), "resp: {cross_route}");

    // 2. Method not allowed -> 403.
    let bad_method = send_raw_http(
        paddr,
        &format!(
            "GET /anthropic/v1/messages HTTP/1.1\r\nHost: {paddr}\r\nx-api-key: {}\r\n\r\n",
            handle_a.as_str()
        ),
    );
    assert!(bad_method.starts_with("HTTP/1.1 403"));

    // 3. Traversal -> 403.
    let traversal = send_raw_http(
        paddr,
        &format!(
            "POST /anthropic/../etc/passwd HTTP/1.1\r\nHost: {paddr}\r\nx-api-key: {}\r\nContent-Length: 0\r\n\r\n",
            handle_a.as_str()
        ),
    );
    assert!(traversal.starts_with("HTTP/1.1 403"));

    // 4. Unknown path prefix -> 403.
    let bad_prefix = send_raw_http(
        paddr,
        &format!(
            "POST /anthropic/admin/keys HTTP/1.1\r\nHost: {paddr}\r\nx-api-key: {}\r\nContent-Length: 0\r\n\r\n",
            handle_a.as_str()
        ),
    );
    assert!(bad_prefix.starts_with("HTTP/1.1 403"));

    // 5. Unknown route -> 403.
    let bad_route = send_raw_http(
        paddr,
        &format!(
            "POST /stripe/v1/charges HTTP/1.1\r\nHost: {paddr}\r\nx-api-key: {}\r\nContent-Length: 0\r\n\r\n",
            handle_a.as_str()
        ),
    );
    assert!(bad_route.starts_with("HTTP/1.1 403"));

    // 6. Valid scoped request -> real secret injected upstream AND scrubbed in response!
    let ok_resp = send_raw_http(
        paddr,
        &format!(
            "POST /anthropic/v1/messages HTTP/1.1\r\nHost: {paddr}\r\nx-api-key: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            handle_a.as_str()
        ),
    );
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "resp: {ok_resp}");
    assert!(ok_resp.contains(REDACTED_MARKER), "resp: {ok_resp}");
    assert!(!ok_resp.contains(real_a), "real secret leaked to client!");

    upstream_thread.join().unwrap();
    let seen = observed.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].contains(real_a));
    assert!(!seen[0].contains(handle_a.as_str()));

    let audit_chain = proxy.shutdown().unwrap();
    assert_eq!(audit_chain.events().len(), 6);
    assert_eq!(audit_chain.events()[5].verdict, AuditVerdict::Allowed);
    assert_eq!(audit_chain.events()[5].response_redactions, 1);

    let report = audit_chain
        .finalize_signed(
            hex::encode(id.fingerprint()),
            &signing_id,
            ArchivalSignerKey::Slh128f(&keys.slh_128f_sk),
        )
        .unwrap();
    let verified = verify_audit_report(&report, &pks).unwrap();
    assert_eq!(verified.allowed_count, 1);
    assert_eq!(verified.denied_count, 5);
    assert_eq!(verified.redactions_total, 1);

    // 7. Already-expired proxy refuses immediately with DeniedExpired.
    let exp_proxy = GuardProxy::start(
        now_unix_secs().saturating_sub(1),
        vec![ProxyRouteConfig {
            route_name: "anthropic".into(),
            handle: handle_a.clone(),
            real_secret: Zeroizing::new(real_a.into()),
            upstream: validate_origin("http://127.0.0.1:9").unwrap(),
            allowed_methods: vec!["POST".into()],
            allowed_path_prefixes: vec![],
        }],
        AuditChain::new("grant-expired"),
    )
    .unwrap();
    let exp_resp = send_raw_http(
        exp_proxy.listen_addr(),
        &format!(
            "POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nx-api-key: {}\r\nContent-Length: 0\r\n\r\n",
            handle_a.as_str()
        ),
    );
    assert!(exp_resp.starts_with("HTTP/1.1 403"));
    let exp_chain = exp_proxy.shutdown().unwrap();
    assert_eq!(exp_chain.events()[0].verdict, AuditVerdict::DeniedExpired);
}

#[test]
fn hygiene_scanner_detects_agent_leaks_without_exposing_raw_secrets() {
    let dir = std::env::temp_dir().join(format!("origin-guard-hygiene-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".claude")).unwrap();

    let dummy_ant = "sk-ant-api03-TESTDUMMYVALUE9876543210";
    let dummy_gh = "ghp_TESTDUMMYGHVALUE1234567890";
    std::fs::write(dir.join(".env"), format!("ANTHROPIC_API_KEY={dummy_ant}\n")).unwrap();
    std::fs::write(
        dir.join(".claude/settings.local.json"),
        format!("{{\"env\":{{\"GITHUB_TOKEN\":\"{dummy_gh}\"}}}}\n"),
    )
    .unwrap();

    let findings = scan_workspace(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(findings.iter().any(|f| f.rule_id == "ORIGIN-AG-001" && f.severity == HygieneSeverity::Critical));
    assert!(findings.iter().any(|f| f.rule_id == "ORIGIN-AG-004" && f.severity == HygieneSeverity::Critical));
    assert!(findings.iter().any(|f| f.rule_id == "ORIGIN-AG-020" && f.severity == HygieneSeverity::High));
    for f in &findings {
        assert!(!f.summary.contains("TESTDUMMYVALUE9876543210"));
        assert!(!f.summary.contains("TESTDUMMYGHVALUE1234567890"));
    }
}

#[test]
fn hygiene_downgrades_test_mocks_and_placeholders_without_hiding_real_leaks() {
    let dir = std::env::temp_dir().join(format!(
        "origin-guard-context-scan-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("tests/fixtures")).unwrap();

    // Real production leak in root `.env` stays Critical (+ triggers missing .gitignore High).
    std::fs::write(dir.join(".env"), "STRIPE_KEY=sk_live_REALPRODUCTIONKEY987654\n").unwrap();
    // Placeholder in root `.mcp.json` downgrades to Medium (likely placeholder).
    std::fs::write(
        dir.join(".mcp.json"),
        r#"{"env":{"ANTHROPIC_API_KEY":"sk-ant-not_a_real_key_12345678"}}"#,
    )
    .unwrap();
    // Test fixture `.env` downgrades to Medium (test/fixture mock) and skips ORIGIN-AG-020 nag.
    std::fs::write(
        dir.join("tests/fixtures/.env"),
        "GITHUB_TOKEN=ghp_FIXTUREMOCKTOKEN98765432\n",
    )
    .unwrap();
    std::fs::write(dir.join(".gitignore"), ".mcp.json\n").unwrap();

    let findings = scan_workspace(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(findings.iter().any(|f| {
        f.rule_id == "ORIGIN-AG-003"
            && f.severity == HygieneSeverity::Critical
            && !f.summary.contains("placeholder")
            && !f.summary.contains("test/fixture mock")
    }));
    assert!(findings.iter().any(|f| {
        f.rule_id == "ORIGIN-AG-001"
            && f.severity == HygieneSeverity::Medium
            && f.summary.contains("(likely placeholder)")
    }));
    assert!(findings.iter().any(|f| {
        f.rule_id == "ORIGIN-AG-004"
            && f.severity == HygieneSeverity::Medium
            && f.summary.contains("(test/fixture mock)")
    }));
    // Missing .gitignore alert fires for root `.env` ONLY, not `tests/fixtures/.env`.
    let gitignore_alerts: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "ORIGIN-AG-020")
        .collect();
    assert_eq!(gitignore_alerts.len(), 1);
    assert!(gitignore_alerts[0].summary.contains(".env"));
}

#[test]
fn ogvs_v2_slot_swap_and_rollback_detection() {
    use origin_guard::vault::inspect_store_header;

    let p = UnlockedIdentity::from_seed_unchecked([0x57u8; 32])
        .derive_domain_seed(SubkeyDomain::Arca)
        .unwrap();
    let d = UnlockedIdentity::from_seed_unchecked([0x58u8; 32])
        .derive_domain_seed(SubkeyDomain::Arca)
        .unwrap();

    let mut sp = SecretStore::default();
    sp.upsert("k1", Zeroizing::new("val1".into()), "https://api.openai.com", None, None)
        .unwrap();
    let b1 = sp.save_into_bytes(None, &p).unwrap();

    let mut sd = SecretStore::load_from_bytes(&b1, &d).unwrap();
    sd.upsert("dk1", Zeroizing::new("dval1".into()), "https://api.github.com", None, None)
        .unwrap();
    let b2 = sd.save_into_bytes(Some(&b1), &d).unwrap();
    assert_eq!(inspect_store_header(&b2).unwrap(), (2, 2));

    let loaded_p1 = SecretStore::load_from_bytes_min_revision(&b2, &p, 1).unwrap();
    assert_eq!(loaded_p1.revision(), 1);
    let b3 = loaded_p1.save_into_bytes(Some(&b2), &p).unwrap();
    assert_eq!(SecretStore::load_from_bytes_min_revision(&b3, &p, 2).unwrap().revision(), 2);
    assert!(SecretStore::load_from_bytes_min_revision(&b2, &p, 2).is_err());
    assert!(sp.save_into_bytes(Some(&b3), &p).is_err());

    let s0_len = u32::from_be_bytes(b3[6..10].try_into().unwrap()) as usize;
    let s0_end = 10 + s0_len;
    let s1_len = u32::from_be_bytes(b3[s0_end..s0_end + 4].try_into().unwrap()) as usize;
    let mut swapped = Vec::from(&b3[..6]);
    swapped.extend_from_slice(&(s1_len as u32).to_be_bytes());
    swapped.extend_from_slice(&b3[s0_end + 4..s0_end + 4 + s1_len]);
    swapped.extend_from_slice(&(s0_len as u32).to_be_bytes());
    swapped.extend_from_slice(&b3[10..s0_end]);
    assert!(SecretStore::load_from_bytes(&swapped, &p).unwrap().is_empty());
    assert!(SecretStore::load_from_bytes(&swapped, &d).unwrap().is_empty());
}

/// F-08: `scan_workspace` must terminate on symlink cycles (`ln -s . loop`),
/// and must scan symlinked *files* while never descending symlinked *dirs*.
#[test]
fn hygiene_scan_terminates_on_symlink_cycle() {
    let root = std::env::temp_dir().join(format!(
        "origin-hygiene-cycle-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join(".env"), "OPENAI_API_KEY=sk-proj-cycle-leak-456\n").unwrap();
    std::fs::write(root.join("anth.env"), "ANTHROPIC_API_KEY=sk-ant-cycle-leak-123\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&root, root.join("loop")).unwrap();
    // A symlink whose *name* is agent-sensitive must still be scanned.
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("anth.env"), root.join("sub/.env")).unwrap();
    #[cfg(not(unix))]
    return; // cycle test requires symlink support

    // Watchdog: a regression hangs forever; the test must fail, not stall CI.
    let (tx, rx) = std::sync::mpsc::channel();
    let scan_root = root.clone();
    std::thread::spawn(move || {
        let _ = tx.send(origin_guard::hygiene::scan_workspace(&scan_root));
    });
    let result = rx
        .recv_timeout(std::time::Duration::from_secs(15))
        .expect("hygiene scan must terminate on symlink cycles");

    let findings = result.expect("scan should succeed");
    // Root .env plus the symlinked sub/.env must both be scanned.
    let total = findings.len();
    assert!(
        total >= 2,
        "expected findings for .env + sub/.env symlink, got {total}: {findings:?}"
    );
    assert!(findings.iter().any(|f| f.summary.contains("Anthropic")));
    assert!(findings.iter().any(|f| f.summary.contains("OpenAI")));

    std::fs::remove_dir_all(&root).unwrap();
}

/// Hold-while-attended (OACP-1 / F-01): with a fresh Origin Shield presence
/// ping arriving, a pending approval must NOT time out; once pings stop, it
/// denies after its normal timeout.
#[test]
fn approval_holds_while_presence_pings_and_denies_when_stale() {
    use std::time::{Duration, Instant};
    use origin_guard::daemon::{run_daemon_loop_with_options, DaemonClient, DaemonOptions};
    use origin_guard::daemon::ApprovalDecision;

    let tmp = std::env::temp_dir().join(format!(
        "origin-guard-hold-{}-{}",
        std::process::id(),
        now_unix_secs()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let seed = [0x7Au8; 32];

    let (tx, rx) = std::sync::mpsc::channel();
    let home_bg = tmp.clone();
    let daemon = thread::spawn(move || {
        let opts = DaemonOptions {
            enable_ssh_agent: false,
            ssh_confirm_required: true,
            approval_timeout_secs: 3, // short: denial would land at t=3s
            ..DaemonOptions::default()
        };
        let _ = run_daemon_loop_with_options(&home_bg, seed, 600, opts, move |sock| {
            let _ = tx.send(sock.to_path_buf());
        });
    });
    let _ = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let client = DaemonClient::connect(&tmp).unwrap();

    // Fire the approval request; it blocks until verdict or timeout.
    let req_home = tmp.clone();
    let req_thread = thread::spawn(move || {
        DaemonClient::connect(&req_home)
            .unwrap()
            .request_approval(
                "guard.route",
                "hold:test",
                "Hold-while-attended probe",
                "POST /example",
                Some(3),
            )
            .unwrap_or(ApprovalDecision::Deny)
    });

    // Wait until it is pending.
    let started = Instant::now();
    loop {
        let pending = client.list_approvals().map(|a| a.len()).unwrap_or(0);
        if pending > 0 || started.elapsed() > Duration::from_secs(3) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(client.list_approvals().unwrap().len(), 1, "approval must be pending");

    // Past t=3s (the plain timeout), fresh pings must have kept it alive.
    for _ in 0..12 {
        client.presence_ping().unwrap();
        thread::sleep(Duration::from_millis(500));
    }
    assert!(
        !req_thread.is_finished(),
        "approval must HOLD while presence pings are fresh (past 6s > 3s timeout)"
    );
    assert_eq!(client.list_approvals().unwrap().len(), 1);

    // Stop pinging: the approval must deny ~3s after the last ping.
    let verdict = rx_join(req_thread);
    assert!(
        matches!(verdict, ApprovalDecision::Deny),
        "stale presence must let the approval time out to Deny"
    );

    let _ = client.lock();
    let _ = daemon.join();
    let _ = std::fs::remove_dir_all(&tmp);
}

fn rx_join(h: thread::JoinHandle<origin_guard::daemon::ApprovalDecision>) -> origin_guard::daemon::ApprovalDecision {
    // Generous cap: the deny lands ~timeout after the last ping.
    for _ in 0..100 {
        if h.is_finished() {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(100));
    }
    if h.is_finished() {
        h.join().unwrap_or(origin_guard::daemon::ApprovalDecision::Deny)
    } else {
        panic!("approval neither held nor denied within the expected window");
    }
}
