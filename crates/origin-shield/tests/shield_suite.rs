// SPDX-License-Identifier: Apache-2.0

//! Integration tests for Origin Shield's loopback HTTP API, auth token enforcement,
//! CORS rejection, human-authority gating, and `OACP-1` daemon coordination.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use origin_guard::daemon::{run_daemon_loop, DaemonClient};
use origin_guard::vault::SecretStore;
use origin_identity::{SubkeyDomain, UnlockedIdentity};
use origin_shield::{spawn_shield, spawn_shield_with, ShieldConfig};
use serde_json::Value;
use zeroize::Zeroizing;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempHome {
    path: PathBuf,
}

impl TempHome {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("origin-shield-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        if let Ok(c) = DaemonClient::connect(&self.path) {
            let _ = c.lock();
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    let payload = body.unwrap_or("");
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n", addr.port());
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        raw.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    raw.push_str("\r\n");
    raw.push_str(payload);
    s.write_all(raw.as_bytes()).unwrap();
    s.flush().unwrap();

    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let (head, rest) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, rest.to_string())
}

#[test]
fn shield_enforces_token_origin_quarantine_approve_and_lock() {
    let tmp = TempHome::new();
    let seed = [0x55u8; 32];
    let id = UnlockedIdentity::from_seed_unchecked(seed);

    let key = id.derive_domain_seed(SubkeyDomain::Arca).unwrap();
    let mut store = SecretStore::default();
    store
        .upsert(
            "anthropic",
            Zeroizing::new("sk-ant-shield-secret-12345678".to_string()),
            "https://api.anthropic.com",
            Some("ANTHROPIC_API_KEY".into()),
            None,
        )
        .unwrap();
    fs::write(
        tmp.path.join("secrets.ogv"),
        store.save_into_bytes(None, &key).unwrap(),
    )
    .unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    let home_bg = tmp.path.clone();
    let daemon_thread = thread::spawn(move || {
        run_daemon_loop(&home_bg, seed, 120, move |sock| {
            let _ = tx.send(sock.to_path_buf());
        })
        .unwrap();
    });
    let _sock = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Propose an agent memory via daemon -> sits quarantined.
    let proposed = DaemonClient::connect(&tmp.path)
        .unwrap()
        .memory_propose(
            "claude",
            "Shield Test Fact",
            "Verify Origin Shield quarantine UI flow.",
            vec!["shield".into()],
            vec![],
            origin_memory::EvidenceKind::Observation,
        )
        .unwrap();

    let key_pass = id.derive_domain_seed(SubkeyDomain::Pass).unwrap();
    let mut pass_vault = origin_pass::PassVault::default();
    pass_vault
        .upsert(origin_pass::PassEntry {
            name: "email".into(),
            username: "me@example.com".into(),
            password: Zeroizing::new("ULTRA_SECRET_HUMAN_PW".into()),
            url: Some("https://mail.example.com".into()),
            notes: None,
            totp_secret_b32: Some(Zeroizing::new("JBSWY3DPEHPK3PXP".into())),
            totp_digits: 6,
            totp_period: 30,
            totp_algo: "SHA1".into(),
            updated_at: 1_700_000_000,
            ..Default::default()
        })
        .unwrap();
    fs::write(
        tmp.path.join("pass.ogp"),
        pass_vault.save_into_bytes(None, &key_pass).unwrap(),
    )
    .unwrap();

    // First spawn read-only shield (no human_identity).
    let shield_ro = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();

    // 1. Missing token rejected with 401.
    let (st_no_tok, _) = http_req(shield_ro.addr, "GET", "/api/status", &[], None);
    assert_eq!(st_no_tok, 401);

    // 2. Cross-origin request rejected with 403.
    let (st_evil, _) = http_req(
        shield_ro.addr,
        "GET",
        "/api/status",
        &[
            ("Origin", "https://evil.example"),
            ("X-Origin-Shield-Token", &shield_ro.token),
        ],
        None,
    );
    assert_eq!(st_evil, 403);

    // 3. Human approve fails closed (403) when read-only.
    let (st_approve_ro, _) = http_req(
        shield_ro.addr,
        "POST",
        "/api/memory/approve",
        &[("X-Origin-Shield-Token", &shield_ro.token)],
        Some(&format!(r#"{{"node_id":"{}"}}"#, proposed.id)),
    );
    assert_eq!(st_approve_ro, 403);
    let (st_pass_ro, _) = http_req(
        shield_ro.addr,
        "GET",
        "/api/pass/list",
        &[("X-Origin-Shield-Token", &shield_ro.token)],
        None,
    );
    assert_eq!(st_pass_ro, 403);
    let (st_app_res_ro, _) = http_req(
        shield_ro.addr,
        "POST",
        "/api/approvals/resolve",
        &[("X-Origin-Shield-Token", &shield_ro.token)],
        Some(r#"{"id":"deadbeef","decision":"allow_once"}"#),
    );
    assert_eq!(st_app_res_ro, 403);
    shield_ro.shutdown();

    // Re-spawn with human_identity enabled.
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let tok = shield.token.clone();

    let (st_root, root_html) = http_req(shield.addr, "GET", "/", &[], None);
    assert_eq!(st_root, 200);
    assert!(root_html.contains("Origin Shield"));

    let (st_ok, status_body) = http_req(
        shield.addr,
        "GET",
        "/api/status",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_ok, 200);
    let status_json: Value = serde_json::from_str(&status_body).unwrap();
    assert_eq!(status_json["unlocked"], true);
    assert_eq!(status_json["human_controls_enabled"], true);

    let (st_sec, sec_body) = http_req(
        shield.addr,
        "GET",
        "/api/secrets",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_sec, 200);
    assert!(sec_body.contains("anthropic"));
    assert!(!sec_body.contains("sk-ant-shield-secret"));

    let (st_ev, ev_body) = http_req(
        shield.addr,
        "GET",
        "/api/events",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_ev, 200);
    assert!(ev_body.contains("memory.quarantined"), "ev_body: {ev_body}");

    let (st_pass, pass_body) = http_req(
        shield.addr,
        "GET",
        "/api/pass/list",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_pass, 200);
    assert!(pass_body.contains("me@example.com"), "pass_body: {pass_body}");
    assert!(pass_body.contains("totp_code"), "pass_body: {pass_body}");
    assert!(!pass_body.contains("ULTRA_SECRET_HUMAN_PW"));

    let (st_q1, q1_body) = http_req(
        shield.addr,
        "GET",
        "/api/memory/quarantine",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_q1, 200);
    let q1_json: Value = serde_json::from_str(&q1_body).unwrap();
    assert_eq!(q1_json["pending"].as_array().unwrap().len(), 1);

    let (st_app, _) = http_req(
        shield.addr,
        "POST",
        "/api/memory/approve",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&format!(r#"{{"node_id":"{}"}}"#, proposed.id)),
    );
    assert_eq!(st_app, 200);

    let (st_q2, q2_body) = http_req(
        shield.addr,
        "GET",
        "/api/memory/quarantine",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_q2, 200);
    let q2_json: Value = serde_json::from_str(&q2_body).unwrap();
    assert_eq!(q2_json["pending"].as_array().unwrap().len(), 0);

    let (st_ver, ver_body) = http_req(
        shield.addr,
        "POST",
        "/api/memory/verify",
        &[("X-Origin-Shield-Token", &tok)],
        Some("{}"),
    );
    assert_eq!(st_ver, 200);
    let ver_json: Value = serde_json::from_str(&ver_body).unwrap();
    assert_eq!(ver_json["signature_verified"], true);
    assert_eq!(ver_json["approved_count"], 1);

    // Live runtime approval queue roundtrip via /api/approvals + /api/approvals/resolve.
    let home_req = tmp.path.clone();
    let req_thread = thread::spawn(move || {
        DaemonClient::connect(&home_req)
            .unwrap()
            .request_approval(
                "guard.route",
                "guard:route:stripe",
                "Allow Stripe API write?",
                "POST /v1/charges",
                Some(15),
            )
            .unwrap()
    });
    let mut pending_id = String::new();
    for _ in 0..40 {
        let (st_ap, ap_body) = http_req(
            shield.addr,
            "GET",
            "/api/approvals",
            &[("X-Origin-Shield-Token", &tok)],
            None,
        );
        assert_eq!(st_ap, 200);
        let ap_json: Value = serde_json::from_str(&ap_body).unwrap();
        let arr = ap_json["pending"].as_array().unwrap();
        if !arr.is_empty() {
            pending_id = arr[0]["id"].as_str().unwrap().to_string();
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(!pending_id.is_empty(), "expected pending approval in Shield");

    let (st_res, _) = http_req(
        shield.addr,
        "POST",
        "/api/approvals/resolve",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&format!(r#"{{"id":"{pending_id}","decision":"allow_once"}}"#)),
    );
    assert_eq!(st_res, 200);
    assert_eq!(
        req_thread.join().unwrap(),
        origin_guard::daemon::ApprovalDecision::AllowOnce
    );

    let (st_lock, _) = http_req(
        shield.addr,
        "POST",
        "/api/lock",
        &[("X-Origin-Shield-Token", &tok)],
        Some("{}"),
    );
    assert_eq!(st_lock, 200);

    shield.shutdown();
    daemon_thread.join().unwrap();
}

#[test]
fn shield_spoonfed_setup_unlock_crud_backup_harness_and_relock() {
    let tmp = TempHome::new();
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();
    let tok = shield.token.clone();

    // 1. Fresh home starts uninitialized and human-locked.
    let (st_init, body_init) = http_req(
        shield.addr,
        "GET",
        "/api/status",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_init, 200);
    let j_init: Value = serde_json::from_str(&body_init).unwrap();
    assert_eq!(j_init["vault_initialized"], false);
    assert_eq!(j_init["vault_kind"], "uninitialized");
    assert_eq!(j_init["human_controls_enabled"], false);

    // 2. Onboarding setup wizard endpoint creates OIDB + public.json + live daemon.
    let primary_pw = "shield-wizard-master-99!";
    let (st_setup, body_setup) = http_req(
        shield.addr,
        "POST",
        "/api/setup",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"passphrase":"shield-wizard-master-99!","decoy_passphrase":"shield-wizard-decoy-77!","tier":"nano"}"#),
    );
    assert_eq!(st_setup, 200, "setup failed: {body_setup}");
    let j_setup: Value = serde_json::from_str(&body_setup).unwrap();
    assert_eq!(j_setup["initialized"], true);
    assert_eq!(j_setup["vault_kind"], "oidb");
    assert!(tmp.path.join("identity.oidb").is_file());
    assert!(tmp.path.join("public.json").is_file());

    // Duplicate setup fails closed with 409 Conflict.
    let (st_dup, _) = http_req(
        shield.addr,
        "POST",
        "/api/setup",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"passphrase":"another-passphrase-123","tier":"nano"}"#),
    );
    assert_eq!(st_dup, 409);

    let (st_post_setup, body_post_setup) = http_req(
        shield.addr,
        "GET",
        "/api/status",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_post_setup, 200);
    let j_post_setup: Value = serde_json::from_str(&body_post_setup).unwrap();
    assert_eq!(j_post_setup["vault_initialized"], true);
    assert_eq!(j_post_setup["human_controls_enabled"], true);
    assert_eq!(j_post_setup["unlocked"], true);
    assert!(j_post_setup["ssh_pubkey"].as_str().unwrap().starts_with("ssh-ed25519 "));

    // 3. Guard secrets CRUD: invalid scheme rejected (400), valid upserted (200), value hidden.
    let (st_bad_sec, _) = http_req(
        shield.addr,
        "POST",
        "/api/secrets/upsert",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"name":"OPENAI_API_KEY","upstream":"ftp://evil.com","value":"sk-test-123456"}"#),
    );
    assert_eq!(st_bad_sec, 400);

    let (st_ok_sec, _) = http_req(
        shield.addr,
        "POST",
        "/api/secrets/upsert",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"name":"OPENAI_API_KEY","upstream":"https://api.openai.com","value":"sk-test-shield-secret-xyz"}"#),
    );
    assert_eq!(st_ok_sec, 200);

    let (st_list_sec, body_list_sec) = http_req(
        shield.addr,
        "GET",
        "/api/secrets",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_list_sec, 200);
    assert!(body_list_sec.contains("OPENAI_API_KEY"));
    assert!(!body_list_sec.contains("sk-test-shield-secret-xyz"));

    // 4. Password generate + upsert + list never exposes password while emitting live TOTP.
    let (st_gen, body_gen) = http_req(
        shield.addr,
        "POST",
        "/api/pass/generate",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"length":24,"symbols":true}"#),
    );
    assert_eq!(st_gen, 200);
    let gen_pw = serde_json::from_str::<Value>(&body_gen).unwrap()["password"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(gen_pw.len(), 24);

    let pass_req = serde_json::json!({
        "name": "github",
        "username": "alice",
        "password": gen_pw,
        "url": "https://github.com",
        "totp_secret_b32": "JBSWY3DPEHPK3PXP"
    });
    let (st_up_pw, _) = http_req(
        shield.addr,
        "POST",
        "/api/pass/upsert",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&pass_req.to_string()),
    );
    assert_eq!(st_up_pw, 200);

    let (st_lpw, body_lpw) = http_req(
        shield.addr,
        "GET",
        "/api/pass/list",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_lpw, 200);
    assert!(body_lpw.contains("github"));
    assert!(body_lpw.contains("totp_code"));
    assert!(!body_lpw.contains(&gen_pw));

    // 5. Encrypted Suite 0x0004 + 3-family OENV backup.
    let (st_bak, body_bak) = http_req(
        shield.addr,
        "POST",
        "/api/backup",
        &[("X-Origin-Shield-Token", &tok)],
        Some("{}"),
    );
    assert_eq!(st_bak, 200, "backup failed: {body_bak}");
    let bak_json: Value = serde_json::from_str(&body_bak).unwrap();
    let bak_path = PathBuf::from(bak_json["path"].as_str().unwrap());
    assert!(bak_path.is_file());
    assert!(tmp.path.join(".last_backup_ts").is_file());
    assert!(origin_envelope::inspect(&fs::read(&bak_path).unwrap()).is_ok());

    // 6. Non-destructive 1-click harness config wiring into an isolated temp workspace.
    let ws = tmp.path.join("project-ws");
    fs::create_dir_all(ws.join(".pi")).unwrap();
    fs::write(
        ws.join(".pi/mcp.json"),
        r#"{"mcpServers":{"existing":{"command":"foo","args":["bar"]}}}"#,
    )
    .unwrap();
    let wire_req = serde_json::json!({
        "harness": "pi",
        "target_dir": ws.display().to_string(),
    });
    let (st_wire, _) = http_req(
        shield.addr,
        "POST",
        "/api/harnesses/wire",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&wire_req.to_string()),
    );
    assert_eq!(st_wire, 200);
    let wired_json: Value =
        serde_json::from_str(&fs::read_to_string(ws.join(".pi/mcp.json")).unwrap()).unwrap();
    assert_eq!(wired_json["mcpServers"]["existing"]["command"], "foo");
    assert_eq!(wired_json["mcpServers"]["origin"]["command"], "origin");

    // 7. Lock wipes Shield human_id AND stops owned daemon.
    let (st_lock, _) = http_req(
        shield.addr,
        "POST",
        "/api/lock",
        &[("X-Origin-Shield-Token", &tok)],
        Some("{}"),
    );
    assert_eq!(st_lock, 200);
    let (st_locked_pass, _) = http_req(
        shield.addr,
        "GET",
        "/api/pass/list",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_locked_pass, 403);

    // 8. Wrong passphrase refused (401); right passphrase unlocks both Shield + daemon.
    let (st_bad_un, _) = http_req(
        shield.addr,
        "POST",
        "/api/unlock",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"passphrase":"wrong-password-123"}"#),
    );
    assert_eq!(st_bad_un, 401);

    let unlock_ok_req = serde_json::json!({ "passphrase": primary_pw, "ttl_secs": 1800 });
    let (st_ok_un, _) = http_req(
        shield.addr,
        "POST",
        "/api/unlock",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&unlock_ok_req.to_string()),
    );
    assert_eq!(st_ok_un, 200);

    let (st_relpw, body_relpw) = http_req(
        shield.addr,
        "GET",
        "/api/pass/list",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_relpw, 200);
    assert!(body_relpw.contains("github"));
    let (st_relsec, body_relsec) = http_req(
        shield.addr,
        "GET",
        "/api/secrets",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_relsec, 200);
    assert!(body_relsec.contains("OPENAI_API_KEY"));

    shield.shutdown();
}

#[test]
fn shield_full_suite_crypto_notary_scanner_shards_contacts_tunnel_and_doctor() {
    let tmp = TempHome::new();
    let b64 = base64::engine::general_purpose::STANDARD;
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();
    let tok = shield.token.clone();

    // Static asset serving (HTML / CSS / JS) with zero external CDNs.
    let (st_html, root_html) = http_req(shield.addr, "GET", "/", &[], None);
    let (st_css, css) = http_req(shield.addr, "GET", "/assets/styles.css", &[], None);
    let (st_js, js) = http_req(shield.addr, "GET", "/assets/app.js", &[], None);
    assert_eq!(st_html, 200);
    assert_eq!(st_css, 200);
    assert_eq!(st_js, 200);
    assert!(root_html.contains("Origin Shield"));
    assert!(css.contains("--divider"));
    assert!(js.contains("CMD_ITEMS"));

    // Setup vault (nano tier + decoy) and verify /api/doctor & /api/identity.
    let (st_setup, _) = http_req(
        shield.addr,
        "POST",
        "/api/setup",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"passphrase":"full-suite-pw-123","decoy_passphrase":"full-suite-decoy-123","tier":"nano"}"#),
    );
    assert_eq!(st_setup, 200);

    let (st_doc, body_doc) = http_req(
        shield.addr,
        "GET",
        "/api/doctor",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_doc, 200);
    let doc_json: Value = serde_json::from_str(&body_doc).unwrap();
    assert!(doc_json["score"].as_u64().unwrap() >= 50);

    let (st_id, body_id) = http_req(
        shield.addr,
        "GET",
        "/api/identity",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_id, 200);
    let id_json: Value = serde_json::from_str(&body_id).unwrap();
    let self_bundle_json = id_json["public_bundle_json"].as_str().unwrap().to_string();

    // Contacts petname book CRUD.
    let contact_req = serde_json::json!({
        "name": "self-peer",
        "public_bundle_json": self_bundle_json,
        "notes": "Test petname"
    });
    let (st_con_up, _) = http_req(
        shield.addr,
        "POST",
        "/api/contacts/upsert",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&contact_req.to_string()),
    );
    assert_eq!(st_con_up, 200);
    let (st_con_ls, body_con_ls) = http_req(
        shield.addr,
        "GET",
        "/api/contacts",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_con_ls, 200);
    assert!(body_con_ls.contains("self-peer"));

    // Bitwarden CSV import + .env dry-run & commit import.
    let csv_req = serde_json::json!({
        "format": "bitwarden",
        "csv_text": "name,login_username,login_password,login_uri,login_totp,notes\naws,ops@example.com,CsvPass!999,https://console.aws.amazon.com,JBSWY3DPEHPK3PXP,cloud\n"
    });
    let (st_csv, body_csv) = http_req(
        shield.addr,
        "POST",
        "/api/pass/import-csv",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&csv_req.to_string()),
    );
    assert_eq!(st_csv, 200);
    assert_eq!(serde_json::from_str::<Value>(&body_csv).unwrap()["imported"], 1);

    let dotenv_req = serde_json::json!({
        "dotenv_text": "ANTHROPIC_API_KEY=sk-ant-dotenv-secret-111\nCUSTOM_TOKEN=custom-val-222\n",
        "default_upstream": "https://api.example.com",
        "dry_run": true
    });
    let (st_env_dry, body_env_dry) = http_req(
        shield.addr,
        "POST",
        "/api/secrets/import-dotenv",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&dotenv_req.to_string()),
    );
    assert_eq!(st_env_dry, 200);
    assert!(!body_env_dry.contains("sk-ant-dotenv-secret-111"));

    let dotenv_commit = serde_json::json!({
        "dotenv_text": "ANTHROPIC_API_KEY=sk-ant-dotenv-secret-111\n",
        "dry_run": false
    });
    let (st_env_ok, _) = http_req(
        shield.addr,
        "POST",
        "/api/secrets/import-dotenv",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&dotenv_commit.to_string()),
    );
    assert_eq!(st_env_ok, 200);

    // Human-trusted memory add + full memory graph list.
    let (st_mem_add, _) = http_req(
        shield.addr,
        "POST",
        "/api/memory/add",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"title":"Policy Rule","body":"Always use Suite 0x0004.","topics":["crypto"],"evidence":"documented"}"#),
    );
    assert_eq!(st_mem_add, 200);
    let (st_mem_ls, body_mem_ls) = http_req(
        shield.addr,
        "GET",
        "/api/memory/list?q=0x0004",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_mem_ls, 200);
    assert!(body_mem_ls.contains("Policy Rule"));

    // Vallum PQ Tunnel identity.
    let (st_tun, body_tun) = http_req(
        shield.addr,
        "GET",
        "/api/tunnel/identity",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_tun, 200);
    assert!(body_tun.contains("origin-vallum-peer-v1"));
    assert!(body_tun.contains("vallum-pq:0x0004:"));

    // Crypto Studio: Seal -> Inspect -> Open + Sign -> Verify + Entropy.
    let msg = b"Post-Quantum Sovereign Payload 2026";
    let seal_req = serde_json::json!({
        "data_b64": b64.encode(msg),
        "filename": "note.txt",
        "recipients": ["self-peer"],
        "sign": true
    });
    let (st_seal, body_seal) = http_req(
        shield.addr,
        "POST",
        "/api/crypto/seal",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&seal_req.to_string()),
    );
    assert_eq!(st_seal, 200, "seal: {body_seal}");
    let sealed_b64 = serde_json::from_str::<Value>(&body_seal).unwrap()["sealed_b64"]
        .as_str()
        .unwrap()
        .to_string();

    let insp_req = serde_json::json!({ "data_b64": sealed_b64, "policy": "post-lattice" });
    let (st_insp, body_insp) = http_req(
        shield.addr,
        "POST",
        "/api/crypto/inspect",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&insp_req.to_string()),
    );
    assert_eq!(st_insp, 200);
    assert_eq!(serde_json::from_str::<Value>(&body_insp).unwrap()["policy_verdict"]["pass"], true);

    let open_req = serde_json::json!({ "sealed_b64": sealed_b64, "sender": "self-peer", "policy": "post-lattice" });
    let (st_open, body_open) = http_req(
        shield.addr,
        "POST",
        "/api/crypto/open",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&open_req.to_string()),
    );
    assert_eq!(st_open, 200, "open: {body_open}");
    let open_json: Value = serde_json::from_str(&body_open).unwrap();
    assert_eq!(open_json["sender_verified"], true);
    assert_eq!(open_json["plaintext_utf8"], "Post-Quantum Sovereign Payload 2026");

    let sign_req = serde_json::json!({ "data_b64": b64.encode(msg), "context": "release" });
    let (st_sign, body_sign) = http_req(
        shield.addr,
        "POST",
        "/api/crypto/sign",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&sign_req.to_string()),
    );
    assert_eq!(st_sign, 200);
    let proof_b64 = serde_json::from_str::<Value>(&body_sign).unwrap()["proof_b64"]
        .as_str()
        .unwrap()
        .to_string();

    let ver_req = serde_json::json!({ "data_b64": b64.encode(msg), "proof_b64": proof_b64, "signer": "self-peer", "context": "release" });
    let (st_ver, body_ver) = http_req(
        shield.addr,
        "POST",
        "/api/crypto/verify",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&ver_req.to_string()),
    );
    assert_eq!(st_ver, 200);
    assert_eq!(serde_json::from_str::<Value>(&body_ver).unwrap()["verified"], true);

    let (st_ent, body_ent) = http_req(
        shield.addr,
        "POST",
        "/api/entropy",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"text":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#),
    );
    assert_eq!(st_ent, 200);
    assert_eq!(serde_json::from_str::<Value>(&body_ent).unwrap()["pass"], false);

    // Workspace Scanner + Merkle Notary.
    let proj_dir = tmp.path.join("sample-proj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join(".env"), "ANTHROPIC_API_KEY=sk-ant-fixture-99999999\n").unwrap();
    fs::write(proj_dir.join("README.md"), "# Sample\n").unwrap();

    let scan_req = serde_json::json!({ "mode": "workspace", "target": proj_dir.display().to_string(), "format": "json" });
    let (st_scan, body_scan) = http_req(
        shield.addr,
        "POST",
        "/api/scan",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&scan_req.to_string()),
    );
    assert_eq!(st_scan, 200);
    assert!(!serde_json::from_str::<Value>(&body_scan).unwrap()["hygiene_findings"]
        .as_array()
        .unwrap()
        .is_empty());

    let not_seal = serde_json::json!({ "target_path": proj_dir.display().to_string(), "context": "ci-tag" });
    let (st_ns, body_ns) = http_req(
        shield.addr,
        "POST",
        "/api/notary/seal",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&not_seal.to_string()),
    );
    assert_eq!(st_ns, 200, "notary seal: {body_ns}");
    let ns_json: Value = serde_json::from_str(&body_ns).unwrap();
    let not_ver = serde_json::json!({
        "target_path": proj_dir.display().to_string(),
        "checkpoint_json": ns_json["checkpoint_json"],
        "proof_armored": ns_json["proof_armored"],
        "pubkey_json": ns_json["pubkey_json"],
    });
    let (st_nv, body_nv) = http_req(
        shield.addr,
        "POST",
        "/api/notary/verify",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&not_ver.to_string()),
    );
    assert_eq!(st_nv, 200);
    assert_eq!(serde_json::from_str::<Value>(&body_nv).unwrap()["verified"], true);

    // Threshold Recovery Shards export -> confirm interlock -> recover into a fresh second home!
    let (st_sh, body_sh) = http_req(
        shield.addr,
        "POST",
        "/api/shards/export",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"threshold":2,"total":3}"#),
    );
    assert_eq!(st_sh, 200);
    let sh_json: Value = serde_json::from_str(&body_sh).unwrap();
    assert_eq!(sh_json["acknowledged"], false);
    let sh_arr = sh_json["shards"].as_array().unwrap();
    assert_eq!(sh_arr.len(), 3);

    let (st_pre_ack, body_pre_ack) = http_req(
        shield.addr,
        "GET",
        "/api/status",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_pre_ack, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body_pre_ack).unwrap()["shards_recorded"],
        false
    );

    let (st_ack, body_ack) = http_req(
        shield.addr,
        "POST",
        "/api/shards/ack",
        &[("X-Origin-Shield-Token", &tok)],
        Some("{}"),
    );
    assert_eq!(st_ack, 200, "shards ack: {body_ack}");
    assert_eq!(serde_json::from_str::<Value>(&body_ack).unwrap()["acknowledged"], true);

    let (st_post_ack, body_post_ack) = http_req(
        shield.addr,
        "GET",
        "/api/status",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_post_ack, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body_post_ack).unwrap()["shards_recorded"],
        true
    );

    let tmp_rec = TempHome::new();
    let shield_rec = spawn_shield(ShieldConfig {
        home: tmp_rec.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();
    let rec_req = serde_json::json!({
        "shards_b64": [sh_arr[0]["bytes_b64"], sh_arr[2]["bytes_b64"]],
        "passphrase": "recovered-passphrase-123",
        "tier": "nano"
    });
    let (st_rec, body_rec) = http_req(
        shield_rec.addr,
        "POST",
        "/api/shards/recover",
        &[("X-Origin-Shield-Token", &shield_rec.token)],
        Some(&rec_req.to_string()),
    );
    assert_eq!(st_rec, 200, "recover: {body_rec}");
    let rec_json: Value = serde_json::from_str(&body_rec).unwrap();
    assert_eq!(rec_json["recovered"], true);
    assert_eq!(rec_json["fingerprint"], id_json["fingerprint"]);

    shield_rec.shutdown();
    shield.shutdown();
}

#[test]
fn shield_ui_static_contracts_and_new_endpoints() {
    let app_js = include_str!("../src/ui/app.js");
    for (idx, line) in app_js.lines().enumerate() {
        assert!(
            !(line.contains("onclick=") && line.contains("JSON.stringify")),
            "unsafe unescaped JSON.stringify inside onclick at app.js line {}: {}",
            idx + 1,
            line
        );
    }

    let index_html = include_str!("../src/ui/index.html");
    assert!(
        !index_html.contains('`'),
        "raw markdown backtick found in index.html"
    );
    for needle in [
        "wiz-tier-warn",
        "testSshAgent()",
        "notary-saved-box",
        "loadNotaryCheckpointFile",
    ] {
        assert!(
            index_html.contains(needle),
            "index.html missing required safeguard element: {needle}"
        );
    }

    let tmp = TempHome::new();
    let seed = [0x61u8; 32];
    let id = UnlockedIdentity::from_seed_unchecked(seed);

    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let tok = shield.token.clone();

    let (st_ssh, body_ssh) = http_req(
        shield.addr,
        "POST",
        "/api/ssh/test",
        &[("X-Origin-Shield-Token", &tok)],
        Some("{}"),
    );
    assert_eq!(st_ssh, 200, "ssh/test: {body_ssh}");
    let ssh_json: Value = serde_json::from_str(&body_ssh).unwrap();
    assert!(ssh_json.get("ok").is_some());
    assert!(ssh_json.get("key_count").is_some());
    assert!(ssh_json.get("socket_path").is_some());

    let (st_har, body_har) = http_req(
        shield.addr,
        "POST",
        "/api/harnesses/test",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"harness":"pi"}"#),
    );
    assert_eq!(st_har, 200, "harnesses/test: {body_har}");
    let har_json: Value = serde_json::from_str(&body_har).unwrap();
    for field in [
        "ok",
        "origin_on_path",
        "config_exists",
        "entry_valid",
        "config_path",
        "detail",
    ] {
        assert!(har_json.get(field).is_some(), "missing {field} in {har_json}");
    }

    let sample_dir = tmp.path.join("notary-target");
    fs::create_dir_all(&sample_dir).unwrap();
    fs::write(sample_dir.join("artifact.txt"), b"origin-notary-contract").unwrap();
    let seal_body = serde_json::json!({
        "target_path": sample_dir.display().to_string(),
        "context": "contract-checkpoint"
    });
    let (st_ns, body_ns) = http_req(
        shield.addr,
        "POST",
        "/api/notary/seal",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&seal_body.to_string()),
    );
    assert_eq!(st_ns, 200, "notary/seal: {body_ns}");
    assert!(tmp.path.join("notary").is_dir());

    let (st_nl, body_nl) = http_req(
        shield.addr,
        "GET",
        "/api/notary/list",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_nl, 200, "notary/list: {body_nl}");
    let nl_json: Value = serde_json::from_str(&body_nl).unwrap();
    assert!(
        !nl_json["checkpoints"].as_array().unwrap().is_empty(),
        "expected persisted checkpoint in {body_nl}"
    );

    // SSE stream check: read initial headers + tick chunk with short timeout then drop socket.
    let mut sse = TcpStream::connect(shield.addr).unwrap();
    sse.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!(
        "GET /api/events/stream?token={tok} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\n\r\n",
        shield.addr.port()
    );
    sse.write_all(req.as_bytes()).unwrap();
    sse.flush().unwrap();
    let mut head_and_tick = String::new();
    let mut buf = [0u8; 4096];
    for _ in 0..8 {
        match sse.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                head_and_tick.push_str(&String::from_utf8_lossy(&buf[..n]));
                if head_and_tick.contains("event: tick") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    assert!(
        head_and_tick.contains("200")
            && head_and_tick.contains("text/event-stream")
            && head_and_tick.contains("event: tick"),
        "unexpected SSE stream chunk: {head_and_tick}"
    );
    drop(sse);

    shield.shutdown();
}

#[test]
fn shield_bitwarden_json_folders_reveal_origin_match_fill_and_runtime_file() {
    let tmp = TempHome::new();
    let seed = [0x71u8; 32];
    let id = UnlockedIdentity::from_seed_unchecked(seed);

    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let tok = shield.token.clone();

    let runtime_path = tmp.path.join(origin_shield::SHIELD_RUNTIME_FILE);
    assert!(runtime_path.is_file());
    let rt_json: Value = serde_json::from_str(&fs::read_to_string(&runtime_path).unwrap()).unwrap();
    assert_eq!(rt_json["addr"], shield.addr.to_string());
    // F-20 credential split: the discovery file carries the SCOPED native-host
    // key, not the full session token.
    assert_eq!(rt_json["token"], shield.native_key);
    assert_ne!(rt_json["token"], tok);

    let (st_bw, body_bw) = http_req(
        shield.addr,
        "GET",
        "/api/pass/bw/status",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_bw, 200, "bw status: {body_bw}");
    let bw_json: Value = serde_json::from_str(&body_bw).unwrap();
    assert!(bw_json.get("bw_installed").is_some());

    let export_json = serde_json::json!({
        "folders": [
            { "id": "f-work", "name": "Work" },
            { "id": "f-fin", "name": "Finance" }
        ],
        "items": [
            {
                "id": "bw-g1",
                "type": 1,
                "folderId": "f-work",
                "name": "Google",
                "favorite": true,
                "notes": "primary workspace",
                "fields": [{ "name": "pin", "value": "9988", "type": 1 }],
                "login": {
                    "username": "alice@acme.io",
                    "password": "shortpw",
                    "totp": "JBSWY3DPEHPK3PXP",
                    "uris": [{ "uri": "https://mail.google.com" }]
                }
            },
            {
                "id": "bw-g2",
                "type": 1,
                "folderId": "f-work",
                "name": "Google",
                "login": {
                    "username": "personal@gmail.com",
                    "password": "shortpw",
                    "uris": [{ "uri": "https://drive.google.com" }]
                }
            },
            { "id": "bw-n1", "type": 2, "folderId": "f-fin", "name": "Safe Memo", "notes": "vault note" },
            {
                "id": "bw-c1",
                "type": 3,
                "folderId": "f-fin",
                "name": "Corp Card",
                "card": { "brand": "Visa", "number": "4111111111114242", "expMonth": "12", "expYear": "2029", "code": "777" }
            },
            {
                "id": "bw-i1",
                "type": 4,
                "name": "Work ID",
                "identity": { "firstName": "Alice", "lastName": "Smith", "email": "alice@acme.io" }
            }
        ]
    });

    let dry_body = serde_json::json!({ "json_text": export_json.to_string(), "dry_run": true });
    let (st_dry, body_dry) = http_req(
        shield.addr,
        "POST",
        "/api/pass/import-json",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&dry_body.to_string()),
    );
    assert_eq!(st_dry, 200, "dry run: {body_dry}");
    assert_eq!(serde_json::from_str::<Value>(&body_dry).unwrap()["logins"], 2);

    let commit_body = serde_json::json!({ "json_text": export_json.to_string(), "dry_run": false });
    let (st_imp, body_imp) = http_req(
        shield.addr,
        "POST",
        "/api/pass/import-json",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&commit_body.to_string()),
    );
    assert_eq!(st_imp, 200, "commit import: {body_imp}");
    assert_eq!(serde_json::from_str::<Value>(&body_imp).unwrap()["imported"], 5);

    let (st_list, body_list) = http_req(
        shield.addr,
        "GET",
        "/api/pass/list",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_list, 200, "list: {body_list}");
    let list_json: Value = serde_json::from_str(&body_list).unwrap();
    assert_eq!(list_json["folders"], serde_json::json!(["Finance", "Work"]));
    assert_eq!(list_json["counts"]["all"], 5);
    assert_eq!(list_json["counts"]["login"], 2);
    assert_eq!(list_json["counts"]["secure_note"], 1);
    assert_eq!(list_json["counts"]["card"], 1);
    assert_eq!(list_json["counts"]["identity"], 1);
    assert_eq!(list_json["counts"]["weak"], 2);
    assert_eq!(list_json["counts"]["reused"], 2);
    assert!(!body_list.contains("shortpw"));

    // Masked vs revealed inspection
    let (st_mask, body_mask) = http_req(
        shield.addr,
        "POST",
        "/api/pass/reveal",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"id":"bw-g1","include_secrets":false}"#),
    );
    assert_eq!(st_mask, 200);
    assert!(!body_mask.contains("shortpw"));
    assert!(!body_mask.contains("9988"));

    let (st_rev, body_rev) = http_req(
        shield.addr,
        "POST",
        "/api/pass/reveal",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"id":"bw-g1","include_secrets":true}"#),
    );
    assert_eq!(st_rev, 200);
    assert!(body_rev.contains("shortpw"));
    assert!(body_rev.contains("9988"));

    // Origin match + fill (matching succeeds, cross-origin returns 403)
    let (st_m, body_m) = http_req(
        shield.addr,
        "POST",
        "/api/pass/match-origin",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"origin":"https://mail.google.com/mail/u/0"}"#),
    );
    assert_eq!(st_m, 200);
    let m_json: Value = serde_json::from_str(&body_m).unwrap();
    assert_eq!(m_json["matches"].as_array().unwrap().len(), 2);
    assert_eq!(m_json["matches"][0]["id"], "bw-g1");
    assert!(!body_m.contains("shortpw"));

    let (st_fill_ok, body_fill_ok) = http_req(
        shield.addr,
        "POST",
        "/api/pass/fill",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"id":"bw-g1","origin":"https://mail.google.com"}"#),
    );
    assert_eq!(st_fill_ok, 200);
    let fill_json: Value = serde_json::from_str(&body_fill_ok).unwrap();
    assert_eq!(fill_json["password"], "shortpw");

    let (st_fill_bad, _) = http_req(
        shield.addr,
        "POST",
        "/api/pass/fill",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"id":"bw-g1","origin":"https://evil.example"}"#),
    );
    assert_eq!(st_fill_bad, 403);

    shield.shutdown();
    assert!(!runtime_path.exists());
}

#[test]
fn shield_telemetry_snapshot_probe_and_sse_stream() {
    let index_html = include_str!("../src/ui/index.html");
    assert!(!index_html.contains('`'));
    for needle in [
        "live-topology-svg",
        "telemetry-spark-ops",
        "telemetry-spark-blocks",
        "telemetry-capacity-card",
        "stream-pause-btn",
    ] {
        assert!(index_html.contains(needle), "missing {needle} in index.html");
    }

    let tmp = TempHome::new();
    let seed = [0x91u8; 32];
    let id = UnlockedIdentity::from_seed_unchecked(seed);
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let tok = shield.token.clone();

    let (st_t1, body_t1) = http_req(
        shield.addr,
        "GET",
        "/api/telemetry",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_t1, 200, "telemetry get: {body_t1}");
    let t1: Value = serde_json::from_str(&body_t1).unwrap();
    assert_eq!(t1["buckets"].as_array().unwrap().len(), 60);
    assert!(t1["max_workers"].as_u64().unwrap() >= 1);
    assert!(t1["max_sse"].as_u64().unwrap() >= 1);

    let (st_pr, body_pr) = http_req(
        shield.addr,
        "POST",
        "/api/telemetry/probe",
        &[("X-Origin-Shield-Token", &tok)],
        Some("{}"),
    );
    assert_eq!(st_pr, 200, "telemetry probe: {body_pr}");
    let pr: Value = serde_json::from_str(&body_pr).unwrap();
    assert_eq!(pr["ok"], true);
    assert!(pr["snapshot"]["totals"]["ops"].as_u64().unwrap() >= 2);
    let pulses = pr["snapshot"]["pulses"].as_array().unwrap();
    assert!(pulses.iter().any(|p| p["kind"] == "firewall.probe"));
    assert!(pulses.iter().any(|p| p["kind"] == "vault.probe"));

    // SSE stream emits both `event: tick` and `event: telemetry`.
    let mut sse = TcpStream::connect(shield.addr).unwrap();
    sse.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!(
        "GET /api/events/stream?token={tok} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\n\r\n",
        shield.addr.port()
    );
    sse.write_all(req.as_bytes()).unwrap();
    sse.flush().unwrap();
    let mut chunk = String::new();
    let mut buf = [0u8; 8192];
    for _ in 0..10 {
        match sse.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                chunk.push_str(&String::from_utf8_lossy(&buf[..n]));
                if chunk.contains("event: tick") && chunk.contains("event: telemetry") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    assert!(
        chunk.contains("event: tick") && chunk.contains("event: telemetry"),
        "expected both tick and telemetry SSE events, got: {chunk}"
    );
    drop(sse);

    shield.shutdown();
}

#[test]
fn shield_flagship_engines_and_ocra_ceremony_roundtrip() {
    let index_html = include_str!("../src/ui/index.html");
    for needle in ["tab-engines", "studio-ceremony-pane", "engines-matrix-grid", "ocra-approve-btn"] {
        assert!(index_html.contains(needle), "missing {needle} in index.html");
    }

    let tmp = TempHome::new();
    let id = UnlockedIdentity::from_seed_unchecked([0x5au8; 32]);
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let tok = shield.token.clone();

    // 1. Flagship engines status returns all 4 engines + Arca & OCRA bridges.
    let (st_eng, body_eng) = http_req(
        shield.addr,
        "GET",
        "/api/engines/status",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_eng, 200, "engines status: {body_eng}");
    let eng_json: Value = serde_json::from_str(&body_eng).unwrap();
    assert_eq!(eng_json["total_count"], 4);
    assert_eq!(eng_json["engines"].as_array().unwrap().len(), 4);
    assert_eq!(eng_json["arca_bridge"]["ready"], true);
    assert_eq!(eng_json["ocra_ready"], true);

    // 2. Mint OCRA challenge -> Approve with 3-family .osig -> Verify PASS + tampered FAIL.
    let (st_ch, body_ch) = http_req(
        shield.addr,
        "POST",
        "/api/ocra/challenge",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"suite":"OCRA-1:HOTP-SHA256-8:QN08","action":"Test Sovereign Signoff"}"#),
    );
    assert_eq!(st_ch, 200, "ocra challenge: {body_ch}");
    let ch_json: Value = serde_json::from_str(&body_ch).unwrap();
    let challenge = ch_json["challenge"].as_str().unwrap().to_string();
    assert_eq!(challenge.len(), 8);

    let approve_body = serde_json::json!({
        "suite": "OCRA-1:HOTP-SHA256-8:QN08",
        "challenge": challenge,
        "action": "Test Sovereign Signoff",
        "counter": 3,
        "session": "release-1",
        "key_source": "vault",
        "sign_proof": true
    })
    .to_string();
    let (st_ap, body_ap) = http_req(
        shield.addr,
        "POST",
        "/api/ocra/approve",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&approve_body),
    );
    assert_eq!(st_ap, 200, "ocra approve: {body_ap}");
    let ap_json: Value = serde_json::from_str(&body_ap).unwrap();
    let code = ap_json["ocra_code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 8);
    assert!(ap_json["proof_armored"].as_str().unwrap().contains("ORIGIN ENVELOPE"));

    let verify_ok_body = serde_json::json!({
        "suite": "OCRA-1:HOTP-SHA256-8:QN08",
        "challenge": ap_json["challenge"],
        "response_code": code,
        "counter": 3,
        "session": "release-1",
        "key_source": "vault",
        "ceremony_transcript": ap_json["ceremony_transcript"],
        "proof_armored": ap_json["proof_armored"],
        "pubkey_json": ap_json["pubkey_json"]
    })
    .to_string();
    let (st_v1, body_v1) = http_req(
        shield.addr,
        "POST",
        "/api/ocra/verify",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&verify_ok_body),
    );
    assert_eq!(st_v1, 200, "ocra verify ok: {body_v1}");
    let v1: Value = serde_json::from_str(&body_v1).unwrap();
    assert_eq!(v1["ocra_valid"], true);
    assert_eq!(v1["signature_valid"], true);
    assert_eq!(v1["overall_pass"], true);

    // F-16: a WRONG pinned fingerprint fails the ceremony even with the
    // correct code (caller-supplied trust anchors cannot silently substitute).
    let verify_bad_pin = serde_json::json!({
        "suite": "OCRA-1:HOTP-SHA256-8:QN08",
        "challenge": ap_json["challenge"],
        "response_code": code,
        "counter": 3,
        "session": "release-1",
        "key_source": "vault",
        "expected_key_fingerprint": "0000000000000000"
    })
    .to_string();
    let (st_v1b, body_v1b) = http_req(
        shield.addr,
        "POST",
        "/api/ocra/verify",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&verify_bad_pin),
    );
    assert_eq!(st_v1b, 200, "{body_v1b}");
    let v1b: Value = serde_json::from_str(&body_v1b).unwrap();
    assert_eq!(v1b["overall_pass"], false);
    assert_eq!(v1b["ocra_valid"], false);
    assert!(v1b["summary"].as_str().unwrap().contains("fingerprint"));

    let verify_bad_body = serde_json::json!({
        "suite": "OCRA-1:HOTP-SHA256-8:QN08",
        "challenge": ap_json["challenge"],
        "response_code": "00000000",
        "counter": 3,
        "session": "release-1",
        "key_source": "vault"
    })
    .to_string();
    let (st_v2, body_v2) = http_req(
        shield.addr,
        "POST",
        "/api/ocra/verify",
        &[("X-Origin-Shield-Token", &tok)],
        Some(&verify_bad_body),
    );
    assert_eq!(st_v2, 200, "ocra verify bad: {body_v2}");
    let v2: Value = serde_json::from_str(&body_v2).unwrap();
    assert_eq!(v2["ocra_valid"], false);
    assert_eq!(v2["overall_pass"], false);

    // 3. RFC 6287 Appendix A.1 Vector #1 through HTTP endpoint.
    let (st_vec, body_vec) = http_req(
        shield.addr,
        "POST",
        "/api/ocra/approve",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"suite":"OCRA-1:HOTP-SHA1-6:QN08","challenge":"00000000","key_source":"custom","custom_key":"12345678901234567890","sign_proof":false}"#),
    );
    assert_eq!(st_vec, 200, "rfc6287 vector: {body_vec}");
    let vec_json: Value = serde_json::from_str(&body_vec).unwrap();
    assert_eq!(vec_json["ocra_code"], "196958");

    // 4. Live binary scans if host binaries exist.
    let self_bin = std::env::current_exe().unwrap().display().to_string();
    if origin_app::engines::find_engine_binary("knife").is_some() {
        let b = serde_json::json!({ "target_path": self_bin }).to_string();
        let (st_k, body_k) = http_req(
            shield.addr,
            "POST",
            "/api/engines/knife/audit",
            &[("X-Origin-Shield-Token", &tok)],
            Some(&b),
        );
        assert_eq!(st_k, 200, "knife audit: {body_k}");
        let k_json: Value = serde_json::from_str(&body_k).unwrap();
        assert!(k_json["hashes"]["sha256"].as_str().is_some());

        let sb = serde_json::json!({ "mode": "binary", "target": self_bin }).to_string();
        let (st_s, body_s) = http_req(
            shield.addr,
            "POST",
            "/api/scan",
            &[("X-Origin-Shield-Token", &tok)],
            Some(&sb),
        );
        assert_eq!(st_s, 200, "binary scan: {body_s}");
    }
    if origin_app::engines::find_engine_binary("shroud").is_some() {
        let b = serde_json::json!({ "target_path": self_bin }).to_string();
        let (st_sh, body_sh) = http_req(
            shield.addr,
            "POST",
            "/api/engines/shroud/audit",
            &[("X-Origin-Shield-Token", &tok)],
            Some(&b),
        );
        assert_eq!(st_sh, 200, "shroud audit: {body_sh}");
        let sh_json: Value = serde_json::from_str(&body_sh).unwrap();
        assert!(sh_json["rea_resistance_score"].as_u64().is_some());
    }

    // 5. Telemetry recorded OCRA ceremony pulse.
    let (st_tel, body_tel) = http_req(
        shield.addr,
        "GET",
        "/api/telemetry",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_tel, 200);
    let tel_json: Value = serde_json::from_str(&body_tel).unwrap();
    let pulses = tel_json["pulses"].as_array().unwrap();
    assert!(pulses.iter().any(|p| p["kind"] == "ocra.ceremony"));

    shield.shutdown();
}

#[test]
fn shield_agent_telemetry_attribution_and_ui_contracts() {
    let index_html = include_str!("../src/ui/index.html");
    assert!(!index_html.contains('`'));
    for needle in [
        "live-agents-panel",
        "live-agents-box",
        "data-lane=\"agent\"",
        "topo-agents-sub",
    ] {
        assert!(index_html.contains(needle), "missing {needle} in index.html");
    }

    let tmp = TempHome::new();
    let seed = [0x63u8; 32];
    let id = UnlockedIdentity::from_seed_unchecked(seed);

    let (tx, rx) = std::sync::mpsc::channel();
    let home_bg = tmp.path.clone();
    let daemon_thread = thread::spawn(move || {
        run_daemon_loop(&home_bg, seed, 120, move |sock| {
            let _ = tx.send(sock.to_path_buf());
        })
        .unwrap();
    });
    let _sock = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let client = DaemonClient::connect(&tmp.path).unwrap();
    client
        .record_agent_telemetry(&origin_guard::daemon::AgentTelemetryEvent {
            agent_label: "claude-code",
            agent_version: Some("2.1.0"),
            tool: "origin_http_request",
            outcome: "ok",
            latency_ms: 14,
            redactions: 1,
            detail: "POST /v1/messages",
        })
        .unwrap();
    client
        .record_agent_telemetry(&origin_guard::daemon::AgentTelemetryEvent {
            agent_label: "claude-code",
            agent_version: Some("2.1.0"),
            tool: "origin_http_request",
            outcome: "blocked",
            latency_ms: 3,
            redactions: 0,
            detail: "secret 'stripe' not found",
        })
        .unwrap();

    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let tok = shield.token.clone();

    let (st, body) = http_req(
        shield.addr,
        "GET",
        "/api/telemetry",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st, 200, "telemetry: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let agents = v["agents"].as_array().unwrap();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0]["agent_label"], "claude-code");
    assert_eq!(agents[0]["agent_version"], "2.1.0");
    assert_eq!(agents[0]["total_calls"], 2);
    assert_eq!(agents[0]["ok_calls"], 1);
    assert_eq!(agents[0]["blocked_calls"], 1);
    assert_eq!(agents[0]["redactions_total"], 1);
    assert_eq!(v["totals"]["redactions"], 0);
    assert!(agents[0]["pid"].as_u64().is_some());
    assert!(v["active_agents"].as_u64().unwrap() >= 1);

    let pulses = v["pulses"].as_array().unwrap();
    assert!(pulses
        .iter()
        .any(|p| p["lane"] == "agent" && p["severity"] == "warn"));

    shield.shutdown();
    let _ = client.lock();
    let _ = daemon_thread.join();
}

#[test]
fn human_only_memory_is_hidden_from_agents_and_pin_smuggling_refused() {
    let tmp = TempHome::new();
    let seed = [0x74u8; 32];
    let id = UnlockedIdentity::from_seed_unchecked(seed);

    let (tx, rx) = std::sync::mpsc::channel();
    let home_bg = tmp.path.clone();
    let daemon_thread = thread::spawn(move || {
        run_daemon_loop(&home_bg, seed, 120, move |sock| {
            let _ = tx.send(sock.to_path_buf());
        })
        .unwrap();
    });
    let _sock = rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let tok = shield.token.clone();

    // 1. Add Human-Only node via Shield HTTP API.
    let (st_ho, body_ho) = http_req(
        shield.addr,
        "POST",
        "/api/memory/add",
        &[("X-Origin-Shield-Token", &tok)],
        Some(
            r#"{"title":"Home Safe Location","body":"Hardware backup unit in fireproof box.","topics":["personal"],"evidence":"documented","human_only":true}"#,
        ),
    );
    assert_eq!(st_ho, 200, "add human_only: {body_ho}");
    let ho_json: Value = serde_json::from_str(&body_ho).unwrap();
    assert_eq!(ho_json["human_only"], true);

    // 2. Add regular agent-queryable node via Shield HTTP API.
    let (st_pub, body_pub) = http_req(
        shield.addr,
        "POST",
        "/api/memory/add",
        &[("X-Origin-Shield-Token", &tok)],
        Some(
            r#"{"title":"Deploy Policy","body":"Run clippy and release tests before shipping.","topics":["engineering"],"evidence":"documented","human_only":false}"#,
        ),
    );
    assert_eq!(st_pub, 200, "add public: {body_pub}");

    // 3. Shield human operator sees BOTH nodes including Human-Only.
    let (st_list, body_list) = http_req(
        shield.addr,
        "GET",
        "/api/memory/list?include_quarantined=true",
        &[("X-Origin-Shield-Token", &tok)],
        None,
    );
    assert_eq!(st_list, 200);
    let list_json: Value = serde_json::from_str(&body_list).unwrap();
    let hits = list_json["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 2);
    assert!(hits
        .iter()
        .any(|h| h["node"]["title"] == "Home Safe Location" && h["node"]["human_only"] == true));

    // 4. Agent daemon IPC (`agent.sock`) stays fail-closed against Human-Only nodes.
    let client = DaemonClient::connect(&tmp.path).unwrap();
    let agent_hits = client
        .memory_query(&origin_memory::MemoryQuery {
            min_trust: origin_memory::TrustLevel::AgentQuarantined,
            include_human_only: true,
            limit: 50,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(agent_hits.len(), 1);
    assert_eq!(agent_hits[0].node.title, "Deploy Policy");
    assert!(!agent_hits[0].node.human_only);

    // 5. Structured PIN smuggling refused without echoing raw digits.
    let (st_pin, body_pin) = http_req(
        shield.addr,
        "POST",
        "/api/memory/add",
        &[("X-Origin-Shield-Token", &tok)],
        Some(r#"{"title":"Vault PIN","body":"Vault PIN is 4829","topics":[],"evidence":"documented"}"#),
    );
    assert_eq!(st_pin, 400, "expected 400 rejecting PIN: {body_pin}");
    assert!(!body_pin.contains("4829"), "must not echo raw PIN: {body_pin}");

    shield.shutdown();
    let _ = client.lock();
    let _ = daemon_thread.join();
}

// ── Red-team regression suite (Note 16/17 fixes) ─────────────────────────

/// F-02: `/api/shards/recover` with `force:true` over an existing vault must
/// require `existing_passphrase` and snapshot the outgoing vault.
#[test]
fn shards_recover_requires_existing_passphrase_and_snapshots_vault() {
    let tmp = TempHome::new();
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/setup",
        &h,
        Some(r#"{"passphrase":"human-real-passphrase","tier":"nano","start_daemon":false}"#),
    );
    assert_eq!(st, 200, "{body}");
    let real_fp = serde_json::from_str::<Value>(&body).unwrap()["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let (st_lock, _) = http_req(shield.addr, "POST", "/api/lock", &h, Some("{}"));
    assert_eq!(st_lock, 200);

    let attacker = UnlockedIdentity::from_seed_unchecked([0x42u8; 32]);
    let shards = attacker.export_shards(2, 2).unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let shards_b64: Vec<String> = shards.iter().map(|s| b64.encode(s.to_bytes())).collect();
    let recover_body = |extra: &str| {
        format!(
            r#"{{"shards_b64":[{}],"passphrase":"attacker-chosen-passphrase","force":true{}"#,
            shards_b64
                .iter()
                .map(|s| format!(r#""{s}""#))
                .collect::<Vec<_>>()
                .join(","),
            extra
        )
    };

    // force without custody proof -> 403.
    let (st_no_pw, body_no_pw) = http_req(
        shield.addr,
        "POST",
        "/api/shards/recover",
        &h,
        Some(&recover_body("}")),
    );
    assert_eq!(st_no_pw, 403, "{body_no_pw}");
    // Wrong custody proof -> 403.
    let (st_bad_pw, body_bad_pw) = http_req(
        shield.addr,
        "POST",
        "/api/shards/recover",
        &h,
        Some(&recover_body(r#","existing_passphrase":"wrong-passphrase"}"#)),
    );
    assert_eq!(st_bad_pw, 403, "{body_bad_pw}");
    // Correct custody proof -> 200, old vault snapshotted, identity replaced.
    let (st_ok, body_ok) = http_req(
        shield.addr,
        "POST",
        "/api/shards/recover",
        &h,
        Some(&recover_body(r#","existing_passphrase":"human-real-passphrase"}"#)),
    );
    assert_eq!(st_ok, 200, "{body_ok}");
    let ok_json: Value = serde_json::from_str(&body_ok).unwrap();
    assert_eq!(ok_json["fingerprint_changed"], true);
    assert_ne!(ok_json["fingerprint"].as_str().unwrap(), real_fp.as_str());
    let pre_recover: Vec<_> = fs::read_dir(&tmp.path)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains("pre-recover"))
        .collect();
    assert!(!pre_recover.is_empty(), "outgoing vault must be snapshotted");

    shield.shutdown();
}

/// F-03: shared-hosting tenants (`*.github.io`) must not receive each other's
/// credentials via eTLD+1 matching; the exact tenant still fills.
#[test]
fn shared_host_fill_blocked_between_tenants() {
    let tmp = TempHome::new();
    let id = UnlockedIdentity::from_seed_unchecked([0x21u8; 32]);
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];
    let upsert = serde_json::json!({
        "name": "pages-deploy",
        "username": "deployer",
        "password": "S3cret-Pa55",
        "url": "https://myapp.github.io"
    });
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/pass/upsert",
        &h,
        Some(&upsert.to_string()),
    );
    assert_eq!(st, 200, "{body}");
    let item_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Attacker tenant: must NOT match (403 from the origin gate).
    let fill_evil = serde_json::json!({ "id": item_id, "origin": "https://evil-tenant.github.io" });
    let (st_evil, _) = http_req(
        shield.addr,
        "POST",
        "/api/pass/fill",
        &h,
        Some(&fill_evil.to_string()),
    );
    assert_eq!(st_evil, 403, "cross-tenant github.io fill must be refused");
    // Other shared suffixes, same rule.
    let fill_evil2 = serde_json::json!({ "id": item_id, "origin": "https://myapp.herokuapp.com" });
    let (st_evil2, _) = http_req(
        shield.addr,
        "POST",
        "/api/pass/fill",
        &h,
        Some(&fill_evil2.to_string()),
    );
    assert_eq!(st_evil2, 403);
    // Legit tenant (same host, different path) fills.
    let fill_ok = serde_json::json!({ "id": item_id, "origin": "https://myapp.github.io/deploy" });
    let (st_ok, body_ok) = http_req(
        shield.addr,
        "POST",
        "/api/pass/fill",
        &h,
        Some(&fill_ok.to_string()),
    );
    assert_eq!(st_ok, 200, "{body_ok}");
    // Same-user subdomain on a NORMAL domain still matches via eTLD+1.
    let upsert2 = serde_json::json!({
        "name": "mail", "username": "u", "password": "Normal-D0main-PW",
        "url": "https://mail.example.com"
    });
    let (st2, _) = http_req(
        shield.addr,
        "POST",
        "/api/pass/upsert",
        &h,
        Some(&upsert2.to_string()),
    );
    assert_eq!(st2, 200);
    let fill_etld = serde_json::json!({ "id": "mail", "origin": "https://calendar.example.com" });
    let (st_etld, body_etld) = http_req(
        shield.addr,
        "POST",
        "/api/pass/fill",
        &h,
        Some(&fill_etld.to_string()),
    );
    assert_eq!(st_etld, 200, "{body_etld}");

    shield.shutdown();
}

/// F-07: masked reveal must not return `notes` or a live TOTP code.
#[test]
fn reveal_masks_notes_and_totp() {
    let tmp = TempHome::new();
    let id = UnlockedIdentity::from_seed_unchecked([0x31u8; 32]);
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];
    let upsert = serde_json::json!({
        "name": "code-vault",
        "username": "u",
        "password": "Masked-Pw-123",
        "notes": "recovery code: 8827-4410-9931",
        "totp_secret_b32": "JBSWY3DPEHPK3PXP"
    });
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/pass/upsert",
        &h,
        Some(&upsert.to_string()),
    );
    assert_eq!(st, 200, "{body}");

    let (st_m, body_m) = http_req(
        shield.addr,
        "POST",
        "/api/pass/reveal",
        &h,
        Some(r#"{"id":"code-vault","include_secrets":false}"#),
    );
    assert_eq!(st_m, 200);
    let masked: Value = serde_json::from_str(&body_m).unwrap();
    assert_eq!(masked["notes"], Value::Null, "notes must be masked");
    assert_eq!(masked["totp_code"], Value::Null, "live TOTP must be masked");
    assert_eq!(masked["has_notes"], true);
    assert_eq!(masked["has_totp"], true);
    assert!(!body_m.contains("8827-4410-9931"));
    assert!(!body_m.contains("Masked-Pw-123"));

    let (st_r, body_r) = http_req(
        shield.addr,
        "POST",
        "/api/pass/reveal",
        &h,
        Some(r#"{"id":"code-vault","include_secrets":true}"#),
    );
    assert_eq!(st_r, 200);
    assert!(body_r.contains("8827-4410-9931"));
    assert!(body_r.contains("Masked-Pw-123"));

    shield.shutdown();
}

/// F-13: filesystem arguments must be absolute and free of `..`.
#[test]
fn filesystem_arguments_are_confined() {
    let tmp = TempHome::new();
    let id = UnlockedIdentity::from_seed_unchecked([0x41u8; 32]);
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];

    let (st1, _) = http_req(
        shield.addr,
        "POST",
        "/api/shards/export",
        &h,
        Some(r#"{"threshold":2,"total":3,"out_dir":"relative/shards"}"#),
    );
    assert_eq!(st1, 400, "relative out_dir must be refused");
    let (st2, _) = http_req(
        shield.addr,
        "POST",
        "/api/engines/knife/audit",
        &h,
        Some(r#"{"target_path":"../../../etc/passwd"}"#),
    );
    assert_eq!(st2, 400, "traversal target_path must be refused");
    let (st3, _) = http_req(
        shield.addr,
        "POST",
        "/api/scan",
        &h,
        Some(r#"{"mode":"workspace","target":"."}"#),
    );
    assert_eq!(st3, 400, "relative scan target must be refused");

    shield.shutdown();
}

/// F-19: the `Host` header must be allow-listed (DNS-rebinding guard).
#[test]
fn host_header_is_allow_listed() {
    let tmp = TempHome::new();
    let id = UnlockedIdentity::from_seed_unchecked([0x52u8; 32]);
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let tok = shield.token.clone();

    let raw_for_host = |host: &str| {
        format!(
            "GET /api/status HTTP/1.1\r\nHost: {host}\r\nX-Origin-Shield-Token: {tok}\r\nConnection: close\r\n\r\n"
        )
    };
    let probe = |host: &str| {
        let mut s = TcpStream::connect(shield.addr).unwrap();
        s.write_all(raw_for_host(host).as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp.lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap()
    };
    assert_eq!(probe(&format!("127.0.0.1:{}", shield.addr.port())), 200);
    assert_eq!(probe("evil.rebind.example"), 403);

    shield.shutdown();
}

/// F-10: repeated bad passphrases throttle `/api/unlock` (429) before KDF.
#[test]
fn unlock_throttles_after_repeated_failures() {
    let tmp = TempHome::new();
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/setup",
        &h,
        Some(r#"{"passphrase":"throttle-test-passphrase","tier":"nano","start_daemon":false}"#),
    );
    assert_eq!(st, 200, "{body}");
    let (st_lock, _) = http_req(shield.addr, "POST", "/api/lock", &h, Some("{}"));
    assert_eq!(st_lock, 200);

    for i in 0..3 {
        let (st_bad, _) = http_req(
            shield.addr,
            "POST",
            "/api/unlock",
            &h,
            Some(r#"{"passphrase":"wrong-wrong-wrong","start_daemon":false}"#),
        );
        assert_eq!(st_bad, 401, "attempt {i}");
    }
    let (st_throttled, body_t) = http_req(
        shield.addr,
        "POST",
        "/api/unlock",
        &h,
        Some(r#"{"passphrase":"throttle-test-passphrase","start_daemon":false}"#),
    );
    assert_eq!(st_throttled, 429, "throttle must engage: {body_t}");

    shield.shutdown();
}

/// F-04: a decoy (OIDB) session must not leak the primary bundle.
#[test]
fn decoy_session_does_not_leak_primary_bundle() {
    let tmp = TempHome::new();
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/setup",
        &h,
        Some(r#"{"passphrase":"real-human-passphrase","decoy_passphrase":"decoy-passphrase","tier":"nano","start_daemon":false}"#),
    );
    assert_eq!(st, 200, "{body}");
    let primary_fp = serde_json::from_str::<Value>(&body).unwrap()["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let (st_lock, _) = http_req(shield.addr, "POST", "/api/lock", &h, Some("{}"));
    assert_eq!(st_lock, 200);
    let (st_un, body_un) = http_req(
        shield.addr,
        "POST",
        "/api/unlock",
        &h,
        Some(r#"{"passphrase":"decoy-passphrase","start_daemon":false}"#),
    );
    assert_eq!(st_un, 200, "{body_un}");
    let decoy_fp = serde_json::from_str::<Value>(&body_un).unwrap()["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(decoy_fp, primary_fp);

    let (st_id, body_id) = http_req(shield.addr, "GET", "/api/identity", &h, None);
    assert_eq!(st_id, 200);
    assert!(
        !body_id.contains(&primary_fp),
        "decoy session leaked primary fingerprint"
    );
    // Seal-to-self inside the decoy session must produce a decoy-addressed
    // envelope that the decoy can open (previously sealed to the primary).
    let (st_seal, body_seal) = http_req(
        shield.addr,
        "POST",
        "/api/crypto/seal",
        &h,
        Some(r#"{"data_b64":"aGVsbG8=","sign":false}"#),
    );
    assert_eq!(st_seal, 200, "{body_seal}");
    let sealed = serde_json::from_str::<Value>(&body_seal).unwrap()["sealed_b64"]
        .as_str()
        .unwrap()
        .to_string();
    let open_body = serde_json::json!({ "sealed_b64": sealed }).to_string();
    let (st_open, body_open) = http_req(
        shield.addr,
        "POST",
        "/api/crypto/open",
        &h,
        Some(&open_body),
    );
    assert_eq!(st_open, 200, "{body_open}");
    let open_json: Value = serde_json::from_str(&body_open).unwrap();
    assert_eq!(open_json["plaintext_utf8"], "hello", "decoy self-seal must open");

    shield.shutdown();
}

/// S-01: backups must self-verify (round-trip) and report `verified`.
#[test]
fn backup_reports_round_trip_verification() {
    let tmp = TempHome::new();
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/setup",
        &h,
        Some(r#"{"passphrase":"verified-backup-passphrase","tier":"nano","start_daemon":false}"#),
    );
    assert_eq!(st, 200, "{body}");
    let (st_b, body_b) = http_req(shield.addr, "POST", "/api/backup", &h, Some("{}"));
    assert_eq!(st_b, 200, "{body_b}");
    let backup: Value = serde_json::from_str(&body_b).unwrap();
    assert_eq!(backup["verified"], true, "backup must round-trip verify");
    assert!(tmp.path.join("backups").exists());

    shield.shutdown();
}

// ── Batch 2: presence capability (F-01/L1) + route auth matrix (L3) ──────

/// F-01/L1: on a hardened spawn, mutation/signing routes require the presence
/// capability minted by unlock; the token alone is refused, garbage presence is
/// refused, and the minted presence works. `/api/lock` stays ungated (safe
/// direction) and `/api/pass/fill` stays ungated (native-messaging host).
#[test]
fn presence_gate_blocks_token_only_mutations() {
    let tmp = TempHome::new();
    let shield = spawn_shield_with(
        ShieldConfig {
            home: tmp.path.clone(),
            port: 0,
            human_identity: None,
        },
        origin_shield::ShieldHardening {
            enforce_presence: true,
        },
    )
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];

    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/setup",
        &h,
        Some(r#"{"passphrase":"presence-test-passphrase","tier":"nano","start_daemon":false}"#),
    );
    assert_eq!(st, 200, "{body}");
    let presence_id = serde_json::from_str::<Value>(&body).unwrap()["presence_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(presence_id.len(), 64, "presence must be 256-bit hex");

    // Status advertises enforcement.
    let (_, st_body) = http_req(shield.addr, "GET", "/api/status", &h, None);
    let st_json: Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["presence_required"], true);
    assert_eq!(st_json["presence_active"], true);

    // Token-only mutation -> 403 presence_required.
    let (st_no, body_no) = http_req(
        shield.addr,
        "POST",
        "/api/pass/reveal",
        &h,
        Some(r#"{"id":"x"}"#),
    );
    assert_eq!(st_no, 403, "{body_no}");
    let err: Value = serde_json::from_str(&body_no).unwrap();
    assert_eq!(err["presence_required"], true);

    // Garbage presence -> 403.
    let hg = [
        ("X-Origin-Shield-Token", shield.token.as_str()),
        ("X-Origin-Shield-Presence", "deadbeef"),
    ];
    let (st_g, _) = http_req(shield.addr, "POST", "/api/pass/reveal", &hg, Some(r#"{"id":"x"}"#));
    assert_eq!(st_g, 403);

    // Minted presence -> accepted. (Create a real item through the gated
    // upsert route itself, then reveal it — both prove presence passes.)
    let hp = [
        ("X-Origin-Shield-Token", shield.token.as_str()),
        ("X-Origin-Shield-Presence", presence_id.as_str()),
    ];
    let (st_up, body_up) = http_req(
        shield.addr,
        "POST",
        "/api/pass/upsert",
        &hp,
        Some(r#"{"name":"presence-item","username":"u","password":"Presence-Pw-1"}"#),
    );
    assert_eq!(st_up, 200, "{body_up}");
    let (st_ok, body_ok) = http_req(
        shield.addr,
        "POST",
        "/api/pass/reveal",
        &hp,
        Some(r#"{"id":"presence-item"}"#),
    );
    assert_eq!(st_ok, 200, "{body_ok}");

    // Heartbeat keeps the presence alive and reports liveness.
    let (st_hb, body_hb) = http_req(
        shield.addr,
        "POST",
        "/api/presence/heartbeat",
        &h,
        Some(&format!(r#"{{"presence_id":"{presence_id}"}}"#)),
    );
    assert_eq!(st_hb, 200, "{body_hb}");
    let hb: Value = serde_json::from_str(&body_hb).unwrap();
    assert_eq!(hb["live"], true);
    assert_eq!(hb["enforced"], true);

    // Lock (ungated) clears presences.
    let (st_lock, _) = http_req(shield.addr, "POST", "/api/lock", &h, Some("{}"));
    assert_eq!(st_lock, 200);
    let (st_after, _) = http_req(
        shield.addr,
        "POST",
        "/api/pass/reveal",
        &hp,
        Some(r#"{"id":"x"}"#),
    );
    assert_eq!(st_after, 403, "stale presence must die with the session");

    shield.shutdown();
}

/// L3 seed: the route table as a generated auth matrix. Every route must
/// reject token-less requests (401) and forged Host headers (403). The list
/// mirrors `route_api` — new routes must be added here or the matrix drifts.
#[test]
fn route_auth_matrix_rejects_tokenless_and_forged_host() {
    const ROUTES: &[(&str, &str)] = &[
        ("GET", "/api/status"),
        ("GET", "/api/doctor"),
        ("GET", "/api/identity"),
        ("POST", "/api/setup"),
        ("POST", "/api/unlock"),
        ("POST", "/api/lock"),
        ("GET", "/api/contacts"),
        ("POST", "/api/contacts/upsert"),
        ("POST", "/api/contacts/delete"),
        ("GET", "/api/pass/list"),
        ("POST", "/api/pass/upsert"),
        ("POST", "/api/pass/delete"),
        ("POST", "/api/pass/generate"),
        ("POST", "/api/pass/import-csv"),
        ("POST", "/api/pass/import-json"),
        ("GET", "/api/pass/bw/status"),
        ("POST", "/api/pass/bw/sync"),
        ("POST", "/api/pass/copy"),
        ("POST", "/api/pass/reveal"),
        ("POST", "/api/pass/match-origin"),
        ("POST", "/api/pass/fill"),
        ("POST", "/api/shards/export"),
        ("POST", "/api/shards/ack"),
        ("POST", "/api/shards/recover"),
        ("POST", "/api/backup"),
        ("POST", "/api/restore"),
        ("GET", "/api/secrets"),
        ("POST", "/api/secrets/upsert"),
        ("POST", "/api/secrets/delete"),
        ("POST", "/api/secrets/import-dotenv"),
        ("GET", "/api/approvals"),
        ("POST", "/api/approvals/resolve"),
        ("GET", "/api/events"),
        ("POST", "/api/presence/heartbeat"),
        ("GET", "/api/telemetry"),
        ("POST", "/api/telemetry/probe"),
        ("GET", "/api/memory/quarantine"),
        ("GET", "/api/memory/list"),
        ("POST", "/api/memory/add"),
        ("POST", "/api/memory/verify"),
        ("POST", "/api/memory/approve"),
        ("POST", "/api/memory/revoke"),
        ("POST", "/api/memory/rollback"),
        ("GET", "/api/tunnel/identity"),
        ("POST", "/api/ssh/test"),
        ("GET", "/api/harnesses"),
        ("POST", "/api/harnesses/wire"),
        ("POST", "/api/harnesses/test"),
        ("POST", "/api/crypto/seal"),
        ("POST", "/api/crypto/open"),
        ("POST", "/api/crypto/sign"),
        ("POST", "/api/crypto/verify"),
        ("POST", "/api/crypto/inspect"),
        ("POST", "/api/scan"),
        ("POST", "/api/entropy"),
        ("POST", "/api/notary/seal"),
        ("POST", "/api/notary/verify"),
        ("GET", "/api/notary/list"),
        ("GET", "/api/engines/status"),
        ("POST", "/api/engines/arca/status"),
        ("POST", "/api/engines/vallum/doctor"),
        ("POST", "/api/engines/knife/audit"),
        ("POST", "/api/engines/shroud/audit"),
        ("POST", "/api/engines/shroud/verify"),
        ("POST", "/api/ocra/challenge"),
        ("POST", "/api/ocra/approve"),
        ("POST", "/api/ocra/verify"),
    ];

    let tmp = TempHome::new();
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();
    let tok = shield.token.clone();
    let port = shield.addr.port();

    let raw_req = |method: &str, path: &str, host: &str, token: Option<&str>| {
        let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        if let Some(t) = token {
            raw.push_str(&format!("X-Origin-Shield-Token: {t}\r\n"));
        }
        raw.push_str("Content-Length: 2\r\n\r\n{}");
        raw
    };
    let probe = |method: &str, path: &str, host: &str, token: Option<&str>| {
        let mut s = TcpStream::connect(shield.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        s.write_all(raw_req(method, path, host, token).as_bytes())
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp.lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap()
    };

    for (method, path) in ROUTES {
        // No token anywhere -> 401.
        let st = probe(method, path, &format!("127.0.0.1:{port}"), None);
        assert_eq!(st, 401, "token-less {method} {path} must be 401");
        // Forged Host with valid token -> 403 (DNS-rebinding guard).
        let st = probe(method, path, "attacker.rebind.example", Some(&tok));
        assert_eq!(st, 403, "forged-Host {method} {path} must be 403");
    }

    shield.shutdown();
}

// ── Batch 3: F-20 credential split + L2 table-driven matrix ─────────────

/// F-20: three credentials with distinct scopes.
/// - bootstrap key (URL): one-time, exchanged via POST /api/session
/// - native key (`.shield-runtime.json`): Token-class routes only
/// - session token: full authority
#[test]
fn bootstrap_exchange_and_native_key_scoping() {
    let tmp = TempHome::new();
    let id = UnlockedIdentity::from_seed_unchecked([0x91u8; 32]);
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();

    // ── Bootstrap exchange ──
    let url = shield.authenticated_url();
    assert!(url.contains("?k="), "URL must carry the bootstrap key, got {url}");
    assert!(!url.contains(&shield.token), "URL must NOT carry the session token");
    let k = url.rsplit("?k=").next().unwrap().to_string();

    let hb = [("X-Origin-Shield-Token", k.as_str())];
    // Bootstrap key on any other route -> refused.
    let (st_mis, _) = http_req(shield.addr, "GET", "/api/status", &hb, None);
    assert_eq!(st_mis, 401, "bootstrap key must be scoped to /api/session");
    // Exchange once -> session token.
    let (st_ex, body_ex) = http_req(
        shield.addr,
        "POST",
        "/api/session",
        &hb,
        Some(&format!(r#"{{"key":"{k}"}}"#)),
    );
    assert_eq!(st_ex, 200, "{body_ex}");
    let ex: Value = serde_json::from_str(&body_ex).unwrap();
    assert_eq!(ex["token"].as_str().unwrap(), shield.token);
    // Second exchange -> the key is consumed.
    let (st_re, _) = http_req(
        shield.addr,
        "POST",
        "/api/session",
        &hb,
        Some(&format!(r#"{{"key":"{k}"}}"#)),
    );
    assert_eq!(st_re, 401, "bootstrap key must be one-time");

    // ── Native key scoping ──
    let rt_json: Value =
        serde_json::from_str(&fs::read_to_string(tmp.path.join(".shield-runtime.json")).unwrap())
            .unwrap();
    let native = rt_json["token"].as_str().unwrap().to_string();
    assert_eq!(native, shield.native_key);

    let hn = [("X-Origin-Shield-Token", native.as_str())];
    // Native key: allowed on its five Token-class routes.
    let (st_list, _) = http_req(shield.addr, "GET", "/api/pass/list", &hn, None);
    assert_eq!(st_list, 200, "native key must serve /api/pass/list");
    let (st_mo, _) = http_req(
        shield.addr,
        "POST",
        "/api/pass/match-origin",
        &hn,
        Some(r#"{"origin":"https://example.com"}"#),
    );
    assert_eq!(st_mo, 200, "native key must serve match-origin");
    // Native key: refused everywhere else — signing, unlock, lock, reveal.
    for (method, path, body) in [
        ("POST", "/api/crypto/sign", r#"{"data_b64":"aGk="}"#),
        ("POST", "/api/unlock", r#"{"passphrase":"x"}"#),
        ("POST", "/api/lock", "{}"),
        ("POST", "/api/pass/reveal", r#"{"id":"x"}"#),
        ("GET", "/api/identity", ""),
    ] {
        let (st, _) = http_req(shield.addr, method, path, &hn, if body.is_empty() { None } else { Some(body) });
        assert_eq!(st, 403, "native key must NOT serve {method} {path}");
    }

    // ── Session token retains full authority ──
    let hs = [("X-Origin-Shield-Token", shield.token.as_str())];
    let (st_id, _) = http_req(shield.addr, "GET", "/api/identity", &hs, None);
    assert_eq!(st_id, 200);
    let (st_sign, _) = http_req(
        shield.addr,
        "POST",
        "/api/crypto/sign",
        &hs,
        Some(r#"{"data_b64":"aGk="}"#),
    );
    assert_eq!(st_sign, 200);

    shield.shutdown();
}

/// L2: the auth matrix is generated from the exported `API_ROUTES` table —
/// single source of truth, no hand-maintained list to drift. Every route must
/// 401 token-less, 403 forged-Host, and actually exist (not 404) with a
/// session token.
#[test]
fn route_auth_matrix_from_api_routes_table() {
    let tmp = TempHome::new();
    let id = UnlockedIdentity::from_seed_unchecked([0xA1u8; 32]);
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let tok = shield.token.clone();
    let port = shield.addr.port();

    let raw_req = |method: &str, path: &str, host: &str, token: Option<&str>| {
        let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        if let Some(t) = token {
            raw.push_str(&format!("X-Origin-Shield-Token: {t}\r\n"));
        }
        raw.push_str("Content-Length: 2\r\n\r\n{}");
        raw
    };
    let probe = |method: &str, path: &str, host: &str, token: Option<&str>| {
        let mut s = TcpStream::connect(shield.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        s.write_all(raw_req(method, path, host, token).as_bytes())
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp.lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap()
    };

    for route in origin_shield::API_ROUTES {
        let (method, path) = (route.method, route.path);
        // Token-less -> 401.
        let st = probe(method, path, &format!("127.0.0.1:{port}"), None);
        assert_eq!(st, 401, "token-less {method} {path} must be 401");
        // Forged Host -> 403.
        let st = probe(method, path, "attacker.rebind.example", Some(&tok));
        assert_eq!(st, 403, "forged-Host {method} {path} must be 403");
        // Session token -> must route somewhere real (table ⊆ route arms).
        // /api/events/stream streams forever; skip it here (SSE covered elsewhere).
        if path == "/api/events/stream" {
            continue;
        }
        let st = probe(method, path, &format!("127.0.0.1:{port}"), Some(&tok));
        assert_ne!(st, 404, "{method} {path} is in API_ROUTES but unrouted");
        assert_ne!(st, 401, "{method} {path} rejected a valid session token");
    }

    shield.shutdown();
}

// ── Batch 4: GUI blooper regression contracts ────────────────────────────

/// B-2/S-01: the status checklist is the single derivation; a fresh backup is
/// only "done" while its archive is still on disk.
#[test]
fn status_checklist_and_backup_artifact_freshness() {
    let tmp = TempHome::new();
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/setup",
        &h,
        Some(r#"{"passphrase":"checklist-test-passphrase","tier":"nano","start_daemon":false}"#),
    );
    assert_eq!(st, 200, "{body}");

    let (_, status_body) = http_req(shield.addr, "GET", "/api/status", &h, None);
    let status: Value = serde_json::from_str(&status_body).unwrap();
    let checklist = status["checklist"].as_array().unwrap();
    assert_eq!(checklist.len(), 6);
    assert_eq!(status["layers"]["shield"], "unlocked");
    assert_eq!(status["layers"]["daemon"], "offline");
    let backup_done = |v: &Value| {
        v["checklist"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "backup")
            .unwrap()["done"]
            .as_bool()
            .unwrap()
    };
    assert!(!backup_done(&status), "fresh vault cannot claim a backup");

    let (st_b, body_b) = http_req(shield.addr, "POST", "/api/backup", &h, Some("{}"));
    assert_eq!(st_b, 200, "{body_b}");
    let path = serde_json::from_str::<Value>(&body_b).unwrap()["path"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, after_body) = http_req(shield.addr, "GET", "/api/status", &h, None);
    let after: Value = serde_json::from_str(&after_body).unwrap();
    assert!(backup_done(&after));

    fs::remove_file(&path).unwrap();
    let (_, deleted_body) = http_req(shield.addr, "GET", "/api/status", &h, None);
    let deleted: Value = serde_json::from_str(&deleted_body).unwrap();
    assert!(
        !backup_done(&deleted),
        "deleting the archive must flip the checklist verdict"
    );

    shield.shutdown();
}

/// I-1/I-3: explicit secret-field edit semantics and user-selected RAM TTL.
#[test]
fn password_clear_and_selected_session_ttl() {
    let tmp = TempHome::new();
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/setup",
        &h,
        Some(r#"{"passphrase":"edit-contract-passphrase","tier":"nano","start_daemon":false}"#),
    );
    assert_eq!(st, 200, "{body}");
    let (st_up, body_up) = http_req(
        shield.addr,
        "POST",
        "/api/pass/upsert",
        &h,
        Some(r#"{"name":"editable","username":"u","password":"Before-Clear-123"}"#),
    );
    assert_eq!(st_up, 200, "{body_up}");

    // Omitted password keeps the current value.
    let (st_keep, _) = http_req(
        shield.addr,
        "POST",
        "/api/pass/upsert",
        &h,
        Some(r#"{"id":"editable","name":"editable","favorite":true}"#),
    );
    assert_eq!(st_keep, 200);
    let (_, keep_body) = http_req(
        shield.addr,
        "POST",
        "/api/pass/reveal",
        &h,
        Some(r#"{"id":"editable","include_secrets":true}"#),
    );
    assert!(keep_body.contains("Before-Clear-123"));

    // Explicit empty string clears it (same rule as TOTP).
    let (st_clear, clear_resp) = http_req(
        shield.addr,
        "POST",
        "/api/pass/upsert",
        &h,
        Some(r#"{"id":"editable","name":"editable","password":"","notes":"retained after password removal"}"#),
    );
    assert_eq!(st_clear, 200, "{clear_resp}");
    let (_, clear_body) = http_req(
        shield.addr,
        "POST",
        "/api/pass/reveal",
        &h,
        Some(r#"{"id":"editable","include_secrets":true}"#),
    );
    let clear_json: Value = serde_json::from_str(&clear_body).unwrap();
    assert_eq!(clear_json["has_password"], false);

    // Lock/unlock with 1h: hint and enforced Shield TTL must agree.
    let (st_lock, _) = http_req(shield.addr, "POST", "/api/lock", &h, Some("{}"));
    assert_eq!(st_lock, 200);
    let (st_un, body_un) = http_req(
        shield.addr,
        "POST",
        "/api/unlock",
        &h,
        Some(r#"{"passphrase":"edit-contract-passphrase","ttl_secs":3600,"start_daemon":false}"#),
    );
    assert_eq!(st_un, 200, "{body_un}");
    let (_, st_body) = http_req(shield.addr, "GET", "/api/status", &h, None);
    let st_json: Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["shield_session_ttl_total_secs"], 3600);
    assert!(st_json["shield_session_remaining_secs"].as_u64().unwrap() <= 3600);
    assert!(st_json["shield_session_remaining_secs"].as_u64().unwrap() > 3500);

    shield.shutdown();
}

/// Static UI contract: the fixes that prevent the audited bloopers must stay
/// present in the shipped artifact.
#[test]
fn ui_verdict_destructive_and_dirty_modal_contracts() {
    let js = include_str!("../src/ui/app.js");
    for needle in [
        "function deriveVerdict(st)",
        "APP.checklistDismissed",
        "function closeModal(force = false)",
        "Discard unsaved changes?",
        "m-rec-existing-pw",
        "Type REPLACE to confirm",
        "SECRETS REVEALED",
        "function humanError(status, data, path)",
        "presence_required",
        "withBusyButton('wiz-create-btn'",
        "withBusyButton('unlock-btn'",
        "function queueMemorySearch()",
    ] {
        assert!(js.contains(needle), "app.js missing UI safeguard: {needle}");
    }
    for needle in [
        "function switchStudio(mode)",
        "function renderOpsChart(buckets)",
        "keep Tab cycling inside an open modal",
        "lab.htmlFor = ctl.id",
        "aria-current",
        "APP.deadLink",
        "controller.abort()",
        "Cancelling…",
        "m-p-cexp-m",
        "m-p-cexp-y",
        "function queueMemorySearch()",
    ] {
        assert!(js.contains(needle), "app.js missing UI safeguard: {needle}");
    }
    let html = include_str!("../src/ui/index.html");
    for needle in [
        "backup-create-btn",
        "shards-export-btn",
        "scan-run-btn",
        "Ask before SSH signs (recommended)",
        "queueMemorySearch()",
        "view-dead",
        "studio-notary-pane",
        "studio-ceremony-pane",
        "st-mode-notary",
        "st-mode-ceremony",
        "details class=\"adv\"",
        "<select id=\"ocra-ver-suite\">",
        "Live data flow",
        "Quick actions",
        "Recent activity",
        "Connect AI tools",
        "skip-link",
        "aria-live=\"polite\"",
        "role=\"alert\"",
        "aria-labelledby=\"modal-title\"",
        "tabindex=\"-1\"",
    ] {
        assert!(html.contains(needle), "index.html missing UI safeguard: {needle}");
    }
    let css = include_str!("../src/ui/styles.css");
    for needle in ["prefers-reduced-motion", ".visually-hidden", ".skip-link:focus", "details.adv"] {
        assert!(css.contains(needle), "styles.css missing a11y/adv rule: {needle}");
    }
    // N-1: notary + ceremony are studio sub-views; the nav buttons are gone.
    assert!(!html.contains("data-tab=\"notary\""));
    assert!(!html.contains("data-tab=\"ceremony\""));
    assert!(!html.contains("id=\"tab-notary\""));
    assert!(!html.contains("id=\"tab-ceremony\""));
}

/// R-1: background scan jobs — start, poll to completion, and cooperative
/// cancel (result discarded).
#[test]
fn background_scan_jobs_poll_and_cancel() {
    let tmp = TempHome::new();
    let scan_dir = tmp.path.join("scan-me");
    fs::create_dir_all(&scan_dir).unwrap();
    fs::write(scan_dir.join("README.md"), "no secrets here\n").unwrap();
    let id = UnlockedIdentity::from_seed_unchecked([0xB1u8; 32]);
    let shield = spawn_shield(ShieldConfig {
        home: tmp.path.clone(),
        port: 0,
        human_identity: Some(id),
    })
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];

    // Start a background job.
    let body = serde_json::json!({
        "mode": "workspace", "target": scan_dir.display().to_string(), "background": true
    });
    let (st, start_body) = http_req(
        shield.addr,
        "POST",
        "/api/scan",
        &h,
        Some(&body.to_string()),
    );
    assert_eq!(st, 200, "{start_body}");
    let job_id = serde_json::from_str::<Value>(&start_body).unwrap()["job_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Poll to completion (bounded).
    let mut final_status = String::new();
    let mut result_present = false;
    for _ in 0..60 {
        let (_, jb) = http_req(
            shield.addr,
            "GET",
            &format!("/api/jobs?id={job_id}"),
            &h,
            None,
        );
        let j: Value = serde_json::from_str(&jb).unwrap();
        let status = j["status"].as_str().unwrap().to_string();
        if status == "done" {
            final_status = status;
            result_present = j["result"]["files_scanned"].as_u64().unwrap_or(0) >= 1;
            break;
        }
        if status == "failed" {
            final_status = status;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(final_status, "done");
    assert!(result_present, "completed job carries the scan result");

    // Cancel path: start another job, cancel it, status becomes cancelled and
    // no result is served.
    let (st2, start2) = http_req(shield.addr, "POST", "/api/scan", &h, Some(&body.to_string()));
    assert_eq!(st2, 200, "{start2}");
    let job2 = serde_json::from_str::<Value>(&start2).unwrap()["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (st_c, cancel_body) = http_req(
        shield.addr,
        "POST",
        "/api/jobs/cancel",
        &h,
        Some(&format!(r#"{{"id":"{job2}"}}"#)),
    );
    assert_eq!(st_c, 200, "{cancel_body}");
    let (_, jb2) = http_req(shield.addr, "GET", &format!("/api/jobs?id={job2}"), &h, None);
    let j2: Value = serde_json::from_str(&jb2).unwrap();
    // The tiny scan may complete before the cancel lands; both outcomes are
    // valid — the invariant is that a cancelled job never serves results.
    let status2 = j2["status"].as_str().unwrap();
    assert!(status2 == "cancelled" || status2 == "done", "unexpected status {status2}");
    if status2 == "cancelled" {
        assert_eq!(j2["result"], Value::Null, "cancelled job must not serve results");
    }
    // Cancel is idempotent and reports whether the job exists.
    let cancel_json: Value = serde_json::from_str(&cancel_body).unwrap();
    assert_eq!(cancel_json["cancelled"], true);

    // Unknown job -> 404.
    let (st404, _) = http_req(shield.addr, "GET", "/api/jobs?id=deadbeef", &h, None);
    assert_eq!(st404, 404);

    shield.shutdown();
}

// ── Release-root ceremony API ────────────────────────────────────────────

/// End-to-end release-root flow over the loopback API: keygen emits the
/// 24-symbol phrase once, overwrite is refused, export-phrase is passphrase
/// gated, sign is presence-gated, verify validates proof + artifacts, and
/// phrase recovery reproduces the identical root fingerprint.
#[test]
fn release_root_api_ceremony_roundtrip() {
    let tmp = TempHome::new();
    let shield = spawn_shield_with(
        ShieldConfig {
            home: tmp.path.clone(),
            port: 0,
            human_identity: None,
        },
        origin_shield::ShieldHardening {
            enforce_presence: true,
        },
    )
    .unwrap();
    let h = [("X-Origin-Shield-Token", shield.token.as_str())];

    // Vault setup mints presence (the release root itself never touches the vault).
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/setup",
        &h,
        Some(r#"{"passphrase":"presence-test-passphrase","tier":"nano","start_daemon":false}"#),
    );
    assert_eq!(st, 200, "{body}");
    let presence_id = serde_json::from_str::<Value>(&body).unwrap()["presence_id"]
        .as_str()
        .unwrap()
        .to_string();
    let hp = [
        ("X-Origin-Shield-Token", shield.token.as_str()),
        ("X-Origin-Shield-Presence", presence_id.as_str()),
    ];

    // Status before birth.
    let (st, body) = http_req(shield.addr, "GET", "/api/release/status", &h, None);
    assert_eq!(st, 200, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["initialized"], false);

    // Keygen: 24 symbols, fingerprint, blob 0600, pubkey written.
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/release/keygen",
        &h,
        Some(r#"{"passphrase":"release-test-passphrase","tier":"nano"}"#),
    );
    assert_eq!(st, 200, "{body}");
    let kg: Value = serde_json::from_str(&body).unwrap();
    let phrase: Vec<String> = kg["phrase"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(phrase.len(), 24, "phrase must be 24 symbols");
    let fp = kg["fingerprint"].as_str().unwrap().to_string();
    assert_eq!(fp.len(), 64);
    let blob = tmp.path.join("release/root.blob");
    let pubkey = tmp.path.join("release/root.pubkey.json");
    assert!(blob.is_file() && pubkey.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(fs::metadata(&blob).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Second keygen refuses to overwrite.
    let (st, _) = http_req(
        shield.addr,
        "POST",
        "/api/release/keygen",
        &h,
        Some(r#"{"passphrase":"release-test-passphrase","tier":"nano"}"#),
    );
    assert_eq!(st, 409, "overwrite must be refused");

    // Status after birth reports the fingerprint.
    let (st, body) = http_req(shield.addr, "GET", "/api/release/status", &h, None);
    assert_eq!(st, 200);
    let stj: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(stj["initialized"], true);
    assert_eq!(stj["fingerprint"].as_str().unwrap(), fp);

    // export-phrase: wrong passphrase fails; right passphrase reproduces the phrase.
    let (st, _) = http_req(
        shield.addr,
        "POST",
        "/api/release/export-phrase",
        &h,
        Some(r#"{"passphrase":"wrong-passphrase"}"#),
    );
    assert_eq!(st, 400);
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/release/export-phrase",
        &h,
        Some(r#"{"passphrase":"release-test-passphrase"}"#),
    );
    assert_eq!(st, 200, "{body}");
    let ep: Value = serde_json::from_str(&body).unwrap();
    let phrase2: Vec<String> = ep["phrase"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(phrase, phrase2, "exported phrase must match the ceremony phrase");

    // Build a canonical manifest with the CLI-free core helpers via files:
    // simplest honest fixture — reuse origin-notary-core through the sign/verify
    // roundtrip itself by writing a manifest produced by the notary test pipeline.
    // Here: construct one with the core crate directly.
    let art_dir = tmp.path.join("artifacts");
    fs::create_dir_all(&art_dir).unwrap();
    fs::write(art_dir.join("release.bin"), b"release-artifact-bytes").unwrap();
    let (size, sha3, blake3) =
        origin_notary_core::dual_digest_file(&art_dir.join("release.bin")).unwrap();
    let artifact = origin_notary_core::ReleaseArtifact {
        name: "release.bin".to_string(),
        size,
        sha3,
        blake3,
    };
    let manifest = origin_notary_core::build_release_manifest(
        "origin-crypto-sdk",
        "0.13.0",
        "v0.13.0",
        "2026-12-04T00:00:00Z",
        &fp,
        vec![artifact],
    )
    .unwrap();
    let manifest_json = origin_notary_core::release_manifest_to_json(&manifest).unwrap();
    let manifest_path = tmp.path.join("release-manifest.json");
    fs::write(&manifest_path, &manifest_json).unwrap();

    // sign: token-only is presence-refused; with presence it writes the .osig.
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/release/sign",
        &h,
        Some(&format!(
            r#"{{"passphrase":"release-test-passphrase","manifest_path":"{}"}}"#,
            manifest_path.display()
        )),
    );
    assert_eq!(st, 403, "token-only sign must be presence-refused: {body}");
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/release/sign",
        &hp,
        Some(&format!(
            r#"{{"passphrase":"release-test-passphrase","manifest_path":"{}"}}"#,
            manifest_path.display()
        )),
    );
    assert_eq!(st, 200, "{body}");
    let proof_path = tmp.path.join("release-manifest.osig");
    assert!(proof_path.is_file(), "proof must be written beside the manifest");

    // verify: green, correct legs, fingerprint, artifact match.
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/release/verify",
        &h,
        Some(&format!(
            r#"{{"manifest_path":"{}","files_dir":"{}"}}"#,
            manifest_path.display(),
            art_dir.display()
        )),
    );
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true, "{body}");
    assert_eq!(v["root_key_fingerprint"].as_str().unwrap(), fp);
    assert_eq!(v["artifact_count"], 1);
    let legs: Vec<&str> = v["legs"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    assert!(legs.iter().any(|l| l.contains("Ed448")), "zero-lattice leg present: {legs:?}");

    // Drift: tampered artifact flips the verdict.
    fs::write(art_dir.join("release.bin"), b"tampered").unwrap();
    let (st, body) = http_req(
        shield.addr,
        "POST",
        "/api/release/verify",
        &h,
        Some(&format!(
            r#"{{"manifest_path":"{}","files_dir":"{}"}}"#,
            manifest_path.display(),
            art_dir.display()
        )),
    );
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], false, "drift must flip the verdict");
    assert_eq!(v["drifted"], 1);
    fs::write(art_dir.join("release.bin"), b"release-artifact-bytes").unwrap();

    // Tampered proof fails closed.
    let good = fs::read_to_string(&proof_path).unwrap();
    fs::write(&proof_path, good.replacen('A', "B", 1)).unwrap();
    let (st, _) = http_req(
        shield.addr,
        "POST",
        "/api/release/verify",
        &h,
        Some(&format!(r#"{{"manifest_path":"{}"}}"#, manifest_path.display())),
    );
    assert_eq!(st, 400, "tampered proof must fail closed");
    fs::write(&proof_path, good).unwrap();

    shield.shutdown();

    // Recovery on a fresh home reproduces the identical fingerprint.
    let tmp2 = TempHome::new();
    let shield2 = spawn_shield(ShieldConfig {
        home: tmp2.path.clone(),
        port: 0,
        human_identity: None,
    })
    .unwrap();
    let h2 = [("X-Origin-Shield-Token", shield2.token.as_str())];
    let joined = phrase.join(" ");
    let (st, body) = http_req(
        shield2.addr,
        "POST",
        "/api/release/recover",
        &h2,
        Some(&format!(
            r#"{{"phrase":"{}","passphrase":"recovered-passphrase","tier":"nano"}}"#,
            joined
        )),
    );
    assert_eq!(st, 200, "{body}");
    let r: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(r["fingerprint"].as_str().unwrap(), fp, "recovered root must be the same key");
    shield2.shutdown();
}
