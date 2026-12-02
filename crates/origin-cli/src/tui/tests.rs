// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use origin_guard::daemon::{
    run_daemon_loop_with_options, ApprovalDecision, DaemonClient, DaemonOptions,
};
use origin_guard::now_unix_secs;
use origin_guard::vault::SecretStore;
use origin_identity::{KdfTier, SubkeyDomain, UnlockedIdentity};
use origin_identity_fs::save_bundle_atomic;
use origin_memory::{EvidenceKind, MemoryGraph, TrustLevel};
use origin_pass::PassVault;
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::state::TuiApp;
use crate::bundle::{write_file_atomic, PublicIdentityBundle};

fn render_frame_text(app: &TuiApp) -> String {
    let backend = TestBackend::new(110, 32);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal.draw(|f| app.render(f)).expect("draw");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        let mut line = String::new();
        for x in 0..buf.area.width {
            if let Some(cell) = buf.cell((x, y)) {
                line.push_str(cell.symbol());
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

fn send_key(app: &mut TuiApp, code: KeyCode) -> bool {
    app.handle_key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn type_text(app: &mut TuiApp, s: &str) {
    for ch in s.chars() {
        let _ = send_key(app, KeyCode::Char(ch));
    }
}

fn init_test_oidb_home(passphrase: &str, seed_byte: u8) -> (TempDir, PathBuf, UnlockedIdentity) {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().to_path_buf();
    let id = UnlockedIdentity::from_seed_unchecked([seed_byte; 32]);
    let decoy = UnlockedIdentity::from_seed_unchecked([seed_byte.wrapping_add(1); 32]);
    let bundle = UnlockedIdentity::create_bundle_with_decoy(
        &id,
        passphrase.as_bytes(),
        &decoy,
        b"decoy-pass-1234",
        KdfTier::Nano,
    )
    .expect("bundle");
    save_bundle_atomic(&home.join("identity.oidb"), &bundle).expect("save oidb");
    let pub_json =
        serde_json::to_string_pretty(&PublicIdentityBundle::from_identity(&id).expect("pub"))
            .expect("pub json");
    write_file_atomic(&home.join("public.json"), pub_json.as_bytes(), false)
        .expect("save public.json");
    (tmp, home, id)
}

#[test]
fn tui_unlock_modal_and_tab_navigation() {
    let pass = "tui-unlock-pass-123";
    let (_tmp, home, _id) = init_test_oidb_home(pass, 0x11);
    let mut app = TuiApp::new_for_test(home, None);
    assert!(!app.snap.human_unlocked);

    for digit in ['1', '2', '3', '4', '5', '6', '7'] {
        assert!(!send_key(&mut app, KeyCode::Char(digit)));
        let frame = render_frame_text(&app);
        assert!(frame.contains("ORIGIN SOVEREIGN COCKPIT"));
        assert!(frame.contains("READ-ONLY"));
    }

    // Open unlock modal and try wrong passphrase -> inline error, remains locked.
    assert!(!send_key(&mut app, KeyCode::Char('u')));
    type_text(&mut app, "wrong-passphrase");
    assert!(!send_key(&mut app, KeyCode::Enter));
    let err_frame = render_frame_text(&app);
    assert!(err_frame.contains("Invalid passphrase"), "frame:\n{err_frame}");
    assert!(app.human_id.is_none());

    // Enter correct passphrase -> closes modal and transitions to HUMAN AUTH.
    type_text(&mut app, pass);
    assert!(!send_key(&mut app, KeyCode::Enter));
    assert!(app.modal.is_none());
    assert!(app.human_id.is_some());
    let ok_frame = render_frame_text(&app);
    assert!(ok_frame.contains("HUMAN AUTH"), "frame:\n{ok_frame}");
    assert!(!ok_frame.contains(pass), "passphrase leaked in frame!");
}

#[test]
fn tui_lock_confirmation_cancel_and_confirm() {
    let (_tmp, home, id) = init_test_oidb_home("lock-test-pass-123", 0x22);
    let mut app = TuiApp::new_for_test(home, Some(id));
    assert!(app.human_id.is_some());

    // Pressing `L` opens confirm modal; `n` cancels without wiping RAM.
    assert!(!send_key(&mut app, KeyCode::Char('L')));
    let confirm_frame = render_frame_text(&app);
    assert!(confirm_frame.contains("Confirm Lock"), "frame:\n{confirm_frame}");
    assert!(!send_key(&mut app, KeyCode::Char('n')));
    assert!(app.modal.is_none());
    assert!(app.human_id.is_some());

    // Pressing `L` then `y` wipes RAM keys cleanly.
    assert!(!send_key(&mut app, KeyCode::Char('L')));
    assert!(!send_key(&mut app, KeyCode::Char('y')));
    assert!(app.modal.is_none());
    assert!(app.human_id.is_none());
    let locked_frame = render_frame_text(&app);
    assert!(locked_frame.contains("READ-ONLY"));
}

#[cfg(unix)]
#[test]
fn tui_live_approval_resolution_end_to_end() {
    let (_tmp, home, id) = init_test_oidb_home("approval-pass-123", 0x33);
    let (tx_ready, rx_ready) = std::sync::mpsc::channel();
    let home_daemon = home.clone();
    let seed = *id.seed_bytes();
    let daemon_handle = std::thread::spawn(move || {
        let opts = DaemonOptions {
            enable_ssh_agent: false,
            ssh_confirm_required: true,
            approval_timeout_secs: 10,
            ..DaemonOptions::default()
        };
        run_daemon_loop_with_options(&home_daemon, seed, 60, opts, move |_sock| {
            let _ = tx_ready.send(());
        })
    });
    rx_ready
        .recv_timeout(Duration::from_secs(5))
        .expect("daemon ready");

    let home_caller = home.clone();
    let caller_handle = std::thread::spawn(move || {
        let client = DaemonClient::connect(&home_caller).expect("connect caller");
        client.request_approval(
            "ssh.sign",
            "git@github.com",
            "Sign SSH commit",
            "fp=test-ed25519",
            Some(10),
        )
    });

    let mut app = TuiApp::new_for_test(home.clone(), Some(id));
    for _ in 0..40 {
        app.force_refresh();
        if !app.snap.approvals.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(app.snap.approvals.len(), 1, "expected pending approval");

    // Switch to Tab 2 (Approvals) and verify badge + summary render cleanly.
    assert!(!send_key(&mut app, KeyCode::Char('2')));
    let frame = render_frame_text(&app);
    assert!(frame.contains("[2] Approvals (1)"), "frame:\n{frame}");
    assert!(frame.contains("Sign SSH commit"), "frame:\n{frame}");

    // Press `a` (Allow Once) -> waiting caller thread unblocks with AllowOnce.
    assert!(!send_key(&mut app, KeyCode::Char('a')));
    let decision = caller_handle
        .join()
        .expect("caller thread")
        .expect("approval result");
    assert_eq!(decision, ApprovalDecision::AllowOnce);

    // Clean shutdown of daemon via `L` -> `y`.
    assert!(!send_key(&mut app, KeyCode::Char('L')));
    assert!(!send_key(&mut app, KeyCode::Char('y')));
    assert!(app.human_id.is_none());
    daemon_handle
        .join()
        .expect("daemon thread")
        .expect("daemon exit cleanly");
}

#[test]
fn tui_memory_approve_and_revoke_without_stdin() {
    let (_tmp, home, id) = init_test_oidb_home("mem-pass-12345", 0x44);
    let mem_key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Memory).unwrap());
    let fp = hex::encode(id.fingerprint());

    let mut graph = MemoryGraph::default();
    let n1 = graph
        .propose_agent(
            "pi",
            "Use ChaCha20-BLAKE3",
            "Preferred AEAD for Origin vaults.",
            vec!["crypto".into()],
            Vec::new(),
            EvidenceKind::Observation,
            &fp,
            now_unix_secs(),
        )
        .expect("propose 1")
        .id
        .clone();
    let n2 = graph
        .propose_agent(
            "claude",
            "Bogus note",
            "Needs human rejection.",
            vec!["noise".into()],
            Vec::new(),
            EvidenceKind::Assertion,
            &fp,
            now_unix_secs(),
        )
        .expect("propose 2")
        .id
        .clone();
    let raw = graph.save_into_bytes(None, &mem_key).unwrap();
    write_file_atomic(&home.join("memory.ogm"), &raw, true).unwrap();

    let mut app = TuiApp::new_for_test(home.clone(), Some(id));
    assert!(!send_key(&mut app, KeyCode::Char('4')));
    assert_eq!(app.snap.quarantined_memory.len(), 2);

    // Approve 1st quarantined node purely in-process (no stdin prompt).
    assert!(!send_key(&mut app, KeyCode::Char('a')));
    assert_eq!(app.snap.quarantined_memory.len(), 1);

    // Revoke 2nd node via modal.
    assert!(!send_key(&mut app, KeyCode::Char('x')));
    for _ in 0..30 {
        let _ = send_key(&mut app, KeyCode::Backspace);
    }
    type_text(&mut app, "unverified");
    assert!(!send_key(&mut app, KeyCode::Enter));
    assert!(app.snap.quarantined_memory.is_empty());

    let persisted = fs::read(home.join("memory.ogm")).unwrap();
    let verified = MemoryGraph::load_from_bytes(&persisted, &mem_key).unwrap();
    let node1 = verified.nodes.iter().find(|n| n.id == n1).expect("node 1");
    let node2 = verified.nodes.iter().find(|n| n.id == n2).expect("node 2");
    assert_eq!(
        verified.effective_status(node1),
        (TrustLevel::AgentApproved, false)
    );
    assert_eq!(
        verified.effective_status(node2),
        (TrustLevel::AgentQuarantined, true)
    );
}

#[test]
fn tui_add_secret_and_add_pass_never_leak_secrets() {
    let (_tmp, home, id) = init_test_oidb_home("secrets-pass-123", 0x55);
    let arca_key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Arca).unwrap());
    let pass_key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Pass).unwrap());
    let mut app = TuiApp::new_for_test(home.clone(), Some(id));

    // Tab 3 (Firewall): test fail-closed invalid upstream (`ftp://evil.com`) first.
    assert!(!send_key(&mut app, KeyCode::Char('3')));
    assert!(!send_key(&mut app, KeyCode::Char('+')));
    type_text(&mut app, "STRIPE_KEY");
    assert!(!send_key(&mut app, KeyCode::Tab));
    for _ in 0..8 {
        let _ = send_key(&mut app, KeyCode::Backspace); // clear prefilled "https://"
    }
    type_text(&mut app, "ftp://evil.com");
    assert!(!send_key(&mut app, KeyCode::Tab));
    type_text(&mut app, "sk_live_SUPERSECRET_123");
    assert!(!send_key(&mut app, KeyCode::Enter));
    let invalid_frame = render_frame_text(&app);
    assert!(invalid_frame.contains("https://"), "frame:\n{invalid_frame}");
    assert!(!invalid_frame.contains("sk_live_SUPERSECRET_123"));
    assert!(!home.join("secrets.ogv").exists());

    // Fix upstream back to https://api.stripe.com and submit.
    assert!(!send_key(&mut app, KeyCode::Up));
    for _ in 0..20 {
        let _ = send_key(&mut app, KeyCode::Backspace);
    }
    type_text(&mut app, "https://api.stripe.com");
    assert!(!send_key(&mut app, KeyCode::Enter));
    assert!(app.modal.is_none());
    let fw_frame = render_frame_text(&app);
    assert!(fw_frame.contains("STRIPE_KEY"));
    assert!(!fw_frame.contains("sk_live_SUPERSECRET_123"));

    let saved_store =
        SecretStore::load_from_bytes(&fs::read(home.join("secrets.ogv")).unwrap(), &arca_key)
            .unwrap();
    assert_eq!(saved_store.len(), 1);

    // Tab 5 (Passwords): add entry with sensitive password and verify never rendered.
    assert!(!send_key(&mut app, KeyCode::Char('5')));
    assert!(!send_key(&mut app, KeyCode::Char('+')));
    type_text(&mut app, "github");
    assert!(!send_key(&mut app, KeyCode::Tab));
    type_text(&mut app, "alice");
    assert!(!send_key(&mut app, KeyCode::Tab));
    type_text(&mut app, "MyUltraSecretPass99!");
    let modal_frame = render_frame_text(&app);
    assert!(!modal_frame.contains("MyUltraSecretPass99!"));
    assert!(!send_key(&mut app, KeyCode::Enter));
    assert!(app.modal.is_none());

    let pass_frame = render_frame_text(&app);
    assert!(pass_frame.contains("github"));
    assert!(pass_frame.contains("alice"));
    assert!(!pass_frame.contains("MyUltraSecretPass99!"));

    let saved_pass =
        PassVault::load_from_bytes(&fs::read(home.join("pass.ogp")).unwrap(), &pass_key)
            .unwrap();
    assert_eq!(
        saved_pass.get("github").unwrap().password.as_str(),
        "MyUltraSecretPass99!"
    );
}

#[test]
fn tui_backup_modal_writes_verified_oenv() {
    let (_tmp, home, id) = init_test_oidb_home("backup-pass-123", 0x66);
    let mut app = TuiApp::new_for_test(home.clone(), Some(id));

    assert!(!send_key(&mut app, KeyCode::Char('b')));
    assert!(render_frame_text(&app).contains("Encrypted Vault Backup"));
    assert!(!send_key(&mut app, KeyCode::Enter));
    assert!(app.modal.is_none());
    assert!(home.join(".last_backup_ts").is_file());

    let backups_dir = home.join("backups");
    let entries: Vec<_> = fs::read_dir(&backups_dir)
        .expect("backups dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries.len(), 1);
    let backup_bytes = fs::read(entries[0].path()).unwrap();
    assert!(origin_envelope::inspect(&backup_bytes).is_ok());
}
