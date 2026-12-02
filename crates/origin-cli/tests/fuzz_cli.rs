// SPDX-License-Identifier: Apache-2.0

//! Adversarial CLI fuzz & machine-contract JSON tests executing the compiled
//! `origin` binary against malformed inputs and full session workflows.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use proptest::prelude::*;
use serde_json::Value;

fn origin_cmd(home: Option<&Path>) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_origin"));
    cmd.env_remove("ORIGIN_HOME")
        .env_remove("ORIGIN_PASSPHRASE")
        .env_remove("ORIGIN_DECOY_PASSPHRASE");
    if let Some(h) = home {
        cmd.env("ORIGIN_HOME", h);
    }
    cmd
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn cli_never_panics_on_malformed_artifacts_and_hook_stdin(
        blob in prop::collection::vec(any::<u8>(), 0..512),
        magic_idx in 0usize..8usize,
        hook_stdin in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let magics: [&[u8]; 8] = [
            b"OENV", b"ORGB", b"OIDB", b"OSHD", b"OGVS", b"OGMV", b"OGPV", b"OGCV",
        ];
        let mut crafted = magics[magic_idx].to_vec();
        crafted.extend_from_slice(&blob);
        let art_path = dir.path().join("fuzz.artifact");
        fs::write(&art_path, &crafted).unwrap();

        // 1. `inspect` fails closed without panicking.
        let insp = origin_cmd(None)
            .args(["inspect", art_path.to_str().unwrap()])
            .output()
            .unwrap();
        let insp_err = String::from_utf8_lossy(&insp.stderr);
        prop_assert!(!insp_err.contains("panicked at"), "inspect panicked: {insp_err}");

        // 2. `entropy --file` handles arbitrary binary bytes cleanly.
        let ent = origin_cmd(None)
            .args(["entropy", "--file", art_path.to_str().unwrap()])
            .output()
            .unwrap();
        let ent_err = String::from_utf8_lossy(&ent.stderr);
        prop_assert!(!ent_err.contains("panicked at"), "entropy panicked: {ent_err}");

        // 3. `guard hook` fails closed (exit 2) on malformed JSON without panicking.
        if serde_json::from_slice::<Value>(&hook_stdin).is_err() {
            let mut child = origin_cmd(None)
                .args(["guard", "hook"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(&hook_stdin);
            }
            let out = child.wait_with_output().unwrap();
            let hook_err = String::from_utf8_lossy(&out.stderr);
            prop_assert!(!hook_err.contains("panicked at"), "hook panicked: {hook_err}");
            prop_assert_eq!(out.status.code(), Some(2));
        }
    }
}

#[test]
fn cli_malformed_open_and_verify_fail_closed_without_panic() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let pass = "cli-fuzz-pass-1234";

    assert!(origin_cmd(Some(&home))
        .env("ORIGIN_PASSPHRASE", pass)
        .args(["init", "--tier", "nano"])
        .status()
        .unwrap()
        .success());

    let bad_file = dir.path().join("garbage.bin");
    fs::write(&bad_file, b"OENV\x01garbage_not_valid").unwrap();

    let open_out = origin_cmd(Some(&home))
        .env("ORIGIN_PASSPHRASE", pass)
        .args(["open", bad_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!open_out.status.success());
    assert!(!String::from_utf8_lossy(&open_out.stderr).contains("panicked at"));

    let pub_json = home.join("public.json");
    let ver_out = origin_cmd(Some(&home))
        .args([
            "verify",
            bad_file.to_str().unwrap(),
            "--sig",
            bad_file.to_str().unwrap(),
            "--from",
            pub_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!ver_out.status.success());
    assert!(!String::from_utf8_lossy(&ver_out.stderr).contains("panicked at"));
}

#[test]
fn cli_json_contracts_are_valid_and_secret_free() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let pass = "json-contract-pass-1234";
    let secret_val = "sk-ant-SECRET-NEVER-LEAK-IN-JSON-9999";

    assert!(origin_cmd(Some(&home))
        .env("ORIGIN_PASSPHRASE", pass)
        .args(["init", "--tier", "nano"])
        .status()
        .unwrap()
        .success());

    // Store guard secret, pass entry, and contact.
    let val_file = dir.path().join("sec.txt");
    fs::write(&val_file, secret_val).unwrap();
    assert!(origin_cmd(Some(&home))
        .env("ORIGIN_PASSPHRASE", pass)
        .args([
            "guard",
            "secret",
            "set",
            "anthropic",
            "--upstream",
            "https://api.anthropic.com",
            "--value-file",
            val_file.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let pw_file = dir.path().join("pw.txt");
    fs::write(&pw_file, "Pass-Secret-Value-888").unwrap();
    assert!(origin_cmd(Some(&home))
        .env("ORIGIN_PASSPHRASE", pass)
        .args([
            "pass",
            "add",
            "github",
            "--username",
            "alice",
            "--password-file",
            pw_file.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let pub_path = home.join("public.json");
    assert!(origin_cmd(Some(&home))
        .env("ORIGIN_PASSPHRASE", pass)
        .args(["contacts", "add", "self", pub_path.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    // Unlock session cleanly so `doctor --json`, `status --json`, and `approve --list --json` report live state.
    assert!(origin_cmd(Some(&home))
        .env("ORIGIN_PASSPHRASE", pass)
        .args(["unlock", "--ttl", "1h"])
        .status()
        .unwrap()
        .success());

    // 1. `origin doctor --json`
    let doc = origin_cmd(Some(&home)).args(["doctor", "--json"]).output().unwrap();
    assert!(doc.status.success());
    let doc_json: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(doc_json["has_vault"], true);
    assert_eq!(doc_json["unlocked"], true);
    assert_eq!(doc_json["ssh_agent_active"], true);
    assert_eq!(doc_json["ssh_confirm_required"], true);

    // 2. `origin status --json`
    let st = origin_cmd(Some(&home)).args(["status", "--json"]).output().unwrap();
    assert!(st.status.success());
    let st_json: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_json["unlocked"], true);

    // 3. `origin guard secret list --json` (strictly zero raw secret value)
    let g_list = origin_cmd(Some(&home))
        .env("ORIGIN_PASSPHRASE", pass)
        .args(["guard", "secret", "list", "--json"])
        .output()
        .unwrap();
    assert!(g_list.status.success());
    let g_text = String::from_utf8_lossy(&g_list.stdout);
    assert!(!g_text.contains(secret_val));
    let g_json: Value = serde_json::from_slice(&g_list.stdout).unwrap();
    assert_eq!(g_json.as_array().unwrap().len(), 1);
    assert_eq!(g_json[0]["name"], "anthropic");

    // 4. `origin pass list --json` & `origin contacts list --json`
    let p_list = origin_cmd(Some(&home))
        .env("ORIGIN_PASSPHRASE", pass)
        .args(["pass", "list", "--json"])
        .output()
        .unwrap();
    assert!(p_list.status.success());
    assert!(!String::from_utf8_lossy(&p_list.stdout).contains("Pass-Secret-Value-888"));
    let p_json: Value = serde_json::from_slice(&p_list.stdout).unwrap();
    assert_eq!(p_json.as_array().unwrap().len(), 1);

    let c_list = origin_cmd(Some(&home))
        .env("ORIGIN_PASSPHRASE", pass)
        .args(["contacts", "list", "--json"])
        .output()
        .unwrap();
    assert!(c_list.status.success());
    let c_json: Value = serde_json::from_slice(&c_list.stdout).unwrap();
    assert_eq!(c_json.as_array().unwrap().len(), 1);

    // 5. `origin approve --list --json`
    let ap_list = origin_cmd(Some(&home))
        .args(["approve", "--list", "--json"])
        .output()
        .unwrap();
    assert!(ap_list.status.success());
    let ap_json: Value = serde_json::from_slice(&ap_list.stdout).unwrap();
    assert_eq!(ap_json.as_array().unwrap().len(), 0);

    // Cleanly lock daemon so temp dir & sockets unlink cleanly.
    assert!(origin_cmd(Some(&home)).args(["lock"]).status().unwrap().success());
}
