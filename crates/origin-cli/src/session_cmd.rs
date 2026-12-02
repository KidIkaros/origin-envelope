// SPDX-License-Identifier: Apache-2.0

//! `OIP-1` & `OACP-1` session lifecycle, Human UX (`setup`, `account`,
//! `unlock`, `lock`, `status`), and native `stdio` MCP (`origin mcp`).

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use origin_guard::daemon::{
    compute_human_approval_mac, run_daemon_loop_with_options, socket_path, ApprovalDecision,
    DaemonClient, DaemonOptions,
};
use origin_guard::grant::parse_ttl_secs;
use origin_guard::hygiene;
use origin_guard::mcp::run_native_mcp_server;
use origin_guard::ssh_agent::SSH_AGENT_SOCKET_NAME;
use origin_guard::vault::SecretStore;
use origin_identity::{SubkeyDomain, UnlockedIdentity};
use origin_identity_fs::{default_home_dir, default_vault_path};
use zeroize::{Zeroize, Zeroizing};

use crate::bundle::{
    home_bundle_path, home_secrets_path, unlock_home_identity, CliError, PublicIdentityBundle,
};
use crate::commands::cmd_init;
use crate::guard_cmd::cmd_guard_secret_import;

/// Show deterministic `OIP-1` Mullvad-style 16-digit account number & blind service hash.
pub fn cmd_account(blind_only: bool, passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let home = default_home_dir()?;
    if passphrase_file.is_none() {
        if let Ok(client) = DaemonClient::connect(&home) {
            let acct = client.account()?;
            if blind_only {
                println!("{}", acct.service_hash);
            } else {
                println!("account:      {}", acct.account_grouped);
                println!("service_hash: {}", acct.service_hash);
                println!("fingerprint:  {}", acct.fingerprint);
            }
            return Ok(());
        }
    }

    let id = unlock_home_identity(passphrase_file)?;
    let acct = id.derive_account()?;
    let fp = hex::encode(id.fingerprint());
    if blind_only {
        println!("{}", acct.service_hash_hex());
    } else {
        println!("account:      {}", acct.grouped());
        println!("service_hash: {}", acct.service_hash_hex());
        println!("fingerprint:  {fp}");
    }
    Ok(())
}

/// Spawn `__session-daemon` detached from an already-unlocked [`UnlockedIdentity`] (no stdout/stderr).
pub(crate) fn spawn_daemon_from_identity(
    home: &Path,
    id: &UnlockedIdentity,
    ttl_secs: u64,
    no_ssh: bool,
    ssh_auto: bool,
) -> Result<(), CliError> {
    if DaemonClient::is_unlocked(home) {
        return Err(CliError::err(format!(
            "session daemon is already active at {} (run `origin lock` first)",
            socket_path(home).display()
        )));
    }

    let exe = std::env::current_exe()
        .map_err(|e| CliError::err(format!("cannot locate current executable: {e}")))?;

    let mut cmd = Command::new(exe);
    cmd.args(["__session-daemon", "--ttl", &ttl_secs.to_string()]);
    if no_ssh {
        cmd.arg("--no-ssh");
    }
    if ssh_auto {
        cmd.arg("--ssh-auto");
    }
    let mut child = cmd
        .env("ORIGIN_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CliError::err(format!("failed spawning session daemon: {e}")))?;

    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| CliError::err("daemon stdin pipe unavailable"))?;
        stdin
            .write_all(id.seed_bytes())
            .map_err(|e| CliError::err(format!("writing seed to daemon: {e}")))?;
        stdin
            .flush()
            .map_err(|e| CliError::err(format!("flushing daemon pipe: {e}")))?;
    }

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CliError::err("daemon stdout pipe unavailable"))?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| CliError::err(format!("waiting for daemon readiness: {e}")))?;

    if n == 0 || !line.starts_with("READY ") {
        let mut err_msg = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_string(&mut err_msg);
        }
        let _ = child.kill();
        let _ = child.wait();
        return Err(CliError::err(format!(
            "session daemon failed to start: {}",
            err_msg.trim()
        )));
    }

    // Intentionally leave the child daemon detached; `origin lock` or TTL shuts it down cleanly.
    drop(reader);
    Ok(())
}

/// Unlock the vault into RAM behind `~/.origin/agent.sock` (`0600`) for `ttl_spec`.
pub fn cmd_unlock(
    ttl_spec: Option<&str>,
    no_ssh: bool,
    ssh_auto: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let ttl_secs = parse_ttl_secs(ttl_spec.or(Some("8h")), true)?;
    let home = default_home_dir()?;
    if DaemonClient::is_unlocked(&home) {
        return Err(CliError::err(format!(
            "session daemon is already active at {} (run `origin lock` first)",
            socket_path(&home).display()
        )));
    }

    let id = unlock_home_identity(passphrase_file)?;
    spawn_daemon_from_identity(&home, &id, ttl_secs, no_ssh, ssh_auto)?;

    let acct = id.derive_account()?;
    println!(
        "unlocked Origin session daemon (ttl={}s, socket={})",
        ttl_secs,
        socket_path(&home).display()
    );
    if !no_ssh {
        println!(
            "  ssh_socket:   {} (confirm={})",
            home.join(SSH_AGENT_SOCKET_NAME).display(),
            if ssh_auto { "auto" } else { "required" }
        );
    }
    println!("  fingerprint:  {}", hex::encode(id.fingerprint()));
    println!("  account_hash: {}", acct.service_hash_hex());
    Ok(())
}

/// Hidden internal entrypoint invoked by `cmd_unlock`: reads 32-byte seed on stdin.
pub fn cmd_session_daemon_internal(
    ttl_secs: u64,
    no_ssh: bool,
    ssh_auto: bool,
) -> Result<(), CliError> {
    let home = default_home_dir()?;
    let mut seed = Zeroizing::new([0u8; 32]);
    io::stdin()
        .read_exact(&mut *seed)
        .map_err(|e| CliError::err(format!("reading session seed: {e}")))?;

    // Validate seed yields a valid secret-store view early (helps detect disk corruption).
    let _ = UnlockedIdentity::from_seed_unchecked(*seed).derive_domain_seed(SubkeyDomain::Arca)?;
    if let Ok(raw_secrets) = fs::read(home_secrets_path()?) {
        let key = Zeroizing::new(
            UnlockedIdentity::from_seed_unchecked(*seed).derive_domain_seed(SubkeyDomain::Arca)?,
        );
        let _ = SecretStore::load_from_bytes(&raw_secrets, &key)?;
    }

    let opts = DaemonOptions {
        enable_ssh_agent: !no_ssh,
        ssh_confirm_required: !ssh_auto,
        approval_timeout_secs: 60,
        ..DaemonOptions::default()
    };
    let res = run_daemon_loop_with_options(&home, *seed, ttl_secs, opts, |sock| {
        println!("READY {}", sock.display());
        let _ = io::stdout().flush();
    });
    seed.zeroize();
    res?;
    Ok(())
}

/// Immediately lock and terminate any active `agent.sock` session daemon.
pub fn cmd_lock() -> Result<(), CliError> {
    let home = default_home_dir()?;
    match DaemonClient::connect(&home) {
        Ok(client) => {
            client.lock()?;
            println!("locked Origin session daemon (ram keys wiped)");
        }
        Err(_) => {
            let sock = socket_path(&home);
            if sock.exists() {
                let _ = fs::remove_file(&sock);
            }
            println!("Origin session is already locked");
        }
    }
    Ok(())
}

/// Plain-English or `--json` status dashboard for vault, session, secrets, and harnesses.
pub fn cmd_status(json_out: bool) -> Result<(), CliError> {
    let home = default_home_dir()?;
    let oidb = home_bundle_path()?;
    let orgb = default_vault_path()?;
    let initialized = oidb.exists() || orgb.exists();
    let decoy = oidb.exists();
    let secrets_store_exists = home_secrets_path()?.exists();

    let mut pub_fp: Option<String> = None;
    let pub_path = home.join("public.json");
    if pub_path.exists() {
        if let Ok(bundle) = PublicIdentityBundle::load(&pub_path) {
            pub_fp = Some(bundle.0.fingerprint_hex);
        }
    }

    let ping = DaemonClient::connect(&home).ok().and_then(|c| c.ping().ok());
    let installed_harnesses = detect_installed_harnesses();

    if json_out {
        let payload = serde_json::json!({
            "home": home.display().to_string(),
            "initialized": initialized,
            "decoy_vault": decoy,
            "secrets_store": secrets_store_exists,
            "public_fingerprint": pub_fp,
            "unlocked": ping.as_ref().is_some_and(|p| p.unlocked),
            "session": ping,
            "detected_harnesses": installed_harnesses,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| CliError::err(e.to_string()))?
        );
        return Ok(());
    }

    println!("Origin Sovereign Status ({})", home.display());
    println!(
        "  vault:        {}",
        if !initialized {
            "not initialized (run `origin setup`)"
        } else if decoy {
            "initialized (OIDB primary + P2 decoy)"
        } else {
            "initialized (ORGB)"
        }
    );
    if let Some(fp) = &pub_fp {
        println!("  fingerprint:  {fp}");
    }
    if let Some(p) = ping {
        println!(
            "  session:      UNLOCKED ({}s remaining, {} active proxy routes)",
            p.remaining_secs, p.active_sessions
        );
        println!(
            "  ssh-agent:    {}",
            if p.ssh_agent_active {
                if p.ssh_confirm_required {
                    "active (human confirm required)"
                } else {
                    "active (auto-sign)"
                }
            } else {
                "disabled"
            }
        );
        if p.pending_approvals > 0 {
            println!("  approvals:    {} pending (run `origin approve --list`)", p.pending_approvals);
        }
        println!("  secrets:      {} stored in slot", p.secret_count);
        println!("  memory:       {} node(s) in encrypted graph", p.memory_count);
        println!("  account_hash: {}", p.account_service_hash);
    } else {
        println!("  session:      locked (run `origin unlock` before using GUI/MCP harnesses)");
    }
    if !installed_harnesses.is_empty() {
        println!("  harnesses:    {}", installed_harnesses.join(", "));
    }
    Ok(())
}

/// Guided 3-step Human onboarding wizard (`init` -> `scan` -> harness snippet).
pub fn cmd_setup(
    tier: &str,
    decoy: bool,
    import_dotenv: Option<&Path>,
    passphrase_file: Option<&Path>,
    decoy_passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let home = default_home_dir()?;
    let oidb = home_bundle_path()?;
    let orgb = default_vault_path()?;

    println!("=== Step 1/3: Sovereign Identity Vault ===");
    if oidb.exists() || orgb.exists() {
        println!("vault already initialized at {}", home.display());
    } else {
        cmd_init(tier, decoy, false, passphrase_file, decoy_passphrase_file)?;
    }

    println!("\n=== Step 2/3: Workspace Credential Audit ===");
    if let Some(dotenv) = import_dotenv {
        cmd_guard_secret_import(dotenv, None, passphrase_file)?;
    } else if let Ok(cwd) = std::env::current_dir() {
        let findings = hygiene::scan_workspace(&cwd)?;
        if findings.is_empty() {
            println!("clean: no exposed .env or agent credential leaks in {}", cwd.display());
        } else {
            println!("found {} credential hygiene items in {}:", findings.len(), cwd.display());
            for f in &findings {
                println!("  [{}] {} — {}", f.severity, f.rule_id, f.summary);
                println!("      fix: {}", f.remediation);
            }
        }
    }

    println!("\n=== Step 3/3: AI Harness Integration ===");
    let harnesses = detect_installed_harnesses();
    if harnesses.is_empty() {
        println!("no harness CLIs detected on PATH — use `origin guard install generic` anytime.");
    } else {
        println!("detected harnesses: {}", harnesses.join(", "));
        println!("  next: run `origin unlock` once per session, then:");
        for h in &harnesses {
            println!("    origin guard install {h}");
        }
    }
    Ok(())
}

/// Native stdio JSON-RPC 2.0 MCP server (`origin mcp`).
pub fn cmd_mcp() -> Result<(), CliError> {
    let home = default_home_dir()?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    run_native_mcp_server(&home, &mut reader, &mut writer)?;
    Ok(())
}

pub fn detect_installed_harnesses() -> Vec<String> {
    origin_app::harness::detect_installed_harness_ids(true)
}

/// Start the local loopback **Origin Shield** companion web UI.
///
/// The printed URL carries a ONE-TIME bootstrap key (`?k=...`), exchanged by
/// the page via `POST /api/session` for the real session token — the value
/// left in shell history / argv is worthless after the first load.
/// `.shield-runtime.json` holds a separate native-host key scoped to
/// status/list/match-origin/fill/copy for the browser extension.
pub fn cmd_shield(
    port: u16,
    human_controls: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let home = default_home_dir()?;
    let human_identity = if human_controls {
        Some(unlock_home_identity(passphrase_file)?)
    } else {
        None
    };

    let shield = origin_shield::spawn_shield_with(
        origin_shield::ShieldConfig {
            home,
            port,
            human_identity,
        },
        // Production console: mutation/signing routes require a live human
        // presence (browser heartbeat/SSE), not just the session token.
        origin_shield::ShieldHardening { enforce_presence: true },
    )
    .map_err(CliError::err)?;

    println!("Origin Shield running (loopback-only, press Ctrl-C to stop):");
    println!("  url:            {}", shield.authenticated_url());
    println!(
        "  human_controls: {}",
        if human_controls {
            "ENABLED (memory approve/revoke/rollback allowed)"
        } else {
            "read-only (pass `--human-controls` to allow web memory promotion)"
        }
    );
    let _ = io::stdout().flush();

    while shield.is_running() {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    Ok(())
}

/// Inspect or cryptographically resolve pending same-UID runtime approvals.
pub fn cmd_approve(
    list: bool,
    id_opt: Option<&str>,
    allow_once: bool,
    allow_15m: bool,
    deny: bool,
    json_out: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let home = default_home_dir()?;
    let client = DaemonClient::connect(&home)?;
    let pending = client.list_approvals()?;

    if list || (!allow_once && !allow_15m && !deny) {
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&pending).map_err(|e| CliError::err(e.to_string()))?
            );
            return Ok(());
        }
        if pending.is_empty() {
            println!("no pending runtime approval requests");
            return Ok(());
        }
        println!("Pending Runtime Approvals ({}):", pending.len());
        for a in &pending {
            println!(
                "  [{}] kind={} pid={} exe={} :: {}",
                a.id,
                a.kind,
                a.peer.pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into()),
                a.peer.exe.as_deref().unwrap_or("unknown"),
                a.summary
            );
            println!("      {}", a.detail);
        }
        return Ok(());
    }

    let target_id = match id_opt {
        Some(id) => id.to_string(),
        None => {
            if pending.len() == 1 {
                pending[0].id.clone()
            } else if pending.is_empty() {
                return Err(CliError::err("no pending approval requests"));
            } else {
                return Err(CliError::err(
                    "multiple approvals pending — pass `--id <ID>` (see `origin approve --list`)",
                ));
            }
        }
    };

    let decision = if allow_once {
        ApprovalDecision::AllowOnce
    } else if allow_15m {
        ApprovalDecision::AllowForSecs { secs: 900 }
    } else {
        ApprovalDecision::Deny
    };

    let id = unlock_home_identity(passphrase_file)?;
    let mac = compute_human_approval_mac(id.seed_bytes(), &target_id, &decision);
    client.resolve_approval(&target_id, decision.clone(), &mac)?;
    if json_out {
        let payload = serde_json::json!({
            "id": target_id,
            "decision": decision.as_mac_tag(),
            "resolved": true,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| CliError::err(e.to_string()))?
        );
    } else {
        println!("resolved approval '{target_id}' -> {}", decision.as_mac_tag());
    }
    Ok(())
}
