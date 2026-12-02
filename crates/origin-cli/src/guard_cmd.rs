// SPDX-License-Identifier: Apache-2.0

//! Command handlers for `origin guard` (encrypted secret slots, scoped PQ
//! Grants, loopback secret-injection proxy, and offline Grant/Audit checks).

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

use origin_envelope::{inspect, SUITE_SLH_DSA_128S};
use origin_guard::audit::{verify_audit_report, AuditChain, SignedAuditReport};
use origin_guard::daemon::{DaemonClient, ProxyRouteMeta};
use origin_guard::grant::{
    generate_grant_id, generate_handle, mint_grant, parse_ttl_secs, verify_grant_offline,
    GrantRoute, GuardGrantPayload, SignedGrant, GRANT_FORMAT_VERSION,
};
use origin_guard::hook::{evaluate_hook_json, HookDecision};
use origin_guard::mcp::scrub_mcp_stream;
use origin_guard::proxy::{GuardProxy, ProxyRouteConfig};
use origin_guard::vault::{parse_dotenv, validate_origin, validate_secret_name, SecretStore};
use origin_guard::now_unix_secs;
use origin_identity::SubkeyDomain;
use origin_identity_fs::{default_home_dir, lock_vault_file, VaultLockGuard};
use zeroize::Zeroizing;

use crate::bundle::{
    archival_signer, derive_notary_identity, home_audits_dir, home_grants_dir, home_secrets_path,
    read_secret_input, unlock_home_identity, write_file_atomic, CliError, PublicIdentityBundle,
};

struct UnlockedSecretStore {
    id: origin_identity::UnlockedIdentity,
    key: Zeroizing<[u8; 32]>,
    existing_raw: Option<Vec<u8>>,
    store: SecretStore,
    _lock: VaultLockGuard,
}

fn load_secret_store(passphrase_file: Option<&Path>) -> Result<UnlockedSecretStore, CliError> {
    let id = unlock_home_identity(passphrase_file)?;
    let key = Zeroizing::new(id.derive_domain_seed(SubkeyDomain::Arca)?);
    let path = home_secrets_path()?;
    let lock = lock_vault_file(&path).map_err(|e| CliError::err(format!("locking {}: {e}", path.display())))?;
    if path.exists() {
        let raw = fs::read(&path)
            .map_err(|e| CliError::err(format!("cannot read {}: {e}", path.display())))?;
        let store = SecretStore::load_from_bytes(&raw, &key)?;
        Ok(UnlockedSecretStore {
            id,
            key,
            existing_raw: Some(raw),
            store,
            _lock: lock,
        })
    } else {
        Ok(UnlockedSecretStore {
            id,
            key,
            existing_raw: None,
            store: SecretStore::default(),
            _lock: lock,
        })
    }
}

pub fn cmd_guard_secret_set(
    name: &str,
    upstream: &str,
    env_var: Option<&str>,
    base_url_env: Option<&str>,
    value_file: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    validate_secret_name(name)?;
    let mut unlocked = load_secret_store(passphrase_file)?;
    let value = read_secret_input(
        value_file,
        "ORIGIN_SECRET_VALUE",
        &format!("Secret value for '{name}': "),
        true,
    )?;

    let env_name = env_var.map(str::to_string).or_else(|| Some(name.to_string()));
    unlocked.store.upsert(
        name,
        value,
        upstream,
        env_name,
        base_url_env.map(str::to_string),
    )?;

    let updated = unlocked
        .store
        .save_into_bytes(unlocked.existing_raw.as_deref(), &unlocked.key)?;
    let path = home_secrets_path()?;
    write_file_atomic(&path, &updated, true)?;
    println!("stored secret '{name}' -> {upstream}");
    Ok(())
}

pub fn cmd_guard_secret_import(
    dotenv_path: &Path,
    default_upstream: Option<&str>,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let text = Zeroizing::new(
        fs::read_to_string(dotenv_path)
            .map_err(|e| CliError::err(format!("cannot read {}: {e}", dotenv_path.display())))?,
    );
    let candidates = parse_dotenv(&text);
    if candidates.is_empty() {
        return Err(CliError::err(format!(
            "no KEY=VALUE entries found in {}",
            dotenv_path.display()
        )));
    }

    let mut unlocked = load_secret_store(passphrase_file)?;
    let mut imported = 0usize;
    let mut skipped = 0usize;

    for c in candidates {
        let Some(origin) = default_upstream.or(c.suggested_origin) else {
            skipped += 1;
            eprintln!(
                "skipped '{}' (unknown provider origin; import with `origin guard secret set {} --upstream ...`)",
                c.env_var, c.env_var
            );
            continue;
        };
        unlocked.store.upsert(
            c.env_var.clone(),
            c.value,
            origin,
            Some(c.env_var.clone()),
            c.suggested_base_url_env.map(str::to_string),
        )?;
        imported += 1;
    }

    if imported == 0 {
        return Err(CliError::err(
            "no secrets imported (pass --upstream <ORIGIN> to map custom keys)",
        ));
    }

    let updated = unlocked
        .store
        .save_into_bytes(unlocked.existing_raw.as_deref(), &unlocked.key)?;
    let path = home_secrets_path()?;
    write_file_atomic(&path, &updated, true)?;
    println!("imported {imported} secrets into encrypted store (skipped {skipped})");
    Ok(())
}

pub fn cmd_guard_secret_list(
    json_out: bool,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let unlocked = load_secret_store(passphrase_file)?;
    if json_out {
        let meta: Vec<_> = unlocked
            .store
            .list()
            .map(|entry| {
                serde_json::json!({
                    "name": entry.name,
                    "allowed_origins": entry.allowed_origins,
                    "default_env_var": entry.default_env_var,
                    "default_base_url_env": entry.default_base_url_env,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&meta).map_err(|e| CliError::err(e.to_string()))?
        );
        return Ok(());
    }
    if unlocked.store.is_empty() {
        println!("no secrets stored for this identity");
        return Ok(());
    }
    for entry in unlocked.store.list() {
        let base_hint = entry
            .default_base_url_env
            .as_deref()
            .map(|b| format!(" base_url_env={b}"))
            .unwrap_or_default();
        println!(
            "{}  origins=[{}]{}",
            entry.name,
            entry.allowed_origins.join(", "),
            base_hint
        );
    }
    Ok(())
}

pub fn cmd_guard_secret_rm(name: &str, passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let mut unlocked = load_secret_store(passphrase_file)?;
    if !unlocked.store.remove(name) {
        return Err(CliError::err(format!("secret '{name}' not found")));
    }
    let updated = unlocked
        .store
        .save_into_bytes(unlocked.existing_raw.as_deref(), &unlocked.key)?;
    let path = home_secrets_path()?;
    write_file_atomic(&path, &updated, true)?;
    println!("removed secret '{name}'");
    Ok(())
}

enum SessionBackend {
    Daemon {
        client: DaemonClient,
        session_id: String,
    },
    Local {
        proxy: GuardProxy,
        issuer_fp: String,
        signing_id: Box<origin_envelope::SigningIdentity>,
        sig_keys: Box<origin_identity::DerivedSigningKeys>,
    },
}

struct ActiveGuardedSession {
    grant_id: String,
    grant_path: PathBuf,
    proxy_url: String,
    ttl_secs: u64,
    routes: Vec<ProxyRouteMeta>,
    scrub_env_vars: HashSet<String>,
    scrub_stream_values: Vec<Zeroizing<String>>,
    backend: SessionBackend,
}

impl ActiveGuardedSession {
    fn configure_command(&self, cmd: &mut Command) {
        for env_k in &self.scrub_env_vars {
            cmd.env_remove(env_k);
        }
        cmd.env("ORIGIN_GUARD_GRANT_ID", &self.grant_id);
        cmd.env("ORIGIN_GUARD_GRANT_FILE", &self.grant_path);
        cmd.env("ORIGIN_GUARD_PROXY", &self.proxy_url);
        for r in &self.routes {
            cmd.env(&r.env_var, &r.handle);
            let safe_name = sanitize_env_key(&r.route_name);
            cmd.env(format!("ORIGIN_GUARD_ROUTE_{safe_name}"), &r.route_url);
            if let Some(base_env) = &r.base_url_env {
                cmd.env(base_env, &r.route_url);
            }
        }
    }

    fn finish_and_write_audit(self, audit_out: Option<&Path>) -> Result<(), CliError> {
        let (audit_json, event_count, redactions_total) = match self.backend {
            SessionBackend::Daemon { client, session_id } => {
                let stopped = client.stop_route_proxy(&session_id)?;
                (
                    stopped.signed_audit_json.into_bytes(),
                    stopped.event_count,
                    stopped.redactions_total,
                )
            }
            SessionBackend::Local {
                proxy,
                issuer_fp,
                signing_id,
                sig_keys,
            } => {
                let audit_chain = proxy.shutdown()?;
                let event_count = audit_chain.events().len();
                let redactions_total: usize = audit_chain
                    .events()
                    .iter()
                    .map(|e| e.response_redactions)
                    .sum();
                let audit_report = audit_chain.finalize_signed(
                    issuer_fp,
                    &signing_id,
                    archival_signer(&sig_keys, false, false).expect("archival signer present"),
                )?;
                let json = serde_json::to_vec_pretty(&audit_report)
                    .map_err(|e| CliError::err(e.to_string()))?;
                (json, event_count, redactions_total)
            }
        };

        let audit_path = match audit_out {
            Some(p) => p.to_path_buf(),
            None => home_audits_dir()?.join(format!("{}.audit.json", self.grant_id)),
        };
        write_file_atomic(&audit_path, &audit_json, true)?;
        eprintln!(
            "origin-guard closed: events={} redactions={} grant={} audit={}",
            event_count,
            redactions_total,
            self.grant_path.display(),
            audit_path.display()
        );
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn start_guarded_session(
    secrets: &[String],
    ttl_spec: Option<&str>,
    allow_long_lived: bool,
    agent_label: &str,
    methods: &[String],
    path_prefixes: &[String],
    grant_out: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<ActiveGuardedSession, CliError> {
    if secrets.is_empty() {
        return Err(CliError::err("pass at least one --secret <NAME>"));
    }
    let ttl_secs = parse_ttl_secs(ttl_spec, allow_long_lived)?;
    let mut scrub_env_vars: HashSet<String> = [
        "ORIGIN_PASSPHRASE".to_string(),
        "ORIGIN_DECOY_PASSPHRASE".to_string(),
        "ORIGIN_SECRET_VALUE".to_string(),
    ]
    .into_iter()
    .collect();

    let home = default_home_dir()?;
    if passphrase_file.is_none() {
        if let Ok(client) = DaemonClient::connect(&home) {
            for meta in client.list_secrets()? {
                scrub_env_vars.insert(meta.name);
                if let Some(ev) = meta.default_env_var {
                    scrub_env_vars.insert(ev);
                }
            }
            let started = client.start_route_proxy(
                secrets,
                Some(ttl_secs),
                allow_long_lived,
                agent_label,
                methods,
                path_prefixes,
            )?;
            let grant_path = match grant_out {
                Some(p) => p.to_path_buf(),
                None => home_grants_dir()?.join(format!("{}.grant.json", started.session_id)),
            };
            write_file_atomic(&grant_path, started.signed_grant_json.as_bytes(), true)?;
            for r in &started.routes {
                scrub_env_vars.insert(r.route_name.clone());
                scrub_env_vars.insert(r.env_var.clone());
            }
            let scrub_stream_values = started
                .routes
                .iter()
                .map(|r| Zeroizing::new(r.handle.clone()))
                .collect();
            return Ok(ActiveGuardedSession {
                grant_id: started.session_id.clone(),
                grant_path,
                proxy_url: started.proxy_url,
                ttl_secs,
                routes: started.routes,
                scrub_env_vars,
                scrub_stream_values,
                backend: SessionBackend::Daemon {
                    client,
                    session_id: started.session_id,
                },
            });
        }
    }

    let unlocked = load_secret_store(passphrase_file)?;
    let id = unlocked.id;
    let store = unlocked.store;
    let (signing_id, sig_keys) = derive_notary_identity(&id)?;
    let issuer_fp = hex::encode(id.fingerprint());

    let allowed_methods: Vec<String> = if methods.is_empty() {
        vec!["*".to_string()]
    } else {
        methods.iter().map(|m| m.to_ascii_uppercase()).collect()
    };

    let issued_at = now_unix_secs();
    let expires_at = issued_at.saturating_add(ttl_secs);
    let grant_id = generate_grant_id()?;

    for existing in store.list() {
        scrub_env_vars.insert(existing.name.clone());
        if let Some(env_var) = &existing.default_env_var {
            scrub_env_vars.insert(env_var.clone());
        }
    }

    let mut grant_routes = Vec::with_capacity(secrets.len());
    let mut proxy_routes = Vec::with_capacity(secrets.len());
    let mut raw_handles = Vec::with_capacity(secrets.len());
    let mut scrub_stream_values = Vec::with_capacity(secrets.len() * 2);

    for name in secrets {
        let entry = store.get(name).ok_or_else(|| {
            CliError::err(format!(
                "secret '{name}' not found in unlocked store — run `origin guard secret set` first"
            ))
        })?;
        let origin_str = entry.allowed_origins.first().ok_or_else(|| {
            CliError::err(format!("secret '{name}' has no configured upstream origin"))
        })?;
        let parsed_origin = validate_origin(origin_str)?;
        let (handle, handle_hash_hex) = generate_handle()?;
        let env_var = entry
            .default_env_var
            .clone()
            .unwrap_or_else(|| entry.name.clone());

        scrub_env_vars.insert(env_var.clone());
        scrub_env_vars.insert(entry.name.clone());
        scrub_stream_values.push(entry.value.clone());
        scrub_stream_values.push(handle.clone());
        raw_handles.push((
            entry.name.clone(),
            env_var.clone(),
            entry.default_base_url_env.clone(),
            handle.clone(),
        ));

        grant_routes.push(GrantRoute {
            route_name: entry.name.clone(),
            secret_name: entry.name.clone(),
            env_var,
            base_url_env: entry.default_base_url_env.clone(),
            upstream_origin: parsed_origin.canonical.clone(),
            allowed_methods: allowed_methods.clone(),
            allowed_path_prefixes: path_prefixes.to_vec(),
            handle_hash_hex,
        });

        proxy_routes.push(ProxyRouteConfig {
            route_name: entry.name.clone(),
            handle,
            real_secret: entry.value.clone(),
            upstream: parsed_origin,
            allowed_methods: allowed_methods.clone(),
            allowed_path_prefixes: path_prefixes.to_vec(),
        });
    }

    let grant_payload = GuardGrantPayload {
        version: GRANT_FORMAT_VERSION,
        grant_id: grant_id.clone(),
        issuer_fingerprint: issuer_fp.clone(),
        agent_label: agent_label.to_string(),
        issued_at,
        expires_at,
        routes: grant_routes,
    };
    let signed_grant = mint_grant(
        grant_payload,
        &signing_id,
        archival_signer(&sig_keys, false, false).expect("archival signer present"),
    )?;
    let grant_json =
        serde_json::to_vec_pretty(&signed_grant).map_err(|e| CliError::err(e.to_string()))?;

    let grant_path = match grant_out {
        Some(p) => p.to_path_buf(),
        None => home_grants_dir()?.join(format!("{grant_id}.grant.json")),
    };
    write_file_atomic(&grant_path, &grant_json, true)?;

    let proxy = GuardProxy::start(expires_at, proxy_routes, AuditChain::new(&grant_id))?;
    let proxy_url = proxy.base_url();
    let route_metas = raw_handles
        .into_iter()
        .map(|(route_name, env_var, base_url_env, handle)| ProxyRouteMeta {
            route_url: proxy.route_url(&route_name),
            route_name,
            env_var,
            base_url_env,
            handle: (*handle).clone(),
        })
        .collect();

    Ok(ActiveGuardedSession {
        grant_id,
        grant_path,
        proxy_url,
        ttl_secs,
        routes: route_metas,
        scrub_env_vars,
        scrub_stream_values,
        backend: SessionBackend::Local {
            proxy,
            issuer_fp,
            signing_id: Box::new(signing_id),
            sig_keys: Box::new(sig_keys),
        },
    })
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_guard_run(
    secrets: &[String],
    ttl_spec: Option<&str>,
    allow_long_lived: bool,
    agent_label: &str,
    methods: &[String],
    path_prefixes: &[String],
    grant_out: Option<&Path>,
    audit_out: Option<&Path>,
    passphrase_file: Option<&Path>,
    command: &[String],
) -> Result<i32, CliError> {
    if command.is_empty() {
        return Err(CliError::err("missing command after `--`"));
    }

    let session = start_guarded_session(
        secrets,
        ttl_spec,
        allow_long_lived,
        agent_label,
        methods,
        path_prefixes,
        grant_out,
        passphrase_file,
    )?;

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    session.configure_command(&mut cmd);

    eprintln!(
        "origin-guard active: grant={} routes={} proxy={} expires_in={}s",
        session.grant_id,
        session.routes.len(),
        session.proxy_url,
        session.ttl_secs
    );

    let child_status = cmd.status();
    session.finish_and_write_audit(audit_out)?;

    let status = child_status
        .map_err(|e| CliError::err(format!("failed spawning '{}': {e}", command[0])))?;
    Ok(status.code().unwrap_or(1))
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_guard_mcp_wrap(
    secrets: &[String],
    ttl_spec: Option<&str>,
    allow_long_lived: bool,
    agent_label: &str,
    methods: &[String],
    path_prefixes: &[String],
    grant_out: Option<&Path>,
    audit_out: Option<&Path>,
    passphrase_file: Option<&Path>,
    command: &[String],
) -> Result<i32, CliError> {
    if command.is_empty() {
        return Err(CliError::err("missing MCP server command after `--`"));
    }

    let session = start_guarded_session(
        secrets,
        ttl_spec,
        allow_long_lived,
        agent_label,
        methods,
        path_prefixes,
        grant_out,
        passphrase_file,
    )?;

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    session.configure_command(&mut cmd);

    eprintln!(
        "origin-guard mcp-wrap active: grant={} routes={} proxy={}",
        session.grant_id,
        session.routes.len(),
        session.proxy_url
    );

    let mut child = cmd
        .spawn()
        .map_err(|e| CliError::err(format!("failed spawning MCP server '{}': {e}", command[0])))?;

    let mut child_in = child.stdin.take();
    let child_out = child.stdout.take();
    let child_err = child.stderr.take();

    let in_thread = thread::spawn(move || {
        if let Some(mut dst) = child_in.take() {
            let _ = io::copy(&mut io::stdin().lock(), &mut dst);
            let _ = dst.flush();
        }
    });

    let secrets_out = session.scrub_stream_values.clone();
    let out_thread = thread::spawn(move || {
        if let Some(src) = child_out {
            scrub_mcp_stream(src, io::stdout().lock(), &secrets_out);
        }
    });

    let secrets_err = session.scrub_stream_values.clone();
    let err_thread = thread::spawn(move || {
        if let Some(src) = child_err {
            scrub_mcp_stream(src, io::stderr().lock(), &secrets_err);
        }
    });

    let status = child
        .wait()
        .map_err(|e| CliError::err(format!("waiting for wrapped MCP server: {e}")))?;

    let _ = out_thread.join();
    let _ = err_thread.join();
    let _ = in_thread.join();

    session.finish_and_write_audit(audit_out)?;
    Ok(status.code().unwrap_or(1))
}

/// Deterministic `PreToolUse` firewall hook (`exit 0` Allow, `exit 2` Deny + stderr JSON).
pub fn cmd_guard_hook() -> Result<i32, CliError> {
    const MAX_HOOK_STDIN_BYTES: u64 = 1024 * 1024;
    let mut raw = Vec::new();
    let input = match io::stdin()
        .lock()
        .take(MAX_HOOK_STDIN_BYTES)
        .read_to_end(&mut raw)
    {
        Ok(_) => match std::str::from_utf8(&raw) {
            Ok(s) => s.to_string(),
            Err(_) => {
                let deny = HookDecision::Deny {
                    rule_id: "ORIGIN-HK-000".into(),
                    reason: "Non-UTF8 PreToolUse hook stdin payload (failing closed).".into(),
                    suggestion: "Ensure the harness pipes valid UTF-8 JSON to `origin guard hook`."
                        .into(),
                };
                let msg = serde_json::to_string_pretty(&deny).unwrap_or_default();
                eprintln!("{msg}");
                return Ok(2);
            }
        },
        Err(e) => {
            let deny = HookDecision::Deny {
                rule_id: "ORIGIN-HK-000".into(),
                reason: format!("Failed reading PreToolUse hook stdin ({e}; failing closed)."),
                suggestion: "Ensure the harness pipes valid JSON to `origin guard hook`.".into(),
            };
            let msg = serde_json::to_string_pretty(&deny).unwrap_or_default();
            eprintln!("{msg}");
            return Ok(2);
        }
    };

    match evaluate_hook_json(&input) {
        HookDecision::Allow => Ok(0),
        deny @ HookDecision::Deny { .. } => {
            let msg = serde_json::to_string_pretty(&deny).unwrap_or_default();
            eprintln!("{msg}");
            Ok(2)
        }
    }
}

/// Print (or `--write`) copy-paste MCP & Hook configs for any coding agent harness.
pub fn cmd_guard_install(
    harness: &str,
    secrets: &[String],
    write_files: bool,
) -> Result<(), CliError> {
    let secret_args: Vec<String> = secrets
        .iter()
        .flat_map(|s| ["--secret".to_string(), s.clone()])
        .collect();
    let norm = harness.to_ascii_lowercase();

    let mut wrap_args = vec!["guard".to_string(), "mcp-wrap".to_string()];
    wrap_args.extend(secret_args.clone());
    wrap_args.extend([
        "--".to_string(),
        "npx".to_string(),
        "-y".to_string(),
        "<your-mcp-server>".to_string(),
    ]);

    let mcp_servers_config = if secret_args.is_empty() {
        serde_json::json!({
            "mcpServers": {
                "origin": {
                    "command": "origin",
                    "args": ["mcp"]
                }
            }
        })
    } else {
        serde_json::json!({
            "mcpServers": {
                "origin": {
                    "command": "origin",
                    "args": ["mcp"]
                },
                "wrapped-server": {
                    "command": "origin",
                    "args": wrap_args
                }
            }
        })
    };

    let opencode_config = if secret_args.is_empty() {
        serde_json::json!({
            "mcp": {
                "origin": {
                    "type": "local",
                    "command": ["origin", "mcp"]
                }
            }
        })
    } else {
        let mut wrap_cmd = vec!["origin".to_string()];
        wrap_cmd.extend(wrap_args.clone());
        serde_json::json!({
            "mcp": {
                "origin": {
                    "type": "local",
                    "command": ["origin", "mcp"]
                },
                "wrapped-server": {
                    "type": "local",
                    "command": wrap_cmd
                }
            }
        })
    };

    let claude_hook = serde_json::json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "origin guard hook"
                        }
                    ]
                }
            ]
        }
    });

    if write_files {
        let target_path = match norm.as_str() {
            "opencode" => Path::new("opencode.json"),
            "pi" => Path::new(".pi/mcp.json"),
            "kilo" | "kilocode" => Path::new(".kilocode/mcp.json"),
            _ => Path::new(".mcp.json"),
        };
        let payload = if norm == "opencode" {
            &opencode_config
        } else {
            &mcp_servers_config
        };
        write_file_atomic(
            target_path,
            serde_json::to_string_pretty(payload)
                .map_err(|e| CliError::err(e.to_string()))?
                .as_bytes(),
            false,
        )?;
        eprintln!("wrote {}", target_path.display());

        if matches!(norm.as_str(), "claude" | "claude-code") {
            let hook_path = Path::new(".claude/settings.local.json");
            if !hook_path.exists() {
                write_file_atomic(
                    hook_path,
                    serde_json::to_string_pretty(&claude_hook)
                        .map_err(|e| CliError::err(e.to_string()))?
                        .as_bytes(),
                    false,
                )?;
                eprintln!("wrote {}", hook_path.display());
            }
        }
        return Ok(());
    }

    println!("# Harness setup for: {harness}");
    println!("# Prerequisite: run `origin unlock` once per session before launching harnesses.\n");

    match norm.as_str() {
        "opencode" => {
            println!("## 1. Register natively with OpenCode CLI:");
            println!("  opencode mcp add origin -- origin mcp");
            if !secret_args.is_empty() {
                println!(
                    "  opencode mcp add wrapped-server -- origin {}",
                    wrap_args.join(" ")
                );
            }
            println!("\n## 2. Or place in opencode.json (project or ~/.config/opencode/opencode.json):");
            println!(
                "{}",
                serde_json::to_string_pretty(&opencode_config)
                    .map_err(|e| CliError::err(e.to_string()))?
            );
        }
        "pi" => {
            println!("## 1. Register natively with Pi CLI (`-l` for project-local .pi/mcp.json):");
            println!("  pi mcp add origin -- origin mcp");
            if !secret_args.is_empty() {
                println!(
                    "  pi mcp add wrapped-server -- origin {}",
                    wrap_args.join(" ")
                );
            }
            println!("\n## 2. Config JSON (~/.pi/agent/mcp.json or .pi/mcp.json):");
            println!(
                "{}",
                serde_json::to_string_pretty(&mcp_servers_config)
                    .map_err(|e| CliError::err(e.to_string()))?
            );
        }
        "hermes" => {
            println!("## 1. Register natively with Hermes Agent CLI:");
            println!("  hermes mcp add origin --command origin --args mcp");
            if !secret_args.is_empty() {
                println!(
                    "  hermes mcp add wrapped-server --command origin --args {}",
                    wrap_args.join(" ")
                );
            }
            println!("  hermes mcp test origin");
            println!("\n## 2. Or generic .mcp.json fallback:");
            println!(
                "{}",
                serde_json::to_string_pretty(&mcp_servers_config)
                    .map_err(|e| CliError::err(e.to_string()))?
            );
        }
        "devin" => {
            println!("## 1. Register natively with Devin CLI:");
            println!("  devin mcp add origin -- origin mcp");
            println!("\n## 2. Generic .mcp.json reference:");
            println!(
                "{}",
                serde_json::to_string_pretty(&mcp_servers_config)
                    .map_err(|e| CliError::err(e.to_string()))?
            );
        }
        "kilo" | "kilocode" => {
            println!("## 1. Register with Kilo Code CLI or .kilocode/mcp.json:");
            println!("  kilo mcp add");
            println!("\n## 2. .kilocode/mcp.json:");
            println!(
                "{}",
                serde_json::to_string_pretty(&mcp_servers_config)
                    .map_err(|e| CliError::err(e.to_string()))?
            );
        }
        "antigravity" | "agy" => {
            println!("## ~/.gemini/antigravity/mcp_config.json (GUI/workspace MCP):");
            println!(
                "{}",
                serde_json::to_string_pretty(&mcp_servers_config)
                    .map_err(|e| CliError::err(e.to_string()))?
            );
        }
        "freebuff" => {
            println!("## 1. Run Freebuff inside an Origin Guard scoped session:");
            if !secrets.is_empty() {
                println!(
                    "  origin guard run {} -- freebuff",
                    secret_args.join(" ")
                );
            } else {
                println!("  origin guard run --secret <NAME> -- freebuff");
            }
            println!("\n## 2. .mcp.json (when attaching MCP servers):");
            println!(
                "{}",
                serde_json::to_string_pretty(&mcp_servers_config)
                    .map_err(|e| CliError::err(e.to_string()))?
            );
        }
        "claude" | "claude-code" => {
            println!("## 1. Register natively with Claude Code CLI or .mcp.json:");
            println!("  claude mcp add origin -- origin mcp");
            println!(
                "{}",
                serde_json::to_string_pretty(&mcp_servers_config)
                    .map_err(|e| CliError::err(e.to_string()))?
            );
        }
        _ => {
            println!("## 1. Universal MCP Config (.mcp.json / mcp.json — Cursor, Codex, OpenClaw, Crush, Amp, Droid):");
            println!(
                "{}",
                serde_json::to_string_pretty(&mcp_servers_config)
                    .map_err(|e| CliError::err(e.to_string()))?
            );
        }
    }

    if matches!(
        norm.as_str(),
        "claude" | "claude-code" | "cursor" | "openclaw" | "pi" | "generic"
    ) {
        println!("\n## Deterministic PreToolUse Firewall Hook (`origin guard hook` -> exit 2 fail-closed):");
        println!(
            "{}",
            serde_json::to_string_pretty(&claude_hook).map_err(|e| CliError::err(e.to_string()))?
        );
    }
    Ok(())
}

fn sanitize_env_key(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

pub fn cmd_guard_verify_grant(grant_path: &Path, from_path: &Path) -> Result<(), CliError> {
    let text = fs::read_to_string(grant_path)
        .map_err(|e| CliError::err(format!("cannot read {}: {e}", grant_path.display())))?;
    let grant: SignedGrant = serde_json::from_str(&text)
        .map_err(|e| CliError::err(format!("invalid grant JSON {}: {e}", grant_path.display())))?;

    let bundle = PublicIdentityBundle::load(from_path)?;
    let info = inspect(grant.proof_armored.as_bytes())?;
    let prefer_compact = info.signature_suites.contains(&SUITE_SLH_DSA_128S);
    let keys = bundle.sealed_sender_keys(prefer_compact)?;

    let verified = verify_grant_offline(&grant, &keys, now_unix_secs())?;
    let legs: Vec<&'static str> = verified.envelope.legs.iter().map(|l| l.name()).collect();
    println!("OK");
    println!("  grant_id:   {}", verified.grant_id);
    println!("  agent:      {}", verified.agent_label);
    println!("  routes:     {}", verified.route_count);
    println!("  expires_at: {}", verified.expires_at);
    println!("  legs:       {}", legs.join(" + "));
    Ok(())
}

pub fn cmd_guard_verify_audit(audit_path: &Path, from_path: &Path) -> Result<(), CliError> {
    let text = fs::read_to_string(audit_path)
        .map_err(|e| CliError::err(format!("cannot read {}: {e}", audit_path.display())))?;
    let report: SignedAuditReport = serde_json::from_str(&text)
        .map_err(|e| CliError::err(format!("invalid audit JSON {}: {e}", audit_path.display())))?;

    let bundle = PublicIdentityBundle::load(from_path)?;
    let info = inspect(report.proof_armored.as_bytes())?;
    let prefer_compact = info.signature_suites.contains(&SUITE_SLH_DSA_128S);
    let keys = bundle.sealed_sender_keys(prefer_compact)?;

    let verified = verify_audit_report(&report, &keys)?;
    let legs: Vec<&'static str> = verified.envelope.legs.iter().map(|l| l.name()).collect();
    println!("OK");
    println!("  grant_id:   {}", verified.grant_id);
    println!("  events:     {}", verified.event_count);
    println!("  allowed:    {}", verified.allowed_count);
    println!("  denied:     {}", verified.denied_count);
    println!("  redactions: {}", verified.redactions_total);
    println!("  legs:       {}", legs.join(" + "));
    Ok(())
}
