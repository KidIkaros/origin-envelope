// SPDX-License-Identifier: Apache-2.0

//! Unix socket accept loop, request dispatcher, approval waiter, and `DaemonClient`.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use origin_envelope::ArchivalSignerKey;
use origin_identity::UnlockedIdentity;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::protocol::{
    compute_human_approval_mac, socket_path, AccountInfo, AgentTelemetryEvent,
    AgentTelemetrySummary, ApprovalDecision, BrokerHttpResponse, DaemonEvent, DaemonOptions,
    DaemonReq, DaemonResp, PendingApproval, PingInfo, ProxyRouteMeta, SecretMetadata,
    StartedProxySession, StoppedProxySession, MAX_IPC_LINE_BYTES,
};
use super::runtime::{ApprovalWaiter, DaemonRuntime, MAX_IPC_WORKERS, SOCKET_TIMEOUT};
use crate::audit::{verify_audit_report, AuditChain, AuditVerdict, NewAuditEvent};
use crate::grant::{
    generate_grant_id, generate_handle, mint_grant, parse_ttl_secs, GrantRoute, GuardGrantPayload,
    SignedGrant, GRANT_FORMAT_VERSION,
};
use crate::peer::{boottime_secs, inspect_unix_peer, PeerInfo};
use crate::proxy::{build_tls_config, execute_direct_request, GuardProxy, ProxyRouteConfig};
use crate::ssh_agent::{
    RunningSshAgent, SshAuthorizer, SshIdentityKey, SshSignContext, SSH_AGENT_SOCKET_NAME,
};
use crate::vault::validate_origin;
use crate::{now_unix_secs, GuardError};

/// Run the `OACP-1` local session daemon with default options (`ssh-agent` + human confirm enabled).
pub fn run_daemon_loop(
    home: &Path,
    master_seed: [u8; 32],
    ttl_secs: u64,
    on_ready: impl FnOnce(&Path),
) -> Result<(), GuardError> {
    run_daemon_loop_with_options(
        home,
        master_seed,
        ttl_secs,
        DaemonOptions::default(),
        on_ready,
    )
}

/// Run the `OACP-1` local session daemon with explicit [`DaemonOptions`].
pub fn run_daemon_loop_with_options(
    home: &Path,
    mut master_seed: [u8; 32],
    ttl_secs: u64,
    options: DaemonOptions,
    on_ready: impl FnOnce(&Path),
) -> Result<(), GuardError> {
    fs::create_dir_all(home)?;
    fs::set_permissions(home, fs::Permissions::from_mode(0o700))?;

    let sock = socket_path(home);
    if sock.exists() {
        if DaemonClient::connect(home).is_ok() {
            master_seed.zeroize();
            return Err(GuardError::Vault(
                "session daemon is already running (run `origin lock` first)".into(),
            ));
        }
        let _ = fs::remove_file(&sock);
    }

    let listener = UnixListener::bind(&sock)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;

    let now = now_unix_secs();
    let now_bt = boottime_secs();
    let expires_at = now.saturating_add(ttl_secs);
    let expires_boottime = now_bt.saturating_add(ttl_secs);
    let tls_config = build_tls_config()?;
    let direct_grant_id = format!(
        "daemon-{}",
        &hex::encode(blake3::hash(&now.to_le_bytes()).as_bytes())[..8]
    );

    let id_for_ssh = UnlockedIdentity::from_seed_unchecked(master_seed);
    let state = Arc::new(Mutex::new(DaemonRuntime {
        master_seed: Zeroizing::new(master_seed),
        secrets_path: home.join("secrets.ogv"),
        memory_path: home.join("memory.ogm"),
        secrets_hwm_rev: 0,
        memory_hwm_rev: 0,
        expires_at,
        expires_boottime,
        max_seen_wall_secs: now,
        clock_skew_logged: false,
        ssh_agent_active: false,
        ssh_confirm_required: options.ssh_confirm_required,
        approval_timeout_secs: options.approval_timeout_secs.max(5),
        max_http_requests_per_min: options.max_http_requests_per_min,
        tls_config,
        sessions: HashMap::new(),
        direct_audit: AuditChain::new(direct_grant_id),
        events: VecDeque::with_capacity(64),
        next_event_seq: 1,
        pending_approvals: Vec::new(),
        temporary_grants: HashMap::new(),
        rate_windows: HashMap::new(),
        idempotency_cache: VecDeque::with_capacity(32),
        agent_stats: HashMap::new(),
        stop: AtomicBool::new(false),
        last_presence_ping: AtomicU64::new(0),
    }));
    master_seed.zeroize();

    // Start unified pure-Rust ssh-agent (`SubkeyDomain::Ssh`) gated by human approval.
    let mut ssh_agent: Option<RunningSshAgent> = if options.enable_ssh_agent {
        let ssh_key = SshIdentityKey::from_identity(&id_for_ssh)?;
        let ssh_sock = home.join(SSH_AGENT_SOCKET_NAME);
        let state_for_ssh = Arc::clone(&state);
        let confirm_required = options.ssh_confirm_required;
        let timeout_secs = options.approval_timeout_secs.max(5);
        let authorizer: SshAuthorizer = Arc::new(move |ctx: &SshSignContext| {
            if !confirm_required {
                if let Ok(mut rt) = state_for_ssh.lock() {
                    rt.record_event(
                        "ssh.signed",
                        format!(
                            "SSH auto-signed ({} bytes) for pid={:?} {}",
                            ctx.data_len,
                            ctx.peer.pid,
                            ctx.peer.exe.as_deref().unwrap_or("unknown")
                        ),
                    );
                }
                return true;
            }
            let exe_label = ctx.peer.exe.as_deref().unwrap_or("unknown");
            let scope_key = format!("ssh:sign:{exe_label}");
            let summary = format!(
                "SSH sign request from pid={} ({})",
                ctx.peer
                    .pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "?".into()),
                exe_label
            );
            let detail = format!(
                "key={} data_len={} blake3={}.. cmd={}",
                ctx.comment,
                ctx.data_len,
                &ctx.data_blake3_hex[..16],
                ctx.peer.cmdline.as_deref().unwrap_or("?")
            );
            matches!(
                submit_and_wait_approval(
                    &state_for_ssh,
                    "ssh.sign",
                    &scope_key,
                    &summary,
                    &detail,
                    ctx.peer.clone(),
                    timeout_secs,
                ),
                ApprovalDecision::AllowOnce | ApprovalDecision::AllowForSecs { .. }
            )
        });
        let running = RunningSshAgent::start_with_authorizer(&ssh_sock, ssh_key, authorizer)?;
        if let Ok(mut rt) = state.lock() {
            rt.ssh_agent_active = true;
        }
        Some(running)
    } else {
        None
    };

    if let Ok(mut rt) = state.lock() {
        let ssh_active = rt.ssh_agent_active;
        let ssh_confirm = rt.ssh_confirm_required;
        rt.record_event(
            "daemon.unlocked",
            format!(
                "Session daemon unlocked (ttl={ttl_secs}s, ssh_agent={ssh_active}, confirm={ssh_confirm})"
            ),
        );
    }

    // Watchdog wakes accept loop & pending approval waiters on TTL or suspend jump.
    let sock_watch = sock.clone();
    let state_watch = Arc::clone(&state);
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(1));
        let expired_or_stopped = state_watch
            .lock()
            .map(|mut rt| {
                let expired = rt.is_expired(now_unix_secs(), boottime_secs());
                if expired && !rt.stop.load(Ordering::Acquire) {
                    rt.record_event("daemon.expired", "Session TTL/CLOCK_BOOTTIME elapsed");
                    rt.stop.store(true, Ordering::Release);
                    rt.cancel_all_pending_approvals();
                }
                rt.stop.load(Ordering::Acquire)
            })
            .unwrap_or(true);
        if expired_or_stopped {
            if let Ok(mut rt) = state_watch.lock() {
                rt.stop.store(true, Ordering::Release);
                rt.cancel_all_pending_approvals();
            }
            let _ = UnixStream::connect(&sock_watch);
            break;
        }
    });

    on_ready(&sock);

    let workers = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let should_stop = state
            .lock()
            .map(|mut rt| {
                let expired = rt.is_expired(now_unix_secs(), boottime_secs());
                if expired {
                    rt.stop.store(true, Ordering::Release);
                    rt.cancel_all_pending_approvals();
                }
                rt.stop.load(Ordering::Acquire)
            })
            .unwrap_or(true);
        if should_stop {
            break;
        }
        let Ok(mut stream) = conn else {
            continue;
        };
        if workers.load(Ordering::Acquire) >= MAX_IPC_WORKERS {
            drop(stream);
            continue;
        }
        workers.fetch_add(1, Ordering::AcqRel);
        let state_c = Arc::clone(&state);
        let workers_c = Arc::clone(&workers);
        let sock_c = sock.clone();
        thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(SOCKET_TIMEOUT));
            let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
            handle_ipc_connection(&mut stream, &state_c);
            let stopped_after = state_c
                .lock()
                .map(|rt| rt.stop.load(Ordering::Acquire))
                .unwrap_or(true);
            if stopped_after {
                let _ = UnixStream::connect(&sock_c);
            }
            workers_c.fetch_sub(1, Ordering::AcqRel);
        });
    }

    // Shutdown SSH agent, pending approvals, active proxies, and unlink sockets cleanly.
    if let Some(ref mut agent) = ssh_agent {
        agent.stop();
    }
    if let Ok(mut rt) = state.lock() {
        rt.stop.store(true, Ordering::Release);
        rt.cancel_all_pending_approvals();
        for (_, proxy) in rt.sessions.drain() {
            let _ = proxy.shutdown();
        }
    }
    let _ = fs::remove_file(&sock);
    Ok(())
}

fn handle_ipc_connection(stream: &mut UnixStream, state: &Arc<Mutex<DaemonRuntime>>) {
    let peer = inspect_unix_peer(stream);
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut line = String::new();
    let read_res = reader
        .by_ref()
        .take(MAX_IPC_LINE_BYTES as u64)
        .read_line(&mut line);
    if read_res.is_err() || line.trim().is_empty() {
        return;
    }

    let resp = match serde_json::from_str::<DaemonReq>(line.trim()) {
        Ok(req) => dispatch_req(req, peer, state),
        Err(e) => DaemonResp::err(format!("malformed daemon request: {e}")),
    };
    if let Ok(encoded) = serde_json::to_vec(&resp) {
        let _ = stream.write_all(&encoded);
        let _ = stream.write_all(b"\n");
        let _ = stream.flush();
    }
}

fn submit_and_wait_approval(
    state: &Arc<Mutex<DaemonRuntime>>,
    kind: &str,
    scope_key: &str,
    summary: &str,
    detail: &str,
    peer: PeerInfo,
    timeout_secs: u64,
) -> ApprovalDecision {
    let now = now_unix_secs();
    let now_bt = boottime_secs();
    let timeout = timeout_secs.clamp(1, 300);

    let signal = {
        let Ok(mut rt) = state.lock() else {
            return ApprovalDecision::Deny;
        };
        if rt.stop.load(Ordering::Acquire) || rt.is_expired(now, now_bt) {
            return ApprovalDecision::Deny;
        }
        if let Some(&grant_bt) = rt.temporary_grants.get(scope_key) {
            if grant_bt > now_bt {
                rt.record_event(
                    "approval.cached_allow",
                    format!("Cached 15m grant allowed {kind}: {summary}"),
                );
                return ApprovalDecision::AllowOnce;
            }
            rt.temporary_grants.remove(scope_key);
        }

        let mut id_bytes = [0u8; 8];
        if origin_crypto_sdk::fill_random(&mut id_bytes).is_err() {
            return ApprovalDecision::Deny;
        }
        let id = hex::encode(id_bytes);
        let signal = Arc::new((Mutex::new(None), Condvar::new()));
        let meta = PendingApproval {
            id: id.clone(),
            kind: kind.to_string(),
            scope_key: scope_key.to_string(),
            summary: summary.to_string(),
            detail: detail.to_string(),
            peer,
            created_at: now,
            expires_at: now.saturating_add(timeout),
        };
        rt.pending_approvals.push(ApprovalWaiter {
            meta,
            signal: Arc::clone(&signal),
        });
        rt.record_event("approval.requested", format!("[{id}] {summary}"));
        (id, signal)
    };

    let (approval_id, sig) = signal;
    let (lock, cvar) = &*sig;
    // Hold-while-attended (OACP-1 / F-01): every fresh Origin Shield presence
    // ping re-arms the deadline, so a pending approval waits while a human
    // surface is attached and only times out `timeout` after it goes stale.
    // With no Shield attached (bare daemon), behavior is unchanged.
    let mut deadline = std::time::Instant::now() + Duration::from_secs(timeout);
    let mut last_extending_ping: u64 = 0;
    let verdict = {
        let Ok(mut guard) = lock.lock() else {
            return ApprovalDecision::Deny;
        };
        while guard.is_none() {
            let ping = state
                .lock()
                .map(|rt| rt.last_presence_ping.load(Ordering::Acquire))
                .unwrap_or(0);
            if ping > last_extending_ping {
                last_extending_ping = ping;
                deadline = std::time::Instant::now() + Duration::from_secs(timeout);
            }
            let now_inst = std::time::Instant::now();
            if now_inst >= deadline {
                break;
            }
            let rem = deadline - now_inst;
            let (next_g, _wait_res) = match cvar.wait_timeout(guard, rem) {
                Ok(v) => v,
                Err(_) => return ApprovalDecision::Deny,
            };
            guard = next_g;
            // A single wait expiring is not a verdict: the loop top re-checks
            // presence freshness and the (extendable) deadline, so hold-
            // while-attended keeps waiting. A real verdict wakes the condvar
            // with `guard.is_some()` and exits via the loop condition.
        }
        guard.take()
    };

    if let Ok(mut rt) = state.lock() {
        rt.pending_approvals.retain(|w| w.meta.id != approval_id);
        match &verdict {
            Some(ApprovalDecision::AllowOnce) => {
                rt.record_event(
                    "approval.allowed",
                    format!("[{approval_id}] Allowed once: {summary}"),
                );
            }
            Some(ApprovalDecision::AllowForSecs { secs }) => {
                rt.record_event(
                    "approval.allowed",
                    format!("[{approval_id}] Allowed for {secs}s: {summary}"),
                );
            }
            Some(ApprovalDecision::Deny) => {
                rt.record_event(
                    "approval.denied",
                    format!("[{approval_id}] Denied by human: {summary}"),
                );
            }
            None => {
                rt.record_event(
                    "approval.expired",
                    format!("[{approval_id}] Timed out -> Deny: {summary}"),
                );
            }
        }
    }

    verdict.unwrap_or(ApprovalDecision::Deny)
}

fn dispatch_req(req: DaemonReq, peer: PeerInfo, state: &Arc<Mutex<DaemonRuntime>>) -> DaemonResp {
    if let DaemonReq::RequestApproval {
        kind,
        scope_key,
        summary,
        detail,
        timeout_secs,
    } = req
    {
        let default_timeout = state
            .lock()
            .map(|rt| rt.approval_timeout_secs)
            .unwrap_or(60);
        let decision = submit_and_wait_approval(
            state,
            &kind,
            &scope_key,
            &summary,
            &detail,
            peer,
            timeout_secs.unwrap_or(default_timeout),
        );
        return DaemonResp {
            ok: true,
            approval_decision: Some(decision),
            ..Default::default()
        };
    }

    let mut rt = match state.lock() {
        Ok(g) => g,
        Err(_) => return DaemonResp::err("daemon state poisoned"),
    };
    let now = now_unix_secs();
    let now_bt = boottime_secs();
    if rt.is_expired(now, now_bt) {
        rt.stop.store(true, Ordering::Release);
        rt.cancel_all_pending_approvals();
        return DaemonResp::err("session expired — run `origin unlock` again");
    }

    match req {
        DaemonReq::PresencePing => {
            rt.last_presence_ping
                .store(now_unix_secs(), Ordering::Release);
            DaemonResp {
                ok: true,
                ..Default::default()
            }
        }
        DaemonReq::Ping => {
            let id = rt.identity();
            let acct = match id.derive_account() {
                Ok(a) => a.service_hash_hex(),
                Err(e) => return DaemonResp::err(e.to_string()),
            };
            let store_count = rt.load_store().map(|s| s.len()).unwrap_or(0);
            let memory_count = rt.load_memory().map(|m| m.graph.nodes.len()).unwrap_or(0);
            let remaining_secs = rt.remaining_secs(now, now_bt);
            DaemonResp {
                ok: true,
                ping: Some(PingInfo {
                    unlocked: true,
                    fingerprint: hex::encode(id.fingerprint()),
                    account_service_hash: acct,
                    expires_at: rt.expires_at,
                    remaining_secs,
                    secret_count: store_count,
                    memory_count,
                    active_sessions: rt.sessions.len(),
                    ssh_agent_active: rt.ssh_agent_active,
                    ssh_confirm_required: rt.ssh_confirm_required,
                    pending_approvals: rt.pending_approvals.len(),
                }),
                ..Default::default()
            }
        }
        DaemonReq::Lock => {
            rt.record_event("daemon.locked", "Session keys wiped and daemon stopping");
            rt.stop.store(true, Ordering::Release);
            rt.cancel_all_pending_approvals();
            DaemonResp {
                ok: true,
                ..Default::default()
            }
        }
        DaemonReq::Account => {
            let id = rt.identity();
            match id.derive_account() {
                Ok(acct) => DaemonResp {
                    ok: true,
                    account: Some(AccountInfo {
                        account_grouped: acct.grouped(),
                        service_hash: acct.service_hash_hex(),
                        fingerprint: hex::encode(id.fingerprint()),
                    }),
                    ..Default::default()
                },
                Err(e) => DaemonResp::err(e.to_string()),
            }
        }
        DaemonReq::ListSecrets => match rt.load_store() {
            Ok(store) => {
                let list = store
                    .list()
                    .map(|e| SecretMetadata {
                        name: e.name.clone(),
                        allowed_origins: e.allowed_origins.clone(),
                        default_env_var: e.default_env_var.clone(),
                        default_base_url_env: e.default_base_url_env.clone(),
                    })
                    .collect();
                DaemonResp {
                    ok: true,
                    secrets: Some(list),
                    ..Default::default()
                }
            }
            Err(e) => DaemonResp::err(e.to_string()),
        },
        DaemonReq::HttpRequest {
            secret_name,
            method,
            path,
            headers,
            body_b64,
            idempotency_key,
        } => {
            let now = now_unix_secs();
            let clean_idem = idempotency_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let cache_key = clean_idem.as_ref().map(|k| {
                (
                    secret_name.clone(),
                    method.to_ascii_uppercase(),
                    path.clone(),
                    k.clone(),
                )
            });
            if let Some(ref ck) = cache_key {
                if let Some(cached) = rt.lookup_idempotency(ck, now) {
                    rt.record_event(
                        "http.idempotent_replay",
                        format!(
                            "{method} {secret_name}{path} -> {} (replayed)",
                            cached.status_code
                        ),
                    );
                    return DaemonResp {
                        ok: true,
                        http: Some(cached),
                        ..Default::default()
                    };
                }
            }
            if let Err(e) = rt.check_http_rate_limit(&secret_name, now) {
                rt.record_event(
                    "proxy.rate_limited",
                    format!("{method} {secret_name}{path}: {e}"),
                );
                return DaemonResp::err(e.to_string());
            }
            let store = match rt.load_store() {
                Ok(s) => s,
                Err(e) => return DaemonResp::err(e.to_string()),
            };
            let Some(entry) = store.get(&secret_name) else {
                return DaemonResp::err(format!("secret '{secret_name}' not found"));
            };
            let Some(origin_str) = entry.allowed_origins.first() else {
                return DaemonResp::err("secret missing upstream origin");
            };
            let upstream = match validate_origin(origin_str) {
                Ok(o) => o,
                Err(e) => return DaemonResp::err(e.to_string()),
            };
            let body = match base64::engine::general_purpose::STANDARD.decode(body_b64.as_bytes()) {
                Ok(b) => b,
                Err(e) => return DaemonResp::err(format!("invalid body_b64: {e}")),
            };
            let tls = Arc::clone(&rt.tls_config);
            let res = execute_direct_request(
                &upstream,
                entry.value.as_str(),
                &method,
                &path,
                &headers,
                &body,
                &tls,
            );
            match res {
                Ok(direct) => {
                    let _ = rt.direct_audit.record(NewAuditEvent {
                        timestamp: now_unix_secs(),
                        route: &secret_name,
                        method: &method,
                        path: &path,
                        upstream_origin: &upstream.canonical,
                        verdict: AuditVerdict::Allowed,
                        status_code: Some(direct.status_code),
                        response_redactions: direct.redactions,
                    });
                    rt.record_event(
                        "http.allowed",
                        format!(
                            "{method} {secret_name}{path} -> {} (redactions={})",
                            direct.status_code, direct.redactions
                        ),
                    );
                    let resp_b64 = base64::engine::general_purpose::STANDARD.encode(&direct.body);
                    let payload = BrokerHttpResponse {
                        status_code: direct.status_code,
                        body_b64: resp_b64,
                        redactions: direct.redactions,
                    };
                    if let Some(ck) = cache_key {
                        rt.store_idempotency(ck, now, payload.clone());
                    }
                    DaemonResp {
                        ok: true,
                        http: Some(payload),
                        ..Default::default()
                    }
                }
                Err(e) => {
                    let _ = rt.direct_audit.record(NewAuditEvent {
                        timestamp: now_unix_secs(),
                        route: &secret_name,
                        method: &method,
                        path: &path,
                        upstream_origin: &upstream.canonical,
                        verdict: AuditVerdict::DeniedUpstreamError,
                        status_code: Some(502),
                        response_redactions: 0,
                    });
                    rt.record_event(
                        "http.error",
                        format!("{method} {secret_name}{path} failed: {e}"),
                    );
                    DaemonResp::err(e.to_string())
                }
            }
        }
        DaemonReq::StartRouteProxy {
            secrets,
            ttl_secs,
            allow_long_lived,
            agent_label,
            methods,
            path_prefixes,
        } => start_session_inside_daemon(
            &mut rt,
            &secrets,
            ttl_secs,
            allow_long_lived,
            &agent_label,
            &methods,
            &path_prefixes,
        ),
        DaemonReq::StopRouteProxy { session_id } => {
            let Some(proxy) = rt.sessions.remove(&session_id) else {
                return DaemonResp::err(format!("unknown proxy session '{session_id}'"));
            };
            let (signing_id, sig_keys, fp) = match rt.signing_identity_and_keys() {
                Ok(v) => v,
                Err(e) => return DaemonResp::err(e.to_string()),
            };
            let chain = match proxy.shutdown() {
                Ok(c) => c,
                Err(e) => return DaemonResp::err(e.to_string()),
            };
            let event_count = chain.events().len();
            let redactions_total: usize =
                chain.events().iter().map(|e| e.response_redactions).sum();
            let report = match chain.finalize_signed(
                fp,
                &signing_id,
                ArchivalSignerKey::Slh128f(&sig_keys.slh_128f_sk),
            ) {
                Ok(r) => r,
                Err(e) => return DaemonResp::err(e.to_string()),
            };
            let signed_audit_json = match serde_json::to_string_pretty(&report) {
                Ok(s) => s,
                Err(e) => return DaemonResp::err(e.to_string()),
            };
            rt.record_event(
                "proxy.stopped",
                format!(
                    "Proxy session '{session_id}' stopped ({event_count} events, {redactions_total} redactions)"
                ),
            );
            DaemonResp {
                ok: true,
                stopped: Some(StoppedProxySession {
                    signed_audit_json,
                    event_count,
                    redactions_total,
                }),
                ..Default::default()
            }
        }
        DaemonReq::MemoryQuery {
            text,
            topic,
            since,
            until,
            min_trust,
            include_revoked,
            limit,
        } => match rt.load_memory() {
            Ok(loaded) => {
                let q = origin_memory::MemoryQuery {
                    text,
                    topic,
                    since,
                    until,
                    min_trust: min_trust.unwrap_or(origin_memory::TrustLevel::AgentApproved),
                    include_revoked,
                    // Fail-closed over `agent.sock`: human_only nodes are never agent-queryable (`arXiv:2611.41785`).
                    include_human_only: false,
                    limit: limit.unwrap_or(20).clamp(1, 200),
                };
                let hits = loaded.graph.query(&q);
                DaemonResp {
                    ok: true,
                    memory_hits: Some(hits),
                    ..Default::default()
                }
            }
            Err(e) => DaemonResp::err(e.to_string()),
        },
        DaemonReq::MemoryPropose {
            agent_label,
            title,
            body,
            topics,
            links,
            evidence,
        } => {
            let _lock = match origin_identity_fs::lock_vault_file(&rt.memory_path) {
                Ok(g) => g,
                Err(e) => return DaemonResp::err(format!("locking memory.ogm: {e}")),
            };
            match rt.load_memory() {
                Ok(mut loaded) => {
                    let fp = hex::encode(rt.identity().fingerprint());
                    let node = match loaded.graph.propose_agent(
                        &agent_label,
                        title,
                        body,
                        topics,
                        links,
                        evidence,
                        fp,
                        now_unix_secs(),
                    ) {
                        Ok(n) => n.clone(),
                        Err(e) => return DaemonResp::err(e.to_string()),
                    };
                    if let Err(e) = rt.save_memory(
                        &mut loaded.graph,
                        loaded.existing_raw.as_deref(),
                        &loaded.key,
                    ) {
                        return DaemonResp::err(e.to_string());
                    }
                    rt.record_event(
                        "memory.quarantined",
                        format!("{} proposed '{}' ({})", node.author, node.title, node.id),
                    );
                    DaemonResp {
                        ok: true,
                        memory_node: Some(node),
                        ..Default::default()
                    }
                }
                Err(e) => DaemonResp::err(e.to_string()),
            }
        }
        DaemonReq::MemoryVerify => match (rt.load_memory(), rt.memory_sender_keys()) {
            (Ok(loaded), Ok(keys)) => match loaded.graph.verify_integrity(Some(&keys)) {
                Ok(report) => DaemonResp {
                    ok: true,
                    memory_verify: Some(report),
                    ..Default::default()
                },
                Err(e) => DaemonResp::err(e.to_string()),
            },
            (Err(e), _) | (_, Err(e)) => DaemonResp::err(e.to_string()),
        },
        DaemonReq::Events { since_seq } => {
            let events: Vec<DaemonEvent> = rt
                .events
                .iter()
                .filter(|ev| ev.seq >= since_seq)
                .cloned()
                .collect();
            DaemonResp {
                ok: true,
                events: Some(events),
                ..Default::default()
            }
        }
        DaemonReq::ListApprovals => {
            let approvals: Vec<PendingApproval> = rt
                .pending_approvals
                .iter()
                .map(|w| w.meta.clone())
                .collect();
            DaemonResp {
                ok: true,
                approvals: Some(approvals),
                ..Default::default()
            }
        }
        DaemonReq::ResolveApproval {
            id,
            decision,
            human_auth_mac,
        } => {
            let expected = compute_human_approval_mac(&rt.master_seed, &id, &decision);
            let mac_valid = human_auth_mac.len() == expected.len()
                && bool::from(human_auth_mac.as_bytes().ct_eq(expected.as_bytes()));
            if !mac_valid {
                rt.record_event(
                    "approval.auth_failed",
                    format!("Rejected forged approval resolution for '{id}'"),
                );
                return DaemonResp::err("unauthorized: invalid human approval MAC");
            }
            let Some(pos) = rt.pending_approvals.iter().position(|w| w.meta.id == id) else {
                return DaemonResp::err(format!("approval '{id}' not found or already resolved"));
            };
            let waiter = rt.pending_approvals.remove(pos);
            if let ApprovalDecision::AllowForSecs { secs } = &decision {
                if *secs > 0 {
                    let exp_bt = boottime_secs().saturating_add(*secs);
                    rt.temporary_grants
                        .insert(waiter.meta.scope_key.clone(), exp_bt);
                }
            }
            let (lock, cvar) = &*waiter.signal;
            if let Ok(mut guard) = lock.lock() {
                *guard = Some(decision);
                cvar.notify_all();
            }
            DaemonResp {
                ok: true,
                ..Default::default()
            }
        }
        DaemonReq::AgentTelemetry {
            agent_label,
            agent_version,
            tool,
            outcome,
            latency_ms,
            redactions,
            detail,
        } => {
            rt.record_agent_activity(
                &AgentTelemetryEvent {
                    agent_label: &agent_label,
                    agent_version: agent_version.as_deref(),
                    tool: &tool,
                    outcome: &outcome,
                    latency_ms,
                    redactions,
                    detail: &detail,
                },
                &peer,
            );
            DaemonResp {
                ok: true,
                ..Default::default()
            }
        }
        DaemonReq::ListAgentStats => DaemonResp {
            ok: true,
            agent_stats: Some(rt.list_agent_summaries()),
            ..Default::default()
        },
        DaemonReq::ProvisionVallumKey { output, signing } => {
            provision_vallum_key(&mut rt, &output, signing)
        }
        DaemonReq::RequestApproval { .. } => unreachable!("handled prior to locking rt"),
    }
}

/// ADR-0055 custody bridge. Derives the vault's deterministic Vallum seed
/// inside daemon memory and provisions a native vallum key file by piping the
/// seed directly into `vallum keygen --seed-stdin`. Custody discipline:
///
/// - the seed exists only in this process's memory and in the pipe to the
///   child — never on disk, never in an IPC response, never in an event;
/// - the key file is written by vallum itself, keeping `save_secret`'s
///   permission discipline and overwrite refusal as the single enforcement
///   point (vallum remains the sole writer of its own format);
/// - the audit event records the public line and output path only.
fn provision_vallum_key(rt: &mut DaemonRuntime, output: &str, signing: bool) -> DaemonResp {
    use std::io::Write;
    use std::process::{Command, Stdio};

    if output.trim().is_empty() {
        return DaemonResp::err("vallum key output path must not be empty");
    }
    let mut seed = match rt
        .identity()
        .derive_domain_seed(origin_identity::SubkeyDomain::Vallum)
    {
        Ok(s) => s,
        Err(e) => return DaemonResp::err(format!("deriving vallum domain seed: {e}")),
    };
    let mut seed_hex = hex::encode(seed);
    seed.zeroize();

    let mut args = vec![
        "keygen".to_string(),
        "--output".to_string(),
        output.to_string(),
        "--seed-stdin".to_string(),
        "--json".to_string(),
    ];
    if signing {
        args.push("--signing".to_string());
    }
    let child = Command::new("vallum")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            seed_hex.zeroize();
            return DaemonResp::err(format!(
                "spawning `vallum` failed ({e}) — is the vallum binary on the daemon's PATH?"
            ));
        }
    };
    let write_result = child
        .stdin
        .take()
        .map(|mut stdin| stdin.write_all(seed_hex.as_bytes()));
    seed_hex.zeroize();
    if let Some(Err(e)) = write_result {
        let _ = child.kill();
        return DaemonResp::err(format!("piping seed to vallum keygen: {e}"));
    }
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => return DaemonResp::err(format!("waiting on vallum keygen: {e}")),
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return DaemonResp::err(format!(
            "vallum keygen refused: {}",
            stderr.lines().next().unwrap_or("unknown error")
        ));
    }
    let report: serde_json::Value = match serde_json::from_slice(&out.stdout) {
        Ok(v) => v,
        Err(e) => return DaemonResp::err(format!("parsing keygen report: {e}")),
    };
    let public_line = report["public"].as_str().unwrap_or("").to_string();
    let suite = report["suite"].as_u64().unwrap_or(0) as u16;
    if public_line.is_empty() {
        return DaemonResp::err("keygen report carried no public line");
    }
    rt.record_event(
        "vallum.key_provisioned",
        format!("Provisioned deterministic vallum key (suite {suite:#06x}) at {output}"),
    );
    DaemonResp {
        ok: true,
        vallum_key: Some(crate::daemon::protocol::VallumKeyInfo {
            output: output.to_string(),
            public_line,
            suite,
            signing,
        }),
        ..Default::default()
    }
}

fn start_session_inside_daemon(
    rt: &mut DaemonRuntime,
    secrets: &[String],
    ttl_secs_opt: Option<u64>,
    allow_long_lived: bool,
    agent_label: &str,
    methods: &[String],
    path_prefixes: &[String],
) -> DaemonResp {
    if secrets.is_empty() {
        return DaemonResp::err("pass at least one secret");
    }
    let now = now_unix_secs();
    let remaining_daemon = rt.expires_at.saturating_sub(now);
    let requested_ttl = match ttl_secs_opt {
        Some(t) => t,
        None => match parse_ttl_secs(None, allow_long_lived) {
            Ok(v) => v,
            Err(e) => return DaemonResp::err(e.to_string()),
        },
    };
    let ttl_secs = requested_ttl.min(remaining_daemon.max(1));
    let expires_at = now.saturating_add(ttl_secs);

    let store = match rt.load_store() {
        Ok(s) => s,
        Err(e) => return DaemonResp::err(e.to_string()),
    };
    let (signing_id, sig_keys, issuer_fp) = match rt.signing_identity_and_keys() {
        Ok(v) => v,
        Err(e) => return DaemonResp::err(e.to_string()),
    };
    let allowed_methods: Vec<String> = if methods.is_empty() {
        vec!["*".to_string()]
    } else {
        methods.iter().map(|m| m.to_ascii_uppercase()).collect()
    };
    let grant_id = match generate_grant_id() {
        Ok(g) => g,
        Err(e) => return DaemonResp::err(e.to_string()),
    };

    let mut grant_routes = Vec::with_capacity(secrets.len());
    let mut proxy_routes = Vec::with_capacity(secrets.len());
    let mut raw_handles = Vec::with_capacity(secrets.len());

    for name in secrets {
        let Some(entry) = store.get(name) else {
            return DaemonResp::err(format!("secret '{name}' not found"));
        };
        let Some(origin_str) = entry.allowed_origins.first() else {
            return DaemonResp::err(format!("secret '{name}' missing upstream origin"));
        };
        let parsed_origin = match validate_origin(origin_str) {
            Ok(o) => o,
            Err(e) => return DaemonResp::err(e.to_string()),
        };
        let (handle, handle_hash_hex) = match generate_handle() {
            Ok(h) => h,
            Err(e) => return DaemonResp::err(e.to_string()),
        };
        let env_var = entry
            .default_env_var
            .clone()
            .unwrap_or_else(|| entry.name.clone());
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

    let payload = GuardGrantPayload {
        version: GRANT_FORMAT_VERSION,
        grant_id: grant_id.clone(),
        issuer_fingerprint: issuer_fp,
        agent_label: agent_label.to_string(),
        issued_at: now,
        expires_at,
        routes: grant_routes,
    };
    let signed: SignedGrant = match mint_grant(
        payload,
        &signing_id,
        ArchivalSignerKey::Slh128f(&sig_keys.slh_128f_sk),
    ) {
        Ok(g) => g,
        Err(e) => return DaemonResp::err(e.to_string()),
    };
    let signed_grant_json = match serde_json::to_string_pretty(&signed) {
        Ok(s) => s,
        Err(e) => return DaemonResp::err(e.to_string()),
    };

    let proxy = match GuardProxy::start(expires_at, proxy_routes, AuditChain::new(&grant_id)) {
        Ok(p) => p,
        Err(e) => return DaemonResp::err(e.to_string()),
    };
    let proxy_url = proxy.base_url();
    let metas: Vec<ProxyRouteMeta> = raw_handles
        .into_iter()
        .map(|(route_name, env_var, base_url_env, handle)| {
            let route_url = proxy.route_url(&route_name);
            ProxyRouteMeta {
                route_name,
                env_var,
                base_url_env,
                route_url,
                handle: (*handle).clone(),
            }
        })
        .collect();

    rt.sessions.insert(grant_id.clone(), proxy);
    rt.record_event(
        "proxy.started",
        format!(
            "Proxy '{agent_label}' ({grant_id}) active for {}s",
            ttl_secs
        ),
    );

    DaemonResp {
        ok: true,
        started: Some(StartedProxySession {
            session_id: grant_id,
            proxy_url,
            expires_at,
            routes: metas,
            signed_grant_json,
        }),
        ..Default::default()
    }
}

/// Client handle talking to `$ORIGIN_HOME/agent.sock`.
pub struct DaemonClient {
    sock: PathBuf,
}

impl DaemonClient {
    /// Connect to a live `agent.sock`, returning an error if locked/unreachable.
    pub fn connect(home: &Path) -> Result<Self, GuardError> {
        let sock = socket_path(home);
        if !sock.exists() {
            return Err(GuardError::Vault(
                "vault is locked (no active agent.sock)".into(),
            ));
        }
        let client = Self { sock };
        client.ping()?;
        Ok(client)
    }

    pub fn is_unlocked(home: &Path) -> bool {
        Self::connect(home).is_ok()
    }

    fn call(&self, req: &DaemonReq) -> Result<DaemonResp, GuardError> {
        self.call_with_timeout(req, SOCKET_TIMEOUT)
    }

    fn call_with_timeout(
        &self,
        req: &DaemonReq,
        timeout: Duration,
    ) -> Result<DaemonResp, GuardError> {
        let mut stream = UnixStream::connect(&self.sock)
            .map_err(|e| GuardError::Vault(format!("cannot connect to session daemon: {e}")))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
        let encoded = serde_json::to_vec(req)
            .map_err(|e| GuardError::InvalidInput(format!("serializing IPC request: {e}")))?;
        stream.write_all(&encoded)?;
        stream.write_all(b"\n")?;
        stream.flush()?;

        let mut line = String::new();
        let mut reader = BufReader::new(stream);
        reader
            .by_ref()
            .take(MAX_IPC_LINE_BYTES as u64)
            .read_line(&mut line)?;
        let resp: DaemonResp = serde_json::from_str(line.trim())
            .map_err(|e| GuardError::Vault(format!("invalid daemon response: {e}")))?;
        if !resp.ok {
            return Err(GuardError::Vault(
                resp.error
                    .unwrap_or_else(|| "daemon refused request".into()),
            ));
        }
        Ok(resp)
    }

    /// Notify the daemon that a human surface (browser tab + presence) is live.
    /// Pending approvals hold while these pings are fresh instead of denying.
    pub fn presence_ping(&self) -> Result<(), GuardError> {
        self.call(&DaemonReq::PresencePing)?;
        Ok(())
    }

    pub fn ping(&self) -> Result<PingInfo, GuardError> {
        self.call(&DaemonReq::Ping)?
            .ping
            .ok_or_else(|| GuardError::Vault("missing ping payload".into()))
    }

    pub fn lock(&self) -> Result<(), GuardError> {
        self.call(&DaemonReq::Lock)?;
        Ok(())
    }

    pub fn account(&self) -> Result<AccountInfo, GuardError> {
        self.call(&DaemonReq::Account)?
            .account
            .ok_or_else(|| GuardError::Vault("missing account payload".into()))
    }

    /// ADR-0055: ask the daemon to provision a deterministic vallum key file.
    /// The seed never leaves daemon memory except through the pipe into
    /// `vallum keygen`; the caller receives only the public line and metadata.
    pub fn provision_vallum_key(
        &self,
        output: &str,
        signing: bool,
    ) -> Result<crate::daemon::protocol::VallumKeyInfo, GuardError> {
        self.call(&DaemonReq::ProvisionVallumKey {
            output: output.to_string(),
            signing,
        })?
        .vallum_key
        .ok_or_else(|| GuardError::Vault("missing vallum key info".into()))
    }

    pub fn list_secrets(&self) -> Result<Vec<SecretMetadata>, GuardError> {
        self.call(&DaemonReq::ListSecrets)?
            .secrets
            .ok_or_else(|| GuardError::Vault("missing secrets list".into()))
    }

    pub fn http_request(
        &self,
        secret_name: &str,
        method: &str,
        path: &str,
        headers: Vec<(String, String)>,
        body: &[u8],
    ) -> Result<BrokerHttpResponse, GuardError> {
        self.http_request_with_idempotency(secret_name, method, path, headers, body, None)
    }

    pub fn http_request_with_idempotency(
        &self,
        secret_name: &str,
        method: &str,
        path: &str,
        headers: Vec<(String, String)>,
        body: &[u8],
        idempotency_key: Option<&str>,
    ) -> Result<BrokerHttpResponse, GuardError> {
        let body_b64 = base64::engine::general_purpose::STANDARD.encode(body);
        self.call(&DaemonReq::HttpRequest {
            secret_name: secret_name.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            headers,
            body_b64,
            idempotency_key: idempotency_key.map(str::to_string),
        })?
        .http
        .ok_or_else(|| GuardError::Vault("missing http payload".into()))
    }

    pub fn start_route_proxy(
        &self,
        secrets: &[String],
        ttl_secs: Option<u64>,
        allow_long_lived: bool,
        agent_label: &str,
        methods: &[String],
        path_prefixes: &[String],
    ) -> Result<StartedProxySession, GuardError> {
        self.call(&DaemonReq::StartRouteProxy {
            secrets: secrets.to_vec(),
            ttl_secs,
            allow_long_lived,
            agent_label: agent_label.to_string(),
            methods: methods.to_vec(),
            path_prefixes: path_prefixes.to_vec(),
        })?
        .started
        .ok_or_else(|| GuardError::Vault("missing started session payload".into()))
    }

    pub fn stop_route_proxy(&self, session_id: &str) -> Result<StoppedProxySession, GuardError> {
        self.call(&DaemonReq::StopRouteProxy {
            session_id: session_id.to_string(),
        })?
        .stopped
        .ok_or_else(|| GuardError::Vault("missing stopped session payload".into()))
    }

    pub fn memory_query(
        &self,
        query: &origin_memory::MemoryQuery,
    ) -> Result<Vec<origin_memory::MemoryHit>, GuardError> {
        self.call(&DaemonReq::MemoryQuery {
            text: query.text.clone(),
            topic: query.topic.clone(),
            since: query.since,
            until: query.until,
            min_trust: Some(query.min_trust),
            include_revoked: query.include_revoked,
            limit: Some(query.limit),
        })?
        .memory_hits
        .ok_or_else(|| GuardError::Vault("missing memory hits payload".into()))
    }

    pub fn memory_propose(
        &self,
        agent_label: &str,
        title: &str,
        body: &str,
        topics: Vec<String>,
        links: Vec<String>,
        evidence: origin_memory::EvidenceKind,
    ) -> Result<origin_memory::MemoryNode, GuardError> {
        self.call(&DaemonReq::MemoryPropose {
            agent_label: agent_label.to_string(),
            title: title.to_string(),
            body: body.to_string(),
            topics,
            links,
            evidence,
        })?
        .memory_node
        .ok_or_else(|| GuardError::Vault("missing memory node payload".into()))
    }

    pub fn memory_verify(&self) -> Result<origin_memory::MemoryVerifyReport, GuardError> {
        self.call(&DaemonReq::MemoryVerify)?
            .memory_verify
            .ok_or_else(|| GuardError::Vault("missing memory verify payload".into()))
    }

    pub fn events(&self, since_seq: u64) -> Result<Vec<DaemonEvent>, GuardError> {
        self.call(&DaemonReq::Events { since_seq })?
            .events
            .ok_or_else(|| GuardError::Vault("missing events payload".into()))
    }

    pub fn list_approvals(&self) -> Result<Vec<PendingApproval>, GuardError> {
        self.call(&DaemonReq::ListApprovals)?
            .approvals
            .ok_or_else(|| GuardError::Vault("missing approvals payload".into()))
    }

    pub fn resolve_approval(
        &self,
        id: &str,
        decision: ApprovalDecision,
        human_auth_mac: &str,
    ) -> Result<(), GuardError> {
        self.call(&DaemonReq::ResolveApproval {
            id: id.to_string(),
            decision,
            human_auth_mac: human_auth_mac.to_string(),
        })?;
        Ok(())
    }

    pub fn request_approval(
        &self,
        kind: &str,
        scope_key: &str,
        summary: &str,
        detail: &str,
        timeout_secs: Option<u64>,
    ) -> Result<ApprovalDecision, GuardError> {
        let wait = Duration::from_secs(timeout_secs.unwrap_or(60).saturating_add(15));
        self.call_with_timeout(
            &DaemonReq::RequestApproval {
                kind: kind.to_string(),
                scope_key: scope_key.to_string(),
                summary: summary.to_string(),
                detail: detail.to_string(),
                timeout_secs,
            },
            wait,
        )?
        .approval_decision
        .ok_or_else(|| GuardError::Vault("missing approval decision payload".into()))
    }

    pub fn record_agent_telemetry(&self, ev: &AgentTelemetryEvent<'_>) -> Result<(), GuardError> {
        self.call(&DaemonReq::AgentTelemetry {
            agent_label: ev.agent_label.to_string(),
            agent_version: ev.agent_version.map(str::to_string),
            tool: ev.tool.to_string(),
            outcome: ev.outcome.to_string(),
            latency_ms: ev.latency_ms,
            redactions: ev.redactions,
            detail: ev.detail.to_string(),
        })?;
        Ok(())
    }

    pub fn list_agent_stats(&self) -> Result<Vec<AgentTelemetrySummary>, GuardError> {
        self.call(&DaemonReq::ListAgentStats)?
            .agent_stats
            .ok_or_else(|| GuardError::Vault("missing agent stats payload".into()))
    }
}

// Re-export verify_audit_report import satisfaction cleanly when compiled without warnings.
#[allow(dead_code)]
fn _keep_audit_link(
    _: fn(
        &crate::audit::SignedAuditReport,
        &origin_envelope::SealedSenderKeys,
    ) -> Result<crate::audit::VerifiedAuditReport, GuardError>,
) {
}
const _: fn(
    &crate::audit::SignedAuditReport,
    &origin_envelope::SealedSenderKeys,
) -> Result<crate::audit::VerifiedAuditReport, GuardError> = verify_audit_report;
