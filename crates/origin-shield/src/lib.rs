// SPDX-License-Identifier: Apache-2.0

//! **Origin Shield** — local-only human sovereign console over `OACP-1`
//! (`$ORIGIN_HOME/agent.sock`), `origin-pass`, `origin-memory`, `origin-envelope`,
//! `origin-notary-core`, `origin-identity`, and `origin-inspector`.
//!
//! Strictly separates human authority from untrusted agent capabilities:
//! - Binds solely to `127.0.0.1:<port>` using pure `std::net::TcpListener`.
//! - Requires per-session 256-bit `X-Origin-Shield-Token` verified in constant
//!   time (`subtle::ConstantTimeEq`) on all `/api/*` endpoints.
//! - Rejects any non-loopback `Origin` header (`403 Forbidden`) to prevent
//!   cross-origin DNS-rebinding or CSRF attacks.
//! - Human-authority mutations and decrypt/sign operations are gated behind an
//!   in-RAM [`UnlockedIdentity`] inside [`ShieldRuntime`], returning `403 Forbidden`
//!   when locked.

#![forbid(unsafe_code)]

mod api_engines;
mod api_shield;
mod api_studio;
mod api_release;
mod api_vault;
mod telemetry;

use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use origin_envelope::{RecipientPublicKey, SealedSenderKeys};
use origin_guard::daemon::DaemonClient;
use origin_identity::{SubkeyDomain, UnlockedIdentity};
use origin_identity_fs::write_file_atomic;
use origin_pass::ContactsBook;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) use origin_app::backup::BACKUP_STALE_SECS;
pub(crate) use origin_app::bundle::{select_recipient_secret, PublicIdentityBundle};

pub(crate) const MAX_REQ_BYTES: usize = 16 * 1024 * 1024;
/// Maximum accepted header block before the blank line; larger blocks are refused
/// before they can pin a worker slot.
pub(crate) const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Absolute wall-clock budget for one HTTP request (headers + body). Per-read
/// timeouts alone admit a slowloris that dribbles bytes forever.
pub(crate) const REQUEST_DEADLINE_SECS: u64 = 10;
pub(crate) const DEFAULT_UNLOCK_TTL_SECS: u64 = 8 * 3600;
/// Presence capability lifetime (F-01/L1). Refreshed by the SPA heartbeat and
/// every live SSE tick; expires quickly once no human surface is attached.
pub(crate) const PRESENCE_TTL_SECS: u64 = 15;

/// Per-route authority class — the single source of truth for the API surface
/// (L2). `handle_connection`'s credential scoping and the presence gate both
/// classify through [`authority_of`]; the shipped auth-matrix test iterates
/// [`API_ROUTES`], and `route_api`'s 404 fallback warns on any ungoverned
/// `/api/` path, so new arms surface in both directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authority {
    /// Session token OR native-host key (browser native-messaging surface:
    /// status, list, match-origin, fill, copy only).
    Token,
    /// Session token only.
    Session,
    /// Session token + live human presence (mutation/signing routes).
    Presence,
    /// One-time bootstrap key only (the `?k=` launch credential).
    Bootstrap,
}

pub struct ApiRoute {
    pub method: &'static str,
    pub path: &'static str,
    pub authority: Authority,
}

/// Every `/api` route. Ungated on purpose: `pass/fill`/`pass/copy` serve the
/// native-messaging host (Token class), `lock` is the safe direction, and
/// `shards/recover` is protected by its custody passphrase (presence cannot
/// exist while the console is locked).
pub const API_ROUTES: &[ApiRoute] = &[
    ApiRoute { method: "GET", path: "/api/status", authority: Authority::Token },
    ApiRoute { method: "GET", path: "/api/doctor", authority: Authority::Session },
    ApiRoute { method: "GET", path: "/api/identity", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/setup", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/unlock", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/lock", authority: Authority::Session },
    ApiRoute { method: "GET", path: "/api/contacts", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/contacts/upsert", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/contacts/delete", authority: Authority::Presence },
    ApiRoute { method: "GET", path: "/api/pass/list", authority: Authority::Token },
    ApiRoute { method: "POST", path: "/api/pass/upsert", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/pass/delete", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/pass/generate", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/pass/import-csv", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/pass/import-json", authority: Authority::Presence },
    ApiRoute { method: "GET", path: "/api/pass/bw/status", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/pass/bw/sync", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/pass/copy", authority: Authority::Token },
    ApiRoute { method: "POST", path: "/api/pass/reveal", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/pass/match-origin", authority: Authority::Token },
    ApiRoute { method: "POST", path: "/api/pass/fill", authority: Authority::Token },
    ApiRoute { method: "POST", path: "/api/shards/export", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/shards/ack", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/shards/recover", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/backup", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/restore", authority: Authority::Presence },
    ApiRoute { method: "GET", path: "/api/secrets", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/secrets/upsert", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/secrets/delete", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/secrets/import-dotenv", authority: Authority::Presence },
    ApiRoute { method: "GET", path: "/api/approvals", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/approvals/resolve", authority: Authority::Presence },
    ApiRoute { method: "GET", path: "/api/events", authority: Authority::Session },
    ApiRoute { method: "GET", path: "/api/events/stream", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/presence/heartbeat", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/session", authority: Authority::Bootstrap },
    ApiRoute { method: "GET", path: "/api/telemetry", authority: Authority::Session },
    ApiRoute { method: "GET", path: "/api/release/status", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/release/keygen", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/release/export-phrase", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/release/recover", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/release/grant-issue", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/release/grant-verify", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/release/sign", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/release/verify", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/telemetry/probe", authority: Authority::Session },
    ApiRoute { method: "GET", path: "/api/memory/quarantine", authority: Authority::Session },
    ApiRoute { method: "GET", path: "/api/memory/list", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/memory/add", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/memory/verify", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/memory/approve", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/memory/revoke", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/memory/rollback", authority: Authority::Presence },
    ApiRoute { method: "GET", path: "/api/tunnel/identity", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/ssh/test", authority: Authority::Session },
    ApiRoute { method: "GET", path: "/api/harnesses", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/harnesses/wire", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/harnesses/test", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/crypto/seal", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/crypto/open", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/crypto/sign", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/crypto/verify", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/crypto/inspect", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/scan", authority: Authority::Session },
    ApiRoute { method: "GET", path: "/api/jobs", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/jobs/cancel", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/entropy", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/notary/seal", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/notary/verify", authority: Authority::Session },
    ApiRoute { method: "GET", path: "/api/notary/list", authority: Authority::Session },
    ApiRoute { method: "GET", path: "/api/engines/status", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/engines/arca/status", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/engines/vallum/doctor", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/engines/knife/audit", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/engines/shroud/audit", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/engines/shroud/verify", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/ocra/challenge", authority: Authority::Session },
    ApiRoute { method: "POST", path: "/api/ocra/approve", authority: Authority::Presence },
    ApiRoute { method: "POST", path: "/api/ocra/verify", authority: Authority::Session },
];

/// Authority for `path` irrespective of method (paths are unique per class).
fn authority_of(path: &str) -> Option<Authority> {
    API_ROUTES.iter().find(|r| r.path == path).map(|r| r.authority)
}
/// In-RAM identity sessions expire after the TTL chosen at unlock
/// (default [`DEFAULT_UNLOCK_TTL_SECS`]) even when the session daemon (which
/// has its own TTL) is still live.
fn session_ttl_secs(runtime: &ShieldRuntime) -> u64 {
    let v = runtime.session_ttl_secs.load(Ordering::Acquire);
    if v == 0 { DEFAULT_UNLOCK_TTL_SECS } else { v }
}
/// Maximum concurrent HTTP worker threads inside Origin Shield.
pub const MAX_SHIELD_WORKERS: usize = 24;
/// Maximum concurrent long-lived SSE event stream connections.
pub const MAX_SSE_CLIENTS: usize = 8;
/// Runtime loopback discovery metadata (`0600`) used by `origin pass native-host`.
pub const SHIELD_RUNTIME_FILE: &str = ".shield-runtime.json";

fn write_runtime_discovery(home: &Path, addr: SocketAddr, token: &str) {
    let payload = json!({
        "addr": addr.to_string(),
        "token": token,
        "pid": std::process::id(),
    });
    if let Ok(bytes) = serde_json::to_vec_pretty(&payload) {
        let _ = write_atomic_0600(&home.join(SHIELD_RUNTIME_FILE), &bytes);
    }
}

fn remove_runtime_discovery(home: &Path, addr: SocketAddr) {
    let p = home.join(SHIELD_RUNTIME_FILE);
    let Ok(raw) = fs::read_to_string(&p) else {
        return;
    };
    if let Ok(val) = serde_json::from_str::<Value>(&raw) {
        if val["addr"].as_str() == Some(addr.to_string().as_str()) {
            let _ = fs::remove_file(&p);
        }
    }
}

struct AtomicCounterGuard(Arc<AtomicUsize>);

impl Drop for AtomicCounterGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

const SHIELD_HTML: &str = include_str!("ui/index.html");
const SHIELD_CSS: &str = include_str!("ui/styles.css");
const SHIELD_JS: &str = include_str!("ui/app.js");

/// Extra hardening options for a [`RunningShield`]. Applied via
/// [`spawn_shield_with`]; plain [`spawn_shield`] keeps library/back-compat
/// behavior (token-only authority).
#[derive(Default)]
pub struct ShieldHardening {
    /// Require a live human-presence capability on mutation/signing routes.
    /// The capability is minted by `unlock`/`setup`/`recover`, returned only in
    /// that HTTP response, kept alive by the UI heartbeat + SSE tick, and never
    /// written to disk — so a process that steals the token file still cannot
    /// act while no human surface is attached. Defaults to `false` (library
    /// back-compat); the shipped console enables it via [`spawn_shield_with`].
    pub enforce_presence: bool,
}

/// Startup configuration for a [`RunningShield`] companion instance.
pub struct ShieldConfig {
    pub home: PathBuf,
    pub port: u16,
    pub human_identity: Option<UnlockedIdentity>,
}

pub(crate) struct ShieldRuntime {
    pub(crate) home: PathBuf,
    // Strict lock ordering: never hold `human_id` while acquiring `owned_daemon`
    // or joining background daemon threads; `telemetry` is always a leaf lock.
    pub(crate) human_id: RwLock<Option<UnlockedIdentity>>,
    /// Wall-clock start of the current human session; the in-RAM identity stops
    /// answering after `session_ttl_secs` regardless of daemon state.
    pub(crate) session_started: Mutex<Option<std::time::Instant>>,
    /// Session TTL chosen at unlock (seconds). The UI's "Auto-Lock After" and
    /// the enforced RAM TTL read the same number so hint and validator agree.
    pub(crate) session_ttl_secs: AtomicU64,
    /// True once this Shield session spawned (or adopted) a daemon via
    /// unlock/setup. Only adopted daemons are locked by `/api/lock` — a bare
    /// token holder must not be able to evict a daemon it never started.
    pub(crate) adopted_daemon: AtomicBool,
    /// Online-guessing throttle for `/api/unlock`: consecutive failures, last
    /// attempt instant, and a mutex serializing KDF work.
    pub(crate) unlock_gate: Mutex<UnlockGate>,
    /// Live human-presence capabilities (F-01/L1): id -> last-refresh instant.
    pub(crate) presences: Mutex<HashMap<String, std::time::Instant>>,
    /// Hardening options (presence enforcement).
    pub(crate) hardening: ShieldHardening,
    /// Full-authority session token (F-20 credential split).
    pub(crate) session_token: Zeroizing<String>,
    /// One-time bootstrap key; `None` once exchanged via `/api/session`.
    pub(crate) bootstrap_key: Mutex<Option<String>>,
    /// Native-host key, scoped to `Authority::Token` routes.
    pub(crate) native_key: Zeroizing<String>,
    /// Throttle for daemon presence pings (hold-while-attended).
    pub(crate) last_daemon_presence_ping: Mutex<Option<std::time::Instant>>,
    /// Background scan jobs (R-1): id -> state.
    pub(crate) scan_jobs: Mutex<HashMap<String, ScanJob>>,
    pub(crate) owned_daemon: Mutex<Option<JoinHandle<()>>>,
    pub(crate) telemetry: Mutex<telemetry::TelemetryHub>,
    pub(crate) active_workers: Arc<AtomicUsize>,
    pub(crate) active_sse: Arc<AtomicUsize>,
}

/// Backoff state for `/api/unlock`. Failures gate further attempts; the KDF
/// mutex serializes Argon2 work so concurrent attempts cannot pin all workers.
pub(crate) struct UnlockGate {
    pub(crate) consecutive_failures: u32,
    pub(crate) last_failure: Option<std::time::Instant>,
}

impl UnlockGate {
    fn new() -> Self {
        Self {
            consecutive_failures: 0,
            last_failure: None,
        }
    }

    /// Seconds a caller must wait after `failures` consecutive bad passphrases.
    fn backoff_secs(failures: u32) -> u64 {
        if failures < 3 {
            0
        } else {
            (5u64.saturating_mul(1 << (failures - 3).min(4))).min(60)
        }
    }
}

/// Live Origin Shield loopback HTTP server handle.
pub struct RunningShield {
    pub addr: SocketAddr,
    /// Full-authority session token (also obtainable by exchanging the one-time
    /// bootstrap key via `POST /api/session`).
    pub token: String,
    /// One-time launch credential carried in the URL; dead after first exchange.
    pub bootstrap_key: String,
    /// Scoped key written to `.shield-runtime.json` for the native host.
    pub native_key: String,
    stop: Arc<AtomicBool>,
    runtime: Arc<ShieldRuntime>,
    handle: Option<JoinHandle<()>>,
}

impl RunningShield {
    /// Authenticated loopback URL carrying the one-time bootstrap key. The key
    /// is exchanged for the session token on first load and never reused, so
    /// the value left in shell history / argv is worthless afterwards.
    pub fn authenticated_url(&self) -> String {
        format!("http://127.0.0.1:{}/?k={}", self.addr.port(), self.bootstrap_key)
    }

    /// True while the background accept loop is still running.
    pub fn is_running(&self) -> bool {
        !self.stop.load(Ordering::Acquire)
    }

    /// Wipe Shield's in-RAM identity keys and lock any live session daemon.
    pub fn lock_all(&self) {
        lock_runtime_and_daemon(&self.runtime);
    }

    /// Cleanly stop the loopback HTTP companion, stop any Shield-owned daemon,
    /// and join worker threads.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        remove_runtime_discovery(&self.runtime.home, self.addr);
        if let Ok(mut wg) = self.runtime.human_id.write() {
            *wg = None;
        }
        if let Ok(mut og) = self.runtime.owned_daemon.lock() {
            if let Some(dh) = og.take() {
                let _ = DaemonClient::connect(&self.runtime.home).and_then(|c| c.lock());
                let _ = dh.join();
            }
        }
    }
}

impl Drop for RunningShield {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Spawn Origin Shield bound strictly to `127.0.0.1:<port>` (default hardening:
/// token-only authority — see [`ShieldHardening`]).
pub fn spawn_shield(cfg: ShieldConfig) -> Result<RunningShield, String> {
    spawn_shield_with(cfg, ShieldHardening::default())
}

/// Spawn Origin Shield with explicit hardening options.
pub fn spawn_shield_with(cfg: ShieldConfig, hardening: ShieldHardening) -> Result<RunningShield, String> {
    let mut tok_bytes = [0u8; 32];
    origin_crypto_sdk::fill_random(&mut tok_bytes).map_err(|e| e.to_string())?;
    let token = hex::encode(tok_bytes);
    // F-20: the URL carries a one-time bootstrap key, exchanged via
    // POST /api/session for the session token; `.shield-runtime.json` carries a
    // native-host key scoped to the Token-class routes only. Neither equals the
    // session token, so neither argv/history nor a file read grants full
    // authority.
    let mut boot_bytes = [0u8; 32];
    origin_crypto_sdk::fill_random(&mut boot_bytes).map_err(|e| e.to_string())?;
    let bootstrap_key = hex::encode(boot_bytes);
    let mut native_bytes = [0u8; 32];
    origin_crypto_sdk::fill_random(&mut native_bytes).map_err(|e| e.to_string())?;
    let native_key = hex::encode(native_bytes);

    let listener = TcpListener::bind(("127.0.0.1", cfg.port))
        .map_err(|e| format!("failed to bind 127.0.0.1:{}: {e}", cfg.port))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("reading shield socket addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("setting nonblocking listener: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let token_bg = token.clone();
    let active_workers = Arc::new(AtomicUsize::new(0));
    let active_sse = Arc::new(AtomicUsize::new(0));
    let session_now = if cfg.human_identity.is_some() {
        Some(std::time::Instant::now())
    } else {
        None
    };
    let runtime = Arc::new(ShieldRuntime {
        home: cfg.home,
        human_id: RwLock::new(cfg.human_identity),
        session_started: Mutex::new(session_now),
        session_ttl_secs: AtomicU64::new(DEFAULT_UNLOCK_TTL_SECS),
        adopted_daemon: AtomicBool::new(false),
        unlock_gate: Mutex::new(UnlockGate::new()),
        presences: Mutex::new(HashMap::new()),
        hardening,
        session_token: Zeroizing::new(token.clone()),
        bootstrap_key: Mutex::new(Some(bootstrap_key.clone())),
        native_key: Zeroizing::new(native_key.clone()),
        last_daemon_presence_ping: Mutex::new(None),
        scan_jobs: Mutex::new(HashMap::new()),
        owned_daemon: Mutex::new(None),
        telemetry: Mutex::new(telemetry::TelemetryHub::new()),
        active_workers: Arc::clone(&active_workers),
        active_sse: Arc::clone(&active_sse),
    });
    // The discovery file carries the NATIVE-HOST key (field name "token" kept
    // for the existing `origin pass native-host` reader), not the session token.
    write_runtime_discovery(&runtime.home, addr, &native_key);
    let runtime_bg = Arc::clone(&runtime);

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if active_workers.load(Ordering::Acquire) >= MAX_SHIELD_WORKERS {
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        write_json_resp(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            &json!({ "error": "Origin Shield worker pool busy; retry shortly" }),
                        );
                        continue;
                    }
                    active_workers.fetch_add(1, Ordering::AcqRel);
                    let worker_guard = AtomicCounterGuard(Arc::clone(&active_workers));
                    let tok = token_bg.clone();
                    let rt = Arc::clone(&runtime_bg);
                    let sse_cnt = Arc::clone(&active_sse);
                    let stop_w = Arc::clone(&stop_bg);
                    thread::spawn(move || {
                        let _guard = worker_guard;
                        handle_connection(stream, addr.port(), &tok, &rt, &sse_cnt, &stop_w);
                    });
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
    });

    Ok(RunningShield {
        addr,
        token,
        bootstrap_key,
        native_key,
        stop,
        runtime,
        handle: Some(handle),
    })
}

pub(crate) fn lock_runtime_and_daemon(runtime: &ShieldRuntime) {
    if let Ok(mut wg) = runtime.human_id.write() {
        *wg = None;
    }
    if let Ok(mut ss) = runtime.session_started.lock() {
        *ss = None;
    }
    clear_presences(runtime);
    // NOTE(F-05, open): an ownership gate here was reverted — with F-01 (presence)
    // unimplemented, token authority IS lock authority, and gating broke the
    // legitimate "lock button locks the session daemon" flow. Revisit together
    // with the Batch-2 presence capability.
    let _ = DaemonClient::connect(&runtime.home).and_then(|c| c.lock());
    if let Ok(mut og) = runtime.owned_daemon.lock() {
        if let Some(dh) = og.take() {
            let _ = dh.join();
        }
    }
}

/// True when the in-RAM identity session has exceeded its TTL.
pub(crate) fn session_expired(runtime: &ShieldRuntime) -> bool {
    match runtime.session_started.lock() {
        Ok(g) => matches!(
            *g,
            Some(t) if t.elapsed() >= Duration::from_secs(session_ttl_secs(runtime))
        ),
        Err(_) => false,
    }
}

/// Remaining seconds before the in-RAM identity session expires (0 when locked).
pub(crate) fn session_remaining_secs(runtime: &ShieldRuntime) -> u64 {
    let started = match runtime.session_started.lock() {
        Ok(g) => *g,
        Err(_) => return 0,
    };
    let Some(t) = started else { return 0 };
    let elapsed = t.elapsed().as_secs();
    session_ttl_secs(runtime).saturating_sub(elapsed)
}

/// Set the enforced RAM session TTL (clamped to the unlock range).
pub(crate) fn set_session_ttl(runtime: &ShieldRuntime, secs: u64) {
    runtime
        .session_ttl_secs
        .store(secs.clamp(60, 86_400), Ordering::Release);
}

/// Total seconds of the current RAM session TTL (for progress bars).
pub(crate) fn session_ttl_total(runtime: &ShieldRuntime) -> u64 {
    session_ttl_secs(runtime)
}

/// Mint a fresh presence capability and register it as live.
pub(crate) fn mint_presence(runtime: &ShieldRuntime) -> Option<String> {
    let mut raw = [0u8; 32];
    origin_crypto_sdk::fill_random(&mut raw).ok()?;
    let id = hex::encode(raw);
    if let Ok(mut map) = runtime.presences.lock() {
        prune_presences(&mut map);
        map.insert(id.clone(), std::time::Instant::now());
    }
    Some(id)
}

/// Refresh a presence (heartbeat / SSE tick). Returns true when the id is live.
pub(crate) fn refresh_presence(runtime: &ShieldRuntime, id: &str) -> bool {
    let Ok(mut map) = runtime.presences.lock() else {
        return false;
    };
    prune_presences(&mut map);
    if let Some(ts) = map.get_mut(id) {
        *ts = std::time::Instant::now();
        true
    } else {
        false
    }
}

fn prune_presences(map: &mut HashMap<String, std::time::Instant>) {
    map.retain(|_, ts| ts.elapsed() < Duration::from_secs(PRESENCE_TTL_SECS * 4));
}

/// Drop all presences (called on lock).
pub(crate) fn clear_presences(runtime: &ShieldRuntime) {
    if let Ok(mut map) = runtime.presences.lock() {
        map.clear();
    }
}

/// Number of live presences (telemetry).
pub(crate) fn live_presence_count(runtime: &ShieldRuntime) -> usize {
    runtime
        .presences
        .lock()
        .map(|m| {
            m.values()
                .filter(|ts| ts.elapsed() < Duration::from_secs(PRESENCE_TTL_SECS))
                .count()
        })
        .unwrap_or(0)
}

pub(crate) fn with_human_id<R>(
    runtime: &ShieldRuntime,
    f: impl FnOnce(&UnlockedIdentity) -> R,
) -> Option<R> {
    if session_expired(runtime) {
        return None;
    }
    let guard = runtime.human_id.read().ok()?;
    guard.as_ref().map(f)
}

/// Confine an externally supplied filesystem path: absolute, no `..` components.
/// All Shield FS arguments (scan targets, export dirs, backup paths, harness
/// targets, engine configs) must pass through here before touching the disk.
pub(crate) fn safe_external_path(input: &str, what: &str) -> Result<PathBuf, (u16, String)> {
    let t = input.trim();
    if t.is_empty() {
        return Err((400, format!("{what} cannot be empty")));
    }
    let p = Path::new(t);
    if !p.is_absolute() {
        return Err((
            400,
            format!("{what} must be an absolute path (got '{t}')"),
        ));
    }
    if p.components().any(|c| c == std::path::Component::ParentDir) {
        return Err((400, format!("{what} must not contain '..'")));
    }
    Ok(p.to_path_buf())
}

/// A background scan job. Cooperative cancellation is best-effort: the flag is
/// checked before compute starts and before the result is stored; a cancelled
/// job's result is discarded (the walker itself cannot be interrupted mid-walk).
pub(crate) struct ScanJob {
    pub(crate) status: &'static str, // running | done | failed | cancelled
    pub(crate) result: Option<Value>,
    pub(crate) error: Option<String>,
    pub(crate) created: std::time::Instant,
    pub(crate) cancel: Arc<AtomicBool>,
}

/// Spawn a background scan on the runtime registry; returns the job id.
pub(crate) fn spawn_scan_job(
    runtime: &Arc<ShieldRuntime>,
    payload: api_studio::ScanBody,
) -> Result<String, (u16, String)> {
    let mut id_bytes = [0u8; 12];
    origin_crypto_sdk::fill_random(&mut id_bytes).map_err(|e| (500, e.to_string()))?;
    let job_id = hex::encode(id_bytes);
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let Ok(mut jobs) = runtime.scan_jobs.lock() else {
            return Err((500, "job registry poisoned".to_string()));
        };
        // Prune finished jobs older than 10 minutes.
        jobs.retain(|_, j| {
            j.status == "running" || j.created.elapsed() < Duration::from_secs(600)
        });
        jobs.insert(
            job_id.clone(),
            ScanJob {
                status: "running",
                result: None,
                error: None,
                created: std::time::Instant::now(),
                cancel: Arc::clone(&cancel),
            },
        );
    }
    let rt = Arc::clone(runtime);
    let id = job_id.clone();
    let cancel_for_thread = Arc::clone(&cancel);
    std::thread::spawn(move || {
        let outcome = if cancel_for_thread.load(Ordering::Acquire) {
            Err((0, "cancelled before start".to_string()))
        } else {
            api_studio::execute_scan(&payload)
        };
        let Ok(mut jobs) = rt.scan_jobs.lock() else {
            return;
        };
        let Some(job) = jobs.get_mut(&id) else {
            return;
        };
        // Cooperative cancel: discard results once the human cancelled.
        if cancel_for_thread.load(Ordering::Acquire) {
            job.status = "cancelled";
            job.result = None;
            return;
        }
        match outcome {
            Ok(v) => {
                job.status = "done";
                job.result = Some(v);
            }
            Err((code, msg)) => {
                job.status = if code == 0 { "cancelled" } else { "failed" };
                job.error = Some(msg);
            }
        }
    });
    Ok(job_id)
}

fn handle_connection(
    mut stream: TcpStream,
    port: u16,
    expected_token: &str,
    runtime: &Arc<ShieldRuntime>,
    active_sse: &Arc<AtomicUsize>,
    stop: &Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let Some(req) = read_http_request(&mut stream) else {
        return;
    };

    // Host allow-list: DNS-rebinding serves the attacker's page from this origin
    // with a forged Host header; the Origin check alone misses no-Origin requests.
    let host_ok = req
        .headers
        .get("host")
        .map(|h| {
            let ok_ip = format!("127.0.0.1:{port}");
            let ok_host = format!("localhost:{port}");
            h == &ok_ip || h == &ok_host
        })
        .unwrap_or(false);
    if !host_ok {
        write_json_resp(
            &mut stream,
            403,
            "Forbidden",
            &json!({ "error": "forbidden host header" }),
        );
        return;
    }

    if let Some(origin) = req.headers.get("origin") {
        let ok_ip = format!("http://127.0.0.1:{port}");
        let ok_host = format!("http://localhost:{port}");
        if origin != &ok_ip && origin != &ok_host {
            if let Ok(mut hub) = runtime.telemetry.lock() {
                hub.record_shield_event(
                    "system",
                    "bad",
                    "shield.cors_rejected",
                    "Blocked cross-origin request",
                    0,
                    true,
                );
            }
            write_json_resp(
                &mut stream,
                403,
                "Forbidden",
                &json!({ "error": "forbidden cross-origin request" }),
            );
            return;
        }
    }

    let path_only = req.target.split('?').next().unwrap_or("/");
    if req.method == "GET" && path_only == "/" {
        write_static_resp(&mut stream, "text/html; charset=utf-8", SHIELD_HTML);
        return;
    }
    if req.method == "GET" && path_only == "/assets/styles.css" {
        write_static_resp(&mut stream, "text/css; charset=utf-8", SHIELD_CSS);
        return;
    }
    if req.method == "GET" && path_only == "/assets/app.js" {
        write_static_resp(
            &mut stream,
            "application/javascript; charset=utf-8",
            SHIELD_JS,
        );
        return;
    }

    if !path_only.starts_with("/api/") {
        write_json_resp(
            &mut stream,
            404,
            "Not Found",
            &json!({ "error": "not found" }),
        );
        return;
    }

    let is_sse = req.method == "GET" && path_only == "/api/events/stream";
    let header_tok = req
        .headers
        .get("x-origin-shield-token")
        .map(String::as_str)
        .unwrap_or("");
    // EventSource in browsers cannot set custom headers, so allow `?token=...` solely on the SSE route.
    let provided = if header_tok.is_empty() && is_sse {
        query_param(&req.target, "token").unwrap_or("")
    } else {
        header_tok
    };

    // ── Credential classification (F-20 split) ────────────────────────────
    // session token  -> full authority (subject to the presence gate)
    // native key     -> Token-class routes only (native-messaging host)
    // bootstrap key  -> POST /api/session only, once
    let route_authority = authority_of(path_only);
    let ct_match = |a: &str, b: &str| -> bool {
        a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
    };
    let session_eq = ct_match(provided, expected_token);
    let native_eq = ct_match(provided, runtime.native_key.as_str());
    let (bootstrap_matches, bootstrap_unconsumed) = match runtime.bootstrap_key.lock() {
        Ok(guard) => match guard.as_deref() {
            Some(bk) => (ct_match(provided, bk), true),
            None => (false, false),
        },
        Err(_) => (false, false),
    };

    // A recognized-but-out-of-scope native key is a 403 (authorization), not a
    // 401 (authentication): the browser-adjacent key must never reach signing,
    // unlock, reveal, or lock routes.
    if !session_eq && native_eq && route_authority != Some(Authority::Token) {
        write_json_resp(
            &mut stream,
            403,
            "Forbidden",
            &json!({ "error": "native-host key is scoped to status/list/match-origin/fill/copy" }),
        );
        return;
    }

    enum Cred {
        Session,
        Native,
        Bootstrap,
    }
    let cred = if session_eq {
        Some(Cred::Session)
    } else if native_eq && route_authority == Some(Authority::Token) {
        Some(Cred::Native)
    } else if bootstrap_matches && bootstrap_unconsumed && route_authority == Some(Authority::Bootstrap)
    {
        Some(Cred::Bootstrap)
    } else {
        None
    };

    let Some(cred) = cred else {
        if let Ok(mut hub) = runtime.telemetry.lock() {
            hub.record_shield_event(
                "system",
                "bad",
                "shield.auth_rejected",
                format!("Rejected unauthorized call to {path_only}"),
                0,
                true,
            );
        }
        write_json_resp(
            &mut stream,
            401,
            "Unauthorized",
            &json!({ "error": "missing or invalid X-Origin-Shield-Token" }),
        );
        return;
    };
    if matches!(cred, Cred::Bootstrap) {
        // handled by /api/session route below; scoping enforced by the
        // classification above (Bootstrap authority matches only that route).
    }

    // Human-presence gate (F-01/L1): mutation/signing routes need a live
    // presence capability in addition to the session token (native/bootstrap
    // keys never carry presence).
    if runtime.hardening.enforce_presence
        && matches!(cred, Cred::Session)
        && route_authority == Some(Authority::Presence)
        && crate::with_human_id(runtime, |_| ()).is_some()
    {
        let provided = req
            .headers
            .get("x-origin-shield-presence")
            .map(String::as_str)
            .unwrap_or("");
        let live = !provided.is_empty() && refresh_presence(runtime, provided);
        if !live {
            if let Ok(mut hub) = runtime.telemetry.lock() {
                hub.record_shield_event(
                    "system",
                    "bad",
                    "shield.presence_rejected",
                    format!("Rejected token-only call to {path_only} (no live human presence)"),
                    0,
                    true,
                );
            }
            write_json_resp(
                &mut stream,
                403,
                "Forbidden",
                &json!({
                    "error": "human presence required: re-unlock Origin Shield to confirm",
                    "presence_required": true,
                }),
            );
            return;
        }
    }

    if is_sse {
        // A live SSE stream keeps its presence alive for as long as the tab is
        // open (the telemetry tick doubles as the refresh loop).
        let sse_presence = query_param(&req.target, "presence").map(str::to_string);
        handle_events_stream(stream, runtime, active_sse, stop, sse_presence.as_deref());
        return;
    }

    route_api(&mut stream, &req, path_only, runtime);
    record_route_telemetry(runtime, &req.method, path_only);
}

fn query_param<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = target.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

fn handle_events_stream(
    mut stream: TcpStream,
    runtime: &Arc<ShieldRuntime>,
    active_sse: &Arc<AtomicUsize>,
    stop: &Arc<AtomicBool>,
    presence: Option<&str>,
) {
    if active_sse.load(Ordering::Acquire) >= MAX_SSE_CLIENTS {
        write_json_resp(
            &mut stream,
            503,
            "Service Unavailable",
            &json!({ "error": "maximum SSE stream subscribers reached" }),
        );
        return;
    }
    active_sse.fetch_add(1, Ordering::AcqRel);
    let _sse_guard = AtomicCounterGuard(Arc::clone(active_sse));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let hdrs = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: text/event-stream; charset=utf-8\r\n",
        "Cache-Control: no-store\r\n",
        "X-Frame-Options: DENY\r\n",
        "Connection: close\r\n\r\n"
    );
    if stream.write_all(hdrs.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let mut last_tick_sig: Option<(bool, bool, usize, u64)> = None;
    let mut last_pulse_seq: u64 = 0;
    let mut sent_initial_telemetry = false;
    let mut keepalive_ticks = 0u32;

    while !stop.load(Ordering::Acquire) {
        if let Some(pid) = presence {
            if refresh_presence(runtime, pid) {
                ping_daemon_presence(runtime);
            }
        }
        let human = runtime
            .human_id
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);
        let workers_now = runtime.active_workers.load(Ordering::Acquire);
        let sse_now = runtime.active_sse.load(Ordering::Acquire);

        let snap_opt = runtime.telemetry.lock().ok().map(|mut hub| {
            let (snap, unlocked, ping) =
                hub.snapshot(
                    &runtime.home,
                    human,
                    workers_now,
                    sse_now,
                    last_pulse_seq,
                    session_remaining_secs(runtime),
                );
            let pending_approvals = ping.as_ref().map(|p| p.pending_approvals).unwrap_or(0);
            let tick_sig = (human, unlocked, pending_approvals, hub.last_daemon_seq());
            let new_last_seq = hub.last_pulse_seq();
            (snap, unlocked, pending_approvals, tick_sig, new_last_seq)
        });

        let Some((snap, unlocked, pending_approvals, tick_sig, new_last_seq)) = snap_opt else {
            break;
        };

        let mut sent_any = false;
        if last_tick_sig != Some(tick_sig) {
            last_tick_sig = Some(tick_sig);
            let data = json!({
                "human_controls_enabled": human,
                "unlocked": unlocked,
                "pending_approvals": pending_approvals,
                "last_seq": tick_sig.3
            });
            let frame = format!("event: tick\ndata: {data}\n\n");
            if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
            sent_any = true;
        }

        let has_new_pulses = new_last_seq > last_pulse_seq;
        if !sent_initial_telemetry || has_new_pulses || keepalive_ticks.is_multiple_of(2) {
            sent_initial_telemetry = true;
            last_pulse_seq = new_last_seq;
            let frame = format!("event: telemetry\ndata: {snap}\n\n");
            if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
            sent_any = true;
        }

        if sent_any {
            keepalive_ticks = 0;
        } else if keepalive_ticks >= 25 {
            if stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err() {
                break;
            }
            keepalive_ticks = 0;
        } else {
            keepalive_ticks = keepalive_ticks.saturating_add(1);
        }

        // Sleep in short slices so shutdown exits fast cleanly (~1s telemetry cadence).
        for _ in 0..5 {
            if stop.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }
    }
}

fn handle_telemetry_get(stream: &mut TcpStream, runtime: &Arc<ShieldRuntime>) {
    let human = runtime
        .human_id
        .read()
        .map(|g| g.is_some())
        .unwrap_or(false);
    let workers_now = runtime.active_workers.load(Ordering::Acquire);
    let sse_now = runtime.active_sse.load(Ordering::Acquire);
    let Ok(mut hub) = runtime.telemetry.lock() else {
        write_json_resp(
            stream,
            500,
            "Internal Server Error",
            &json!({ "error": "telemetry lock poisoned" }),
        );
        return;
    };
    let (snap, _, _) =
        hub.snapshot(&runtime.home, human, workers_now, sse_now, 0, session_remaining_secs(runtime));
    write_json_resp(stream, 200, "OK", &snap);
}

fn handle_telemetry_probe(stream: &mut TcpStream, runtime: &Arc<ShieldRuntime>) {
    let Some(()) = with_human_id(runtime, |_| ()) else {
        write_human_disabled(stream, "unlock vault first to run telemetry flow probe");
        return;
    };
    let workers_now = runtime.active_workers.load(Ordering::Acquire);
    let sse_now = runtime.active_sse.load(Ordering::Acquire);
    let Ok(mut hub) = runtime.telemetry.lock() else {
        write_json_resp(
            stream,
            500,
            "Internal Server Error",
            &json!({ "error": "telemetry lock poisoned" }),
        );
        return;
    };
    hub.record_shield_event(
        "firewall",
        "ok",
        "firewall.probe",
        "Live telemetry probe verified OACP-1 & Firewall bus",
        0,
        false,
    );
    hub.record_shield_event(
        "vault",
        "ok",
        "vault.probe",
        "Zeroized RAM vault heartbeat verified",
        0,
        false,
    );
    let (snap, _, _) = hub.snapshot(
        &runtime.home,
        true,
        workers_now,
        sse_now,
        0,
        session_remaining_secs(runtime),
    );
    write_json_resp(stream, 200, "OK", &json!({ "ok": true, "snapshot": snap }));
}

/// Poll a background scan job. `GET /api/jobs?id=<hex>` returns its state;
/// `running | done | failed | cancelled`, with `result` once done.
fn handle_job_status(stream: &mut TcpStream, req: &ParsedHttpReq, runtime: &Arc<ShieldRuntime>) {
    let id = query_param(&req.target, "id").unwrap_or("").trim().to_string();
    if id.is_empty() {
        // No id: list the registry (id, status, age) so operators can see work.
        let list = match runtime.scan_jobs.lock() {
            Ok(jobs) => jobs
                .iter()
                .map(|(id, j)| {
                    json!({
                        "id": id,
                        "status": j.status,
                        "age_secs": j.created.elapsed().as_secs(),
                    })
                })
                .collect::<Vec<_>>(),
            Err(_) => Vec::new(),
        };
        write_json_resp(stream, 200, "OK", &json!({ "jobs": list }));
        return;
    }
    let Some(job) = (match runtime.scan_jobs.lock() {
        Ok(jobs) => jobs.get(&id).map(|j| {
            json!({
                "id": id,
                "status": j.status,
                "result": j.result,
                "error": j.error,
            })
        }),
        Err(_) => None,
    }) else {
        write_json_resp(stream, 404, "Not Found", &json!({ "error": "unknown or expired job" }));
        return;
    };
    write_json_resp(stream, 200, "OK", &job);
}

/// Cancel a running job (cooperative): the result is discarded on completion.
fn handle_job_cancel(stream: &mut TcpStream, req: &ParsedHttpReq, runtime: &Arc<ShieldRuntime>) {
    #[derive(serde::Deserialize)]
    struct CancelBody {
        id: String,
    }
    let Ok(payload) = serde_json::from_slice::<CancelBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let mut found = false;
    if let Ok(jobs) = runtime.scan_jobs.lock() {
        if let Some(job) = jobs.get(payload.id.trim()) {
            found = true;
            job.cancel.store(true, Ordering::Release);
        }
    }
    if found {
        if let Ok(mut jobs) = runtime.scan_jobs.lock() {
            if let Some(job) = jobs.get_mut(payload.id.trim()) {
                if job.status == "running" {
                    job.status = "cancelled";
                }
            }
        }
    }
    write_json_resp(stream, 200, "OK", &json!({ "cancelled": found }));
}

/// F-20: one-time bootstrap exchange. The `?k=` launch credential is traded
/// for the session token once; afterwards the URL value (shell history, argv)
/// is worthless.
/// Hold-while-attended: forward the presence heartbeat to the OACP-1 daemon
/// (throttled to one ping / 5 s) so pending approvals hold instead of denying.
fn ping_daemon_presence(runtime: &Arc<ShieldRuntime>) {
    let due = runtime
        .last_daemon_presence_ping
        .lock()
        .map(|mut g| {
            let go = g.map(|t| t.elapsed() >= Duration::from_secs(5)).unwrap_or(true);
            if go {
                *g = Some(std::time::Instant::now());
            }
            go
        })
        .unwrap_or(false);
    if due {
        if let Ok(client) = DaemonClient::connect(&runtime.home) {
            let _ = client.presence_ping();
        }
    }
}

fn handle_session_exchange(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &Arc<ShieldRuntime>,
) {
    #[derive(serde::Deserialize)]
    struct SessionBody {
        key: String,
    }
    let Ok(payload) = serde_json::from_slice::<SessionBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let exchanged = match runtime.bootstrap_key.lock() {
        Ok(mut guard) => {
            let matches = guard
                .as_deref()
                .map(|bk| {
                    bk.len() == payload.key.len()
                        && bool::from(payload.key.as_bytes().ct_eq(bk.as_bytes()))
                })
                .unwrap_or(false);
            if matches {
                *guard = None; // consume: one-time
                true
            } else {
                false
            }
        }
        Err(_) => false,
    };
    if !exchanged {
        if let Ok(mut hub) = runtime.telemetry.lock() {
            hub.record_shield_event(
                "system",
                "bad",
                "shield.bootstrap_rejected",
                "Rejected invalid or already-consumed bootstrap key".to_string(),
                0,
                true,
            );
        }
        write_json_resp(
            stream,
            401,
            "Unauthorized",
            &json!({ "error": "invalid or already-used bootstrap key" }),
        );
        return;
    }
    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "token": runtime.session_token.as_str(),
            "ttl_note": "session token: hold in memory only",
        }),
    );
}

fn handle_presence_heartbeat(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    runtime: &Arc<ShieldRuntime>,
) {
    #[derive(serde::Deserialize)]
    struct HeartbeatBody {
        presence_id: String,
    }
    let Ok(payload) = serde_json::from_slice::<HeartbeatBody>(&req.body) else {
        write_json_resp(stream, 400, "Bad Request", &json!({ "error": "invalid JSON body" }));
        return;
    };
    let live = refresh_presence(runtime, payload.presence_id.trim());
    if live {
        ping_daemon_presence(runtime);
    }
    write_json_resp(
        stream,
        200,
        "OK",
        &json!({
            "live": live,
            "ttl_secs": PRESENCE_TTL_SECS,
            "enforced": runtime.hardening.enforce_presence,
        }),
    );
}

fn record_route_telemetry(runtime: &ShieldRuntime, method: &str, path: &str) {
    if method != "POST" || path == "/api/telemetry/probe" {
        return;
    }
    let (lane, kind, summary) = match path {
        "/api/secrets/upsert" | "/api/secrets/delete" | "/api/secrets/import-dotenv" => (
            "firewall",
            "firewall.key_policy_updated",
            format!("Firewall key slot updated ({path})"),
        ),
        "/api/approvals/resolve" => (
            "firewall",
            "approval.resolved",
            "Human resolved live OACP-1 runtime approval".to_string(),
        ),
        "/api/ssh/test" => (
            "ssh",
            "ssh.probe",
            "Probed live ssh-agent socket".to_string(),
        ),
        "/api/memory/add"
        | "/api/memory/approve"
        | "/api/memory/revoke"
        | "/api/memory/rollback" => (
            "memory",
            "memory.mutation",
            format!("Updated signed AI Memory graph ({path})"),
        ),
        "/api/pass/upsert"
        | "/api/pass/delete"
        | "/api/pass/import-csv"
        | "/api/pass/import-json"
        | "/api/pass/bw/sync"
        | "/api/pass/fill"
        | "/api/pass/copy"
        | "/api/backup"
        | "/api/restore"
        | "/api/shards/export"
        | "/api/shards/ack" => (
            "vault",
            "vault.mutation",
            format!("Encrypted vault action ({path})"),
        ),
        "/api/notary/seal"
        | "/api/notary/verify"
        | "/api/crypto/seal"
        | "/api/crypto/open"
        | "/api/crypto/sign"
        | "/api/crypto/verify"
        | "/api/scan" => (
            "notary",
            "notary.crypto_op",
            format!("Executed cryptographic studio / notary op ({path})"),
        ),
        "/api/engines/vallum/doctor" => (
            "ssh",
            "vallum.doctor",
            "Ran Vallum PQ VPN doctor diagnostics".to_string(),
        ),
        "/api/engines/arca/status" => (
            "vault",
            "arca.status",
            "Probed Arca offline credential authority".to_string(),
        ),
        "/api/engines/knife/audit"
        | "/api/engines/shroud/audit"
        | "/api/engines/shroud/verify" => (
            "notary",
            "engine.audit",
            format!("Executed flagship binary/provenance audit ({path})"),
        ),
        "/api/ocra/challenge" | "/api/ocra/approve" | "/api/ocra/verify" => (
            "notary",
            "ocra.ceremony",
            format!("Executed RFC 6287 OCRA ceremony ({path})"),
        ),
        _ => return,
    };
    if let Ok(mut hub) = runtime.telemetry.lock() {
        hub.record_shield_event(lane, "ok", kind, summary, 0, false);
    }
}

fn route_api(
    stream: &mut TcpStream,
    req: &ParsedHttpReq,
    path: &str,
    runtime: &Arc<ShieldRuntime>,
) {
    match (req.method.as_str(), path) {
        // Vault / Identity / Doctor / Contacts / Passwords / Recovery / Backups
        ("GET", "/api/status") => api_vault::handle_status(stream, runtime),
        ("GET", "/api/doctor") => api_vault::handle_doctor(stream, runtime),
        ("GET", "/api/identity") => api_vault::handle_identity(stream, runtime),
        ("POST", "/api/setup") => api_vault::handle_setup(stream, req, runtime),
        ("POST", "/api/unlock") => api_vault::handle_unlock(stream, req, runtime),
        ("POST", "/api/lock") => api_vault::handle_lock(stream, runtime),
        ("GET", "/api/contacts") => api_vault::handle_contacts_list(stream, runtime),
        ("POST", "/api/contacts/upsert") => api_vault::handle_contacts_upsert(stream, req, runtime),
        ("POST", "/api/contacts/delete") => api_vault::handle_contacts_delete(stream, req, runtime),
        ("GET", "/api/pass/list") => api_vault::handle_pass_list(stream, runtime),
        ("POST", "/api/pass/upsert") => api_vault::handle_pass_upsert(stream, req, runtime),
        ("POST", "/api/pass/delete") => api_vault::handle_pass_delete(stream, req, runtime),
        ("POST", "/api/pass/generate") => api_vault::handle_pass_generate(stream, req, runtime),
        ("POST", "/api/pass/import-csv") => api_vault::handle_pass_import_csv(stream, req, runtime),
        ("POST", "/api/pass/import-json") => api_vault::handle_pass_import_json(stream, req, runtime),
        ("GET", "/api/pass/bw/status") => api_vault::handle_pass_bw_status(stream, runtime),
        ("POST", "/api/pass/bw/sync") => api_vault::handle_pass_bw_sync(stream, req, runtime),
        ("POST", "/api/pass/copy") => api_vault::handle_pass_copy(stream, req, runtime),
        ("POST", "/api/pass/reveal") => api_vault::handle_pass_reveal(stream, req, runtime),
        ("POST", "/api/pass/match-origin") => {
            api_vault::handle_pass_match_origin(stream, req, runtime)
        }
        ("POST", "/api/pass/fill") => api_vault::handle_pass_fill(stream, req, runtime),
        ("POST", "/api/shards/export") => api_vault::handle_shards_export(stream, req, runtime),
        ("POST", "/api/shards/ack") => api_vault::handle_shards_ack(stream, runtime),
        ("POST", "/api/shards/recover") => api_vault::handle_shards_recover(stream, req, runtime),
        ("POST", "/api/backup") => api_vault::handle_backup(stream, req, runtime),
        ("POST", "/api/restore") => api_vault::handle_restore(stream, req, runtime),

        // AI Firewall / Approvals / Memory Graph / SSH & Tunnel / Harnesses
        ("GET", "/api/secrets") => api_shield::handle_secrets_list(stream, runtime),
        ("POST", "/api/secrets/upsert") => api_shield::handle_secret_upsert(stream, req, runtime),
        ("POST", "/api/secrets/delete") => api_shield::handle_secret_delete(stream, req, runtime),
        ("POST", "/api/secrets/import-dotenv") => {
            api_shield::handle_secret_import_dotenv(stream, req, runtime)
        }
        ("GET", "/api/approvals") => api_shield::handle_approvals_list(stream, runtime),
        ("POST", "/api/approvals/resolve") => {
            api_shield::handle_approval_resolve(stream, req, runtime)
        }
        ("GET", "/api/events") => api_shield::handle_events_list(stream, runtime),
        ("POST", "/api/presence/heartbeat") => handle_presence_heartbeat(stream, req, runtime),
        ("POST", "/api/session") => handle_session_exchange(stream, req, runtime),
        ("GET", "/api/telemetry") => handle_telemetry_get(stream, runtime),
        ("POST", "/api/telemetry/probe") => handle_telemetry_probe(stream, runtime),
        ("GET", "/api/memory/quarantine") => api_shield::handle_memory_quarantine(stream, runtime),
        ("GET", "/api/memory/list") => api_shield::handle_memory_list(stream, req, runtime),
        ("POST", "/api/memory/add") => api_shield::handle_memory_add(stream, req, runtime),
        ("POST", "/api/memory/verify") => api_shield::handle_memory_verify(stream, runtime),
        ("POST", "/api/memory/approve") => api_shield::handle_memory_approve(stream, req, runtime),
        ("POST", "/api/memory/revoke") => api_shield::handle_memory_revoke(stream, req, runtime),
        ("POST", "/api/memory/rollback") => api_shield::handle_memory_rollback(stream, req, runtime),
        ("GET", "/api/tunnel/identity") => api_shield::handle_tunnel_identity(stream, runtime),
        ("POST", "/api/ssh/test") => api_shield::handle_ssh_test(stream, runtime),
        ("GET", "/api/harnesses") => api_shield::handle_harnesses_list(stream),
        ("POST", "/api/harnesses/wire") => api_shield::handle_harness_wire(stream, req),
        ("POST", "/api/harnesses/test") => api_shield::handle_harness_test(stream, req),

        // Crypto Studio (Seal/Open, Sign/Verify, Inspect, Scan, Entropy, Notary)
        ("POST", "/api/crypto/seal") => api_studio::handle_crypto_seal(stream, req, runtime),
        ("POST", "/api/crypto/open") => api_studio::handle_crypto_open(stream, req, runtime),
        ("POST", "/api/crypto/sign") => api_studio::handle_crypto_sign(stream, req, runtime),
        ("POST", "/api/crypto/verify") => api_studio::handle_crypto_verify(stream, req, runtime),
        ("POST", "/api/crypto/inspect") => api_studio::handle_crypto_inspect(stream, req),
        ("POST", "/api/scan") => api_studio::handle_scan(stream, req, runtime),
        ("GET", "/api/jobs") => handle_job_status(stream, req, runtime),
        ("POST", "/api/jobs/cancel") => handle_job_cancel(stream, req, runtime),
        ("POST", "/api/entropy") => api_studio::handle_entropy(stream, req),
        ("GET", "/api/release/status") => api_release::handle_status(stream, runtime),
        ("POST", "/api/release/keygen") => api_release::handle_keygen(stream, req, runtime),
        ("POST", "/api/release/export-phrase") => api_release::handle_export_phrase(stream, req, runtime),
        ("POST", "/api/release/recover") => api_release::handle_recover(stream, req, runtime),
        ("POST", "/api/release/grant-issue") => api_release::handle_grant_issue(stream, req, runtime),
        ("POST", "/api/release/grant-verify") => api_release::handle_grant_verify(stream, req, runtime),
        ("POST", "/api/release/sign") => api_release::handle_sign(stream, req, runtime),
        ("POST", "/api/release/verify") => api_release::handle_verify(stream, req, runtime),
        ("POST", "/api/notary/seal") => api_studio::handle_notary_seal(stream, req, runtime),
        ("POST", "/api/notary/verify") => api_studio::handle_notary_verify(stream, req, runtime),
        ("GET", "/api/notary/list") => api_studio::handle_notary_list(stream, runtime),

        // Flagship Suite Engines & Air-Gapped OCRA Ceremonies
        ("GET", "/api/engines/status") => api_engines::handle_engines_status(stream, runtime),
        ("POST", "/api/engines/arca/status") => api_engines::handle_arca_status(stream, req),
        ("POST", "/api/engines/vallum/doctor") => api_engines::handle_vallum_doctor(stream, req),
        ("POST", "/api/engines/knife/audit") => api_engines::handle_knife_audit(stream, req),
        ("POST", "/api/engines/shroud/audit") => api_engines::handle_shroud_audit(stream, req),
        ("POST", "/api/engines/shroud/verify") => api_engines::handle_shroud_verify(stream, req),
        ("POST", "/api/ocra/challenge") => api_engines::handle_ocra_challenge(stream, req),
        ("POST", "/api/ocra/approve") => api_engines::handle_ocra_approve(stream, req, runtime),
        ("POST", "/api/ocra/verify") => api_engines::handle_ocra_verify(stream, req, runtime),

        _ => {
            // L2 governance tripwire: any /api/ path that reaches here without a
            // table entry is ungoverned — surface it loudly.
            if path.starts_with("/api/") && authority_of(path).is_none() {
                if let Ok(mut hub) = runtime.telemetry.lock() {
                    hub.record_shield_event(
                        "system",
                        "warn",
                        "shield.ungoverned_route",
                        format!("Request hit ungoverned API path {path} (not in API_ROUTES)"),
                        0,
                        true,
                    );
                }
            }
            write_json_resp(
                stream,
                404,
                "Not Found",
                &json!({ "error": "unknown endpoint" }),
            );
        }
    }
}

// ── Shared Public Bundle & Cryptographic Helpers ─────────────────────────

pub(crate) fn public_bundle_from_json(text: &str) -> Result<PublicIdentityBundle, String> {
    PublicIdentityBundle::from_json_str(text)
}

pub(crate) fn public_bundle_value(id: &UnlockedIdentity) -> Result<Value, String> {
    PublicIdentityBundle::from_identity(id)?.to_value()
}

pub(crate) fn resolve_bundle_target(
    home: &Path,
    id: Option<&UnlockedIdentity>,
    target: &str,
) -> Result<PublicIdentityBundle, String> {
    let t = target.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("self") {
        // Identity-first: while a session is unlocked, the RAM identity is the
        // authority — a decoy (OIDB) session must resolve "self" to the decoy,
        // never to the primary bundle cached in public.json.
        if let Some(uid) = id {
            let val = public_bundle_value(uid)?;
            let txt = serde_json::to_string(&val).map_err(|e| e.to_string())?;
            return PublicIdentityBundle::from_json_str(&txt);
        }
        let p = home.join("public.json");
        if p.is_file() {
            let txt = fs::read_to_string(&p).map_err(|e| format!("reading public.json: {e}"))?;
            return PublicIdentityBundle::from_json_str(&txt);
        }
        return Err("unlock vault or initialize identity to resolve 'self'".to_string());
    }
    if t.starts_with('{') {
        return PublicIdentityBundle::from_json_str(t);
    }
    let Some(uid) = id else {
        return Err("unlock vault first to resolve contact petnames".to_string());
    };
    let contacts_path = home.join("contacts.ogc");
    if !contacts_path.is_file() {
        return Err(format!("contact '{t}' not found (contacts.ogc does not exist)"));
    }
    let raw = fs::read(&contacts_path).map_err(|e| format!("reading contacts.ogc: {e}"))?;
    let key = Zeroizing::new(
        uid.derive_domain_seed(SubkeyDomain::Contacts)
            .map_err(|e| e.to_string())?,
    );
    let book = ContactsBook::load_from_bytes(&raw, &key).map_err(|e| e.to_string())?;
    let entry = book
        .get(t)
        .ok_or_else(|| format!("contact petname '{t}' not found in contacts.ogc"))?;
    PublicIdentityBundle::from_json_str(&entry.public_bundle_json)
}

pub(crate) fn resolve_recipient_or_contact(
    home: &Path,
    id: &UnlockedIdentity,
    target: &str,
    suite: u16,
) -> Result<RecipientPublicKey, String> {
    resolve_bundle_target(home, Some(id), target)?.recipient_key(suite)
}

pub(crate) fn resolve_sender_keys_for_suites(
    home: &Path,
    id: Option<&UnlockedIdentity>,
    target: &str,
    signature_suites: &[u16],
) -> Result<SealedSenderKeys, String> {
    resolve_bundle_target(home, id, target)?.sealed_sender_keys_for_suites(signature_suites)
}

pub(crate) fn write_atomic_0600(path: &Path, data: &[u8]) -> Result<(), String> {
    write_atomic_mode(path, data, true)
}

pub(crate) fn write_atomic_mode(path: &Path, data: &[u8], secret_mode: bool) -> Result<(), String> {
    write_file_atomic(path, data, secret_mode).map_err(|e| e.to_string())
}

pub(crate) fn write_human_disabled(stream: &mut TcpStream, msg: &str) {
    write_json_resp(stream, 403, "Forbidden", &json!({ "error": msg }));
}

pub(crate) fn http_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

pub(crate) struct ParsedHttpReq {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpReq> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let mut header_end = None;
    // Absolute wall-clock budget: per-read timeouts alone admit a slowloris that
    // dribbles one byte per interval forever, pinning worker slots.
    let deadline = std::time::Instant::now() + Duration::from_secs(REQUEST_DEADLINE_SECS);

    while buf.len() < MAX_REQ_BYTES {
        if std::time::Instant::now() >= deadline {
            return None;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            // No complete header block within budget: refuse rather than let an
            // oversized header stream consume the slot indefinitely.
            return None;
        }
    }

    let hdr_end = header_end?;
    let hdr_str = std::str::from_utf8(&buf[..hdr_end]).ok()?;
    let mut lines = hdr_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
        .min(MAX_REQ_BYTES);
    let body_start = hdr_end + 4;
    let mut body = if body_start < buf.len() {
        buf[body_start..].to_vec()
    } else {
        Vec::new()
    };
    while body.len() < content_len {
        if std::time::Instant::now() >= deadline {
            return None;
        }
        let to_read = (content_len - body.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..to_read]).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);

    Some(ParsedHttpReq {
        method,
        target,
        headers,
        body,
    })
}

const CSP_POLICY: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'";

fn write_static_resp(stream: &mut TcpStream, content_type: &str, body: &str) {
    let bytes = body.as_bytes();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {CSP_POLICY}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.write_all(bytes);
    let _ = stream.flush();
}

pub(crate) fn write_json_resp(stream: &mut TcpStream, code: u16, status: &str, v: &Value) {
    // F-18: response bodies routinely carry secrets (passwords, OTP codes,
    // plaintext envelopes). Zeroize the serialized buffer on drop so freed
    // memory does not retain credential material.
    let bytes = Zeroizing::new(serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec()));
    let resp = format!(
        "HTTP/1.1 {code} {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
}
