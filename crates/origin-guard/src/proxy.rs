// SPDX-License-Identifier: Apache-2.0

//! Loopback-only HTTP/HTTPS secret-injection reverse proxy with SSRF defenses
//! and streaming response secret redaction.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::audit::{AuditChain, AuditVerdict, NewAuditEvent};
use crate::vault::{ParsedOrigin, Scheme};
use crate::{now_unix_secs, GuardError, MAX_HEADER_BYTES, MAX_REQUEST_BODY_BYTES, REDACTED_MARKER, SECRET_HANDLE_PREFIX};

const IO_TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_PROXY_WORKERS: usize = 64;

struct ProxyWorkerGuard(Arc<AtomicUsize>);

impl Drop for ProxyWorkerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Per-route proxy policy loaded from unlocked secrets + minted Grant.
#[derive(Clone)]
pub struct ProxyRouteConfig {
    pub route_name: String,
    pub handle: Zeroizing<String>,
    pub real_secret: Zeroizing<String>,
    pub upstream: ParsedOrigin,
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
}

/// Streaming byte-level secret scrubber safe across chunk boundaries.
pub struct SecretScrubber {
    needle: Zeroizing<Vec<u8>>,
    tail: Vec<u8>,
    redactions: usize,
}

impl Drop for SecretScrubber {
    fn drop(&mut self) {
        self.tail.zeroize();
    }
}

impl SecretScrubber {
    pub fn new(secret: &str) -> Self {
        Self {
            needle: Zeroizing::new(secret.as_bytes().to_vec()),
            tail: Vec::new(),
            redactions: 0,
        }
    }

    pub fn redactions(&self) -> usize {
        self.redactions
    }

    /// Feed an incoming byte chunk and return the safely scrubbed prefix.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.tail.extend_from_slice(chunk);
        if self.needle.is_empty() {
            return std::mem::take(&mut self.tail);
        }

        let needle_len = self.needle.len();
        let mut out = Vec::with_capacity(self.tail.len());
        let mut pos = 0usize;

        while pos + needle_len <= self.tail.len() {
            if let Some(rel) = find_subslice(&self.tail[pos..], &self.needle) {
                let abs = pos + rel;
                out.extend_from_slice(&self.tail[pos..abs]);
                out.extend_from_slice(REDACTED_MARKER.as_bytes());
                self.redactions += 1;
                pos = abs + needle_len;
            } else {
                break;
            }
        }

        let keep_overlap = needle_len.saturating_sub(1);
        let safe_end = self.tail.len().saturating_sub(keep_overlap).max(pos);
        if safe_end > pos {
            out.extend_from_slice(&self.tail[pos..safe_end]);
            pos = safe_end;
        }
        let remainder = self.tail[pos..].to_vec();
        self.tail.zeroize();
        self.tail = remainder;
        out
    }

    /// Flush remaining buffered bytes at EOF and return `(tail_bytes, total_redactions)`.
    pub fn finish(mut self) -> (Vec<u8>, usize) {
        let flushed = std::mem::take(&mut self.tail);
        let count = self.redactions;
        (flushed, count)
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

struct SharedState {
    expires_at: u64,
    routes: HashMap<String, ProxyRouteConfig>,
    tls_config: Arc<ClientConfig>,
    audit: Mutex<AuditChain>,
    stop: AtomicBool,
}

/// Active loopback reverse proxy serving an ephemeral Grant session.
pub struct GuardProxy {
    addr: SocketAddr,
    shared: Arc<SharedState>,
    accept_thread: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl GuardProxy {
    /// Bind strictly to `127.0.0.1:0` and start serving requests until `shutdown`.
    pub fn start(
        expires_at: u64,
        routes_list: Vec<ProxyRouteConfig>,
        audit_chain: AuditChain,
    ) -> Result<Self, GuardError> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        let mut routes = HashMap::with_capacity(routes_list.len());
        for route in routes_list {
            routes.insert(route.route_name.clone(), route);
        }

        let tls_config = build_tls_config()?;

        let shared = Arc::new(SharedState {
            expires_at,
            routes,
            tls_config,
            audit: Mutex::new(audit_chain),
            stop: AtomicBool::new(false),
        });
        let workers = Arc::new(Mutex::new(Vec::new()));

        let shared_bg = Arc::clone(&shared);
        let workers_bg = Arc::clone(&workers);
        let accept_thread = thread::Builder::new()
            .name("origin-guard-proxy".into())
            .spawn(move || accept_loop(listener, shared_bg, workers_bg))
            .map_err(|e| GuardError::Proxy(format!("spawning proxy thread: {e}")))?;

        Ok(Self {
            addr,
            shared,
            accept_thread: Some(accept_thread),
            workers,
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn route_url(&self, route_name: &str) -> String {
        format!("http://{}/{route_name}", self.addr)
    }

    /// Stop accepting new connections, drain active workers, and extract the finalized `AuditChain`.
    pub fn shutdown(mut self) -> Result<AuditChain, GuardError> {
        self.shared.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self
                .workers
                .lock()
                .map_err(|_| GuardError::Proxy("worker lock poisoned".into()))?;
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.join();
        }
        let guard = self
            .shared
            .audit
            .lock()
            .map_err(|_| GuardError::Proxy("audit lock poisoned".into()))?;
        Ok(guard.clone())
    }
}

fn accept_loop(
    listener: TcpListener,
    shared: Arc<SharedState>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        if shared.stop.load(Ordering::Acquire) {
            break;
        }
        let Ok(mut stream) = conn else {
            continue;
        };
        if active.load(Ordering::Acquire) >= MAX_PROXY_WORKERS {
            let _ = send_error_response(
                &mut stream,
                503,
                "Service Unavailable",
                "Origin Guard loopback proxy worker capacity reached",
            );
            continue;
        }
        active.fetch_add(1, Ordering::AcqRel);
        let guard = ProxyWorkerGuard(Arc::clone(&active));
        let state = Arc::clone(&shared);
        let handle = thread::spawn(move || {
            let _guard = guard;
            handle_client(stream, &state);
        });
        if let Ok(mut list) = workers.lock() {
            list.retain(|h| !h.is_finished());
            list.push(handle);
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Zeroizing<Vec<u8>>,
}

fn handle_client(mut client: TcpStream, state: &SharedState) {
    let _ = client.set_read_timeout(Some(IO_TIMEOUT));
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));

    let req = match read_http_request(&mut client) {
        Ok(r) => r,
        Err(msg) => {
            record_audit(
                state,
                "",
                "INVALID",
                "/",
                "",
                AuditVerdict::DeniedBadRequest,
                Some(400),
                0,
            );
            let _ = send_error_response(&mut client, 400, "Bad Request", &msg);
            return;
        }
    };

    let now = now_unix_secs();
    if now >= state.expires_at {
        record_audit(
            state,
            "",
            &req.method,
            &req.target,
            "",
            AuditVerdict::DeniedExpired,
            Some(403),
            0,
        );
        let _ = send_error_response(&mut client, 403, "Forbidden", "Origin Guard grant expired");
        return;
    }

    let Some((route_name, upstream_target, normalized_path)) = split_route_and_target(&req.target)
    else {
        record_audit(
            state,
            "",
            &req.method,
            &req.target,
            "",
            AuditVerdict::DeniedPathNotAllowed,
            Some(403),
            0,
        );
        let _ = send_error_response(&mut client, 403, "Forbidden", "invalid or traversing path");
        return;
    };

    let Some(route) = state.routes.get(&route_name) else {
        record_audit(
            state,
            &route_name,
            &req.method,
            &normalized_path,
            "",
            AuditVerdict::DeniedUnknownRoute,
            Some(403),
            0,
        );
        let _ = send_error_response(&mut client, 403, "Forbidden", "unknown guard route");
        return;
    };

    let upstream_origin = &route.upstream.canonical;

    if !route
        .allowed_methods
        .iter()
        .any(|m| m == "*" || m.eq_ignore_ascii_case(&req.method))
    {
        record_audit(
            state,
            &route_name,
            &req.method,
            &normalized_path,
            upstream_origin,
            AuditVerdict::DeniedMethodNotAllowed,
            Some(403),
            0,
        );
        let _ = send_error_response(&mut client, 403, "Forbidden", "HTTP method not permitted by grant");
        return;
    }

    if !route.allowed_path_prefixes.is_empty()
        && !route
            .allowed_path_prefixes
            .iter()
            .any(|p| normalized_path.starts_with(p))
    {
        record_audit(
            state,
            &route_name,
            &req.method,
            &normalized_path,
            upstream_origin,
            AuditVerdict::DeniedPathNotAllowed,
            Some(403),
            0,
        );
        let _ = send_error_response(&mut client, 403, "Forbidden", "request path prefix not permitted by grant");
        return;
    }

    if !request_carries_handle(&req, &route.handle) {
        record_audit(
            state,
            &route_name,
            &req.method,
            &normalized_path,
            upstream_origin,
            AuditVerdict::DeniedBadToken,
            Some(403),
            0,
        );
        let _ = send_error_response(&mut client, 403, "Forbidden", "missing or mismatched route guard token");
        return;
    }

    match forward_to_upstream(&mut client, &req, route, &upstream_target, &state.tls_config) {
        Ok((status_code, redactions)) => {
            record_audit(
                state,
                &route_name,
                &req.method,
                &normalized_path,
                upstream_origin,
                AuditVerdict::Allowed,
                Some(status_code),
                redactions,
            );
        }
        Err(err) => {
            record_audit(
                state,
                &route_name,
                &req.method,
                &normalized_path,
                upstream_origin,
                AuditVerdict::DeniedUpstreamError,
                Some(502),
                0,
            );
            let _ = send_error_response(&mut client, 502, "Bad Gateway", &err.to_string());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_audit(
    state: &SharedState,
    route: &str,
    method: &str,
    path: &str,
    upstream_origin: &str,
    verdict: AuditVerdict,
    status_code: Option<u16>,
    response_redactions: usize,
) {
    if let Ok(mut audit) = state.audit.lock() {
        let _ = audit.record(NewAuditEvent {
            timestamp: now_unix_secs(),
            route,
            method,
            path,
            upstream_origin,
            verdict,
            status_code,
            response_redactions,
        });
    }
}

fn send_error_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    msg: &str,
) -> io::Result<()> {
    let body = serde_json::json!({
        "error": msg,
        "status": code,
        "proxy": "origin-guard"
    })
    .to_string();
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpRequest, String> {
    let mut buf = Vec::with_capacity(2048);
    let mut temp = [0u8; 4096];
    let head_end;
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            head_end = pos;
            break;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("request headers exceed 64 KiB limit".into());
        }
        let n = stream
            .read(&mut temp)
            .map_err(|e| format!("reading request: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF while reading request headers".into());
        }
        buf.extend_from_slice(&temp[..n]);
    }

    let head_str = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| "request headers are not valid UTF-8".to_string())?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or_else(|| "empty request".to_string())?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing HTTP method".to_string())?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| "missing request target".to_string())?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| "missing HTTP version".to_string())?;
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return Err("unsupported HTTP version or malformed request line".into());
    }

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;

    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed header line".into());
        };
        let key = k.trim().to_string();
        let val = v.trim().to_string();
        if key.eq_ignore_ascii_case("content-length") {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length".to_string())?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err("conflicting Content-Length headers".into());
                }
            }
            content_length = Some(parsed);
        } else if key.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
        headers.push((key, val));
    }

    if chunked && content_length.is_some() {
        return Err("ambiguous request with both Transfer-Encoding and Content-Length".into());
    }

    let rest = buf[head_end + 4..].to_vec();
    let body = if chunked {
        Zeroizing::new(read_chunked_body_bounded(stream, rest, MAX_REQUEST_BODY_BYTES)?)
    } else if let Some(len) = content_length {
        if len > MAX_REQUEST_BODY_BYTES {
            return Err("request body exceeds 16 MiB limit".into());
        }
        Zeroizing::new(read_exact_body(stream, rest, len)?)
    } else {
        Zeroizing::new(Vec::new())
    };

    Ok(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn read_exact_body(stream: &mut impl Read, mut acc: Vec<u8>, len: usize) -> Result<Vec<u8>, String> {
    if acc.len() > len {
        acc.truncate(len);
        return Ok(acc);
    }
    let mut buf = [0u8; 4096];
    while acc.len() < len {
        let want = (len - acc.len()).min(buf.len());
        let n = stream
            .read(&mut buf[..want])
            .map_err(|e| format!("reading body: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF inside request body".into());
        }
        acc.extend_from_slice(&buf[..n]);
    }
    Ok(acc)
}

fn read_chunked_body_bounded(
    stream: &mut impl Read,
    mut buf: Vec<u8>,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        while find_subslice(&buf, b"\r\n").is_none() {
            let n = stream
                .read(&mut tmp)
                .map_err(|e| format!("reading chunk size: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunked body".into());
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > 16 * 1024 {
                return Err("oversized chunk size line".into());
            }
        }
        let crlf = find_subslice(&buf, b"\r\n").unwrap();
        let line = std::str::from_utf8(&buf[..crlf]).map_err(|_| "bad chunk size".to_string())?;
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let chunk_len =
            usize::from_str_radix(hex_part, 16).map_err(|_| "invalid chunk size".to_string())?;
        buf.drain(..crlf + 2);
        if chunk_len == 0 {
            break;
        }
        if out.len() + chunk_len > max_len {
            return Err("chunked request body exceeds limit".into());
        }
        while buf.len() < chunk_len + 2 {
            let n = stream
                .read(&mut tmp)
                .map_err(|e| format!("reading chunk data: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunk data".into());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&buf[..chunk_len]);
        if &buf[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err("missing CRLF after chunk".into());
        }
        buf.drain(..chunk_len + 2);
    }
    Ok(out)
}

/// Extract `(route_name, upstream_target, normalized_path)` or return `None` if invalid/traversing.
fn split_route_and_target(target: &str) -> Option<(String, String, String)> {
    if !target.starts_with('/') {
        return None;
    }
    let (path_part, query_part) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    if path_part.contains('\0') || path_part.contains('\\') {
        return None;
    }
    let trimmed = path_part.trim_start_matches('/');
    let (route_name, raw_rest) = match trimmed.split_once('/') {
        Some((r, rest)) => (r, format!("/{rest}")),
        None => (trimmed, "/".to_string()),
    };
    if route_name.is_empty() || route_name == "." || route_name == ".." {
        return None;
    }
    let decoded_lower = raw_rest.to_ascii_lowercase();
    if decoded_lower.contains("%2e%2e") {
        return None;
    }
    for seg in raw_rest.split('/') {
        if seg == ".." || seg == "." && raw_rest != "/" {
            return None;
        }
    }
    let upstream_target = match query_part {
        Some(q) => format!("{raw_rest}?{q}"),
        None => raw_rest.clone(),
    };
    Some((route_name.to_string(), upstream_target, raw_rest))
}

/// Constant-time verification that at least one candidate `org_guard_*` token
/// inside headers or query string matches `expected_handle`.
fn request_carries_handle(req: &ParsedHttpRequest, expected_handle: &str) -> bool {
    let expected = expected_handle.as_bytes();
    let mut matched = 0u8;

    let mut check_str = |s: &str| {
        for (idx, _) in s.match_indices(SECRET_HANDLE_PREFIX) {
            let candidate: String = s[idx..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if candidate.len() == expected.len() && bool::from(candidate.as_bytes().ct_eq(expected))
            {
                matched |= 1;
            }
        }
    };

    for (_, v) in &req.headers {
        check_str(v);
    }
    if let Some((_, query)) = req.target.split_once('?') {
        check_str(query);
    }

    matched == 1
}

enum UpstreamIo {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for UpstreamIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for UpstreamIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

fn connect_upstream(
    origin: &ParsedOrigin,
    tls_config: &Arc<ClientConfig>,
) -> Result<UpstreamIo, GuardError> {
    let addr = origin.socket_addr_str();
    let tcp = TcpStream::connect(&addr)
        .map_err(|e| GuardError::Proxy(format!("connect upstream {addr}: {e}")))?;
    let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));

    match origin.scheme {
        Scheme::Http => Ok(UpstreamIo::Plain(tcp)),
        Scheme::Https => {
            let server_name = rustls::pki_types::ServerName::try_from(origin.host.clone())
                .map_err(|_| GuardError::Proxy(format!("invalid TLS host '{}'", origin.host)))?;
            let conn = ClientConnection::new(Arc::clone(tls_config), server_name)
                .map_err(|e| GuardError::Proxy(format!("TLS handshake init: {e}")))?;
            Ok(UpstreamIo::Tls(Box::new(StreamOwned::new(conn, tcp))))
        }
    }
}

/// Shared rustls `ClientConfig` backed by `webpki-roots`.
pub fn build_tls_config() -> Result<Arc<ClientConfig>, GuardError> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let tls_config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| GuardError::Crypto(format!("initializing TLS config: {e}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(tls_config))
}

/// Scrubbed response from a single direct daemon-brokered upstream request.
#[derive(Debug, Clone)]
pub struct DirectResponse {
    pub status_code: u16,
    pub body: Vec<u8>,
    pub redactions: usize,
}

/// Execute one direct, no-redirect HTTP/HTTPS request to `upstream`, injecting
/// `real_secret` purely in Rust memory and scrubbing echoed secrets from the body.
pub fn execute_direct_request(
    upstream: &ParsedOrigin,
    real_secret: &str,
    method: &str,
    target_path: &str,
    headers: &[(String, String)],
    body: &[u8],
    tls_config: &Arc<ClientConfig>,
) -> Result<DirectResponse, GuardError> {
    if !target_path.starts_with('/')
        || target_path.contains('\0')
        || target_path.contains('\\')
        || target_path.to_ascii_lowercase().contains("%2e%2e")
        || target_path.split('?').next().unwrap_or("").split('/').any(|s| s == "..")
    {
        return Err(GuardError::InvalidInput(format!(
            "unsafe request path '{target_path}'"
        )));
    }
    let clean_method = method.trim().to_ascii_uppercase();
    if clean_method.is_empty() || !clean_method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(GuardError::InvalidInput(format!(
            "invalid HTTP method '{method}'"
        )));
    }

    let mut wire = Zeroizing::new(Vec::with_capacity(512 + body.len()));
    wire.extend_from_slice(clean_method.as_bytes());
    wire.push(b' ');
    wire.extend_from_slice(target_path.as_bytes());
    wire.extend_from_slice(b" HTTP/1.1\r\n");
    wire.extend_from_slice(b"Host: ");
    wire.extend_from_slice(upstream.host_header().as_bytes());
    wire.extend_from_slice(b"\r\n");

    let mut has_auth_hdr = false;
    for (name, val) in headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("keep-alive")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("te")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("x-api-key")
            || name.eq_ignore_ascii_case("x-goog-api-key")
        {
            has_auth_hdr = true;
        }
        wire.extend_from_slice(name.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(val.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }

    if !has_auth_hdr {
        if upstream.host.contains("anthropic") {
            wire.extend_from_slice(b"x-api-key: ");
            wire.extend_from_slice(real_secret.as_bytes());
            wire.extend_from_slice(b"\r\n");
        } else {
            wire.extend_from_slice(b"Authorization: Bearer ");
            wire.extend_from_slice(real_secret.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
    }

    if !body.is_empty() {
        wire.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    wire.extend_from_slice(b"Connection: close\r\n\r\n");
    if !body.is_empty() {
        wire.extend_from_slice(body);
    }

    let mut upstream_io = connect_upstream(upstream, tls_config)?;
    upstream_io
        .write_all(&wire)
        .map_err(|e| GuardError::Proxy(format!("writing to upstream: {e}")))?;
    upstream_io
        .flush()
        .map_err(|e| GuardError::Proxy(format!("flushing upstream: {e}")))?;
    drop(wire);

    let mut out_body = Vec::new();
    let (status_code, redactions) =
        relay_and_scrub_response(&mut upstream_io, &mut out_body, &clean_method, real_secret, false)?;
    Ok(DirectResponse {
        status_code,
        body: out_body,
        redactions,
    })
}

fn forward_to_upstream(
    client: &mut TcpStream,
    req: &ParsedHttpRequest,
    route: &ProxyRouteConfig,
    upstream_target: &str,
    tls_config: &Arc<ClientConfig>,
) -> Result<(u16, usize), GuardError> {
    let swapped_target = upstream_target.replace(route.handle.as_str(), route.real_secret.as_str());

    let mut wire = Zeroizing::new(Vec::with_capacity(512 + req.body.len()));
    wire.extend_from_slice(req.method.as_bytes());
    wire.push(b' ');
    wire.extend_from_slice(swapped_target.as_bytes());
    wire.extend_from_slice(b" HTTP/1.1\r\n");
    wire.extend_from_slice(b"Host: ");
    wire.extend_from_slice(route.upstream.host_header().as_bytes());
    wire.extend_from_slice(b"\r\n");

    for (name, val) in &req.headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("keep-alive")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("te")
        {
            continue;
        }
        let injected = val.replace(route.handle.as_str(), route.real_secret.as_str());
        wire.extend_from_slice(name.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(injected.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }

    if !req.body.is_empty() {
        wire.extend_from_slice(format!("Content-Length: {}\r\n", req.body.len()).as_bytes());
    }
    wire.extend_from_slice(b"Connection: close\r\n\r\n");
    if !req.body.is_empty() {
        wire.extend_from_slice(&req.body);
    }

    let mut upstream = connect_upstream(&route.upstream, tls_config)?;
    upstream
        .write_all(&wire)
        .map_err(|e| GuardError::Proxy(format!("writing to upstream: {e}")))?;
    upstream
        .flush()
        .map_err(|e| GuardError::Proxy(format!("flushing upstream: {e}")))?;
    drop(wire);

    relay_and_scrub_response(&mut upstream, client, &req.method, &route.real_secret, true)
}

fn relay_and_scrub_response(
    upstream: &mut UpstreamIo,
    client: &mut impl Write,
    req_method: &str,
    real_secret: &str,
    write_headers: bool,
) -> Result<(u16, usize), GuardError> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let head_end;
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            head_end = pos;
            break;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(GuardError::Proxy("upstream response headers exceed 64 KiB".into()));
        }
        let n = upstream
            .read(&mut tmp)
            .map_err(|e| GuardError::Proxy(format!("reading upstream response: {e}")))?;
        if n == 0 {
            return Err(GuardError::Proxy("upstream closed connection before headers".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    let mut hdr_redactions = 0usize;
    let mut out_head = String::new();
    if !real_secret.is_empty() && status_line.contains(real_secret) {
        hdr_redactions += status_line.matches(real_secret).count();
        out_head.push_str(&status_line.replace(real_secret, REDACTED_MARKER));
    } else {
        out_head.push_str(status_line);
    }
    out_head.push_str("\r\n");

    let mut content_length: Option<usize> = None;
    let mut chunked = false;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().ok();
                continue;
            }
            if key.eq_ignore_ascii_case("transfer-encoding") {
                if val.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
                continue;
            }
            if key.eq_ignore_ascii_case("connection") || key.eq_ignore_ascii_case("keep-alive") {
                continue;
            }
            out_head.push_str(key);
            out_head.push_str(": ");
            if !real_secret.is_empty() && val.contains(real_secret) {
                hdr_redactions += val.matches(real_secret).count();
                out_head.push_str(&val.replace(real_secret, REDACTED_MARKER));
            } else {
                out_head.push_str(val);
            }
            out_head.push_str("\r\n");
        }
    }
    out_head.push_str("Connection: close\r\n\r\n");
    if write_headers {
        client.write_all(out_head.as_bytes())?;
    }

    let body_prefix = buf[head_end + 4..].to_vec();
    let no_body = req_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status_code)
        || status_code == 204
        || status_code == 304;

    if no_body {
        client.flush()?;
        return Ok((status_code, hdr_redactions));
    }

    let mut body_scrubber = SecretScrubber::new(real_secret);
    if chunked {
        relay_chunked_response_body(upstream, client, body_prefix, &mut body_scrubber)?;
    } else if let Some(len) = content_length {
        let mut remaining = len;
        if !body_prefix.is_empty() {
            let take = body_prefix.len().min(remaining);
            let scrubbed = body_scrubber.push(&body_prefix[..take]);
            if !scrubbed.is_empty() {
                client.write_all(&scrubbed)?;
            }
            remaining -= take;
        }
        while remaining > 0 {
            let want = remaining.min(tmp.len());
            let n = upstream.read(&mut tmp[..want]).unwrap_or(0);
            if n == 0 {
                break;
            }
            let scrubbed = body_scrubber.push(&tmp[..n]);
            if !scrubbed.is_empty() {
                client.write_all(&scrubbed)?;
            }
            remaining -= n;
        }
    } else {
        if !body_prefix.is_empty() {
            let scrubbed = body_scrubber.push(&body_prefix);
            if !scrubbed.is_empty() {
                client.write_all(&scrubbed)?;
            }
        }
        loop {
            match upstream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    let scrubbed = body_scrubber.push(&tmp[..n]);
                    if !scrubbed.is_empty() {
                        client.write_all(&scrubbed)?;
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => break,
                Err(_) => break,
            }
        }
    }

    let (tail_body, body_redactions) = body_scrubber.finish();
    if !tail_body.is_empty() {
        client.write_all(&tail_body)?;
    }
    client.flush()?;
    Ok((status_code, hdr_redactions + body_redactions))
}

fn relay_chunked_response_body(
    upstream: &mut UpstreamIo,
    client: &mut impl Write,
    mut buf: Vec<u8>,
    scrubber: &mut SecretScrubber,
) -> Result<(), GuardError> {
    let mut tmp = [0u8; 4096];
    loop {
        while find_subslice(&buf, b"\r\n").is_none() {
            let n = upstream.read(&mut tmp)?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let crlf = find_subslice(&buf, b"\r\n").unwrap();
        let line = String::from_utf8_lossy(&buf[..crlf]).into_owned();
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| GuardError::Proxy("invalid upstream chunk size".into()))?;
        buf.drain(..crlf + 2);
        if chunk_len == 0 {
            break;
        }
        while buf.len() < chunk_len + 2 {
            let n = upstream.read(&mut tmp)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let avail = buf.len().min(chunk_len);
        let scrubbed = scrubber.push(&buf[..avail]);
        if !scrubbed.is_empty() {
            client.write_all(&scrubbed)?;
        }
        let consume = buf.len().min(chunk_len + 2);
        buf.drain(..consume);
    }
    Ok(())
}
