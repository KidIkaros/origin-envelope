// SPDX-License-Identifier: Apache-2.0

//! `origin-guard` — Zero-server AI agent credential firewall.
//!
//! Built over Layer 1 (`origin-crypto-sdk`, `origin-identity`,
//! `origin-envelope`, `origin-policy`) to keep real secrets out of AI agent
//! environments, `.env` files, and LLM context windows while enforcing
//! bounded, offline-verifiable post-quantum signed Grants and tamper-evident
//! notarized audit logs.

#![forbid(unsafe_code)]

use std::fmt;

pub mod audit;
pub mod daemon;
pub mod grant;
pub mod hook;
pub mod hygiene;
pub mod mcp;
pub mod peer;
pub mod proxy;
pub mod ssh_agent;
pub mod vault;

/// Prefix marking opaque placeholder tokens handed to guarded agents.
pub const SECRET_HANDLE_PREFIX: &str = "org_guard_";
/// Marker substituted when an upstream response echoes a guarded secret.
pub const REDACTED_MARKER: &str = "[REDACTED_BY_ORIGIN_GUARD]";
/// Maximum HTTP header block size accepted by the loopback proxy (64 KiB).
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Maximum HTTP request body size buffered/forwarded by the proxy (16 MiB).
pub const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Default ephemeral Grant lifetime (30 minutes).
pub const DEFAULT_TTL_SECS: u64 = 30 * 60;
/// Maximum un-overridden Grant lifetime (24 hours).
pub const MAX_TTL_SECS: u64 = 24 * 60 * 60;

/// Unified error type for `origin-guard`.
#[derive(Debug)]
pub enum GuardError {
    InvalidInput(String),
    Vault(String),
    Crypto(String),
    Signature(String),
    GrantExpired { expires_at: u64, now: u64 },
    RateLimited { secret_name: String, retry_after_secs: u64 },
    Proxy(String),
    Io(std::io::Error),
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::Vault(msg) => write!(f, "secret vault error: {msg}"),
            Self::Crypto(msg) => write!(f, "cryptographic error: {msg}"),
            Self::Signature(msg) => write!(f, "signature verification failed: {msg}"),
            Self::GrantExpired { expires_at, now } => write!(
                f,
                "grant expired at unix {expires_at} (current time {now})"
            ),
            Self::RateLimited {
                secret_name,
                retry_after_secs,
            } => write!(
                f,
                "rate limit exceeded for secret '{secret_name}' (retry_after_secs={retry_after_secs})"
            ),
            Self::Proxy(msg) => write!(f, "proxy error: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for GuardError {}

impl From<std::io::Error> for GuardError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Current UNIX timestamp in whole seconds.
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
