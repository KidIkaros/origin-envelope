// SPDX-License-Identifier: Apache-2.0

//! `OACP-1` local session daemon holding unlocked keys strictly in zeroized RAM
//! behind a `0600` Unix domain socket (`$ORIGIN_HOME/agent.sock`).
//!
//! Neither the master seed nor raw secrets ever cross `agent.sock`. Untrusted
//! callers (MCP servers, harness wrappers, GUI clients) receive only bounded
//! proxy routes, dummy handles, or scrubbed HTTP responses.

mod protocol;
#[cfg(unix)]
mod runtime;
#[cfg(unix)]
mod server;

pub use protocol::{
    compute_human_approval_mac, socket_path, AccountInfo, AgentTelemetryEvent,
    AgentTelemetrySummary, ApprovalDecision, BrokerHttpResponse, DaemonEvent, DaemonOptions,
    PendingApproval, PingInfo, ProxyRouteMeta, SecretMetadata, StartedProxySession,
    StoppedProxySession, VallumKeyInfo, DAEMON_SOCKET_NAME,
};

#[cfg(unix)]
pub use server::{run_daemon_loop, run_daemon_loop_with_options, DaemonClient};

#[cfg(not(unix))]
mod stub {
    use super::protocol::DaemonOptions;
    use crate::GuardError;
    use std::path::Path;

    pub fn run_daemon_loop(
        _home: &Path,
        _master_seed: [u8; 32],
        _ttl_secs: u64,
        _on_ready: impl FnOnce(&Path),
    ) -> Result<(), GuardError> {
        Err(GuardError::Vault(
            "OACP-1 Unix socket session daemon requires a Unix OS".into(),
        ))
    }

    pub fn run_daemon_loop_with_options(
        _home: &Path,
        _master_seed: [u8; 32],
        _ttl_secs: u64,
        _options: DaemonOptions,
        _on_ready: impl FnOnce(&Path),
    ) -> Result<(), GuardError> {
        Err(GuardError::Vault(
            "OACP-1 Unix socket session daemon requires a Unix OS".into(),
        ))
    }

    pub use super::protocol::{AgentTelemetryEvent, AgentTelemetrySummary};
    pub struct DaemonClient;
    impl DaemonClient {
        pub fn connect(_home: &Path) -> Result<Self, GuardError> {
            Err(GuardError::Vault(
                "session daemon unsupported on non-Unix".into(),
            ))
        }
        pub fn is_unlocked(_home: &Path) -> bool {
            false
        }
        pub fn presence_ping(&self) -> Result<(), GuardError> {
            Ok(())
        }
        pub fn record_agent_telemetry(
            &self,
            _ev: &AgentTelemetryEvent<'_>,
        ) -> Result<(), GuardError> {
            Ok(())
        }
        pub fn list_agent_stats(&self) -> Result<Vec<AgentTelemetrySummary>, GuardError> {
            Ok(Vec::new())
        }
    }
}

#[cfg(not(unix))]
pub use stub::{run_daemon_loop, run_daemon_loop_with_options, DaemonClient};
