// SPDX-License-Identifier: Apache-2.0

//! Unix socket peer credential (`SO_PEERCRED`) inspection and suspend-aware
//! `CLOCK_BOOTTIME` clock helpers (`#![forbid(unsafe_code)]`).

use serde::{Deserialize, Serialize};

/// Process identity captured from the OS kernel (`SO_PEERCRED`) across a
/// local Unix domain socket connection.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
}

/// Inspect the connecting peer process (`pid`, `uid`, `gid`, `/proc/<pid>/exe`,
/// `/proc/<pid>/cmdline`) via `SO_PEERCRED` on Linux.
#[cfg(unix)]
pub fn inspect_unix_peer(stream: &std::os::unix::net::UnixStream) -> PeerInfo {
    #[cfg(target_os = "linux")]
    {
        let Ok(cred) = rustix::net::sockopt::socket_peercred(stream) else {
            return PeerInfo::default();
        };
        let pid_raw = cred.pid.as_raw_nonzero().get();
        let pid = u32::try_from(pid_raw).ok();
        let uid = Some(cred.uid.as_raw());
        let gid = Some(cred.gid.as_raw());
        let (exe, cmdline) = if let Some(p) = pid {
            read_proc_metadata(p)
        } else {
            (None, None)
        };
        PeerInfo {
            pid,
            uid,
            gid,
            exe,
            cmdline,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        PeerInfo::default()
    }
}

#[cfg(not(unix))]
pub fn inspect_unix_peer() -> PeerInfo {
    PeerInfo::default()
}

#[cfg(target_os = "linux")]
fn read_proc_metadata(pid: u32) -> (Option<String>, Option<String>) {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.display().to_string());
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok().and_then(|raw| {
        if raw.is_empty() {
            return None;
        }
        let cleaned: Vec<String> = raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        if cleaned.is_empty() {
            return None;
        }
        let mut joined = cleaned.join(" ");
        if joined.len() > 160 {
            joined.truncate(160);
            joined.push_str("...");
        }
        Some(joined)
    });
    (exe, cmdline)
}

/// Suspend-aware monotonic clock in whole seconds (`CLOCK_BOOTTIME` on Linux).
///
/// Unlike `CLOCK_MONOTONIC`, `CLOCK_BOOTTIME` continues advancing while a
/// laptop is suspended/sleeping, preventing session TTLs from staying active
/// across lid-close events.
pub fn boottime_secs() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let ts = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        ts.tv_sec.max(0) as u64
    }
    #[cfg(not(target_os = "linux"))]
    {
        crate::now_unix_secs()
    }
}
