// SPDX-License-Identifier: Apache-2.0

//! Shared application-layer use cases across `origin-cli`, `origin-guard`,
//! and `origin-shield`.

#![forbid(unsafe_code)]

pub mod backup;
pub mod bitwarden;
pub mod bundle;
pub mod engines;
pub mod harness;
pub mod ocra;

pub use origin_identity_fs::write_file_atomic;

pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
