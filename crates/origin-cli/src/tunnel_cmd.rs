// SPDX-License-Identifier: Apache-2.0

//! `origin tunnel` — provision native Vallum peer keys from the vault's
//! deterministic `SubkeyDomain::Vallum` seed (ADR-0055 custody bridge).
//!
//! The derivation happens inside the running Origin Guard daemon: the seed
//! never touches disk, never crosses the IPC boundary, and is piped directly
//! into `vallum keygen --seed-stdin`, so vallum remains the sole writer of its
//! own key-file format. This command is the human operator's provisioning
//! entry point — the output is a real vallum key file plus the public peer
//! line enrolment consumes.

use std::path::Path;

use origin_guard::daemon::DaemonClient;

use crate::bundle::CliError;
use origin_identity_fs::default_home_dir;

/// Provision a deterministic vallum peer key through the daemon's custody
/// pipeline (ADR-0055). Requires an unlocked daemon session.
pub fn cmd_tunnel_keygen(output: &Path, signing: bool, json_out: bool) -> Result<(), CliError> {
    let home = default_home_dir()?;
    let client = DaemonClient::connect(&home).map_err(|_| {
        CliError::err(
            "vault session is locked — unlock in Origin Shield or run `origin unlock` first"
                .to_string(),
        )
    })?;
    let info = client
        .provision_vallum_key(&output.display().to_string(), signing)
        .map_err(|e| CliError::err(format!("provisioning vallum key: {e}")))?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "format": "origin-vallum-peer-v2",
                "output": info.output,
                "public_line": info.public_line,
                "suite": info.suite,
                "signing": info.signing,
                "custody": "daemon-derived deterministic seed (ADR-0055); key file written by vallum itself",
            }))
            .map_err(|e| CliError::err(e.to_string()))?
        );
    } else {
        println!("Vallum peer key provisioned (deterministic vault custody, ADR-0055):");
        println!("  key file:  {}", info.output);
        println!("  suite:     {:#06x}", info.suite);
        println!("  public:    {}", info.public_line);
        println!();
        println!("Enrol with:  vallum join <ticket> --key {}", info.output);
    }
    Ok(())
}
