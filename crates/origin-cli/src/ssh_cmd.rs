// SPDX-License-Identifier: Apache-2.0

//! Deterministic OpenSSH `ssh-ed25519` identity and pure-Rust `ssh-agent`
//! (`SubkeyDomain::Ssh`).

use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use origin_guard::ssh_agent::{RunningSshAgent, SshIdentityKey, SSH_AGENT_SOCKET_NAME};
use origin_identity_fs::default_home_dir;

use crate::bundle::{unlock_home_identity, CliError};

/// Print your deterministic `ssh-ed25519` public key (`authorized_keys` format).
pub fn cmd_ssh_pubkey(passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let id = unlock_home_identity(passphrase_file)?;
    let key = SshIdentityKey::from_identity(&id)?;
    println!("{}", key.authorized_keys_line());
    Ok(())
}

/// Start a pure-Rust `0600` Unix domain socket `ssh-agent` backed by `SubkeyDomain::Ssh`.
pub fn cmd_ssh_agent(
    socket_override: Option<&Path>,
    passphrase_file: Option<&Path>,
) -> Result<(), CliError> {
    let home = default_home_dir()?;
    let sock_path = match socket_override {
        Some(p) => p.to_path_buf(),
        None => home.join(SSH_AGENT_SOCKET_NAME),
    };
    let id = unlock_home_identity(passphrase_file)?;
    let key = SshIdentityKey::from_identity(&id)?;
    let agent = RunningSshAgent::start(&sock_path, key)?;

    println!("Origin SSH agent listening (press Ctrl-C to stop):");
    println!("  export SSH_AUTH_SOCK=\"{}\"", agent.socket_path().display());
    println!("  pubkey: {}", agent.authorized_keys_line());
    let _ = io::stdout().flush();

    while agent.is_running() {
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}
