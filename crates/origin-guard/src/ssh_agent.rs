// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust deterministic OpenSSH `ssh-agent` (`SubkeyDomain::Ssh`) server.
//!
//! Derives a domain-separated Ed25519 keypair from `UnlockedIdentity` and
//! serves `SSH_AGENTC_REQUEST_IDENTITIES` (`11`) and
//! `SSH_AGENTC_SIGN_REQUEST` (`13`) over a `0600` Unix domain socket.
//! Foreign key injection (`ADD_IDENTITY`, `REMOVE_IDENTITY`, extensions) is
//! strictly refused (`SSH_AGENT_FAILURE = 5`).

#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::Engine as _;
use origin_crypto_sdk::signing::classical::Ed25519Signer;
use origin_identity::{SubkeyDomain, UnlockedIdentity};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::peer::{inspect_unix_peer, PeerInfo};
use crate::GuardError;

pub const SSH_AGENT_SOCKET_NAME: &str = "ssh-agent.sock";
const MAX_SSH_AGENT_FRAME_BYTES: usize = 256 * 1024;

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

/// Deterministic Ed25519 SSH identity derived from `SubkeyDomain::Ssh`.
#[derive(Clone)]
pub struct SshIdentityKey {
    signer: Ed25519Signer,
    comment: String,
    authorized_line: String,
}

impl std::fmt::Debug for SshIdentityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshIdentityKey")
            .field("comment", &self.comment)
            .field("authorized_line", &self.authorized_line)
            .finish()
    }
}

impl SshIdentityKey {
    /// Derive a deterministic `ssh-ed25519` keypair from `UnlockedIdentity` under `SubkeyDomain::Ssh`.
    pub fn from_identity(id: &UnlockedIdentity) -> Result<Self, GuardError> {
        let seed = Zeroizing::new(
            id.derive_domain_seed(SubkeyDomain::Ssh)
                .map_err(|e| GuardError::Crypto(format!("SSH domain derivation failed: {e}")))?,
        );
        let signer = Ed25519Signer::from_seed(&seed);
        let fp_hex = hex::encode(id.fingerprint());
        let comment = format!("origin:{}", &fp_hex[..16]);

        let mut blob = Vec::with_capacity(64);
        push_ssh_string(&mut blob, b"ssh-ed25519");
        push_ssh_string(&mut blob, &signer.public_key());
        let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
        let authorized_line = format!("ssh-ed25519 {b64} {comment}");

        Ok(Self {
            signer,
            comment,
            authorized_line,
        })
    }

    /// Public OpenSSH wire key blob: `ssh_string("ssh-ed25519") || ssh_string(pk32)`.
    pub fn key_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        push_ssh_string(&mut out, b"ssh-ed25519");
        push_ssh_string(&mut out, &self.signer.public_key());
        out
    }

    /// Raw 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signer.public_key()
    }

    /// Canonical key comment (`origin:<16-hex-fp-prefix>`).
    pub fn comment(&self) -> &str {
        &self.comment
    }

    /// OpenSSH `authorized_keys` / `ssh-add -L` public line.
    pub fn authorized_keys_line(&self) -> &str {
        &self.authorized_line
    }

    /// Sign `data` and encode as OpenSSH signature blob:
    /// `ssh_string("ssh-ed25519") || ssh_string(sig64)`.
    pub fn sign_ssh(&self, data: &[u8]) -> Vec<u8> {
        let sig = self.signer.sign(data);
        let mut out = Vec::with_capacity(96);
        push_ssh_string(&mut out, b"ssh-ed25519");
        push_ssh_string(&mut out, &sig);
        out
    }
}

pub fn push_ssh_string(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn take_ssh_string<'a>(cur: &mut &'a [u8]) -> Option<&'a [u8]> {
    if cur.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]) as usize;
    *cur = &cur[4..];
    if cur.len() < len {
        return None;
    }
    let (head, rest) = cur.split_at(len);
    *cur = rest;
    Some(head)
}

fn take_u32(cur: &mut &[u8]) -> Option<u32> {
    if cur.len() < 4 {
        return None;
    }
    let val = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Some(val)
}

/// Metadata passed to a signing authorizer when a local process asks `ssh-agent` to sign.
#[derive(Debug, Clone)]
pub struct SshSignContext {
    pub peer: PeerInfo,
    pub data_len: usize,
    pub data_blake3_hex: String,
    pub comment: String,
}

/// Callback deciding whether a specific SSH signature request should proceed.
pub type SshAuthorizer = Arc<dyn Fn(&SshSignContext) -> bool + Send + Sync>;

/// Handle one decoded OpenSSH agent request frame (`[msg_type | payload...]`)
/// and return the encoded response frame (`[resp_type | payload...]`).
pub fn handle_agent_packet(key: &SshIdentityKey, packet: &[u8]) -> Vec<u8> {
    handle_agent_packet_with_peer(key, packet, &PeerInfo::default(), None)
}

/// Handle one decoded OpenSSH agent request frame with `peer` metadata and an
/// optional synchronous human/policy authorizer callback invoked before signing.
pub fn handle_agent_packet_with_peer(
    key: &SshIdentityKey,
    packet: &[u8],
    peer: &PeerInfo,
    authorizer: Option<&SshAuthorizer>,
) -> Vec<u8> {
    let Some((&msg_type, mut body)) = packet.split_first() else {
        return vec![SSH_AGENT_FAILURE];
    };

    match msg_type {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            if !body.is_empty() {
                return vec![SSH_AGENT_FAILURE];
            }
            let blob = key.key_blob();
            let mut out = Vec::with_capacity(16 + blob.len() + key.comment().len());
            out.push(SSH_AGENT_IDENTITIES_ANSWER);
            out.extend_from_slice(&1u32.to_be_bytes());
            push_ssh_string(&mut out, &blob);
            push_ssh_string(&mut out, key.comment().as_bytes());
            out
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let Some(req_blob) = take_ssh_string(&mut body) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Some(data) = take_ssh_string(&mut body) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Some(_flags) = take_u32(&mut body) else {
                return vec![SSH_AGENT_FAILURE];
            };
            if !body.is_empty() {
                return vec![SSH_AGENT_FAILURE];
            }

            let expected_blob = key.key_blob();
            let same_len = req_blob.len() == expected_blob.len();
            if !same_len || !bool::from(req_blob.ct_eq(&expected_blob)) {
                return vec![SSH_AGENT_FAILURE];
            }

            if let Some(auth) = authorizer {
                let ctx = SshSignContext {
                    peer: peer.clone(),
                    data_len: data.len(),
                    data_blake3_hex: hex::encode(blake3::hash(data).as_bytes()),
                    comment: key.comment().to_string(),
                };
                if !auth(&ctx) {
                    return vec![SSH_AGENT_FAILURE];
                }
            }

            let sig_blob = key.sign_ssh(data);
            let mut out = Vec::with_capacity(8 + sig_blob.len());
            out.push(SSH_AGENT_SIGN_RESPONSE);
            push_ssh_string(&mut out, &sig_blob);
            out
        }
        _ => vec![SSH_AGENT_FAILURE],
    }
}

/// Read one OpenSSH wire frame (`u32 be length || payload`). Returns `Ok(None)` on clean EOF.
pub fn read_agent_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, GuardError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(GuardError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_SSH_AGENT_FRAME_BYTES {
        return Err(GuardError::InvalidInput(format!(
            "invalid SSH agent frame length {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Write one OpenSSH wire frame (`u32 be length || payload`).
pub fn write_agent_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), GuardError> {
    if payload.is_empty() || payload.len() > MAX_SSH_AGENT_FRAME_BYTES {
        return Err(GuardError::InvalidInput(format!(
            "invalid outbound SSH agent frame length {}",
            payload.len()
        )));
    }
    let len = u32::try_from(payload.len()).map_err(|_| {
        GuardError::InvalidInput("SSH agent frame exceeds u32 length".into())
    })?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

#[cfg(unix)]
mod unix_server {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    use super::*;

    const MAX_SSH_WORKERS: usize = 16;

    /// Running pure-Rust OpenSSH `ssh-agent` Unix domain socket server.
    pub struct RunningSshAgent {
        socket_path: PathBuf,
        authorized_line: String,
        stop: Arc<AtomicBool>,
        running: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl RunningSshAgent {
        /// Bind `socket_path` (`0600`) and serve OpenSSH agent requests directly until stopped.
        pub fn start(socket_path: &Path, key: SshIdentityKey) -> Result<Self, GuardError> {
            start_inner(socket_path, key, None)
        }

        /// Bind `socket_path` (`0600`) and gate every `SSH_AGENTC_SIGN_REQUEST`
        /// through kernel `SO_PEERCRED` inspection + `authorizer`.
        pub fn start_with_authorizer(
            socket_path: &Path,
            key: SshIdentityKey,
            authorizer: SshAuthorizer,
        ) -> Result<Self, GuardError> {
            start_inner(socket_path, key, Some(authorizer))
        }

        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        pub fn authorized_keys_line(&self) -> &str {
            &self.authorized_line
        }

        pub fn is_running(&self) -> bool {
            self.running.load(Ordering::Acquire) && !self.stop.load(Ordering::Acquire)
        }

        pub fn stop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
            let _ = fs::remove_file(&self.socket_path);
        }
    }

    fn start_inner(
        socket_path: &Path,
        key: SshIdentityKey,
        authorizer: Option<SshAuthorizer>,
    ) -> Result<RunningSshAgent, GuardError> {
        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        if socket_path.exists() {
            let _ = fs::remove_file(socket_path);
        }

        let listener = UnixListener::bind(socket_path)?;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(true));
        let workers = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let running_bg = Arc::clone(&running);
        let workers_bg = Arc::clone(&workers);
        let authorized_line = key.authorized_keys_line().to_string();

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if workers_bg.load(Ordering::Acquire) >= MAX_SSH_WORKERS {
                            drop(stream);
                            continue;
                        }
                        workers_bg.fetch_add(1, Ordering::AcqRel);
                        let key_c = key.clone();
                        let auth_c = authorizer.clone();
                        let workers_c = Arc::clone(&workers_bg);
                        thread::spawn(move || {
                            serve_client(stream, &key_c, auth_c.as_ref());
                            workers_c.fetch_sub(1, Ordering::AcqRel);
                        });
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
            running_bg.store(false, Ordering::Release);
        });

        Ok(RunningSshAgent {
            socket_path: socket_path.to_path_buf(),
            authorized_line,
            stop,
            running,
            handle: Some(handle),
        })
    }

    impl Drop for RunningSshAgent {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn serve_client(
        mut stream: UnixStream,
        key: &SshIdentityKey,
        authorizer: Option<&SshAuthorizer>,
    ) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(90)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let peer = inspect_unix_peer(&stream);
        while let Ok(Some(packet)) = read_agent_frame(&mut stream) {
            let resp = handle_agent_packet_with_peer(key, &packet, &peer, authorizer);
            if write_agent_frame(&mut stream, &resp).is_err() {
                break;
            }
        }
    }
}

#[cfg(not(unix))]
mod unix_server {
    use super::*;

    pub struct RunningSshAgent {
        socket_path: PathBuf,
        authorized_line: String,
    }

    impl RunningSshAgent {
        pub fn start(_socket_path: &Path, _key: SshIdentityKey) -> Result<Self, GuardError> {
            Err(GuardError::Vault(
                "OpenSSH Unix socket agent requires a Unix OS".into(),
            ))
        }

        pub fn start_with_authorizer(
            _socket_path: &Path,
            _key: SshIdentityKey,
            _authorizer: SshAuthorizer,
        ) -> Result<Self, GuardError> {
            Err(GuardError::Vault(
                "OpenSSH Unix socket agent requires a Unix OS".into(),
            ))
        }

        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        pub fn authorized_keys_line(&self) -> &str {
            &self.authorized_line
        }

        pub fn is_running(&self) -> bool {
            false
        }

        pub fn stop(&mut self) {}
    }
}

pub use unix_server::RunningSshAgent;
