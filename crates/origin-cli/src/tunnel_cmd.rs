// SPDX-License-Identifier: Apache-2.0

//! `origin tunnel` bridge commands deriving domain-isolated (`SubkeyDomain::Vallum`)
//! Suite `0x0004` (`X25519 + sntrup761 + HQC-128`) peer bundles for Vallum tunnels.

use std::path::Path;

use base64::Engine as _;
use origin_envelope::RecipientPublicKey;
use origin_identity::SubkeyDomain;
use serde::Serialize;

use crate::bundle::{unlock_home_identity, CliError};

#[derive(Serialize)]
struct VallumPeerBundle {
    format: &'static str,
    domain: String,
    suite: &'static str,
    suite_hex: &'static str,
    fingerprint_hex: String,
    oip1_service_hash: String,
    key_id_hex: String,
    kem_pk_b64: String,
    ed25519_pk_b64: String,
    falcon1024_pk_b64: String,
}

/// Derive a deterministic Suite `0x0004` peer identity bundle for `vallum`.
pub fn cmd_tunnel_keygen(json_out: bool, passphrase_file: Option<&Path>) -> Result<(), CliError> {
    let id = unlock_home_identity(passphrase_file)?;
    let fp_hex = hex::encode(id.fingerprint());
    let acct = id.derive_account()?;
    let oip1_service_hash = acct.service_hash_hex();
    let kem = id.derive_kem_keys(SubkeyDomain::Vallum)?;
    let sig = id.derive_signing_keys(SubkeyDomain::Vallum)?;

    let recip = RecipientPublicKey::X25519NtruHqc(kem.suite_0004_pk.clone());
    let key_id_hex = hex::encode(recip.key_id());

    let b64 = base64::engine::general_purpose::STANDARD;
    let kem_bytes = recip.to_wire_bytes();
    let bundle = VallumPeerBundle {
        format: "origin-vallum-peer-v1",
        domain: SubkeyDomain::Vallum.as_label(),
        suite: "x25519+sntrup761+hqc-128",
        suite_hex: "0x0004",
        fingerprint_hex: fp_hex.clone(),
        oip1_service_hash,
        key_id_hex: key_id_hex.clone(),
        kem_pk_b64: b64.encode(&kem_bytes),
        ed25519_pk_b64: b64.encode(sig.hybrid.ed25519_pk().to_bytes()),
        falcon1024_pk_b64: b64.encode(sig.hybrid.falcon1024_pk().as_bytes()),
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&bundle).map_err(|e| CliError::err(e.to_string()))?
        );
    } else {
        println!("Origin Tunnel Peer Identity ({}):", bundle.format);
        println!("  domain:       {}", bundle.domain);
        println!("  suite:        {} ({})", bundle.suite, bundle.suite_hex);
        println!("  fingerprint:  {}", bundle.fingerprint_hex);
        println!("  oip1_account: {}", bundle.oip1_service_hash);
        println!("  key_id:       {}", bundle.key_id_hex);
        println!("  kem_pk_bytes: {}", kem_bytes.len());
        println!("  peer_line:    vallum-pq:0x0004:{}:{}", bundle.key_id_hex, bundle.kem_pk_b64);
    }
    Ok(())
}
