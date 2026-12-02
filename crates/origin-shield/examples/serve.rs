// SPDX-License-Identifier: Apache-2.0

//! Dev-only Origin Shield server for UI review (unslop / visual audits).
//!
//! Run: `ORIGIN_HOME=/tmp/shield-demo PORT=0 cargo run -p origin-shield --example serve`
//! Prints the one-time launch URL and the session token, then serves forever.

use std::io::Write;
use origin_shield::{spawn_shield_with, ShieldConfig, ShieldHardening};

fn main() {
    let home = std::env::var("ORIGIN_HOME").expect("ORIGIN_HOME required");
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    let shield = spawn_shield_with(
        ShieldConfig {
            home: home.into(),
            port,
            human_identity: None,
        },
        ShieldHardening {
            enforce_presence: false,
        },
    )
    .expect("spawn shield");
    println!("url={}", shield.authenticated_url());
    println!("token={}", shield.token);
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::park();
    }
}
