// SPDX-License-Identifier: Apache-2.0

//! # origin — Post-RSA & Post-Lattice Suite CLI
//!
//! Unified command-line interface over the `origin-stack` Layer 1 kernel
//! (`origin-policy`, `origin-identity`, `origin-envelope`, `origin-notary-core`,
//! `origin-inspector`).

mod bundle;
mod commands;
mod guard_cmd;
mod memory_cmd;
mod pass_cmd;
mod session_cmd;
mod ssh_cmd;
mod tui;
mod tunnel_cmd;

use std::path::PathBuf;
use std::process::exit;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

#[derive(Parser)]
#[command(
    name = "origin",
    version,
    about = "All-in-one Post-RSA & Post-Lattice suite: X25519 + sntrup761 + HQC-128, Ed25519 + Falcon-1024 + SLH-DSA, ChaCha20-BLAKE3."
)]
struct Cli {
    /// Override Origin home directory (equivalent to setting ORIGIN_HOME).
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Initialize ~/.origin/ ($ORIGIN_HOME) identity vault and public bundle.
    Init {
        /// Argon2id memory tier: nano | standard | sovereign.
        #[arg(long, default_value = "standard")]
        tier: String,
        /// Add an indistinguishable P2 decoy identity inside OIDB.
        #[arg(long)]
        decoy: bool,
        /// Overwrite existing vault.
        #[arg(long)]
        force: bool,
        /// Read primary passphrase from file instead of ORIGIN_PASSPHRASE / TTY prompt.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Read decoy passphrase from file (with --decoy).
        #[arg(long)]
        decoy_passphrase_file: Option<PathBuf>,
    },
    /// Print or write your shareable public identity bundle (no secrets).
    Pubkey {
        /// Write bundle JSON to file instead of stdout.
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Unlock the vault and re-derive the bundle (handles P2 decoy routing).
        #[arg(long)]
        from_vault: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Encrypt (and optionally sign) a file/stream in OENV v1 (Suite 0x0004 default).
    Seal {
        /// Input file path (or '-' for stdin).
        input: PathBuf,
        /// Recipient public bundle JSON path (repeatable for multi-recipient sealing).
        #[arg(long = "to", required = true)]
        to: Vec<PathBuf>,
        /// KEM suite: 0x0004 (X25519+sntrup761+HQC-128, default) | 0x0001 (X25519+sntrup761).
        #[arg(long, default_value = "0x0004")]
        suite: String,
        /// Optional pre-shared key file mixed into the KEM combiner.
        #[arg(long)]
        psk_file: Option<PathBuf>,
        /// Sign the sealed payload with your ~/.origin/ sender identity.
        #[arg(long)]
        sign: bool,
        /// Use compact SLH-DSA-128s instead of 128f when signing.
        #[arg(long, conflicts_with = "no_slh")]
        compact_slh: bool,
        /// Use the Ed448+SLH-DSA-128s zero-lattice archival leg when signing.
        #[arg(long, requires = "sign", conflicts_with_all = ["compact_slh", "no_slh"])]
        zero_lattice: bool,
        /// Sign with Ed25519+Falcon-1024 only (omit SLH-DSA leg).
        #[arg(long)]
        no_slh: bool,
        /// Context string bound into KEM key derivation and chunk AAD.
        #[arg(short, long, default_value = "")]
        context: String,
        /// Emit ASCII armor instead of binary OENV.
        #[arg(long)]
        armor: bool,
        /// Output path (or '-' for stdout; default: <input>.oenv).
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Decrypt and policy-verify a sealed OENV v1 payload.
    Open {
        /// Sealed envelope path (or '-' for stdin).
        input: PathBuf,
        /// Pre-shared key file if sealed with --psk-file.
        #[arg(long)]
        psk_file: Option<PathBuf>,
        /// Pinned sender public bundle JSON to verify sender signature.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Minimum acceptance policy: post-lattice (default) | hybrid.
        #[arg(long, default_value = "post-lattice")]
        policy: String,
        /// Output path (or '-' for stdout). Written atomically only after full verification.
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Produce a detached 3-family OENV v1 proof (Ed25519 + Falcon-1024 + SLH-DSA).
    Sign {
        /// Input file path (or '-' for stdin).
        input: PathBuf,
        /// Omit SLH-DSA archival leg (2-family Ed25519+Falcon-1024 only).
        #[arg(long, conflicts_with = "compact")]
        hybrid_only: bool,
        /// Use compact SLH-DSA-128s (7.86 KB) instead of fast 128f (17.1 KB).
        #[arg(long)]
        compact: bool,
        /// Use the Ed448+SLH-DSA-128s zero-lattice archival leg (7.97 KB).
        #[arg(long, conflicts_with_all = ["compact", "hybrid_only"])]
        zero_lattice: bool,
        /// Context string bound into every signature leg.
        #[arg(short, long, default_value = "")]
        context: String,
        /// Emit raw binary OENV instead of ASCII armor.
        #[arg(long)]
        no_armor: bool,
        /// Output path (or '-' for stdout; default: <input>.osig).
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Offline verification of a detached OENV v1 proof under origin-policy.
    Verify {
        /// Signed file path (or '-' for stdin).
        input: PathBuf,
        /// Detached proof path (.osig).
        #[arg(long)]
        sig: PathBuf,
        /// Pinned signer public bundle JSON (or contact petname).
        #[arg(long)]
        from: PathBuf,
        /// Context string expected in the proof.
        #[arg(short, long, default_value = "")]
        context: String,
        /// Acceptance policy: archival (3-family default) | hybrid.
        #[arg(long, default_value = "archival")]
        policy: String,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Zero-key structural inspection of OENV, ORGB, OIDB, OSHD, OGVS, OGMV, OGPV, and OGCV artifacts.
    Inspect {
        /// Artifact path to inspect without secret material.
        file: PathBuf,
        /// Optional origin-policy profile check: post-lattice | archival | hybrid.
        #[arg(long)]
        policy: Option<String>,
    },
    /// Threshold Reed-Solomon identity backup & recovery (k-of-n OSHD shards).
    Shard {
        #[command(subcommand)]
        action: ShardCmd,
    },
    /// Pre-collapse dual-hash Merkle checkpoints & per-file receipts.
    Notary {
        #[command(subcommand)]
        action: NotaryCmd,
    },
    /// Zero-server AI agent credential firewall (encrypted slots, PQ grants, proxy injection).
    Guard {
        #[command(subcommand)]
        action: GuardCmd,
    },
    /// Discover RSA/legacy crypto risks, AI agent credential leaks, and seal signed CBOMs.
    Scan {
        /// Local file or directory target (omit when using --endpoint).
        target: Option<PathBuf>,
        /// Scan a live TLS endpoint (`host:port`).
        #[arg(long)]
        endpoint: Option<String>,
        /// Sniff compiled binary for RSA/ECC constants.
        #[arg(long)]
        binary: bool,
        /// Skip AI-agent credential hygiene scan (.env / .claude / .mcp.json).
        #[arg(long)]
        crypto_only: bool,
        /// Report format: terminal | cbom | sarif | html.
        #[arg(short, long, default_value = "terminal")]
        format: String,
        /// Write report to file instead of stdout.
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Seal <out>.osig using your ~/.origin/ identity (requires --out).
        #[arg(long)]
        sign_cbom: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Statistical + structural randomness quality check on a file, string, or stdin.
    Entropy {
        /// File to analyze.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Inline UTF-8 text to analyze (reads stdin if neither --file nor TEXT is given).
        text: Option<String>,
    },
    /// Guided 3-step sovereign onboarding (init vault, scan workspace, print harness setup).
    Setup {
        #[arg(long, default_value = "standard")]
        tier: String,
        #[arg(long)]
        decoy: bool,
        /// Optional `.env` path to import directly during setup.
        #[arg(long)]
        import_dotenv: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        decoy_passphrase_file: Option<PathBuf>,
    },
    /// Show Mullvad-style OIP-1 zero-PII 16-digit account ID & blind service hash.
    Account {
        /// Print only the blind 64-hex service hash (hide raw 16-digit account ID).
        #[arg(long)]
        blind_only: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Unlock the vault into RAM behind ~/.origin/agent.sock (0600) for GUI & MCP harnesses.
    Unlock {
        /// Session lifetime (e.g. 30m, 8h, 24h; default: 8h).
        #[arg(long)]
        ttl: Option<String>,
        /// Disable the unified pure-Rust ssh-agent socket (`$ORIGIN_HOME/ssh-agent.sock`).
        #[arg(long)]
        no_ssh: bool,
        /// Allow SSH signatures without per-request human confirmation (default: confirm required).
        #[arg(long)]
        ssh_auto: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Immediately wipe unlocked session RAM keys and remove ~/.origin/agent.sock.
    Lock,
    /// Inspect or cryptographically resolve pending same-UID runtime approvals (`SSH` / `guard`).
    Approve {
        /// List pending approval requests.
        #[arg(long)]
        list: bool,
        /// Target pending approval ID (defaults to sole pending item if only one exists).
        #[arg(long)]
        id: Option<String>,
        /// Allow this single request once.
        #[arg(long, conflicts_with_all = ["allow_15m", "deny"])]
        allow_once: bool,
        /// Allow this caller scope for 15 minutes.
        #[arg(long, conflicts_with_all = ["allow_once", "deny"])]
        allow_15m: bool,
        /// Deny the pending request.
        #[arg(long, conflicts_with_all = ["allow_once", "allow_15m"])]
        deny: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Show vault lock state, OIP-1 identity status, and detected AI harnesses.
    Status {
        /// Machine-readable JSON output for scripts and GUIs.
        #[arg(long)]
        json: bool,
    },
    /// Native zero-secret stdio MCP server (works across all 15 agent harnesses).
    Mcp,
    /// Encrypted anti-poisoning provenance memory graph (human-trusted vs agent-quarantined).
    Memory {
        #[command(subcommand)]
        action: MemoryCmd,
    },
    /// Launch Origin Shield, the loopback-only local human companion web console.
    Shield {
        /// Loopback port on `127.0.0.1` (`0` lets the OS pick an ephemeral port).
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Enable human-authority memory approve/revoke/rollback buttons in Origin Shield.
        #[arg(long)]
        human_controls: bool,
        /// Passphrase file for unlocking human-authority controls.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Vallum tunnel key provisioning (ADR-0055 deterministic vault custody).
    Tunnel {
        #[command(subcommand)]
        action: TunnelCmd,
    },
    /// Encrypted human password & TOTP/2FA vault (`$ORIGIN_HOME/pass.ogp`, `SubkeyDomain::Pass`).
    Pass {
        #[command(subcommand)]
        action: PassCmd,
    },
    /// Encrypted trusted contact petname book (`$ORIGIN_HOME/contacts.ogc`, `SubkeyDomain::Contacts`).
    Contacts {
        #[command(subcommand)]
        action: ContactsCmd,
    },
    /// Seal `$ORIGIN_HOME` vaults and bundles into a single Suite `0x0004` + 3-family OENV backup.
    Backup {
        /// Destination encrypted backup file (`.oenv`).
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Restore `$ORIGIN_HOME` vaults from a self-sealed Origin backup envelope.
    Restore {
        /// Encrypted backup envelope file (`.oenv`).
        input: PathBuf,
        /// Overwrite existing files in `$ORIGIN_HOME`.
        #[arg(long)]
        force: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Check vault permissions, OACP-1 daemon health, installed harnesses, and workspace hygiene.
    Doctor {
        /// Machine-readable JSON output for scripts, GUIs, and AI harnesses.
        #[arg(long)]
        json: bool,
    },
    /// Generate shell completions for bash, zsh, or fish.
    Completions {
        #[arg(value_enum)]
        shell: ShellArg,
    },
    /// Deterministic OpenSSH `ssh-ed25519` public key & pure-Rust `ssh-agent` (`SubkeyDomain::Ssh`).
    Ssh {
        #[command(subcommand)]
        action: SshCmd,
    },
    /// Interactive terminal sovereign cockpit (`status`, `guard`, `memory`, `pass/2FA`, `contacts`, `events`).
    Tui {
        /// Render one plain-text frame cleanly via TestBackend (no raw TTY mode) and exit.
        #[arg(long)]
        once: bool,
        /// Unlock human pass/2FA metadata, contacts, and memory approval controls.
        #[arg(long)]
        human_controls: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Hidden background OACP-1 session daemon spawned by `origin unlock`.
    #[command(hide = true, name = "__session-daemon")]
    SessionDaemon {
        #[arg(long)]
        ttl: u64,
        #[arg(long)]
        no_ssh: bool,
        #[arg(long)]
        ssh_auto: bool,
    },
}

#[derive(Subcommand)]
enum SshCmd {
    /// Print your deterministic `ssh-ed25519` public key (`authorized_keys` format).
    Pubkey {
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Run a pure-Rust `0600` OpenSSH `ssh-agent` socket backed by `SubkeyDomain::Ssh`.
    Agent {
        /// Custom Unix socket path (defaults to `$ORIGIN_HOME/ssh-agent.sock`).
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum ShellArg {
    Bash,
    Zsh,
    Fish,
}

#[derive(Subcommand)]
enum PassCmd {
    /// Add or update a human login credential (and optional TOTP seed) in `pass.ogp`.
    Add {
        /// Unique entry name (e.g. `github`, `aws-root`).
        name: String,
        #[arg(long, default_value = "")]
        username: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        /// Base32 TOTP seed (or full `otpauth://totp/...` URI).
        #[arg(long)]
        totp_secret: Option<String>,
        #[arg(long, default_value_t = 6)]
        totp_digits: u32,
        #[arg(long, default_value_t = 30)]
        totp_period: u64,
        #[arg(long, default_value = "sha1")]
        totp_algo: String,
        /// Read password cleanly from a file instead of prompting.
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Auto-generate a CSPRNG password of this length instead of prompting.
        #[arg(long)]
        generate: Option<usize>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Retrieve a stored credential (and live TOTP code if configured).
    Get {
        name: String,
        /// Copy password to clipboard and auto-clear after 25s instead of printing.
        #[arg(long)]
        clip: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// List stored entry metadata without revealing passwords.
    List {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Remove a credential entry from `pass.ogp`.
    Rm {
        name: String,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Compute the live TOTP/2FA code for an entry.
    Code {
        name: String,
        #[arg(long)]
        clip: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Generate a high-entropy CSPRNG password without storing it.
    Gen {
        #[arg(long, default_value_t = 24)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
        #[arg(long)]
        clip: bool,
    },
    /// Import credentials from a Bitwarden or 1Password CSV export.
    ImportCsv {
        /// Format: `bitwarden` (`bw`) | `1password` (`1p`).
        #[arg(long)]
        format: String,
        /// Path to CSV export file.
        file: PathBuf,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Pipe folders, logins, 2FA, cards, and notes directly from Bitwarden CLI (`bw`) in RAM.
    ImportBw {
        /// Optional BW_SESSION token (defaults to reading `$BW_SESSION`).
        #[arg(long)]
        session: Option<String>,
        /// Preview imported counts without modifying `pass.ogp`.
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Import an unencrypted Bitwarden Vault JSON export preserving folders, cards, notes, and IDs.
    ImportJson {
        file: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Match stored login credentials for a URL or host (`eTLD+1` aware, never prints passwords).
    Match {
        origin: String,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Chrome/Firefox Native Messaging host bridging the browser extension to local Origin Shield.
    NativeHost,
    /// Install the `io.origin.shield.pass` Native Messaging manifest and launcher wrapper.
    InstallNativeHost {
        /// Target browser: `chrome` | `chromium` | `brave` | `firefox`.
        #[arg(long, default_value = "chrome")]
        browser: String,
        /// Loaded unpacked Chrome extension ID (or Firefox extension ID).
        #[arg(long)]
        extension_id: String,
    },
}

#[derive(Subcommand)]
enum ContactsCmd {
    /// Pin a recipient's `public.json` bundle under a human petname in `contacts.ogc`.
    Add {
        name: String,
        bundle: PathBuf,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// List saved contacts and pinned fingerprints.
    List {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Show detailed identity metadata for a saved contact.
    Show {
        name: String,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Remove a contact from `contacts.ogc`.
    Rm {
        name: String,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum TunnelCmd {
    /// Provision a native vallum peer key from the vault's deterministic
    /// `SubkeyDomain::Vallum` seed (ADR-0055) through the running daemon.
    Keygen {
        /// Where vallum writes the private key file (0600, never overwrites).
        #[arg(long, value_name = "FILE")]
        output: PathBuf,
        /// Also derive the signing identity (P3).
        #[arg(long)]
        signing: bool,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum MemoryCmd {
    /// Add a human-trusted memory node directly into `$ORIGIN_HOME/memory.ogm`.
    Add {
        /// Short title for the memory node.
        #[arg(long)]
        title: String,
        /// Inline body text (or pass `--file` instead).
        #[arg(long)]
        body: Option<String>,
        /// Read node body text from a file.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Topic tag(s) for filtered queries (repeatable).
        #[arg(long = "topic")]
        topics: Vec<String>,
        /// Cross-link existing node ID(s) (repeatable).
        #[arg(long = "link")]
        links: Vec<String>,
        /// Evidence classification: documented | assertion | summary | observation.
        #[arg(long, default_value = "documented")]
        evidence: String,
        /// Passphrase file for non-interactive unlock.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Query encrypted memory nodes (excludes quarantined & revoked nodes by default).
    Query {
        /// Free-text search across titles, bodies, and topics.
        text: Option<String>,
        /// Filter to a specific topic tag.
        #[arg(long)]
        topic: Option<String>,
        /// Lower bound on node creation timestamp (Unix seconds).
        #[arg(long)]
        since: Option<u64>,
        #[arg(long)]
        until: Option<u64>,
        /// Include `AgentQuarantined` nodes in results.
        #[arg(long)]
        include_quarantined: bool,
        /// Include revoked nodes in results.
        #[arg(long)]
        include_revoked: bool,
        /// Maximum number of hits to return.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
        /// Passphrase file for non-interactive unlock.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// List unreviewed agent-proposed memory nodes awaiting human approval.
    Review {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
        /// Passphrase file for non-interactive unlock.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Promote an `AgentQuarantined` memory node to `AgentApproved`.
    Approve {
        /// Node ID (e.g. `mem-...`).
        node_id: String,
        /// Passphrase file for non-interactive unlock.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Revoke a memory node so future default queries exclude it.
    Revoke {
        /// Node ID (e.g. `mem-...`).
        node_id: String,
        /// Audit reason recorded in the append-only revocation journal.
        #[arg(long)]
        reason: String,
        /// Passphrase file for non-interactive unlock.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Roll back (revoke) every node proposed by a given agent label.
    Rollback {
        /// Agent label whose proposals should be revoked.
        #[arg(long)]
        agent: String,
        /// Audit reason recorded for the bulk rollback.
        #[arg(long)]
        reason: String,
        /// Passphrase file for non-interactive unlock.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Verify BLAKE3+SHA3-256 node hashes and 3-family OENV archival signatures on `memory.ogm`.
    Verify {
        /// Passphrase file for non-interactive unlock.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ShardCmd {
    /// Export k-of-n authenticated Reed-Solomon shards from your vault.
    Export {
        #[arg(short = 'k', long, default_value_t = 3)]
        threshold: u8,
        #[arg(short = 'n', long, default_value_t = 5)]
        total: u8,
        #[arg(short, long)]
        out_dir: PathBuf,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Reconstruct an identity vault from k OSHD shards and verify its BLAKE3 commitment.
    Recover {
        #[arg(required = true)]
        shards: Vec<PathBuf>,
        #[arg(long, default_value = "standard")]
        tier: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum NotaryCmd {
    /// Collect files, build dual-hash Merkle checkpoint, seal 3-family OENV proof.
    Notarize {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Optional legacy key blob (defaults to ~/.origin/ identity).
        #[arg(short, long)]
        key: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(short, long)]
        context: Option<String>,
        /// Archival leg: slh128f (legacy) | ed448-slh128s (zero-lattice root).
        #[arg(long, default_value = "slh128f", value_parser = ["slh128f", "ed448-slh128s"])]
        archival: String,
        #[arg(short, long, default_value = "checkpoint")]
        out: PathBuf,
        #[arg(long = "receipt")]
        receipts: Vec<String>,
    },
    /// Verify a notarized checkpoint + proof against its manifest and optional local files.
    Verify {
        #[arg(short, long)]
        manifest: PathBuf,
        #[arg(short, long)]
        checkpoint: PathBuf,
        #[arg(short, long)]
        proof: PathBuf,
        #[arg(long, conflicts_with = "key")]
        pubkey: Option<PathBuf>,
        #[arg(short, long, conflicts_with = "pubkey")]
        key: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        files: Option<PathBuf>,
    },
    /// Verify a self-contained per-file inclusion receipt.
    VerifyProof {
        #[arg(short, long)]
        receipt: PathBuf,
        #[arg(long)]
        pubkey: Option<PathBuf>,
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Print the Merkle anchor string for git commits, DNS TXT, or transparency logs.
    Anchor {
        #[arg(short, long)]
        checkpoint: PathBuf,
    },
}

#[derive(Subcommand)]
enum GuardCmd {
    /// Manage encrypted secret slots stored in ~/.origin/secrets.ogv.
    Secret {
        #[command(subcommand)]
        action: GuardSecretCmd,
    },
    /// Wrap a child command behind an ephemeral loopback proxy and signed Grant.
    Run {
        /// Stored secret name(s) to expose as dummy handles (repeatable).
        #[arg(long = "secret", required = true)]
        secrets: Vec<String>,
        /// Grant lifetime (e.g. 60, 30m, 1h; default: 30m).
        #[arg(long)]
        ttl: Option<String>,
        /// Allow TTL exceeding 24 hours.
        #[arg(long)]
        allow_long_lived: bool,
        /// Agent label recorded in the Grant and audit log.
        #[arg(long, default_value = "local-agent")]
        agent: String,
        /// Allowed HTTP methods (default: '*'; repeatable).
        #[arg(long = "method")]
        methods: Vec<String>,
        /// Allowed upstream path prefixes (repeatable).
        #[arg(long = "path-prefix")]
        path_prefixes: Vec<String>,
        /// Write signed Grant JSON to a custom path.
        #[arg(long)]
        grant_out: Option<PathBuf>,
        /// Write signed Audit report JSON to a custom path.
        #[arg(long)]
        audit_out: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Command and arguments to execute after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Wrap an existing stdio MCP server with dummy handles, proxy injection, and output scrubbing.
    McpWrap {
        #[arg(long = "secret", required = true)]
        secrets: Vec<String>,
        #[arg(long)]
        ttl: Option<String>,
        #[arg(long)]
        allow_long_lived: bool,
        #[arg(long, default_value = "mcp-server")]
        agent: String,
        #[arg(long = "method")]
        methods: Vec<String>,
        #[arg(long = "path-prefix")]
        path_prefixes: Vec<String>,
        #[arg(long)]
        grant_out: Option<PathBuf>,
        #[arg(long)]
        audit_out: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Deterministic fail-closed PreToolUse firewall hook (exit 2 blocks credential access/leaks).
    Hook,
    /// Print (or --write) copy-paste MCP and Hook config for any coding-agent harness.
    Install {
        /// Target harness: claude | cursor | codex | pi | opencode | openclaw | generic.
        #[arg(default_value = "generic")]
        harness: String,
        /// Guarded secrets to include inside an example mcp-wrap entry.
        #[arg(long = "secret")]
        secrets: Vec<String>,
        /// Write `.mcp.json` (and `.claude/settings.local.json` for claude if absent).
        #[arg(long)]
        write: bool,
    },
    /// Verify a signed Grant offline against a public identity bundle.
    VerifyGrant {
        grant: PathBuf,
        #[arg(long)]
        from: PathBuf,
    },
    /// Verify a signed, hash-chained Guard Audit report offline.
    VerifyAudit {
        audit: PathBuf,
        #[arg(long)]
        from: PathBuf,
    },
}

#[derive(Subcommand)]
enum GuardSecretCmd {
    /// Store or update a secret bound to an upstream origin.
    Set {
        name: String,
        /// Allowed upstream origin (`https://host[:port]` or `http://host[:port]`).
        #[arg(long)]
        upstream: String,
        /// Default env var exposed to guarded children (defaults to secret name).
        #[arg(long)]
        env: Option<String>,
        /// Env var to rewrite with the local proxy route URL (e.g. ANTHROPIC_BASE_URL).
        #[arg(long)]
        base_url_env: Option<String>,
        /// Read secret value from file or `-` for stdin (falls back to ORIGIN_SECRET_VALUE or prompt).
        #[arg(long)]
        value_file: Option<PathBuf>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Import known provider secrets from a `.env` file into encrypted storage.
    Import {
        dotenv: PathBuf,
        /// Default upstream origin for custom keys not matched automatically.
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// List stored secret names and allowed origins for the unlocked identity.
    List {
        /// Machine-readable JSON output (never includes raw secret values).
        #[arg(long)]
        json: bool,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Remove a stored secret from the unlocked identity slot.
    Rm {
        name: String,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

fn main() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    if let Some(ref home_dir) = cli.home {
        std::env::set_var("ORIGIN_HOME", home_dir);
    }
    let res = match cli.cmd {
        Cmd::Init {
            tier,
            decoy,
            force,
            passphrase_file,
            decoy_passphrase_file,
        } => commands::cmd_init(
            &tier,
            decoy,
            force,
            passphrase_file.as_deref(),
            decoy_passphrase_file.as_deref(),
        ),
        Cmd::Pubkey {
            out,
            from_vault,
            passphrase_file,
        } => commands::cmd_pubkey(out.as_deref(), from_vault, passphrase_file.as_deref()),
        Cmd::Seal {
            input,
            to,
            suite,
            psk_file,
            sign,
            compact_slh,
            zero_lattice,
            no_slh,
            context,
            armor,
            out,
            passphrase_file,
        } => commands::cmd_seal(
            &input,
            &to,
            &suite,
            psk_file.as_deref(),
            sign,
            compact_slh,
            zero_lattice,
            no_slh,
            &context,
            armor,
            out.as_deref(),
            passphrase_file.as_deref(),
        ),
        Cmd::Open {
            input,
            psk_file,
            from,
            policy,
            out,
            passphrase_file,
        } => commands::cmd_open(
            &input,
            psk_file.as_deref(),
            from.as_deref(),
            &policy,
            out.as_deref(),
            passphrase_file.as_deref(),
        ),
        Cmd::Sign {
            input,
            hybrid_only,
            compact,
            zero_lattice,
            context,
            no_armor,
            out,
            passphrase_file,
        } => commands::cmd_sign(
            &input,
            hybrid_only,
            compact,
            zero_lattice,
            &context,
            no_armor,
            out.as_deref(),
            passphrase_file.as_deref(),
        ),
        Cmd::Verify {
            input,
            sig,
            from,
            context,
            policy,
            passphrase_file,
        } => commands::cmd_verify(
            &input,
            &sig,
            &from,
            &context,
            &policy,
            passphrase_file.as_deref(),
        ),
        Cmd::Inspect { file, policy } => commands::cmd_inspect(&file, policy.as_deref()),
        Cmd::Shard { action } => match action {
            ShardCmd::Export {
                threshold,
                total,
                out_dir,
                passphrase_file,
            } => commands::cmd_shard_export(threshold, total, &out_dir, passphrase_file.as_deref()),
            ShardCmd::Recover {
                shards,
                tier,
                force,
                passphrase_file,
            } => commands::cmd_shard_recover(&shards, &tier, force, passphrase_file.as_deref()),
        },
        Cmd::Notary { action } => match action {
            NotaryCmd::Notarize {
                paths,
                key,
                passphrase_file,
                context,
                archival,
                out,
                receipts,
            } => commands::cmd_notary_notarize(
                &paths,
                key.as_deref(),
                passphrase_file.as_deref(),
                context.as_deref(),
                &archival,
                &out,
                &receipts,
            ),
            NotaryCmd::Verify {
                manifest,
                checkpoint,
                proof,
                pubkey,
                key,
                passphrase_file,
                files,
            } => commands::cmd_notary_verify(
                &manifest,
                &checkpoint,
                &proof,
                pubkey.as_deref(),
                key.as_deref(),
                passphrase_file.as_deref(),
                files.as_deref(),
            ),
            NotaryCmd::VerifyProof {
                receipt,
                pubkey,
                file,
            } => commands::cmd_notary_verify_proof(&receipt, pubkey.as_deref(), file.as_deref()),
            NotaryCmd::Anchor { checkpoint } => commands::cmd_notary_anchor(&checkpoint),
        },
        Cmd::Guard { action } => match action {
            GuardCmd::Secret { action } => match action {
                GuardSecretCmd::Set {
                    name,
                    upstream,
                    env,
                    base_url_env,
                    value_file,
                    passphrase_file,
                } => guard_cmd::cmd_guard_secret_set(
                    &name,
                    &upstream,
                    env.as_deref(),
                    base_url_env.as_deref(),
                    value_file.as_deref(),
                    passphrase_file.as_deref(),
                ),
                GuardSecretCmd::Import {
                    dotenv,
                    upstream,
                    passphrase_file,
                } => guard_cmd::cmd_guard_secret_import(
                    &dotenv,
                    upstream.as_deref(),
                    passphrase_file.as_deref(),
                ),
                GuardSecretCmd::List {
                    json,
                    passphrase_file,
                } => guard_cmd::cmd_guard_secret_list(json, passphrase_file.as_deref()),
                GuardSecretCmd::Rm {
                    name,
                    passphrase_file,
                } => guard_cmd::cmd_guard_secret_rm(&name, passphrase_file.as_deref()),
            },
            GuardCmd::Run {
                secrets,
                ttl,
                allow_long_lived,
                agent,
                methods,
                path_prefixes,
                grant_out,
                audit_out,
                passphrase_file,
                command,
            } => match guard_cmd::cmd_guard_run(
                &secrets,
                ttl.as_deref(),
                allow_long_lived,
                &agent,
                &methods,
                &path_prefixes,
                grant_out.as_deref(),
                audit_out.as_deref(),
                passphrase_file.as_deref(),
                &command,
            ) {
                Ok(0) => Ok(()),
                Ok(code) => exit(code),
                Err(e) => Err(e),
            },
            GuardCmd::McpWrap {
                secrets,
                ttl,
                allow_long_lived,
                agent,
                methods,
                path_prefixes,
                grant_out,
                audit_out,
                passphrase_file,
                command,
            } => match guard_cmd::cmd_guard_mcp_wrap(
                &secrets,
                ttl.as_deref(),
                allow_long_lived,
                &agent,
                &methods,
                &path_prefixes,
                grant_out.as_deref(),
                audit_out.as_deref(),
                passphrase_file.as_deref(),
                &command,
            ) {
                Ok(0) => Ok(()),
                Ok(code) => exit(code),
                Err(e) => Err(e),
            },
            GuardCmd::Hook => match guard_cmd::cmd_guard_hook() {
                Ok(0) => Ok(()),
                Ok(code) => exit(code),
                Err(e) => Err(e),
            },
            GuardCmd::Install {
                harness,
                secrets,
                write,
            } => guard_cmd::cmd_guard_install(&harness, &secrets, write),
            GuardCmd::VerifyGrant { grant, from } => {
                guard_cmd::cmd_guard_verify_grant(&grant, &from)
            }
            GuardCmd::VerifyAudit { audit, from } => {
                guard_cmd::cmd_guard_verify_audit(&audit, &from)
            }
        },
        Cmd::Scan {
            target,
            endpoint,
            binary,
            crypto_only,
            format,
            out,
            sign_cbom,
            passphrase_file,
        } => commands::cmd_scan(
            target.as_deref(),
            endpoint.as_deref(),
            binary,
            crypto_only,
            &format,
            out.as_deref(),
            sign_cbom,
            passphrase_file.as_deref(),
        ),
        Cmd::Entropy { file, text } => commands::cmd_entropy(file.as_deref(), text.as_deref()),
        Cmd::Setup {
            tier,
            decoy,
            import_dotenv,
            passphrase_file,
            decoy_passphrase_file,
        } => session_cmd::cmd_setup(
            &tier,
            decoy,
            import_dotenv.as_deref(),
            passphrase_file.as_deref(),
            decoy_passphrase_file.as_deref(),
        ),
        Cmd::Account {
            blind_only,
            passphrase_file,
        } => session_cmd::cmd_account(blind_only, passphrase_file.as_deref()),
        Cmd::Unlock {
            ttl,
            no_ssh,
            ssh_auto,
            passphrase_file,
        } => session_cmd::cmd_unlock(ttl.as_deref(), no_ssh, ssh_auto, passphrase_file.as_deref()),
        Cmd::Lock => session_cmd::cmd_lock(),
        Cmd::Approve {
            list,
            id,
            allow_once,
            allow_15m,
            deny,
            json,
            passphrase_file,
        } => session_cmd::cmd_approve(
            list,
            id.as_deref(),
            allow_once,
            allow_15m,
            deny,
            json,
            passphrase_file.as_deref(),
        ),
        Cmd::Status { json } => session_cmd::cmd_status(json),
        Cmd::Mcp => session_cmd::cmd_mcp(),
        Cmd::Memory { action } => match action {
            MemoryCmd::Add {
                title,
                body,
                file,
                topics,
                links,
                evidence,
                passphrase_file,
            } => memory_cmd::cmd_memory_add(
                &title,
                body.as_deref(),
                file.as_deref(),
                &topics,
                &links,
                &evidence,
                passphrase_file.as_deref(),
            ),
            MemoryCmd::Query {
                text,
                topic,
                since,
                until,
                include_quarantined,
                include_revoked,
                limit,
                json,
                passphrase_file,
            } => memory_cmd::cmd_memory_query(
                text.as_deref(),
                topic.as_deref(),
                since,
                until,
                include_quarantined,
                include_revoked,
                limit,
                json,
                passphrase_file.as_deref(),
            ),
            MemoryCmd::Review {
                json,
                passphrase_file,
            } => memory_cmd::cmd_memory_review(json, passphrase_file.as_deref()),
            MemoryCmd::Approve {
                node_id,
                passphrase_file,
            } => memory_cmd::cmd_memory_approve(&node_id, passphrase_file.as_deref()),
            MemoryCmd::Revoke {
                node_id,
                reason,
                passphrase_file,
            } => memory_cmd::cmd_memory_revoke(&node_id, &reason, passphrase_file.as_deref()),
            MemoryCmd::Rollback {
                agent,
                reason,
                passphrase_file,
            } => memory_cmd::cmd_memory_rollback(&agent, &reason, passphrase_file.as_deref()),
            MemoryCmd::Verify { passphrase_file } => {
                memory_cmd::cmd_memory_verify(passphrase_file.as_deref())
            }
        },
        Cmd::Shield {
            port,
            human_controls,
            passphrase_file,
        } => session_cmd::cmd_shield(port, human_controls, passphrase_file.as_deref()),
        Cmd::Tunnel { action } => match action {
            TunnelCmd::Keygen {
                output,
                signing,
                json,
            } => tunnel_cmd::cmd_tunnel_keygen(&output, signing, json),
        },
        Cmd::Pass { action } => match action {
            PassCmd::Add {
                name,
                username,
                url,
                notes,
                totp_secret,
                totp_digits,
                totp_period,
                totp_algo,
                password_file,
                generate,
                passphrase_file,
            } => pass_cmd::cmd_pass_add(
                &name,
                &username,
                url.as_deref(),
                notes.as_deref(),
                totp_secret.as_deref(),
                totp_digits,
                totp_period,
                &totp_algo,
                password_file.as_deref(),
                generate,
                passphrase_file.as_deref(),
            ),
            PassCmd::Get {
                name,
                clip,
                json,
                passphrase_file,
            } => pass_cmd::cmd_pass_get(&name, clip, json, passphrase_file.as_deref()),
            PassCmd::List {
                json,
                passphrase_file,
            } => pass_cmd::cmd_pass_list(json, passphrase_file.as_deref()),
            PassCmd::Rm {
                name,
                passphrase_file,
            } => pass_cmd::cmd_pass_rm(&name, passphrase_file.as_deref()),
            PassCmd::Code {
                name,
                clip,
                passphrase_file,
            } => pass_cmd::cmd_pass_code(&name, clip, passphrase_file.as_deref()),
            PassCmd::Gen {
                length,
                no_symbols,
                clip,
            } => pass_cmd::cmd_pass_gen(length, no_symbols, clip),
            PassCmd::ImportCsv {
                format,
                file,
                passphrase_file,
            } => pass_cmd::cmd_pass_import_csv(&format, &file, passphrase_file.as_deref()),
            PassCmd::ImportBw {
                session,
                dry_run,
                passphrase_file,
            } => pass_cmd::cmd_pass_import_bw(
                session.as_deref(),
                dry_run,
                passphrase_file.as_deref(),
            ),
            PassCmd::ImportJson {
                file,
                dry_run,
                passphrase_file,
            } => pass_cmd::cmd_pass_import_json(&file, dry_run, passphrase_file.as_deref()),
            PassCmd::Match {
                origin,
                json,
                passphrase_file,
            } => pass_cmd::cmd_pass_match(&origin, json, passphrase_file.as_deref()),
            PassCmd::NativeHost => pass_cmd::cmd_pass_native_host(),
            PassCmd::InstallNativeHost {
                browser,
                extension_id,
            } => pass_cmd::cmd_pass_install_native_host(&browser, &extension_id),
        },
        Cmd::Contacts { action } => match action {
            ContactsCmd::Add {
                name,
                bundle,
                notes,
                passphrase_file,
            } => pass_cmd::cmd_contacts_add(
                &name,
                &bundle,
                notes.as_deref(),
                passphrase_file.as_deref(),
            ),
            ContactsCmd::List {
                json,
                passphrase_file,
            } => pass_cmd::cmd_contacts_list(json, passphrase_file.as_deref()),
            ContactsCmd::Show {
                name,
                passphrase_file,
            } => pass_cmd::cmd_contacts_show(&name, passphrase_file.as_deref()),
            ContactsCmd::Rm {
                name,
                passphrase_file,
            } => pass_cmd::cmd_contacts_rm(&name, passphrase_file.as_deref()),
        },
        Cmd::Backup {
            out,
            passphrase_file,
        } => pass_cmd::cmd_backup(&out, passphrase_file.as_deref()),
        Cmd::Restore {
            input,
            force,
            passphrase_file,
        } => pass_cmd::cmd_restore(&input, force, passphrase_file.as_deref()),
        Cmd::Doctor { json } => pass_cmd::cmd_doctor(json),
        Cmd::Completions { shell } => {
            let mut cmd = Cli::command();
            let clap_shell = match shell {
                ShellArg::Bash => Shell::Bash,
                ShellArg::Zsh => Shell::Zsh,
                ShellArg::Fish => Shell::Fish,
            };
            clap_complete::generate(clap_shell, &mut cmd, "origin", &mut std::io::stdout());
            Ok(())
        }
        Cmd::Ssh { action } => match action {
            SshCmd::Pubkey { passphrase_file } => {
                ssh_cmd::cmd_ssh_pubkey(passphrase_file.as_deref())
            }
            SshCmd::Agent {
                socket,
                passphrase_file,
            } => ssh_cmd::cmd_ssh_agent(socket.as_deref(), passphrase_file.as_deref()),
        },
        Cmd::Tui {
            once,
            human_controls,
            passphrase_file,
        } => tui::cmd_tui(once, human_controls, passphrase_file.as_deref()),
        Cmd::SessionDaemon {
            ttl,
            no_ssh,
            ssh_auto,
        } => session_cmd::cmd_session_daemon_internal(ttl, no_ssh, ssh_auto),
    };

    if let Err(err) = res {
        eprintln!("error: {}", err.message);
        exit(err.code);
    }
}

#[cfg(test)]
mod cli_flag_tests {
    use super::*;

    #[test]
    fn global_home_flag_parses_before_and_after_subcommand() {
        let a = Cli::try_parse_from(["origin", "--home", "/tmp/test-origin", "mcp"]).unwrap();
        assert_eq!(a.home, Some(PathBuf::from("/tmp/test-origin")));

        let b = Cli::try_parse_from(["origin", "mcp", "--home", "/tmp/test-origin"]).unwrap();
        assert_eq!(b.home, Some(PathBuf::from("/tmp/test-origin")));
    }
}
