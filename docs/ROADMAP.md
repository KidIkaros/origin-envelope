# Origin Sovereign Stack — Roadmap

> **North Star:** Build the flagship zero-server, post-quantum-ready local vault, AI agent credential firewall, and provenance-protected memory engine (`origin` CLI) as 100% free open-source software, backed by a sustainable, ethical solo-builder business model with zero enterprise compliance bureaucracy.
>
> See [`docs/PROTOCOLS.md`](PROTOCOLS.md) for the `OIP-1` (Mullvad-style identity/account), `OACP-1` (Human + AI dual-interface protocol), 33-crate consolidation beat-sheet, and `REA`/`BLA`/`shroud` anti-reverse-engineering boundary.

---

## Ethical Boundary ("Never Paywall Safety")

- **100% Free & Open Source Forever:**
  - `origin-crypto-sdk` (Post-RSA + Post-Lattice hybrid primitives)
  - `origin` CLI (`init`, `seal`, `open`, `sign`, `verify`, `shard`, `notary`, `inspect`, `scan`, `entropy`)
  - `origin guard` (encrypted local secret vault + coercion decoy isolation, bounded post-quantum signed Grants, loopback secret-injection proxy with response scrubbing, tamper-evident notarized audit trails, and agent leak scanning)
  - Zero cloud accounts, zero telemetry, 100% offline capable.
- **Sustainable Monetization (Stage 2 & Stage 3):**
  - Paid **convenience & optional blind infrastructure** only — never security locks or artificial feature crippling.

---

## Stage 1 (Current): Zero-Server AI Agent Credential Firewall + Sovereign Vault

Unify `origin-stack` and `arca`-style bounded agent delegation into one sharp developer tool:

1. **Encrypted Multi-Slot Secret Store (`~/.origin/secrets.ogv`):**
   - Keyed by `SubkeyDomain::Arca` derived via `HKDF-SHA3-512` from the unlocked identity (`ORGB` or dual-slot P2 decoy `OIDB`).
   - Primary and decoy identities store completely independent encrypted secret slots in the same blob format.
2. **Bounded, Expiring, Offline-Verifiable Post-Quantum Grants (`origin guard`):**
   - Agents receive `org_guard_<handle>` placeholders paired with signed Grants pinning upstream origin, HTTP methods, path prefixes, and TTL — never raw `.env` secrets or vault keys.
3. **Loopback Secret-Injection Proxy (`origin guard run -- <cmd>`):**
   - Binds `127.0.0.1:<ephemeral>`, swaps dummy placeholder handles for real credentials solely at the outbound TLS/HTTP boundary for allowlisted routes, refuses `..` traversal / mismatched origins / unauthenticated requests / expired grants (`403`), does not follow redirects (SSRF defense), and scrubs any echoed secret bytes from upstream responses (`[REDACTED_BY_ORIGIN_GUARD]`).
4. **Tamper-Evident Notarized Audit Trail:**
   - Every allow/deny decision and redaction count is hash-chained (`BLAKE3` + `SHA3-256`) and sealed as a standalone `OENV` detached proof verifiable completely offline.
5. **Dual Threat Scanner (`origin scan`):**
   - Audits both AI agent credential exposure (`.env`, `.claude/settings.local.json`, `.mcp.json`, missing `.gitignore` rules) and legacy RSA/crypto debt.

---

## Stage 1B (Shipped & Verified — Sprints 1–4B): Universal Harnesses, QoL Vaults & Companions

1. **`OIP-1` + `OACP-1` Session Daemon & 10+ Subkey Domains:** Deterministic 16-digit zero-PII account IDs (`origin account`), `origin unlock` / `lock` (`0600` `agent.sock`), daemon `EventBus`, and domain separation across `Notary`, `Seal`, `Arca`, `Vallum`, `Cbom`, `Account`, `Memory`, `Pass`, `Contacts`, and `Ssh`.
2. **Universal AI Harness Firewalls:** `origin setup`, `origin guard mcp-wrap`, native `origin mcp` (`schema_version: "1"` JSON envelopes, verified live with `pi mcp list`), fail-closed `origin guard hook`, and context-aware `origin scan`.
3. **Anti-Poisoning Provenance Memory (`origin-memory` / `OGMV`):** Local ChaCha20-BLAKE3 encrypted memory graph with agent quarantine, secret-smuggling refusal, human approval/rollback, and OENV archival proofs.
4. **Daily-Driver Human QoL Pack (`origin-pass` / `OGPV` & `OGCV`):** Password + RFC 6238 TOTP/2FA vault (`origin pass` with Bitwarden/1Password CSV import & auto-clear clipboard), encrypted contact petnames (`origin contacts` integrated into `seal`/`open`/`verify`), `origin backup` / `restore` (Suite `0x0004`), `origin doctor`, and `origin completions`.
5. **Hardened SSH Custody (`origin ssh`) & Multi-Surface Human Interfaces:** Pure-Rust `0600` OpenSSH agent (`SubkeyDomain::Ssh`, verified live with `ssh-add -L`), `ratatui` `origin tui` 6-tab cockpit, `origin-shield` web console, and standalone Tauri v2 desktop tray app (`apps/origin-shield-desktop`), plus `origin-web` WASM verifier and `shroud` Anti-REA scorer.

---

## Stage 2 (Next Cross-Repo Increments): Hardened Transit, Desktop Rollout & Unity

- **Vallum ADR-0042 Hardened L4/TLS/QUIC Conduit:** Ship rootless `vallum forward` / `vallum proxy` + `carrier = "tls"` / `"quic"` and `JA4T` normalization over Suite `0x0004` (`vallum` remains the sole canonical `L3`/`L4` transport per `PROTOCOLS.md §5`).
- **`OIP-1` ↔ `vallum-desk` Account Unification (`ADR-0045`):** Accept client-derived `OIP-1` blind account hashes in `vallum-desk` signup/voucher flows so one local Origin vault covers both suite and tunnel plans.
- **Mesh `OENV` Peer-Set Verification & Paid Conveniences:** Sign future `vallum mesh` peer sets with 3-family PQ `OENV` proofs (`ADR-0035` upgrade), ship signed release packages, and wrap commercial convenience binaries with `shroud` Anti-REA (`never` on the OSS core).

---

## Stage 3: Flat Blind Infrastructure (No Enterprise Sales Circus)

- **Mullvad-style flat subscription** (`$5–$8/mo`, zero tracking) for optional blind-encrypted multi-device vault sync, hosted Merkle notary transparency anchors, or PQ relay nodes (server only ever sees AEAD ciphertext).
- **Self-serve small-team policy/grant sync** (`$25–$39/mo` flat) with zero custom enterprise compliance questionnaires.
