# Origin Sovereign Stack — Internal Protocols, Interfaces & Defense Architecture

> **Purpose:** Single architectural source of truth tying every Origin crate together around two shared internal protocols (`OIP-1` and `OACP-1`), purpose-built **Human vs. AI** interfaces over one engine, a competitor-beating product map, and a strict boundary for anti-reverse-engineering (`shroud` + Anti-REA).

---

## 1. `OIP-1` — Origin Identity & Mullvad-Style Account Protocol

### 1.1 Local Sovereign Root (100% Free, Zero Server)
- Every product in the Origin suite derives from **one encrypted master seed** stored at `$ORIGIN_HOME/identity.oidb` (default `~/.origin/identity.oidb`, `0600` inside `0700` directory).
- Format uses versioned `ORGB` v2 Argon2id (`nano | standard | sovereign`) + optional indistinguishable P2 decoy vault, recoverable via `OSHD` k-of-n Reed-Solomon shards with `BLAKE3` commitment.
- Domain-isolated 32-byte subkeys are derived deterministically via `HKDF-SHA3-512` (`"origin-identity-hkdf-v1"`):
  - `SubkeyDomain::Notary` — 3-family archival signatures (`Ed25519 + Falcon-1024 + SLH-DSA`)
  - `SubkeyDomain::Seal` — Suite `0x0004` (`X25519 + sntrup761 + HQC-128`) & `0x0001` recipients
  - `SubkeyDomain::Arca` — encrypted agent secret vault (`secrets.ogv`, `OGVS` multi-slot format)
  - `SubkeyDomain::Vallum` — native Suite `0x0004` / `0x0003` Vallum tunnel identities (`origin tunnel keygen`)
  - `SubkeyDomain::Cbom` — signed cryptographic bills of materials (`origin scan --sign`)
  - `SubkeyDomain::Account` — deterministic `OIP-1` Mullvad-style 16-digit account derivation
  - `SubkeyDomain::Memory` — encrypted local anti-poisoning provenance graph (`memory.ogm`, `OGMV` multi-slot format)
  - `SubkeyDomain::Pass` — encrypted human password & RFC 6238 TOTP/2FA vault (`pass.ogp`, `OGPV` multi-slot format)
  - `SubkeyDomain::Contacts` — encrypted trusted contact petname book (`contacts.ogc`, `OGCV` multi-slot format)
  - `SubkeyDomain::Ssh` — deterministic `ssh-ed25519` OpenSSH identity served via `origin ssh agent`
  - `SubkeyDomain::Custom(&'static str)` — explicit extension namespace (e.g., `"stoa/v1"` if bridging external overlays)

Compromising or revoking one domain subkey or ephemeral Grant never leaks another domain's keys. Each encrypted local container (`ORGB`/`OIDB`, `OGVS`, `OGMV`, `OGPV`, `OGCV`) isolates primary and decoy slots inside the same format so plausible deniability applies uniformly across identity, API secrets, AI memory, passwords, and contacts.

### 1.2 Zero-PII Mullvad-Style Accounts (Optional Paid Services Only)
- **No email. No username. No password. No telemetry.**
- Identity/account representation: a 16-digit grouped account identifier (`XXXX XXXX XXXX XXXX`), derived or sealed inside the primary vault.
- Blind server lookup: remote blind infrastructure (optional blind encrypted multi-device sync, hosted Merkle transparency anchor, or PQ relay) only ever sees `acct_hash = BLAKE3("origin-acct-v1" || account_number)`.
- Server returns an offline-verifiable PQ `OENV` **Entitlement Receipt** (e.g. 30-day window) so paid desktop convenience features and blind relays work completely offline with zero identity graph.

---

## 2. `OACP-1` — Origin Agent Capability Protocol (Human + AI Control Plane)

### 2.1 Why Two Interfaces Over One Engine
Humans and AI coding agents pursue the same outcomes with opposite strengths and opposite trust levels:

```text
  HUMAN (Trusted Authority — needs plain English & zero friction)
  ├── CLI & QoL (`origin setup`, `unlock`, `status`, `doctor`, `pass`, `contacts`, `backup`/`restore`, `ssh`)
  ├── Terminal Cockpit (`origin tui` — ratatui 6-tab cockpit, zero passwords in TUI state)
  └── Local Web / Tauri Desktop Tray (`origin shield` & `apps/origin-shield-desktop`)
           │
           ▼  Control Plane: unlock vault, EventBus, mint/approve Grants, promote memory
  ┌──────────────────────────────────────────────────────────┐
  │   OACP-1 Local Daemon (~/.origin/agent.sock, mode 0600)  │
  │   origin-identity · origin-guard · origin-memory · pass  │
  └──────────────────────────────────────────────────────────┘
           ▲  Restricted Data Plane: scoped PQ Grants + typed JSON (`schema_version: "1"`)
           │
  AI AGENTS (Untrusted — schema-fluent, requires hard fail-closed walls)
  ├── Universal MCP (`origin guard mcp-wrap` + `origin mcp`) — typed `schema_version: "1"` envelopes
  ├── Deterministic Hook (`origin guard hook` — blocks `.env`, `~/.ssh`, `.ogv`, `.ogm`, `.ogp`, `.ogc`)
  └── Terminal Wrapper (`origin guard run -- <cli>`)
```

1. **Human Authority Surface:**
   - `origin setup`: guided 3-step onboarding — initializes vault, scans workspace leaks, detects installed harnesses (`claude`, `pi`, `hermes`, `opencode`, `devin`, `antigravity`, `kilocode`, `freebuff`, etc.), and prints exact native MCP/hook registrations.
   - `origin unlock --ttl 8h` / `origin lock`: holds decrypted `Zeroizing` session keys in RAM behind `~/.origin/agent.sock` (`0600`), emitting a live `EventBus` (`DaemonEvent` / `DaemonReq::Events` 200-entry ring buffer) without exposing raw secrets over IPC.
   - `origin tui`, `origin shield`, & `apps/origin-shield-desktop`: human cockpits for session TTL, stored secret metadata (never values), live TOTP 2FA codes, contacts, quarantined agent memories, and instant `Lock Vault RAM`.
   - `origin pass`, `origin contacts`, `origin backup` / `origin restore`, `origin doctor`, `origin completions`, & `origin ssh`: daily-driver sovereign QoL workflows sharing one encrypted root.
2. **Untrusted AI Surface (Zero Raw Secrets):**
   - **`origin guard mcp-wrap -- <mcp-cmd>`:** drop-in stdio wrapper for existing harness configs — injects `org_guard_*` handles + loopback HTTP/TLS proxy and scrubs echoed secret bytes out of JSON-RPC responses before the LLM context sees them.
   - **`origin mcp`:** native zero-secret MCP server (`origin_status`, `origin_http_request`, `origin_scan`, `origin_verify`, `origin_memory_query`, `origin_memory_propose`, `origin_memory_verify`) returning versioned `schema_version: "1"`, `status`, `error_type`, `retryable`, and `next_actions` JSON envelopes.
   - **`origin guard hook`:** deterministic `PreToolUse` firewall (`exit 2` fail-closed outside the LLM) blocking reads of `.env`, `~/.ssh`, `~/.aws`, `~/.origin`, `secrets.ogv`, `memory.ogm`, `pass.ogp`, `contacts.ogc`, and credential exfiltration.

### 2.2 Capability Grants (`OriginGrant`)
AI requests to `agent.sock` require an explicit, time-bounded, PQ-signed `OriginGrant`:
- Example capabilities: `guard:http:POST:https://api.github.com/repos/me/*`, `memory:read:project/foo`, `memory:write_untrusted:project/foo`, `scan:workspace`, `notary:verify`.
- Default deny: untrusted agents can **never** unlock vaults, export raw secrets (`guard:export`), decrypt arbitrary user files (`seal:decrypt`), or overwrite `trusted` human memories.

---

## 3. Suite Consolidation & Competitive Beat-Sheet (33 Crates → 5 Products)

| Origin Product | Incumbents Beaten | Core Pain Point Solved | Backing Crates |
| :--- | :--- | :--- | :--- |
| **`origin guard`** | 1Password CLI, Bitwarden CLI, Infisical, SOPS, dotenvx | Closed-source/cloud dependency, verbose secret leaks in shell history, self-hosting ops burden, `.env` exposure in agent contexts | `origin-guard`, `arca`, `origin-pass`, `origin-secrets` |
| **`origin memory`** | Mem0, Zep (Graphiti) | Cloud migration lock-in, persistent memory poisoning via prompt injection, plaintext vector PII | `origin-memory`, `origin-db`, `origin-provenance`, `origin-proof`, `origin-attest` |
| **`origin seal` & `notary`** | GPG, `age`/`rage`, Sigstore/Cosign | GPG complexity/forced slow compression, `age` lacking signatures, Sigstore online Fulcio/Rekor requirement + public metadata leaks | `origin-envelope`, `origin-notary-core`, `origin-archive`, `origin-shard` |
| **`origin scan`** | Gitleaks, TruffleHog, Trivy, IBM CBOMkit | False-positive alert floods on AI test mocks causing `--no-verify`, slow network verification, blind to agent config leaks | `origin-cbom`, `origin-guard::hygiene`, `origin-entropy` |
| **`origin tunnel`** | Tailscale, Headscale, Mullvad VPN | Coordination server metadata logs, manual Headscale maintenance, WireGuard lacking native PQC handshake | `vallum` (Suite `0x0004` Noise), `origin-channel` |

### Consolidation Discipline
- Unified on `origin-crypto-sdk v0.9.0` (`origin-tools` / `origin-db` / `origin-memory` upgrade from `0.7.2`; `arca` / `vallum` upgrade from `0.8.1`).
- Non-core crates (`origin-crawler`, `origin-payments`, `origin-wallet`, `stoa`, `origin-vcs`, `origin-schnorr`, `origin-stealth`) remain separated/parked so the flagship `origin` attack surface stays minimal and auditable.

---

## 4. Anti-Reverse-Engineering Policy (`REA` vs. `BLA` vs. `shroud`)

### Threat Model Reality
- **`REA` (`morluto/rea`)** connects AI coding agents directly to Ghidra, IDA Pro, JADX, Frida, and Binwalk via MCP to dissect binaries/WASM/bundles into specifications and rebuild equivalent code.
- **`qybaihe/bla`** counters AI decompiler agents through decoy poisoning, budget/context exhaustion (ASAR/WASM/section padding), and hallucination traps while keeping runtime equivalence.
- **Origin already owns `shroud`:** AST-level Rust MBA arithmetic, opaque predicates, control-flow flattening, runtime string encoding, identifier HMAC-BLAKE3 scrambling, binary sealing (`shroud seal`), binary leak auditing (`shroud audit-binary`), and signed `Ed25519 + Falcon-1024` provenance + `origin-canary`.

### Strict Kerckhoffs Trust Rule (What Gets Protected & What Stays Clean)
1. **NEVER obfuscate or BLA-poison the free open-source cryptographic engine or CLI** (`origin-crypto-sdk`, `origin-policy`, `origin-identity`, `origin-envelope`, `origin-guard`, `origin` CLI):
   - Paranoid security engineers will immediately reject a password vault or crypto tool whose shipped binary contains synthetic anti-disassembly traps or unverifiable obfuscation. Reproducible builds and readable OSS source are our credibility moat.
2. **DO upgrade `shroud` with Anti-REA (`BLA`-style) defenses for proprietary/commercial binaries:**
   - Protect **Stage 2+ commercial artifacts** (e.g., paid native Desktop GUI builds, proprietary license/sync clients) against `REA` automated cloning — pairing `shroud`'s real compiler/AST transforms + signed `origin-canary` provenance with anti-LLM context-exhaustion & hallucination decoy passes.
   - Ship upgraded **`shroud` (Anti-REA Edition)** as its own standalone developer-defense product for commercial Rust/polyglot/WASM teams.

---

## 5. Canonical Protocol Registry & Anti-Conflict Rules (`L0`–`L7`)

Across `origin-envelope`, `vallum`, `stoa`, `arca`, `origin-tools`, and `origin-crypto-sdk`, every layer is assigned to **one canonical owner**. Rather than breaking internet interoperability by inventing bespoke wire replacements for TLS or OpenSSH, Origin hardens each protocol right at its trust, metadata, or post-quantum failure boundary.

| Layer | Canonical Protocol & Owner | What It Hardens | Retired / Deferred Duplicates |
| :--- | :--- | :--- | :--- |
| **`L0` — Crypto Kernel** | `origin-crypto-sdk` `v0.9.0` + `origin-policy` | Suite `0x0004` (`X25519 + sntrup761 + HQC-128`), 3-family archival signatures (`Ed25519 + Falcon-1024 + SLH-DSA`), committing `ChaCha20-BLAKE3` | Fail-closed policy rejects `Falcon-512` and classical-only defaults |
| **`L1` — Sovereign Identity** | `OIP-1` (`origin-identity`: `OIDB`/`ORGB`/`OSHD`, `HKDF-SHA3-512`) | One master seed -> 10+ domain-isolated subkeys, P2 decoy slot isolation, zero-PII 16-digit account hash | Do not spawn parallel root-seed or key-derivation trees in downstream apps |
| **`L2` — Objects & Provenance** | `OENV` v1 (`origin-envelope`, `origin-notary-core`, `basanite`) | Hardens GPG / `age` / Sigstore with offline 3-family PQ proofs and post-lattice sealing | Prefer `OENV` over classical `ssh-keygen -Y` for future `vallum mesh` peer-set signing |
| **`L3 / L4` — Hardened Transit** | **Vallum** (`vallum-core` + `vallum-tunnel` + **ADR-0042** L4 stream conduit / TLS 1.3 / QUIC outer carrier + JA4T normalization) | Hardens VPN & TCP/UDP/TLS transit against HNDL (`0x0004` + fresh-handshake epoch ratchet), DPI (`lwo`, Caddy `101 Upgrade`), and `JA4T` MSS clamping leaks | **Retire `origin-channel`'s classical-only Noise IK** for new products; keep `MOOR` strictly as shaping-technique reference (Vallum **ADR-0025**) |
| **`L5` — SSH Custody** | **Standard OpenSSH** + `origin ssh agent` (`SubkeyDomain::Ssh`) + **Vallum ADR-0035** (`setup --remote`) | Eliminates plaintext `~/.ssh/id_*` private keys on disk via a `0600` key-injection-proof agent socket while keeping 100% OpenSSH/Git compatibility | **Do NOT invent a bespoke SSH wire protocol**; harden custody locally and reserve PQ authentication/config verification for `OENV` |
| **`L6` — Agent Boundary** | **`OACP-1`** (`origin-guard` daemon + MCP + hooks + `origin-memory`) | Hardens HTTP/API credentials, local file access, and memory provenance against prompt injection and exfiltration | Keep `arca` strictly for offline remote/headless hosts requiring sealed credential delivery |
| **`L7` — P2P Agent Economy** | **`STOA`** (`stoa/SPEC.md`, `RELAY.md`) | Autonomous P2P discovery (`TraceRank`), CRDT registries, Snowball conflict sets, sub-cent payment rails over identity-pinned QUIC | Stays decoupled from `origin` CLI core and never competes as a general L3/L4 VPN |

### Explicit Cross-Repo Ruling Summary
1. **Transport — Vallum Wins (`L3`/`L4`):** All hardened general-purpose network tunneling converges on `vallum` (`vallum-core` Suite `0x0004` + `vallum-tunnel` + **ADR-0042** rootless L4 stream conduit, TLS 1.3 / QUIC outer carrier, and JA4T normalization). New origin crates must never introduce a competing Noise/VPN handshake; `origin-tools/origin-channel` and `origin-network` remain superseded by `vallum`, while `stoa` stays scoped to `L7` P2P agent-economy overlays.
2. **SSH — Hardened Custody Over Standard Wire (`L5`):** `origin ssh agent` (`SubkeyDomain::Ssh`) serves deterministic `ssh-ed25519` authentication over standard OpenSSH `agent` framing and refuses foreign `ADD_IDENTITY`/`REMOVE_IDENTITY` mutations. Paired with Vallum **ADR-0035** (`setup --remote` over SSH), this gives zero-disk-key custody with zero protocol bifurcation. If `vallum mesh` distributed peer sets are later implemented, sign peer-set bundles with 3-family PQ `OENV` rather than classical `ssh-keygen -Y`.
3. **Zero-PII Accounts — Converge `OIP-1` and `vallum-desk` (`ADR-0045`):** Both `OIP-1` (`origin account`) and `vallum-desk` implement the Mullvad-style 16-digit zero-PII account model. `vallum-desk` should accept a client-derived `OIP-1` blind `service_hash` / credential token during signup and voucher redemption so users never carry two separate 16-digit account numbers across Origin and Vallum.
4. **Root Identity & Agent Grants:** `origin-identity` (`HKDF-SHA3-512` + `OIDB`/`ORGB` + `OSHD`) is the single canonical sovereign root. Should `STOA` later integrate with a local Origin vault, derive its keys from `SubkeyDomain::Custom("stoa/v1")` instead of maintaining a separate `HKDF-BLAKE3` root seed format. Locally running coding harnesses always use `OACP-1` (zero raw secrets exposed); `arca` handles remote disconnected workers where raw secret delivery is explicitly required.
