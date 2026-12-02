# Origin Suite Capacity, Concurrency & Operational Budgets

Origin is a **local-first, zero-cloud single-host security suite**. Every transport boundary (`agent.sock`, `ssh-agent.sock`, `GuardProxy`, `Origin Shield`, and `origin mcp`) enforces deterministic resource limits so a misbehaving AI agent or heavy local crypto operation cannot starve human controls or exhaust OS threads/memory.

---

## 1. Concurrency & Request Size Ceilings

| Boundary | Constant | Limit | Behavior When Exceeded |
| :--- | :--- | :--- | :--- |
| OACP-1 Daemon IPC (`origin-guard::daemon`) | `MAX_IPC_WORKERS` | `32` concurrent workers | Connection dropped immediately |
| OACP-1 IPC Frame Size | `MAX_IPC_LINE_BYTES` | `4 MiB` per JSON line | Connection closed fail-closed |
| Loopback Proxy (`origin-guard::proxy`) | `MAX_PROXY_WORKERS` | `64` concurrent workers | Returns `503 Service Unavailable` & drops |
| Loopback Proxy Body (`origin-guard`) | `MAX_REQUEST_BODY_BYTES` | Shared HTTP cap | Returns `400 Bad Request` |
| SSH Agent (`origin-guard::ssh_agent`) | `MAX_SSH_WORKERS` | `16` concurrent workers | Connection dropped cleanly |
| Origin Shield HTTP (`origin-shield`) | `MAX_SHIELD_WORKERS` | `24` concurrent workers | Returns `503 Service Unavailable` JSON |
| Origin Shield SSE (`origin-shield`) | `MAX_SSE_CLIENTS` | `8` concurrent streams | Returns `503 Service Unavailable` JSON |
| Origin Shield Upload/Seal Body | `MAX_REQ_BYTES` | `16 MiB` per request | Truncated / rejected (`>16 MiB`: use `origin` CLI streaming) |

---

## 2. MCP Harness Budgets & Idempotency

| Policy | Default | Maximum / TTL | Notes |
| :--- | :--- | :--- | :--- |
| `origin_http_request` `max_response_bytes` | `32 KiB` | `256 KiB` | UTF-8 safe truncation with `truncated: true`, `total_bytes`, `omitted_bytes`, and `truncation_hint` |
| `origin_scan` `max_findings` | `50` findings | Uncapped by filter | Emits `truncated: true` + `total_findings` |
| `DaemonOptions::max_http_requests_per_min` | `60 req/min` per secret | Configurable on unlock | Sliding 60s window; triggers `rate_limited` (`retryable: true`) + `proxy.rate_limited` event |
| `DaemonReq::HttpRequest` `idempotency_key` | Optional string | `256` entries / `600s` TTL | Prevents duplicate side effects on `POST`/`PUT`/`DELETE` retries |

---

## 3. Storage & Latency Targets (Single-User Host)

- **Argon2id KDF Unlock Tiers:**
  - `Standard`: ~`0.5–1.5s` unlock on modern desktop CPU.
  - `Sovereign`: max Argon2id memory hardness (~`2–5s`).
  - `Nano`: `<0.15s` (for constrained VMs / automated CI tests only — reduced offline resistance).
- **Encrypted Containers (`.oidb`, `.orgb`, `.ogv`, `.ogp`, `.ogm`, `.ogc`):**
  - Target comfortable scale: up to `10,000` password entries / contacts / memory facts (~`<10 MiB` JSON-in-AEAD, sub-50ms decrypt/save).
  - For bulk file encryption or directory notarization exceeding `16 MiB`, use the streaming CLI (`origin seal`, `origin-notary`).
- **Backup RPO / RTO:**
  - **RPO:** `7 days` (`BACKUP_STALE_SECS = 604_800`) surfaces a posture warning in Home & `origin doctor`.
  - **RTO:** `< 2 minutes` via either a verified Suite `0x0004` backup (`origin-backup-v1`) or `k-of-n` `OSHD` threshold recovery shards.
