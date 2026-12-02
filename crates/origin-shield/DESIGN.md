# Origin Shield Design System (`DESIGN.md`)

> Synthesized from real-world dark developer and security product specifications on [refero.design/styles](https://refero.design/styles):
> - **Linear** — *"instruments after midnight"* ([refero.design/styles/3affd07f-e21e-46a4-8aee-26accba689a6](https://refero.design/styles/3affd07f-e21e-46a4-8aee-26accba689a6))
> - **Axiom** — *"ember-lit machine room"* ([refero.design/styles/39f9e47d-d764-4326-b9e6-0dea27b9c2e0](https://refero.design/styles/39f9e47d-d764-4326-b9e6-0dea27b9c2e0))
> - **Neon** — *"phosphor signal machinery"* ([refero.design/styles/640095e2-c865-4916-8d6b-c4f885d6d406](https://refero.design/styles/640095e2-c865-4916-8d6b-c4f885d6d406))

Origin Shield follows a **zero-CDN, strict-CSP** (`default-src 'self' 'unsafe-inline'`) dark instrument aesthetic designed for post-quantum key custody, AI credential firewalling, and cryptographic auditing.

---

## 1. Color System (True Carbon + Phosphor Signal)

Never tint base surfaces with blue-slate Tailwind hues. Reserve saturated phosphor green strictly for live runtime posture, cryptographic verification, and terminal readouts.

| Role | Token | Value | Usage |
| :--- | :--- | :--- | :--- |
| Canvas | `--bg` | `#08090a` | Primary page canvas (Linear midnight) |
| Rail / Bezel | `--bg-rail` | `#0b0c0e` | Sidebar, frosted topbar, outer bezel housings |
| Well | `--surface-well` | `#0c0d0f` | Recessed rows, inset inputs, checklist cells |
| Panel | `--surface` | `#101113` | Instrument cards & inner bezel wells |
| Control | `--surface-2` | `#16181b` | Secondary buttons & elevated popovers |
| Control Hover | `--surface-hover` | `#1c1f24` | Hover fill for interactive controls |
| Matrix Rule | `--rule` | `#1f2023` | `1px`-gap shared-border grid separators |
| Divider | `--divider` | `rgba(255, 255, 255, 0.08)` | Hairline topbar/sidebar seams |
| Heading | `--fg` | `#f7f8f8` | Primary titles, active labels, split claims |
| Body | `--body` | `#d0d6e0` | Prose, explanations, secondary details |
| Muted | `--muted` | `#8a8f98` | Support copy, descriptions, inactive nav |
| Dim | `--dim` | `#62666d` | Monospace eyebrows, metadata, timestamps |
| Primary CTA | `button.primary` | `#f2f3f5` ink `#08090a` | High-contrast Linear action pill/button |
| Phosphor Signal | `--accent` | `#34d59a` | Active nav rail bar, focus ring, key highlights |
| Live Telemetry Dot | `--status-live` | `#00e599` | Operational status indicator (`livePing`) |
| Terminal Strip | `--strip-bg` / `--strip-fg` | `#0b1913` / `#cae6dc` | Cryptographic proofs, inspect dumps, CLI output |
| Warn / Quarantine | `--warn` | `#fbbf24` | Pending same-UID approvals & backup nudges |
| Danger / Revoke | `--bad` | `#f87171` | Lock RAM, revoke trust, critical errors |

---

## 2. Typography & Hierarchy

- **System sans stack (`--sans`):** `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, system-ui, sans-serif` (zero external font fetches).
- **Monospace stack (`--mono`):** `ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace` with `.tnum { font-variant-numeric: tabular-nums; }`.
- **Weight & Tracking:** Prefer crisp `font-weight: 500–550` with tight tracking (`-0.022em` on headings) over heavy `700` bold weights; convey hierarchy via luminance contrast (`#f7f8f8` vs `#8a8f98` in `.hero-split`).
- **Uppercase Telemetry Eyebrows (`.eyebrow`):** `11px`, monospace, `0.09em` tracking, `--dim` ink (`ORIGIN SHIELD // SUITE 0x0004`).

---

## 3. Geometry, Framing & Motion

- **Machined Double-Bezel Frames (`.auth-card` / `.panel.bezel`):** `14–16px` `#0b0c0e` outer casing with `5–6px` bezel padding surrounding a `9–10px` `--surface` inner well bordered by `1px rgba(255,255,255,0.07)`.
- **1px Shared-Border Matrices (`.stats-grid`, `.pillar-grid`, `.checklist-grid`):** `background: var(--rule); padding: 1px; gap: 1px;` over square `#0d0e10` / `#101113` cells so neighboring telemetry cells share crisp hairline dividers instead of floating shadows.
- **Compact Console Controls:** `7px` radius buttons & inputs (`34px` height) with `>=40px` `::after` hit targets, `scale(0.96)` tactile press, `0.15s` explicit `transition-property` (never `transition: all`), and contextual Copy-to-Check SVG cross-fades.
- **Navigation & Command Palette:** `15x15` monochrome stroke icons, left accent indicator bar on active sidebar items, pinned bottom `SUITE 0x0004 · LOCALHOST ONLY` rail footer, and a topbar `.cmdk-trigger` (`Ctrl+K`) with physical `.kbd` keycap depth.
