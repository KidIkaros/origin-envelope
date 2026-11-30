# origin-envelope + origin-notary

**Pre-Collapse Re-Notarization** (Obsidian Note 06, Play 3): prove your
contracts, releases, and archives existed *before* any future RSA-2048 /
lattice break — without migrating your live stack and without giving anyone
your keys.

- `origin-envelope` — deep module: versioned, downgrade-resistant detached
  proofs over arbitrary byte streams. v1 implements the detached-proof slice
  of the full `OriginEnvelope` design (Note 01 §2.2 / Note 09); multi-recipient
  encryption (`seal`/`open`) is deliberately deferred until a real
  encryption-shell customer exists.
- `origin-notary` — thin CLI shell: dual-hash (SHA3-256 + BLAKE3) Merkle
  checkpoints over file manifests, sealed with **three independent signature
  families** (Ed25519+Falcon-1024 hybrid + SLH-DSA hash-based).

## Why it sells even if the RSA panic is noise

If RSA-2048 breaks, the damage is *retroactive*: anyone with factoring
capability can forge backdated RSA signatures on historical records. Notarize
now, and a future break cannot rewrite your history. If it never breaks, you
still hold durable zero-custody archival proof. (See `docs/` of
`origin-crypto-sdk` for the evidence-tier framing.)

## Quick start

```bash
# 1. Digest your files (never modifies them; nothing is uploaded)
origin-notary record ~/contracts --out manifest.json

# 2. Seal a Merkle checkpoint (one key controls both signature families)
echo "<64-hex-char-seed>" > seed.hex
origin-notary seal --manifest manifest.json --key seed.hex \
  --context "contracts-2026" --out c1
# → c1.checkpoint.json + c1.proof (armored) + printed root hash

# 3. Anchor the root externally — this is what makes time provable later
git commit --allow-empty -m "origin-notary root: sha3:<…> blake3:<…>"
#   (or DNS TXT, or a transparency log)

# 4. Verify fully offline, any time
origin-notary verify --manifest manifest.json \
  --checkpoint c1.checkpoint.json --proof c1.proof --key seed.hex --files ~/contracts
```

## Honest boundaries (also printed by the tool)

- The proof binds **content + context**, not wall-clock truth. Non-equivocation
  of *time* requires the external anchor step. The tool does not pretend
  otherwise (Note 04 boundary).
- Signatures use `origin-crypto-sdk` 0.8.0 constructions. The hybrid
  composition is **Tier C** (internally verified: KATs, fuzz, 800+ tests;
  no independent audit yet — `AUDIT_PACKAGE.md`). Disclose this in any
  customer-facing UI.
- Bundles sealed with pre-0.8.0 SDK signatures do not verify under 0.8.0
  (H-1 wire-format remediation). This tool generates fresh proofs, so it is
  unaffected.

## Design notes

- Wire format: `OENV | ver | kind | legs | flags | per-leg suite+len+sig |
  context | SHA3-256 || BLAKE3` — every leg signs
  `domain-label ‖ context ‖ both digests` (H-1-style non-separability at the
  envelope layer).
- Policy: two named profiles, no boolean knobs — `TierAHybrid` (hybrid leg)
  and `ArchivalRoot` (requires the lattice-free hash-based leg).
- All verification failures aggregate into one error (no oracle about which
  leg or digest failed). Unknown suite IDs fail closed.
- The SLH-DSA subkey is derived deterministically from the master seed — one
  key file to back up.

## Status

`v0.1.0` — 11/11 envelope tests + end-to-end dogfood green (record → seal →
verify → drift/wrong-key/tamper rejection). Evidence tier: **Tier C until
`AUDIT_PACKAGE.md` scope clears**.
