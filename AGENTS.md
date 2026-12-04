# origin-envelope — agent operating notes

## Test custody position (reuse — do not regenerate)

A persistent TEST notary/release root lives at `~/.origin-test/` for all
testing, rehearsals, and integration work. Never create new throwaway keys
for testing; use this one. Never use it for real releases.

- key blob: `~/.origin-test/release-root-test.blob`
- passphrase file: `~/.origin-test/pass.txt` (`origin-test-passphrase`, non-secret by design)
- recovery phrase: `~/.origin-test/release-root-test.phrase`
- public bundle: `~/.origin-test/release-root-test.pubkey.json`
- pinned test fingerprint: `e32d856ad91f2e077331488313d04da5fe483ad8b438f4d2fd6f60ec67370ed4`

Boundary: this key signs NOTHING real — see `~/.origin-test/README.md`.

## Production release-signing custody (anchored 2026-12-04)

The REAL release root lives at `~/.origin/release/` — see its README.
Machine-centric posture: encrypted blobs + random passfiles, no memorization.

- production root fingerprint: `4737ae64d98940f9c84441c06a20abfcddf8702b00e3ff69edcd328c57c9002a`
- chain genesis hash: `ce2c384536f78c740961c82914f76e210068901e506ce10935a5befe00eb980f`
- canonical chain: `origin-crypto-sdk/release-chain/` (committed)
- trust anchor document: `origin-crypto-sdk/RELEASE-KEYS.md`

Bright lines: production signs real artifacts only; the test key signs
nothing real; if either fingerprint appears in the wrong context it is a
ceremony bug. Release signing uses the OP key (`op.blob`/`op-pass`) under a
root grant — the root stays cold except for grant/revocation/continuity.

## Release signing workflow (origin-notary)

`release-manifest` → `release-sign` → `release-verify` — see note 24 §10.
Zero-lattice signing is minute-scale in debug builds; always use
`--release` binaries/tests. Ignored zero-lattice tests run with
`cargo test --release ... -- --include-ignored`.

## Verification commands

- `cargo check --workspace`
- `cargo test -p origin-notary-core --lib`
- `cargo fmt` is NOT clean repo-wide — do not blanket-format; unrelated files drift.

## Git conventions

Commits stay unpushed unless the user explicitly says otherwise.
`docs/ROADMAP.md` has a pre-existing unrelated modification — do not sweep it
into unrelated commits.
- The release-root ceremony also exists in Origin Shield: Release Root tab → `/api/release/*` (see `crates/origin-shield/src/api_release.rs`). Same blobs and formats as the CLI; `sign` is Presence-gated.
- Two-tier signing core+CLI+Shield-API done and rehearsed (note 24 §14). Attestation fabric core+CLI done (note 25 §9). **CEREMONY EXECUTED 2026-12-04** (note 24 §15): production root anchored, chain genesis at root birth, v0.11.0/v0.12.0/v0.13.0 train signed operationally and chained. Publication (tags/pushes/release assets) is the explicit next step — never push without the operator's say-so.
