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
The real release-root ceremony is still pending (note 24 in the vault).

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
- Two-tier signing core+CLI+Shield-API done and rehearsed (note 24 §14). Attestation fabric core+CLI done and rehearsed (note 25 §9): `log-genesis`/`log-append`/`log-verify`, same-ceremony `--log-chain`, opt-in `--require-log-entry`; rehearsal at `~/.origin-test/releases/fabric-rehearsal-2026-12-04/`. Next-session opening move: real ceremony (root birth = genesis) → release train.
