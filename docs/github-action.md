# Origin Notary GitHub Action — Post-RSA Release Signing

Replace `gpg --detach-sign` / RSA release signatures with a single offline-verifiable Merkle checkpoint signed across **three independent cryptographic families**:

- **Classical ECC:** Ed25519
- **Structured Lattice:** Falcon-1024
- **Hash-Based (lattice-free):** SLH-DSA-SHAKE-128f (FIPS 205)

Every signature wraps dual content digests (`SHA3-256` + `BLAKE3`) in an ASCII-armored `OriginEnvelope` (`OENV` v1) bound to your repository and tag context.

## 1. Provision a Signing Key (One-Time, Local)

Generate a passphrase-protected `ORGB` v2 key blob and export its base64 form for GitHub Actions Secrets:

```bash
origin-notary keygen --out notary-release.blob --tier standard
base64 -w0 notary-release.blob   # store in secret ORIGIN_NOTARY_KEY_B64
```

Store `ORIGIN_NOTARY_KEY_B64` and `ORIGIN_NOTARY_PASSPHRASE` in your repository or environment secrets. Do **not** commit `notary-release.blob`.

## 2. Sign Release Artifacts in CI

```yaml
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # Build your release binaries / tarballs into dist/
      - run: mkdir -p dist && tar -czf dist/app.tar.gz README.md

      - name: Notarize release artifacts (Ed25519 + Falcon-1024 + SLH-DSA)
        id: notary
        uses: KidIkaros/origin-envelope@v0.4.0
        with:
          mode: notarize
          paths: "dist/app.tar.gz"
          key-b64: ${{ secrets.ORIGIN_NOTARY_KEY_B64 }}
          passphrase: ${{ secrets.ORIGIN_NOTARY_PASSPHRASE }}
          out-stem: "dist/release"

      - name: Verify notarized release artifacts
        uses: KidIkaros/origin-envelope@v0.4.0
        with:
          mode: verify
          out-stem: "dist/release"
          pubkey-file: ${{ steps.notary.outputs.pubkey-path }}
```

## 3. Outputs Emitted Alongside Releases

- `<stem>.manifest.json` — deterministic path list, byte sizes, `SHA3-256`, and `BLAKE3` digests
- `<stem>.checkpoint.json` — Merkle root over the manifest
- `<stem>.proof` — ASCII-armored `OENV` v1 3-family detached proof
- `<stem>.pubkey.json` — public verification key bundle (safe to distribute)

Downstream users verify releases completely offline with either `origin-notary verify` or the browser Drop-Zone in `origin-web`.
