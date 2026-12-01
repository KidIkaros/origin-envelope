#!/usr/bin/env bash
# Package origin-notary: static Linux x86_64 binary + README + LICENSE + SHA256SUMS.
set -euo pipefail
cd "$(dirname "$0")/.."
VER=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
OUT="dist/origin-notary-v${VER}-linux-x86_64.tar.gz"
cargo build --release -p origin-notary
mkdir -p dist
TMP=$(mktemp -d)
mkdir -p "$TMP/origin-notary-v${VER}"
cp target/release/origin-notary README.md LICENSE "$TMP/origin-notary-v${VER}/"
tar -czf "$OUT" -C "$TMP" "origin-notary-v${VER}"
rm -rf "$TMP"
cd dist && sha256sum "$(basename "$OUT")" > SHA256SUMS && cd ..
echo "packaged: $OUT"
cat dist/SHA256SUMS
