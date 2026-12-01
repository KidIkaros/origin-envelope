# External anchors — origin-notary checkpoint roots

Publishing a checkpoint root here (and in git history) makes wall-clock
existence externally auditable. Newest last.

## 2026-12-01 — origin-crypto-sdk v0.8.0 release artifacts (dogfood)

Root: `sha3:1502f3befe2ba1dbaa0d892e99dba2085a28381104120a0416798f1b757caf95`
      `blake3:b2d0026fc10a9cf2873a406db7e936d028efe6d648a0df2e2cb6d27bd73865cb`
Context: `origin-crypto-sdk-v0.8.0-release-artifacts`
Files: origin-crypto-sdk-0.8.0.crate, .crate.sha256, v0.8.0.spdx.json
Proof: retained with the sealing key holder (KidIkaros)

## 2026-12-01 — origin-crypto-sdk v0.8.0 release artifacts (v0.1.1 receipt format)

origin-notary root: sha3:3d6ee44d111865cf55bd56c8dbf0aeb6b886f12bf2b364dbff511b018eb8632d blake3:ede3d88ca80a01c0918a711af12669bd916dd539aac11bf817dcb6926999ecff
Context: `origin-crypto-sdk-v0.8.0-release-artifacts`
Files: origin-crypto-sdk-0.8.0.crate, .crate.sha256, v0.8.0.spdx.json
Per-file inclusion receipt: supported (origin-notary-receipt-v1); public-key
bundle published alongside the release. Prior anchors superseded by the
leaf-format change (size now bound into leaves).
