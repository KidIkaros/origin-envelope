# RELEASE-KEYS.md — release-signing trust chain for <PROJECT>

> Template v3 (two-tier + attestation chain). Replace `<…>` placeholders
> byte-exactly. Publish this file in the project repository AND across
> independent channels — wide dispersion is the distribution mechanism:
> website, forges, docs, anywhere consumers might independently encounter it.
> No single channel is trusted; consistency across channels is the evidence.

## 1. Root key (cold — signs delegations and continuity only)

```
root_key_fingerprint: <hex64>
```

Public bundle (safe to share — no secrets):

```json
<contents of root.pubkey.json, byte-exact>
```

The root almost never signs releases directly. It signs **grants**
(delegations to operational keys), **revocations**, and **continuity
documents** (successor precommitments). It is custodied offline; its recovery
phrase exists on paper, never digitally.

## 2. Attestation chain anchor

The project maintains a signed append-only attestation chain in
`release-chain/`. Entries are numbered canonical JSON files with detached
proofs beside them:

```
release-chain/000000.json  release-chain/000000.osig
release-chain/000001.json  release-chain/000001.osig
...
```

The chain records commitments to authority events — genesis, grants,
releases, revocations, continuity declarations — not release contents or
operational telemetry. Sequence ordering is the evidence; entry time fields
are claims, not proof of time.

```
genesis_entry_hash: <hex64 — hash of release-chain/000000.json>
```

This genesis hash is part of the trust anchor, just like the root
fingerprint. It commits the widely-dispersed root public bundle into the
chain at root birth. Never trust a chain whose genesis hash differs from the
value published here.

Verify chain structure, linkage, genesis commitment, and entry signatures:

```
origin-notary log-verify release-chain \
  --pubkey root.pubkey.json \
  [--pubkey <operational.pubkey.json> ...]
```

Every signer appearing in the chain must be represented in the keyring.
Operational public bundles are published byte-exact beside their grants and
releases; pass historical operational bundles with repeated `--pubkey` flags
when verifying a long chain.

## 3. Operational grants (hot keys sign releases)

Releases are signed by operational keys authorized by root-signed
`origin-release-grant-v1` documents. Each grant is published byte-exact with
its proof (`grant.osig`) and the operational public-key bundle it authorizes:

| grant file | operational pubkey | project | window (UTC) | status |
|---|---|---|---|---|
| `<grant-….json>` | `<op-….pubkey.json>` | `<project>` | `<not-before>` .. `<expires>` | active / revoked |

Verify a grant:

```
origin-notary grant-verify <grant.json> --pubkey root.pubkey.json
```

## 4. Verifying a release (grant chain)

```
origin-notary release-verify <release-manifest.json> \
  --pubkey root.pubkey.json \
  --chain --grant <grant.json> --op-pubkey <op.pubkey.json> \
  [--revocation <revocation.json>] \
  --files <artifact-dir>
```

The grant chain proves: root pin → grant validly signed by the root → grant
in scope for this project → release time inside the grant window → no valid
revocation → operational signature over the canonical manifest → artifact
digests. Grants bound *issuance*, not verification: old releases keep
verifying after a grant expires. Exit 2 means artifact drift — do not trust
the artifact set even though the signature chain is valid.

## 5. Requiring attestation-chain inclusion (opt-in strictness)

Consumers who mirror `release-chain/` can additionally require the release
manifest hash to appear in the valid chain as a release event signed by the
same key that signed the release:

```
origin-notary release-verify <release-manifest.json> \
  --pubkey root.pubkey.json \
  --chain --grant <grant.json> --op-pubkey <op.pubkey.json> \
  [--revocation <revocation.json>] \
  --require-log-entry --log-chain release-chain \
  [--log-pubkey <historical-op.pubkey.json> ...] \
  --files <artifact-dir>
```

This is an assurance upgrade, not a requirement for baseline offline
verification. The grant window remains the offline mitigation; the chain is
the detection and evidence layer. `--log-pubkey` is needed only when earlier
entries in the mirrored chain were signed by keys other than the root and the
current operational key.

## 6. Revocations

A revocation is a root-signed `origin-release-revocation-v1` document.
Verifiers presented with a validly-signed revocation fail closed. Past
revocations (if any) are listed here byte-exact with their proofs. Their
attestation entries should also appear in `release-chain/` after the grants
they revoke — that ordering is evidence.

## 7. Continuity (root rotation)

The root precommits to its successor in a signed
`origin-release-continuity-v1` document, published well before any rotation.
Never trust a successor key that was not precommitted here — an
unprecommitted "new key" announcement is the signature of a compromise, not
a rotation.

| document | successor fingerprint | declared | proof |
|---|---|---|---|
| `<continuity-….json>` | `<hex64 or none yet>` | `<date>` | `<continuity-….osig>` |

Verify:

```
origin-notary continuity-verify <continuity.json> --pubkey root.pubkey.json
```

Continuity declarations are also attestation-chain events. The chain proves
where the declaration sits in signed history; interpreting the succession
itself remains consumer policy anchored in this document.
