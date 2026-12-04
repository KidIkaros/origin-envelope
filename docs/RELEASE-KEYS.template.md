# RELEASE-KEYS.md — release-signing trust chain for <PROJECT>

> Template v2 (two-tier). Replace `<…>` placeholders byte-exactly. Publish
> this file in the project repository AND across independent channels —
> wide dispersion is the distribution mechanism: website, forges, docs,
> anywhere consumers might independently encounter it. No single channel
> is trusted; consistency across channels is the evidence.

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
documents** (successor precommitments). It is custodied offline; its
recovery phrase exists on paper, never digitally.

## 2. Operational grants (hot keys sign releases)

Releases are signed by operational keys authorized by root-signed
`origin-release-grant-v1` documents. Each grant is published byte-exact
with its proof (`grant.osig`):

| grant file | project | window (UTC) | status |
|---|---|---|---|
| `<grant-….json>` | `<project>` | `<not-before>` .. `<expires>` | active / revoked |

Verify a grant:

```
origin-notary grant-verify <grant.json> --pubkey root.pubkey.json
```

## 3. Verifying a release (chain)

```
origin-notary release-verify <release-manifest.json> \
  --pubkey root.pubkey.json \
  --chain --grant <grant.json> --op-pubkey <op.pubkey.json> \
  [--revocation <revocation.json>] \
  --files <artifact-dir>
```

The chain proves: root pin → grant validly signed by the root → grant in
scope for this project → release time inside the grant window → no valid
revocation → operational signature over the canonical manifest → artifact
digests. Grants bound *issuance*, not verification: old releases keep
verifying after a grant expires. Exit 2 means artifact drift — do not
trust the artifact set even though the signature chain is valid.

## 4. Revocations

A revocation is a root-signed `origin-release-revocation-v1` document.
Verifiers presented with a validly-signed revocation fail closed. Past
revocations (if any) are listed here byte-exact with their proofs.

## 5. Continuity (root rotation)

The root precommits to its successor in a signed
`origin-release-continuity-v1` document, published well before any
rotation. Never trust a successor key that was not precommitted here —
an unprecommitted "new key" announcement is the signature of a compromise,
not a rotation.

| document | successor fingerprint | declared | proof |
|---|---|---|---|
| `<continuity-….json>` | `<hex64 or none yet>` | `<date>` | `<continuity-….osig>` |

Verify:

```
origin-notary continuity-verify <continuity.json> --pubkey root.pubkey.json
```
