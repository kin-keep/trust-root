# KinKeep Trust Root

[![Verify Trust Root](https://github.com/kin-keep/trust-root/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/kin-keep/trust-root/actions/workflows/verify.yml)

Public, read-only mirror of KinKeep's offline-signed cryptographic trust artifacts. Live copies of these files are served over HTTPS at `https://getkinkeep.app`.

Verify it yourself locally with `./verify.sh`, view the [public latest verification report](https://kin-keep.github.io/trust-root/), or [inspect the automated verification runs](https://github.com/kin-keep/trust-root/actions/workflows/verify.yml).

This repository is mirrored automatically from KinKeep's internal trust repository on every production deployment. Issues and pull requests are disabled.

## Root Identity

- **Root DID (`did:webvh`):** `did:webvh:QmeL8J9aVx5UnAhuA65uGC7VLtqaAPkPwWzPyBArzybNb8:getkinkeep.app`
- **SCID:** `QmeL8J9aVx5UnAhuA65uGC7VLtqaAPkPwWzPyBArzybNb8`
- **PGP Primary Key Fingerprint:** `E35DAF9B754387CDD5C2BF12F75CCB53F9B7DFE9`

## Mirrored Artifacts

| Path | Live URL | Purpose |
| --- | --- | --- |
| `.well-known/did.jsonl` | `https://getkinkeep.app/.well-known/did.jsonl` | Append-only `did:webvh` identity log pinning KinKeep's root verification keys and SCID |
| `.well-known/did-configuration.json` | `https://getkinkeep.app/.well-known/did-configuration.json` | Domain Linkage Credential binding `https://getkinkeep.app` to the root DID |
| `.well-known/pgp-key.txt` | `https://getkinkeep.app/.well-known/pgp-key.txt` | Public PGP key block for verifying signed disclosures and encrypting vulnerability reports |
| `.well-known/security.txt` | `https://getkinkeep.app/.well-known/security.txt` | PGP-clearsigned RFC 9116 security contact and disclosure metadata |
| `whois.vp` | `https://getkinkeep.app/whois.vp` | DID-signed Verifiable Presentation declaring KinKeep's verified identity claims |
| `status/*` | `https://getkinkeep.app/status/*` | DID-signed W3C Bitstring Status List credentials for public revocation checks |
| `signatures/did-pgp-evidence-20261207.asc` | `https://getkinkeep.app/signatures/did-pgp-evidence-20261207.asc` | PGP-clearsigned DID-issued Ed25519 JWT binding the root DID and primary PGP fingerprint |

## Independent Verification

Run the full verification suite from the repository root:

```bash
./verify.sh
```

`./verify.sh` orchestrates `./parity.sh`, installs pinned verification dependencies (`npm ci --ignore-scripts --silent`), and runs `node ./cryptography.mjs` (all scripts read pinned identity and target metadata from `trust-root.json`):

### 1. HTTPS Byte-for-Byte Parity (`./parity.sh`)

- **Requirements:** `bash`, `curl`, `diff`, `mktemp`, `jq` (zero Node/npm).
- **What it checks:** Reads `trustBaseUrl` (`https://getkinkeep.app`) from `trust-root.json`, fetches every mirrored apex artifact (`.well-known/did.jsonl`, `.well-known/did-configuration.json`, `.well-known/pgp-key.txt`, `.well-known/security.txt`, `whois.vp`, `status/*`, `signatures/*.asc`) over HTTPS, and verifies byte-for-byte parity against this repository.

```bash
./parity.sh
```

### 2. End-to-End Cryptographic Verification (`node ./cryptography.mjs`)

- **Requirements:** Node.js + pinned `didwebvh-ts`, `@digitalbazaar/*`, `jsonld-signatures`, `@gonz0/did-linkage`, and `openpgp` installed via `npm ci --ignore-scripts`.
- **What it checks:** Anchored to `trust-root.json` (`QmeL8J9aVx5UnAhuA65uGC7VLtqaAPkPwWzPyBArzybNb8`, `did:webvh:QmeL8J9aVx5UnAhuA65uGC7VLtqaAPkPwWzPyBArzybNb8:getkinkeep.app`, `E35DAF9B754387CDD5C2BF12F75CCB53F9B7DFE9`), verifies:
  1. `.well-known/did.jsonl` log chain, non-deactivation, and SCID.
  2. `.well-known/did-configuration.json` Ed25519 JWS signature, claims, and expirations.
  3. Every `status/*` `eddsa-jcs-2022` proof, expiration, and Bitstring Status List.
  4. `.well-known/pgp-key.txt`, `.well-known/security.txt`, and every `signatures/*.asc` PGP clearsignature.
  5. `whois.vp` `eddsa-jcs-2022` VP and VC proofs, expirations, unrevoked `credentialStatus` indices, and each credential's linked claims and evidence.

```bash
npm ci --ignore-scripts && node ./cryptography.mjs
```

## More Information

- Trust Center: https://www.getkinkeep.app/trust
- Responsible Disclosure Policy: https://www.getkinkeep.app/security
