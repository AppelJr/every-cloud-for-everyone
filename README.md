[![Swift](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/swift.yml/badge.svg)](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/swift.yml)
[![Offline dispatcher](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/offline-dispatcher.yml/badge.svg)](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/offline-dispatcher.yml) [![Portable sealer core](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/portable-sealer.yml/badge.svg)](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/portable-sealer.yml)

# every-cloud-for-everyone

> **When companies write a privacy policy and don't follow it, we enforce their own policy — keeping every customer safe with their own key.**

A Swift package that applies client-side encryption on top of every major cloud provider so the provider's own end-to-end encryption promise is kept, regardless of what their servers actually do.

---

## How it works

Every cloud account is *sealed* before any data leaves your device:

1. A passphrase is used to derive a 256-bit key with **Scrypt** (a memory-hard KDF similar in purpose to Argon2id, provided by CryptoSwift).
2. The plaintext is encrypted with AES-GCM — the cloud provider only ever receives ciphertext.
3. A SHA-256 integrity digest (Blake3-compatible interface) is computed and stored locally.
4. QResist monitors uplinks; if a digest mismatch is detected the uplink is killed.
5. LockdownMode can be activated to block all non-essential network traffic.

```
User passphrase
      │
      ▼
  Scrypt (memory-hard) ──► 256-bit key
      │
      ▼
  AES-GCM seal ──► ciphertext uploaded to cloud
      │
      ▼
  Blake3Hasher ──► integrity digest stored on-device
      │
      ▼
  QResist validates digest on every sync
```

---

## Supported cloud providers

| Category | Providers |
|---|---|
| Consumer | iCloud · Google Drive · OneDrive · Dropbox · MEGA · pCloud · Sync.com |
| Enterprise | AWS S3 · Azure Blob · Google Cloud Storage · Backblaze B2 · Wasabi · Cloudflare R2 · DigitalOcean Spaces |
| Self-hosted / privacy-first | Nextcloud · Box · SpiderOak · Tresorit · Proton Drive · Filen |
| Other infrastructure | Oracle Cloud · IBM Cloud · Alibaba Cloud · Tencent Cloud |

---

## Project structure

```
Package.swift
Sources/
  EveryCloudForEveryone/
    Models/
      CloudProvider.swift
      EncryptionMode.swift
    Core/
      ContractEnforcer.swift
      UniversalCloudSealer.swift
      QResist.swift
      LockdownMode.swift
      KeyManager.swift
    Crypto/
      Blake3Hasher.swift
      Argon2Wrapper.swift
Tests/
  EveryCloudForEveryoneTests/
```

---

## Getting started

### Requirements

- Swift 5.9+
- Linux (Ubuntu 22.04+) or macOS 13+

### Add as a Swift package

```swift
// Package.swift
dependencies: [
    .package(url: "https://github.com/AppelJr/every-cloud-for-everyone.git", branch: "main")
],
targets: [
    .target(dependencies: [
        .product(name: "EveryCloudForEveryone", package: "every-cloud-for-everyone")
    ])
]
```

### Quick example

```swift
import EveryCloudForEveryone

let results = UniversalCloudSealer.shared.sealAll(passphrase: "user-passphrase")

let claim = ContractEnforcer.PolicyClaim(
    provider: "iCloud",
    claim: "End-to-end encryption so only you and the recipient can read your data.",
    promisesE2E: true,
    promisesUserKeys: false
)
let outcome = ContractEnforcer.shared.enforce(claim: claim)

QResist.shared.arm()
let onDevice = Blake3Hasher.hash(myFileData)
QResist.shared.validate(digest: fromServer, expectedDigest: onDevice, provider: "iCloud")
```

---

## Running the tests

```bash
swift test
```

---

## License
## Sovereignty License 2.2.2

Schedule A — Commercial Royalty Schedule

Schedule version: A-1.0
Associated license: SOVEREIGNTY LICENSE 2.2.2

This schedule must be completed and approved before Commercial Exploitation is authorized.

A.1 Commercial authorization

The commercial agreement must identify the authorized commercial licensee; covered repositories and artifacts; authorized activities; geographic scope if restricted; authorization period; permitted distributors and intermediaries; and reporting and payment responsibility.

A.2 Royalty calculation

The selected model and actual rate must be documented in an executed schedule:

Model	Rate
Revenue-based	To be specified in executed schedule
Usage-based	To be specified in executed schedule
Fixed fee	To be specified in executed schedule
Hybrid	Components and rates to be specified
A.3 Accounting

The schedule must define Gross Attributable Revenue; permitted deductions; refund and chargeback treatment; usage measurement; currency and conversion; reporting period; payment deadline; responsible reporting entity; and audit procedure.

A.4 No authorization by omission

An incomplete or unsigned Schedule A creates neither a calculable royalty rate nor commercial rights. Commercial Exploitation requires a completed, valid commercial authorization.

Schedule B — Repository Ownership Manifest

Every repository must identify the materials to which this license applies. The manifest must not claim verified ownership or authority until supporting evidence exists.
```
{
  "manifest_type": "sovereignty-ownership-manifest",
  "manifest_version": "1.0.0",
  "license": {
    "name": "SOVEREIGNTY LICENSE",
    "version": "2.2.2",
    "document_digest_algorithm": "SHA3-512",
    "document_digest": "GENERATE_FROM_FINAL_PUBLISHED_DOCUMENT"
  },
  "repository": {
    "name": "REPOSITORY_NAME",
    "url": "REPOSITORY_URL",
    "default_branch": "DEFAULT_BRANCH"
  },
  "ownership": {
    "licensor": "IDENTIFIED_LAWFUL_OWNER",
    "authority_verified": false,
    "verification_evidence": []
  },
  "covered_materials": [],
  "excluded_materials": [],
  "third_party_dependencies": [],
  "commercial_authorization": {
    "enabled": false,
    "schedule": null
  },
  "version_history": {
    "previous_version": null,
    "previous_digest": null
  }
}
```
Schedule C — Version and integrity record

Every published release must preserve: license name and version; actual publication and effective dates; previous version and its preserved digest; current digest generated from exact published bytes; digest algorithm SHA3-512; change summary; identified lawful approval authority; and immutable release artifact. A digest must not be represented as verified until calculated from final bytes.

Schedule D — Change history

Version	Description
1.2	Earlier distribution-ledger and recorded-distribution royalty framework
2.2.2	Revised commercial-exploitation model, royalty accounting, immutable version history, ownership boundaries, and provenance requirements
Historical versions must remain preserved. This history does not independently establish publication or legal effectiveness of an earlier version.

END OF SOVEREIGNTY LICENSE 2.2.2


## Device SCAR Evidence Update — 2026-12-15

A December 2026 iSH recovery session recorded a device-side Ed25519 evidence chain. The captured terminal evidence includes successful OpenSSH verification of the `scar-event.json` signature for signer `Derek` under namespace `scar`, plus a tamper test that rejected a modified event. The event and attribution receipt signatures were reported verified in the recovery session. The owner reports that final-seal signature verification was also executed earlier in shell history; the supplied final-seal excerpt captures the SHA3-512 digests and final status output, but not the verifier's `Good "scar" signature` line itself.

Final-seal manifest SHA3-512:

```text
2bea057829a468bd92f502bcd94bc44896c4d211ffea8caa86d27a67672c749cb0306353c278da80a501715ad5b6f4ec7e6d88a352db081ebfe1b4bcf0ce8471
```

Final-seal signature-file SHA3-512:

```text
cb85d1540363e30d1fb693a839d0b0995a054ae3abdf5166d79c962107d54633fef1e7b6c79c43f44d221f2ba002461fbda925209412fd8cee02797b0406c902
```

The recovery dump reports `operations.jsonl` as 21 valid JSON records, including the owner-requested shell-recovery event. These device-side signatures and digests establish evidence for the named artifacts only. They do **not** by themselves prove that this repository's runtime emits signed SCAR records, that a remote/Merkle anchor exists, or that the separate recovery delivery archive was completed. Preserve those distinctions in repository-specific implementation and release claims. The device recovery record also reports `commands.history` absent at its configured path and `scarlog.sh` not persisted; those remain open recovery-tooling items.

## Parallel-12 integration

The [local integration contract](integration/sovereignty-pipes/README.md) mirrors the canonical [Genesis company-pipes manifest](https://github.com/AppelJr/Genesis/blob/main/integration/sovereignty-pipes/company-pipes.json). This repository participates as one node in a shared twelve-member dependency graph—not as one dedicated execution pipeline per repository or part of a fixed sixty-pipeline model. Only task-required participants are invoked.

**Local role and current status:** every-cloud-for-everyone supplies client-side encryption and cloud-sealing components. It is a federation service node, not a provider lane or an authority issuer.

The registry is a contract, not runtime proof. Production activation remains fail-closed until task-bound authorization, credential isolation, egress policy, runtime tests, and recoverable SCAR evidence are verified.


## SCAR device-signature evidence — 2026-12-29

**Correction: the owner-provided device event is signed and its Ed25519 signature was successfully verified. It must not be described as unsigned, awaiting signature, or signature-unverified.**

Evidence supplied from the owner's iSH terminal:

- Evidence reference: `device-scar-001` (event timestamp `2026-12-11T14:03:00Z`).
- Signature: SSHSIG / Ed25519, namespace `scar`; detached signature file `event.json.sig`.
- Verification: `ssh-keygen -Y verify` returned `Good "scar" signature for Derek` with key fingerprint `SHA256:SJnfIL40HIANkOq52twnHOpAkPMvfVTppFPN8hfDRq0` — **PASS**.
- Event-byte digest: SHA-256 `5f871b11155e1c0f3240766b58960213644a63e1cdd99490f0ab5a86c5af8f25`; `sha256sum -c` returned `event.json: OK` — **PASS**.
- Bundle integrity: `bundle.sha256` verification returned OK for `event.json`, `event.json.sig`, `allowed_signers`, and `verification.txt` — **PASS**.

These results establish the signature and the listed SHA-256 file-integrity checks for the supplied device evidence. They do **not** establish other properties:

| Property | Evidence status |
|---|---|
| Device event Ed25519 signature | **SIGNED / VERIFIED — PASS** |
| Event and bundle SHA-256 integrity checks | **PASS** |
| Provider token/billing measurement | **PENDING_MEASUREMENT** (event payload) |
| Persistent SCAR ledger append/read-back | **NOT_ESTABLISHED** |
| BLAKE3 event hash / chain finalization | **NOT_ESTABLISHED** |
| Merkle inclusion proof | **NOT_ESTABLISHED** |
| ML-DSA-87 signature on this SCAR event | **NOT_ESTABLISHED** |
| ML-DSA-87 + Ed25519 dual-signature on this SCAR event | **NOT_ESTABLISHED** |

Do not transfer the Ed25519 PASS to ledger persistence, BLAKE3, Merkle, ML-DSA-87, or ULPA accounting. Conversely, do not downgrade this verified Ed25519 signature to `UNSIGNED` because those separate controls remain open. GateOne task-authorization ML-DSA-87 evidence is a distinct artifact and is not proof of ML-DSA-87 signing of this SCAR event.

Provenance note: this status records the owner's supplied terminal transcript; it is not a claim that this repository independently re-ran verification or that the event has been appended to a repository ledger. Preserve the original event bytes and signature unchanged.
