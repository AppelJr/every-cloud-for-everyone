[![Swift](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/swift.yml/badge.svg)](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/swift.yml)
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

MIT — see [LICENSE](LICENSE).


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
