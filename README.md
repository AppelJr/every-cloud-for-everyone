[![Swift](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/swift.yml/badge.svg)](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/swift.yml)
[![Offline dispatcher](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/offline-dispatcher.yml/badge.svg)](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/offline-dispatcher.yml) [![Portable sealer core](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/portable-sealer.yml/badge.svg)](https://github.com/AppelJr/every-cloud-for-everyone/actions/workflows/portable-sealer.yml)

# every-cloud-for-everyone

> **When companies write a privacy policy and don't follow it, we enforce their own policy — keeping every customer safe with their own key.**

## Project status

This repository is a work in progress. The Swift package and Python offline-dispatcher adapter are separate components. This repository does **not** yet provide a shared Rust core or production-ready Rust, Python, and JavaScript cryptographic packages. The current cloud-provider names are an intended integration scope, not proof that provider adapters exist or have been verified.

The current `UniversalCloudSealer` prototype records provider/mode metadata; it is not a verified file-encryption implementation. Do not use it to protect production data. The V1.1 password-based test/API mismatch must be resolved before the Swift package can be considered complete.

## Offline local tool dispatcher

`infrastructure/mcp_authority/dispatcher.py` provides a fail-closed adapter for an authenticated host to invoke a narrowly allowlisted local executable without a shell.

The host—not the model request—must supply the authenticated `Identity` and its capabilities. The standalone stdin entry point deliberately refuses execution because JSON input alone cannot establish trusted identity or authorization.

Deployment requirements:

- Never construct identity or capabilities from model-supplied JSON.
- Configure absolute executable paths and narrowly scoped tool policies in trusted host code.
- Do not allowlist a shell, general-purpose interpreter, package manager, or other unrestricted command as a model-callable production tool.
- Keep the audit ledger and its parent directory under trusted operating-system permissions.
- The SHA3-512 hash chain detects record edits, but does not prevent privileged truncation or replacement.
- Apply OS-level isolation and independently review deployment policy. This adapter is not a complete MCP server, authentication system, sandbox, or production certification.
- The current ledger implementation uses POSIX `fcntl`; Windows support is not claimed.
- This dispatcher invokes configured local tools only; it does not implement cloud-provider adapters.

## Run repository checks

Requirements: Swift 5.9+ and Python 3.11+. On supported macOS or Linux environments, run from the repository root:

```bash
./scripts/test-all.sh
```

The script runs both `swift test` and the Python dispatcher unittest suite, even if one fails, then returns non-zero if either suite fails. A successful Python suite does not imply that the Swift suite or the full project is production-ready.

Run only the offline dispatcher tests:

```bash
cd infrastructure/mcp_authority
python3 -m unittest discover -s tests -v
```

The offline-dispatcher CI matrix runs on Ubuntu and macOS with Python 3.11 and 3.12. The Swift workflow remains separate. Windows, Android, browser, Rust, and JavaScript support are not currently claimed or tested.

A green check proves only that the tests in that workflow passed. It is not a security certification, cryptographic interoperability proof, or production-readiness attestation.

## Swift package

The Swift package is currently a prototype. Before production use, the project needs a real, reviewed encryption implementation, independent fixed test vectors, and verified cross-language interoperability. Do not infer encryption from metadata, hashes, or successful unit tests alone.

Run the Swift package tests with:

```bash
swift test
```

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
