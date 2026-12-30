# Release Signing & Offline SBOM / License Audit (`RP-08.02`)

Status: **Implemented and verified offline** (zero new Cargo dependencies; `core/Cargo.lock` unchanged).

## Ed25519 Release Signer (`roxiproxy-release-sign`)

Added in `core/crates/roxiproxy-release`:

- `dto/signed_bundle_report.rs`: `KeygenReport` (never includes private key bytes) and `SignedBundleReport`.
- `actions/sign_release.rs`:
  - `generate_signing_keypair`: writes Ed25519 PKCS#8 hex private key (`0o600`, `O_NOFOLLOW`, `create_new`) and 64-hex public key (`0o644`).
  - `sign_core_release`: verifies owner-only private key mode (`UNSAFE_KEY_PERMISSIONS` if group/world accessible) and Linux x86_64 ELFs, copies `roxiproxy` + `roxiproxy-daemon` (`0o755`), writes `release.json`, `release.sig`, sorted `SHA256SUMS`, and **immediately self-verifies** via `verify_release`.
  - `sign_network_helper_release`: same guarantees for `roxiproxy-network-helper` (`network-helper.json`, `network-helper.sig`, `SHA256SUMS`, self-verified via `verify_network_helper`).
- CLI binary: `roxiproxy-release-sign {keygen, core, network-helper}` with JSON envelopes matching `roxiproxy-release-verify`.

Verified by `core/crates/roxiproxy-release/tests/signing.rs` (round-trip Core & Network Helper sign/verify, `0o600` check, zero private-key leak in stdout, refusal of `0o644` key / symlink / non-ELF / post-sign tamper).

## Offline CycloneDX SBOM & SPDX License Audit

`scripts/generate_sbom_audit.py` (pure Python stdlib + `tomllib`):

- Reads `core/Cargo.lock` and offline `cargo metadata --offline --locked --format-version 1`.
- Emits deterministic, timestamp-free CycloneDX 1.5 JSON (`--sbom-out`) and Markdown inventory (`--markdown-out`).
- Evaluates full SPDX boolean expressions (`AND`, `OR`, `/`, `WITH`, parentheses) against a permissive allowlist; rejects missing checksums, unpinned `git+` sources, missing licenses, and bare copyleft expressions (`GPL-3.0-only`).

Verified by `omarchy-plugin/tests/native/test_sbom_audit.py` (byte-identical double run, real workspace audit pass, and negative checksum/git/license/dual-license tests).
