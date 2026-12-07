# Signed release contract — RP-02.01

The roxiproxy-release crate implements read-only artifact verification. It returns an opaque VerifiedRelease containing the exact verified bytes; RP-02.02 must stage these bytes, not reopen payload paths. No signing private key is shipped. RP-02.02 adds the separate development installer (ATOMIC_INSTALLATION.md).

## Payload
A directory contains release.json, release.sig, roxiproxy and roxiproxy-daemon. No archive extraction or arbitrary artifact names. Manifest schema 1:
```json
{
  "schema_version": 1,
  "product": "RoxiProxy",
  "version": "0.1.0",
  "key_id": "SHA256 of raw 32-byte Ed25519 public key, lowercase hex",
  "target": "linux-x86_64",
  "ipc_min": 1,
  "ipc_max": 2,
  "artifacts": [
    {"name":"roxiproxy","size":12345,"sha256":"64 lowercase hex characters"},
    {"name":"roxiproxy-daemon","size":12345,"sha256":"64 lowercase hex characters"}
  ]
}
```
Sizes and digest strings above are illustrative, not valid release metadata. release.sig is exactly 128 hexadecimal characters (raw detached 64-byte Ed25519 signature, no trailing newline). Sign the exact bytes of release.json, not a parsed/reserialized representation. A trusted public key file contains exactly 64 hex characters, no newline. Key fingerprint is metadata for identity, not a trust root.

Verification uses ring Ed25519 and SHA-256, strict manifest DTO, semantic version equality against an independently requested version, independent key and target policy, and IPC version-range overlap. Exactly the two expected filenames, once each, bounded lengths and lowercase SHA-256. Manifest limit 64 KiB, artifact limit 64 MiB each (up to 128 MiB verified payload retained plus overhead). On Unix, reject final-component symlinks and special files using no-follow/nonblocking open and file metadata; no artifact executes. Parent directories may contain symlinks; authenticity relies on verified bytes, not path trust. ELF checks cover class, endian, OS ABI, machine, executable/PIE type and file-backed executable entry point. They are not a full ELF validator or libc/CPU compatibility proof.

## Trust and release boundary
Development verifier:
    roxiproxy-release-verify --directory /path/to/payload --trusted-public-key /independent/trusted-public.hex --version 0.1.0

Exit 0 only for verified payload; exit 1 for verification failure with structured error. CLI argument parsing errors use Clap. The CLI deliberately requires an external trusted key and expected version. Never fetch the trust key or expected version from the payload being verified. The production bootstrap must pin an independently established public key and release/version policy, authenticate its own verifier distribution, and reject unsigned or unexpected releases. Production key generation/custody, pinning, rotation/revocation, downgrade/replay policy and CI release signing remain release gates. No production trust anchor was invented or private key committed. Temporary keys were generated only inside tests or isolated smoke directories and discarded. OpenSSL/Python were used only in the developer smoke, not by the Rust verifier.

## Platform matrix
| Target | Status |
| --- | --- |
| Linux x86_64 | ELF validation and native development binaries verified |
| Linux aarch64 | Deferred; reject until supported and tested |
| Windows | Deferred; reject |

The current executable verifier supports Linux x86_64 only. Release-mode reproducibility, minimum libc/kernel/CPU baseline and real clean-user installation are not certified by this test.

## Evidence
87/87 workspace tests passed (72 prior + 15 new release tests). Tampered signature, wrong public key and key ID, wrong release version/target, incompatible IPC, duplicate/traversal filenames, changed/truncated/oversized artifacts, wrong ELF architecture/header, unsupported schema/product, unknown fields, oversized manifest, malformed signature and symlink rejection tested. Exact verified bytes retained even after source modification. Strict Clippy, locked offline build/test and formatting passed. Separate actual debug binaries signed with a temporary OpenSSL Ed25519 key and verified via Rust CLI: roxiproxy 36153160 bytes and roxiproxy-daemon 28116768 bytes. Flipping one byte returned ARTIFACT_HASH and exit 1. No release was published, no real Core installed, no active plugin/network changed.

## Next
RP-02.02 initial verified staging and activation implemented; see ATOMIC_INSTALLATION.md. Next RP-02.03 bootstrap and consent. Keep verified-release bytes as input; never trust a report alone or reopen untrusted payload after verification. Production pinning and signing remain mandatory before public distribution.
