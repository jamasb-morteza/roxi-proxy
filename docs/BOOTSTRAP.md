# Self-bootstrap — RP-02.03

Linux x86_64 Rust bootstrap executable: roxiproxy-bootstrap. This is the backend contract for the future native Omarchy UI; the legacy Python/QML plugin remains untouched. RP-02.04 adds managed systemd lifecycle and bootstrap CLI startup after successful installation; see SERVICE_LIFECYCLE.md. The lower-level install action remains filesystem-only.

## Trust configuration

Production build must set ROXIPROXY_RELEASE_PUBLIC_KEY (64 hex characters, raw Ed25519 public key) and ROXIPROXY_RELEASE_VERSION (exact SemVer). Optional ROXIPROXY_RELEASE_HTTPS_BASE is an HTTPS release-asset directory ending in /, without credentials, query or fragment. These are compile-time pins, not runtime overrides; the bootstrap accepts no runtime key, version or URL arguments. The ordinary development build has no production key, reports TRUST_NOT_CONFIGURED when missing Core is detected, and refuses installation. Never distribute a bootstrap signed/pinned to an ephemeral test key. Authentic bootstrap distribution, independent production key custody, rotation/revocation and release publication remain mandatory release gates.

## CLI contract

    roxiproxy-bootstrap status
    roxiproxy-bootstrap install --bundle /absolute/plugin/payload --consent --offline
    roxiproxy-bootstrap install --bundle /absolute/plugin/payload --consent

Stdout is one JSON envelope (ok/data or ok/error); exit 0 means the observation or operation succeeded, not necessarily that the daemon is ready. Installation progress is newline-separated JSON on stderr (discovering, bundled_payload or downloading, verifying, installing, installed). These are actual phase transitions, not fabricated byte percentages. Status is read-only. Installation requires explicit --consent even for an already active Core; status alone never writes or downloads.

States:
- ready: real authenticated compatible IPC handshake/ping; reuse without installing or fetching a payload, regardless of packaging.
- missing: no candidate/current pointer and private runtime base available; can_install is false if trust pins are missing/invalid.
- installed_unverified: managed current pointer exists but no verified live daemon; service start/repair belongs to RP-02.04.
- conflict: existing same-name candidate in user/system/absolute PATH locations; do not execute or overwrite it.
- incompatible, unresponsive, unsafe_runtime, runtime_unavailable: do not attempt installation.
- installed: signed release installed; SERVICE_START_PENDING, not runtime readiness.

The bootstrap rechecks existing Core after acquisition/verification. The installer performs its own locked filesystem checks. An interrupted initial install leaving dangling entrypoints may require the explicit installer retry/recovery flow; bootstrap deliberately blocks ambiguous existing files. Stopped package-managed cores are not automatically started or trusted solely by filename. Same-UID hostile processes remain outside the trust boundary.

## Offline and online acquisition

The bundled directory, when present, is authoritative. A partial, invalid or corrupt bundle fails closed; never silently download a replacement. If absent, --offline disallows network, otherwise the independently pinned HTTPS base may be used. The four fixed names release.json, release.sig, roxiproxy and roxiproxy-daemon are fetched into a private temporary directory with ureq/rustls, HTTPS-only transport, at most three redirects, per-request global timeout of 60 seconds and per-file bounded reads (64 KiB, 128 bytes, 64 MiB, 64 MiB respectively). Redirects remain HTTPS, but may change origin (for asset CDN support); signatures and exact version are the authenticity boundary. No curl, Python, npm or Cargo executable is required at runtime. Temporary files are cleaned on normal return/error. The entire payload must pass the same Ed25519/SHA-256/ELF verifier before installer invocation; download failure never activates files. A process kill can leave temporary download files until OS cleanup. The implementation uses built-in TLS root verification; private CA configuration is not provided.

## Evidence

110/110 workspace tests passed (100 prior + 10 bootstrap/policy tests), locked offline build, strict Clippy and format check. Tests include read-only missing detection, consent, bundled install, stopped detection, absent payload, corrupt bundle with no fallback, external conflict, unsafe runtime, real socket-based compatible reuse, HTTPS pin validation and direct HTTP rejection.

Independent process smoke: default unpinned binary refused installation eligibility; temporary Ed25519 key pinned into test bootstrap Build; real signed CLI/daemon bundle; no-consent rejected with no writes; offline install succeeded and emitted five ordered phases; installed-but-stopped detected; real installed daemon started manually, status ready via IPC, then reuse succeeded even with absent payload and offline flag; SIGTERM cleanup; default no-pin Build restored. No private key or test payload committed. No production HTTPS endpoint was provided, so successful online download from a real published release is not verified; direct HTTP rejection and policy/failure behavior are tested. Actual plugin-add and native UI integration, production release pins, service lifecycle/update/repair/rollback, orphan cleanup and clean-user end-to-end acceptance remain pending.

RP-02.04 implementation baseline added; see SERVICE_LIFECYCLE.md for current verification and remaining acceptance.

RP-02.04B: status reports recovery_required while a durable activation intent exists; explicit roxiproxy-bootstrap recover --consent restores or completes the signed version and performs conservative orphan cleanup. See LIFECYCLE_RECOVERY.md.

RP-02.05 adds service enable/disable, safe signed uninstall, and guarded startup with recovery on consented start/restart. See INSTALLATION_ACCEPTANCE.md.
