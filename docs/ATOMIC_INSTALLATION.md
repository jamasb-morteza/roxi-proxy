# Atomic Core installation — RP-02.02

The independent Linux Rust installer consumes VerifiedRelease, including the exact signed manifest/signature and artifact bytes retained by verification. No source path is reopened after verification. Development CLI:
    roxiproxy-install --directory /path/to/payload --trusted-public-key /independent/trusted-public.hex --version 0.1.0 --consent

The key and version must be chosen independently of the payload. Consent is mandatory. The installer refuses root. Production bootstrap trust pinning remains a release gate.

## Layout
- XDG_DATA_HOME/roxiproxy (default ~/.local/share/roxiproxy)
- versions/<version>/{roxiproxy,roxiproxy-daemon,release.json,release.sig}
- current -> versions/<version>
- ~/.local/bin/roxiproxy and roxiproxy-daemon -> absolute current/<name>
- install.lock (persistent, owner-only flock)

The installer checks directory ownership/type/permissions and rejects symlink path components; existing directories are not chmodded. Root-owned sticky system ancestor directories such as /tmp are allowed. A user-owned install lock serializes cooperating installers using the same data directory. Unmanaged files, foreign links and external same-name paths in standard system bin directories or absolute PATH entries are conservatively rejected; no package is removed or overwritten. This is path-based conflict detection, not a complete package inventory.

## Installation sequence
1. Verify signed payload, exact requested version, target and IPC compatibility before changing install paths.
2. Validate directories, acquire lock and check existing active pointer and entrypoints.
3. Stage verified bytes in a private temporary directory on the same filesystem; executable mode 0700, manifest/signature 0600. Validate staged bytes and metadata, sync files and directory.
4. Publish version directory using Linux rename with NOREPLACE and sync versions directory. Existing versions must match all four verified files exactly, including permissions; no silent repair or replacement.
5. Create both stable entrypoints without overwriting existing paths; sync bin directory. Initial activation creates current in one symlink operation. Both entrypoints then resolve to the verified version; sync data directory.
6. On activation error remove only newly created matching links where possible. Retain the fully verified inactive version for retry. Normal staging failures clean up the temporary directory using RAII. A retry of an interrupted initial activation reuses verified version content and exact managed dangling links.

Initial installation and same-version repeat only. Missing expected entrypoints may be restored on repeat; corrupted active version returns VERSION_CONFLICT, different active pointer returns UPGRADE_REQUIRED. No upgrade, repair, rollback, service install/start, network changes or config/provider data changes. Existing version contents are never overwritten. The activation pointer is atomic, not an all-files filesystem transaction: a crash can leave an inactive version, dangling managed links or abandoned .stage-* directory; automated orphan cleanup is deferred. A directory fsync error after activation can mean visible but not durably committed state. Same-UID hostile filesystem mutation is outside this trust boundary; locks coordinate cooperating installers only. Root/ARM64/Windows unsupported; systemd and live process ownership checks remain future gates.

## Evidence
100/100 Rust workspace tests passed (87 prior + 13 installation tests). Strict Clippy, locked offline build/test and formatting passed. Tests cover exact in-memory verified bytes after payload removal, permissions, idempotency, external and user conflicts, dangling foreign link, upgrade rejection, corrupt active version, interrupted activation retry, lock contention, unsafe directories and preserving configuration/provider data.

Separate real process smoke in temporary HOME/XDG_RUNTIME_DIR: actual CLI and daemon signed using temporary Ed25519 key; missing consent rejected; first install returned installed, repeat already_installed; installed binary version 0.1.0; independently started installed daemon and confirmed IPC protocol 2 with ping/events/cancel; SIGTERM cleanup; configuration preserved; modified payload rejected ARTIFACT_HASH without damaging installed binary. Daemon was started manually only for the test. No production trust key created, no actual user installation or live plugin/network changes.

Next: RP-02.03 bootstrap discovery, independently pinned release policy, installation consent and offline bundled payload/verified download path. Production signing, service management, upgrade/repair/rollback and clean-user Omarchy acceptance remain pending.
