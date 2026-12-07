# Managed service and version lifecycle — RP-02.04

Status: RP-02.04A implementation baseline; RP-02.04B development acceptance now verified (LIFECYCLE_RECOVERY.md). Systemd user lifecycle, signed update, repair and rollback actions implemented. Filesystem/IPC contracts and isolated real transient unit smoke verified. Managed-unit upgrade/failure/rollback and SIGKILL recovery were subsequently verified in RP-02.04B; see LIFECYCLE_RECOVERY.md.

## Commands
Production bootstrap requires compile-time public-key/version pins and explicit consent. No root.
    roxiproxy-bootstrap service start --consent
    roxiproxy-bootstrap service stop --consent
    roxiproxy-bootstrap service restart --consent
    roxiproxy-bootstrap update --bundle /path/to/signed/new/release --consent
    roxiproxy-bootstrap repair --bundle /path/to/signed/active/release --consent
    roxiproxy-bootstrap rollback --version 0.1.0 --consent

Install via the bootstrap CLI now attempts managed service startup after successful signed installation. The library initial-install action remains filesystem-only. If service startup fails, the installed files remain available for explicit recovery and the CLI returns an error, not ready. An already healthy compatible Core is reused without altering service ownership.

## Service safety
The managed unit is roxiproxy.service under the resolved XDG config directory's systemd/user path. Generated content has explicit XDG/HOME paths, NoNewPrivileges, UMask 0077, bounded restart policy and five-second stop timeout. Paths containing systemd syntax/unsupported characters are rejected. The file is created without overwrite and exact content is required. Existing package or foreign units, unexpected FragmentPath, drop-ins and pending manager reload are rejected. Before starting, the active release is reverified with the pinned public key, version-specific signature and exact file metadata. Existing external binary conflicts are rejected; an unrelated live IPC endpoint is not taken over. Readiness requires a compatible authenticated IPC handshake/ping reporting the expected version and a kernel peer PID matching systemd MainPID. Enable is attempted only after readiness; failure is an error (the service may already be running). Explicit stop does not disable login startup. The same install lock serializes lifecycle operations with cooperating installers.

## Version changes
Update requires a newer semantic version pinned into the bootstrap and a verified local bundle. The old version is independently verified with the same trusted key and retained. Stage the new version without replacement, stop the owned unit, atomically replace current, restart and verify exact-version readiness. On activation failure attempt to stop, restore previous current and restart/verify the old version. Return ACTIVATION_ROLLED_BACK only when restoration and readiness succeed; otherwise ROLLBACK_FAILED. Explicit rollback accepts only an older, locally present signed version with the same trust key and the same safety checks. Repair is restricted to the active pinned version, restores missing managed links and uses an atomic directory exchange when replacing a corrupted owned version. Preserve the previous corrupt directory under a .repair-* quarantine; never overwrite a foreign symlink or remove unknown files. A failed repair is reported as an error; restoring corrupt bytes is not a healthy rollback. User configuration and providers are not migrated or rewritten.

RP-02.04A did not include a durable activation transaction journal or automatic orphan cleanup; RP-02.04B adds write-ahead intent and explicit recovery/cleanup. A crash between service stop and restart can require manual recovery. RP-02.04B treats enable failure during a version switch as activation failure; persistent enable behavior is not yet independently tested. Online update acquisition and key rotation/revocation remain release work. Do not treat successful filesystem tests as proof of full managed systemd rollback. Test real production unit only in isolated acceptance environment, not the existing user's live configuration.

## Evidence
119/119 Rust tests (110 prior + 9: seven installer contract tests, one service-state unit test, one IPC peer-PID test). Locked offline build/test, strict Clippy and format check passed. Tests cover atomic pointer change/restore, signed old-release revalidation, corrupted version quarantine and missing-version repair, symlink rejection, foreign/modified unit rejection, consent and downgrade/invalid-repair rejection, and wrong PID rejection.

Separate real systemd user transient unit smoke on morteza-omarchi: signed actual CLI/daemon installed under temporary HOME/XDG_RUNTIME_DIR, unique test unit roxiproxy-rp0204-test-ce9efa57aeb2.service started; systemd MainPID 804147 matched kernel IPC peer PID 804147, protocol 2; restarted with PID 804152 matching IPC peer; stopped and socket removed. Test unit cleaned; permanent roxiproxy.service remained not-found. No persistent unit enable, production config or network changes. This independently verifies actual systemd and IPC, not end-to-end execution of the managed update/repair/rollback commands.

RP-02.04B acceptance evidence is recorded in LIFECYCLE_RECOVERY.md. RP-02.05 remains for persistent service/login behavior, clean-user lifecycle/uninstall and other remaining gates.

RP-02.05 supersedes automatic enabling after every Start/Update: only initial bootstrap install explicitly enables; service enable/disable is separate. A pending activation blocks standalone systemd startup and consented bootstrap start/restart invokes recovery. See INSTALLATION_ACCEPTANCE.md.
