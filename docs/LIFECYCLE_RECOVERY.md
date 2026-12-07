# Durable lifecycle recovery — RP-02.04B

Development acceptance: passed. The managed version lifecycle uses a write-ahead activation.json intent (schema 1, switch/repair kind, previous and target SemVer, trusted key fingerprint). The file is owner-only 0600, bounded to 8192 bytes when read, rejects symlinks, unknown fields, wrong version/key and inconsistent intent. It is published create-only from a synced temporary file and the parent directory is synced before stopping the unit or changing the active version. A single install flock serializes mutation and recovery.

## Protocol
- Verify signed new and previous versions, stage verified target bytes and prepare the exact managed service before writing intent.
- For repair, retain the independently signed payload in versions/.repair-payload before writing intent, so repair can resume even if the original bundle disappears.
- Stop owned service, atomically switch current or exchange the corrupted version directory, start and validate actual expected-version IPC with systemd MainPID-bound kernel credentials.
- Clear intent only after successful activation or confirmed restoration. Repair leaves the corrupt version under .repair-* quarantine.
- On failure, return ACTIVATION_ROLLED_BACK only when the old version is restored and responds; otherwise retain intent and report failure.
- If interrupted, bootstrap status reports recovery_required even when an IPC endpoint responds. Initial install, service operations and new activation are blocked while an intent exists.
- roxiproxy-bootstrap recover --consent explicitly recovers under the same lock and pinned trust key. For a switch, conservatively restore the previous signed version regardless of whether current still points to the old or the new version. For repair, complete it using the retained signed payload. Revalidate exact unit ownership and entrypoints, stop owned service, reject foreign runtime, then verify IPC readiness. If recovery fails, keep the intent. Recovery restarts the previous version rather than preserving a previous stopped state.
- Safe orphan cleanup is performed on explicit recover after successful resolution or when no intent is pending. Remove only recognized six-character temporary names, owner-only modes, known regular staging files or expected current symlink (unlink without following), and owner-only temporary journal files. Retain unknown files, unsafe directories, foreign links, and all .repair-* quarantines. A remaining repair payload is removed only if it independently verifies for the active version. Cleanup is under the install lock; same-UID hostile filesystem mutation is outside the threat model.
- Test-only service target and pause boundary are excluded from normal binaries. Production unit name remains fixed.

## Actual acceptance evidence
124 regular Rust tests passed (119 prior + 5), plus the separate opt-in real systemd integration test. Strict Clippy, locked offline build/test and formatting passed. The ordinary suite intentionally ignores the real systemd scenario and its SIGKILL child helper; the child is killed intentionally, not counted as a passing standalone test.
The integration test built real CLI/daemon 0.1.0 and 0.1.1 from a temporary source copy (not a git worktree), signed the binaries with a disposable Ed25519 key, used temporary HOME/XDG directories and a unique runtime-only named user unit roxiproxy-rp0204-xZBBml.service. Actual results:
- 0.1.0 ready, PID 826528.
- 0.1.1 update ready, PID 826556.
- Signed failure fixture 0.1.2 with /usr/bin/false as daemon: startup readiness failed; automatic rollback restored 0.1.1, PID 827120.
- Explicit rollback to signed 0.1.0 succeeded.
- Independent child process ran the actual update action, acquired the lock, wrote durable intent, stopped service and switched pointer; parent observed lock contention and sent SIGKILL. Child exited with signal 9; recovery restored 0.1.0 with real IPC and cleared intent.
- Actual repair of corrupted CLI and missing entrypoint preserved quarantine/configuration, restored signed binaries, and verified 0.1.0 IPC.
- Final stop removed socket; temporary unit cleaned. Permanent roxiproxy.service remained not-found/inactive. Original workspace build 0.1.0 restored.
The actual failure exposed systemd failed/inactive-state handling: stop now resets a failed owned unit with no MainPID; reset-failed of an unloaded inactive unit is best effort, and start plus actual IPC is authoritative.

## Scope limits
No live persistent unit or network changes. Test unit does not enable login startup; actual enable/disable, uninstall, package-manager acceptance and clean-user installation remain RP-02.05. Production signing pins and online acquisition remain release gates. Recovery requires explicit consent; it is not automatically executed at login, and an enabled service may start its current pointer after reboot before recovery. Physical power loss/filesystem fault injection and every possible crash boundary were not tested. SIGKILL was tested after the durable pointer switch; repair normal execution was tested, not a SIGKILL during repair exchange. The journal and verified staging handle these states by design, but they are not claimed as independently tested. Retained quarantine/unknown files require deliberate operator review. No future domain migrations or traffic continuity guarantees.

RP-02.05 supersedes the earlier unguarded-login limitation: generated unit now checks durable intent and dedicated start permit; standalone start is blocked, consented bootstrap start/restart recovers first. Persistent enable/disable and uninstall passed real named-unit acceptance. Actual reboot and other crash boundaries remain untested; see INSTALLATION_ACCEPTANCE.md.
