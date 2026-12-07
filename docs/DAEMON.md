# Daemon lifecycle — RP-01.05

Linux foreground executable: roxiproxy-daemon. Intended for eventual supervision by a systemd user unit (RP-02); no service is installed or enabled by this stage.

Startup:
1. Discover XDG paths and load validated TOML config (without writing defaults).
2. Register SIGTERM/SIGINT handlers. Configure tracing to stderr from log_level.
3. Require the XDG runtime base and its roxiproxy child to be real directories, owned by effective UID and mode 0700. Create only the child if absent. Do not chmod existing directories.
4. Open daemon.lock without following symlinks, require a regular owner-only file (0600, one link), acquire nonblocking exclusive flock. Keep file and lock until shutdown.
5. Reject non-socket, symlink, foreign or occupied socket paths. Recover an existing owned socket only when a bounded connect returns ECONNREFUSED and inode identity remains unchanged.
6. Bind core.sock, set/check 0600, serve authenticated IPC. Cleanup only the recorded socket identity; retain the lock file to avoid splitting lock identity.

Accept at most 32 concurrent IPC sessions; kernel backlog is separate. Use configured ipc_timeout_ms as each session deadline. SIGTERM/SIGINT stop accepting and remove the owned socket; allow up to 2 seconds to drain sessions, then abort remaining tasks. The OS releases locks on crash, and next startup recovers a verified stale socket. No privileged operations, network routing, providers or TCP listener.

## Evidence
50/50 Rust tests passed (38 previous + 12 new Linux daemon process integration tests). Tests launch actual independent daemon binaries with temporary HOME and XDG_RUNTIME_DIR, using real Unix IPC from the test process. Cases: owner-only permissions, SIGTERM and SIGINT, duplicate instance, SIGKILL/restart, missing/insecure runtime, symlink runtime and lock, invalid config, occupied and non-socket paths, 16 simultaneous clients and saturation at 32 with bounded shutdown. Offline locked tests, strict Clippy and format check passed. All test daemons terminate via test guards; installed plugin and network unchanged.

## Limitations
Same-user trust model: not a defense against malicious processes with the same UID, including path mutation by such a process. Cross-UID denial has not been tested with a separate user. Fixed concurrency/grace limits are not yet configurable. CLI status/discovery completed in RP-01.06 (see DISCOVERY.md). RP-01.07 adds streaming daemon events and subscription cancellation (EVENTS.md). No systemd service deployment, Windows support or cancellation of future domain operations; see RP-02 and domain milestones. Ping proves IPC liveness only, not internet or provider health.
