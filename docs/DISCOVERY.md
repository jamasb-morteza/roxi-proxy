# Core discovery and health — RP-01.06

Linux CLI commands (all read-only):
- roxiproxy discover --json: filesystem candidates and available package metadata.
- roxiproxy status --json: discovery plus actual IPC handshake and ping.
- roxiproxy doctor --json: configuration and status diagnostic.
- roxiproxy ping --json: requires successful compatible IPC exchange; exit 1 if unavailable.
- roxiproxy-daemon --version: version of this explicitly invoked daemon binary; no service startup.

Discovery precedence: ~/.local/bin, /usr/local/bin, /usr/bin, /bin, then at most 128 absolute PATH entries. Candidates are resolved and deduplicated; only regular executable candidates are listed. No arbitrary candidate executable is launched. Only the currently running CLI path can be identified as the invoked CLI; other candidates are unverified. For up to four system candidates per binary name, fixed /usr/bin/pacman queries package ownership and version with bounded timeouts. Package version is metadata, not proof of executable identity or compatibility. Unpackaged inactive daemon binary versions are intentionally unknown until trusted release metadata is available in RP-02. No automatic selection, install or overwrite.

Installation is missing, partial or candidate based on discovered names, independently of live IPC. A running development daemon may be healthy without an installed candidate. Status is missing/stopped if no listener is found (according to candidate availability), healthy only after compatible hello and ping, unresponsive on timeout, incompatible on explicit version rejection, runtime_unavailable if base path absent, unsafe_runtime for unsafe ownership/mode/type or unauthorized peer, protocol_error for malformed/unexpected responses, io_error for other I/O failures. Running is true only on verified IPC; false on absent listener; null for uncertain failures. Ready describes IPC liveness only, not internet or providers.

Runtime directories must be owner-only real directories (0700); socket must be owner-only (0600), not a symlink. IPC additionally authenticates kernel peer UID. Status never cleans a stale socket or starts a process. Same-UID malicious processes are outside this trust boundary. Timeout uses validated configuration. Status/doctor exit 0 for successful observations including unhealthy results; inspect data.ready/daemon, not envelope.ok. Ping exits 1 on failed readiness. Malformed config exits 1.

## Evidence
58/58 Rust tests passed (50 previous + 8 new CLI discovery/IPC tests). Offline locked workspace build/test, strict Clippy and format check passed. Separate built CLI and daemon binaries tested under temporary HOME/XDG_RUNTIME_DIR with symlinked candidate paths: stopped -> healthy (protocol 1, Core 0.1.0, ping) -> stopped after SIGTERM; ping after stop returned CORE_NOT_RUNNING. Read-only pacman query syntax verified against installed pacman, not an installed RoxiProxy package. No package install, no live plugin/network changes. Windows discovery, other package managers, trusted installed-release identity and actual systemd lifecycle remain pending. RP-01.07 adds negotiated protocol 2 events and subscription cancellation while retaining v1 compatibility; see EVENTS.md.
