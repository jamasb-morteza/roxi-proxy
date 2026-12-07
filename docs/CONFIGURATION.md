# Core configuration and storage (RP-01.02)

The Core resolves absolute XDG environment overrides, ignores empty/relative overrides, and requires an absolute HOME. Discovery does not create directories.

| Purpose | Default |
| --- | --- |
| Configuration | ~/.config/roxiproxy/config.toml |
| Data | ~/.local/share/roxiproxy |
| Releases | ~/.local/share/roxiproxy/versions |
| Providers | ~/.local/share/roxiproxy/providers |
| State | ~/.local/state/roxiproxy |
| Cache | ~/.cache/roxiproxy |
| User executable | ~/.local/bin/roxiproxy |
| User service | ~/.config/systemd/user/roxiproxy.service |
| Runtime | $XDG_RUNTIME_DIR/roxiproxy |
| IPC socket | $XDG_RUNTIME_DIR/roxiproxy/core.sock |

No insecure /tmp fallback is used when XDG_RUNTIME_DIR is absent. Runtime directory ownership, permissions, socket binding and lifecycle must be enforced during RP-01.04–05. The executable directory follows the chosen user install convention; package-managed discovery is later.

## Schema 1

```toml
schema_version = 1
log_level = "info"
ipc_timeout_ms = 3000
```

Allowed log levels: error, warn, info, debug, trace. IPC timeout: 100–30000 milliseconds. Missing configuration returns defaults without writing. Malformed files, unknown fields, unsupported schema versions and invalid values return errors rather than resetting user data.

Save validates first, stages a temporary file in the same directory, syncs file contents, atomically replaces the previous file and syncs the directory on Unix. Newly created directories request mode 0700 and the staged file is set to 0600. Existing directories are not chmodded. A directory sync error after rename means replacement has happened but durability is uncertain. Read-modify-write callers must serialize writes; locking and daemon ownership are future tasks. Credentials and proxy profile state are intentionally not part of this initial schema.

## Verification

Run from core/:
- cargo fmt --all -- --check
- cargo test --workspace --locked --offline (13 tests: 6 unit, 7 integration)
- cargo clippy --workspace --all-targets --locked --offline -- -D warnings

Validated on morteza-omarchi, using injected paths and temporary test directories. No active plugin configuration or networking modified. Windows storage and permission behavior are not tested.
