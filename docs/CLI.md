# CLI contract — RP-01.03 / RP-01.06 / RP-01.07

Commands:
- roxiproxy --version
- roxiproxy paths --json
- roxiproxy config show --json
- roxiproxy config validate --json
- roxiproxy config init --json
- roxiproxy doctor --json
- roxiproxy discover --json
- roxiproxy status --json
- roxiproxy ping --json
- roxiproxy events --count 3 --wait-ms 5000 --json

Machine output is one JSON object with schema_version=1, ok, data and error. Success uses exit 0; operational errors exit 1; invalid arguments exit 2. Errors use stable codes and messages; malformed TOML contents are not printed. --version and --help keep normal Clap output. Without --json, successful structured output is pretty-printed JSON; errors go to stderr.

config show and validate use defaults for a missing file, explicitly label source, and never write. config init uses atomic no-clobber creation and returns CONFIG_ALREADY_EXISTS for an existing file or symlink; concurrent initialization permits only one success. It does not repair or replace invalid files. Shared read-modify-write locking remains deferred.

On Linux, doctor and status check actual IPC health. Discover inspects binary candidates without executing them. Status/doctor exit 0 for a successful observation even if unhealthy; check data.ready. Ping requires verified IPC liveness and fails otherwise. No start/stop or install operations are exposed yet. See DISCOVERY.md for status definitions and trust limitations.

## Evidence
RP-01.03: 23 tests passed. RP-01.06: 58 workspace tests passed, including 8 new discovery/health tests and separate real CLI/daemon smoke. cargo test --workspace --locked --offline; cargo clippy --workspace --all-targets --locked --offline -- -D warnings; cargo fmt --all -- --check. Tested using temporary homes on Linux, without modifying installed plugin or networking.

RP-01.07: events collects bounded daemon snapshots/changes and cancels its own subscription. See EVENTS.md; 72 tests passed, including independent real CLI/daemon event smoke.
