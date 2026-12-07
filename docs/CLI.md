# CLI contract — RP-01.03

Commands:
- roxiproxy --version
- roxiproxy paths --json
- roxiproxy config show --json
- roxiproxy config validate --json
- roxiproxy config init --json
- roxiproxy doctor --json

Machine output is one JSON object with schema_version=1, ok, data and error. Success uses exit 0; operational errors exit 1; invalid arguments exit 2. Errors use stable codes and messages; malformed TOML contents are not printed. --version and --help keep normal Clap output. Without --json, successful structured output is pretty-printed JSON; errors go to stderr.

config show and validate use defaults for a missing file, explicitly label source, and never write. config init uses atomic no-clobber creation and returns CONFIG_ALREADY_EXISTS for an existing file or symlink; concurrent initialization permits only one success. It does not repair or replace invalid files. Shared read-modify-write locking remains deferred.

doctor checks config and runtime path resolution only; ready=false and daemon=not_implemented until IPC and daemon are available. Exit 0 means the diagnostic ran, not that the Core is running. Runtime path resolution does not verify ownership or access yet. No daemon/status/start/stop operations are exposed at this stage.

## Evidence
23 tests passed (10 new CLI process integration tests, 6 unit and 7 storage tests). cargo test --workspace --locked --offline; cargo clippy --workspace --all-targets --locked --offline -- -D warnings; cargo fmt --all -- --check. Tested using temporary homes on Linux, without modifying installed plugin or networking.
