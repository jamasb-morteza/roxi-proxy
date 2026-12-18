# Application XDG identity, static launcher resolution and scope attribution — RP-05D.02

Status: RP-05D.02 Rust XDG identity resolution, static launcher-to-real-executable hop inspection, `app.asar`/interpreter contract extraction, shared-executable instance separation, and owned-scope process attribution implemented and isolated-acceptance verified; managed launcher replacement and guarded application spawn remain gated by RP-05D.03 and RP-06B.

## Contract

1. **XDG desktop identity and shadowing:** locate desktop applications across XDG roots in priority order (or `exec:<hash>` user binaries), preserve shadowed desktop paths, capture `O_NOFOLLOW` metadata stamps (`FileIdentityStamp`), inspect `TryExec`, `Path`, `StartupWMClass`, `DBusActivatable`, `Terminal`, tokenized XDG field codes (`%f`/`%F`/`%u`/`%U`/`%i`/`%c`/`%k`, deprecated warning, invalid code block), and `Exec=env ...` variable names (values strictly redacted; unsupported `env` flags such as `-i` fail closed).
2. **Bounded static launcher-to-real-executable chain (`MAX_LAUNCHER_CHAIN_HOPS = 8`):** walk desktop entry, symlink hops (with `(dev, ino)` cycle detection), static POSIX shell wrappers (up to 128 KiB, never executed), and non-shell script interpreters down to the real ELF executable; enforce safe mode/ownership permissions (`+x`, no set-ID or group/other write, root or current euid owned) and fail closed on `eval`, backticks, un-whitelisted `$(...)`, ambiguous multi-target `exec`, missing `exec`, or unsafe file modes.
3. **`app.asar`, interpreter/argv contract and redaction:** inspect `*.asar` arguments and adjacent `resources/app.asar` files with `O_NOFOLLOW` and verify the 4-byte Chromium ASAR pickle header (`0x04 0x00 0x00 0x00`); extract interpreter/payload contracts (`app_asar`, `script`, `java_jar`, `flatpak_app`, `snap_app`, `browser_pwa`, `appimage`); never emit raw environment values, proxy credentials, hardcoded proxy ports/URLs, or raw `--app=` URL credentials/queries/fragments.
4. **Shared-executable instance separation and owned-scope attribution:** compute deterministic SHA-256 `instance_fingerprint` values from structural discriminators (`UserDataDir`, `ProfileDirectory`, `AppAsar`, `PwaAppId`, `PwaOrigin` normalized to scheme+host+port only, `FirefoxProfile`, `FlatpakAppId`, `SnapApp`, `InterpreterScript`, `JavaJar`, `StartupWmClass`) to separate concurrent processes sharing `chromium`/`electron`/interpreter binaries and surface `SharedDefaultProfile` / `DbusActivatableBypass` risks. Attribute live running processes by pinned `DedicatedCgroupV2` (rejecting ambient `/`, `init.scope`, `.slice`, `session-*`, and `user@*` cgroups) or double-read race-fenced `ProcessTreeRoot` (`ScopeAttributionStrength::ProcessTreeOnly` with explicit orphan warning), never by executable basename.

## Architecture and CLI

- **Models:** `core/crates/roxiproxy-core/src/providers/models/application_identity.rs` (`FileIdentityStamp`, `OwnedScopeAnchor`, `InstanceDiscriminator`, `is_ambient_shared_cgroup`, `normalize_url_origin`, `compute_instance_fingerprint`).
- **DTOs:** `core/crates/roxiproxy-core/src/providers/dto/application_identity.rs` (`LauncherResolutionReport` with `execution_authorized: false`, `managed_launcher: false`, `ApplicationInstanceObservationReport`, `OwnedScopeAttributionReport`).
- **Adapters:** `core/crates/roxiproxy-core/src/providers/adapters/applications/launcher_resolution.rs` and `scope_attribution.rs`.
- **Actions:** `core/crates/roxiproxy-core/src/providers/actions/application_identity.rs` (`inspect_application_identity`, `inspect_application_identity_from_roots`, `observe_application_instances`, `observe_application_instances_for_report`, `attribute_owned_scope`).
- **CLI subcommands:**
  - `roxiproxy application inspect-identity APP_ID --json`
  - `roxiproxy application inspect-instances APP_ID --json`

## Verified checks (2026-12-18)

- `cd core && cargo fmt --all -- --check` — passed.
- `cd core && cargo clippy --workspace --all-targets --offline --locked -- -D warnings` — passed (0 warnings).
- `cd core && cargo test --workspace --offline --locked` — passed (`372 passed; 0 failed; 19 ignored`), including 4 unit tests in `models/application_identity.rs`, 6 isolated integration tests in `core/crates/roxiproxy-core/tests/application_identity.rs`, and `application_identity_cli_resolution_wrapper_asar_and_redaction` in `core/crates/roxiproxy-cli/tests/profile_admin.rs`.
- `cd core && cargo test -p roxiproxy-core --test application_identity --offline --locked` — passed (`6 passed; 0 failed`).

## Remaining gates

- No live user `.desktop` files, global environment, cgroups, or desktop app execution are mutated (`execution_authorized: false`, `managed_launcher: false`).
- `RP-05D.03` (transactional managed launcher backup/restore, single-instance handling, field-code preserving spawn inside owned scope) and `RP-06B`/`RP-06C`/`RP-06D` production routing/root packaging remain open gates.
