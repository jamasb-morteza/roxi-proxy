# Transactional managed launchers, backup/restore and guarded launch — RP-05D.03

Status: RP-05D.03 Rust transactional managed-launcher policy manifest, byte-exact backup/restore and crash recovery ledger, discrete XDG field-code preservation, single-instance fencing, `LaunchScopeGuard` pre-exec contract, and fail-closed guarded-launch CLI implemented and isolated-acceptance verified; live production application launch and user-desktop replacement remain gated by `RP-06B` host routing and root packaging.

## Contract

1. **Deterministic policy manifest and admission (`ManagedLauncherPolicyManifest`):**
   - Resolves saved policy from a single SQLite read transaction (`application_effective_policy_snapshot`), honoring explicit group-over-individual precedence and reverting cleanly when a group rule is cleared.
   - Refuses missing policy (`EXPLICIT_POLICY_REQUIRED`), unsupported `NetworkProxy`/`WholeDevice` modes (`UNSUPPORTED_ROUTING_MODE`), stale profile revisions (`STALE_PROFILE_REVISION`), blocked/unsafe launcher chains (`LAUNCHER_IDENTITY_BLOCKED`), non-desktop executables (`NON_DESKTOP_APPLICATION`), and broad shared-executable defaults (`BlockedSharedDefaultProfile` / `BlockedAmbiguousSharedHost`).
2. **Transactional install, byte-exact backup/restore and crash reconciliation (`<data_dir>/managed-launchers/`):**
   - Serialized by exclusive `flock` on `ledger.lock` (`0o600`, `O_NOFOLLOW`), secured under `0o700` private directories, persisted in SHA-256 checksummed `ledger.json` via temp + `sync_all` + atomic rename + directory `sync_all`.
   - `install_managed_launcher_with_roots`: checks consent, revision, identity digest, and `manifest_sha256`; backs up existing user `.desktop` bytes to `backups/<hash>-g<gen>.desktop.bak` (`0o600`); checkpoints `PendingInstall`; neutralizes `DBusActivatable=true` -> `false`, strips unmanaged `Actions=` / `[Desktop Action ...]` sections (with original bytes preserved in backup), rewrites `Exec=` to `roxiproxy application guarded-launch ... [-- <field_codes>]`, appends `X-RoxiProxy-*` markers, writes user-local `.desktop` atomically via `O_NOFOLLOW` parent validation (`$XDG_DATA_HOME/applications/<rel>`), and checkpoints `Installed` without ever mutating `/usr/share` or following symlinks.
   - `restore_managed_launcher`: detects external tampering (`ExternallyModified` drift) and refuses overwrite unless `force_overwrite_modified` is set; checkpoints `PendingRestore`; restores byte-exact original user `.desktop` content or removes user-local override shadowing a system desktop file; keeps `next_generation` strictly monotonic so retired generations are never reused.
   - `reconcile_managed_launchers`: recovers interrupted `PendingInstall` / `PendingRestore` transitions, cleans stale `.roxiproxy.tmp.<gen>` files, and refuses to delete or overwrite unrecognized foreign `.desktop` bytes (`unresolved_conflicts`).
3. **Discrete field-code preservation and pre-exec `LaunchScopeGuard` ordering:**
   - `expand_desktop_field_codes` expands `%f`/`%F`/`%u`/`%U`/`%i`/`%c`/`%k` and `%%` discretely into an `argv` vector with zero shell string concatenation; rejects invalid/deprecated field codes, embedded multi-arg codes, NUL/CR/LF, and non-local `file://` URLs.
   - `escape_desktop_exec_arg` quotes/escapes generated `Exec=` arguments per the XDG Desktop Entry Specification (`%` -> `%%`) for faithful `shlex::split` round-tripping.
   - `execute_guarded_launch_with_guard_and_roots` enforces consent, exact revisions/digests, live single-instance policy (`RefuseIfRunning` vs `AllowIsolatedOnly`), `guard.start_scope_and_guard(...)` **before** exec, zero implicit `Direct` fallback for proxy modes (explicit `explicit_direct_confirmed` required for `Direct`), private per-app environment + Chromium flag assembly (`assemble_launch_environment_with_argv`), pre-exec double-check of guard liveness + executable `FileIdentityStamp` + SQLite policy revision, `env_clear().envs(...)` spawn without global session mutation, and post-spawn `attribute_owned_scope` attribution.
   - Production default `DisabledProductionScopeGuard` fails closed with `ProviderError::UnsupportedOperation` (`execution_authorized: false`, `direct_fallback: false`, `global_environment_mutated: false`).
   - `RP-06B.06B.03D` extends `LaunchScopeGuard` with `spawn_confined` and `attest_launched_process` (explicitly refused by `DisabledProductionScopeGuard`), adds `ConfinedLaunchSpec`, `compute_argv_digest`, `GuardedLaunchSession::verify_active`, revoke-before-kill teardown ordering in `terminate_and_release`, and read-only `verify_scope_guard_policy_snapshot` (`SqliteProfiles::open_existing_for_owner`); exercised in isolated kernel QA by `roxiproxy_network_helper::adapters::anchored_launch_guard::AnchoredLaunchScopeGuard` while production launch remains disabled.

## Architecture and CLI

- **Models:** `core/crates/roxiproxy-core/src/providers/models/managed_launcher.rs` (`ApplicationEffectivePolicySnapshot`, `ScopeGuardStartRequest`, `ScopeGuardLease`, `SingleInstanceStrategy`, `SingleInstanceLaunchPolicy`, `ManagedLauncherPhase`, `LauncherDriftState`, `GuardReleaseReason`, `expand_desktop_field_codes`, `escape_desktop_exec_arg`, `validate_launch_targets`).
- **Contract:** `core/crates/roxiproxy-core/src/providers/contracts/launch_scope_guard.rs` (`LaunchScopeGuard`, `DisabledProductionScopeGuard`).
- **DTOs:** `core/crates/roxiproxy-core/src/providers/dto/managed_launcher.rs`.
- **Adapter & Actions:** `core/crates/roxiproxy-core/src/providers/adapters/applications/managed_launcher.rs` and `core/crates/roxiproxy-core/src/providers/actions/managed_launcher.rs` (`GuardedLaunchSession`, `preview_managed_launcher`, `list_managed_launchers`, `install_managed_launcher`, `restore_managed_launcher`, `reconcile_managed_launchers`, `execute_guarded_launch`).
- **CLI subcommands:**
  - `roxiproxy application preview-managed-launcher APP_ID --json`
  - `roxiproxy application launcher-status --json`
  - `roxiproxy application guarded-launch APP_ID --expected-revision REV --expected-identity-digest DIGEST [--explicit-direct] --consent [-- TARGET...] --json` (returns `UNSUPPORTED_OPERATION` fail-closed while production `RP-06B` gate is disabled).

## Verified checks (2026-12-18)

- `cd core && cargo fmt --all -- --check` — passed.
- `cd core && cargo clippy --workspace --all-targets --offline --locked -- -D warnings` — passed (0 warnings).
- `cd core && cargo test --workspace --offline --locked` — passed (`382 passed; 0 failed; 19 ignored`), including 2 unit tests in `models/managed_launcher.rs`, 7 isolated integration tests in `core/crates/roxiproxy-core/tests/managed_launcher.rs`, and `managed_launcher_cli_preview_status_and_fail_closed_guarded_launch` in `core/crates/roxiproxy-cli/tests/profile_admin.rs`.
- `cd core && cargo test -p roxiproxy-core --test managed_launcher --offline --locked` — passed (`7 passed; 0 failed`).

## Remaining gates

- No real user `.desktop` files, global environment variables, cgroups, or desktop applications are modified or launched in production (`DisabledProductionScopeGuard`, `execution_authorized: false`, `direct_fallback: false`).
- Production host network-helper scope provisioning, durable nsfs anchor/IP-route lifecycle, and root packaging (`RP-06B.06B.03`, `RP-06C`, `RP-06D`) remain prerequisites before replacing `DisabledProductionScopeGuard` with a live host backend.
