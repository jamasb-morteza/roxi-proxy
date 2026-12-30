# Legacy Migration (`RP-07.01` / `F-060`)

Read-only discovery, sanitized validation preview, private pre-write backup, atomic single-transaction conversion into SQLite schema v12, idempotency, and independent Rust parity checks for legacy `omarchy-app-proxy/state.json`.

## Scope and Invariants

- **Read-only discovery and preview:** `preview_legacy_migration` never creates `data_dir` or `state_dir`, never modifies SQLite, and never writes to the legacy directory.
- **Zero secret/URL exposure:** Passwords, UUIDs, REALITY public keys, ML-KEM encryption blobs, SSH keys/paths, and legacy subscription URLs are zeroized after parsing (`JsonGuard` / `wipe_json` and `ManualConnectionInput` `Drop` zeroization) and never emitted in previews, receipts, warnings, errors, `Debug`, or backup `manifest.json`.
- **Safe legacy input checks:** Legacy directory must be absolute, have no `..` components, be a real directory owned by the current EUID, and not be group/world writable (`mode & 0o022 == 0`). `state.json` must be a regular single-link file owned by the current EUID, opened with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, and capped at `MAX_LEGACY_STATE_BYTES` (4 MiB).
- **Private pre-write backup (`0o700` / `0o600`):** Before mutating SQLite (and only when `total_creates > 0`, consent is given, conflicts are zero, and `review_token` matches), `apply_legacy_migration` creates `<state_dir>/migrations/backup-<hex16>/` (`0o700`) containing fsynced `0o600` files:
  - `legacy-state.json` (byte-for-byte copy of source)
  - `pre-core-profiles.sqlite3` (optional copy when an existing Core DB exists, capped at 256 MiB)
  - `manifest.json` (sanitized: `schema_version`, `source_sha256`, `pre_core_db_sha256`, `review_token`, `existing_schema_version`, `counts`)
- **Single-transaction atomic conversion:** `SqliteProfiles::ensure_schema_v12` advances existing `v1..=12` stores idempotently to schema v12, then `apply_legacy_migration_atomic` re-reads the locked snapshot inside one `TransactionBehavior::Immediate` transaction, verifies the `review_token` against original schema/state invariants (preventing races during upgrade), enforces capacity limits (`MAX_PROFILES`, `MAX_GROUPS`, `MAX_APPLICATION_GROUPS`, `MAX_APPLICATIONS`, `MAX_ROUTE_RULES`), encrypts credentials via AES-256-GCM (`key_for_write` + `encrypt`), inserts all planned rows in FK-safe order, and commits atomically.
- **Deterministic IDs and idempotency:** Valid 32-char lowercase hex keys are preserved; non-hex keys map deterministically via first 16 bytes of SHA-256(`"roxiproxy-legacy-migration-v1:<kind>:<legacy_key>"`). App IDs preserve `desktop:`/`executable:` prefixes or default to `desktop:<legacy_key>`. Re-previewing after apply classifies migrated items as `already_migrated` with `counts.create == 0` and `can_apply == false`; applying again with that token returns a 0-created receipt with `backup_dir: null` and zero DB/backup writes.
- **Legacy preserved & no live readiness claims:** Legacy `state.json` is never modified or removed. Both preview and receipt always report `legacy_untouched: true`, `runtime_ready: false`, `execution_authorized: false`, and `host_network_mutated: false`.

## Legacy `state.json` Mapping

| Legacy section | Core schema v12 target | Notes and explicit review/refusal classifications |
| --- | --- | --- |
| `profiles` (`sing-box` `socks`/`http`) | `profiles` (`native`/`socks5`, `http`, `https`) | Reuses `ManualConnection::from_input`. Refuses `detour`, `domain_resolver`, and `tls.insecure == true`. |
| `profiles` (`sing-box` `vless`/`vmess`/`trojan`/`shadowsocks`) | `profiles` (`sing-box`) | Supports TCP/WS/gRPC, TLS, REALITY, `xtls-rprx-vision`. Refuses `detour`, `domain_resolver`, `tls.insecure == true`, Shadowsocks plugins, and unsupported methods/transports/ALPN/fingerprints. |
| `profiles` (`xray` `vless`/`vmess`/`trojan`/`shadowsocks`) | `profiles` (`xray`) | Handles both flat `settings` (including ML-KEM `encryption`) and `vnext`/`servers`. Refuses `proxySettings`, `dialerProxy`, and `allowInsecure == true`. |
| `profiles` (`ssh` / `sing-box` `type: "ssh"`) | `profiles` (`openssh`/`ssh`) only if pinned `ssh-ed25519` host key + `private_key_path` exist | Legacy SSH entries without pinned host keys are classified `unsupported_needs_review` (`ssh_missing_pinned_host_key`). |
| `profiles` (deferred protocols) | Skipped | `hysteria`, `hysteria2`, `tuic`, `anytls`, `wireguard`, etc. classified `unsupported_needs_review` (`unsupported_protocol`). Malformed entries classified `invalid_legacy_profile_config` without echoing secrets. |
| `groups.profiles` + `profiles.*.group` | `profile_groups` + `profile_group_members` | Only migrated/available profile IDs added; skipped members emit `group_member_not_migrated`. Enforces `MAX_GROUP_MEMBERS` (128). |
| `groups.apps` + `appGroupSettings` | `application_groups` + `application_group_policies` | `electron`: `true -> electron`, `false -> standard`, `"auto"/absent -> auto`. Missing/unmigrated profile emits `referenced_profile_not_migrated` and leaves policy unset. Orphan settings emit `orphan_app_group_settings`. |
| `apps` | `applications` (`source = 'legacy_migration'`) | Honors `applications` CHECK constraint: unmanaged/`follow_system`/`automatic`/missing-profile rows store all 4 policy columns as `NULL` (`automatic` with saved profile emits `legacy_automatic_saved_profile_not_applied`). `direct` stores `mode = 'direct'` with `NULL` profile columns. Exported ELF `path`/`systemProfile` rules emit `legacy_system_process_rule_not_migrated`. |
| `subscriptions` | Not migrated | Emits `legacy_subscription_urls_not_migrated` without exposing subscription URLs; must be re-added via reviewed import. |
| `systemTun.profile` | `whole_device_policy` | Enabled only if referenced profile migrated and existing policy is disabled (else `whole_device_policy_conflict` or `referenced_profile_not_migrated`). |
| `systemTun.mode`, `systemTun.iran` | `route_rule_settings` | `global -> global`, `include -> include_only`. `iran: true` preserved as flag with warning `legacy_iran_ruleset_requires_bundle_import` (`.srs` rule sets are not auto-converted). Existing customized settings (`revision > 1`) that differ are flagged `route_rule_settings_conflict`. |
| `systemTun.include`, `systemTun.exclude` | `route_rules` | `exclude` priority `100`, `include` priority `200`, `whole_device` scope. Skips blank/`#` lines; normalizes `*.`/`.`/trailing `.`, CIDRs, IPs, and HTTP(S) origins via `parse_route_matcher`; rejects `any` and invalid entries with `invalid_legacy_route_rule`. |

## CLI Usage

```sh
# Read-only preview (defaults to $XDG_CONFIG_HOME/omarchy-app-proxy or $HOME/.config/omarchy-app-proxy)
roxiproxy migrate preview-legacy [--legacy-dir <PATH>] --json

# Consented atomic conversion with pre-write 0o700/0o600 backup
roxiproxy migrate apply-legacy [--legacy-dir <PATH>] --review-token <SHA256> --consent --json
```

## Architecture

- DTOs: [legacy_migration.rs](file:///home/jamasb/Projects/Personal/roxiproxy/core/crates/roxiproxy-core/src/providers/dto/legacy_migration.rs)
- Parser, snapshot, review token, and zeroized plan: [legacy_migration.rs](file:///home/jamasb/Projects/Personal/roxiproxy/core/crates/roxiproxy-core/src/providers/models/legacy_migration.rs)
- Atomic SQLite repository: [legacy_migration.rs](file:///home/jamasb/Projects/Personal/roxiproxy/core/crates/roxiproxy-core/src/providers/repositories/sqlite_profiles/legacy_migration.rs)
- Actions and private backup: [legacy_migration.rs](file:///home/jamasb/Projects/Personal/roxiproxy/core/crates/roxiproxy-core/src/providers/actions/legacy_migration.rs)
- CLI command, DTO, and action: [commands/mod.rs](file:///home/jamasb/Projects/Personal/roxiproxy/core/crates/roxiproxy-cli/src/commands/mod.rs), [migrate.rs](file:///home/jamasb/Projects/Personal/roxiproxy/core/crates/roxiproxy-cli/src/dto/migrate.rs), [migrate.rs](file:///home/jamasb/Projects/Personal/roxiproxy/core/crates/roxiproxy-cli/src/actions/migrate.rs)
- Omarchy QML UI (`RP-07.02`): [MigrateLegacy.js](file:///home/jamasb/Projects/Personal/roxiproxy/omarchy-plugin/native/actions/MigrateLegacy.js), [LegacyMigration.js](file:///home/jamasb/Projects/Personal/roxiproxy/omarchy-plugin/native/dto/LegacyMigration.js), [LegacyMigrationBridge.qml](file:///home/jamasb/Projects/Personal/roxiproxy/omarchy-plugin/native/handlers/LegacyMigrationBridge.qml), [LegacyMigration.qml](file:///home/jamasb/Projects/Personal/roxiproxy/omarchy-plugin/native/views/LegacyMigration.qml), wired into [CoreStatus.qml](file:///home/jamasb/Projects/Personal/roxiproxy/omarchy-plugin/native/views/CoreStatus.qml) with matching `legacyMigration.*` keys in [en.json](file:///home/jamasb/Projects/Personal/roxiproxy/omarchy-plugin/i18n/en.json) and [fa.json](file:///home/jamasb/Projects/Personal/roxiproxy/omarchy-plugin/i18n/fa.json).

## Verified Rust & QML Evidence

- `cargo build -p roxiproxy-cli --offline --locked`: exit `0`.
- `cargo fmt --all -- --check`: exit `0`.
- `cargo clippy --workspace --all-targets --offline --locked -- -D warnings`: exit `0`.
- `cargo test --workspace --offline --locked`: **`434 passed; 0 failed; 28 ignored across 54 suites`**, including:
  - [legacy_migration.rs](file:///home/jamasb/Projects/Personal/roxiproxy/core/crates/roxiproxy-core/tests/legacy_migration.rs) (4 tests: multi-protocol preview/apply/redaction/backup perms/idempotency, refusals & safety guards including symlink/oversized/malformed/stale token, v1->v12 upgrade with `pre-core-profiles.sqlite3` backup SHA-256 verification, and profile ID conflict refusal).
  - `engines::adapters::external::tests::migrated_legacy_external_profiles_are_accepted_by_external_launch_adapters` in [tests.rs](file:///home/jamasb/Projects/Personal/roxiproxy/core/crates/roxiproxy-daemon/src/engines/adapters/external/tests.rs) (6 migrated `sing-box`/`xray` profiles including REALITY and Xray ML-KEM accepted by `ExternalLaunch`, emitting single `upstream` outbound with `0o600` config).
  - [legacy_migration.rs](file:///home/jamasb/Projects/Personal/roxiproxy/core/crates/roxiproxy-cli/tests/legacy_migration.rs) (1 test: real `roxiproxy` binary `migrate preview-legacy`, consent refusal, `migrate apply-legacy`, `0o700`/`0o600` backup, independent parity checks via `profile show`, `group list`, `application list`, `routing whole-device-show`, `routing rules-show`, and re-preview/re-apply idempotency).
- Isolated Quickshell acceptance (`omarchy-plugin/tests/native/`):
  - [test_legacy_migration.py](file:///home/jamasb/Projects/Personal/roxiproxy/omarchy-plugin/tests/native/test_legacy_migration.py) + [legacy_migration_shell.qml](file:///home/jamasb/Projects/Personal/roxiproxy/omarchy-plugin/tests/native/legacy_migration_shell.qml): PASS (missing dir refusal without store init, read-only preview, secret/URL redaction, forged preview/receipt DTO rejection, traversal/consent/overlap gates, compact summary by default with `detailsExpanded === false` and `panel.implicitHeight < 450`, plain-language `friendlyNotes`/`friendlyReason` with zero raw `snake_case` codes, BiDi isolation for mixed Persian/emoji names, bounded scrollable details, apply to schema v12, `0o700`/`0o600` backup & redacted `manifest.json`, unchanged legacy `state.json`, idempotent re-preview, permission withdrawal clearing state, `en.json`/`fa.json` key parity, `Text.PlainText`).
  - Native QML regressions passed: `test_manual_connection.py`, `test_bar_widget_dialogs.py`, `test_metadata_import.py`, `test_metadata_reimport.py`, `test_group_mutation.py`, `test_profile_inventory.py`, `test_subscription_import.py`.

## Limitations & Remaining Work

- Tested solely against isolated temp fixtures; live `~/.config/omarchy-app-proxy/` and live Omarchy plugin files (`~/.config/omarchy/plugins/jamasb.app-proxy/`) were not read or modified.
- Legacy `state.json` conversion does not execute engines, certify live provider connectivity, or enable host network mutation (`runtime_ready: false`, `execution_authorized: false`, `host_network_mutated: false`).
- Explicit owner-approved deployment of the updated plugin and live workstation cutover remain open.
