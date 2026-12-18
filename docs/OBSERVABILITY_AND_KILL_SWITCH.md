# RoxiProxy Route Observability, Runtime Kill Switch, and Crash Recovery (`RP-06D.01` / `F-052`)

## Current state

`RP-06D.01` implements observable per-scope routing readiness states, an independent 5-domain failure taxonomy with credential-free diagnostic redaction, kernel per-scope packet/byte counter attribution, runtime fail-closed kill switches across application, application-group, and whole-device scopes, and `SIGKILL` crash-recovery quarantine & cleanup in isolated kernel fixtures (`scripts/qa_native_kill_switch_observability.sh`).

Production host network mutation remains disabled (`execution_authorized: false`, `host_network_mutated: false`). All kernel enforcement and crash-recovery helpers remain strictly fenced to isolated mapped user/network/mount namespaces with delegated cgroup v2 scopes (`fixture_only: true`), and `HostRecoveryBackend`, `handlers/privileged_service.rs`, `actions/dispatch.rs`, `handlers/entrypoint.rs`, `roxiproxy-network-helper.service.in`, `DisabledProductionScopeGuard`, and `core/Cargo.lock` remain untouched. Live host-root deployment, live provider traffic acceptance (`RP-06D.02`), and `RP-06E` rules remain open gates.

## Observable states and non-fabricated readiness (`roxiproxy-core`)

Implemented in `providers/models/route_observability.rs`, `providers/dto/route_observability.rs`, and `providers/actions/route_observability.rs`:

- **Five explicit states (`RouteObservabilityState`):** `Configured`, `Active`, `EffectivelyRouted`, `BlockedFailClosed`, and `DegradedUnverified`. Stored SQLite metadata alone (`inspect_routing_observability`) never fabricates `Active` or `EffectivelyRouted`; valid entries report `Configured` (`active: false`, `effectively_routed: false`, `launch_guard_only: true`, `runtime_kill_switch_enforced: false`), while stale revisions or blocked capability policies report `BlockedFailClosed` with `silent_direct_fallback: false`.
- **Certification requirements (`evaluate_scope_observability`):**
  - `crash_recovery_required`, `kill_switch_engaged`, `!revision_current`, or `leak_packets > 0` force `BlockedFailClosed` with zero direct fallback.
  - `EffectivelyRouted` requires BOTH a verified exact-route probe (`route_verified && response_success`) AND scope-attributed kernel counters (`scope_attributed && egress_packets > 0 && leak_packets == 0`). Whole-interface counters (`!scope_attributed`) or zero-packet deltas evaluate to `DegradedUnverified` (`RouteCounterZeroInconclusive`).
- **Launch Guard vs. Runtime Kill Switch separation:** `ScopeObservabilityReportDto` tracks `launch_guard_only` and `runtime_kill_switch_enforced` separately. Pre-exec admission does not claim runtime leak protection.

## Independent 5-domain failure taxonomy and redaction

- **`RouteFailureDomain`:** `Runtime`, `Auth`, `Proxy`, `DnsTls`, `Route` (`classify_provider_error` maps all `ProviderError` variants deterministically across the five domains; DNS leaks map cleanly to `DnsTls` / `DnsLeakDetected`).
- **Redaction (`sanitize_diagnostic_message` / `classify_and_redact_route_failure`):** Normalizes control characters, strips URL userinfo (`scheme://user:pass@host` -> `scheme://[REDACTED]@host`), redacts case-insensitive credentials (`Authorization`, `Proxy-Authorization`, `Bearer`, `Basic`, `password`, `passwd`, `pass`, `token`, `secret`, `api_key`, `apikey`, `private_key`, `uuid`, `key`) across headers, key-value pairs, and URL query parameters, and bounds summaries cleanly at 256 UTF-8 bytes.

## CLI inspection (`roxiproxy routing observe`)

`roxiproxy routing observe [--app <app_id>...]` (`RoutingAdminCommand::Observe` -> `RoutingAdminResponse::Observability`) inspects SQLite schema v11 whole-device, group, and per-app policies read-only, reporting `Configured` vs. `BlockedFailClosed` (e.g. `RouteStaleRevision` when a bound profile revision advances) with `execution_authorized: false`, `host_network_mutated: false`, and `silent_direct_fallback: false`.

## Per-scope kernel counters, runtime kill switch, and crash recovery (`roxiproxy-network-helper`)

- **Comment-tagged kernel counters (`adapters/multi_scope_router.rs`):** `render_nft_script` annotates every rule with ownership comments (`rp:accept:<id>`, `rp:drop:<id>`, `rp:egress:<id>`, `rp:egress_drop:unmatched`). `parse_scope_counters_json` and `MultiScopeRouter::read_scope_counters` attribute postrouting `egress` packet/byte counts and `route_out` drops independently per scope (`engine`, `app-a`, `group-b`, `whole-device`).
- **Runtime Kill Switch (`actions/kill_switch_recovery.rs`):** `engage_kill_switch_fixture` transitions an individual scope (`Application`, `ApplicationGroup`, or `WholeDevice`) atomically via `nft -f -` to `RevokedFailClosed`, records the trigger (`KillSwitchTrigger`) in the checksummed durable ledger (`adapters/multi_scope_ledger.rs`), and removes that scope's `ip -4/-6` routing state. Live already-running processes in the revoked cgroup fail closed immediately without restart and without leaking into `WholeDevice` or `main` (`DIR`), while sibling active scopes continue uninterrupted.
- **Controller `SIGKILL` crash recovery & safeguards:** `apply_managed_multi_scope_fixture` writes a `0o600` regular (`nlink == 1`, `O_NOFOLLOW`), SHA-256 checksummed, `fsync`-backed ledger bound to `boot_id` inside a `0o700` state directory. After a controller `SIGKILL`:
  - `reconcile_controller_crash_fixture` verifies exact table `comment == plan.marker`, atomically quarantines all scopes (`RevokedFailClosed`) in `nftables`, deletes scope `ip` rules/tables, and marks `quarantined: true`.
  - `release_reconciled_fixture` requires prior quarantine reconciliation on same boot, removes ONLY the marker-verified nft table by handle and owned `ip` state, and deletes the ledger while preserving unrelated nft tables (`inet foreign_keep`).
  - Mismatched foreign table markers refuse fail-closed without mutation; prior-boot ledger entries retire cleanly without mutating the current kernel.

## Observed verification and limitations

- `cargo fmt --all -- --check`: passed (`exit 0`).
- `cargo clippy --workspace --all-targets --offline --locked -- -D warnings`: passed (`exit 0`).
- `cargo test --workspace --offline --locked`: `416 passed; 0 failed; 27 ignored` across 48 suites (including 3 unit tests in `models/route_observability.rs`, 2 integration tests in `tests/route_observability.rs`, `routing_observability_cli_reports_configured_and_stale_fail_closed_states`, and 2 unit tests in `actions/kill_switch_recovery.rs`).
- Isolated kernel & systemd QA scripts (all 7 passed sequentially):
  - `./scripts/qa_native_kill_switch_observability.sh`: `1 passed; 0 failed` (`actual_observability_counters_kill_switch_leak_prevention_and_sigkill_recovery`: per-scope counter separation, zero/unattributed counter refusal, DNS/IPv6 leak drops, 5-domain failure redaction, live-process runtime kill switch across app/group/whole-device, real `qa_kill_switch_controller_child` `SIGKILL` crash quarantine + release preserving `inet foreign_keep`, mismatched foreign-marker refusal, and prior-boot retirement).
  - `./scripts/qa_native_namespace_anchor.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_combined_recovery.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_anchored_route.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_confined_launch.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_helper_packaging.sh`: Part A `1 passed; 0 failed`, Part B `1 passed; 0 failed`.
  - `./scripts/qa_native_simultaneous_routing.sh`: `1 passed; 0 failed`.
- Limitations: all kernel proofs execute inside unprivileged isolated namespaces with synthetic local peers (`fixture_only: true`); live host-root service activation, real proxy traffic (`RP-06D.02`), and advanced domain/IP/CIDR bypass rules (`RP-06E`) remain open.
