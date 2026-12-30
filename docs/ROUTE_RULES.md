# RoxiProxy Deterministic Route Rules and Isolated Kernel Enforcement (`RP-06E.01` / `F-053`)

## Current state

`RP-06E.01` implements deterministic domain/IP/CIDR/country routing rules, local and Iran bypass policy settings, DNS routing strategies, static conflict detection, CLI administration (`roxiproxy routing rules-*`), and isolated kernel enforcement (`RouteRulesRouter` + `scripts/qa_native_route_rules.sh`).

Production host network mutation remains disabled (`execution_authorized: false`, `host_network_mutated: false`, `fixture_only: true`). All kernel rule enforcement remains strictly fenced to isolated mapped user/network/mount namespaces with delegated cgroup v2 scopes, and `HostRecoveryBackend`, `handlers/privileged_service.rs`, `actions/dispatch.rs`, `handlers/entrypoint.rs`, `roxiproxy-network-helper.service.in`, `DisabledProductionScopeGuard`, and `core/Cargo.lock` remain untouched. Live host-root deployment, live ChatGPT/Codex acceptance (`RP-06D.02`), and a native QML rule editor UI remain open gates.

## Schema v12 and 9-tier deterministic precedence (`roxiproxy-core`)

Implemented in `providers/models/route_rules.rs`, `providers/dto/route_rules.rs`, `providers/actions/route_rules.rs`, and `providers/repositories/sqlite_profiles/route_rules.rs`:

- **SQLite schema v12 (`route_rule_settings`, `route_rules`):** Explicit consented sequential upgrade (`v11 -> v12`, rejecting step-skipping from v1–v10). Stores optimistic `revision`, `mode` (`global` | `include_only`), `local_bypass`, `iran_bypass`, `dns_strategy` (`provider_only` | `split_by_rule` | `block_all`), optional `iran_bundle_sha256` (64-hex SHA-256), and up to `MAX_ROUTE_RULES = 1000` rules indexed by `(priority, id)`. Batch insertions (`add_route_rules_batch`) execute atomically with full rollback on any invalid rule or capacity overflow. Schema v1–v11 repositories remain backward-compatible for read-only inspection (`inspect_route_rules`) and v11 whole-device policy operations.
- **9-tier canonical precedence (`RouteDecisionTier::CANONICAL_ORDER`):**
  1. `EngineBypass` — Engine outbound sockets always bypass rules (outranks even explicit `Block`).
  2. `ExplicitBlock` — Explicit fail-closed `Block` rules (per-scope or whole-device).
  3. `SplitTunnelScopeRule` — Per-application or application-group `Include`/`Exclude` rules (preserving `App > Group` specificity).
  4. `WholeDeviceUserRule` — Whole-device user `Include`/`Exclude` rules (exact domain beats suffix beats keyword/CIDR).
  5. `LocalBypass` — Built-in loopback/LAN IPv4 & IPv6 CIDRs and local domain suffixes (`localhost`, `local`, `lan`, `home.arpa`, `internal`).
  6. `IranBypass` — Built-in `.ir` suffix plus optional SHA-256-verified `CountryRuleBundle` CIDRs/suffixes. A mismatched/tampered bundle digest fails closed (`BlockedFailClosed`, `reason: "iran_bundle_unverified"`), never falling back to direct.
  7. `ScopeDefault` — Effective app/group policy (stale profile revision or unsupported capability fails closed with `silent_direct_fallback: false`).
  8. `ModeDefault` — Unmatched traffic routes via `WholeDevice` in `Global` mode or `DirectBypass` in `IncludeOnly` mode.
  9. `Fallback` — Fail-closed default with zero silent direct fallback.
- **DNS strategies (`DnsRuleStrategy`):**
  - `ProviderOnly`: Forces DNS via active provider scope even when destination traffic matches `Exclude`, `IranBypass`, or `IncludeOnly` direct defaults (zero direct DNS leak).
  - `SplitByRule`: Routes DNS to `LocalBootstrapDns` for direct-bypassed destinations and `ProviderDns` for proxied destinations.
  - `BlockAll`: Drops port 53 traffic fail-closed (`BlockedFailClosed`).
- **Conflict detection (`detect_route_rule_conflicts`):** Reports contradictions, shadowed rules, `OverridesLocalBypass`, and `DnsLeakConflict` (e.g., `IncludeOnly` paired with `ProviderOnly` DNS) on every snapshot.

## CLI commands (`roxiproxy routing`)

Implemented in `roxiproxy-cli` (`commands/mod.rs`, `dto/routing_admin.rs`, `actions/routing_admin.rs`):

- `roxiproxy routing rules-init --consent`: Explicit sequential `v11 -> v12` migration.
- `roxiproxy routing rules-show`: Read-only snapshot of settings, saved rules, conflicts, and canonical tier order (safe on pre-v12 stores).
- `roxiproxy routing rules-add --expected-revision <rev> [--scope <scope>] --action <include|exclude|block> --matcher <matcher> [--priority <p>] --consent`
- `roxiproxy routing rules-remove --expected-revision <rev> --rule-id <id> --consent`
- `roxiproxy routing rules-set --expected-revision <rev> --mode <global|include_only> --local-bypass <bool> --iran-bypass <bool> --dns-strategy <provider_only|split_by_rule|block_all> --consent`
- `roxiproxy routing rules-evaluate [--domain <d>] [--ip <ip>] [--port <p>] [--udp] [--dns] [--app <id> | --group <id>]`: Pure simulation without DNS resolution or route mutation (`execution_authorized: false`, `host_network_mutated: false`).

## Isolated kernel enforcement (`roxiproxy-network-helper`)

Implemented in `models/route_rules.rs`, `dto/route_rules.rs`, `adapters/route_rules_router.rs`, and `actions/route_rules_enforcement.rs`:

- Renders a single marker-commented `table inet <table_name>` enforcing `NDP/Loopback -> EngineBypass -> Explicit Block -> DNS Strategy Gate -> Per-Scope Split-Tunnel Rules -> Whole-Device User Rules -> LocalBypass -> IranBypass -> Scope/Mode Defaults -> Fail-Closed Egress`, with dedicated non-colliding `ip -4/-6` routing tables and `fwmark` policy rules for engine bypass, direct bypass, and active provider scopes.
- Supports atomic `replace_rules` (`flush chain` + reload inside a single `nft -f -` transaction after verifying table comment marker ownership) and handle-based `teardown` preserving unrelated tables (`inet foreign_keep`).
- `scripts/qa_native_route_rules.sh` also uses `ChildGuard`/`CgroupGuard` drop guards so panicked fixture runs never leak peer processes or cgroup directories.

## Observed verification and limitations

- `cargo fmt --all -- --check`: passed (`exit 0`).
- `cargo clippy --workspace --all-targets --offline --locked -- -D warnings`: passed (`exit 0`).
- `cargo test --workspace --offline --locked`: `428 passed; 0 failed; 28 ignored across 52 suites` (including 3 unit tests in `models/route_rules.rs`, 3 integration tests in `roxiproxy-core/tests/route_rules.rs`, `routing_policy_cli_whole_device_precedence_and_fail_closed_capabilities` in `profile_admin.rs`, `route_rules_cli_full_lifecycle_conflicts_iran_local_dns_and_fail_closed` in `roxiproxy-cli/tests/route_rules.rs`, and `route_rules_plan_validation_and_canonical_nft_ordering` in `roxiproxy-network-helper`).
- Note on isolated QA test fixtures: inherited host `net.ipv4.conf.{default,all}.rp_filter = 1` caused asymmetric IPv4 policy-routed replies to drop in `qa_native_anchored_route.sh` and `qa_native_confined_launch.sh`; disabling `rp_filter` strictly inside their isolated `#[cfg(test)]` netns fixtures (matching `multi_scope_routing.rs`, `kill_switch_recovery.rs`, and `route_rules_enforcement.rs`) resolved both without modifying production code.
- Note on parallel test flake observed once: an earlier workspace run saw `managed_launcher` hit `Conflict` while spawning parallel python3 test fixtures; the subsequent rerun of `managed_launcher` (`7 passed; 0 failed`) and the full workspace suite (`428 passed; 0 failed; 28 ignored across 52 suites`) both passed cleanly.
- Isolated kernel & systemd QA scripts (all 8 passed sequentially):
  - `./scripts/qa_native_namespace_anchor.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_combined_recovery.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_anchored_route.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_confined_launch.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_helper_packaging.sh`: Part A `1 passed; 0 failed`, Part B `1 passed; 0 failed`.
  - `./scripts/qa_native_simultaneous_routing.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_kill_switch_observability.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_route_rules.sh`: `1 passed; 0 failed` (`actual_route_rules_split_tunnel_iran_local_dns_and_include_only`: Global mode + dual-stack LAN/Iran bypass + explicit fail-closed `Block` + `EngineBypass` outranking `Block` + per-app cgroup split-tunneling `Exclude`/`Include`, `ProviderOnly` zero DNS leak, `SplitByRule` DNS, `BlockAll` DNS dropping UDP/TCP 53, `IncludeOnly` dual-stack, and clean teardown preserving `inet foreign_keep`).
- Limitations: all kernel proofs execute inside unprivileged isolated namespaces with synthetic local peers (`fixture_only: true`); live host-root service activation, real ChatGPT/Codex traffic acceptance (`RP-06D.02`), and live signed Iran bundle fetch/verification remain open.

## Native QML Route Rules Editor (`RP-07.05`)

Added Action/DTO/Bridge/View (`omarchy-plugin/native/actions/ManageRouteRules.js`, `dto/RouteRules.js`, `handlers/RouteRulesBridge.qml`, `views/RouteRules.qml`) mounted collapsed inside `CoreStatus.qml` (`Saved Core data`) with `routeRules.*` `en.json`/`fa.json` parity (`41` keys). Uses fixed-argv `roxiproxy routing rules-* --json`, explicit consent confirmation, optimistic revision fencing, strict DTO validation requiring `execution_authorized: false`, `host_network_mutated: false`, and `silent_direct_fallback: false`, `ThemedComboBox` pickers, bounded 180px rule list, conflict banner, BiDi matcher isolation, and read-only destination simulation. Verified against the real `roxiproxy` CLI in isolated temp storage via `omarchy-plugin/tests/native/test_route_rules.py`.
