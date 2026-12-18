# RoxiProxy Routing Policy and Multi-Scope Enforcement (`RP-06C.01` / `F-051`)

## Current state

`RP-06C.01` delivers the Action + DTO routing policy layer (`roxiproxy-core`), user-consent CLI planning/configuration commands (`roxiproxy-cli`), and the isolated multi-scope Linux kernel enforcement fixture (`roxiproxy-network-helper` + `scripts/qa_native_simultaneous_routing.sh`).

Production host network mutation remains disabled (`execution_authorized: false`, `host_network_mutated: false`). `MultiScopeRouter` is strictly fixture-gated (`check_fixture_context()` requires an isolated mapped user/network/mount namespace and delegated cgroup v2 parent scope), and capability-free root packaging / `HostRecoveryBackend` / `DisabledProductionScopeGuard` / `Cargo.lock` remain untouched. Live host-root `/etc/systemd/system` deployment, live upstream proxy traffic acceptance, and `RP-06D` kill-switch/observability integration remain open gates.

## Canonical precedence and independence from app detection

Routing policy resolution and kernel rule generation follow a fixed 7-tier precedence order (`RoutingPrecedenceSource::CANONICAL_ORDER`):

1. `EngineBypass` — Engine outbound sockets (marked via dedicated engine cgroup onto a disjoint non-provider interface) never recurse through provider scopes or `WholeDevice`.
2. `Loopback` — `oifname "lo"`, `127.0.0.0/8`, and `::1/128`.
3. `LanBypass` — Private/local interface & CIDR exceptions when enabled (`lan_bypass`).
4. `ApplicationGroup` — Group policy (`Group > Application`), overriding individual app rules for assigned members while preserving individual rules when the group policy is cleared.
5. `Application` — Per-application explicit rule or explicit `Direct` choice.
6. `WholeDevice` — Standalone system default configured in SQLite schema v11 (`whole_device_policy`), independent of desktop discovery (`requires_app_detection: false`, `whole_device_requires_app_detection: false`).
7. `Direct` — Explicit direct mode only; never reached as a silent fallback from unsupported capabilities, stale revisions, or revoked scopes.

## Schema v11 and fail-closed capability verdicts

- **SQLite schema v11 (`whole_device_policy`):** Explicit consented sequential upgrade (`v10 -> v11`) stores `enabled`, optimistic `revision`, `profile_id` (`ON DELETE RESTRICT` + repository `delete` guard), `profile_revision`, `lan_bypass`, `allow_ipv6`, `allow_udp`, `allow_quic` (rejected if `allow_quic && !allow_udp`), and `dns_mode` (`provider_only`, `local_bypass`, `disabled`). Schema v1–v10 repositories remain backward-compatible for prior operations and read-only inspection (`show_whole_device_policy`).
- **Capability verdicts (`TrafficCapabilityVerdict`):** Evaluates `ipv4`, `ipv6`, `tcp`, `udp`, `quic`, and `dns` against both policy toggles and conservative profile capabilities (`evaluate_traffic_capabilities`). Any unsupported, unconfigured, or stale-revision dimension yields `TrafficDisposition::BlockedUnsupportedFailClosed` (`silent_direct_fallback: false`), never silent fallback to direct or Whole-Device.
- **Static coexistence checks (`validate_coexistence` / `MultiScopeRoutingPlan::validate`):** Enforces engine bypass presence when Whole-Device is active, non-colliding `egress_ifname` between engine/LAN/provider scopes (`"lo"` forbidden), disjoint non-zero `fwmark`/`table_id`/`priority`, non-overlapping cgroup v2 paths, and at most one `is_whole_device` scope (`cgroup_rel_path: None`).

## CLI commands (`roxiproxy routing`)

Implemented in `roxiproxy-cli` (`commands/mod.rs`, `dto/routing_admin.rs`, `actions/routing_admin.rs`, `handlers/run.rs`):

- `roxiproxy routing init --consent`: Explicit v10 -> v11 migration (enforces `--consent` and sequential v10 precondition).
- `roxiproxy routing whole-device-show`: Read-only inspection without touching desktop app discovery.
- `roxiproxy routing whole-device-set --profile-id <id> --profile-revision <rev> --expected-revision <rev> [--lan-bypass <bool>] [--allow-ipv6 <bool>] [--allow-udp <bool>] [--allow-quic <bool>] [--dns-mode <mode>] --consent`
- `roxiproxy routing whole-device-clear --expected-revision <rev> --consent`
- `roxiproxy routing plan [--app <app_id>...]`: Resolves `Group > App > WholeDevice > Direct` precedence, conservative per-protocol capability verdicts, and coexistence conflicts with `execution_authorized: false` and `host_network_mutated: false`.

## Isolated multi-scope kernel router (`roxiproxy-network-helper`)

Implemented under `models/multi_scope_routing.rs`, `dto/multi_scope_routing.rs`, `adapters/multi_scope_router.rs`, and `actions/multi_scope_routing.rs`:

- Loads a single marker-commented `table inet <table_name>` containing `chain route_out` (`type route hook output priority -150; policy accept;`) and `chain egress` (`type filter hook postrouting priority 0; policy drop;`), plus non-colliding `ip -4/-6` routing tables and `fwmark` policy rules.
- Drops unsupported families/protocols (`meta nfproto ipv4/ipv6`, `tcp/udp dport 53`, `udp dport 443`, `meta l4proto tcp/udp`) fail-closed per scope BEFORE setting `fwmark` and `accept`, preventing fallthrough to Whole-Device or `main` (`DIR`).
- `revoke_scope` atomically transitions the revoked scope to `RevokedFailClosed` (`socket cgroupv2 ... counter drop`) via a single `nft -f -` `flush chain` + reload transaction before removing only that scope's `ip` rules/table, preventing any window of silent fallback while other scopes remain uninterrupted.
- `teardown` verifies exact table comment ownership, deletes only the owned nft table by numeric handle and owned `ip` rules/tables, and preserves foreign nft tables and routing tables (`inet foreign_keep`).

## Observed verification and limitations

- `cargo fmt --all -- --check`: passed (`exit 0`).
- `cargo clippy --workspace --all-targets --offline --locked -- -D warnings`: passed (`exit 0`).
- `cargo test --workspace --offline --locked`: `408 passed; 0 failed; 25 ignored` across 47 suites (including `routing_policy` unit & integration tests, `routing_policy_cli_whole_device_precedence_and_fail_closed_capabilities`, and `multi_scope_routing` unit tests).
- Isolated kernel & systemd QA scripts (all passed independently):
  - `./scripts/qa_native_simultaneous_routing.sh`: `1 passed; 0 failed` (`actual_simultaneous_app_group_whole_device_and_engine_bypass_routing`: standalone Whole-Device without apps, engine bypass onto `"DIR"` with zero `"WD"` counter delta, 4-scope coexistence with dual-stack TCP/UDP/DNS/QUIC and Group-B IPv6/UDP/QUIC fail-closed drops, LAN/loopback bypass, isolated `AppA` revocation with zero fallback to `"WD"`/`"DIR"` while Group-B/WD/Engine continue flowing, and clean teardown preserving `inet foreign_keep`).
  - `./scripts/qa_native_namespace_anchor.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_combined_recovery.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_anchored_route.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_confined_launch.sh`: `1 passed; 0 failed`.
  - `./scripts/qa_native_helper_packaging.sh`: Part A `1 passed; 0 failed`, Part B `1 passed; 0 failed`.
- Limitations: all kernel packet routing proofs execute inside unprivileged isolated user/net/mount namespaces with delegated child cgroups (`MultiScopeRouter` is fixture-only); live host routing activation, host-root helper installation, live proxy transport, and `RP-06D` kill-switch/observability remain gated.
