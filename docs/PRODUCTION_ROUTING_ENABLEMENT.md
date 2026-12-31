# Production Routing Enablement & IPC v2 ADR (`RP-06B.07`)

Status: `[PARTIAL: IPC v2 FOUNDATION & DROP-IN TEMPLATE IMPLEMENTED / LIVE HOST MUTATION GATED]` — `NETWORK_HELPER_VERSION_V2 = 2` DTOs, HMAC admission verifier wiring, fail-closed dispatcher, version-routed connection handler, and opt-in drop-in template are implemented and tested; live host route mutation remains **disabled**.
Date: 2026-12-30.

## Context & Current Safety Baseline

RoxiProxy `v0.1.0` ships with the following production invariants intentionally locked closed:

- The installed host-root helper (`roxiproxy-network-helper` `0.1.1`) runs under [roxiproxy-network-helper.service.in](../core/systemd/roxiproxy-network-helper.service.in) with `CapabilityBoundingSet=`, `AmbientCapabilities=`, `NoNewPrivileges=yes`, `RestrictAddressFamilies=AF_UNIX`, and `RestrictNamespaces=yes`.
- `NETWORK_HELPER_VERSION = 1` ([network_helper.rs](../core/crates/roxiproxy-ipc/src/dto/network_helper.rs)) exposes `Status`, `Apply`, and `Revoke`; [dispatch.rs](../core/crates/roxiproxy-network-helper/src/actions/dispatch.rs) unconditionally returns `NetworkHelperReply::MutationDisabled` for `Apply` and `Revoke`.
- [privileged_service.rs](../core/crates/roxiproxy-network-helper/src/handlers/privileged_service.rs) instantiates `HostRecoveryBackend` (mutation-disabled, deny-only quarantine recovery), and [entrypoint.rs](../core/crates/roxiproxy-network-helper/src/handlers/entrypoint.rs) accepts only `--fixture-socket` and `--service`.
- Application launch keeps `DisabledProductionScopeGuard` (`execution_authorized: false`, `direct_fallback: false`).
- Isolated kernel and user-systemd foundations (`AnchoredRouteBackend`, `AnchoredLaunchScopeGuard`, `DaemonIncarnationVerifier`, `RouteRulesRouter`, and `roxiproxy-installer::network_helper`) are verified in private namespaces and do not touch the host network stack.

This ADR defines the exact contract required before any future commit may enable production route mutation on a host workstation.

## 1. IPC v2 Protocol Contract (`NETWORK_HELPER_VERSION = 2`)

IPC v2 keeps v1 read-only status intact (`NETWORK_HELPER_VERSION = 1` remains supported for health probes and `roxiproxy-helper-install` readiness checks) while separating opt-in privileged routing sessions into an explicit versioned protocol namespace. Unknown fields remain forbidden (`#[serde(deny_unknown_fields)]`), requests remain bounded and length-prefixed, and v1 `Apply`/`Revoke` stay permanently `MutationDisabled`.

### Request Methods (`NetworkHelperMethodV2`)

Every mutating v2 request requires:
- Explicit caller `consent: true` bound to a reviewed specification digest.
- A single-use HMAC-SHA256 admission proof issued for a fresh nonce by `DaemonIncarnationVerifier` ([daemon_incarnation_verifier.rs](../core/crates/roxiproxy-network-helper/src/adapters/daemon_incarnation_verifier.rs)), verified against:
  - Live `daemon.lock` `flock` ownership
  - Matching `boot_id`, PID, start ticks, executable path, and `ReviewedExecutable` stamp
  - Monotonic nonce replay protection (`used_nonces`, capped at 4096 entries; same-UID `SO_PEERCRED` alone is **never** sufficient)

| Method | Required Inputs | Responsibility | Fail-Closed Behavior |
|---|---|---|---|
| `Status {}` | none | Read-only capability & readiness report (`routing_enabled`, `mutation_supported`, `ipc_version`, `active_sessions`) | Never mutates kernel state or exposes credentials |
| `ProvisionAnchoredScope` | `slot`, `generation`, `review_digest`, `consent`, `daemon_admission_proof`, `reviewed_executable_stamp`, `argv_digest` | Reserves a generation in `ProvisionLedger`, creates `roxiproxy-<slot>-<gen>.scope` under `roxiproxy.slice`, mounts private non-propagating `nsfs` anchor under `/var/lib/roxiproxy/network-helper`, and establishes deny-only quarantine | Refuses if any prior unfinished same-boot provision or ownership record exists, if executable is a symlink/script/world-writable, or if proof fails |
| `ActivateAnchoredRoute` | `slot`, `generation`, `route_spec_digest`, `provider_bridge_binding`, `dns_strategy`, `consent`, `daemon_admission_proof` | Transitions an already quarantined `RouteAssociated` scope via `AnchoredRouteBackend` (`block` -> `install` -> `activate`) using atomic single-commit `nft` and strict `ip -N -j` verification | Any failure leaves or restores the deny-only guard; never falls back to direct egress |
| `VerifyLiveSession` | `slot`, `generation`, `lease_id`, `expected_revision` | Re-attests cgroup membership, `nsfs` mount ID (`STATX_MNT_ID_UNIQUE`), `DaemonIncarnationVerifier::verify_live_incarnation()`, `ProviderBridgeBinding`, and per-scope nft packet counters | Returns `DegradedUnverified` or triggers immediate revocation on revision drift, peer migration, or missing table/rule |
| `RevokeAnchoredRoute` | `slot`, `generation`, `lease_id`, `reason` | Re-blocks the namespace with the generation-bound deny-only guard before deleting exact comment/handle-matched routes, rules, and tables; terminates confined descendants via PID namespace teardown | Retains `RecoveryRequired` if any table/rule identity mismatches or foreign object collides |
| `ReleaseAnchoredScope` | `slot`, `generation`, `lease_id` | Confirms `scope_empty` (`populated == 0`), unmounts the exact `nsfs` anchor (non-lazy `umount`), removes only the matched empty cgroup, and preserves the generation high-water mark | Refuses to kill unknown members or unmount active anchors |

### Reply Semantics (`NetworkHelperReplyV2`)

Mutating responses carry explicit state (`Quarantined`, `Activated`, `Verified`, `Revoked`, `Released`, `RecoveryRequired`) plus typed refusal codes (`VersionMismatch`, `InvalidRequest`, `MutationDisabled`, `ConsentRequired`, `IncarnationRejected`, `ExecutableRejected`, `RevisionStale`, `ScopeOccupied`, `AnchorInvalid`, `ForeignObjectConflict`). Responses never echo secrets, HMAC keys, raw environment values, or proxy credentials.

## 2. Minimal Privilege Separation & Opt-In Override

The base unit [roxiproxy-network-helper.service.in](../core/systemd/roxiproxy-network-helper.service.in) MUST remain capability-free by default (`CapabilityBoundingSet=`, `AmbientCapabilities=`, `RestrictNamespaces=yes`, `RestrictAddressFamilies=AF_UNIX`).

Enabling `RP-06B.07` on a host requires a **separate, explicitly operator-consented systemd drop-in override** (never applied silently by `roxiproxy-install` or the user daemon):

```ini
# Opt-in drop-in template ONLY for future RP-06B.07 production mutation enablement.
# DO NOT install until RP-06B.07 implementation and RP-06D.02 gates are approved.
[Service]
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN
AmbientCapabilities=
RestrictNamespaces=no
RestrictAddressFamilies=AF_UNIX AF_NETLINK
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=no
ReadWritePaths=/var/lib/roxiproxy/network-helper /run/roxiproxy /sys/fs/cgroup/roxiproxy.slice
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
```

Rationale and hard boundaries:
- `CAP_NET_ADMIN` is required for private-namespace `ip` routes/rules, veth links, and `nftables` transactions.
- `CAP_SYS_ADMIN` is required strictly for `unshare`/nsfs bind mounts (`bind,private,nosuid,nodev,noexec`), `setns`, and `umount` inside `/var/lib/roxiproxy/network-helper` (and never passed to children: `AmbientCapabilities=` stays empty and confined payloads run through `setpriv` zero-capability drop + classic-BPF seccomp).
- `RestrictAddressFamilies=AF_UNIX AF_NETLINK` blocks direct `AF_INET`/`AF_INET6`/`AF_PACKET` socket creation inside the helper itself.
- `ProtectControlGroups=no` is scoped by `ReadWritePaths` to `/sys/fs/cgroup/roxiproxy.slice` only; host PID 1 cgroup policies and foreign slices remain untouched.
- `roxiproxy.service` (user daemon) and QML stay completely unprivileged.
- Startup refuses mutation mode unless `var-lib-roxiproxy-network\x2dhelper.mount` passes `STATX_MNT_ID_UNIQUE` + non-propagating `private,nosuid,nodev,noexec` checks and `ProvisionLedger` + `OwnershipJournal` reconcile cleanly.
- Rollback restores capability-free v1 operation by removing the drop-in and restarting `roxiproxy-network-helper.service` after all active scopes are released.

## 3. Prerequisites Before Flipping Any Production Gate

All items below MUST pass before `dispatch.rs`, `privileged_service.rs`, `HostRecoveryBackend`, or `DisabledProductionScopeGuard` may be modified:

1. Implementation and negative testing of `NETWORK_HELPER_VERSION = 2` DTOs, HMAC admission verifier wiring, and `AnchoredLaunchScopeGuard` host-mode integration.
2. Live host-root restart/`SIGKILL` recovery drill verifying clean rollback to capability-free v1 operation and zero leftover routes, rules, cgroups, or `nsfs` mounts.
3. Explicit operator consent UX and audit trail separating status-only installation (`0.1.1`) from route-mutation enablement.
4. Full `RP-06D.02` real ChatGPT Desktop/Codex acceptance (Section 4).

## 4. `RP-06D.02` Live ChatGPT Desktop / Codex Acceptance Criteria

No mock test, unauthenticated endpoint probe, or shared TUN byte counter (`omapp0`) waives `RP-06D.02`. Every check below must be executed against the real host after `RP-06B.07` opt-in enablement:

1. **Standard desktop entry & launcher integrity:** Launch via the standard `chatgpt` desktop entry (`CODEX_CLI_PATH=/usr/lib/chatgpt/resources/codex chatgpt %U`), verifying transactional managed-launcher install/backup/restore and clean rollback of `.desktop` state.
2. **Process-tree coverage:** Independently attribute traffic across the Electron main process, Chromium network service, renderer, singleton handling, and the bundled `codex` child plus descendants inside the dedicated cgroup v2 scope (`roxiproxy-<slot>-<gen>.scope`).
3. **Separate account/profile instances:** Verify two isolated profile/user-data-dir instances cannot share credentials, cookies, proxy selection, or scope identity.
4. **Dual-stack & protocol coverage:** Verify IPv4 and IPv6 TCP, UDP, DNS (strict `ProviderOnly` zero leak or explicit `SplitByRule`/`BlockAll`), and QUIC handling (explicitly proxied or fail-closed blocked — never silent direct bypass).
5. **OAuth & LAN/SSH bypass:** Verify browser OAuth handoff behaves explicitly according to configured policy and RFC1918/loopback/local SSH traffic follows `LocalBypass` deterministically without weakening external isolation.
6. **Packet-path attribution:** Capture and correlate per-scope `nft` counters and per-interface packet evidence showing non-zero `egress_packets` on the selected interface and `leak_packets == 0` on direct physical egress (never inferred solely from concurrent whole-interface byte deltas).
7. **Kill switch, revocation & crash recovery:** Trigger (a) profile/group revision change, (b) upstream proxy refusal/disconnect, (c) daemon `SIGKILL`, and (d) helper `SIGKILL` during active traffic; verify immediate fail-closed blocking, zero fallback to direct egress, accurate recovery, and clean teardown preserving foreign tables/rules/routes.
8. **Both routing modes:** Repeat core attribution and leak checks under both managed app-only scope routing and whole-device default routing (including engine recursion avoidance).

## 5. Fresh Isolated Kernel QA Evidence (2026-12-30)

Executed on `morteza-omarchi` as ordinary unprivileged user (no host root mutation, no live routing changes) against commit `b36005a`:

- `./scripts/qa_native_route_rules.sh` -> **PASS** (`actions::route_rules_enforcement::tests::actual_route_rules_split_tunnel_iran_local_dns_and_include_only ... ok`, `3.28s`): Global + dual-stack LAN/Iran bypass + explicit fail-closed `Block` + `EngineBypass` outranking `Block`, per-app cgroup split-tunneling, `ProviderOnly`/`SplitByRule`/`BlockAll` DNS, `IncludeOnly` dual-stack, and foreign `inet foreign_keep` preservation.
- `./scripts/qa_native_confined_launch.sh` -> **PASS** (`actions::confined_launch::tests::actual_confined_reviewed_app_launch_daemon_incarnation_and_revocation ... ok`, `10.25s`): confined `InterpreterWithPayload` + `DirectElf` via `/proc/self/fd`, same-UID spoofing refusals, daemon `SIGKILL`/restart invalidation, tampered executable and mid-session revision revocation, dual-stack selected egress with zero direct bypass, and foreign scope member preservation.
- `./scripts/qa_native_helper_packaging.sh` -> **PASS**:
  - Part A (`network_helper::actions::acceptance::actual_private_state_mount_on_shared_parent ... ok`, `0.04s`): real `bind,private,nosuid,nodev,noexec` mount on shared parent, `STATX_MNT_ID_UNIQUE` verification, `nsfs` anchor unmount refusal, and non-lazy `umount`.
  - Part B (`network_helper::actions::acceptance::actual_systemd_helper_packaging_lifecycle_and_sigkill ... ok`, `9.65s`): `systemd-analyze verify --man=no` + live user `systemd` `SIGKILL`/restart, upgrade, failed-upgrade auto-rollback, explicit rollback, crash recovery, unresolved-state refusal, and clean uninstall.

All production gates remain closed until an explicitly approved future `RP-06B.07` activation milestone completes Sections 3–4 on the live host.

## 6. Implemented `RP-06B.07` Foundation & Evidence (2026-12-30)

- **Official `v0.1.0` baseline published:** Tagged `v0.1.0` at `135d949e723ee175a0553e2532f2c96dfd3c147e` after all 3 GitHub Actions jobs passed (`https://github.com/jamasb-morteza/roxi-proxy/actions/runs/52801677691`) and published https://github.com/jamasb-morteza/roxi-proxy/releases/tag/v0.1.0 with 8 checksummed assets and only `.pub` keys.
- **IPC v2 protocol (`NETWORK_HELPER_VERSION_V2 = 2`):** [network_helper_v2.rs](../core/crates/roxiproxy-ipc/src/dto/network_helper_v2.rs) and client helpers in [network_helper_client.rs](../core/crates/roxiproxy-ipc/src/adapters/network_helper_client.rs) with `#[serde(deny_unknown_fields)]`, bounded hex/identifier/ifname/lease checks, and redacted `Debug` output for HMAC tags.
- **Dispatcher, contract & admission adapter:** [v2_controller.rs](../core/crates/roxiproxy-network-helper/src/contracts/v2_controller.rs), [dispatch_v2.rs](../core/crates/roxiproxy-network-helper/src/actions/dispatch_v2.rs), [v2_status_controller.rs](../core/crates/roxiproxy-network-helper/src/adapters/v2_status_controller.rs), [v2_admission.rs](../core/crates/roxiproxy-network-helper/src/adapters/v2_admission.rs), and version-routed `serve_connection` / `serve_connection_with_v2` in [connection.rs](../core/crates/roxiproxy-network-helper/src/handlers/connection.rs). Default capability-free status mode binds `MutationDisabledV2Controller`; `actions/dispatch.rs`, `handlers/privileged_service.rs`, `handlers/entrypoint.rs`, `HostRecoveryBackend`, and `DisabledProductionScopeGuard` remain unchanged and fail-closed.
- **Opt-in drop-in template:** [roxiproxy-network-helper-mutation.conf.in](../core/systemd/roxiproxy-network-helper-mutation.conf.in) + `render_network_helper_mutation_dropin()` in [systemd.rs](../core/crates/roxiproxy-installer/src/adapters/systemd.rs) (never installed or enabled automatically).
- **Verification:** `systemd-analyze verify --man=no` PASSED on base unit + rendered `10-mutation.conf` drop-in; `cargo fmt --all`, strict `cargo clippy --workspace --all-targets --offline --locked -- -D warnings`, and `cargo test --workspace --offline --locked` PASSED (`453 passed; 0 failed; 28 ignored across 60 suites`, including [v2_protocol_contract.rs](../core/crates/roxiproxy-network-helper/tests/v2_protocol_contract.rs) covering v1/v2 socket routing, missing consent, status-mode mutation refusal, real `DaemonIncarnationHandle`/`DaemonIncarnationVerifier` admission, nonce replay, executable stamp mismatch, occupied slot, revision drift, unlocked `daemon.lock` degradation, and zero secret leakage). `core/Cargo.lock` unchanged.
- **Real `AnchoredV2Controller` & isolated kernel QA (2026-12-30):** Implemented [v2_anchored_controller.rs](../core/crates/roxiproxy-network-helper/src/adapters/v2_anchored_controller.rs) + `V2RoutePlanResolver` ([v2_controller.rs](../core/crates/roxiproxy-network-helper/src/contracts/v2_controller.rs)) + `AnchoredRouteBackend::read_active_egress_packets` ([anchored_route.rs](../core/crates/roxiproxy-network-helper/src/adapters/anchored_route.rs)) + `OwnershipJournal::generations` ([ownership_journal.rs](../core/crates/roxiproxy-network-helper/src/actions/ownership_journal.rs)), never enabled in `privileged_service.rs`. Verified `cargo fmt --all`, strict `cargo clippy --workspace --all-targets --offline --locked -- -D warnings`, `cargo test -p roxiproxy-network-helper --offline --locked` (`76 passed; 0 failed; 14 ignored`, including `constructors_refuse_unauthorized_context_without_writes`), and `./scripts/qa_native_v2_controller.sh` **PASS (`0.60s`)** exercising real `ProvisionedNamespace` + `nsfs` anchor + `AnchoredRouteBackend` (`nftables`/`ip`) + `DaemonIncarnationVerifier` replay check + genuine `egress` packet counter read + active-release refusal + `daemon.lock` loss degradation + revoke-before-delete + empty-scope release inside a private mount/user/net namespace with delegated cgroup v2. `core/Cargo.lock` unchanged.
- **Live host-root opt-in drop-in, `SIGKILL` recovery & rollback drill (2026-12-31):** Added explicit operator-consented `enable-mutation` and `disable-mutation` subcommands to `roxiproxy-helper-install` (`mutation_dropin.rs`, `HelperMutationDropinRequest`, `HelperMutationDropinReport`, `mutation_dropin_installed` in `inspect`). Caught and fixed two real-host bugs without weakening base-unit gates: (1) added `[Unit] Requires=roxiproxy.slice` / `After=roxiproxy.slice` to [roxiproxy-network-helper-mutation.conf.in](../core/systemd/roxiproxy-network-helper-mutation.conf.in) plus `start_unit(slice)` so `/sys/fs/cgroup/roxiproxy.slice` is materialized before `ReadWritePaths=` (`status=226/NAMESPACE` auto-rolled back cleanly); (2) added `ProbeReadyRequest` / `probe_service_ready_with_dropin` so `enable-mutation` allows only the exact consented `10-mutation.conf` path while keeping `install`/`upgrade`/`rollback` strict against foreign drop-ins. Live workstation drill (`morteza-omarchi`, `0.1.1`) verified:
  - `enable-mutation --consent`: `10-mutation.conf` (`sha256: 2c134530…1220`), `SLICE_MATERIALIZED_OK`, `SYSTEMD_ANALYZE_OK`, `CapBnd: 0000000000201000` (`CAP_NET_ADMIN` + `CAP_SYS_ADMIN` only), `CapAmb: 0000000000000000`, `NoNewPrivs: 1`, `RestrictAddressFamilies=AF_NETLINK AF_UNIX`, `mutation_disabled_confirmed: true`.
  - Live `SIGKILL` (`29088` → `29163`): systemd recovered cleanly, `state_mount_valid: true`, `pending_transaction: null`, unprivileged UID `1000` `probe-peer` confirmed `mutation_disabled_confirmed: true`.
  - Rollback (`disable-mutation --consent`): `main_pid: 29343`, `DropInPaths=` empty, `.d/` directory removed, `CapBnd: 0000000000000000`, `RestrictAddressFamilies=AF_UNIX`, `RestrictNamespaces=yes`, `roxiproxy.service` `active`, legacy `state.json` untouched (`bef40e16…0e97`).
- **Authenticated ephemeral in-memory handoff, `HostV2RoutePlanResolver` & opt-in `--service-v2` (2026-12-31):** Added [v2_handoff.rs DTO](../core/crates/roxiproxy-network-helper/src/dto/v2_handoff.rs) (`DaemonIncarnationRegistration` with `Zeroize` on drop & redacted `Debug`), [v2_handoff.rs action](../core/crates/roxiproxy-network-helper/src/actions/v2_handoff.rs) (`register_daemon_incarnation` requiring kernel `SO_PEERCRED` PID == `incarnation.json` PID, `boot_id`, canonical binary stamp, live `daemon.lock` `flock`, and ephemeral secret strictly in memory — zero secrets on disk), [v2_host_resolver.rs](../core/crates/roxiproxy-network-helper/src/adapters/v2_host_resolver.rs) (`HostV2RoutePlanResolver` backed by an explicit approved `(profile_id, profile_revision, bridge_generation)` map), and opt-in `--service-v2` mode in [v2_service.rs](../core/crates/roxiproxy-network-helper/src/handlers/v2_service.rs) + [entrypoint.rs](../core/crates/roxiproxy-network-helper/src/handlers/entrypoint.rs) (default `--service` and `privileged_service.rs` remain completely untouched and capability-free v1). Verified by [v2_ephemeral_handoff.rs](../core/crates/roxiproxy-network-helper/tests/v2_ephemeral_handoff.rs) (wrong PID spoof, wrong binary, bad schema/secret, digest drift, interface/family mismatch, revocation, `daemon.lock` drop, and secret redaction) with `78 passed; 0 failed; 14 ignored` across `roxiproxy-network-helper`.
- **Daemon IPC v2 client adapter & shared handoff DTO (2026-12-31):** Moved `DAEMON_HANDOFF_SCHEMA_VERSION`, `DaemonIncarnationRegistration` (redacted `Debug`, safe byte-wiping `Drop` without new deps), and `DaemonIncarnationRegistrationReply` into [network_helper_handoff.rs](../core/crates/roxiproxy-ipc/src/dto/network_helper_handoff.rs) (re-exported by `roxiproxy-network-helper/src/dto/v2_handoff.rs`) and added `network_helper_register_incarnation_for_peer` in [network_helper_client.rs](../core/crates/roxiproxy-ipc/src/adapters/network_helper_client.rs). Added [helper_v2_client.rs DTO](../core/crates/roxiproxy-daemon/src/dto/helper_v2_client.rs), [NetworkHelperV2Client](../core/crates/roxiproxy-daemon/src/adapters/helper_v2_client.rs) (fresh per-call nonces via `DaemonIncarnationChallenge::generate` + `sign_admission`, local `consent: false` refusal, echoed `incarnation_id_hex` verification, redacted `Debug`), and opt-in `ROXIPROXY_HELPER_V2_HANDOFF_SOCKET` startup registration in [serve_daemon.rs](../core/crates/roxiproxy-daemon/src/actions/serve_daemon.rs) (default daemon startup remains unchanged and never sends secrets). Verified by [helper_v2_client.rs](../core/crates/roxiproxy-daemon/tests/helper_v2_client.rs) (PASS, including full `verify_daemon_admission`, nonce uniqueness, mismatch rejection, `consent: false` refusal, `VerifyLiveSession` → `RevokeAnchoredRoute` → `ReleaseAnchoredScope`, and secret redaction), plus all `roxiproxy-ipc` (`5 + 8 + 14`), `roxiproxy-network-helper` (`78`), and `roxiproxy-daemon` (`26 + 1`) tests; `core/Cargo.lock` unchanged. Note: `is_valid_identifier` forbids `:`, so `desktop:`-prefixed application IDs must be normalized before IPC v2 admission.
- **Remaining gate before live packet routing & retiring `proxyctl`:** `RP-06D.02` live ChatGPT Desktop/Codex acceptance (app-only and whole-device, dual-stack TCP/UDP/DNS/QUIC, packet-path attribution, kill switch & rollback) executed explicitly with operator consent.
