# RP-06B.06B.03A — Durable namespace ownership and crash recovery

Date: 2026-12-13. Status: isolated kernel acceptance PASS; production route activation remains gated.

## Implementation

The root-only inert provisioner now requires a persistent nsfs bind anchor
in a non-propagating mount in the initial host mount namespace. The
existing fixed transport fixtures continue to use their original pinned
descriptor mode; a separate mapped-user private mount/network namespace
fixture exercises the anchored mode. No privileged IPC command or
automatic route activation is introduced.

The lifecycle persists:

    Preparing -> ScopeCreated -> NamespaceCreated
              -> AnchorPrepared -> AnchorMounted -> Quarantined
              -> Releasing -> Released

The existing bridge phases remain available to the descriptor-only QA
transport. Neither Quarantined nor AnchorMounted constitutes route admission.

The anchor pathname is derived only from the boot ID and slot/generation
under the private state/provisioned-netns directory. The owner is checked
against the trusted controller; the empty regular placeholder is exclusive
and fsynced. The journal captures directory identity, placeholder identity,
mount namespace identity and the parent mount's unique ID before mounting.
The mount source is the already pinned namespace FD, never a caller PID.
Linux STATX_MNT_ID_UNIQUE (6.8+) identifies the new mount without accepting
recycled mount IDs. The exact mounted namespace device/inode and mount ID
must match the durable record. Existing schema-v1 unanchored records remain
readable and retain their original checksum encoding.

Before teardown, the exact scope must be empty; a durable Releasing
checkpoint precedes cleanup. The namespace-local deny-only guard is
revalidated before unmount. Cleanup never recursively removes cgroups,
kills an unrelated process, lazily unmounts, or adopts foreign paths.
A known placeholder may be removed after successful unmount. Recovery is
idempotent for the released generation when its anchor and cgroup are
absent. Old-boot records retire without touching current kernel resources.

Ambiguous crash gaps are deliberately fail-closed: if an anchor exists
without a durable placeholder record, or a mount exists before the unique
mount ID is recorded, automatic recovery refuses it rather than guessing
ownership. Unidentified or old-boot filesystem placeholders can remain for
operator review; they are not reused. On a shared/slave/unbindable mount,
an older kernel without unique mount IDs, or the wrong mount namespace,
host provisioning refuses rather than changing mount propagation.

## Actual acceptance

Run on an ordinary Linux development user with a delegated systemd user
scope and mapped user/network/mount namespace support:

    ./scripts/qa_native_namespace_anchor.sh

The fixture tests the exact Rust anchor implementation using a real nsfs
bind mount, cgroup v2, isolated deny-only nftables guard, and actual
controller SIGKILL. It proves the namespace remains addressable after the
keeper exits and the cgroup becomes empty. It exercises explicit release,
reopening the checksummed ledger, refusal of wrong or unrecorded unique
mount identity, refusal of a live unrelated scope member, subsequent
empty-scope recovery, repeat release and generation replay refusal.
The ordinary unit tests exercise monotonic journal transitions and
backward-compatible record encoding.

## Regression results

- Locked offline workspace: 340 passed, 0 failed, 18 default-ignored.
- The new isolated kernel acceptance was executed separately via the QA
  script and passed, including the unrecorded-mount checkpoint negative.
- Cargo fmt check and workspace Clippy with -D warnings passed.

## Remaining production gates

This is an inert provisioner, not selected-provider egress. The new
boot/generation anchor format is not yet the route-spec ownership marker
used by HostScope; an independently attested association and combined
recovery transaction are still required. The status-only service remains
capability-free, fails closed on incomplete provisioning, and cannot
automatically recover or activate routes. Trusted root packaging and a
dedicated non-propagating state mount must be reviewed and accepted
before host deployment. Reviewed executable confinement (including
filesystem Unix sockets), exact selected-provider activation/withdrawal,
crash-window acceptance and app traffic egress proof remain open.

No host network, mount propagation, application launcher, proxy engine
or installed service changes were made. The test runs entirely in a
private mapped namespace.

## RP-06B.06B.03B — Route-spec association and combined recovery

Date: 2026-12-18. Status: isolated kernel acceptance PASS; production route activation remains gated.

### Implementation

- `ProvisionPhase::RouteAssociated` and optional `RouteAssociation { owner, revisions }` bind an anchored, quarantined `ProvisionRecord` to one exact `RouteSpec` via `ProvisionedNamespace::associate_route(spec, allowed_uid)`. Serializing `route_association` with `skip_serializing_if = "Option::is_none"` keeps legacy and `RP-06B.06B.03A` checksums byte-for-byte compatible.
- `associate_route` requires `ProvisionPhase::Quarantined` with a mounted `AnchorLocation` (`STATX_MNT_ID_UNIQUE` present), validates `allowed_uid` and exact boot/scope/net/revision fields, re-checks the cgroup v2 scope, anchor mount, deny-only guard, and `verify_original_process`, and persists one-shot immutable association. Unassociated recovery (`ProvisionedNamespace::recover_abandoned` / `recover_in`) refuses `RouteAssociated` records, and `ProvisionedNamespace::release` enforces lock-ordered `OwnershipJournal` clearance when `route_association` is present.
- `HostScope::capture_at` unifies `HostScope` with attested `ProvisionRecord` + `AnchorLocation` verification (unique mount ID, non-propagating mount, cgroup v2 scope identity, `nsfs` dev/ino, and live process attestation). `AnchorLocation::open` additionally forbids `/proc/1/ns/net` in non-fixture host mode.
- `HostRecoveryBackend` keeps all route mutations disabled and implements `RouteBackend::finish_restart_reconciliation()` so `RouteLifecycle::open` enforces `ProvisionLedger::require_clear()` after reconciling `OwnershipJournal`. Matched prior-boot `RouteAssociated` + `OwnershipJournal` entries retire without kernel mutation while preserving generation high-water marks; mismatched same-boot or colliding prior-boot records fail closed without touching the kernel; matched same-boot crashes verify/re-establish both deny-only guards (`provision_marker` and `spec.ownership_marker()`) and retain `RecoveryRequired`.
- `actions::combined_recovery` (`recover_associated_scope` and `recover_associated_scope_fixture`) + `dto::{CombinedRecoveryRequest, CombinedRecoveryStatus}` lock `ProvisionLedger` before `OwnershipJournal`, refuse unresolved same-boot `OwnershipJournal` entries or populated scopes, release empty associated or `Pending/Admission`-only scopes, and preserve `OwnershipJournal` high-water generations.

### Actual acceptance and regression results

- `cd core && cargo fmt --all -- --check`: passed.
- `cd core && cargo clippy --workspace --all-targets --offline --locked -- -D warnings`: passed.
- `cd core && cargo test --workspace --offline --locked`: `354 passed; 0 failed; 19 ignored`.
- `./scripts/qa_native_namespace_anchor.sh`: `1 passed; 0 failed` (`RP-06B.06B.03A` regression).
- `./scripts/qa_native_combined_recovery.sh`: `1 passed; 0 failed` (`actions::combined_recovery::tests::actual_combined_route_association_sigkill_and_recovery`), exercising real controller SIGKILL with an active route, dual-table dual-stack drop quarantine, forged-entry zero-kernel-mutation isolation, live unrelated member refusal, `Pending/Admission` combined empty-scope release, and prior-boot retirement.

### Remaining production gates

Production route mutation remains disabled (`HostRecoveryBackend` rejects `block`/`install`/`activate`/`remove_route`/`release_block_if_empty`). Trusted root packaging and a dedicated non-propagating host state mount, reviewed-executable launch confinement, selected-provider IP route activation/withdrawal/reconciliation, and real root/systemd restart/SIGKILL acceptance remain open.

## RP-06B.06B.03C — Attested anchored-namespace selected-provider route lifecycle

Date: 2026-12-18. Status: isolated kernel acceptance PASS; capability-free status service IPC mutation remains disabled until remaining production gates pass.

### Implementation

- **Models & boundary DTOs (`models/anchored_route.rs`, `dto/anchored_route.rs`):**
  - Added `Ipv4RouteTarget`, `Ipv6RouteTarget`, and `SelectedProviderPlan` with strict validation (CIDR host-bit masking, loopback/unspecified/multicast gateway/source rejection, safe non-`lo` egress interface names, and at least one configured address family).
  - Added `AnchoredRouteIdentity::derive(spec)` deriving cryptographic, boot-local, generation-bound identities from `spec.ownership_marker()`: `marker` (`rp1-<32 hex>`), `table_name` (`rp_route_<suffix>`), `table_id` (`40_000..=59_999`), `priority` (`15_000..=29_999`), `fwmark` (`0x1000_0000..=0x1FFF_FFFF`), and `protocol` (`160..=223`).
  - Added `AnchoredRoutePlanDto`, `Ipv4RouteTargetDto`, `Ipv6RouteTargetDto`, and `AnchoredRouteRecoveryReport`.
- **Quarantine handle verification & handover (`host_quarantine.rs`, `provisioned_namespace.rs`):**
  - Added `PinnedNetwork::verified_guard_handle(&marker)` returning `Result<Option<u64>, BackendError>` after full `validate_guard` inspection.
  - Added `ProvisionedNamespace::into_route_handover()` retiring only the inert `keeper` after `ProvisionPhase::RouteAssociated` while keeping the mounted `AnchorLocation` and deny-only quarantine alive and releasing the `ProvisionLedger` lock for `AnchoredRouteBackend`.
- **`AnchoredRouteBackend` (`adapters/anchored_route.rs`) & actions (`actions/anchored_route.rs`):**
  - Implements the full `RouteBackend` lifecycle (`block` -> `install` -> `activate` -> `remove_route` -> `release_block_if_empty` -> `reconcile_after_restart` -> `finish_restart_reconciliation`) inside the attested `HostScope` + `AnchorLocation` namespace via `nsenter --net=/proc/self/fd/<fd>`.
  - Persists SHA-256 checksummed, `0600`/`O_NOFOLLOW`/`nlink==1` `RouteBinding` metadata write-ahead under `<state>/anchored-routes/<slot>-<generation>.json` protected by `ProvisionLedger`'s exclusive flock, strictly ordered before `OwnershipJournal`.
  - Validates egress interface (`ip -j link show`), all `nft -j` tables/chains/rules (`ip`/`ip6` mangle `-150` with NDP bypass rule on `ip6` before cgroupv2 mark; `inet` `priority 0; policy drop;` Blocked/Active rules enforcing `ct state established,related` in `input`, `socket cgroupv2` + `meta mark` in `output`, and `meta mark` + `oifname` in `egress` plus scoped IPv6 NDP), and both IPv4/IPv6 `ip -N -j route show table all` / `rule show` entries before and after every mutation.
  - Executes `activate()` in a single `nft -f -` transaction that installs `ip`/`ip6` mangle and `inet` active rules while deleting `rp_recover_<prov>` by verified handle atomically.
  - On `revoke()`, `remove_route()`, and same-boot crash recovery, re-establishes `rp_recover_<prov>` and Blocked `inet rp_route` before deleting `ip`/`ip6` classifier tables by verified handle and removing only exact owned rules/routes; refuses deleting routes/rules by numeric IDs without cryptographic `comment "{marker}"` nft proof, refuses releasing populated scopes, and retires matched prior-boot state without kernel mutation.
  - Added `open_anchored_route_lifecycle`, `open_anchored_route_lifecycle_fixture`, `reconcile_and_release_anchored_route`, and `reconcile_and_release_anchored_route_fixture`.

### Actual acceptance and regression results

- `cd core && cargo fmt --all -- --check`: passed.
- `cd core && cargo clippy --workspace --all-targets --offline --locked -- -D warnings`: passed (0 warnings).
- `cd core && cargo test --workspace --offline --locked`: `389 passed; 0 failed; 20 ignored` (includes 7 new non-ignored unit/validation/authorization tests across `models/anchored_route.rs`, `adapters/anchored_route.rs`, and `actions/anchored_route.rs`).
- `./scripts/qa_native_namespace_anchor.sh`: `1 passed; 0 failed` (`RP-06B.06B.03A` regression).
- `./scripts/qa_native_combined_recovery.sh`: `1 passed; 0 failed` (`RP-06B.06B.03B` regression).
- `./scripts/qa_native_anchored_route.sh`: `1 passed; 0 failed` (`actions::anchored_route::tests::actual_anchored_selected_provider_route_lifecycle_and_sigkill_recovery`), verifying dual-stack IPv4/IPv6 TCP & UDP selected-provider routing over `rp_sel`, strict blocking of unselected destinations and unconfined processes, zero raw/L4 packet leakage to `rp_dir`/`peer_dir`, immediate revocation cutoff while a confined process remains alive, clean `release()` and `reconcile_and_release_anchored_route_fixture`, real controller `SIGKILL` recovery with surviving scope member and populated-scope refusal, startup & concurrent foreign table/rule collision preservation, partial-install crash recovery, numeric-ID-only refusal, tampered `inet rp_route` refusal, and prior-boot retirement.

### Remaining production gates

`HostRecoveryBackend`, `handlers/privileged_service.rs`, `actions/dispatch.rs`, and `core/systemd/roxiproxy-network-helper.service.in` remain unchanged: the capability-free root status service continues to return `NetworkHelperReply::MutationDisabled` and refuses startup on unresolved same-boot state. Remaining P0 gates before enabling live host routing: `RP-06B.06B.03D` reviewed-executable launch confinement (`RP-05D.01–03` `LaunchScopeGuard` + provider bridge + exact daemon incarnation binding), `RP-06B.06B.03E` trusted root packaging + dedicated non-propagating host state mount + transactional systemd unit lifecycle, and live root/systemd acceptance.

## RP-06B.06B.03D — Reviewed-executable launch confinement, provider bridge and daemon incarnation binding

Date: 2026-12-18. Status: isolated kernel acceptance PASS; capability-free status service IPC mutation and `DisabledProductionScopeGuard` remain unchanged until `RP-06B.06B.03E`.

### Implementation

- **`roxiproxy-core` incarnation & confinement contracts:**
  - Added `models/daemon_incarnation.rs` (`DaemonIncarnationMetadata`, `Zeroizing` redacted `DaemonIncarnationSecret`, `DaemonIncarnationChallenge`, `DaemonAdmissionTranscript`, `DaemonIncarnationProof`, `sign_daemon_admission`, `verify_daemon_admission`, `DaemonIncarnationHandle`, and `read_verified_incarnation_metadata`) binding an exact PID, `start_ticks`, `user_ns`/`net_ns`, `executable_path`/`FileIdentityStamp`, exclusive `daemon.lock` `(dev, ino)`, random `incarnation_id`, and single-use HMAC-SHA256 admission proofs inside a checksummed `0o600` `O_NOFOLLOW` `incarnation.json` with inode-verified cleanup on drop.
  - Extended `ReviewedExecutable` (`capture_for_owner`, `path`, `stamp`, `pin_regular_executable_file`), `ScopeGuardStartRequest`, `ConfinedLaunchSpec`, and `compute_argv_digest`.
  - Extended `LaunchScopeGuard` with `spawn_confined` and `attest_launched_process` (explicitly refused with `UnsupportedOperation` by `DisabledProductionScopeGuard`), added `GuardedLaunchSession::verify_active`, ordered `GuardedLaunchSession::terminate_and_release` to invoke `guard.revoke_and_release` before `child.kill()`/`wait()` while preserving live `PPid` lineage, added read-only `SqliteProfiles::open_existing_for_owner`, and exposed `verify_scope_guard_policy_snapshot`.
- **`roxiproxy-daemon` live incarnation publication:**
  - Added `InstanceLock::lock_identity()` and wired `serve_daemon` to publish `DaemonIncarnationHandle::publish_for_current_process` after acquiring the exclusive lock and drop it after socket/task shutdown before releasing the lock.
- **`roxiproxy-network-helper` attested launch guard & zero-shell exec gate:**
  - Added `models/confined_launch.rs` (`ProviderBridgeBinding`, `BridgeAttestationReceipt`, `LaunchAdmissionRecord`, `ConfinedExecGatePayload`), `dto/confined_launch.rs` (`ProviderBridgeBindingDto`, `AnchoredLaunchConfigDto`, `ConfinedLaunchAuditDto`), and `contracts/launch_admission.rs` (`DaemonIncarnationSigner`, `ProviderBridgeAttestor`, `NamespaceBridgePreparer`).
  - Added `adapters/daemon_incarnation_verifier.rs` (`DaemonIncarnationVerifier`) checking `incarnation.json`, live `flock` on the exact `daemon.lock` inode, `/proc/<pid>/stat` non-zombie start ticks, all four UID fields, `ReviewedExecutable::matches_process_image`, `/proc/<pid>/ns/{user,net}`, and single-use HMAC-SHA256 challenge/proof; same-UID `SO_PEERCRED` alone never authorizes a launch or route.
  - Added `adapters/anchored_launch_guard.rs` (`AnchoredLaunchScopeGuard`) implementing `LaunchScopeGuard` over `ProvisionedNamespace` + `RouteAssociation` + `AnchoredRouteBackend`, persisting checksummed `0o600` `launch-admissions/<slot>-<generation>.json` records, entering the pinned `HostScope` + `AnchorLocation`, spawning `examples/confined_exec_gate.rs` (`actions::confined_launch::run_confined_exec_gate`) via `setpriv` (`--no-new-privs` and all capability sets cleared) across a synchronized single-byte gate, opening `DirectElf` executables via `O_NOFOLLOW`/`/proc/self/fd/<fd>` or pinning interpreter + payload stamps for `InterpreterWithPayload`, rebinding stdin to `/dev/null`, and refusing termination cleanup if unrelated foreign members occupy the scope while leaving routes blocked (deny-only).

### Actual acceptance and regression results

- `cd core && cargo fmt --all -- --check`: passed.
- `cd core && cargo clippy --workspace --all-targets --offline --locked -- -D warnings`: passed (0 warnings).
- 10x stress runs of `cd core && cargo test -p roxiproxy-network-helper --lib --offline --locked --quiet`: all 10 consecutive runs passed (`45 passed; 0 failed; 8 ignored`).
- `cd core && cargo test --workspace --offline --locked`: `396 passed; 0 failed; 22 ignored` across 46 test suites (including `daemon_incarnation` unit tests, `serve_daemon_publishes_checksummed_incarnation_and_cleans_up_on_shutdown`, and `DaemonIncarnationVerifier` / `AnchoredLaunchScopeGuard` unit tests).
- `./scripts/qa_native_namespace_anchor.sh`: `1 passed; 0 failed` (`RP-06B.06B.03A` regression).
- `./scripts/qa_native_combined_recovery.sh`: `1 passed; 0 failed` (`RP-06B.06B.03B` regression).
- `./scripts/qa_native_anchored_route.sh`: `1 passed; 0 failed` (`RP-06B.06B.03C` regression).
- `./scripts/qa_native_confined_launch.sh`: `1 passed; 0 failed` (`actions::confined_launch::tests::actual_confined_reviewed_app_launch_daemon_incarnation_and_revocation`), exercising (1) managed-launcher + `RP-05D` private env isolation with confined `InterpreterWithPayload` reaching `4/4` dual-stack selected-provider TCP/UDP probes and `0` direct leak packets under `NoNewPrivs == 1` / zero capabilities, (2) same-UID spoofing refusals (`/usr/bin/sleep`, wrong HMAC secret, spoofed `incarnation_id`, replayed nonce) and mid-session daemon `SIGKILL` + restart invalidation, (3) tampered executable pre-launch rejection plus mid-session provider bridge revocation and SQLite `rename_application` revision bump invalidation, and (4) `DirectElf` execution via `/proc/self/fd/<fd>` + foreign unrelated scope member preservation with deny-only fallback and post-exit empty-scope release (`ProvisionPhase::Released`).

### Remaining production gates

`HostRecoveryBackend`, `handlers/privileged_service.rs`, `actions/dispatch.rs`, `handlers/entrypoint.rs`, `core/systemd/roxiproxy-network-helper.service.in`, `core/Cargo.lock`, and `DisabledProductionScopeGuard` remain unchanged: production execution (`execution_authorized: false`, `direct_fallback: false`) and privileged IPC mutation remain disabled. Remaining P0 gate before enabling live host routing: `RP-06B.06B.03E` trusted root packaging, dedicated non-propagating host state mount, transactional system-unit lifecycle, narrowly scoped capability policy, and real root/systemd restart/SIGKILL acceptance.

## RP-06B.06B.03E — Trusted root helper packaging, private state mount and transactional systemd lifecycle

Date: 2026-12-18. Status: isolated kernel & user-`systemd` acceptance PASS; capability-free status service IPC mutation and live host-root `/etc/systemd/system` deployment remain gated.

### Implementation

- **Separately signed helper verification (`roxiproxy-release`):**
  - Added `dto/network_helper_manifest.rs` (`NetworkHelperManifest`), `models/network_helper_release.rs` (`NetworkHelperTrustPolicy`, `VerifiedNetworkHelper`), and `actions/verify_network_helper.rs` (`verify_network_helper`) requiring `product: "RoxiProxy Network Helper"`, matching `key_id`, `linux-x86_64` ELF64 verification, and exact `helper_ipc_version`, rejecting Core (`"RoxiProxy"`) and Engine (`"RoxiProxy Engine"`) cross-manifests.
- **Reviewed systemd units & IPC check (`core/systemd/`, `roxiproxy-ipc`, `roxiproxy-network-helper`):**
  - Fixed `ConditionFileIsExecutable=/usr/lib/roxiproxy/roxiproxy-network-helper` and bound `After`/`Requires=var-lib-roxiproxy-network\x2dhelper.mount` in `core/systemd/roxiproxy-network-helper.service.in` while preserving empty Linux capabilities and `MutationDisabled` status-service behavior.
  - Added `core/systemd/roxiproxy-network-helper-state.mount.in` (`bind,private,nosuid,nodev,noexec`, `DirectoryMode=0700`), `core/systemd/roxiproxy.slice`, `systemd_mount_unit_name` / `render_network_helper_state_mount_unit` / `render_network_helper_slice_unit` in `roxiproxy-installer/src/adapters/systemd.rs`, `network_helper_confirm_mutation_disabled_for_peer` in `roxiproxy-ipc`, and unprivileged `fixture_systemd_helper` (`ServiceSocket::bind_unprivileged_fixture`, `OwnershipJournal::is_empty`).
- **Transactional root packaging & private mount management (`roxiproxy-installer::network_helper`):**
  - Added `NetworkHelperInstallPaths`, `StateMountInspection`, `HelperTransactionIntent`/`InstalledHelperRecord` (SHA-256 checksummed in separate `packaging_dir` under exclusive `InstallLock`), `ensure_private_state_mount` / `unmount_private_state_mount` (non-lazy `umount`, `STATX_MNT_ID_UNIQUE` + `/proc/self/mountinfo` validation, refusal of foreign non-private mounts and refusal to unmount while `nsfs` anchors or unresolved state exist via `require_clean_helper_state_dir` / `remove_empty_clean_state_dir`), `HostSystemdController` (verifying `/proc/<MainPID>/exe` SHA-256 + `Status` + `Apply -> MutationDisabled`), and consented actions (`inspect`, `install`, `upgrade`, `rollback`, `recover`, `uninstall`) guaranteeing `nlink == 1` atomic live binary replacement and automatic rollback to prior staged version on readiness failure.

### Actual acceptance and regression results

- `cd core && cargo fmt --all -- --check`: passed.
- `cd core && cargo clippy --workspace --all-targets --offline --locked -- -D warnings`: passed (0 warnings).
- `cd core && cargo test --workspace --offline --locked`: `400 passed; 0 failed; 24 ignored` across 46 test suites (including cross-product/signature `roxiproxy-release` tests, unit renderer tests, `state_mount` parser tests, and `roxiproxy-installer::network_helper` transactional install/upgrade/rollback/recovery/uninstall/conflict tests).
- All 5 isolated QA scripts passed sequentially:
  - `./scripts/qa_native_namespace_anchor.sh`: `1 passed; 0 failed` (`0.16s`).
  - `./scripts/qa_native_combined_recovery.sh`: `1 passed; 0 failed` (`2.44s`).
  - `./scripts/qa_native_anchored_route.sh`: `1 passed; 0 failed` (`10.63s`).
  - `./scripts/qa_native_confined_launch.sh`: `1 passed; 0 failed` (`10.87s`).
  - `./scripts/qa_native_helper_packaging.sh`:
    - Part A (`network_helper::actions::acceptance::actual_private_state_mount_on_shared_parent`, in `unshare --user --map-root-user --mount`): `1 passed; 0 failed` (`0.07s`), verifying conversion of an explicitly `shared` parent tree into a `private,nosuid,nodev,noexec` state mount with `STATX_MNT_ID_UNIQUE`, idempotency, refusal of foreign unhardened bind mounts, refusal to unmount while an active `nsfs` bind anchor exists, and clean non-lazy `umount`.
    - Part B (`network_helper::actions::acceptance::actual_systemd_helper_packaging_lifecycle_and_sigkill`): `1 passed; 0 failed` (`11.08s`), verifying `systemd-analyze verify --man=no` on exact rendered production `.mount`/`.service`/`.slice` units and exercising live `systemd --user` consent refusal, install `0.1.0`, actual `SIGKILL` of live `MainPID` -> automatic systemd restart & stale `ServiceSocket` replacement, `systemctl restart`, upgrade `0.1.0 -> 0.1.1` with `/proc/<pid>/exe` SHA-256 verification, failed upgrade to broken ELF `/usr/bin/false` (`0.1.2`) automatic rollback to `0.1.1`, explicit rollback `0.1.1 -> 0.1.0`, simulated mid-upgrade crash + `recover_network_helper`, unresolved `ownership.json` uninstall refusal, tampered unit refusal, and clean uninstall (`LoadState == "not-found"`).

### Remaining production gates

`HostRecoveryBackend`, `handlers/privileged_service.rs`, `actions/dispatch.rs`, `handlers/entrypoint.rs`, `DisabledProductionScopeGuard`, and `core/Cargo.lock` remain unchanged, and `core/systemd/roxiproxy-network-helper.service.in` keeps capabilities empty and IPC mutation disabled. Explicit operator-consented live host-root deployment into `/etc/systemd/system`, `/usr/lib/roxiproxy`, and `/var/lib/roxiproxy/network-helper` with real root PID-1 `systemd` acceptance, plus separate narrowly scoped capability policy and route-mutation activation, remain open before live workstation routing.
