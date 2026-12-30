# RoxiProxy privileged Network Helper

## Current state

RP-06B.05 introduces the root-owned service process and the unprivileged
daemon's read-only health probe. The service opens the durable ownership
journal before it publishes its Unix socket. The only accepted peer UID is
the configured desktop user, checked using Linux SO_PEERCRED.

This is not a production routing release. RP-06B.06 replaces the disabled
adapter with HostRecoveryBackend. Previous-boot ownership entries can be
retired without touching current kernel resources. Same-boot recovery
requires independently checked root-provisioned scope/namespace anchors
and can establish a namespace-local deny-only guard, but unresolved entries
still stop startup. The IPC protocol continues to return mutation_disabled;
the status service unit grants no Linux capabilities and cannot enter or
modify network namespaces. Do not widen its capabilities, enable route
mutation, or use the isolated fixture backend against the host network as
a workaround.

## Runtime contract

- Helper executable: /usr/lib/roxiproxy/roxiproxy-network-helper, installed
  by a trusted package as root:root and not writable by the desktop user.
  Startup verifies that the executable and every parent directory up to /
  are root-owned, not group/other-writable, and that the executable is a
  single-link regular file with execute permission.
- Runtime directory: /run/roxiproxy, owned by root:<desktop-primary-gid>
  with mode 0750.
- Socket: /run/roxiproxy/network-helper.sock, owned by root:<desktop-primary-gid>
  with mode 0660.
- Journal directory: /var/lib/roxiproxy/network-helper, owned by root with
  mode 0700; journal and lock files are 0600.
- The systemd unit runs as root with the desktop user's primary group. It
  has an empty capability bounding set, NoNewPrivileges, a private /tmp,
  read-only system paths, restricted address families and namespace creation.
- The unprivileged daemon probes the root peer every five seconds. A missing
  helper is a degraded routing capability, not a reason to stop the ordinary
  proxy daemon.

The helper refuses to replace a live socket, removes only an inode-verified
stale socket in the expected root-owned runtime directory, and leaves
symlinks, regular files and foreign sockets untouched.

## Unit rendering

core/systemd/roxiproxy-network-helper.service.in is the system unit template.
The installer adapter's render_network_helper_unit(allowed_uid, socket_gid)
fills the numeric desktop UID and primary GID. The values must be non-zero.
The service expects systemd to create its runtime and state directories before
launch. The template is deliberately separate from the existing per-user
roxiproxy.service.

The current user installer does not install a root-owned executable, create
system groups, write /etc/systemd/system, or enable this service. Those are
explicit privileged packaging operations and must not be silently performed
by the per-user installer.

## Startup and recovery behavior

1. The service validates and exclusively locks the private journal.
2. RouteLifecycle::open durably records recovery intent before asking the
   backend to inspect any resource.
3. HostRecoveryBackend verifies the controller UID map, host namespace
   identity, root-owned state-directory ancestry and configured desktop UID.
   A previous-boot record is retired, retaining its generation high-water
   mark, without a kernel mutation.
4. Same-boot records require an exact root-provisioned scope and pinned
   namespace anchor. A successful deny-only quarantine is not proof of
   route withdrawal; an unresolved record prevents socket publication
   and leaves the durable recovery intent intact.
5. The service publishes its socket only after journal initialization succeeds.
6. The daemon accepts only a root-owned status response that explicitly
   reports routing and mutation as disabled.

## Remaining P0 work

- `RP-06B.06B.03B` binds the durable boot/generation `nsfs` anchor
  (`ProvisionRecord::RouteAssociated`) to `HostScope` and `OwnershipJournal`
  with combined fail-closed recovery.
- `RP-06B.06B.03C` implements `AnchoredRouteBackend` (`actions::anchored_route`
  and `adapters/anchored_route`) for attested selected-provider dual-stack
  IPv4/IPv6 route activation, atomic quarantine handover, withdrawal,
  controller SIGKILL recovery, and numeric-ID-only refusal inside anchored
  private namespaces (verified in isolated kernel QA); status-service IPC
  mutation remains disabled here.
- `RP-06B.06B.03D` integrates `RP-05D.01–03` `LaunchScopeGuard` confinement
  (`AnchoredLaunchScopeGuard`, `confined_exec_gate`), `ReviewedExecutable` /
  `ConfinedLaunchSpec` pinning, `ProviderBridgeBinding` attestation, and
  `DaemonIncarnationVerifier` (live `daemon.lock` `flock`, `/proc/<pid>`
  kernel attestation, and single-use HMAC-SHA256 admission proofs; same-UID
  `SO_PEERCRED` alone refused) in isolated kernel QA
  (`qa_native_confined_launch.sh`); production `DisabledProductionScopeGuard`
  and capability-free status service IPC mutation remain unchanged/disabled.
- `RP-06B.06B.03E` implements separately signed helper release verification
  (`NetworkHelperManifest`, `NetworkHelperTrustPolicy`, `verify_network_helper`
  requiring `product: "RoxiProxy Network Helper"`), reviewed non-propagating
  hardened host state mount template (`roxiproxy-network-helper-state.mount.in`,
  `roxiproxy.slice`, `ConditionFileIsExecutable=` + `Requires=var-lib-roxiproxy-network\x2dhelper.mount`
  in `roxiproxy-network-helper.service.in` verified via `systemd-analyze verify --man=no`),
  and transactional root packaging (`roxiproxy-installer::network_helper`: `install`,
  `upgrade`, `rollback`, `recover`, `uninstall`, `inspect`) with SHA-256 checksummed
  `packaging_dir`, exclusive `InstallLock`, `nlink == 1` atomic binary switch,
  automatic rollback on readiness failure, active `nsfs` anchor / unresolved state
  refusal before unmount/uninstall, and isolated kernel + live user-`systemd`
  `SIGKILL`/restart/upgrade/rollback/recovery QA (`qa_native_helper_packaging.sh`).
- Remaining P0:
  - Explicit operator-consented live host-root deployment into `/etc/systemd/system`,
    `/usr/lib/roxiproxy`, and `/var/lib/roxiproxy/network-helper` with real root
    PID-1 `systemd` restart/`SIGKILL` acceptance.
  - Only after live host packaging acceptance passes, design a narrowly scoped
    capability policy and separately enable route mutation (`HostRecoveryBackend`,
    `handlers/privileged_service.rs`, `actions/dispatch.rs`, `handlers/entrypoint.rs`,
    and `roxiproxy-network-helper.service.in` remain capability-free and
    mutation-disabled).


## RP-06B.06 — private namespace recovery boundary

The recovery adapter derives the cgroup path from the slot and generation:
 /sys/fs/cgroup/roxiproxy.slice/roxiproxy-SLOT-GENERATION.scope.
The netns anchor is STATE/netns/OWNERSHIP_MARKER, where OWNERSHIP_MARKER
is the existing RouteSpec generation-bound digest. The directory must be
root-owned, canonical and non-writable by other users, with mode 0700 for
the anchor directory. The scope descriptor must be cgroup v2; the anchor
descriptor must be nsfs and match the journal device/inode. Controller and
PID 1 network namespaces are forbidden. A still-live original process must
match all four UID fields, cgroup membership, start ticks, and net/user
namespace identities. A missing or reused PID is never an entry target:
only the pinned root-provisioned anchor may be used. The current code does
not create or authorize these anchors; their provenance depends on a
trusted privileged provisioner, still open.

The guard creates a unique inet table named rp_recover_<generation digest>
with three policy-drop base chains (input, output, forward), in one exclusive
nft transaction inside the pinned namespace. It checks the complete JSON
table shape and refuses any unexpected table, chain or rule. It never
flushes or deletes tables, never uses caller-supplied shell commands and
does not modify host route/rule tables. A missing guard can be recreated;
a changed/same-name foreign object is preserved and recovery fails. The
fixed command paths and bounded execution run against the pinned namespace
descriptor via nsenter, not the old PID.

The guard is namespace-local L3 containment, not complete egress isolation
for arbitrary apps. It does not cover inherited external sockets, AF_PACKET,
local IPC, XDP or malicious privileged writers. Root provisioning, continuous
containment, exact route withdrawal, and the active routing contract remain
P0. The current capability-free systemd unit is still status-only and will
not perform same-boot kernel quarantine; it refuses readiness instead.

Isolated acceptance exercises real nftables and dual-stack ICMP/TCP/UDP
exchanges in a disposable nested network namespace, same-name foreign
table preservation, repeat quarantine, changed guard refusal, missing guard
recreation, retained unrelated table, and pinned namespace survival after
the original process exits. Separate regular tests cover process identity
mismatch and durable prior-boot release with monotonic generations; the
full root-owned anchor/provisioning and systemd integration are not tested.


## RP-06B.06B — transactional inert provisioning

The root-only library action ProvisionedNamespace::provision requires an
existing root-owned /sys/fs/cgroup/roxiproxy.slice and a private root state
directory. It is not exposed through IPC and is not invoked by the status
service. One cooperating controller holds an exclusive provisioning
directory lock. Each slot/generation is reserved before allocating a
cgroup or spawning the fixed keeper; records are checksummed, bounded,
mode 0600, and synchronized with file/directory fsync. The ledger currently
allows only one unfinished reservation at a time and at most 4096 records;
released and prior-boot-retired entries fence generation replay.

Phase transitions are Preparing -> ScopeCreated -> NamespaceCreated ->
Quarantined -> Releasing -> Released. Scope and network device/inode
identities are durably recorded at separate checkpoints. The keeper
is a fixed non-forking sleep process with parent-death SIGKILL, dropped
capabilities and no-new-privs. It starts in a fresh netns, never receives
an app executable, arbitrary argv or provider credentials, and is moved
to the exact newly created cgroup. The namespace has only loopback and
a namespace-local deny-only nftables guard bound to its generation and
identities. No host route or link is created.

Explicit release revalidates the scope and guard, records release intent,
terminates only the owned keeper, waits for populated 0, and removes only
the exact empty cgroup (not recursively). Dropping an unreleased lease
kills the keeper but leaves the durable record. A trusted root caller may
invoke recover_abandoned for a recorded inert scope: exact identity and
empty membership are required; a populated or replaced scope is refused,
and unknown members are never killed. A crash before scope identity is
recorded remains ambiguous and requires reconciliation, never guessed
deletion. Old-boot reservations are retired without touching new-boot
resources. The status service acquires the same lock for its lifetime
and refuses publication if any same-boot provision remains unresolved.

Acceptance used a mapped user/network namespace and delegated disposable
systemd user scope, including an actual SIGKILL of the provisioning
controller, parent-death keeper termination, restart of the ledger,
foreign name collision preservation, foreign live member refusal,
explicit release and replay refusal. The previous dual-stack ICMP/TCP/UDP
quarantine test passed again. 329 regular workspace tests passed, zero
failed (15 default-ignored); three kernel tests were run independently.
Clippy and formatting passed.

This is an inert provisioning boundary, not a production route grant.
The namespace descriptor is pinned only for the lifetime of the controller;
no durable bind mount or reviewed app process is created. The root
provisioning API, real systemd deployment and persistent nsfs anchor
lifecycle have not been accepted on the host. The remote execution
environment refused the mount-teardown command needed for a safe
persistent-anchor experiment; no workaround or host mount was attempted.
The next gate is to bind a provisioned scope to a reviewed executable and
the authenticated selected-provider relay, prove exact route activation
and withdrawal, and reconcile persistent anchors without relying on an
untrusted PID. Existing host status service capabilities and mutation
restrictions remain unchanged.

## RP-06B.06B.02 — provisioned authenticated transport acceptance

The example-only provisioned bridge joins the already pinned namespace
descriptor via nsenter, rather than creating a replacement network
namespace. The supervisor moves its own newly spawned wrapper into the
reserved cgroup while the wrapper is held at a one-byte trusted entry
gate. Only then may it create the private PID namespace and exec the
fixed native payload with all capabilities dropped, no-new-privs and
the existing seccomp filter. The init and wrapper are checked against
the provisioned namespace and cgroup. The daemon independently derives
the expected scope from its trusted supervisor, pins the cgroup v2
directory identity, and verifies both memberships during transport
admission and periodic observation. No external IPC selects a PID,
executable, namespace or socket destination.

The checksummed provision ledger extends the one-shot lifecycle:
Quarantined -> BridgeStarting -> BridgeReady -> BridgeRevoking ->
Releasing -> Released. BridgeStarting is persisted before spawn;
BridgeReady records confinement readiness, **not** authenticated route
authorization. The existing one-shot peer credential and HMAC handshake,
reviewed destination and native provider route checks still own
authentication and forwarding. No transport secret is persisted. An
abrupt exit retains the durable phase and blocks readiness; recovery
only retires the exact empty cgroup. Normal completion allows bounded
orderly teardown before escalation. No fallback to a direct connection
or arbitrary network destination is introduced.

Actual isolated acceptance uses a disposable TLS target and HTTP CONNECT
proxy via the real native engine, a mapped network/user namespace and
a delegated systemd user scope. The fixed client exchanges payload
through the selected provider. Four scenarios verify revocation and
closure of the upstream and confined process tree: application revision
change, supervisor SIGKILL, cancellation and migration of a live peer
out of its attested cgroup. Recovery reopens the ledger, removes the
exact empty scope, and observes Released. Repeated recovery after
explicit release refuses same-name replacements.

Reproduce on the ordinary development user (no host mutation):
```sh
cd core
cargo build --offline --locked -p roxiproxy-network-helper --example owned_bridge
ROXI_QA_OWNED_BRIDGE_BIN="$PWD/target/debug/examples/owned_bridge"   systemd-run --user --scope -p Delegate=yes   cargo test --offline --locked -p roxiproxy-daemon --lib   provisioned_namespace_bridge_selected_provider_revocation -- --ignored --nocapture
```

This is a fixed fixture transport, not production application routing.
The review is used for selecting and revoking the native route, but
the reviewed desktop executable itself is not executed. The namespace
remains disconnected (only loopback and the deny-only nftables guard),
with a one-shot authenticated filesystem Unix socket to the daemon.
Persistent bind-mounted namespace anchors are still not available or
tested, and no selected-provider host IP route, general application
execution, or privileged service mutation has been enabled. A filesystem
Unix socket allowlist and full arbitrary-app confinement are still open.


## RP-06B.06B.03A — durable namespace anchor

The inert root provisioner now checkpoints an exclusive, boot/generation
nsfs bind anchor and its unique mount identity before publishing
Quarantined. The opt-in mapped-user private mount namespace test verifies
that the namespace and deny-only guard survive controller SIGKILL and
that only the independently matched empty scope/anchor can be released.
See NATIVE_NAMESPACE_ANCHORS.md for the precise lifecycle, fail-closed
crash gaps, kernel and mount prerequisites and remaining production gates.
The previous descriptor-only bridge fixture remains unchanged. No
privileged service mutation or selected-provider route admission exists.

## RP-06B.06B.03B — Attested route-spec association and combined recovery

`ProvisionedNamespace::associate_route` records a one-shot immutable
`RouteAssociation` (`ProvisionPhase::RouteAssociated`) bound to an already
mounted `AnchorLocation`. `HostScope::capture_at` requires that attested
provision record and anchored namespace, while `HostRecoveryBackend` keeps all
route mutations disabled and verifies `ProvisionLedger::require_clear()` after
`OwnershipJournal` reconciliation (`finish_restart_reconciliation`).
`actions::combined_recovery` (`recover_associated_scope` /
`recover_associated_scope_fixture`) enforces strict `ProvisionLedger` ->
`OwnershipJournal` locking, refuses unresolved same-boot route entries or
populated scopes, and cleanly releases empty or `Pending/Admission`-only
associated scopes while retaining generation high-water marks. See
NATIVE_NAMESPACE_ANCHORS.md for exact verification results and remaining gates.

## RP-06B.06B.03C — Attested anchored-namespace selected-provider route lifecycle

`AnchoredRouteBackend` (`adapters/anchored_route.rs`) and
`actions/anchored_route.rs` implement the transactional `RouteBackend` lifecycle
inside attested `HostScope` + `AnchorLocation` namespaces with boot-local
generation-bound `AnchoredRouteIdentity`, checksummed write-ahead
`RouteBinding` persistence under `ProvisionLedger`'s lock (acquired before
`OwnershipJournal`), strict `nft -j` and `ip -N -j` validation, atomic
guard-to-active transition, immediate revocation, and controller `SIGKILL`
recovery without deleting resources by numeric ID alone. The capability-free
root status service (`HostRecoveryBackend` + `handlers/privileged_service.rs` +
`actions::dispatch.rs`) remains unchanged with IPC mutation disabled. See
NATIVE_NAMESPACE_ANCHORS.md for observed dual-stack QA results and remaining gates.

## RP-06B.06B.03D — Reviewed-executable launch confinement and daemon incarnation binding

`AnchoredLaunchScopeGuard` (`adapters/anchored_launch_guard.rs`),
`DaemonIncarnationVerifier` (`adapters/daemon_incarnation_verifier.rs`), and
`actions::confined_launch` bind reviewed-executable launch confinement
(`RP-05D.01–03` `LaunchScopeGuard`), `ProviderBridgeBinding` attestation, and
live daemon incarnation HMAC-SHA256 challenge/proof verification to
`AnchoredRouteBackend` inside isolated private namespaces
(`qa_native_confined_launch.sh`). `HostRecoveryBackend`,
`handlers/privileged_service.rs`, `actions/dispatch.rs`,
`handlers/entrypoint.rs`, `core/systemd/roxiproxy-network-helper.service.in`,
and `DisabledProductionScopeGuard` remain unchanged with production launch and
status-service IPC mutation disabled until `RP-06B.06B.03E`. See
NATIVE_NAMESPACE_ANCHORS.md for exact verified results.

## RP-06B.06B.03E — Trusted signed helper packaging, private state mount, and transactional systemd lifecycle

- **`roxiproxy-release`:** `NetworkHelperManifest`, `NetworkHelperTrustPolicy`,
  `VerifiedNetworkHelper`, and `verify_network_helper` verify separately signed
  `network-helper.json` + `network-helper.sig` + `roxiproxy-network-helper` ELF
  packages (`product: "RoxiProxy Network Helper"`, rejecting Core/Engine
  cross-manifests, mismatched IPC version, bad signatures, symlinks, and non-ELFs).
- **`core/systemd/` & renderers:** `core/systemd/roxiproxy-network-helper.service.in`
  fixes `ConditionPathIsExecutable` -> `ConditionFileIsExecutable=/usr/lib/roxiproxy/roxiproxy-network-helper`
  and declares `After`/`Requires=var-lib-roxiproxy-network\x2dhelper.mount` while
  keeping empty capabilities (`CapabilityBoundingSet=`, `AmbientCapabilities=`,
  `NoNewPrivileges=yes`, `RestrictAddressFamilies=AF_UNIX`, `RestrictNamespaces=yes`).
  Added `core/systemd/roxiproxy-network-helper-state.mount.in`
  (`Options=bind,private,nosuid,nodev,noexec`, `DirectoryMode=0700`) and
  `core/systemd/roxiproxy.slice`, with `systemd_mount_unit_name`,
  `render_network_helper_state_mount_unit`, and `render_network_helper_slice_unit`
  in `roxiproxy-installer/src/adapters/systemd.rs`, validated via `systemd-analyze verify --man=no`.
- **`roxiproxy-installer::network_helper`:** Implements `NetworkHelperInstallPaths`,
  `StateMountInspection`, SHA-256 checksummed `HelperTransactionIntent` /
  `InstalledHelperRecord` under a separate `packaging_dir` protected by exclusive
  `InstallLock`, `ensure_private_state_mount` / `unmount_private_state_mount`
  (non-lazy `umount`, `STATX_MNT_ID_UNIQUE` + `/proc/self/mountinfo` validation,
  refusal when active `nsfs` anchors or unresolved state exist via
  `require_clean_helper_state_dir` / `remove_empty_clean_state_dir`), `HostSystemdController` (verifying `MainPID`,
  `/proc/<pid>/exe` SHA-256, `Status`, and `Apply -> MutationDisabled` via
  `network_helper_confirm_mutation_disabled_for_peer`), and consented actions
  `inspect_network_helper_packaging`, `install_network_helper`,
  `upgrade_network_helper`, `rollback_network_helper`, `recover_network_helper`,
  and `uninstall_network_helper` (`nlink == 1` atomic replacement, downgrade fence,
  and automatic rollback to prior staged version on readiness failure).
- **Status & remaining gate:** Verified across full offline workspace tests
  (`400 passed; 0 failed; 24 ignored`, 46 suites) and all 5 isolated QA scripts
  including `qa_native_helper_packaging.sh`; live host-root deployment into
  `/etc/systemd/system`, `/usr/lib/roxiproxy`, and `/var/lib/roxiproxy/network-helper`
  and capability/route-mutation enablement remain explicitly gated. See
  NATIVE_NAMESPACE_ANCHORS.md.

## Operator CLI (`RP-06B.06B.03F`)

Added thin binary `roxiproxy-helper-install` (`core/crates/roxiproxy-installer/src/helper_install.rs`, `commands/helper_install.rs`, `handlers/helper_install.rs`) and `inspect_network_helper_host()` exposing `{inspect, install, upgrade, rollback, recover, uninstall}` over `NetworkHelperInstallPaths::production_host()` with JSON envelopes matching `roxiproxy-install`. Production mutation gates (`HostRecoveryBackend`, `handlers/privileged_service.rs`, `actions/dispatch.rs`, `handlers/entrypoint.rs`, `roxiproxy-network-helper.service.in`, `DisabledProductionScopeGuard`) remain untouched.

Verified unprivileged contract test `core/crates/roxiproxy-installer/tests/helper_install_cli.rs` (`CONSENT_REQUIRED` without `--consent`, `ROOT_REQUIRED` when invoked non-root with `--consent`; workspace `450 passed; 0 failed; 28 ignored across 59 suites`, `Cargo.lock` clean).

### Live Host-Root Acceptance (`0.1.1`)

Two real-host bugs surfaced during first live installation and were fixed surgically without loosening any capability or mutation gate (`roxiproxy-network-helper.service.in`, `serve_connection`, `Owner::authenticate`, `dispatch`, `privileged_service.rs`, and `DisabledProductionScopeGuard` all remain unchanged):

1. **Capability-free root startup check (`host_attestation.rs` / `host_recovery.rs`):** Linux `ptrace_may_access` denies `/proc/1/ns/*` to `User=root, Group=1000, CapabilityBoundingSet=`. Added `require_host_status_controller()` validating `euid == 0`, full identity `uid_map`/`gid_map` (`0 0 4294967295`), `PROC_USER_INIT_INO` (`0xEFFF_FFFD`), and optional PID 1 cross-check when readable; strict `require_host_controller()` remains on same-boot `HostScope::capture_at`. Real rollback worked cleanly on `0.1.0` failure.
2. **Readiness IPC probe as configured desktop peer (`systemd_controller.rs` / `helper_install.rs`):** `roxiproxy-helper-install` runs as root (UID `0`), which `serve_connection` intentionally rejects. `HostSystemdController::probe_service_ready` now drops to `(allowed_uid, socket_gid)` via `/usr/bin/setpriv --reuid <uid> --regid <gid> --clear-groups --no-new-privs` invoking hidden `probe-peer`.

Observed live workstation result (`0.1.1`, `sha256: 4e9b835bcd7625d735d004ca173b5c52cd590c7beb3099a30d458d5b901746bb`, `main_pid: 190384`):

- `roxiproxy-network-helper.service`: `loaded` / `active`
- `var-lib-roxiproxy-network\x2dhelper.mount`: `active`, `rw,nosuid,nodev,noexec,noatime,compress=zstd:1,ssd private` (`state_mount_valid: true`)
- `/run/roxiproxy/network-helper.sock`: `srw-rw---- 1 root jamasb`
- Unprivileged `probe-peer` as UID `1000`: `{"ok":true,"data":{"routing_enabled":false,"mutation_supported":false,"mutation_disabled_confirmed":true}}`
- `roxiproxy-helper-install inspect`: `installed: true`, `pending_transaction: null`, `active_version: "0.1.1"`
- User `roxiproxy.service`: restarted, `active`, `roxiproxy status --json` `ok: true`

Still gated: narrowly scoped capability/route-mutation enablement and `RP-06D.02` live ChatGPT Desktop/Codex routed traffic acceptance.
