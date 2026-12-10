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

- Provision root-owned, per-generation cgroups and nsfs anchors transactionally,
  recording their identity before admitting a route. The recovery reader
  exists, but this privileged provisioner and its lifecycle do not.
- Implement selected-provider route install, activation, exact withdrawal
  and release in the owned namespace. Add boot-local route identity and
  recovery of all owned kernel resources; do not delete resources merely
  because their numeric IDs match.
- Bind admission to the reviewed application executable, launch contract,
  provider bridge and the exact daemon incarnation; same-UID peer checks are
  not sufficient authorization.
- Add a privileged package/install/upgrade/uninstall transaction for the
  immutable helper binary and rendered system unit, with explicit consent,
  rollback and real systemd restart/SIGKILL acceptance.
- Only after those gates pass, design a narrowly scoped capability policy and
  separately enable route mutation.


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
