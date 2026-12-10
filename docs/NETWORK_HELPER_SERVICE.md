# RoxiProxy privileged Network Helper

## Current state

RP-06B.05 introduces the root-owned service process and the unprivileged
daemon's read-only health probe. The service opens the durable ownership
journal before it publishes its Unix socket. The only accepted peer UID is
the configured desktop user, checked using Linux SO_PEERCRED.

This is not a production routing release. The current host adapter refuses
all route mutations and all recovery of non-empty ownership records. The IPC
protocol continues to return mutation_disabled; the service unit grants no
Linux capabilities. Do not add CAP_NET_ADMIN, enable route mutation, or use
the isolated fixture backend against the host network as a workaround.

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
3. The current DisabledHostBackend can open an empty journal but cannot
   mutate or reconcile host routes.
4. A journal containing an unresolved route therefore prevents socket
   publication and leaves the durable recovery record intact.
5. The service publishes its socket only after journal initialization succeeds.
6. The daemon accepts only a root-owned status response that explicitly
   reports routing and mutation as disabled.

## Remaining P0 work

- Implement a production-specific host backend with independently attested
  process, cgroup, namespace, boot and kernel-resource ownership.
- Implement idempotent recovery against host nftables and policy routing,
  including external-writer races and exact-resource replacement checks.
- Bind admission to the reviewed application executable, launch contract,
  provider bridge and the exact daemon incarnation; same-UID peer checks are
  not sufficient authorization.
- Add a privileged package/install/upgrade/uninstall transaction for the
  immutable helper binary and rendered system unit, with explicit consent,
  rollback and real systemd restart/SIGKILL acceptance.
- Only after those gates pass, design a narrowly scoped capability policy and
  separately enable route mutation.
