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
