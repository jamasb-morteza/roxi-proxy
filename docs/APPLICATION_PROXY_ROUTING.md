# Application proxy routing — RP-05C.02B design gate

Status: architecture decision in progress; no application-facing route is enabled.

## Why the internal scoped listener is not an app proxy

`RP-05C.02A` deliberately creates an authenticated SOCKS5 CONNECT listener
for exactly one reviewed destination. Its owner keeps the endpoint credential
inside the daemon, the listener has a short non-renewable lifetime, and a
successful same-listener HTTPS observation is consumed by one separately
consented TCP admission. This is appropriate for diagnostics and a trusted
in-process consumer. It is not a general application proxy:

- Real applications contact many destinations, ports and protocols. A
  one-destination listener must reject those requests by design.
- The listener requires SOCKS5 username/password authentication. Passing its
  secret through a desktop file, command line, environment variable or a
  shared file would broaden the credential boundary and expose it to sibling
  processes, crash reports or diagnostics.
- A normal application can open sockets without honoring `HTTP_PROXY`,
  `HTTPS_PROXY`, `ALL_PROXY` or Chromium/Electron proxy flags. Environment
  proxying is an opt-in application behavior, not transparent per-app routing.
- A launcher-only proxy setting does not cover child processes, helper
  binaries, DNS, UDP/QUIC, IPv6 or applications that deliberately bypass it.
- A PID alone is not a durable application identity. PID reuse, wrappers,
  fork/exec, process trees and daemon restart require process start-time and
  ownership fencing plus a cleanup/recovery design.

Therefore the scoped listener must not be widened, made unauthenticated, or
relabelled as a working app route to make this milestone appear complete.

## Candidate mechanisms

| Mechanism | Coverage | Main limitation | Intended role |
|---|---|---|---|
| Environment proxy variables | Apps that explicitly honor proxy env | Easily bypassed; often incomplete DNS/UDP/child coverage | Optional compatibility adapter only |
| Chromium/Electron proxy flags | Supported Chromium-based runtimes | Runtime-specific; child processes and bypass lists need control | Optional runtime adapter after guarded-launch support |
| Per-app local SOCKS/HTTP endpoint | Proxy-aware apps | Secret handoff and bypass; not transparent | Optional adapter with a separately reviewed credential channel |
| cgroup v2 + socket/process classification + policy routing | Potentially broad TCP/UDP process coverage | Requires privileged helper, process-tree attribution and kernel capability validation | Primary Linux per-app routing candidate |
| TUN + process attribution + nftables/policy routing | Can centralize TCP/UDP/DNS routing and leak controls | More complex lifecycle, permissions, DNS and failure recovery | Whole-device and possible per-app transport foundation |
| Network namespace per application | Strong isolation boundary | Launch/runtime integration and shared desktop resources are complex | Evaluate for selected workloads, not default desktop routing |

No candidate is declared supported until an isolated proof demonstrates the
claimed traffic coverage and cleanup behavior on the supported Linux hosts.

## Security and lifecycle invariants

1. The daemon and UI remain unprivileged. A separate narrow helper performs
   only explicitly authorized network operations; never run the UI or full
   daemon as root.
2. Application identity binds stable app ID, reviewed desktop/executable file
   stamps, PID plus process start time, UID and an owned cgroup/scope identity.
   PID-only ownership is insufficient.
3. Route admission is tied to exact application policy revision, profile ID
   and profile revision. A stale or ambiguous identity fails closed.
4. Credentials never appear in argv, desktop files, logs, ordinary env dumps
   or IPC responses. Any app-facing secret channel requires a separate threat
   model and explicit consent.
5. A route is not healthy because an engine process or local listener exists.
   Verify a fresh request through the exact path and destination class.
6. Failure, policy change, app exit, daemon/helper crash and uninstall must
   revoke the exact route and restore only state owned by RoxiProxy.
7. Direct access is never an implicit fallback. Direct mode is an explicit,
   separately reviewed user choice.
8. DNS, IPv4, IPv6, TCP, UDP/QUIC and loopback/LAN behavior are reported
   independently. Unsupported traffic is blocked or explicitly reported;
   never claim universal coverage from a TCP-only test.

## RP-05C.02B deliverable and acceptance gate

This milestone is redesigned as a reviewed application-facing adapter
contract and a Linux routing proof, not as exposure of the current scoped
listener. The implementation must:

- Define a typed capability matrix for `application_proxy`, including runtime,
  protocol, DNS, IPv4/IPv6, TCP/UDP, child-process and bypass limitations.
- Keep unsupported applications visibly unsupported; no optimistic
  `app_proxy_supported` flag.
- Prototype process attribution and route marking in disposable network
  namespaces/cgroups only, with a local upstream and packet capture.
- Exercise app start, child process, PID reuse, policy revision change,
  daemon/helper termination, app exit and cleanup/rollback.
- Prove no packet escapes the selected path when fail-closed is enabled, for
  each capability claimed by the prototype.
- Keep the existing `ApplicationRoute` owner private to the daemon and retain
  its exact-destination, authenticated, short-lived contract.

The result must be recorded as an ADR with a selected mechanism and explicit
kernel/platform minimums before enabling any real-user routing. The likely
implementation boundary is RP-06A/RP-06B (routing ADR and narrow helper),
while RP-05D can independently deliver safe managed-launcher metadata and
runtime-specific adapters that make no transparent-routing claim.

## Current verified boundary

- `RP-05C.01`: reviewed selected-profile HTTPS preflight and recovery UI.
- `RP-05C.02A`: internal exact-destination listener owner, exact listener
  observation, one separately consented scoped TCP admission and revocation.
- No public IPC/CLI endpoint owner, app credential handoff, external app spawn,
  process containment or production application routing is implemented.

## RP-05C.02B.01 — typed capability contract (implemented)

Application inventory items and launch plans now expose an additive
`route_capabilities` DTO (schema version 1). It distinguishes unverified
coverage from unsupported enforcement, reports HTTP/SOCKS5, DNS, IPv4/IPv6,
TCP/UDP/QUIC, child processes, LAN/loopback, bypass prevention, fail-closed
and credential handoff. Runtime compatibility candidates are hints only.
All ten runtime categories report application_proxy_supported=false;
no launch authorization or credential exposure is introduced.

Offline locked workspace tests: 275 passed, 0 failed, 11 ignored.
Workspace formatting and Clippy with warnings denied passed.
Host feasibility: user network namespace creation and a delegated systemd
user scope were observed on Linux 7.3.6 with cgroup v2. This does not certify
any traffic coverage. Next: RP-05C.02B.02 isolated process attribution and
route marking proof; packet capture and lifecycle acceptance remain open.

## RP-05C.02B.02 — isolated attribution and marking proof

The Rust observational ProcessIdentity fence records PID, start ticks, same
UID, cgroup v2 path and cgroup device/inode, and checks a repeated snapshot.
It is not an ownership grant, pidfd, executable identity or containment
boundary. The generation and scope mismatch tests use synthetic identities;
actual PID recycling has not been forced.

Reproduce on a host with delegated systemd user scopes, unprivileged user
and network namespaces, cgroup v2, nftables socket cgroupv2 matching, iproute2,
tcpdump and Python 3:

```sh
export ROXI_QA_PARENT_NET=$(readlink /proc/self/ns/net)
export ROXI_QA_PARENT_USER=$(readlink /proc/self/ns/user)
systemd-run --user --scope -p Delegate=yes unshare -Urn python3 core/scripts/qa_application_route_marking.py
```

Verified on Linux 7.3.6-15-omarchy: isolated loopback UDP receiver received
three distinct datagrams; tcpdump captured all three; nftables cgroup and
mark counters each recorded exactly two (parent and inherited child, not
the outside-cgroup control). The empty owned cgroup and namespace-local
table were removed. No host network changes, external traffic, actual
policy-route redirection, credential handoff or fail-closed enforcement.

Offline locked workspace: 277 passed, zero failed, 11 ignored. Formatting
and Clippy with warnings denied passed. Next RP-05C.02B.03: isolated
policy-routing and leak-prevention proof, including separate egress,
TCP/UDP/DNS/IPv6 checks, revision invalidation and helper termination.
Platform minimums and mechanism selection remain pending ADR.

## RP-05C.02B.03 — isolated policy routing proof

Reproduce with the same delegated user scope and namespace prerequisites
as .02, plus veth, nsenter, sysctl and dual-stack policy routing:

```sh
export ROXI_QA_PARENT_NET=$(readlink /proc/self/ns/net)
export ROXI_QA_PARENT_USER=$(readlink /proc/self/ns/user)
systemd-run --user --scope -p Delegate=yes unshare -Urn python3 core/scripts/qa_application_policy_routing.py
```

The fixture creates two disposable veth peers with identical synthetic
destination addresses. cgroup socket classification sets mark 42, IPv4
and IPv6 policy rules select table 142, and unreachable default routes
prevent fall-through. An OUTPUT guard rejects missing marks and supports
explicit revocation. A POSTROUTING guard validates the final egress for
marked packets (OUTPUT oif checks observed the pre-reroute interface).
Reverse-path filtering is relaxed only within the disposable namespace.
No changes to host routing, sysctls or installed applications.

Actual execution on Omarchy completed with exit code zero:
- 10 selected-path TCP/UDP probes and 20 direct control probes passed.
- 10 probes after explicit revocation and 10 after selected peer
  termination were blocked; direct control remained reachable.
- Packet capture: selected interface 6 UDP requests and 4 TCP SYNs;
  direct interface 12 UDP requests and 8 TCP SYNs, exactly the controls.
- Owned cgroup removed and peer processes terminated.

This is a transport-level proof with synthetic local peers, not a real
proxy engine, DNS resolution or QUIC session. Revocation is simulated by
a firewall rule; actual policy-revision integration, daemon/helper crash
recovery, existing connections, socket migration, malicious same-UID
bypass, resolver attribution and other protocols remain unverified.
The production capability matrix remains unchanged. Next:
RP-05C.02B.04 lifecycle/revision fencing and routing ADR, before RP-06B
privileged helper integration. Minimum supported platform is not established.

## RP-05C.02B.04 — internal lifecycle watcher and routing ADR

The existing destination-scoped Native listener now owns an independent
review watcher. It checks the full reviewed context after each 250 ms
delay, using spawn_blocking for SQLite/filesystem work. A changed or
unreadable review, stopped session, or original 60-second deadline stops
the exact captured session. The deadline remains independent of a pending
validation. Existing relay cancellation applies to already-open tunnels.
This is polling, not a transactional policy update: observation latency
includes scheduling and storage latency. A blocked validation cannot
extend the original lease. No public credential or execution grant exists.

Four targeted acceptance tests passed, including automatic revocation of
a real open TLS-observed scoped relay after an application revision change,
profile revision changes, group policy changes, missing desktop entry,
supervisor drop, expiry, refusal and incarnation isolation. Supervisor
drop is an orderly owner-loss test, not a SIGKILL/restart experiment.

### ADR — selected Linux routing candidate

Decision: use cgroup v2 socket attribution plus nftables classification,
dual-stack policy routing and final-egress filtering as the candidate
for RP-06B. Use an isolated namespace for acceptance; evaluate namespace
containment for adversarial applications. Do not treat proxy environment
variables or Chromium flags as a security boundary. The existing
destination-scoped Native listener must not be widened into an app proxy.

Evidence: .02 and .03 demonstrate inherited socket attribution, distinct
veth paths, IPv4/IPv6 TCP/UDP selection and no additional direct-egress
requests in tested revocation and selected-peer-loss scenarios.

Platform admission must be capability-based: unified cgroup v2 with
delegation, nftables socket cgroupv2 matching and route/output plus
postrouting hooks, IPv4 and IPv6 fwmark policy rules and unreachable
routes, owned network resources, and process identity validation.
QA additionally needs user/network namespaces, veth, nsenter and tcpdump.
Observed host: Linux 7.3.6-15-omarchy, nftables 1.1.7, iproute2 7.3.0,
systemd 262. These are tested versions, not established historical minimum
versions. Reject unsupported capabilities; do not silently downgrade.

RP-06B design requirements: a narrow authenticated helper, generation
and ownership fencing, transactional block-before-route setup and
block-before-revoke teardown, independent owner-loss detection, durable
ownership records and restart reconciliation. Never delete unrelated
routes or rules. Retain blocking enforcement until contained processes
exit or a separately authorized direct policy takes effect. Test actual
helper and daemon death, restart, live connection invalidation, existing
socket migration, PID reuse, resolver attribution and same-UID bypass
before production enablement. The prototype is not a production kill
switch. No production capability flag changes in this milestone.

## RP-06B.01 — network helper transport foundation

A separate Rust workspace crate, roxiproxy-network-helper, implements
a fixture-only Unix socket server. It refuses root execution, requires
an absolute socket path in a canonical same-UID mode-0700 directory,
uses mode-0600 sockets, and refuses existing paths instead of unlinking
stale endpoints. Cleanup checks socket device/inode and UID. This is
not a hostile same-UID filesystem containment boundary.

The separate helper protocol v1 has bounded 64 KiB length-prefixed
JSON frames, strict known-field parsing, a two-second per-frame deadline
and at most 16 concurrent connection tasks. Kernel peer UID and PID
are checked before reading. Status explicitly reports routing and
mutation disabled; Apply/Revoke always refuse regardless of consent.
The IPC client requires the expected server PID and same UID and
accepts only a disabled status response. It is a reusable client,
not wired into the running daemon. PID checks alone do not fence
PID reuse, and same-UID checks do not authorize privileged operations.

Six integration tests cover actual Unix socket exchanges, UID mismatch,
invalid IDs and protocol versions, malformed/unknown/oversized/truncated
frames, timeout, unsafe endpoints, replacement preservation and a real
helper subprocess with PID verification and crash-left socket refusal.
No system service, polkit rule, root authorization, kernel mutation or
network rollout is included. Next RP-06B.02: production owner/admission
contract and isolated transactional resource lifecycle, followed by
kernel backend and durable recovery tests. No dependency upgrades.

## RP-06B.02 — internal admission and transactional lifecycle

The helper crate now contains RouteOwner, RouteKey, RevisionFence, RouteSpec
and a non-serializable single-use Admission bound to a specific manager
incarnation and a five-second monotonic expiry. RouteLifecycle reserves a
slot on admission, rejects older generations and mismatched owner/revision
observations, and keeps at most 128 distinct slot high-water marks per
manager lifetime. Abandoned pending receipts can be reaped without backend
operations. The caller is a trusted internal seam: actual kernel identity,
policy source, scope ownership and OS authorization must be independently
attested before use. Numeric fields alone are not authorization.

RouteBackend is an internal contract, not a Linux implementation. Setup
blocks first, then installs and activates; withdrawal blocks before removing
the exact route. Failure after partial install/activation attempts rollback
while retaining the blocking guard. Uncertain backend failures report
RecoveryRequired and require reconciliation. Release requires the backend
to verify an empty contained scope, not a client assertion. The contract
requires idempotence and exact resource ownership.

Seven in-memory fault-injection tests exercise owner/revision rejection,
receipt expiry, generation replay, manager-incarnation mismatch, ordered
activation/withdrawal, partial operation failures, recovery, populated
scope refusal and preservation of unrelated resources. These tests establish
state-machine behavior, not kernel enforcement or actual Throne isolation.
No public IPC mutation, privilege escalation, live network changes or
dependency upgrades. Generation high-water marks are in-memory only;
durable restart recovery, independent owner-loss detection and real
authorization remain open. The next step is RP-06B.03: disposable Linux
kernel backend and actual resource ownership/collision and packet tests.

## RP-06B.03 — actual disposable Linux kernel adapter

LinuxFixtureBackend implements RouteBackend through fixed absolute ip/nft
executables and typed internal operations. It requires a mapped non-root
user namespace, different parent user/net namespace evidence, a delegated
run scope, fixed synthetic interfaces and an observed cgroup device/inode.
The observed owner is the fixture controller, not an independently
authenticated production application. The backend is not exposed by IPC.

Setup uses exclusive nft table creation, preflights fixed table 142,
mark 42 and priority 1042, establishes a blocking guard first, adds
dual-stack unreachable defaults, selected routes and policy rules, then
atomically activates classification and egress validation. Withdrawal
blocks first, removes owned classifiers and recorded route operations in
reverse order, and retains the guard until cgroup.events is unpopulated.

Reproduce from core:
```sh
cargo build --offline --locked -p roxiproxy-network-helper --example kernel_fixture
export ROXI_QA_PARENT_NET=$(readlink /proc/self/ns/net)
export ROXI_QA_PARENT_USER=$(readlink /proc/self/ns/user)
systemd-run --user --scope -p Delegate=yes unshare -Urn python3 scripts/qa_kernel_backend.py target/debug/examples/kernel_fixture
```

Actual run exited zero: 10 selected and 20 direct controls, 10 blocked
after revocation, plus 10 blocked after a real partial installation
failure (selected interface renamed). Capture for the first 40 probes
recorded exactly 12 UDP and 8 TCP SYN on direct and 6 UDP and 4 SYN on
selected. A preexisting conflicting nft table and an unrelated table
were preserved. Release refused with a populated scope; after draining,
owned tables and rules were removed. The rollback test verified route
and rule cleanup but did not separately capture its 10 blocked probes.

Limitations: fixed one-route topology, no actual proxy engine, no DNS/QUIC
protocol proof, no independent production authorization, no concurrent
external mutation guarantees, no durable ownership or crash reconciliation.
Resource names and recorded undo commands alone cannot prove ownership
after external deletion/replacement; missing routes can prevent cleanup.
The parent namespace environment evidence is a fixture check, not a
production security boundary. Production routing and IPC mutations remain
disabled. Next RP-06B.03H: strengthen resource identity, collision and
idempotent recovery tests before durable recovery and service deployment.

## RP-06B.03H — bounded fixture resource recovery

The fixture backend records stateless nft table snapshots including handles,
checks snapshots before mutation, and deletes recorded tables by handle.
Missing classifiers and exact absent route/rule records are handled
idempotently. An altered classifier or conflicting priority is not adopted
or deleted. Ambiguous successful route additions set an uncertainty flag
and prevent cleanup from reporting success. Guard remains installed during
the tested classifier and rule conflict recovery paths.

The extended kernel harness passed with exit code zero: 80 transport
probes (20 direct, 10 selected, 50 blocked). Capture spans normal
activation/revoke, partial setup rollback, externally removed resources,
same-name classifier replacement and foreign priority conflict. Exact
counts: direct 12 UDP and 8 TCP SYN; selected 6 UDP and 4 TCP SYN.
Repeated revoke and recovery after the external actor removes its own
conflict pass. Workspace: 291 passed, zero failed, 11 ignored; locked
offline fmt, tests and Clippy pass.

This completes bounded fixture acceptance only. Snapshot comparison and
subsequent commands have TOCTOU windows. Identical route replacement
cannot be distinguished by textual records; an externally changed or
deleted guard can leave an unsafe interval. No independent production
scope attestation, concurrent privileged-writer safety, durable state or
real proxy upstream is certified. These are explicit P0 gates, not a
production kill-switch claim. RP-06B.03I addresses ownership/admission
and race-safe mutation design before privileged deployment. RP-06B.04
provides the durable fixture journal and actual crash/restart recovery;
RP-06B.05 adds the root-only status service and daemon health integration.
Production host routing remains disabled until its own backend and recovery
contract are implemented and independently tested.

## RP-06B.03I — fixture attestation and cooperative exclusion

ScopeAttestation pins the cgroup directory descriptor, checks current
path device/inode and canonical path, and revalidates the fixture
controller process start time and cgroup membership at each operation.
A nonblocking exclusive flock on the scope directory rejects a second
cooperating controller. Before activation, exact observed route and rule
records are checked again; conflicting rule priorities are refused.
The fixture recovers an absent guard by recreating it before withdrawal.

Real namespace acceptance exited zero: 90 probes (20 direct, 10 selected,
60 blocked), including the explicit guard recreation scenario. Capture
counts: direct 12 UDP and 8 TCP SYN; selected 6 UDP and 4 TCP SYN.
A second controller was denied. Workspace: 291 passed, zero failed,
11 ignored; formatting and Clippy pass.

Limitations: attestation concerns the fixture controller, not a separately
authorized application. flock coordinates cooperating controllers only.
Snapshot checks still have TOCTOU windows against external privileged
writers. No probe was issued during the interval between deleting the
guard and recreating it; continuous containment during that interval is
not established. Same-value route replacement is not distinguishable.
Production ownership/isolation remains a P0 gate (RP-06B.03I.01), and
host routing and public mutation IPC stay disabled.

## RP-06B.03I.01 — independent topology containment

A separate disposable app and relay network namespace share only a
private veth link. The direct control peer is in a different topology.
IsolatedBoundary captures namespace descriptors, revalidates relay PID
start time, user namespace and interface indices, and checks the expected
veth links and absence of default routes. Shared/direct topology,
unexpected interfaces and default routes are refused. Revocation brings
the private app interface down and verifies the resulting state.
Repeated revocation is idempotent.

The isolated acceptance script used clients with all capabilities
dropped and no-new-privs. It verified selected traffic with a guard and
again after removing the entire nftables table; physical revocation
blocked subsequent traffic while the firewall was still absent. A
capability-dropped client could not restore the link. Direct controls
continued to work. Sixty transport probes: 20 direct, 20 selected,
20 blocked. Packet captures recorded exactly 12 outgoing UDP packets
and 8 TCP SYNs per path; no extra direct packets were observed. Workspace:
292 passed, zero failed, 11 ignored; fmt and Clippy passed.

Reproduce from core with:
```sh
cargo build --offline --locked -p roxiproxy-network-helper --example isolated_boundary
export ROXI_QA_PARENT_NET=$(readlink /proc/self/ns/net)
export ROXI_QA_PARENT_USER=$(readlink /proc/self/ns/user)
systemd-run --user --scope -p Delegate=yes unshare -Urn python3 scripts/qa_isolated_boundary.py target/debug/examples/isolated_boundary
```

This is fixed-topology kernel evidence, not production admission. The
fixture uses synthetic echo peers and command-based revalidation, not
a production proxy, arbitrary destinations or an exclusive supervisor.
Reciprocal interface indices are not a general proof of cross-namespace
peer ownership. A privileged host writer can still change topology;
inherited sockets, namespace escape, connected upstream authentication,
unexpected controller death and continuous enforcement remain unproven.
No host network changes or public mutation endpoints. RP-06B.03I.02
covers the production ownership/confinement gate. RP-06B.04 delivers
durable fixture state and crash reconciliation; RP-06B.05 now provides the
privileged status service, while production host mutation remains gated on
a production-specific backend and independently attested recovery.

## RP-06B.03I.02 — supervised fixture lifecycle

FixtureSupervisor verifies the private topology before spawning a fixed
payload through setpriv, clears its environment, redirects standard
descriptors, closes descriptors above stderr with close_range, checks
all capability sets and no-new-privs, and installs a parent-death SIGKILL
with a parent identity check. Readiness has a three-second bound.
The supervisor polls the child and boundary; a failed observation kills
and reaps the child, then verifies app-side disconnection without relying
on a live relay. A destroyed veth is accepted only when loopback is the
sole remaining link. Uncertain disconnection is an error rather than
a successful revocation report.

The actual private-network acceptance killed the supervisor with SIGKILL
and observed managed-child termination; a second launch lost its relay
and verified child termination and a removed/down veth. Ten dual-stack
TCP/UDP probes were blocked and ten direct control probes succeeded.
Workspace tests: 292 passed, zero failed, 11 ignored; fmt and Clippy pass.

Reproduce from core with:
```sh
cargo build --offline --locked -p roxiproxy-network-helper --example supervised_boundary
export ROXI_QA_PARENT_NET=$(readlink /proc/self/ns/net)
export ROXI_QA_PARENT_USER=$(readlink /proc/self/ns/user)
systemd-run --user --scope -p Delegate=yes unshare -Urn python3 scripts/qa_supervised_boundary.py target/debug/examples/supervised_boundary
```

Scope is a fixed sleeping fixture payload, not a production application
launcher. The harness creates namespaces; the Rust supervisor does not
yet own their creation or allocate exclusive leases. Parent-death
termination covers the managed child, not arbitrary descendants. The
private link may survive supervisor SIGKILL. Descriptor closure is
implemented but inherited-socket injection and namespace-escape tests
remain open. No authenticated upstream proxy, continuous fail-closed
production supervision or public mutation IPC is enabled. Track the
remaining launch/ownership gates under RP-06B.03I.02A.

## RP-06B.03I.02A — owned namespace and descendant teardown

OwnedNamespace creates a private PID and network namespace via a fixed
util-linux unshare launcher, keeps namespace descriptors and observed
init identity, and serializes cooperating launches with an exclusive
flock on the outer namespace. A trusted, fixed Python trampoline sets
parent-death SIGKILL, checks its parent and closes all nonstandard
descriptors before executing unshare. Namespace init drops capabilities,
enables no-new-privs and installs libseccomp restrictions on unshare,
setns, clone namespace flags and clone3. The fixed payload verifies
namespace creation/join denial and creates a setsid descendant that
inherits the restriction. Killing PID namespace init causes kernel
teardown of its descendants. Explicit stop waits for observed init exit.

Real isolated acceptance injected a connected TCP socket into the
supervisor and verified its kernel socket identity was absent from
the wrapper, namespace init and detached descendant. It verified private
PID/net identities, seccomp status, competing lease refusal, termination
of wrapper/init/descendant on explicit stop, supervisor SIGKILL and EOF,
and acquisition of a subsequent lease. Workspace: 292 passed, zero
failed, 11 ignored; formatting and Clippy pass.

Reproduce from core with:
```sh
cargo build --offline --locked -p roxiproxy-network-helper --example owned_namespace
export ROXI_QA_PARENT_NET=$(readlink /proc/self/ns/net)
export ROXI_QA_PARENT_USER=$(readlink /proc/self/ns/user)
systemd-run --user --scope -p Delegate=yes unshare -Urn python3 scripts/qa_owned_namespace.py target/debug/examples/owned_namespace
```

This remains a disposable fixed-payload fixture, not an arbitrary app
sandbox. The Rust action embeds Python launch fixtures and depends on
util-linux, Python and native libseccomp; a production-native launcher
and compatibility review are still required. Namespace filters are not
a general syscall or filesystem sandbox. The cooperative lease does
not exclude noncooperating privileged actors. No real upstream traffic
or authenticated relay was tested in this milestone, and the namespace
lifecycle is not yet wired to IsolatedBoundary or production IPC.
RP-06B.03I.02B tracks that integration. No host changes.

## RP-06B.03I.02B — authenticated relay in owned namespaces

AuthenticatedRelay composes OwnedNamespace with two supervisor-owned
private network peers and two veth pairs. The app has no direct
link to the outer network, no default route and no upstream route.
A fresh 32-byte random secret is delivered through one-shot pipes,
not command arguments or environment variables. Client and relay
use separate nonces and role-separated HMAC-SHA256 proofs.
The fixed relay accepts exactly one HTTP CONNECT destination and
forwards TCP bytes to a separate synthetic TCP server. Readiness
requires actual request/response bytes across the upstream link,
not just a listening socket. Periodic application requests detect
tunnel failure. The supervisor observes owned process liveness and
app namespace identities and tears down all peers on failure.

Actual isolated acceptance refused a wrong client key before
readiness, blocked ten IPv4/IPv6 TCP/UDP direct bypass attempts,
captured TCP packets on the relay upstream and zero packets to
the tested destinations on the direct link. Relay death, upstream
death and supervisor SIGKILL terminated the managed app, detached
descendant and both peers. Ten direct control probes succeeded.
The prior owned-namespace stop/SIGKILL/EOF/inherited-FD acceptance
passed again. Workspace: 292 passed, zero failed, 11 ignored;
fmt and Clippy passed.

Reproduce from core:
```sh
cargo build --offline --locked -p roxiproxy-network-helper --example authenticated_relay
export ROXI_QA_PARENT_NET=$(readlink /proc/self/ns/net)
export ROXI_QA_PARENT_USER=$(readlink /proc/self/ns/user)
systemd-run --user --scope -p Delegate=yes unshare -Urn python3 scripts/qa_authenticated_relay.py target/debug/examples/authenticated_relay
```

Limitations: this is a fixed synthetic destination and a custom
fixture HMAC handshake, not a general production proxy protocol
or credential store. The positive exchange checks both proofs,
but independent malicious relay-proof injection was not tested.
The relay forwards only IPv4 TCP; blocked IPv6/UDP attempts are
not proof of proxy support for IPv6/UDP/DNS/QUIC. Secrets are held
in ordinary process memory; transport encryption, production
credential lifecycle and native launcher remain open. Peer
topology provisioning uses fixed command-based operations, not
a continuous independently enforced production attestation.
Existing provider engines, real application launch, durable
reconciliation and public mutation IPC are not enabled.
Track native provider integration under RP-06B.03I.02C.

## RP-06B.03I.02C — reviewed provider bridge and native trampoline

The daemon action bridge_reviewed_transport takes ownership of an
existing reviewed ApplicationRoute and an already-connected UnixStream.
It checks consent and kernel SO_PEERCRED UID/PID against an internal
expected identity before opening any upstream connection. It consumes
the existing single-use successful route observation and uses the
existing authenticated native listener and NativeConnector; no new
proxy implementation, downstream destination selection or direct dial.
The route's independent revision watcher remains active. The bridge
bounds copying by the route expiry, checks current access periodically
and closes the owned route on completion, failure or cancellation.

The real TLS fixture checks the exact reviewed HTTP CONNECT destination,
successful TLS observation, byte exchange through the Unix bridge and
upstream proxy, and closure of an active relay after an application
revision change. A separate acceptance verifies wrong UID, wrong PID,
missing consent and unobserved route are rejected before the upstream
TCP listener receives a connection.

The network helper has a native Rust single-threaded fixture trampoline
using rustix parent-death SIGKILL, explicit mapped namespace checks,
parent PID validation and descriptor refusal. It refuses any remaining
nonstandard inherited FD and socket-backed standard FD, rather than
using unsafe raw FD operations. It execs the fixed util-linux unshare
and setpriv command with the existing confined fixture payload. Its
isolated harness verifies a connected inherited TCP descriptor prevents
launch, normal private PID/network namespace creation and exclusive lease,
setsid descendant termination on stop/SIGKILL/EOF and relaunch.

Reproduce the native trampoline acceptance from core:
```sh
cargo build --offline --locked -p roxiproxy-network-helper --example owned_namespace_native
export ROXI_QA_PARENT_NET=$(readlink /proc/self/ns/net)
export ROXI_QA_PARENT_USER=$(readlink /proc/self/ns/user)
systemd-run --user --scope -p Delegate=yes unshare -Urn python3 scripts/qa_owned_namespace_native.py target/debug/examples/owned_namespace_native
```

The bridge currently uses a same-process socketpair in acceptance, not
an independently authorized application peer. SO_PEERCRED records the
connecting/creating identity, not the subsequent holder of a transferred
descriptor; it is not sufficient production process authorization.
The action is internal and not connected to privileged IPC or the
owned namespace. Native trampoline still invokes a Python/libseccomp
fixture payload; arbitrary executable admission, production launch,
authenticated cross-boundary descriptor handoff, continuous topology
enforcement, real-provider deployment and durable recovery are not
certified. No live proxy credentials or host network changes were made.

## RP-06B.03I.02C.01 — owned namespace to reviewed native engine

The fixed owned-bridge fixture starts in a mapped user namespace and
creates its own private PID and network namespace. It receives one
filesystem Unix socket path via a one-shot supervisor control pipe.
The unprivileged daemon owns a private temporary socket directory,
accepts the actual connecting process, and removes the listening
endpoint before forwarding. It retains the existing profile repository
security policy; the daemon is never run as mapped root.

AttestedTransportPeer independently verifies SO_PEERCRED at the bridge,
process start identity, pinned net/PID/user namespace descriptors,
single-ID mapping when crossing a user namespace, the actual
init-wrapper-supervisor-daemon parent chain, no capabilities,
no-new-privs, seccomp filtering status and loopback-only device list.
The stricter bridge revalidates before and after upstream admission and
periodically during forwarding, with the existing review watcher and
expiry unchanged. No downstream destination or direct fallback is
accepted.

The explicit ignored acceptance test runs the daemon as an ordinary
user, launches a separate fixed helper with unshare, rejects a wrong
supervisor PID, verifies the true peer credentials, performs the existing
native-engine TLS probe, opens an HTTP CONNECT tunnel, exchanges an
application marker and an echo acknowledgement from inside the owned
namespace, changes the application revision and observes upstream
closure. The owned supervisor is then stopped and reaped. Prior
authenticated-relay and native-launch kernel regression scripts pass.

Reproduce from core as the ordinary user:
```sh
cargo build --offline --locked -p roxiproxy-network-helper --example owned_bridge
ROXI_QA_OWNED_BRIDGE_BIN="$PWD/target/debug/examples/owned_bridge" \
  cargo test --offline --locked -p roxiproxy-daemon --lib \
  owned_namespace_bridge_real_native_transport_revocation -- --ignored --nocapture
```

This proves a fixed fixture integration, not arbitrary desktop launch.
The Python confinement payload remains in the fixture; the daemon's
transport bridge is Rust and uses the existing NativeConnector.
The filesystem Unix endpoint relies on a trusted launch owner and
private directory; same-UID adversarial socket replacement or descriptor
transfer is not solved by SO_PEERCRED. Seccomp status is an observation,
not proof of an arbitrary filter's exact policy. Polling is not atomic
continuous enforcement. Production owner authorization, full native
launch, generalized destination/UDP support and durable recovery remain
gated. No production mutation IPC or live network changes.

## RP-06B.03I.02C.02 — authenticated owned transport session

OwnedTransportSession takes ownership of a trusted, already launched
fixture supervisor, prepares a private temporary Unix endpoint with
mode 0600, bounds readiness/handshake, and accepts only one connection
whose kernel UID/PID matches an independently observed namespace
init and its actual wrapper/supervisor chain. The listening endpoint
is removed before authentication. A fresh 32-byte secret is sent via
the one-shot control pipes, not command arguments or environment.
Separate client/server nonces and role-bound HMAC-SHA256 proofs are
verified before upstream admission. The daemon uses Zeroizing for
the secret and its encoded delivery. Wrong and replayed proofs fail.

The confined fixed bridge client now executes as Rust after the
existing Python/libseccomp confinement bootstrap. The daemon pins its
executable and checks that it is the same inode as the trusted fixture
supervisor, in addition to existing process/namespace attestation.
The native client checks PID 1, capability sets, NNP, seccomp and
loopback-only devices. It never selects an upstream destination.

The session owner retains the supervisor control pipe independently
of Tokio Child::wait (which otherwise closes stdin), owns the bridge
future, kills/reaps the supervisor on completion/error, and initiates
termination on future cancellation. The parent-death/PID namespace
chain terminates descendants. Real acceptance runs the exact reviewed
TLS observation and HTTP CONNECT exchange three times: revision
change, supervisor SIGKILL, and task abort. In each case the upstream
closes and the observed supervisor, wrapper, init and detached
descendant terminate. The previous authenticated relay and native
launcher acceptance scripts also pass.

Reproduce as the ordinary user from core:
```sh
cargo build --offline --locked -p roxiproxy-network-helper --example owned_bridge
ROXI_QA_OWNED_BRIDGE_BIN="$PWD/target/debug/examples/owned_bridge" \
  cargo test --offline --locked -p roxiproxy-daemon --lib \
  owned_namespace_bridge_real_native_transport_revocation -- --ignored --nocapture
```

Limits: this is a fixed Rust acceptance client, not a production
desktop executable launcher. Python/libseccomp confinement bootstrap
and trusted example executable remain. SO_PEERCRED and handshake
authenticate admission, not each subsequent writer or a transferred
descriptor. Same-UID hostile filesystem/IPC access and exact syscall
policy enforcement remain production gates. Cancellation initiates
asynchronous termination; normal/error returns reap the supervisor.
Persistent crash reconciliation was not part of this milestone and
is delivered for the isolated route fixture in RP-06B.04.
The fixture secret handshake does not encrypt payload bytes.
No production mutation IPC, live proxy credentials, or host network
changes. Production launch authorization remains gated on
RP-06B.03I.02C.03, and production host routing additionally requires a
production-specific backend and independently attested recovery beyond the
RP-06B.05 status-service integration. RP-06B.04 provides the isolated
fixture ownership journal and restart reconciliation.

## RP-06B.03I.02C.03 — native confinement and reviewed executable precondition

The integrated owned bridge now uses a Rust trampoline and Rust client
without executing the Python bootstrap. The supervisor generates a
fixed x86_64 classic BPF filter, stores it in a private temporary
directory, and retains it through confined readiness. The launcher
checks the filter bytes, mapped fixture context, parent-death signal
and inherited descriptor refusal. util-linux unshare/setpriv create
the PID/network namespace, drop capabilities, set no-new-privs, load
seccomp and exec the fixed Rust client. Other architectures fail
closed. The old idle/relay fixture paths are unchanged.

The filter rejects unexpected syscall architecture/x32, namespace
joins/creation, clone namespace flags, SCM_RIGHTS-capable message
syscalls, pidfd_getfd, process memory/tracing and selected alternate
async syscall paths. It allows AF_UNIX SOCK_STREAM client sockets
only and rejects socketpair and listening socket operations. The
native client verifies EPERM for IPv4 UDP socket creation, Unix
datagram/socketpair creation and actual sendmsg with SCM_RIGHTS and
recvmsg on the connected Unix socket. A native setsid descendant
inherits the filter. The real authenticated transport test verifies
revision change, supervisor SIGKILL and task cancellation close the
upstream and terminate the observed process tree.

pin_reviewed_executable requires explicit consent and an unchanged
preflight review before and after capture. A non-cloneable descriptor
pins the discovered ELF executable, and checks pathname and inode
metadata. Symlinks, scripts, special files, unrelated ownership,
set-ID or group/other-writable modes are refused. Observed process
image must match the pinned stamp. Tests cover stale review,
missing consent, replacement, unsafe modes, script, symlink and
different process image. This action never executes a desktop file
or creates a connection.

This milestone is PARTIAL for production execution. The filter is
a fixed-client denylist, not a complete sandbox. Unix stream connect
paths, other host filesystem/local IPC mechanisms and same-UID
adversarial mutation are not confined; pathname check/use and
in-place executable changes remain outside its guarantee. The
reviewed executable pin is a precondition, not an authorization
receipt, and is not yet bound to arbitrary-app exec. Existing
util-linux tools are dependencies; no generic app compatibility
claim. No production mutation IPC, live provider credentials or
host network changes. RP-06B.04 delivers the durable fixture journal
and restart recovery described below. RP-06B.05 integrates the root-only
status service; retain the production backend, independent authorization,
packaging and live host-recovery gates as separate P0 work.


## RP-06B.04 — Durable Ownership Journal & Restart Reconciliation

The route lifecycle now has an explicit durable entrypoint:
RouteLifecycle::open(backend, OwnershipJournal::open(private_dir)).
The volatile RouteLifecycle::new_volatile_for_tests constructor remains for in-memory
tests only. Production callers must use the durable entrypoint and a
backend that implements reconcile_after_restart; the trait default
returns an error so unsupported adapters fail closed.

The version-1 journal is a bounded, checksummed JSON snapshot. It
stores exact RouteSpec owner identity, kernel boot ID, net/user
namespace and cgroup device/inode identities, revision fence, route
generation, confirmed phase and next operation intent. It contains no proxy credentials. Per-slot
generation high-water marks survive expiry, release and restart.
Admission records are discarded on startup because no backend
operation is permitted before a receipt is applied.

Each backend side effect has a write-ahead intent persisted before
the operation. Journal replacement uses a same-directory temporary
file, mode 0600, file fsync, atomic rename and parent-directory fsync.
The private journal directory must already exist and be owned by the
effective UID with no group/other access. The journal and lock files
must be regular, single-link, same-UID 0600 files; symlinks and
hardlinks are rejected. A nonblocking exclusive flock permits one
controller. Oversized, unknown-version, malformed or checksum-invalid
state is rejected without touching kernel resources. An uncertain
write poisons the current writer; the previous durable intent is the
recovery source of truth.

On startup, pending admission-only entries are removed while their
generation reservation is retained. Every entry that may have crossed
the backend boundary is durably changed to RecoveryRequired before
reconciliation begins. On the same boot, the backend must independently
prove the old controller is gone, cgroup and net/user namespace identities
still match, and each kernel resource carries the exact generation's
ownership marker. A changed boot ID means the old kernel namespaces and
their namespace-local routes cannot survive; the fixture treats those
old resources as gone and does not touch resources in the new boot.
The Linux fixture uses nft table comments plus dedicated route
protocol/rule identities and exact route records. It blocks first,
removes only exact matching resources, and returns Blocked while the
containment guard remains. Released is returned
only when no owned resources remain and the scope is empty. Foreign or
ambiguous state aborts startup and remains journaled for manual or
subsequent safe reconciliation.

The actual kernel QA harness starts with a selected route, terminates
the helper process without graceful cleanup, starts a new helper using
the same journal, verifies route/rule withdrawal and continued blocking,
then releases the guard and admits the next generation. The same suite
covers a foreign same-name table, priority collision, missing route or
classifier, partial install rollback and dual-stack selected/direct
packet captures. This is fixture acceptance only: no production host
route backend or privileged service is activated by this milestone.
RP-06B.05 now wires the durable entrypoint into a root-only service mode
and connects the unprivileged daemon through a read-only root-peer health
probe. The service opens the journal before publishing its group-restricted
socket, refuses live/foreign endpoints, and removes only a verified stale
socket. Startup also verifies the root-owned helper executable and every
ancestor directory. A systemd unit template runs without Linux capabilities
and the installer can render it for one desktop UID/GID. The current production host
backend intentionally refuses all mutation and all non-empty recovery, so
the service does not claim host routing. Remaining acceptance: immutable
root-owned helper packaging and lifecycle, independent application/process
authorization, production-specific host resource attestation/recovery, and
real systemd restart/SIGKILL tests. See NETWORK_HELPER_SERVICE.md.


## RP-06B.06 — host recovery boundary and namespace-local quarantine

The root-only service now uses HostRecoveryBackend rather than a disabled
stub. It safely retires records from a different kernel boot for the exact
configured UID, preserving journal generation high-water marks. Same-boot
recovery checks a deterministic root-provisioned cgroup v2 scope and nsfs
anchor (device/inode, root-only ancestry, boot ID), rejects the controller
and PID 1 network namespaces, and independently verifies the live original
process generation, UID, cgroup membership and net/user namespace identity.
No mutation is authorized by a numeric PID or route ID alone.

The deny-only adapter enters the pinned namespace descriptor using a fixed
nsenter command, creates an exclusive generation-specific inet table with
input/output/forward policy-drop chains, and verifies its exact JSON shape.
Foreign and changed tables are preserved. No host routing table is modified
and no existing table is deleted by the adapter. Same-boot recovery remains
RecoveryRequired after quarantine because exact route withdrawal and empty
scope release are not implemented. The capability-free status service cannot
perform the kernel mutation and stops readiness on unresolved records.

Actual disposable-namespace QA verifies dual-stack ICMP/TCP/UDP exchanges
before and after quarantine, same-name foreign table refusal, idempotency,
guard tamper refusal, recreation and recovery through a pinned descriptor
after process exit. This is not a production route grant or proof against
arbitrary privileged mutation. The root-owned anchor provisioner, complete
selected-provider route backend, independent launch authorization, complete
egress containment and real root/systemd restart acceptance remain open.
See NETWORK_HELPER_SERVICE.md.

## RP-06B.06B — durable namespace provisioning foundation

Added the root-only inert ProvisionedNamespace library API, with an
exclusive checksummed provisioning ledger separate from the route
ownership journal. Durable generation reservation precedes resource
allocation, and cgroup v2 and pinned netns identities are written at
separate checkpoints before declaring Quarantined. A fixed capability-free
keeper with parent-death SIGKILL holds an initially disconnected namespace.
Only the exact newly created cgroup is used; no existing scope is adopted.
Release records intent, stops only the keeper, verifies empty membership
and removes the exact cgroup. Abandoned inert-scope recovery refuses
populated/replaced/unknown resources. The status service holds the ledger
lock and refuses incomplete same-boot provisions; prior-boot reservations
retire without mutating new-boot kernel state.

Two actual delegated cgroup/network namespace acceptance tests cover
creation, quarantine, explicit teardown, live foreign members, collision,
generation replay and supervisor SIGKILL with keeper death and exact
empty-scope recovery. Previous quarantine regression also passes. No
host network or installed plugin changed. No application or provider
route is admitted by this API. Durable bind-mounted namespace anchors,
reviewed application/relay binding and exact selected-provider route
activation/withdrawal/recovery remain RP-06B.06B.02 P0. See
NETWORK_HELPER_SERVICE.md for the lifecycle and constraints.

## RP-06B.06B.02 — provisioned selected-provider bridge

The existing authenticated fixed native bridge now reuses the actual
provisioned namespace and reserved cgroup. A launch gate holds the
wrapper until its membership is independently checked; the private
PID namespace and confined native fixture are created only after the
gate opens. The daemon pins the expected cgroup identity and checks the
wrapper and peer memberships before and during the destination-scoped
transport. Durable BridgeStarting/BridgeReady/BridgeRevoking records
fence launch replay and preserve unresolved intent after crash.
BridgeReady is preparation evidence, not provider authorization.

Actual selected native HTTP CONNECT and TLS observation acceptance with
a disposable proxy and target confirms revision-change, supervisor
SIGKILL, cancellation and cgroup-departure revocation, with upstream
closure, process-tree termination, and exact empty-scope reconciliation.
No host routing is enabled. The fixed client is not a reviewed arbitrary
desktop executable; durable namespace mount anchors, privileged
selected-route installation and full process authorization remain
RP-06B.06B.03 P0. See NETWORK_HELPER_SERVICE.md for reproduction.
