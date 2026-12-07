# RP-04C.04B.02A — internal native diagnostic session ownership

Development slice of native session integration. This is not a persistent
proxy listener, public connection start, or application route authorization.

## Ownership and resource policy
The existing Supervisor owns a separate internal NativeSession table. A
prepared session captures validated Native SOCKS5/HTTP/HTTPS profile metadata,
exact nonzero revision, opaque vault credential and random incarnation. The
read-only prepare_saved_native action checks consent and admission before
storage access, checks the exact revision and decrypts only its credential.
Missing database is not created. Preparing does not perform network I/O.
Profile changes do not silently rebind an already captured session.

Native sessions share the existing 16-slot supervisor cap and instance-ID
namespace with child-based engines. Up to four concurrent diagnostic probes
per native session and 32 across that supervisor; immediate admission failure
when full, no unbounded wait queue. These are development defaults, not
configured by public clients. Probe leases retain the captured credential and
global permit for the operation duration. Stop atomically removes the stored
profile/credential, signals cancellation, rejects further admission and keeps
a draining slot until all actual leases have been released. Drop/abort releases
the credential reference and permit before decreasing the active count.
Stop checks the full native identity; reusing an ID changes incarnation.
Supervisor shutdown revokes sessions and tick removes drained entries.
Dropping the supervisor revokes retained handles too. No persistence or
automatic reconnect after daemon restart.

## Probe and readiness boundary
The internal NativeSession::probe action delegates to the existing one-shot
Native HTTPS probe, using the captured profile, explicit consent and bounded
100ms..30s deadline. A cancellation-biased select discards an in-flight
diagnostic future on stop. DNS work already delegated to system resolvers
may finish independently; no general cancellation guarantee for OS work.
Any returned probe report is an observation scoped to that exact diagnostic
identity and destination, not a persistent route claim. A concurrent stop
after completion does not retroactively revoke a returned historical report.
The session DTO reports Prepared or Draining, active probe count,
listener_observed=false and route_authorized=false. No raw stream or public
listener is exposed. No credentials in inventory. These sessions are internal
and do not alter IPC v1-v5, CLI or QML contracts. Current saved profile and
observation reconciliation remains a separate future gate.

## Evidence
205 regular Rust tests passed on final locked offline workspace run, zero
failed, 11 ignored. Six new tests cover per-session/global permits, cancellation
and drain accounting with inert futures, caller task abort, consent/deadline/
stopped pre-network rejection, shared child/native capacity and identity
namespace, exact incarnation stop, shutdown and retained handle revocation,
read-only saved profile lookup, stale revision, invalid credential and no
store initialization. No new positive probe traffic or external route test
was performed. Existing native connector tests are unchanged; they are not
evidence of a persistent session listener. Initial full regression reproduced
the previously intermittent crash_withdraws_endpoint_restarts_once_then_stops
Lease failure at the generic start unwrap; isolated test and second full
workspace run passed. Root cause remains unresolved; no assertions weakened.
Strict Clippy, locked offline build, formatting and git diff check passed.
Debug daemon 71,759,704 bytes still exceeds existing signed Core artifact
cap; release packaging remains RP-08.

## Remaining
Persistent native listener and app-facing sessions, public start, real
route/readiness acceptance and authorization, credential import and UI,
Xray and earlier blocked external route tests remain open. No active plugin
deployment, production profile access, or host network changes. RP-04C.04B
and RP-04C.04B.02 remain PARTIAL.

Subsequent stabilization fixed a deterministic flock open-description lifetime race (historical underlying code unavailable), passed 20 parallel Supervisor suites and 206 regular tests, reduced debug Daemon to 9,326,200 bytes, reran existing real Native and SSH local route fixtures, and deployed the additive native panel to the installed legacy plugin. See STABILIZATION_2026_12_07.md. Public start and persistent endpoint remain open.

RP-04C.04B.02B.01 adds an internal destination-scoped authenticated loopback listener to prepared sessions, actual local HTTP upstream byte-relay acceptance, shared probe/relay budget and listener-generation HTTPS diagnostic. It does not publish an app-facing endpoint or authorize routes. See NATIVE_LISTENER.md.

RP-04C.04B.02B.02 adds actual scoped listener TLS acceptance for all Native upstream protocols with disposable test CA, monotonic health observations, and IPC v6 / CLI / QML diagnostic preparation, probe and stop. App-facing route authorization remains open. See NATIVE_DIAGNOSTICS.md.
