# RP-04C.04B.01 — profile-bound lifecycle observation and exact stop

Partial development slice. Public connection activation, persistent native
sessions and route readiness remain unimplemented; RP-04C.03 route acceptance
is still outstanding.

## Domain and ownership
Each supervisor instance receives a cryptographically random 128-bit
incarnation before child spawn. It remains stable for the logical instance
through controlled child restarts and changes when an ID is reused. Typed SSH
and external launch specs capture profile ID, nonzero revision and protocol;
trusted generic test plans may remain unbound. The supervisor stores this
immutable binding with the instance snapshot. No automatic rebind to updated
or deleted profiles, persistence across daemon restart, credential export,
or assertion that a captured revision is still current in storage.
Exact stop checks instance ID, incarnation, profile ID and revision together
under the supervisor lock. Missing instances and identity mismatches are
distinct errors. This protects the new v5 API against stale stop requests;
the legacy v3 ID-only stop remains unchanged for compatibility.

## IPC and CLI
IPC v5 advertises Ping and ConnectionLifecycle; previous protocol contracts
are preserved. ListConnections returns at most 16 profile-bound instances
with identity, engine, protocol, version, phase, listener_observed,
route_verified=false and restart count. Unbound generic instances remain
visible through the v3 inventory only. No endpoint, PID, secret or routing
authorization is exported by the v5 DTO. Client rejects malformed identities,
duplicate instance/incarnation IDs, unknown engine/protocol combinations,
inconsistent listener state and any positive route claim. Observation is a
snapshot of supervisor state, not independent proof of current connectivity.
StopConnection requires explicit consent on the wire and the exact identity.
A matching acknowledgment means stop accepted, not process exit; query again
to observe removal. No public StartConnection method in this slice.

    roxiproxy connections --json
    roxiproxy stop-connection INSTANCE_ID --incarnation INCARNATION --profile-id PROFILE_ID --revision REVISION --consent --json

## Omarchy
Core tab source includes a separate ConnectionInventory component and bridge
alongside saved profiles. Manual refresh shows profile ID/revision, engine,
protocol, version, lifecycle phase and restart count, clearly separating
listener observation from unverified route. Stop confirmation uses only the
observed identity. After a stop result (even failure), read a fresh inventory
while permitted; display whether the previous identity is no longer listed or
still awaits exit, not a fabricated disconnect success. No automatic polling,
route activation, or changes to the installed legacy plugin. The fixed CLI
path is the same trusted local entrypoint used by profile inventory.

## Evidence
199 regular Rust tests passed (196 previous + 3), zero failed; 11 opt-in/helper
tests ignored. New tests: profile-bound inert supervised process, revision
mismatch and stale incarnation after ID reuse, actual same-UID Unix IPC list
and exact stop of that owned process, real daemon v5 empty inventory and
consent/version checks, CLI consent/identity validation and legacy refusal.
Existing restart test additionally confirms stable logical incarnation.
Three new QML scenarios passed: actual CLI/daemon empty lifecycle inventory,
controlled populated fixture with consent and independent stop recheck,
rejection of false route readiness. Three profile-inventory and ten CoreBridge
regressions passed. QML populated stop test is a controlled fixture, not a live
proxy session. Locked offline build, strict Clippy, formatting, manifest
validation, ConnectionBridge qmllint and git diff check passed.

Debug CLI 65,836,536 bytes; debug daemon 70,686,072 bytes exceeds the existing
64 MiB (67,108,864 bytes) signed Core artifact limit. A disposable strip-debug
copy measured 9,023,624 bytes and was removed. Original binaries and cap were
unchanged; release packaging and actual signed optimized artifact acceptance
remain RP-08. No production artifact was built, installed or signed.

Reproduce:
    cd core && cargo test --workspace --locked --offline && cd ..
    python3 omarchy-plugin/tests/native/test_connection_inventory.py
    python3 omarchy-plugin/tests/native/test_profile_inventory.py
    python3 omarchy-plugin/tests/native/test_bridge.py

## Remaining
RP-04C.04B remains PARTIAL. Native persistent sessions, public start,
exact-route health and capability authorization, current profile revision
reconciliation and real populated GUI acceptance are still open. Earlier
blocked route acceptance was not retried. Xray remains unverified. No real
user profile reads, host routing changes or installed plugin deployment.

RP-04C.04B.02A introduces internal native diagnostic session ownership, shared admission capacity, bounded cancellable probe leases and drain/stop semantics. No public activation or persistent endpoint; see NATIVE_SESSION_LIFECYCLE.md.

RP-04C.04B.02B.02 adds actual scoped listener TLS acceptance for all Native upstream protocols with disposable test CA, monotonic health observations, and IPC v6 / CLI / QML diagnostic preparation, probe and stop. App-facing route authorization remains open. See NATIVE_DIAGNOSTICS.md.
