# RP-04C.04B.02B.02 — exact-listener TLS acceptance and public diagnostics

Native diagnostic activation, observation and termination are now available
through a separate IPC v6, CLI and Omarchy source panel. This is deliberately
not a general application proxy activation API.

## Exact scoped readiness

A NativeSession retains the immutable private listener access handle for
its current generation. It is not serialized or exposed to the CLI.
One observation at a time for that listener; an admitted new probe
invalidates the prior observation. An RAII guard clears an abandoned
observation, without disturbing another generation. A fresh observation
contains only HTTP status, measured latency, monotonic age and a sanitized
error code. States are Unchecked, Checking, Passed, Failed and Expired.
TLS identity and 2xx HTTP status are required for Passed. A 403 with valid
TLS is Failed, and a transport or TLS error has no fabricated status or
latency. At 60 seconds the observation becomes Expired; this is a development
default and no authorization lease. Stop and listener exit synchronously
withdraw the access and observation. Results remain bound to the captured
profile/revision, incarnation, scoped destination and listener generation.
A profile edit does not rebind the captured session. General application
route_authorized is always false.

The native connector uses the same default WebPKI verification and the
same tunnel/probe implementation. The qa-fixtures Cargo feature enables
explicit disposable CA certificate injection with ordinary chain and
hostname checks. The daemon enables it only as a development dependency;
the normal dependency feature graph was checked and does not include it.
No runtime CA override, new system trust roots, or certificate bypass.

## Public IPC and CLI

v6 advertises NativeDiagnostics only alongside Ping; older v1-v5
negotiation and methods are unchanged. Public operations:
- ListNativeDiagnostics: bounded inventory, at most 16 sessions, protocol,
  identity, explicit diagnostic target, draining/listener observation,
  bounded counts and health. No upstream address, local endpoint, PID,
  authentication token, vault credential or raw process output.
- StartNativeDiagnostic: caller-supplied instance ID, saved profile ID,
  exact revision, validated target host/port and consent. Read-only
  credential capture through existing repository, bounded blocking worker.
  A scoped authenticated local listener is actually bound. No automatic
  upstream contact or application routing. The initial result is Unchecked.
- ProbeNativeDiagnostic: explicit consent and exact current identity.
  Admit the bounded operation before replying ProbeAccepted; the session's
  cancellation and resource leases own the five-second observation task.
  Query inventory for the real result; acceptance is not connectivity.
- StopNativeDiagnostic: explicit consent and exact identity; revoke and
  drain. The acknowledgment is not confirmation of socket/stream teardown.
  Refresh to confirm removal. If an IPC response is lost, inspect the
  inventory using the supplied instance ID rather than blindly retrying.

All operations use the existing same-UID Unix IPC transport. Duplicate IDs,
stale revision/incarnation, capacity and missing profiles are rejected.
Startup cancellation before successful bind revokes the prepared session.
No new database or persisted session/health history is created. As before,
a captured older profile revision remains a historical observation, not
evidence of the current stored revision. Native relay limits remain 4
per-session / 32 global operations, shared 16-session capacity, 5-second
handshake/probe and 60-second relay lifetime. Errors crossing the local
SOCKS handshake may collapse upstream negotiation errors to PROXY_REJECTED;
there is no claim of precise upstream error attribution.

Commands (use actual saved IDs; no production traffic was exercised):

    roxiproxy native-diagnostic list --json
    roxiproxy native-diagnostic start INSTANCE_ID --profile-id PROFILE_ID --revision REVISION --host HOST --port 443 --consent --json
    roxiproxy native-diagnostic probe INSTANCE_ID --incarnation INCARNATION --profile-id PROFILE_ID --revision REVISION --consent --json
    roxiproxy native-diagnostic stop INSTANCE_ID --incarnation INCARNATION --profile-id PROFILE_ID --revision REVISION --consent --json

## Native panel

CoreStatus source includes NativeDiagnostics view, NativeDiagnosticBridge,
strict DTO and fixed CLI argument action. Native profiles on the loaded
inventory page can be chosen for one explicit destination. UI uses the
profile ID as the instance ID (one UI-prepared diagnostic per profile;
CLI may choose another ID); initial UI target input accepts DNS/IPv4, CLI
also supports IPv6. Inline explicit confirmation for start/probe/stop.
Mutations followed by an independent list refresh. Results are labeled
as the observation at the last refresh, not continuously live health.
No automatic probing or traffic authorization. Older Core fails closed.
New UI source not deployed over the active legacy plugin in this
development stage; official trusted Core package still unavailable.

## Evidence

213 regular Rust tests passed (207 previous + 6), zero failed, 11 ignored
on final locked offline workspace run. Strict Clippy, build, format and
git diff check passed. Six added tests:
- Real local exact listener TLS chain + hostname validation through each of
  Native SOCKS5, HTTP CONNECT and HTTPS CONNECT upstream, with disposable
  CA, real HTTP 403 then 204; failure and success health, duplicate probe
  refusal, observation cancellation and stop.
- Real local untrusted destination certificate rejection by the default
  public WebPKI policy.
- Monotonic expiry and 2xx requirement test.
- Real daemon IPC v6 start, no upstream traffic at preparation, exact
  saved revision and consent, checking and actual upstream refusal, no
  direct fallback, duplicate/stale identity refusal, stop during actual
  in-flight probe, draining and unchanged database.
- CLI consent/invalid target and old-daemon negotiation refusal.
- Wire DTO rejects false route authorization, stale passed state,
  inconsistent HTTP status and unrecognized error output.
The positive TLS tests use the in-process session with the test-only CA;
the real daemon v6 test exercises actual negative route observations
under normal roots, not a public-trust positive network test.
No earlier blocked external-route test retried.

19 QML scenarios passed: three new diagnostics (actual CLI/daemon empty
inventory, controlled populated mutation fixture with independent reads,
rejected forged route authorization), ten prior CoreBridge, three profile
inventory and three connection inventory. An initial syntax error in the
new test shell was corrected; final acceptance passed. Populated QML
success uses synthetic fixture replies, not a real positive daemon probe.
Manifest validation and NativeDiagnosticBridge qmllint passed.
Normal dependency graph excludes qa-fixtures. Debug artifact sizes:
CLI 16,901,656 B, daemon 15,160,296 B, bootstrap 18,055,264 B; all fit the
unchanged 64 MiB individual Core size cap.

Reproduce:
    cd core
    cargo test --workspace --locked --offline
    cargo test --locked --offline -p roxiproxy-daemon --lib exact_listener -- --nocapture
    cargo test --locked --offline -p roxiproxy-daemon --test lifecycle real_daemon_native_diagnostics_start_probe_stop_and_reuse -- --nocapture
    cd ..
    python3 omarchy-plugin/tests/native/test_native_diagnostics.py

## Remaining

Public app-facing persistent endpoint provisioning and exact route
authorization/revision reconciliation remain open. No actual general
application routing, public-trust internet acceptance, or external-engine
per-protocol acceptance claimed. Xray and official Core signing/distribution
remain outstanding. No live plugin, production profile, system service or
network settings modified. RP-04C remains PARTIAL.
