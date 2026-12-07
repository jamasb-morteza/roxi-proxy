# RP-04C.04B.02B.01 — scoped native diagnostic listener

Implemented a persistent internal listener for one explicitly approved
diagnostic destination. This is not a public application proxy or a route
authorization. Public StartConnection, general application routing and
positive TLS acceptance of this exact listener remain open.

## Ownership and security

NativeSession::start_listener requires consent and a live prepared session.
Bind 127.0.0.1:0 directly and retain the actual TcpListener; no port release
and rebind gap. At most one listener per session, a random 128-bit listener
generation and independent random 256-bit local password (hex-encoded).
The access DTO is in-process only, does not implement serde and redacts its
credential through the existing opaque Credential Debug implementation.
The local credential is independent of the upstream vault credential.
Only SOCKS5 username/password authentication and CONNECT for the exact
approved Destination are accepted. No unauthenticated method, BIND, UDP,
direct fallback or independent destination DNS resolution. Canonicalize IP
spelling at admission; domain matching is exact. Password verification uses
HMAC verification; the bounded input buffer is zeroized. This is loopback
authentication, not TLS on the local SOCKS transport or isolation from
malicious same-UID/root processes. No token in logs, config or IPC.

The relay uses the captured, already validated NativeConnector and upstream
credential. A CONNECT success reply follows actual upstream negotiation,
not just local accept. Shared per-session four-operation and global
32-operation budgets cover both probes and relay clients; no unbounded
application admission queue. Handshake and upstream negotiation share a
five-second timeout, relay lifetime is limited to 60 seconds. These are
diagnostic defaults chosen for this slice, not application tunnel limits.
Stop synchronously withdraws the endpoint, revokes new admissions and signals
cancellation; the listener task closes the socket, aborts and joins clients.
A draining slot is retained until listener guard and all actual probe/relay
leases release. The supervisor's 16-session shared limit and identity-fenced
stop are unchanged. Daemon shutdown/drop revokes retained handles too.
Unexpected listener exit clears observation; no automatic restart or rebind.

## Exact endpoint observation

NativeSession::probe_listener calls the existing authenticated HTTPS probe
through a synthetic native SOCKS5 profile for this listener, with the
ephemeral local credential. It checks session identity, endpoint and listener
generation before/after probing. The standard WebPKI trust path remains
mandatory; no insecure certificate bypass or new production trust roots.
The typed NativeListenerProbe contains identity, listener generation,
endpoint and historical HTTPS observation. The embedded protocol refers to
the local SOCKS5 hop, not the upstream protocol. Route authorization is always
false. A successful scoped observation does not authorize a different
destination, profile revision, listener generation or application route.
No general-purpose readiness cache, persistent health state or new IPC method.
The caller can separately use the existing direct upstream diagnostic probe.

## Evidence

207 regular Rust tests passed, zero failed, 11 default-ignored, full locked
offline workspace. The new actual loopback integration test passed ten
consecutive runs and final workspace regression. It verifies:
- Explicit consent, loopback bind and duplicate listener refusal.
- Unauthenticated method, wrong password and out-of-scope destination
  rejected before contacting upstream.
- Four unfinished handshakes admitted; fifth closed without upstream contact.
- Two real byte relays through the same local listener, authenticated HTTP
  CONNECT upstream and a distinct local echo server.
- HTTPS probe through that listener correctly rejects the non-TLS echo
  target, despite working byte relay; route_authorized remains false.
- Upstream HTTP 407 refuses the local CONNECT; no direct fallback.
- Exact stop interrupts a live stream, removes listener and drains the slot;
  retained access cannot restart or probe a stopped session.

The positive relay fixture tests HTTP upstream only; the existing native
SOCKS5/HTTPS connector acceptance is not evidence of those protocols through
the new listener. Positive WebPKI TLS acceptance through the exact listener
is not established. All new traffic was local fixture traffic; no previously
blocked external route test was retried. Strict Clippy, locked offline build,
format and git diff check passed. Compact debug daemon measured 9,327,952
bytes; unchanged 64 MiB cap. No live plugin, service, network or profile
changes; the previously deployed UI remains installed.

Reproduce:
    cd core
    cargo test --locked --offline -p roxiproxy-daemon --test native_listener -- --nocapture
    cargo test --workspace --locked --offline

## Remaining

Public activation and authenticated endpoint provisioning, app-facing
persistent sessions with appropriate resource policy, positive exact-listener
TLS acceptance, general route authorization/revision reconciliation,
sing-box/Xray end-to-end acceptance and official Core signing/distribution
remain open. RP-04C.04B.02B and RP-04C remain PARTIAL.

RP-04C.04B.02B.02 adds actual scoped listener TLS acceptance for all Native upstream protocols with disposable test CA, monotonic health observations, and IPC v6 / CLI / QML diagnostic preparation, probe and stop. App-facing route authorization remains open. See NATIVE_DIAGNOSTICS.md.
