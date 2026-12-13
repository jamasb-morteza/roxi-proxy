# RP-06D.04 — Native Application Traffic Attribution & Telegram (P0)

2026-12-13, morteza-omarchi. Status: PARTIAL — independent Rust socket observations and live unauthenticated MTProto transport verified; physical route attribution and UI/managed lifecycle remain open.

## Native read-only observation

- Explicit root PID and Linux start ticks; same effective UID and network namespace only. Verify executable device/inode and namespace identity; recursively enumerate children using generation-ordered parent links.
- Join stable /proc/PID/fd socket inode ownership before/after bounded numeric iproute2 ss TCP/UDP snapshots, with kernel socket cookie and endpoints. Retain the same generation, executable identity and owners. Shared sockets are reported once, not multiplied by owner count.
- Two bounded samples (100–5000 ms requested delay) yield TCP socket bytes_sent and bytes_received deltas only for matching socket/owner identities; unavailable counters are null rather than zero. These counters are not wire-byte accounting or a measure of whole app throughput; short-lived, reparented, inaccessible, different-netns and externally shared descriptors may be missed. UDP endpoints are inventory only; no UDP byte delta asserted.
- SelectedLocalEndpoint means an exact TCP/UDP peer at the explicitly supplied IPv4 loopback port, not a proof of listener identity, proxy protocol, or egress. OtherLoopback, RemoteDestinationUnverified and Unconnected distinguish observable endpoints. A remote peer is NOT proof of direct physical egress. route_verified remains false.
- No privileged operations, network edits, session/credential reads, persistence, daemon mutations or release deployment.

## Telegram

Explicit consent and an active selected local SOCKS5 endpoint are required by the diagnostic workflow. The CLI connects only to 127.0.0.1 at the supplied port, never dials the destination directly or retries another provider. It uses the existing Rust SOCKS5 negotiation, then MTProto abridged req_pq_multi with a fresh random 128-bit nonce and bounded overall deadline. Validates unencrypted envelope length, server message ID parity, resPQ constructor, matching nonce, pq and fingerprint vector shape. Does not authenticate server keys, complete DH/auth key creation, send account data or inspect Telegram's tdata. Scope is unauthenticated native transport response only. Accepts an explicitly supplied IPv4 endpoint in the conservative 149.154.160.0/20 range on TCP 443; this is not a full DC registry or discovery mechanism.

References:
- https://core.telegram.org/mtproto/auth_key
- https://core.telegram.org/mtproto/samples-auth_key
- https://core.telegram.org/mtproto/mtproto-transports
- https://core.telegram.org/api/datacenter

## Live evidence

- Actual existing ChatGPT tree: 19 observable same-user processes including two bundled Codex descendants; 18 stable TCP sockets with both byte deltas in a 1451 ms observation. One Codex socket showed 64 TX and 56 RX bytes during that interval. Descendants include other tools such as SSH; their presence is not a guarantee of application network routing.
- Actual existing Telegram process: three stable TCP sockets, peers 149.154.167.91 and 149.154.167.92 on 443, 572 received bytes on one stable socket in a 1392 ms observation. None targeted the saved local proxy port. Since Whole Device TUN was already active, this is neither proof of physical bypass nor proof of TUN routing.
- Read-only installed legacy inventory resolved Telegram's existing selected running SOCKS5 listener at 127.0.0.1:50053. Native Rust CLI received a structurally valid resPQ with matching nonce from the explicitly chosen 149.154.167.91:443 in 281 ms. No account login, session data or route change.
- Real kernel TCP and connected UDP loopback integration tests; local simulated SOCKS/MTProto endpoint positive and rejection paths, invalid nonce/frame and consent/target validation. Fixtures do not certify live egress.
- Previous legacy HTTPS probe's whole-interface delta was incorrectly called routed_via_tun. Source now reports tun_activity_observed separately, keeps routed_via_tun false and downgrades old stored flags on read without mutating real history. This is a source-only correction pending controlled deployment.

## Regression results

- 335 Rust workspace tests passed, zero failed, 16 ignored (existing opt-in privileged/integration gates). Cargo fmt check and workspace Clippy with -D warnings passed, all locked/offline.
- 96 legacy Python tests passed, including conversion of historical routed_via_tun flags into shared activity evidence.

## Commands (repository core directory)

Build with cargo build -p roxiproxy-cli --locked --offline. Obtain PID/start ticks from the explicitly selected running app (Linux /proc/PID/stat field 22; account for parenthesized comm). Use the actual currently selected local proxy port, not a default guessed port.

    target/debug/roxiproxy --json application-traffic PID --start-ticks START --local-proxy-port PORT --interval-ms 1000
    target/debug/roxiproxy --json telegram-transport --local-proxy-port PORT --dc 149.154.167.91 --timeout-ms 8000 --consent

The supplied port is explicit diagnostic input, not a native-owned listener or stored profile binding. The installed legacy inventory was consulted separately for the live test.

## Follow-up kernel evidence

RP-06D.04B adds real private-namespace loopback/veth/TUN per-flow observation and child attribution, not production egress. See NATIVE_FLOW_EVIDENCE.md. The original host socket observations remain unverified for physical/TUN path.

## Remaining P0

- Managed application scope/namespace with verified listener identity, actual packet-path evidence correlated to socket tuples/cookies on physical and TUN interfaces, no privilege escalation or modification of live rules during development. Existing root helper production gates remain required.
- UDP byte accounting, detached/reparented children, renderer and authenticated Codex/Telegram app session acceptance, Telegram native proxy configuration integration and leak/kill-switch/failover tests.
- Native daemon/IPC and QML presentation, controlled deployment and actual app-only route enforcement. No live install or settings change in RP-06D.04.
