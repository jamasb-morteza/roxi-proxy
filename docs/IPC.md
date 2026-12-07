# IPC contract — RP-01.04

Protocol versions 1 and 2. Version 1 contract below is preserved; version 2 event extensions are in EVENTS.md. Unix domain stream transport (Linux tested). A four-byte unsigned big-endian size prefixes one UTF-8 JSON object; accepted body sizes 1..65536 bytes. Reads are bounded before allocation. Each probe has an overall deadline including connection, handshake and ping; server has an overall session deadline. No TCP listener.

Handshake:
```json
{"id":1,"version":0,"body":{"method":"hello","min_version":1,"max_version":1}}
{"id":1,"body":{"kind":"hello","version":1,"product":"RoxiProxy","core_version":"0.1.0","capabilities":["ping"]}}
{"id":2,"version":1,"body":{"method":"ping"}}
{"id":2,"body":{"kind":"pong"}}
```

A session currently serves exactly one hello and one ping. IDs are nonzero and distinct within a session; clients verify response correlation, product, selected version and advertised ping capability. Hello uses envelope version 0 to bootstrap negotiation, and subsequent requests use the negotiated version. Unsupported ranges return INCOMPATIBLE_VERSION; wrong ordering returns HANDSHAKE_REQUIRED; invalid recognized requests return INVALID_REQUEST. Unparseable/oversized frames abort without echoing input. Timeout, I/O, invalid JSON, unexpected response and unauthorized peer have typed local errors.

Kernel Unix peer credentials must match the effective UID on both endpoints. This is same-user authorization, not protection against hostile processes already running under that UID. Listener path/owner/mode checks, stale socket cleanup, single-instance lock, bounded accept concurrency and graceful service shutdown were implemented in RP-01.05; see DAEMON.md. Tests use temporary sockets, not the live user runtime. Cross-UID denial is implemented but not exercised with a separate UID in this environment.

Version 1 advertises only ping. Version 2 additionally advertises events and subscription cancellation, see EVENTS.md. These prove IPC and daemon status, not provider, routing or internet health. Domain event emitters and domain operation cancellation ship with their domains. Named pipe support is future Windows work. CLI doctor checks real IPC health (DISCOVERY.md).

## Evidence
38 Rust tests pass: 23 preexisting + 2 negotiation unit tests + 13 Unix IPC integration tests. Actual UnixListener/UnixStream and socket pairs in temporary test directories; no mock results represented as live internet tests. Tested incompatible versions, missing handshake, duplicate IDs, wrong version/product/response ID, malformed JSON, oversize/empty frames, truncated frame timeout, disconnected/missing socket and overall deadline. Offline locked test, Clippy -D warnings, cargo fmt --check passed.
