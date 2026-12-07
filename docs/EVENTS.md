# Event-driven IPC foundation — RP-01.07

Protocol 2 adds an authenticated subscription session. Protocol 1 remains unchanged and advertises ping only. New probe clients negotiate 1..2, select the server-selected supported version, and validate product, IDs and ping capability. The daemon selects v2 when supported; older v1 servers are still usable for ping. Event clients require v2 plus Events and Cancel capabilities.

## Wire contract
After hello (id 1, envelope version 0), subscribe with id 2 and envelope version 2:
```json
{"id":2,"version":2,"body":{"method":"subscribe"}}
{"id":2,"body":{"kind":"subscribed","snapshot":{"schema_version":1,"sequence":5,"phase":"ready","active_sessions":1}}}
{"id":2,"body":{"kind":"event","event":{"schema_version":1,"sequence":6,"phase":"ready","active_sessions":2}}}
{"id":3,"version":2,"body":{"method":"cancel","target_id":2}}
{"id":3,"body":{"kind":"cancelled","target_id":2}}
```
Only current real daemon phase (ready/stopping) and tracked active IPC session count are published. The count includes the subscriber itself and accepted sessions until their task is reaped. The snapshot and receiver are registered atomically relative to publication. Each change increments sequence within one daemon lifetime. No persisted event history or cross-restart sequence guarantee. On reconnect, replace state from a fresh snapshot; do not infer missing history.

A subscription occupies one of 32 total sessions, with a separate cap of 8 subscribers and a 64-event broadcast buffer. Subscription lease: 300 seconds; each frame write is bounded by the configured IPC timeout. A lagged subscriber receives EVENT_GAP if the transport is still writable, then closes; a blocked or broken transport is closed on error/timeout. The client must resubscribe and refresh. SUBSCRIPTION_LIMIT and LEASE_EXPIRED are explicit errors. Stopping is a terminal event, subject to transport delivery and the daemon's shutdown grace period.

Cancellation targets the active subscription on the same connection only; IDs must be valid and distinct from hello/subscription IDs. Cancel acknowledgement ends the subscription, releases its slot and closes the stream. Invalid cancellation terminates the session with INVALID_REQUEST; no unrelated operation is affected. Read futures are kept alive across concurrent outbound events to avoid partial-frame corruption. Client next_event drops the stream on timeout, frame failure, gap or cancellation of the future; reconnect obtains a new snapshot.

## Clients
Rust EventClient provides subscribe, snapshot, next_event, cancel and explicit reconnect. CLI:
- roxiproxy events --json (one snapshot and explicit cancel)
- roxiproxy events --count 3 --wait-ms 5000 --json (bounded collection, including snapshot)
The CLI returns one JSON envelope, not an endless NDJSON stream. Count 1..64, collection wait 100..30000 ms, plus configured handshake/cancel deadlines. A timeout is a structured failure, not a synthetic event. Real-time streaming is available through the IPC client API. Automatic reconnect/backoff and UI integration belong to client work; no replay.

## Evidence and gate
72/72 Rust tests pass (58 prior + 14: two event-bus unit tests, eight IPC contract tests, two independent daemon process tests and two CLI tests). Includes v1 compatibility, v2 negotiation, explicit cancellation, fragmented cancellation interleaved with events, wrong target, subscriber limit and slot release, overflow EVENT_GAP on wire, reconnect after timeout and SIGKILL, and graceful stopping event. Separate CLI and daemon binaries in isolated HOME/XDG_RUNTIME_DIR: protocol 2 with ping/events/cancel; snapshot sequence 5; collected actual session changes at sequences 7/8/9 with counts 1/2/1; cancellation acknowledged; SIGTERM cleanup verified. Offline locked build/test, strict Clippy and format check passed.

Foundation gate passes for the Linux development baseline. Remaining scope: five-minute lease expiry not exercised end-to-end, separate-UID auth rejection not independently tested, Windows transport, durable event replay, automatic UI reconnection, and cancellation of future domain operations (provider connect, probe, import etc.) as they are implemented. No fake domain events are emitted. Package verification, service installation and live routing remain future stages. No installed plugin, real user config or network changes.
