# RoxiProxy — interactive terminal client

Status: P3 backlog / deferred until Core, installer, Omarchy integration and provider/routing parity are stable. A first-class btop-inspired interactive client, not just a monitor.
Proposed stack: Ratatui + Crossterm + Tokio; confirm dependency and terminal compatibility at implementation. Entry point: roxiproxy tui (full client), roxiproxy monitor (opens monitoring view). Existing noninteractive CLI/JSON remains unchanged. No separate daemon or direct provider execution by the TUI.

## Navigation and operations

- Overview: verified Core state, installed version, connection/engine/app summaries, health and throughput where measured.
- Connections: searchable, grouped, sortable list; create/edit/delete/duplicate/import; connect/disconnect/reconnect; single, group and all-connection probes; details, history, explicit speed test.
- Applications: discovery, add/remove, assign effective connection and mode, launch once/always/direct with explicit confirmation; application groups, priority and recovery alternatives.
- Routing: per-app/group/device controls, supported routing modes, rules, DNS and kill switch policies. Privileged actions only through authorized Core API.
- Engines: inspect capabilities, versions, running instances, status, resource metrics, start/stop/restart where supported; confirm impact on dependent apps.
- Subscriptions: add/edit/remove, refresh, import preview, transactional commit, error history.
- Logs & Events: live filtered redacted logs, events, errors, pause/follow and bounded history.
- Settings & Core: edit validated settings, inspect diagnostics, service start/stop/restart, signed update/repair/rollback through authorized lifecycle interface; confirm disruptive actions.
- Command palette, nested menus, forms, dialogs, keyboard navigation, optional mouse, search, help, resize-aware layout, theme and accessible status labels. Support RTL text where terminal rendering permits; test Unicode and provide ASCII fallback.

## Monitoring

Per-connection latency timeline and true latency distribution histogram (count per bucket), sparklines, rolling min/median/p95/max, jitter and success rate with documented sampling window; failures/timeouts remain failures, not zero latency. Show last probe timestamp and stale/missing state.
Separate passive observed RX/TX throughput and byte counters from active download/upload benchmark results. Use exact connection and provider capability, never system-wide counters mislabelled as per-connection. Unavailable data displays N/A, not fabricated zero. Aggregate only non-overlapping counters. Detect counter reset and daemon restart.
Active speed tests explicitly initiated, with estimated traffic budget, duration/byte limits, cancellation, bounded concurrency and configured endpoint. Do not silently run periodic speed tests or send user credentials. Separate latency probes from bandwidth tests; never silently fall back to direct. Use authorized controlled test endpoints, record timestamp, units and method. Group/all latency tests and group speed tests have separate controls and resource limits.

## Architecture

Action + DTO everywhere; use shared versioned IPC actions, capability discovery and event subscriptions. Proposed client modules: actions/, dto/, handlers/, views/, widgets/, state/, adapters/ and models/ only when needed. Core owns domain actions, persistence, route selection, engine lifecycle, authorization, metrics and test execution. UI renders authoritative snapshots, sends typed requests and shows structured errors. No direct writes to Core config/db, no raw engine commands, no privileged shell from UI. Lifecycle calls that require starting a stopped daemon use shared bootstrap/service-management API rather than a second implementation.
Use bounded event subscriptions, reconnect with backoff and fresh snapshots after gaps/restarts, cancel owned operations, show disconnect/stale state; do not mark actions successful before acknowledgement. Restore terminal on exit/error; quit must not stop daemon. Keep selection by stable ID. Secret input masked, logs and errors redacted. Unsupported capabilities disabled with explanation, not fake operations.

## Delivery sequence

- RP-13.01 P3: interactive shell, navigation, Core status and lifecycle actions after RP-02.04; real IPC and terminal restoration tests.
- RP-13.02 P3: connection dashboard, CRUD and connect/disconnect/test actions after RP-04; real provider probe history and histogram, keyboard/mouse navigation.
- RP-13.03 P3: streaming throughput/counters and explicitly bounded active speed tests after RP-04F and relevant provider capabilities; exact-route tests, stale/missing data and cancellation.
- RP-13.04 P3: applications/groups, subscriptions/import, engines and recovery menus after RP-04/RP-05; dependency-safe controls.
- RP-13.05 P3: routing, DNS, kill switch and device actions after RP-06; privilege/confirmation and rollback tests.
- RP-13.06 P3: logs, settings, command palette, UI polish, resize/theme/accessibility, reconnect and integration acceptance. Extended analytics/quality scoring RP-12 remains P2.

Acceptance: real Core actions through versioned APIs, no duplicate domain logic; terminal/PTY integration, snapshots, keyboard and failure tests; no fake measurements; live network tests isolated and authorized; quit preserves daemon. UI can be incrementally delivered once explicitly reprioritized after the main product is stable. Do not add TUI dependencies or start implementation now. Current next task RP-02.04 remains unchanged.
