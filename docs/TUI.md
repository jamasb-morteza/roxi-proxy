# RoxiProxy — SSH-first interactive terminal client

Status: P3 backlog / deferred until Core, installer, Omarchy integration and provider/routing parity are stable. This specification applies only to RoxiProxy; it does not establish a shared TUI initiative or roadmap for other Roxi/Joolio projects.

Product intent: provide a polished, modern, full-screen terminal experience for managing RoxiProxy locally or on headless Linux servers over SSH. This is a real interactive client, not only a status command or a basic menu. It must not require a desktop session, display server, browser, GPU, GTK, Qt, X11 or Wayland.

Proposed stack: Ratatui + Crossterm + Tokio; confirm dependency versions, terminal compatibility and maintenance status at implementation time. Entry points: `roxiproxy tui` (full client) and `roxiproxy monitor` (monitoring view). Existing non-interactive CLI and JSON contracts remain unchanged. No separate daemon, duplicate business logic or direct provider execution from the TUI.

Priority rule: infrastructure and core safety/reliability work remain ahead of TUI. Do not start implementation or add TUI dependencies until the existing Core, installer, Omarchy integration and provider/routing parity gates are stable and the roadmap is explicitly reprioritized.

## Experience and visual direction

- Full-screen, responsive, multi-panel interface with clear visual hierarchy, compact information density, consistent spacing, useful color, readable tables, live status indicators and contextual key hints.
- Aim for the polish and usability of tools such as btop, k9s and lazygit without copying their product identity or assuming their exact layouts.
- Keyboard-first navigation, command palette, searchable lists, nested menus, forms, dialogs, confirmations, help and optional mouse support.
- Layout adapts to terminal resize and small terminal dimensions; provide a useful compact mode rather than overflowing or corrupting the screen.
- Keep a coherent RoxiProxy visual identity across all TUI screens: theme and palette, typography styles, panels, tables, status badges, progress indicators, sparklines/charts, selectors, forms, modals, notifications, command palette and footer/key-hint components.
- This design system is shared only inside the RoxiProxy TUI. It must not create cross-project dependencies or require other Roxi/Joolio projects to adopt it.
- Support true color, 256-color, basic 16-color and monochrome/NO_COLOR environments. Detect terminal capabilities and degrade gracefully.
- Do not require Nerd Fonts or private-use glyphs. Unicode box drawing and symbols may be used when supported, with a legible ASCII fallback.
- Support UTF-8 and RTL text where terminal behavior permits; verify cursor movement, selection and clipping, and provide safe fallback behavior for terminals that cannot render mixed-direction text reliably.
- Avoid excessive animation, flashing and unnecessary redraws. Respect terminal background/theme where possible and keep contrast/readability ahead of decoration.

## SSH and headless-server requirements

- SSH-first: the same full-screen client must work in a normal SSH session on a headless Linux server.
- No dependency on an interactive desktop, compositor, display server, desktop notification service or user GUI session.
- Do not assume local fonts, icons, clipboard integration, mouse support, GPU acceleration or a specific terminal emulator.
- Handle SSH disconnect, terminal hangup and process interruption safely. Restore terminal modes and cursor state on every exit path.
- TUI exit or SSH disconnect must never stop the RoxiProxy daemon or unrelated Core operations. Reconnecting must fetch a fresh authoritative snapshot and must not replay a mutation automatically.
- Detect non-TTY input/output and unsupported terminals. Do not launch a broken full-screen interface in pipes, cron, systemd services or CI; provide a clear hint to use normal CLI/JSON commands instead.
- Never emit ANSI escape sequences into redirected output or machine-readable JSON.

## Navigation and operations

- Overview: verified Core state, installed version, connection/engine/app summaries, health and throughput where measured.
- Connections: searchable, grouped, sortable list; create/edit/delete/duplicate/import; connect/disconnect/reconnect; single, group and all-connection probes; details, history, explicit speed test.
- Applications: discovery, add/remove, assign effective connection and mode, launch once/always/direct with explicit confirmation; application groups, priority and recovery alternatives.
- Routing: per-app/group/device controls, supported routing modes, rules, DNS and kill switch policies. Privileged actions only through authorized Core API.
- Engines: inspect capabilities, versions, running instances, status, resource metrics, start/stop/restart where supported; confirm impact on dependent apps.
- Subscriptions: add/edit/remove, refresh, import preview, transactional commit, error history.
- Logs & Events: live filtered redacted logs, events, errors, pause/follow and bounded history.
- Settings & Core: edit validated settings, inspect diagnostics, service start/stop/restart, signed update/repair/rollback through authorized lifecycle interface; confirm disruptive actions.
- Command palette, nested menus, forms, dialogs, keyboard navigation, optional mouse, search, help, resize-aware layout, theme and accessible status labels.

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
- RP-13.06 P3: logs, settings, command palette, shared in-project TUI components, visual polish, resize/theme/color fallbacks/accessibility, reconnect and integration acceptance. Extended analytics/quality scoring RP-12 remains P2.

## Acceptance

Real Core actions through versioned APIs, no duplicate domain logic; terminal/PTY integration, snapshots, keyboard and failure tests; no fake measurements; live network tests isolated and authorized; quit preserves daemon. Verify SSH use on a headless Linux host, small/resized terminals, true-color/256/16-color/monochrome modes, Unicode and ASCII fallback, no-Nerd-Font operation, non-TTY/NO_COLOR behavior, SSH disconnect/reconnect, and terminal restoration after normal exit, panic and signal interruption.

UI can be incrementally delivered once explicitly reprioritized after the main product is stable. Do not add TUI dependencies or start implementation now. Infrastructure remains the current priority.
