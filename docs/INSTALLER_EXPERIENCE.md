# Installer Experience — shared visual specification (P0)

User requirement: Core, plugin and optional engine installation must feel polished, visually engaging and informative in both native graphical UI and terminal. A plain spinner, raw command output or an unstyled progress bar is insufficient. Apply the same experience to updates, repair, rollback and recovery where applicable. This is a release acceptance requirement, not the deferred general-purpose TUI.

## Shared architecture and event contract

- One Rust application-level operation/event contract, consumed by QML, CLI and future GPUI/desktop clients. Actions perform work; DTOs expose versioned, bounded, sanitized snapshots/events. Renderers never implement installation logic or launch arbitrary shell.
- Each operation has an ID, kind, component identity, requested and actual version, source, phase, sequence, timestamps, state, optional measured byte count/total, optional measured rate and ETA, and stable error codes. Distinguish download, verification, staging, publication, starting, readiness and final confirmation. Report only relevant phases for the chosen operation; skipped/reused items are explicitly different from successful completion.
- Overall progress may show completed phase count, not a fictional percentage or estimated duration. Use determinate transfer progress only for known totals and measured bytes; unknown sizes and verification/service waits have indeterminate animation. Smooth rendering may interpolate only within observed progress, never run ahead of reality. Verify version and authenticated IPC before showing Core ready; engine readiness requires actual adapter checks; plugin success requires registry/host acceptance as applicable.
- Real byte totals, speed and ETA are optional and clearly unavailable when not measurable. Do not equate download completion with successful installation. Multiple optional component downloads may have their own progress rows and aggregate only comparable known totals.
- Provide bounded persistent operation history and reconnectable observation; use existing locks, signed artifact verification, journal/recovery and explicit consent. No secrets, connection URI credentials, authorization headers, private key material or arbitrary subprocess output in logs. Sanitize terminal escape sequences and control characters, constrain length and retention, and avoid using log text as QML markup.
- A cancel action is offered only where the backend guarantees a safe interruption. Once activation begins, show a non-cancellable phase or a supported rollback/recovery path. Closing the panel is not cancellation; a future detached operation worker requires explicit implementation and acceptance.

## Visual language

- Brand header with RoxiProxy/component icon, operation title, version, architecture/source and a compact trust indicator; consistent Omarchy theme tokens, dark/light support, restrained accent color and readable contrast. Reuse component geometry, typography, spacing and motion across the Core, Plugin and Engine installer.
- Prominent rounded progress track; subtle animated moving highlight for unknown totals, smooth observed-progress transition for known totals, stage timeline with distinct pending/running/succeeded/skipped/failed/recovering icons, and elapsed time. No flashy full-screen blocking animation, excessive gradients or constant repaint.
- Show a concise current task and real byte count, total, transfer speed and ETA if available. A secondary phase/operation summary must identify files verified, installed and service/host ready separately. Successful completion gets a calm success state with version/source/readiness and appropriate next action. Failure gets a clear reason, recovery guidance and actual available actions.
- Respect reduced motion, narrow panels, keyboard/focus navigation, screen-readable status and RTL/localization; color is never the only status signal.
- Engine Manager tiles keep per-engine progress visible without changing layout. Selecting a tile opens the shared detailed installer surface. Show existing system/external ownership and reuse distinctly; no engine is downloaded or enabled by default.

## Graphical installer (QML / future GPUI)

Default is a compact installation card/timeline, with an expandable **View logs** drawer that does not obscure the main progress area. Provide Pause auto-scroll / Resume, timestamp and severity filters, search, copy sanitized diagnostics, and a bounded scrollback. Show log count and last event; follow newest entries by default only while user is at bottom. Preserve the operation state while closing/reopening a panel; on a fresh process query actual backend status rather than inventing history. Future GPUI and native desktop integrations consume the same event contract, without requiring identical widget technology.

## Terminal installer

- Human interactive TTY default: branded header, component/version/source, smooth progress bars and spinners, phase timeline, real transfer rate/ETA and compact final summary. Candidate lightweight Rust libraries: indicatif for progress and console for styling/terminal capabilities; evaluate cached/compatible pinned versions at implementation time. Ratatui + Crossterm is an optional rich install-session/Log Viewer presentation; do not make the entire RP-13 TUI a prerequisite. No Python/npm dependency in the shipped installer.
- Optional expandable log view in an interactive terminal, with keyboard navigation, follow/pause, severity filtering, search, copy/export sanitized diagnostics. A non-interactive --verbose/--logs equivalent streams safe timestamped lines; no hidden errors. Exact CLI flags are to be finalized with existing JSON compatibility.
- Preserve machine-readable JSON/NDJSON interfaces, separate human rendering from transport, avoid ANSI/control sequences in non-TTY output, support NO_COLOR, TERM=dumb, narrow terminals and predictable exit codes. Restore cursor/screen on interruption. Never change the existing Bootstrap stdout JSON contract used by QML.
- Plugin installation through a native host command such as omarchy plugin add is partly owned by that host; do not claim control of its cloning/output. Provide the polished RoxiProxy-owned install/update/repair portion and evaluate an optional first-party terminal entrypoint which delegates to the supported host CLI without altering it. Preserve one-command standard plugin installation compatibility and distinguish host-managed phases when exact progress is unavailable.

## Delivery and acceptance

- RP-03.UX01 (P0): improve existing QML Core installation/maintenance presentation, reusable progress card/timeline and safe expandable log viewer; retain current fixed argv and real IPC checks.
- RP-04B (P0): same visual components for optional Engine Tiles and detailed installation, with actual acquisition telemetry and safe dependency handling.
- RP-08.UX01 (P0 release gate): polished terminal installer for Core and supported Plugin/Engine operations, shared typed progress/diagnostics contract, TTY/non-TTY and machine JSON regression; real plugin distribution integration.
- RP-09: port the same presentation contract to GPUI and future GNOME/KDE integrations when implemented.
- Acceptance: screenshots/visual review at narrow/wide and dark/light sizes, reduced motion and keyboard test, actual signed offline installation and real online transfer where available, unknown-size transfer, skipped/reused Core, failure/recovery, panel reopening, safe cancellation boundaries, sanitized log filters/export, narrow/non-TTY and NO_COLOR, exact exit codes and unchanged machine protocol. Real host acceptance remains separate from fixture tests. No fake metrics or successful status. This document is the design/roadmap requirement. RP-03.UX01A implements the shared graphical Core installation/maintenance card and bounded sanitized Log Viewer with offscreen visual and real signed file-install regression evidence (NATIVE_INSTALLER_UI.md). Measured transfer telemetry, durable logs, complete host acceptance, Engine integration and terminal rendering remain open.

RP-03.UX01B implements measured per-file download telemetry and private bounded operation history with manual status refresh and fresh-process restoration. See INSTALLER_TELEMETRY.md for contract, evidence and remaining release gates.

RP-04B.01 reuses the graphical installer card and sanitized Log Viewer for actual signed local engine package publication; Engine Tiles show indeterminate phase progress, not simulated download metrics. See ENGINE_INSTALLATION.md.

RP-04B.03 adds optional independently pinned HTTPS acquisition, observed transfer events, verified version selection/unselect, local repair quarantine, exact verified removal, durable runtime fences, explicit version probe and scoped history/Manage UI. See ENGINE_MAINTENANCE.md for evidence and outstanding acceptance gates.

RP-08.UX01 adds the pure-Rust (zero new dependencies) branded terminal renderer (`roxiproxy_installer::terminal`) and opt-in `--human`, `--logs`/`--verbose`, `--no-color`, `--ascii`, and `--width` flags on `roxiproxy-bootstrap` and `roxiproxy-install` while keeping default JSON stdout/stderr byte-compatible. See TERMINAL_INSTALLER.md for contract, evidence and remaining live PTY/release gates.
