# Branded Terminal Installer (`RP-08.UX01`)

Status: **Implemented and verified in isolated tests** (zero new Cargo dependencies; `core/Cargo.lock` unchanged).

## Architecture (Action + DTO)

Located in `core/crates/roxiproxy-installer/src/terminal/`:

- `models/terminal_capabilities.rs`: `TerminalRenderOptions` and `TerminalCapabilities` (`std::io::IsTerminal`, `NO_COLOR`, `TERM=dumb`, `--no-color`, `--ascii`, `--width` clamped to `40..=200`).
- `dto/terminal_ui.rs`: `TerminalOperationHeader`, `TerminalStageStatus` (`pending`/`running`/`done`/`skipped`/`failed`/`recovering`), `TerminalStageRow`, `TerminalLogSeverity`, `TerminalLogEntry`, `TerminalOutcomeSummary`.
- `actions/sanitize.rs`: `sanitize_terminal_text` (strips CSI/OSC/2-byte ESC sequences, C0/DEL/C1 controls, and BiDi override/isolate controls; collapses whitespace; UTF-8-safe truncation), `format_bytes`, `format_duration`, `format_utc_hms`, `stage_label`, `recovery_hint_for_code`, and `wrap_plain_line`.
- `adapters/renderer.rs`: `TerminalRenderer<W: Write>` with RAII cursor hide/restore guard on `Drop`, Unicode/ASCII rules and spinners, determinate progress bar ONLY when `TransferProgress::total` is `Some` (and valid), indeterminate spinner without `%` when `total` is `None`, non-TTY bucketed plain lines with zero `\x1b` or `\r`, bounded sanitized logs (`MAX_LOG_ENTRIES = 256`, `MAX_LOG_LINE_CHARS = 240`), and calm final summary with recovery guidance.

## CLI Flags & JSON Compatibility

Both `roxiproxy-bootstrap` and `roxiproxy-install` accept opt-in flags:

- `--human`: render branded human-readable output instead of JSON envelopes.
- `--logs` (alias `--verbose`): print sanitized timestamped UTC log entries in `--human` mode.
- `--no-color`: suppress ANSI color codes even on an interactive TTY.
- `--ascii`: use ASCII markers (`[OK]`, `[RUN]`, `[SKIP]`, `[FAIL]`, `#`/`.`, `|/-\\`, `-`) instead of Unicode.
- `--width <N>`: override detected column width (clamped to `40..=200`).

Default behavior without `--human` is **byte-compatible** with the existing JSON stdout envelope (`{"ok":true,"data":...}` / `{"ok":false,"error":...}`) and stderr JSON diagnostics used by QML. Exit codes remain `ExitCode::SUCCESS` (0) / `ExitCode::FAILURE` (1).

## Reuse, Telemetry & Safety Guarantees

- Compatible already-ready Core installs explicitly emit `Skipped` stages and `reused: true` summary rather than masquerading as a fresh install.
- Invalid/forged `TransferProgress` samples (`!progress.valid()`) are silently ignored.
- Unknown-total transfers never emit a `%` value.
- `NO_COLOR`, `TERM=dumb`, and non-TTY pipes emit zero `\x1b` escape bytes and zero `\r` carriage returns.
- Interactive TTY mode hides the cursor on start and always restores `\x1b[?25h\x1b[0m` in `Drop`.
- Errors and recovery hints are always rendered even when `--logs` is omitted.

## Evidence & Remaining Scope

Verified by `core/crates/roxiproxy-installer/tests/terminal_installer.rs` (11/11 tests: sanitizer, determinate/indeterminate/forged transfer, non-TTY/`NO_COLOR`/`TERM=dumb`, narrow `--width 48`, skipped reuse, RAII cursor restore, real signed offline `roxiproxy-install --human --logs`, unchanged `roxiproxy-install` JSON + tampered signature recovery hint, `roxiproxy-bootstrap --human --logs status` and refused consent, unchanged `roxiproxy-bootstrap` JSON, and real `bootstrap_install_with_events`).

Still open for final release acceptance: real interactive PTY screenshot/visual review, live signed HTTPS download against published release artifacts, and first-party plugin terminal wrapper once `RP-08` release hosting exists.
