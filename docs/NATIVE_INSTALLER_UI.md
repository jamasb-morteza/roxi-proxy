# RP-03.UX01A — reusable graphical installer presentation

Development implementation complete for the graphical card and bounded, sanitized operation diagnostics. This is the first implementation slice of INSTALLER_EXPERIENCE.md, not the entire F-081 release gate.

## Components and behavior
- InstallerProgressCard.qml is a reusable presentation component independent of Core-specific operation logic. Rounded branded header, version/source subtitle, phase counter, observed stage timeline, animated indeterminate highlight, explicit reduced-motion toggle, elapsed client-side wall-clock seconds, light/dark theme-aware text/surface and semantic accent colors. Known measured transfer fraction is an optional presentation input; Core currently supplies no byte telemetry. No simulated percentages/rates/ETA.
- InstallerStageRow.qml distinguishes completed/running/pending/interrupted/unreported states using text and icons, not only color. File publication and independently confirmed IPC readiness remain distinct. Reused Core or missing events do not turn unreported stages into successful steps.
- InstallerLogViewer.qml expands independently, shows UTC timestamps, severity, human-readable event descriptions, filtering/search over descriptions and codes, follow/pause, scrolling and select/copy of sanitized text including exact stable codes. The viewer is not a raw terminal; no arbitrary stdout/stderr is displayed or stored. Unknown errors become UNRECOGNIZED_ERROR in the diagnostic buffer; unknown informational events are ignored.
- InstallerDiagnostics.js bounds each current-operation buffer to 128 entries. CoreBridge observes existing ordered Rust installation events, consent, operation result, independently refreshed readiness and long-operation warnings. Maintenance uses the same card with the observed operation-result and confirmation boundaries, without inventing internal phases. Logs and elapsed time are client-observed and in memory, not persisted backend journals.
- Core tab uses a bounded ScrollView to accommodate expanded logs without unbounded popup growth. Closing the panel preserves bridge state; full shell exit can lose presentation history. Engine Tiles and later GPUI can reuse the presentation/event design; they are not implemented here.

## Test evidence
136 existing regular Rust workspace tests, locked offline build during signed-install acceptance, strict Clippy and format check passed. Official Omarchy manifest validation and CoreBridge qmllint passed. All 27 existing native QML scenarios passed (10 status scenarios with two refreshes each, 2 installation fixtures, 8 service fixtures, 7 maintenance fixtures). The installation/maintenance fixture suites now also assert exact bounded event/result diagnostics, elapsed value, stage counts, filters, search, redaction, pause and expected outcomes.
Two additional Quickshell offscreen visual/component acceptance cases passed: 320x803 dark and 520x759 light PNG captures using actual shared QML components, with controlled sample state and explicitly supplied test foreground/background. Both screenshots were visually reviewed and narrow log rendering and background capture corrected. The harness asserts 128-entry retention, rejection of unknown informational events, redaction of unknown errors, description/code filtering, selectable copy text, known/unknown transfer mode, and reduced-motion state. This is an offscreen render, not live Wayland BarWidget acceptance.
Real signed QML file-install in Bubblewrap passed again, preserving the honest SERVICE_COMMAND_FAILED / installed_unverified result when systemd is deliberately unavailable. Exit at observed file publication and fresh-process detection also passed; signed hashes checked. No live plugin, permanent service, engine install, or network changes.

Reproduce:
    python3 omarchy-plugin/tests/native/test_installer_visual.py
    python3 omarchy-plugin/tests/native/test_install_consent.py
    python3 omarchy-plugin/tests/native/test_maintenance.py
    python3 omarchy-plugin/tests/native/test_real_install.py
    python3 omarchy-plugin/tests/native/test_real_install.py --reload

The visual script optionally accepts --output-dir for an existing QA directory and saves actual PNGs without overwriting existing files.

## Remaining
RP-03.UX01B: measured byte-level acquisition telemetry, real rate/ETA only where supported, bounded durable diagnostics and reconnectable observation; richer backend maintenance phases as supported. Full Wayland popup, keyboard/focus/RTL, screen-height and actual managed-service acceptance remain RP-03.06B environment gates. The standalone terminal renderer and first-party package integration remain RP-08.UX01; Engine Tile integration remains RP-04B. No new runtime dependency was introduced.

RP-03.UX01B implements measured per-file download telemetry and private bounded operation history with manual status refresh and fresh-process restoration. See INSTALLER_TELEMETRY.md for contract, evidence and remaining release gates.
