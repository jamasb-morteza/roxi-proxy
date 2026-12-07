# RP-03.03 — native installation progress and operation management

Development implementation complete. CoreBridge is owned by BarWidget outside the popup; its lifetime is independent of the progress view and tab visibility. The native Core tab displays actual ordered installation phases and indeterminate progress rather than invented percentage, transfer rate or estimated duration.

## Event protocol
Bootstrap writes newline-delimited JSON to stderr, with a single stage field:
    discovering
    bundled_payload OR downloading
    verifying
    installing
    installed
    starting_service
    enabling_service
    service_ready

The first five are emitted by the existing Rust installer action, where installed means verified files published, not a running daemon. The last three are emitted by the Rust CLI around managed service startup and enablement. service_ready follows successful PID-bound IPC startup and successful enablement; the QML client still refreshes the independent status after process exit. If a compatible Core is reused before or during acquisition, not every phase occurs. Do not mark skipped phases completed. Failure stops emission at the reached phase; no later phase is synthesized. The original single-envelope stdout contract remains unchanged.

QML uses SplitParser for stderr and a bounded allowlisted stage DTO. A line over 512 characters, non-JSON, extra fields, unknown stage, duplicate or out-of-order stage is ignored. Never display arbitrary stderr. This is a trusted executable's telemetry protocol, not a hard streaming-memory limit. Phase start does not imply phase completion; the view marks a step complete only on the following observed transition. The final row is complete only after independent status reports ready. Byte-level progress is intentionally unavailable for now.

## Operation safety
The initial explicit consent and fixed paths remain required. One worker plus a refresh-queued fence prevents repeated install/status calls from this bridge, including between operation exit and post-operation refresh. The backend continues to enforce its own filesystem/service locks and eligibility checks. Separate processes are not serialized over the entire acquisition-to-enable interval by QML.
The read-only status worker retains its launch and execution deadlines. During installation, the five-minute timer produces an informational warning only; no forced terminate or kill of a mutating worker is sent. No cancel button after consent and execution starts. Closing or switching the view leaves the bridge alive; confirmation is reset when the view is hidden. Warn the user not to exit/reload the entire shell during installation. Shell/process destruction, hard crash, cross-client download arbitration and a durable detached worker are not solved by this change; signed recovery and later host acceptance are required.

On successful install result, show verifying status until a separate authoritative status response arrives. A ready response records verified readiness at that moment; later snapshots remain the source of truth for current health. On failed install, keep the structured error and refresh anyway, because files may already exist. Show Retry installation only when refreshed preflight permits it, with new consent; installed-unverified and recovery-required states guide the user instead of reinstalling. Actual service/recovery controls are RP-03.04/05.

## Evidence
133 regular Rust tests passed (131 previous + 2 actual installer callback tests). One installs a signed ELF fixture into temporary directories and confirms ordered file-install events without any service-ready claim. Another corrupts the signature and confirms only discovery/acquisition/verification events, no installation writes. Locked offline build/test, strict Clippy, format and bridge qmllint passed.
Native Quickshell offscreen status regression: 10 scenarios, 20 observations, passed. Two opt-in Quickshell fixture scenarios passed: bundled success with all eight observed phases; online startup failure ending at starting_service, followed by installed_unverified. Fixtures inject arbitrary stderr, duplicate and out-of-order events and extra JSON fields; only valid ordered events observed. Hiding/reopening the progress view during verification preserved the same operation. The post-exit refresh fence rejected extra requests; consent and exact argv checks remained intact. Fixture mutation responses do not prove an actual install from QML. Prior real Rust lifecycle acceptance remains separate; actual published HTTPS download, full Wayland popup, shell teardown and real QML-to-installer installation remain acceptance gates. No live plugin, service or network changes.

Reproduce:
    cd core && cargo build --workspace --locked --offline && cd ..
    python3 omarchy-plugin/tests/native/test_bridge.py
    python3 omarchy-plugin/tests/native/test_install_consent.py

Next RP-03.04: Core ownership/health/status details and safe service management (Start/Stop/Restart/Enable/Disable). RP-03.05: signed Update/Repair/Rollback/Recovery. RP-03.06: actual host and package lifecycle acceptance.

The next visual refinement and safe optional Log Viewer are tracked as RP-03.UX01 in INSTALLER_EXPERIENCE.md. Existing stage events are real; byte-level metrics and rich terminal rendering remain to be implemented.

RP-03.UX01A: shared graphical installer card and bounded sanitized Log Viewer implemented; see NATIVE_INSTALLER_UI.md. Actual byte-level transfer events and persistent diagnostics remain RP-03.UX01B.

RP-03.UX01B implements measured per-file download telemetry and private bounded operation history with manual status refresh and fresh-process restoration. See INSTALLER_TELEMETRY.md for contract, evidence and remaining release gates.
