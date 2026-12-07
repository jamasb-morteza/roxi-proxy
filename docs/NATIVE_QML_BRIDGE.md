# RP-03.01 — Native QML Bootstrap integration

Development status: read-only native Core status integration. Legacy Apps/Connections/Whole device/Advanced panels remain Python-backed until domain parity/migration. The installed live Omarchy plugin is not modified.

## Contract
BarWidget.qml adds a separate Core tab backed by native/handlers/CoreBridge.qml, native/actions/DiscoverCore.js, native/dto/BootstrapStatus.js and native/views/CoreStatus.qml. The view uses Omarchy theme colors and native button. Open the Core tab or explicitly Refresh for a new snapshot. No polling, install, service lifecycle or provider operation is added in this milestone.

CoreBridge invokes the fixed plugin-relative bin/roxiproxy-bootstrap executable using Quickshell Process with direct argv [absolute path, status]. No shell interpolation, PATH lookup, runtime trust override or Python call for this tab. The ignored bin directory is a future verified packaging output; the source checkout intentionally contains no trusted distribution binary. An unavailable executable reports BOOTSTRAP_UNAVAILABLE rather than falsely reporting missing Core. The development bootstrap without trust pins reports missing with TRUST_NOT_CONFIGURED.

One status request at a time; clear stale results when refreshing. Bound launch to 2 seconds and status to 40 seconds (Rust IPC config permits up to 30 seconds). Timeout terminates only the read-only status worker. Validate process exit status, JSON envelope, recognized state, expected field types and IPC_VERIFIED detail/version before reporting ready. Do not expose raw stderr or arbitrary error messages. Response parse limit 64 KiB; the trusted child is expected to emit bounded output (StdioCollector is not a streaming memory limiter). Status is a snapshot, not continuous provider or internet health. Missing, installed-unverified, conflict, incompatibility, unresponsive, runtime-unavailable, unsafe-runtime, recovery-required and errors remain distinct. No automatic download, installation or activation.

## Verification
128 regular Rust workspace tests, offline locked strict Clippy and format check passed. The native bridge passed qmllint. Actual Quickshell offscreen tests instantiate CoreBridge and CoreStatus with real installed Omarchy Commons/Ui components, in a temporary HOME/XDG runtime. Ten scenarios, each checked twice within the same QML process (20 observations): missing executable, actual unpinned missing Core, actual pending activation, actual installed-unverified pointer, actual invalid TOML (bootstrap currently returns CORE_PATH_ERROR), actual healthy Rust daemon IPC 0.1.0, invalid JSON, structured error, invalid ready metadata and nonzero-success envelope. Last four are explicit fixtures. Overlapping refresh requests rejected. Temporary daemon terminated; live plugin/network untouched. Full BarWidget load attempted offscreen but existing KeyboardPanel requires a Wayland PanelWindow backend; full host integration is not certified. Full status timeout duration, graphical panel/keyboard tests, translations and actual plugin add/remove remain acceptance work. No production trust pins or binary distributed. Test script requires Python only for developer orchestration, not QML runtime.

Reproduce after building Rust workspace:
    cd core && cargo build --workspace --locked --offline && cd ..
    python3 omarchy-plugin/tests/native/test_bridge.py

## Next
RP-03.02: installation eligibility and consent dialog backed by pinned Bootstrap, explicit source/availability and actionable errors. RP-03.03: real installation phase progress and safe asynchronous mutation handling. RP-03.04: service controls/verified status. RP-03.05: signed update, repair and recovery UI. RP-03.06: actual isolated Omarchy host acceptance, manifest/package validation and add/remove tests. Keep legacy controls separate until Rust provider/routing parity.

RP-03.02 adds source preflight and consented installation; see NATIVE_INSTALL_CONSENT.md.
