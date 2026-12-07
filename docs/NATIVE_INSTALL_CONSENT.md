# RP-03.02 — native Core installation discovery and consent

Development implementation complete. The Core tab has read-only source discovery, signed local payload preflight, explicit inline two-step confirmation (not a separate desktop dialog), and asynchronous install invocation. Existing legacy panels are unchanged.

## Bootstrap contract

    roxiproxy-bootstrap status --bundle /absolute/plugin/payload

The status JSON envelope retains the existing status fields and adds installation (null or typed plan: version, target, source, payload_bytes, detail). Only missing Core with valid build-time trust policy is considered. If a bundle exists, verify signature, manifest and exact artifact bytes before offering bundled/offline installation. If absent and an HTTPS base is pinned, offer online acquisition; this is eligibility, not remote availability or a verified download. Otherwise disable installation. A present invalid bundle always blocks fallback. Bundled byte count includes the two artifacts, manifest and encoded signature, not installed filesystem overhead. No network request or installation writes during preflight. Existing status without --bundle remains backward-compatible except for the additive field.

The QML tab resolves the fixed plugin-relative executable and payload paths. Rust decides eligibility and source. No arbitrary URL, key, version or path entry from user UI. Offline confirmation invokes install --bundle ... --consent --offline; online confirmation allows the pinned HTTPS fallback if bundled payload remains absent, and a valid bundle may be preferred if it appears before install. No silent fallback after bad bundle. Actual installer repeats discovery and release verification; a compatible running Core is reused. Explicit confirmation describes user-directory install, service start and login enablement. Closing/canceling confirmation does not launch a process. Report changes reset consent. No installation for missing/invalid plan or busy worker. No shell invocation or Python runtime for native UI.

The installation worker is serialized with read-only requests; it does not kill a mutating installer due to a UI timeout. Long-running operation shows a warning at five minutes (not fabricated progress). Real per-phase progress, shutdown behavior and cancellation/recovery UX remain RP-03.03. Validate the successful ready result and refresh status after both success and failure, preserving the last installation error. A service start failure can leave installed files; no claim of rollback or ready based only on install success. Error messages use stable code and selected guidance, no raw subprocess stderr. Full Qt Shell teardown during installation not independently tested.

## Verification

131 Rust regular tests passed (128 previous + 3 preflight tests), strict Clippy, locked offline build/test and format check. Native bridge lint passed. Existing 10 Quickshell scenarios with two status observations each passed. Two additional native Quickshell fixture scenarios verified actual argv, no-consent refusal, cancel, busy fence, offline flag, structured successful result and online service failure followed by authoritative refresh. Those two mutation scenarios use explicitly fake executable responses, not a real install from QML.

Actual pinned Rust CLI preflight smoke with two real signed debug binaries (temporary Ed25519 key): bundled plan 0.1.0, linux-x86_64, 64328735 payload bytes; absent bundle with independently pinned example.invalid HTTPS origin offered online without network; missing consent rejected; one-byte modification produced ARTIFACT_HASH and disabled install despite online pin; no HOME writes; restored default unpinned development build and deleted temporary key. Prior RP-02 tests verified real signed install/service lifecycle separately. No production trust or download endpoint configured, no production binary distributed, no actual install initiated by QML, full Wayland host/click test and actual plugin add/remove remain acceptance gates. Live plugin, network and permanent service unchanged.

Next RP-03.03: real installer phase events and progress, timeout/shutdown/recovery behavior and safe asynchronous mutation handling; then RP-03.04 service controls.

RP-03.03 adds actual ordered phase telemetry, a progress view, post-exit request fencing and view-hide acceptance; see NATIVE_INSTALL_PROGRESS.md. Full shell teardown and real QML installation remain open.
