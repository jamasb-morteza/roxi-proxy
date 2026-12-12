# Legacy plugin source reconciliation and controlled deployment — P0

Date: 2026-12-12. Host: morteza-omarchi.

## Reconciled scope

- Existing installed per-connection user-systemd engine lifecycle and local SOCKS5 handshake readiness are now in source. Engine-status and start-connection commands are retained; status is not proof of Internet egress or listener ownership.
- Preserve the installed legacy last-probes/<profile>.json records without migration. Read both formats; latest timestamp wins (aggregate wins equal timestamps). New samples use the existing bounded, locked atomic probe-history.json writer and only persist the selected non-secret fields. Old files remain intact.
- Port installed Throne read-only grouped snapshot and repeat-import merge; stable local IDs/references retained, chained groups skipped rather than pretending standalone coverage. No live Throne import was performed.
- Preserve local saved choice feedback, connection-tree probe display, engine polling and the new explicit application routing controls. Explicit individual policy overrides group; existing legacy group-first policy remains unchanged. Saved highlight identifies explicit app-proxy selection, not an inherited group policy.
- Retain the known Antigravity normalization and native Recovery implementation from source, including legacy run argv and new run-app contract. The old installed launch_guard.py is no longer imported by the active CLI; it is not an authoritative source module. Obsolete installed test files are not part of this deployment.
- Keep newer repository native Rust UI features in source. This is a legacy-only release; installed native QML tree, bootstrap, sing-box executable and Rust services are intentionally not upgraded. Full native package parity and production kernel routing are separate acceptance gates.

## Controlled deployment

Run scripts/deploy_legacy_reconciled.py without flags to see the file allowlist; --consent applies eight source files using individual atomic replacement, backup, shell reload, CLI/status validation and before/after hashes. A failed acceptance attempts restoration of touched files, refusing to overwrite concurrent edits. It does not activate or deactivate proxy services, migrate saved data, or roll back unrelated user edits. This is not a crash-atomic multi-file installer.

Backup: ~/.local/state/roxiproxy/deployments/legacy-reconciled-ht9hozx8/

Rollback (after reviewing later edits):
```bash
python3 scripts/deploy_legacy_reconciled.py --consent --rollback ~/.local/state/roxiproxy/deployments/legacy-reconciled-ht9hozx8
```

Actual deployment passed: eight installed legacy files match source, 27 existing user config/desktop files unchanged by SHA-256, 23 saved profiles, two managed app entries, 19 previous probe records readable. TUN was inactive before and after (PID/state unchanged); no active per-profile user services were present in the service snapshot. Antigravity and Telegram retain their saved legacy application-proxy policies. No app preference was switched to Follow System and no existing app was restarted.

## Acceptance

- 65 Python unit/integration tests passed, including dual probe-store compatibility, repeat Throne merge, chain refusal, real local SOCKS greeting, routing precedence and actual CLI launch under disposable XDG state.
- Source QML native file-picker and recovery harnesses passed.
- 330 Rust tests passed, 0 failed, 16 default ignored; locked offline workspace, format and Clippy passed. Rust source unchanged.
- Installed CLI fixture passed: managed wrapper creation/restoration, active/inactive/transitioning TUN status simulated, no extra engine, sanitized environment.
- Actual installed Quickshell/Wayland Recovery overlay mapped. IPC invoked the same resolution action as the buttons: cancel, failed alternative retest then cancel, explicit system routing to a harmless local executable. No user state changed.
- No external Antigravity/ChatGPT traffic acceptance or manual app-panel interaction performed. TUN was already inactive; do not activate it or change preferences implicitly. Real application compatibility/traffic tests and separate native Rust release remain next.
