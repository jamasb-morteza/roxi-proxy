# Native Omarchy launch recovery and file pickers

Status: implemented in the legacy Omarchy plugin source. This is not Rust RP-05C acceptance evidence and does not enable production per-application routing. A controlled workstation deployment was completed on 2026-12-12; see the deployment record below.

## Recovery flow

1. `proxyctl default-run` resolves the saved application rule and starts its selected local proxy runtime.
2. Before spawning the application, the launcher probes the selected local SOCKS endpoint. Engine-start failures and HTTPS probe failures enter the same recovery path.
3. The launcher creates a short-lived request under `$XDG_RUNTIME_DIR/omarchy-app-proxy/recovery/`, then summons the `jamasb.app-proxy` native panel through `omarchy-shell shell summon`.
4. The panel displays the application, failed connection, sanitized failure reason, and saved alternatives. Each alternative shows its group, engine, latest result, latency, timestamp, and error. Recent successful probes are sorted first.
5. A selected alternative is started and probed again before the application is spawned. A one-run system-routing choice is honored only after an explicit click. It removes the app-level proxy override but does not bypass an active Whole Device tunnel. Cancel, timeout, unavailable shell UI, invalid selection, or failed re-test aborts the launch; there is no silent direct fallback and no saved application rule is changed.

The request/response handoff uses a random 128-bit request ID, a private user-owned runtime directory, 0600 regular files, `O_NOFOLLOW`, exclusive atomic publication by hard link from a complete private temporary file, bounded JSON, an expiry, and server-side validation that the selected profile belongs to that request, and response request-ID validation. The panel returns a choice through the existing `proxyctl resolve-recovery` command. The waiting launcher removes both files after completion or timeout.

Last-probe observations are stored separately in `~/.config/omarchy-app-proxy/probe-history.json`. Only success, latency, timestamp and a bounded error message are persisted; proxy configuration and credentials are not copied into the history. Manual probes and launch preflight update this record.

## Native file and folder selection

The Omarchy bar widget now uses Qt Quick's `FileDialog` and `FolderDialog` for core executable selection, proxy export import, and Throne/v2rayN source-folder selection. The Python command returns a typed `needsFile`/`needsFolder` request; it no longer starts a separate desktop dialog process. File and folder selection remain cancelable and do not change state until the user confirms a path.

No Zenity runtime dependency remains in `omarchy-plugin/`.

## Verification

- Python legacy-plugin unit tests: 50 passed with `PYTHONPATH=omarchy-plugin python3 -m unittest discover -s omarchy-plugin/tests -p 'test_*.py' -v`. This includes explicit 204-only health success, sanitized timeout/refusal/TLS/HTTP classification, concurrent probe-history writes, native summon/response validation, and one-run system-routing environment cleanup.
- Native recovery panel: `python3 omarchy-plugin/tests/native/test_launch_recovery.py` passed. It loads the real QML panel in a disposable Quickshell process and submits a choice through the real `proxyctl resolve-recovery` command against a private temporary runtime directory.
- Native file/folder dialog integration: `python3 omarchy-plugin/tests/native/test_bar_widget_dialogs.py` passed with the real BarWidget and Qt Quick Dialogs module under the active Wayland session.
- `omarchy-plugin/manifest.json` parses as JSON; isolated Omarchy plugin add/enable/duplicate-reject/remove lifecycle passed; source search confirms no Zenity references in `omarchy-plugin/`.
- Rust regression: 330 workspace tests across 40 suites passed, 0 failed, 16 default-ignored; `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` passed. No Rust files changed in this task.

The isolated QML harness keeps the recovery `PanelWindow` unmapped. Separate live deployment evidence follows.

## Workstation deployment — 2026-12-12

The installed plugin differed from repository HEAD: it included an Antigravity wrapper adapter, systemd per-profile engine lifecycle, per-profile `last-probes/` storage, Throne grouped-import merge, and UI enhancements. An eight-file targeted merge was deployed rather than overwriting the installed tree. The installed `run` argv contract and existing probe store were preserved; no migration or reset of stored profiles was performed. These local compatibility additions are not yet all represented in the source repository and should be reconciled before a future full package replacement.

A private backup and rollback script were created under `~/.local/state/roxiproxy/deployments/native-dialogs-q0ryy71z/`. To roll back the eight files from this deployment, after reviewing subsequent local changes, execute `python3 ~/.local/state/roxiproxy/deployments/native-dialogs-q0ryy71z/rollback.py`. A full Omarchy shell restart may be needed after restoring or adding QML files.

The initial live load failed with Qt's File name case mismatch despite the new file being present with correct casing. Reloading plugins was insufficient; the official `omarchy-restart-shell` cleared the stale loader state and the shell returned healthy. No network or proxy service was restarted.

Live acceptance used a temporary XDG config with two intentionally incomplete synthetic profiles and a harmless local marker-writing executable, not the user's saved profiles. The real installed CLI summoned the recovery panel in the running Omarchy shell; Hyprland reported the mapped `jamasb-roxiproxy-recovery` Wayland layer. The same QML resolution action used by buttons was invoked over shell IPC:

- Cancel: no executable launched; panel dismissed.
- Alternative: a new recovery request for the failed alternative was displayed, then canceled without execution.
- Explicit system routing: local test executable launched with proxy environment variables removed.
- Temporary request/response files cleaned and fixture state unchanged.
- 23 existing user config/launcher/probe files checked by SHA-256 remained unchanged, both active per-connection user services remained unchanged, and 19 existing probe records remained accessible. All eight deployed files match the staged files.

This proves actual shell panel mapping and launcher handoff, not successful external proxy traffic, arbitrary Electron routing, or manual mouse interaction. File picker integration and URL conversion were tested in a separate QML harness; manual live file selection/import was not performed. No real user application was launched during QA. Rust production routing remains gated.
