# Whole Device — legacy Omarchy plugin UX refresh

The installed plugin had a difficult-to-discover two-step TUN settings/save
and connect flow. This update preserves the existing Python backend, profile
store, routing rule semantics, per-app controls, and local legacy changes.
It does not replace the Rust Core, install privileged helpers, or start a
system route on behalf of the user.

## UX and behavior
- Theme-aware status card with a prominent primary Connect/Disconnect/Setup
  action and readable idle, busy, unavailable and failure states.
- Manual selection (default, preserving saved profile) and optional automatic
  selection within a chosen group. Automatic selection ranks successful
  existing proxy probes by measured latency, only within the last five
  minutes, with deterministic tie breaking. A later failed observation,
  future timestamp, invalid sample or stale result is ineligible. No
  background bulk probing or automatic failover. Choice mode and group
  filter are panel-local; the selected concrete profile is saved by the
  existing settings action.
- Group filtering, explicit Probe selected, last proxy observation and
  timestamp. This is a proxy-level check, not an actual whole-device check.
- Global/default-proxy and include-only/default-direct routing are visible
  without expanding advanced settings. Local/private networks and exclusions
  retain existing rule precedence. Include-only requires a non-comment rule
  before connecting. Iran bypass requires available downloaded lists.
- Advanced settings retain include/exclude editors, Iran bypass, rule list
  update, per-app executable rules, setup update and save without connecting.
- Connect saves existing preferences then invokes the existing authenticated
  TUN action. The panel reopens after setup or administrator prompt.
- Read-only TUN status now checks systemd ActiveState and the UP flag on
  omapp0; both are needed for TUN active. An unavailable status is unknown,
  not proof of disconnection. Active interface/service is not Internet
  readiness. No output IP, app routing verification, new kill switch,
  startup auto-connect or unsupported settings are simulated.
- Distinguish cancellation, authorization failure and privileged helper
  failure with sanitized messages. Existing privileged helper rollback
  behavior is unchanged. No claim that a failed rollback always succeeds.

## Validation and deployment
24 Python tests passed (including 4 new status and authorization tests).
Initial test discovery needed PYTHONPATH set to the plugin directory.
Real Quickshell card/state/selection test passed, including stale and failed
probe exclusion, and active service without a TUN link. Actual offscreen
renders at 296x349 and 496x332 passed. The full widget syntax was validated
using qmlformat, manifest validation passed, and diff check passed.
Installed sing-box 1.14.8 accepted both generated Global and Include-only
test configurations (Iran rules disabled for these checks); no traffic was
sent and no TUN service was started. Actual system status: helper installed,
system service inactive, omapp0 inactive, /dev/net/tun and pkexec present.
The historic activation failure was not reproduced because real activation
requires the user's selection and administrator approval.

The source-only repository widget and installed widget differ due to
previous local features. scripts/redesign_whole_device.py applies a checked
additive transformation to both. The installed widget was staged and
validated before publication; unchanged hashes confirmed for proxyctl,
GroupTree, probe_store, launch_guard, throne_import, existing sing-box,
and manifest. Native Core files and root-owned TUN helper not modified.
Installed system_tun.py and whole-device component files match the source.
Backup: ~/.config/omarchy/roxiproxy-whole-device-backup-dp2ebbqj/
(BarWidget.qml and system_tun.py). The official shell reload initially
timed out at the default short IPC timeout, but subsequent ping and plugin
registry checks succeeded. Final reload uses an extended timeout.
No full interactive desktop or administrator-approved live TUN route
acceptance claimed.

Reproduce:
    PYTHONPATH="$PWD/omarchy-plugin" python3 -m unittest discover -s omarchy-plugin/tests -p 'test_*.py'
    python3 omarchy-plugin/tests/native/test_whole_device.py
    python3 omarchy-plugin/tests/native/test_whole_device_visual.py

## Follow-up — compact dashboard and authentication agent

The user reported the older appearance persisted and pkexec returned
authorization failure. Actual diagnosis: the system polkitd was running
and Wayland session was active, but the official omarchy.polkit service
plugin was disabled. A harmless noninteractive pkexec /usr/bin/true
diagnostic returned 127, "No authentication agent found." Enabled the
official plugin with omarchy plugin enable omarchy.polkit. Quickshell
logged "omarchy polkit agent registered", including after shell restart.
No authorization policy changed, no password bypass, no root helper edits.
The user must still approve the real TUN operation.

Second layout is a compact responsive dashboard: status card and
connection controls alongside each other at width >=600, single column
on narrow panels; prominent solid mint Connect and outlined red Disconnect,
shorter labels, collapsed advanced settings, reduced normal panel height.
The authorization failure message now gives the actual Omarchy enable
command when no password prompt appeared. Existing selection and route
semantics preserved. 24 Python tests, real Quickshell state/selection
test, two offscreen card renders (296x316 and 496x316), widget syntax and
manifest validation passed. The full actual panel was not visually
inspected or activated with a real route.

Installed widget and status card staged and updated with backup at
~/.config/omarchy/roxiproxy-compact-backup-9i5opbs6/. ReloadPlugins
returned successfully but new component marker was absent from live
Quickshell logs. Official omarchy-restart-shell resolved the runtime
loading issue: real shell ping and plugin summon returned ok and the
new instance logged "RoxiProxy Whole Device compact v2 loaded".
Both app-proxy and polkit plugins enabled. The exact internal cause of
the earlier stale component was not established. TUN service remains
inactive; no live system route or proxy credential changes.
