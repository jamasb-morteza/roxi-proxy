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

## v3 — two understandable device connection modes and IPv6 compatibility

The panel now begins with two mutually exclusive choices:
- Browser & apps (recommended default): user-scoped desktop proxy via
  GSettings GNOME proxy schemas, using the existing saved-profile local
  SOCKS5 endpoint. Only clients honoring these desktop settings are covered.
  It is not a universal Hyprland, terminal environment, KDE, or VPN setting.
  No administrator authorization is required.
- Entire device: existing privileged TUN routing, preserving include/exclude
  and Iran bypass preferences. Route controls/advanced settings only appear
  in this mode; selection is locked while either mode is managed/active.
  One common Connect/Disconnect card with actual mode-specific status.

The desktop mode checks the existing GSettings mode and writability, refuses
a preexisting third-party proxy, verifies the owned local service/SOCKS5
endpoint, snapshots changed settings to a private 0600 recovery record
before applying, checks readback and restores on failure/disconnect.
External changes are not blindly overwritten; the recovery record remains
if settings cannot be restored safely. The record persists across crashes;
no automatic recovery/autostart, no automatic stop of shared engines, no
internet-readiness claim. A dead SOCKS endpoint is not reported active.
The original legacy profile import/probe/application behavior is retained.
A separate nonblocking mode-operation lock serializes TUN and desktop
activation/deactivation. Switching requires disconnecting the active mode.
Profile deletion is blocked while referenced by the managed desktop proxy.
Third-party settings writers are not controlled by this cooperative lock.

### Root cause of the second failure
Actual app-proxy-tun.service journal records:
  configure tun interface: add address fdad:eead:1::1/126: permission denied
Both net.ipv6.conf.all.disable_ipv6 and net.ipv6.conf.default.disable_ipv6
are 1. This is separate from the previously resolved Polkit agent failure.
tun_rules.py now derives its TUN addresses from the host IPv6 policy.
Both disabled => IPv4-only; both enabled => dual stack; mixed policy
fails closed. No sysctl changes. New user-side status checks that the
root-owned tun_rules.py matches the plugin source. If stale, the UI shows
Update connection support instead of attempting a known-broken activation.
Actual sing-box check accepted IPv4-only Global and Include-only configs.

### Evidence and deployment
32 Python tests passed (24 previous + 8), actual Quickshell card/selector
state checks and two render tests passed. Real isolated GSettings keyfile
backend write/read/restore passed with a mocked local endpoint. These tests
did not change the live desktop proxy or route traffic. qmlformat, manifest
validation and diff checks passed. The installed widget and proxyctl were
merged additively, with preservation checks for GroupTree, probe_store,
launch_guard, throne_import, existing sing-box and manifest. Backup:
~/.config/omarchy/roxiproxy-device-modes-backup-8pshxsli/
Official shell restart completed; actual live log contains
"omarchy polkit agent registered" and
"RoxiProxy Whole Device modes v3 loaded".
Actual read-only status: desktop proxy available, unmanaged, inactive;
TUN installed, inactive, IPv6 disabled, updateRequired=true. Root-owned
helper was not updated: remote command policy blocks sudo. User must use
the existing Update connection support action and approve the normal
administrator installation in their own session. No bypass attempted.
The error is fixed in source, not yet in the installed root-owned builder.
Actual desktop proxy and TUN internet acceptance still require user test.
No full live desktop visual inspection, network changes or user profile
modifications were performed.

## v4 — circular primary action and icon alignment

The circular Power control is now the sole primary Connect/Disconnect/Setup
action in both modes. It has a fixed 108x108 layout, centered vector icon and
action label, focus/hover feedback, and a busy indicator while actions are
disabled. The old rectangular primary action is removed. Setup and required
update remain accessible through the same control. Existing activation,
permission, status and resource semantics are unchanged.
DeviceIcon uses fixed vector geometry for power, refresh, globe, monitor
and selection indicators rather than font glyph baselines. ModePicker
icons occupy fixed centered cells, with text and selection indicator
vertically aligned. Refresh has its own centered compact icon button.
32 Python tests passed; the Quickshell test exercises actual button click
signals for connect, disconnect and setup, with disabled busy/invalid
connection states. Two offscreen card renders (296x301, 496x301) passed.
Installed components updated after staging and backing up to
~/.config/omarchy/roxiproxy-power-backup-xw33i1lg/.
Official shell restart, ping and summon succeeded, with actual log
"RoxiProxy Whole Device circular power v4 loaded". No live network
activation or full interactive desktop visual inspection was performed.
