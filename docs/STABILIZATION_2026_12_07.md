# Stabilization following RP-04C.04B.02A

## Lease race
The previous Supervisor test intermittently reported Lease on start during
parallel regression. Linux flock locks belong to open file descriptions;
closing the owner's descriptor is insufficient while a duplicated/inherited
descriptor remains open. CLOEXEC does not close the descriptor until exec.
A deterministic regression held a duplicate of the install lock descriptor,
dropped the owner, and tried a new lock. Before the fix it failed with Busy;
after explicit Unlock in InstallLock::drop it passed. EngineLease::drop
also explicitly unlocks its shared lock at the ownership boundary. Active
owners still prevent conflicting mutations; durable runtime fences continue
to prevent destructive maintenance if child exit is unconfirmed. Sanitized
lease error code logging added. This confirms and fixes a concrete race
mechanism consistent with the earlier failure; the historical incident did
not retain its underlying InstallError, so attribution cannot be proven
retroactively. Twenty consecutive parallel instance_supervisor suites
passed (13 regular tests per run, three ignored).

## Binary size
Set Cargo dev and release profile strip="debuginfo"; development remains
unoptimized with debug assertions, but the output executables no longer
carry full debug symbols. Developers who need debugger symbols can override
the Cargo profile setting locally. No changes to release trust, signing,
or 64 MiB cap. Actual rebuilt debug artifact sizes:
- CLI: 16,451,776 bytes (previous 65,836,536).
- Daemon: 9,326,200 bytes (previous 71,759,704).
- Bootstrap: 17,790,336 bytes.
Both signed Core artifacts fit the unchanged 67,108,864-byte individual
limit. This is measured debug output, not a released/signed production
package. Release profile is configured but production release build,
official trust and distribution remain RP-08.

## Acceptance
206 regular tests, zero failures, 11 default-ignored, full locked offline
workspace; strict Clippy, build, format, git diff passed. Existing actual
native authenticated loopback SOCKS5/HTTP/HTTPS relays each verified
destination TLS and returned HTTP 204 again. Existing opt-in actual
OpenSSH fixture passed again: key and agent, actual byte relay, independent
endpoints, host-key and client-key rejection, restart/stop and IPC.
These are fresh executions of existing tests, not new protocol implementations
or a new live internet test. The earlier blocked external route test was
not retried; Xray is not installed and per-protocol external live acceptance
remains outstanding. No production proxy connection was exercised.
QML: 10 CoreBridge, three profile-inventory, three connection-inventory,
two installer visual checks passed. No screenshot of actual live desktop
or positive new persistent Native Session acceptance.

## Installed Omarchy panel
Explicit requested live update. Installed legacy widget contained newer
local Always Use, engine status, Probe and import features than the repo
snapshot. A guarded additive deployment script merges a Core tab and
native Engine Manager into the installed BarWidget (existing Advanced
and legacy behavior retained). It stages and validates manifest plus entire
QML syntax, creates a backup outside the plugin registry, publishes native
source/compact unpinned bootstrap before atomic widget replacement, rolls
back on publish failure, and refuses preexisting native files or unexpected
legacy anchors. Native files and bootstrap verified byte identical to
the repository/build; merged widget matches the original backup and final
merge function exactly. No credentials or local legacy source copied into
the repository. Existing proxyctl, GroupTree, throne_import, launch_guard,
probe_store and legacy sing-box SHA-256 unchanged. No network changes or
restart of proxy processes. Official shell reloadPlugins invoked; ping ok
and plugin remains enabled in bar registry. Reload rebuilds all plugin
widgets and may close open panels. No full interactive visual desktop test
claimed. Actual bootstrap reports state=missing, can_install=false,
TRUST_NOT_CONFIGURED. Permanent roxiproxy.service remains not-found/inactive.
No unofficial key generated or signature policy relaxed to install Core.
Backup:
    ~/.config/omarchy/roxiproxy-plugin-backup-sborwm7x/BarWidget.qml

Rollback if needed: restore backup BarWidget.qml, remove only the added
native directory and bin/roxiproxy-bootstrap (provided they have not been
subsequently modified), then invoke omarchy-shell shell reloadPlugins.
Never delete legacy bin/sing-box or user configuration. The deploy script
defaults to stage-only and requires --consent for a new eligible installation.

## Remaining
Persistent Native Session listener/public start/authorization, actual
external per-protocol route acceptance, Xray and official signed Core
installation remain open. No claim that these are solved by UI deployment
or reduced binary size. RP-04C remains PARTIAL.
