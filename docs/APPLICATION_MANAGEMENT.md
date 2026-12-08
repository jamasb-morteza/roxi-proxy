# RP-05 — application metadata and launch planning

The Rust catalog is separate from the installed legacy application
manager. Explicit schema v8-to-v9 migration enables application metadata,
application groups and individual/group policies. Earlier schemas remain
readable; older binaries without v9 support cannot read an upgraded store.
No real user database migration is performed by discovery or tests.

## Discovery

Read-only discovery scans bounded XDG desktop roots and selected user
executable directories. Desktop IDs use the relative desktop-entry
name with nested components flattened, and user executable IDs hash the
canonical path. Higher-priority entries shadow lower ones. Hidden and
NoDisplay entries are not returned. Static runtime detection reports
confidence, evidence and warnings for Electron, Tauri, Wails,
Neutralino.js, NW.js, CEF, WebView, browser apps and native/unknown
executables. Flatpak, Snap, AppImage and PWA classification is heuristic.
No wrapper is executed for detection. Binary inspection is limited by
file size; symlinked desktop entries and user binaries are skipped.
Process observations match same-UID executable paths, not verified
ownership of a running application tree. Shared executables can be
ambiguous. Raw desktop Exec arguments are not serialized into the
inventory. Discovery is not a trusted desktop Exec parser for launching.

## Local policy metadata

    roxiproxy application init --consent --json
    roxiproxy application list --json
    roxiproxy application add APP_ID --consent --json
    roxiproxy application group-create --label Work --consent --json
    roxiproxy application set-rule APP_ID --revision 1 --profile-id PROFILE_ID --profile-revision 1 --mode application_proxy --consent --json
    roxiproxy application group-assign APP_ID --revision 2 --group GROUP_ID --consent --json
    roxiproxy application plan-launch APP_ID --json

Catalog and group mutations require consent, and updates/removals use
exact current revisions. A non-direct policy requires an explicit
existing profile revision. Group policy takes precedence over an
individual policy; clearing it restores the individual policy. Group
deletion preserves application records and increments affected revisions.
Profile deletion is blocked while referenced by application/group policy.
Direct is an explicit metadata choice only. Network Proxy and Whole
Device are not implemented in this stage. All provider capabilities for
actual application launch are currently unavailable. Inventory returns
up to 512 applications (saved first), the first 50 profiles, and
application groups. Reads are point-in-time observations, not an
atomic execution authorization.

## Launch planning and remaining work

PlanLaunch is read-only and always reports execution_authorized=false,
direct_fallback=false. It distinguishes missing executable, missing
policy, stale profile revision and unavailable launch adapter. The
alternative inventory is metadata only; it is not a list of working
routes. No engine starts, no desktop file is changed and no process is
launched. Policy persistence is not an active Always Use override.

An unfinished prototype coupled policy writes to Desktop launcher
replacement, despite the launch command being an unsupported stub,
and included an unverified local proxy listener. It was archived outside
the repository before removing those incomplete implementation paths.
Launcher install/restore requires a separately reviewed transaction
and recovery design; application-facing route authorization and
prelaunch probe acceptance are still open. No unverified execution
or unbounded local listener is shipped in this commit.

## Verification

Full locked offline Rust workspace: 269 passed, zero failed, 11
default-ignored. New tests cover static discovery without wrapper
execution, XDG shadowing, conflicting runtime evidence, process start
time, and an actual CLI lifecycle using isolated HOME and database:
explicit migration/consent, exact revision, group precedence, clearing,
stale profile, deletion restrictions and unchanged Desktop bytes.
Earlier schema init commands continue to report the current v9 version.
Strict Clippy, formatting and git diff checks passed.

RP-05A and RP-05B are partial. RP-05C has a read-only launch planner,
not an execution guard. RP-05D, application-proxy runtime, full
discovery parity, IPC and Omarchy management UI remain open.

## RP-05C.01 — reviewed native preflight and explicit alternative

The application preflight is an actual, consented, one-shot HTTPS
diagnostic through the selected existing native HTTP, HTTPS or SOCKS5
profile. It reuses the established revision-checked native probe path
and its explicitly initialized history behavior. It is not a probe
through an application-facing listener and does not authorize or spawn
an application.

    roxiproxy application preflight-apps --json
    roxiproxy application preview-preflight APP_ID --profile-id PROFILE_ID --profile-revision 1 --host TARGET --port 443 --timeout-ms 5000 --json
    roxiproxy application preflight APP_ID --profile-id PROFILE_ID --profile-revision 1 --host TARGET --port 443 --timeout-ms 5000 --review-token REVIEW_TOKEN --consent --json

A saved application, discoverable executable, exact selected profile
revision and explicit destination are required. The preview reads the
application, group revision/policy and selected profile within a single
read transaction. By default the selected profile must match the
effective group/individual policy. An alternative is explicitly selected
using --alternative in both preview and execution; it does not save a
rule or silently retry another route. The SHA-256 review checksum binds
the reviewed context and target, not a credential or authorization
secret. No raw desktop arguments or credentials appear in the report.
The read-only preview does not contact the network. A fresh preview must
match before starting the probe. A second preview after completion
invalidates results when the context changed. This is a point-in-time
comparison, not a transaction fence spanning network activity. An
already admitted probe may finish after a concurrent edit; its
observation may be historical in the existing probe history.

The result distinguishes probe_passed, probe_failed and invalidated;
it includes the actual native report when available, otherwise a stable
error code. Every result has execution_authorized=false and
direct_fallback=false. No automatic fallback, retry, app spawn, managed
launcher update, system routing change or alternative-policy mutation.
The normal CLI JSON envelope indicates successful report retrieval,
not a successful route.

The source Omarchy panel includes a paginated saved-application picker,
Native profiles from the loaded inventory, explicit HTTPS target,
review/confirm and a failure card with a path to selecting another
profile in the same panel. Input edits and access withdrawal discard
reviewed authorization context. The strict response parser checks scope,
review checksum, exact expected identity and outcome, and rejects forged
execution authorization. There is no automatic request, retry or launch.
The panel supports DNS names and IPv4 targets; the CLI also accepts
IPv6. Saved app labels fall back to stable IDs until renamed.
UI timeout is unconfirmed, not proof that no network contact occurred.

New actual isolated CLI test covers consent, target/token mismatch,
effective group precedence, explicitly reviewed alternate profile,
two local HTTP proxy refusals, group change during a third admitted
probe, stale review refusal, and unchanged desktop files/no app spawn.
The actual offscreen Quickshell/CLI test covers primary refusal,
alternative review/refusal, consent and changed-input guards, review
withdrawal, forged authorization rejection and unchanged saved policy.
270 regular Rust tests passed, zero failed, 11 default-ignored;
strict Clippy, formatting, QML handler lint, view syntax and plugin
validation passed. No external acceptance, live application launch,
installed-plugin rollout or real user database migration.

RP-05C remains partial. The app-facing authorized route adapter,
same-app-route prelaunch observation, actual guarded launch execution
and explicit direct recovery launch remain open. RP-05D remains open.
