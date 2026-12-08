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

## RP-05C.02A — owned scoped route adapter (internal Rust)

A trusted in-process caller can prepare_application_route from an exact
reviewed application context, with explicit consent and the matching
review checksum. The action creates a fresh supervised Native session,
captures the current profile through the existing saved-profile path,
binds the existing authenticated loopback listener for the reviewed
destination, and rechecks the context. No network request is made by
preparation alone. The returned ApplicationRoute is a non-cloneable
owner; it does not expose a credential or local endpoint to its consumer.

observe_application_route sends a fresh HTTPS diagnostic through that
exact listener and checks incarnation, generation, endpoint, destination
scope and current application/group/profile review. A failed operation
or non-2xx observation withdraws the route. A successful current
observation allows one subsequent, separately consented
open_application_route admission. This consumes the owner's observation
before the network await, uses the same listener and its fixed target,
and rechecks the context before handing the trusted caller a TCP stream.
Another admission requires another fresh observation. No arbitrary target
parameter or direct fallback. A subsequent tunnel performs actual
upstream negotiation but is not itself a TLS identity guarantee;
the consuming protocol must validate its own peer. Observations never
assert execution_authorized or general route authorization.

The owner revokes the exact session on explicit close, drop, failed
review reconciliation or failed probe/connection. A non-renewable
60-second owner lifetime (development default) also stops the listener.
Existing shared supervisor/session admission limits and relay cancellation
are retained. Application-owned sessions are excluded from generic native
diagnostic inventory, probes and periodic/group monitor admission;
ordinary supervisor teardown still drains them. A replacement incarnation
is independent of the old owner's drop. No automatic reconnect.
Policy checks are point-in-time at preparation, observation, admission
and explicit reconciliation. No continuous policy watcher or atomic
database/network/process fence is claimed. Already admitted streams can
remain until reconciliation or the bounded lifetime expires.

The review checksum is now v2: it includes metadata stamps (device,
inode, size, mtime and ctime) of the discovered launcher and executable.
Old review checksums must be regenerated. These stamps detect ordinary
replacement/edit, not cryptographic authenticity or execution-safe file
descriptors. Exact application lookup uses the explicit AppPaths account
and scans for the requested ID, not every executable's runtime. Higher
priority desktop shadowing is preserved; inventory discovery limits and
existing unsupported-source limitations remain.

Three new isolated tests cover actual preparation, no-consent/stale
review gates, same-path launcher edits, no network on preparation,
generic diagnostic exclusion, real loopback HTTP proxy refusal, draining,
incarnation reuse, revision change, exact listener HTTPS 204 using the
existing disposable QA CA, separate consent, consumed observation,
real scoped byte transport, live relay withdrawal, owner drop and
expiry (shortened timer in test). The positive new transport test uses
the Native HTTP upstream; the prior scoped diagnostic tests continue to
cover all three Native upstream protocols. No external acceptance or
installed-system changes. The first test run exposed expensive full
catalog discovery at each recheck; targeted lookup fixed it and the
three focused tests passed. Full locked offline Rust workspace: 273
passed, zero failed, 11 default-ignored. Clippy, format, build, diff
check, existing preflight QML regression and plugin validation passed.

This completes the internal scoped route owner/observation/transport
slice only. No public IPC/CLI route owner, credentials provisioned to
external apps, general-purpose multi-destination proxy, guarded process
spawn, process containment, continuous revision watcher, or production
rollout. Existing preflight UI still uses its direct-profile diagnostic.
RP-05C.02 and RP-05 remain partial; next is a reviewed application-facing
ownership/provisioning contract and guarded launch integration.


## RP-05C.02B — application-facing route handoff design gate

The next app-facing step is not to expose the internal scoped listener. That
listener authorizes one exact destination and intentionally keeps its SOCKS5
credential inside the daemon; it cannot serve arbitrary application traffic.
Environment variables and Chromium/Electron flags are compatibility adapters,
not transparent routing guarantees. Process attribution, child-process
containment, DNS/UDP/IPv6 coverage, credential handoff and crash cleanup need
a separate design and isolated network proof before external launch is safe.
The capability comparison, security invariants and acceptance plan are in
`APPLICATION_PROXY_ROUTING.md`. RP-05C.02B is redesigned and not enabled;
its routing proof moves into RP-06A/RP-06B. RP-05D managed launcher work may
proceed independently only with explicit runtime capabilities and no claim
of transparent routing.
