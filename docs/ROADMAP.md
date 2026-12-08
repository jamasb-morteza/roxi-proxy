# RoxiProxy — implementation roadmap

Status: migration baseline and RP-01.01–07 Linux development foundation completed (workspace, config, CLI, IPC, daemon, discovery/health, event streaming and subscription cancellation); RP-02.01–03 development release verification, initial atomic installation and bootstrap backend completed; service lifecycle, production release and remaining Core features pending.
Canonical feature inventory: docs/FEATURES.md. Product goal: application-oriented network management, provider/platform independent.
Primary goal: a user adds the Omarchy plugin with one command, then can install missing Core with one click, without developer runtimes or terminal commands for basic operation.

## Architecture and invariants
- Independent Rust Core: Tokio, Serde, Clap, tracing; versioned local IPC (Unix socket on Linux, future Windows named pipe). QML is a client, not the owner of routing rules.
- Proposed crates: core (domain), daemon, cli, ipc, providers, platform-linux; platform-windows and GPUI client later. Each domain uses Action + DTO architecture: actions/, dto/, models/, handlers/, contracts/, adapters/ as needed; even singleton components use their own category folder. See AGENTS.md and docs/ARCHITECTURE.md.
- Distinguish the RoxiProxy management Core from provider executables (sing-box, Xray, OpenSSH). Provider installation is a separate verified lifecycle.
- Keep existing plugin ID jamasb.app-proxy for upgrade compatibility. No live plugin, firewall or existing configuration changes until verified migration.
- User install: XDG data/config/state/runtime directories, stable ~/.local/bin/roxiproxy entrypoint, systemd user unit. Respect XDG overrides; allow already installed compatible package-managed cores, never overwrite those silently.
- Release artifact: plugin Git repository with root manifest.json, QML, bootstrap and verified Linux binary payload(s), or pinned signed downloadable artifacts as a fallback. Build from this workspace; users do not need Cargo, Python or npm.
- Normal operation unprivileged. TUN and transparent routing require a separately consented, narrowly scoped privileged helper; never run QML or the whole daemon as root.
- Local IPC restricted to owner; no public listening port, no arbitrary privileged shell execution. Preserve credentials and settings outside Git/release packages.

## RP-00 — baseline and inventory [DONE: source-only snapshot]
- Preserve current plugin source and existing identifier; map current Python CLI commands and QML consumers.
- Remaining: capture sanitized fixture schemas and baseline parity tests without modifying active settings.

## RP-01 — Core foundations [P0, DONE: Linux development foundation]
- RP-01.01 [DONE]: four-crate Cargo workspace, product identity, CLI version, offline locked tests and Clippy.
- RP-01.02 [DONE]: typed TOML configuration, XDG paths, private atomic file replacement, 12 new tests.
- RP-01.03 [DONE]: Action + DTO CLI, JSON envelope, stable errors and atomic create-only initialization; 10 new CLI integration tests.
- RP-01.04 [DONE]: JSON framing, version/capability negotiation, kernel same-UID peer verification, bounded deadline, 15 new tests; see IPC.md. Event streaming and remote cancellation remain planned.
- RP-01.05 [DONE]: Linux daemon binary, owner-only runtime/socket, single-instance flock, bounded sessions, SIGTERM/SIGINT shutdown and stale recovery; 12 new process tests, see DAEMON.md.
- RP-01.06 [DONE]: read-only binary discovery, bounded Arch package metadata, actual IPC status/doctor/ping, safety checks, 8 new tests and separate CLI/daemon smoke; see DISCOVERY.md.
- RP-01.07 [DONE]: v2 event subscriptions with v1 compatibility, bounded queue/subscribers, explicit subscription cancellation, fresh-snapshot reconnect, real daemon events, 14 new tests and separate CLI/daemon smoke. See EVENTS.md for limitations and gate.
- Create Cargo workspace and domain boundaries, typed configuration/state, structured errors, CLI version/status/doctor JSON, IPC protocol and capability negotiation, event envelope/subscriptions, bounded streaming and cancellation. Concrete domain events ship with their domains.
- Define discovery precedence, compatible version range, XDG storage, socket permissions and lifecycle ownership.
- Acceptance: offline unit tests; real status distinguishes missing/stopped/healthy/incompatible; no fake routing success.

## RP-02 — self-bootstrap and release payload [P0, IN PROGRESS]
- RP-02.01 [DONE: development verification]: versioned manifest, external trust policy, Ed25519/SHA-256, Linux x86_64 ELF checks, 15 tests and actual signed-binary smoke; production pinned key and release signing remain gates. See RELEASE_VERIFICATION.md.
- RP-02.02 [DONE: initial Linux install]: verified-byte staging, no-replace version publication, atomic current activation, lock, conflict checks, idempotency and 13 new tests; real signed installation and installed IPC smoke. See ATOMIC_INSTALLATION.md.
- RP-02.03 [DONE: development backend]: read-only discovery/reuse, explicit consent, compile-time trust pins, verified bundled offline install, bounded HTTPS fallback implementation, phase events and 10 tests; real pinned offline install/reuse smoke. Production online release and UI not verified. See BOOTSTRAP.md.
- RP-02.04 [DONE: Linux development lifecycle acceptance]: managed service, signed version activation, durable recovery, safe scratch cleanup; actual two-version update, failed startup rollback, SIGKILL recovery and repair in an isolated runtime-only systemd unit. See SERVICE_LIFECYCLE.md and LIFECYCLE_RECOVERY.md; persistent enable/disable and guarded startup verified in RP-02.05; fresh OS login/reboot remains a release gate.
  - RP-02.04A [DONE]: lifecycle and version-change implementation baseline; filesystem and IPC contracts, real transient service start/restart/stop.
  - RP-02.04B [DONE]: write-ahead intent, explicit recover, mutation fencing, conservative scratch cleanup, five new regular tests and real opt-in managed-unit update/failure/rollback/SIGKILL/repair acceptance; limitations documented.
- RP-02.05 [DONE: Linux development acceptance]: safe signed uninstall/reinstall, persistent enable/disable, startup recovery fence and explicit recovery before user-requested start; 4 new tests and actual named persistent unit lifecycle acceptance. See INSTALLATION_ACCEPTANCE.md. Fresh OS user/login/reboot, remaining crash boundaries, production trust/publication and package database inventory remain release gates.
- Build reproducible versioned x86_64 binary; ARM64 only if supported and tested. Validate executable architecture and signed release manifest with pinned verification key, checksum and version.
- Bootstrap discovers existing Core first. If absent, plugin displays Install Core. On consent install bundled artifact; optional pinned release download fallback. Atomic staging, install lock, rollback, idempotency, clear offline and failure messages.
- Start a user systemd service, wait for real IPC health, verify API compatibility. No sudo, Python or Rust toolchain for basic installation.
- Acceptance: clean Omarchy user, one plugin-add command plus one click; no Core installed twice; repeat install safe; interrupted/corrupt/wrong-architecture payload leaves prior release usable.

## RP-03 — QML onboarding and lifecycle [P0, IN PROGRESS]
- RP-03.01 [DONE: development bridge]: native read-only Core tab, fixed argv Bootstrap, strict status DTO, async bounded refresh; 10 real Quickshell scenarios with two refreshes each (actual Rust IPC plus error fixtures). Full Wayland host acceptance remains RP-03.06. See NATIVE_QML_BRIDGE.md.
- RP-03.02 [DONE: development consent integration]: signed read-only bundle preflight, pinned online eligibility, inline confirmation, fixed install argv, duplicate fencing, post-install status refresh; 3 new Rust tests and 2 native QML fixture scenarios; actual signed CLI preflight verified. Real QML install and host acceptance remain RP-03.06. See NATIVE_INSTALL_CONSENT.md.
- RP-03.03 [DONE: development progress integration]: streaming allowlisted installer phases, indeterminate progress, view-independent bridge, post-operation refresh fence, failure/retry guidance; two new Rust callback tests and two Quickshell progress fixture scenarios passed. Full shell teardown, actual QML installation and Wayland host acceptance remain open. See NATIVE_INSTALL_PROGRESS.md.
- RP-03.04 [DONE: development service UI]: managed ownership, PID-bound IPC, autostart and consented lifecycle controls with independent refresh; two new Rust tests, eight QML fixture scenarios and actual isolated systemd service-status acceptance. See NATIVE_SERVICE_MANAGEMENT.md.
- RP-03.05 [DONE: development maintenance UI]: verified local release plans, consented update/repair/rollback/recovery, independent version/IPC confirmation; one Rust contract test, seven QML fixtures and real isolated lifecycle acceptance. See NATIVE_CORE_MAINTENANCE.md.
- RP-03.06 [IN PROGRESS]: isolated host/manifest/plugin lifecycle acceptance.
  - RP-03.06A [DONE]: official manifest validation, real QML signed file-install and unavailable-service handling in Bubblewrap; actual Omarchy CLI add/enable/duplicate rejection/remove against actual PluginRegistry in isolated minimal host. See NATIVE_PLUGIN_ACCEPTANCE.md.
  - RP-03.06B [PARTIAL / BLOCKED]: real signed QML install exit at observed file publication and fresh-process detection verified. Full Wayland BarWidget/popup and successful QML-to-Systemd lifecycle blocked by unavailable independent compositor backend and delegated cgroup environment. Additional interruption/recovery acceptance remains open. See NATIVE_PLUGIN_ACCEPTANCE.md. Production package and trust publication remain RP-08.
- RP-03.UX01 [P0, PARTIAL]: shared graphical/terminal installer experience; see INSTALLER_EXPERIENCE.md.
  - RP-03.UX01A [DONE: graphical development]: reusable animated Core installation/maintenance card, observed timeline, reduced motion, elapsed time and bounded sanitized searchable Log Viewer; 27 QML regressions, two rendered light/dark component cases and real signed file-install/reopen acceptance passed. See NATIVE_INSTALLER_UI.md.
  - RP-03.UX01B [DONE: measured transfer and durable snapshot development]: per-file actual payload bytes/optional rate/ETA, validated QML presentation, bounded private history for install and explicit maintenance, fresh-process restoration; 6 new Rust tests, real loopback TLS and real signed QML reopen acceptance. See INSTALLER_TELEMETRY.md. Automatic live reattachment/detached worker, richer maintenance events and full host acceptance remain RP-03.06B/RP-08 gates.
- Preserve native Quickshell UX; add missing/installing/ready/stopped/incompatible/update/repair/error screens; asynchronous Process calls and bounded retry.
- Connect only after IPC health; expose start/restart/repair/update with understandable errors; never silently upgrade incompatible system-package installations.
- Acceptance: actual Omarchy manifest validation, native UI smoke test, real CLI/daemon IPC; no extra terminal command.

## RP-04 — provider abstraction and parity [P0, IN PROGRESS]
- RP-04A [DONE: development foundation]: typed engine/provider registry (9/19), fail-closed capability and adapter contract, read-only candidate/package inventory CLI, transactional SQLite profile repository with stable IDs/revisions and authenticated encrypted credentials. 12 new tests, actual host inventory, signed installer regressions passed. Full adapter, IPC, profile/import and storage lifecycle acceptance continue in RP-04B/C/D. See PROVIDER_REGISTRY.md.
- RP-04B [PARTIAL]: engine acquisition, Tile catalog and independent instance lifecycle; see ENGINE_MANAGER.md and INSTALLER_EXPERIENCE.md.
  - RP-04B.01 [DONE: signed local acquisition and graphical development]: optional separately signed sing-box/Xray single-binary version storage, consented atomic no-replace publication, shared read-only catalog, responsive Engine Manager Tiles and shared progress/log view. 7 new Rust tests, actual signed CLI fixture and real QML-to-installer fixture acceptance, two offscreen renders and 27 native regressions passed. See ENGINE_INSTALLATION.md.
  - RP-04B.02 [DONE: Linux development supervisor]: shared signed-version leases, daemon-owned bounded foreground children, exact local listener ownership, dynamic loopback ports, duplicate-ID fencing, bounded restart, independent stop and parent-death termination, opt-in IPC v3 list/stop. 11 new regular tests, real CLI/daemon smoke, two actual isolated sing-box instances and SOCKS5 negotiation passed. Public profile start/route readiness, Xray runtime, full containment/crash maintenance fence and persistent recovery remain open. See ENGINE_SUPERVISOR.md.
  - RP-04B.03 [DONE: development maintenance slice]: independently pinned signed HTTPS acquisition with manifest verification before binary download, immutable version selection/unselect and older-version rollback, local repair quarantine, verified removal, persistent runtime fences, explicit bounded version probe, scoped durable history and QML Manage/progress. 6 new regular tests, actual signed loopback TLS, actual CLI/QML selection and isolated sing-box version acceptance. Public distribution, full online GUI acceptance, orphan recovery, probe UI and profile consumption remain release/runtime gates; see ENGINE_MAINTENANCE.md.
- RP-04C [PARTIAL]: baseline proxy adapters (F-024).
  - RP-04C.01 [DONE: native TCP connector development]: SOCKS5 CONNECT, HTTP CONNECT, HTTPS CONNECT with strict authentication, TLS identity checks, bounded per-stream handshake and exact saved-profile HTTPS probe; actual three local TLS relays and 11 new regular tests passed. Persistent endpoint/session and broad capabilities not yet authorized. See NATIVE_PROXY_ADAPTERS.md.
  - RP-04C.02 [DONE: supervised SSH development]: fixed OS OpenSSH, pinned Ed25519 host key, private key file or explicit agent identity, read-only exact-profile launch, owned dynamic SOCKS5 endpoints, bounded restart/stop and IPC v3 inventory. 190 regular tests passed; actual local sshd/private agent, two real tunnels, byte relay, rejection and restart/stop/IPC acceptance passed. Public profile-start and broader compatibility/capability gates remain. See OPENSSH_ADAPTER.md.
  - RP-04C.03 [PARTIAL: config and selected-version launch implementation]: typed protocol credentials, TCP/WS/gRPC and TLS/REALITY validation, separate single-upstream sing-box/Xray config generators, signed selected-version and actual version gate, internal saved-profile launch and private config cleanup. 193 regular tests passed; actual sing-box check accepted five combinations. Xray binary absent, per-protocol live route acceptance not executed (remote tool blocked test request). Supplemental: independent signed selected-version configuration-only diagnostic, actual sing-box 1.14.8 selected snapshot check, 194 regular tests passed; Xray optional check not run and live route acceptance still pending. Remaining acceptance before RP-04C.04; see EXTERNAL_PROXY_ADAPTERS.md.
  - RP-04C.04 [PARTIAL: read-only inventory slice]: daemon profile-start integration, signed selected-version resolution, persistent native/external endpoints, exact-route readiness/capability gates and IPC/CLI/UI consumption.
    - RP-04C.04A [DONE: inventory development]: v4 paginated read-only profile metadata, CLI profiles and QML Core inventory, no credential decryption or live route claim. 196 regular tests; actual populated daemon IPC, three new QML scenarios and ten bridge regressions passed. See CONNECTION_INVENTORY.md.
    - RP-04C.04B [PARTIAL]: public profile-start, persistent native endpoint and actual readiness gates remain open; prior route acceptance outstanding.
      - RP-04C.04B.01 [DONE: lifecycle observation and exact stop]: immutable profile/revision/protocol binding, random launch incarnation, v5 connection inventory and identity-fenced stop, CLI and QML lifecycle view. 199 regular tests passed; actual inert process IPC stop and three new QML scenarios. No public start or verified route. See CONNECTION_LIFECYCLE.md.
      - RP-04C.04B.02 [PARTIAL]: native session integration, public profile-start and exact-route readiness acceptance; compact debug artifacts now fit the unchanged cap; official optimized release packaging remains RP-08.
        - RP-04C.04B.02A [DONE: internal diagnostic ownership]: validated exact-revision Native Session preparation, shared 16-slot capacity with child engines, 4 per-session/32 global probe leases, cancel/drain and shutdown revocation, existing one-shot probe integration without listener or route authorization. 205 regular tests passed on final rerun; subsequent stabilization fixed a deterministic inherited-descriptor flock race, with 20 parallel Supervisor suite runs and 206 regular tests passing. Historical exact cause not logged. See NATIVE_SESSION_LIFECYCLE.md.
        - RP-04C.04B.02B [PARTIAL]: persistent native listener, public start and independently verified route authorization; prior blocked acceptance remains outstanding.
          - RP-04C.04B.02B.01 [DONE: scoped native listener development]: authenticated loopback listener for one explicit destination, shared resource admission, exact-generation HTTPS diagnostic, cancel/drain, no route authorization. Actual HTTP upstream local byte relay, rejection and stop test passed ten repeated runs; 207 regular tests passed. See NATIVE_LISTENER.md. Subsequent slice verifies the scoped listener for all three native upstreams.
          - RP-04C.04B.02B.02 [DONE: scoped native diagnostic API and TLS acceptance]: actual local TLS through SOCKS5/HTTP/HTTPS with disposable test CA, 403/204 observations, untrusted CA rejection, generation-fenced monotonic health expiry, v6 start/list/probe/stop and CLI/QML source. 213 regular Rust tests and 19 QML scenarios passed. No public app endpoint or route authorization. See NATIVE_DIAGNOSTICS.md.
          - RP-04C.04B.02B.03 [PARTIAL]: app-facing session/route authorization and revision reconciliation, real application routing acceptance. External per-protocol and official release acceptance remain outstanding.
            - RP-04C.04B.02B.03A [DONE: diagnostic admission guard]: current metadata revision check before probe admission, exact-incarnation revocation on confirmed edit/deletion. Actual isolated daemon rejection before upstream contact; 217 regular tests passed. Point-in-time check only; transactional mutation coordination and ongoing reconciliation remain open. See PROFILE_REVISION_RECONCILIATION.md.
- RP-04D [PARTIAL]: profiles/groups, dependency-aware import, preview and transactional reimport.
  - RP-04D.01 [DONE: local metadata administration]: bounded stdin spec, consented create/update/delete with revision fences, read-only show, credential-binding preservation. 216 regular tests passed. No credential entry, public activation or GUI mutation. See PROFILE_ADMIN.md.
  - RP-04D.02 [PARTIAL]: credential entry, group management, import/reimport and coordinated mutation lifecycle.
    - RP-04D.02A [BLOCKED]: attempted local credential input implementation was stopped by tool safety controls; not executed or retried.
    - RP-04D.02B [DONE: local organizational metadata]: explicit schema v2 migration, group CRUD, revision-fenced many-to-many membership, profile preservation, local CLI pagination. 221 regular tests passed. No group routing policy, GUI/IPC or live database migration. See PROFILE_GROUPS.md.
    - RP-04D.02C [PARTIAL]: group UI/IPC, import preview/reimport and coordinated mutation lifecycle.
      - RP-04D.02C.01 [DONE: source read-only group inventory]: bounded local CLI pagination, QML action/DTO/handler/view, actual 11-group fixture, v1/missing store unchanged and invalid response rejection; 4 new QML scenarios plus 3 regressions passed. Group mutation UI, IPC and live rollout remain open.
      - RP-04D.02C.02 [DONE: source group mutation UI]: consented create/rename/delete and membership editor, preserves off-page memberships, exact revision and fresh readback via local CLI. Actual isolated lifecycle test and 7 QML regressions passed; 221 Rust tests passed. No automatic migration or live rollout. Group IPC remains open.
      - RP-04D.02C.03A [DONE: metadata-only import preview]: bounded strict JSON batch, read-only consistent metadata snapshot, normalized structural similarity and repeated/invalid rows. 223 regular Rust tests passed. No credential entry, merge, actual import or connection activation. See METADATA_IMPORT_PREVIEW.md.
      - RP-04D.02C.03B [DONE: reviewed append-only metadata import]: exact input and profile snapshot checksum, explicit consent and existing storage, immediate transaction, skip structural similarity/repetition, stale rejection and rollback. 227 regular tests passed. No credential entry, update of existing profiles, legacy reimport or GUI rollout.
      - RP-04D.02C.03C [DONE: source import preview/apply UI]: metadata-only bounded input, exact review, consent, strict receipt validation, real local CLI lifecycle and eight QML regressions passed. 227 Rust tests passed. No live rollout or legacy reimport.
      - RP-04D.02C.04A [DONE: explicit local metadata reimport]: stable IDs, expected revisions, bounded review/apply, transactional metadata-only replacement, unchanged rows keep revisions and group references preserved. Bound credential endpoint changes refused. 230 regular Rust tests passed. Automatic legacy/subscription reconciliation, reimport UI and daemon mutation coordination remain open.
      - RP-04D.02C.04B [DONE: source reimport UI]: exact identity/revision review and receipt validation, consented updates, unchanged rows and group relationships preserved; actual isolated CLI/QML lifecycle and nine prior scenarios passed. 230 Rust tests passed. No live rollout or automatic source synchronization.
- RP-04E [PARTIAL]: subscription lifecycle and preservation of references.
  - RP-04E.01 [DONE: manual metadata source registry]: explicit SQLite v2-to-v3 migration, source CRUD and stable item-to-profile references, revision fencing, rollback, profile deletion protection and preserved references through metadata reimport. Local CLI only; 234 regular Rust tests passed. See SUBSCRIPTION_REGISTRY.md.
  - RP-04E.02 [DONE: reviewed local metadata snapshots]: bounded preview/apply, source and profile revisions, added/updated/unchanged/detached entries, stable IDs for retained keys, shared dependency guards, preserved group memberships and atomic rollback. 239 regular Rust tests passed. Historical reattachment, external fetch and automatic synchronization remain open. See SUBSCRIPTION_REGISTRY.md.
  - RP-04E.03 [PARTIAL]: supported source retrieval, refresh history and scheduling, UI/IPC, isolated acceptance.
    - RP-04E.03A [DONE: local refresh history]: explicit v3-to-v4 migration, atomic success record, best-effort failure record, bounded retention, last outcome timestamps and CLI pagination. 244 regular Rust tests passed. No live migration. See SUBSCRIPTION_REGISTRY.md.
    - RP-04E.03B [DONE: source read-only history UI and inventory]: bounded local CLI pagination, source selection, last outcome timestamps and counts, old-schema refusal and response validation. Two actual isolated CLI/QML scenarios plus ten regressions passed. No live rollout or mutation UI.
    - RP-04E.03C [PARTIAL]: supported retrieval, retry/scheduling, historical reattachment, IPC and integrated acceptance.
      - RP-04E.03C.01 [DONE: selected local metadata file and advisory review schedule]: bounded local file retrieval, exact reread/consent, history-based due/retry/backoff/review-required decisions. 249 regular Rust tests passed. No remote fetch or active worker. See SUBSCRIPTION_REGISTRY.md.
      - RP-04E.03C.02 [PARTIAL]: supported remote source retrieval, durable schedules and execution lifecycle.
        - RP-04E.03C.02A [DONE: persistent review policy]: explicit v5 migration, consent and independent revision, default disabled, durable interval/retry settings, actual CLI assessment. 250 regular Rust tests passed. No worker or remote retrieval.
      - RP-04E.03C.03 [PARTIAL]: historical reattachment, subscription mutation UI and IPC acceptance.
        - RP-04E.03C.03A [DONE: exact historical reattachment]: explicit v6 migration, bounded detached identities, reviewed exact revision/spec reattachment, stable profile/group identity, deletion guards and actual CLI. 253 regular Rust tests passed. No live migration or UI/IPC.
- RP-04F [PARTIAL]: exact-route probes, persisted history, freshness and bounded monitoring.
  - RP-04F.01 [DONE: native one-shot probe history]: explicit v7 migration, exact profile/revision/destination, real local refusal capture, bounded retention, pagination, stale/expired/clock guards. 256 Rust tests passed. See NATIVE_PROBE_HISTORY.md.
  - RP-04F.02 [PARTIAL]: summaries, daemon exact-session persistence, other engines, bounded monitoring, cancellation, events and UI.
    - RP-04F.02A/B [DONE: retained-window metrics]: exact profile/revision/destination, full retained sample counts and success rate, consecutive failures with truncation indicator, successful-only latency min/max/mean and nearest-rank P50/P95. No migration. 258 regular Rust tests passed.
    - RP-04F.02C [DONE: opted-in native daemon session history]: explicit v8, separate exact incarnation/target history with listener generation, revision revalidation, bounded retention and actual isolated daemon refusal capture. No live migration or other engines.
    - RP-04F.02D [DONE: bounded manual native diagnostic concurrency]: four admitted IPC probes per daemon, existing per-session/global budgets preserved, immediate busy refusal, cancellation/re-admission and real five-session test. No automatic batch/group orchestration or cross-process CLI cap. 262 regular Rust tests passed.
    - RP-04F.02E [DONE: opt-in native session monitor]: IPC v7, monotonic interval, shared four-probe admission, exact identity and revision guard, disable/session shutdown, memory-only policy; actual first scheduled loopback attempt and pure recurrence tests. No restart persistence.
    - RP-04F.02F [DONE: prepared native group admission]: exact group revision snapshot, per-member partial admission receipt, missing/ambiguous/busy refusal, shared budgets. No automatic creation, group completion verdict or other engines.
    - RP-04F.02G [PARTIAL: sampled pollable events]: bounded 64-event journal, epoch and sequence, appearance/phase/removal observations; actual isolated IPC test. Push/lossless event delivery remains open. 265 regular Rust tests passed.
    - RP-04F.02H [DONE: source native monitoring/metrics UI]: explicit enable/disable, group admission receipts, sampled events and scoped historical metrics, v8 read-only gate. Actual isolated daemon/CLI/QML test plus 15 prior scenarios passed. No live rollout or push stream.
- Provider registry and adapters: SOCKS5, HTTP(S), SSH, sing-box/Xray-backed VMess/VLESS/Trojan/Shadowsocks; validate capabilities/configs. WireGuard/OpenVPN/L2TP after baseline.
- Provider discovery, version checks, explicit install, process supervision, local ports, health probes, redacted logs; enforce host key verification for SSH.
- Migrate profile import/share links, Throne/v2rayN import, subscriptions, deduplication, refresh, health history.
- Acceptance: real provider integration tests and sanitized fixtures; no Python runtime dependency after parity.

## RP-05 — applications and routing parity [P0, TODO]
- RP-05A: application discovery and static runtime detection with confidence/evidence.
- RP-05B: launch modes, automatic compatibility and group precedence.
- RP-05C: launch guard and recovery alternatives; fail closed by default.
- RP-05D: managed launchers, backup/restore, wrappers and process-tree tracking.
- Desktop entry discovery and icons, groups, rule precedence, launch environment, Electron arguments, persistent desktop overrides and restoration.
- Preserve existing user-visible behavior; detect unsupported per-app proxy modes, no claim of transparent routing in basic mode.
- Acceptance: launch and restore on isolated test fixtures, no real user desktop entries overwritten during testing.

## RP-06 — per-app/per-group network routing and safety [P0, TODO]
- RP-06A: platform ADR, capability matrix and isolated routing proof of concept.
- RP-06B: narrow privileged helper, owner authorization and transactional route lifecycle.
- RP-06C: per-app/group/whole-device routing with IPv4/IPv6/TCP/UDP/DNS capability checks.
- RP-06D: kill switches, leak prevention and failure/crash recovery.
- RP-06E: advanced deterministic route rules, conflict tests and Iran/local bypass.
- Separate Linux adapter and narrowly scoped polkit/system service helper; TUN, nftables and policy routing as appropriate. Separate explicit consent.
- Migrate domain/CIDR include/exclude, local and Iran rule sets, DNS behavior, reconnect and cleanup; transactional rollback on failure.
- Acceptance: isolated network namespace tests; no modifications to live network during development; verify leak prevention for supported routing modes and cleanup.

## RP-07 — legacy migration and UX [P0, TODO]
- Read-only discovery of old data, schema validation and migration preview. Backup before write, atomic conversion, keep legacy untouched until approval. Detect already migrated records; preserve IDs and group relationships.
- Lightweight UX: Add Application next to Add Group, icon list, plain-language errors, advanced networking opt-in.
- Acceptance: parity checklist, old settings remain recoverable, no accidental credential exposure; test both clean install and migration.

## RP-08 — distribution and upgrade [P0, TODO]
- RP-08.UX01 [P0, TODO / release gate]: branded terminal installer and optional rich log view for Core, Plugin and Engines, real transfer/stage telemetry, non-TTY/NO_COLOR/JSON compatibility; shared UI contract in INSTALLER_EXPERIENCE.md.
- CI tests, pinned dependency builds, checksums, signed manifests, license/SBOM review, artifact publication; produce installable plugin repository at its root with manifest and payload. No publishing private runtime files.
- User command (example only): omarchy plugin add https://github.com/<owner>/roxiproxy-plugin.git --enable
- Verify plugin add/update/remove from a real test Git repository; Core update uses versioned atomic install and rollback; disable/remove plugin must not automatically delete shared Core or settings. Explicit Core uninstall and privileged helper cleanup separate.
- Acceptance: fresh user installs without Python/Cargo/npm; compatible preinstalled Core reused; old/corrupt/offline/incompatible cases handled; real upgrade and rollback evidence.

## RP-09 — GPUI and other platforms [P1, TODO]
- Independent desktop client shares IPC and domain services, no duplicate daemon. Linux first; Windows platform-specific routing, installer and IPC later.
- Package-manager distribution (Arch/AUR, other Linux packages, Windows installer) after core lifecycle stabilizes.
- RP-09.DE01–04 [P2, DEFERRED]: common GPUI desktop compatibility and optional tray, KDE Plasma QML widget, GNOME GJS extension, real compatibility acceptance. See DESKTOP_INTEGRATIONS.md. No dependency additions now; current Omarchy-first P0 unchanged.

## RP-10 — Browser VPN providers and optional bridge [P3, BACKLOG / DEFERRED]
- RP-10.01 [TODO]: assess VeePN and other browser VPN providers (e.g. Browsec, Windscribe, Planet VPN) for supported APIs, authentication, upstream protocols, licensing/terms and security; unofficial integrations are experimental and opt-in.
- RP-10.02 [TODO]: prefer native Rust provider adapters where authorized and feasible; expose owner-local SOCKS5/HTTP CONNECT via existing Core, without requiring the browser or a separate VPN client. Use Action + DTO and provider contracts.
- RP-10.03 [TODO]: investigate an optional Firefox/Chromium extension + Native Messaging bridge for browser-mediated HTTP(S) requests when native access is unavailable. A browser extension alone cannot expose a local TCP listener or guarantee arbitrary TCP/UDP tunneling; document supported traffic and browser lifecycle dependencies.
- RP-10.04 [TODO]: integrate eligible providers into existing QML profiles, country/server selection, per-app routing, health probes, last probe details and fallback selection; secure credential/session storage, redacted logs, explicit errors and no silent direct fallback.
- Acceptance: isolated real-provider tests (with authorized access), DNS/routing leak checks, protocol capability reporting, disconnect/reconnect and failure handling; do not claim TCP/UDP/TUN support until verified. No changes to the installed plugin or live network during development.
- Scheduling: deliberately deferred until Core, installer, migration and routing/provider parity are stable. Not a P0 release gate; no implementation or dependencies introduced now.

## RP-11 — provider and import expansion [P1, TODO]
- RP-11A modern/standard proxy additions; RP-11B VPN protocols; RP-11C mesh and other provider evaluation; RP-11D external provider SDK; RP-11E additional import sources. See F-025–028 and F-033. Each adapter requires capability evidence; do not imply universal routing support.

## RP-12 — advanced connection intelligence [P2, TODO]
- Explicit policy-driven failover, chaining, load balancing, smart selection, traffic analytics, quality scoring and provider distribution. Never silently fall back to direct; dependency-safe chain import remains P0.

## RP-13 — RoxiProxy interactive TUI and monitor [P3, BACKLOG / DEFERRED]
- First-class menu-driven terminal client, not just a dashboard. `roxiproxy tui` and `roxiproxy monitor`; proposed Ratatui/Crossterm/Tokio. See TUI.md.
- RP-13.01 shell, Core status/service actions after RP-02.04.
- RP-13.02 connection CRUD/lifecycle, probes, timelines and histograms after RP-04.
- RP-13.03 attributed live RX/TX and bounded opt-in speed tests after RP-04F/provider capabilities.
- RP-13.04 applications/groups, subscriptions/import, engines and launch recovery after RP-04/RP-05.
- RP-13.05 routing, device, DNS and kill switch controls after RP-06.
- RP-13.06 events/logs/settings, command palette, terminal UX and integration tests.
- Shared versioned IPC and Action + DTO, no direct configuration/engine access, no fabricated metrics, no silent direct fallback. TUI is P3, deferred until Core, installer, Omarchy integration and provider/routing parity are stable. Do not start TUI implementation or add dependencies unless explicitly reprioritized; current RP-02.04 priority is unchanged.

## RP-14 — Optional Android VPN Runtime & Automation Engine [P3, LAST PRIORITY / DEFERRED]
- RP-14.01: feasibility and capability matrix for ReDroid, Waydroid and Android Emulator headless; assess Android VPNService/TUN, binder/KVM/container permissions, CPU/RAM/storage, APK ABI, optional Google services and licensing. Explore a stripped AOSP/RoxiDroid image only after measurements; no promised size or universal compatibility.
- RP-14.02: reuse RP-04B/F-022 engine lifecycle for a shared on-demand Engine Manager covering all optional external engines. Never bundle, install, download, enable or start Android runtimes, images, ADB, scrcpy, automation tooling, or other optional engines by default. Detect/reuse compatible existing engines; show version, source, download/installed size, free space, requirements and explicit install consent. Verify pinned artifacts/digests/signatures where available; support progress, cancellation, retry, repair, update, rollback, disable and explicit uninstall; retain user profiles/data unless separately approved. No hidden privileges or arbitrary shell; surface supported host dependencies and require consent for privileged changes.
- RP-14.03: isolated on-demand headless Android instances, persistent private data, bounded resources, start/stop/idle policies, separate app/VPN profiles, optional APK installation and on-demand scrcpy interactive sessions. Prefer ReDroid for evaluation, Waydroid for desktop compatibility, AVD/KVM as fallback; choices are conditional on real tests.
- RP-14.04: Android-specific adapters and versioned declarative automation profiles (ADB/UI Automator, resource IDs/accessibility/text first), connect/disconnect/server selection, permission prompts with consent, wait and close ads only when legitimately dismissible, bounded retries, unknown-screen InteractionRequired/manual fallback, optional semantic macro recorder and later opt-in vision/OCR. No bypass of required ads, rewards, CAPTCHAs or service restrictions.
- RP-14.05: owner-local SOCKS5/HTTP bridge via the Android VPN, exact-route readiness and health probes, explicit TCP/UDP/DNS/IPv6 capabilities, fail-closed routing and kill switch verified across disconnect, VPN exclusions, crashes and recovery. No silent direct fallback; do not assume ADB TCP forwarding supports UDP.
- RP-14.06: integrate optional Engine Manager/provider profiles with existing QML/CLI/TUI/GPUI through versioned IPC, Action + DTO and provider contracts; report real runtime metrics, installation and connection state; no duplicate routing backend.
- Acceptance: default clean install contains no optional runtime payload or implicit download; install only selected engine on consent, verified artifacts and cancellation/rollback/uninstall preserve unrelated engines and user data. Isolated real VPN tests cover interactive and automated connection, permitted ad dismissal, unknown screens, endpoint readiness and network leak prevention. Measure actual download size, installed footprint and idle/active resource usage by architecture/version; document limitations.
- Scheduling: absolute last backlog priority, after existing RP-01 through RP-13 work and release gates; not a P0 gate. No implementation, package installation, downloads or dependencies now. Existing current task remains unchanged.

## Release gates
P0 complete, real Omarchy clean-install/update tests, provider and migration parity, no unmanaged privileged changes, documented supported platforms, verified artifacts and rollback. Record exact commands, test output and remaining limitations for every task. Work on existing main when a repository is initialized; no new worktree or branch without explicit authorization.

### Stabilization after RP-04C.04B.02A
- [DONE: focused stabilization] explicit owner unlock, regression and 20 parallel suite runs, 206 regular tests, compact debug binaries (Daemon 9.33 MB), fresh existing Native/SSH real local route acceptance, additive live Omarchy Core tab deployment preserving local legacy changes. Official Core trust/release and previously blocked external route acceptance remain open. See STABILIZATION_2026_12_07.md.
