# RoxiProxy — product feature registry

Source: product specification supplied 2026-12-07, reconciled against main at ed0acf4.
Any application. Any protocol. Any route. This is a product goal, not a current guarantee.
DONE means independently verified Rust functionality; PARTIAL means foundational implementation only; TODO means no Rust acceptance evidence. Legacy Python evidence is tracked separately. IDs are stable and stages refer to ROADMAP.md.

| ID | Stage | Priority | Rust status | Feature and acceptance scope |
|---|---|---|---|---|
| F-001 | RP-01.01–03 | P0 | DONE | Workspace, CLI identity, XDG/TOML, atomic config save, structured CLI errors; diagnostic only, not daemon health. |
| F-002 | RP-01.04–07 | P0 | PARTIAL | Versioned local IPC, request IDs, version/capability negotiation, frame/time limits, owner authentication, cancellation, event subscriptions, bounded streaming/reconnect, daemon lifecycle and actual health. RP-01.04–07 Linux development foundation verified including versioned events, bounded streaming, explicit subscription cancellation and fresh-snapshot reconnect. Future domain-operation cancellation, automatic client reconnect and Windows transport remain separate scope; see EVENTS.md. |
| F-003 | RP-04A | P0 | PARTIAL | Typed domain models, stable IDs, transactional storage, migrations, integrity, concurrent writes, backup/restore; only TOML config foundation exists. |
| F-004 | RP-04A/RP-06B | P0 | TODO | Secure credential storage, redacted logs/errors/export, least privilege, loopback-only unless explicitly authorized LAN access, OS authorization and privileged separation. |
| F-005 | RP-02 | P0 | PARTIAL | One plugin-add command, detect existing Core, consent to verified install, architecture checks, signed artifact, offline payload/fallback, atomic update/repair/rollback, systemd user service; no Python/Cargo/npm needed. RP-02.01–03 development verification, initial atomic installation and offline bootstrap/reuse verified; HTTPS fallback implemented but published-release success unverified; production trust, native UI, service lifecycle and upgrades pending. |
| F-006 | RP-03/RP-08 | P0 | TODO | Native QML onboarding, real start/restart/update/repair/error states, package ownership, plugin removal preserves shared Core/data; reproducible CI, signed releases, SBOM/license, real add/update/remove/rollback. |
| F-007 | RP-09 | P1 | TODO | GPUI Linux/Windows, shared Core, Windows named pipe or reviewed equivalent IPC, platform services, Arch/AUR and other packaging. |
| F-020 | RP-04A | P0 | TODO | Provider contract: metadata, availability, capabilities, install requirements, schema/validation, import/connect/disconnect/health/status/stats/logs/export/cleanup; unsupported operations explicit. |
| F-021 | RP-04A | P0 | TODO | Capability-based registry; typed SOCKS/HTTP/interface/tunnel/native routing outputs; IPv4/IPv6/TCP/UDP/DNS compatibility matrix; no universal SOCKS assumption. |
| F-022 | RP-04B | P0 | TODO | Engine discovery, version/path/custom executable, verified install, provenance, independent per-connection lifecycle, concurrent engines/instances, dynamic ports, healthy reuse, actual endpoint readiness. |
| F-023 | RP-04B | P0 | TODO | Single-flight startup, collision/race prevention, stop isolation, crash detection, bounded restart/backoff, resource limits, idle cleanup; running process is not internet health. |
| F-024 | RP-04C | P0 | TODO | HTTP/HTTPS, SOCKS5, SSH dynamic forwarding with host key verification; sing-box/Xray adapters for VMess, VLESS, REALITY, Trojan, Shadowsocks; preserve transport/TLS and test actual routes. |
| F-025 | RP-11A | P1 | TODO | SOCKS4, SSR, Hysteria2, TUIC, AnyTLS, NaiveProxy; individual capability/interoperability tests. |
| F-026 | RP-11B | P1 | TODO | OpenVPN, WireGuard, L2TP/IPsec, IKEv2, SSTP; interface output, privilege boundaries and connection-specific routing. |
| F-027 | RP-11C | P1 | TODO | Evaluate Tailscale, ZeroTier, NetBird, Tor, Cloudflare WARP; verify authorization, client support and lifecycle ownership. |
| F-028 | RP-11D | P1 | TODO | External provider SDK, versioned IPC, manifest/trust/permissions, isolation/failure handling; no unstable Rust dynamic ABI. |
| F-030 | RP-04D | P0 | TODO | Profile/connection CRUD, groups, search, expand/collapse, drag/drop, country/vendor/use grouping, group default, preserve members on deletion unless explicit confirmation. |
| F-031 | RP-04D | P0 | TODO | Throne, v2rayN, clipboard, links, subscriptions, files, sing-box/Xray JSON; read-only sources, preserve groups/names/full config/engine/IDs/app references. |
| F-032 | RP-04D | P0 | TODO | Preview, transactional import, dependency/chain/front/landing proxy detection, dedupe, unsupported report, idempotent reimport; never flatten broken chains. |
| F-033 | RP-11E | P1 | TODO | v2rayNG, NekoBox, Clash/Mihomo, Hiddify, OpenVPN/WireGuard config import; fixture-based compatibility. |
| F-034 | RP-04E | P0 | TODO | Subscription manual/auto refresh, timestamps/history/errors, new/updated/removed entries, stable IDs/references, duplicates, expiry/quota where available, validation before commit. |
| F-035 | RP-04F | P0 | TODO | Real exact-connection probe, latency, HTTP status, endpoint, timeout, checked-at, engine status, stable errors; never probe via direct or wrong connection. |
| F-036 | RP-04F | P0 | TODO | Persistent last probe/history, freshness, success rate, consecutive failures, histogram, quality status, bounded concurrent manual/periodic/group/all probes, cancellation and health events. |
| F-040 | RP-05A | P0 | TODO | Linux discovery: desktop entries/native/user executables, AppImage, Flatpak, Snap, wrappers, PWA/web apps; stable ID, icon/name/description, executable/args/runtime/source/running processes/group/saved/effective connection. |
| F-041 | RP-09 | P1 | TODO | Windows installed/start menu/executable/portable, MSIX/Store when supported; identity and metadata. |
| F-042 | RP-05A | P0 | TODO | Runtime detection Electron, Tauri, Wails, Neutralinojs, NW.js, CEF, WebView, PWA, native/unknown; confidence/evidence/warnings, static inspection only, no execution of unknown code. |
| F-043 | RP-05B/RP-06 | P0 | TODO | Direct/Automatic/Application Proxy/Network Proxy/Whole Device modes, compatibility by runtime/provider/platform; env, Chromium flags, app-specific config/adapters; no false routing guarantee. |
| F-044 | RP-05B | P0 | TODO | App group CRUD/drag/drop, group connection/mode/compatibility, group overrides individual and clearing restores individual, delete preserves apps, group health/DNS/kill switch with RP-06. |
| F-045 | RP-05C | P0 | TODO | Launch Guard: resolve effective connection, start engine, wait endpoint, fresh actual probe, then launch; failure defaults to cancel, never silent direct. |
| F-046 | RP-05C/RP-07 | P0 | TODO | Recovery dialog same screen with alternatives, group, last probe/latency/time/error/engine; successful recent probes first, retest alternative, one-run override unless explicit save; direct only explicit, cancel/close/dialog failure abort. |
| F-047 | RP-05D | P0 | TODO | Launch once/always/direct/alternative/remove saved, managed launcher backup/restore, preserve args/env, process tree/children, single-instance detection, app adapters for wrappers (Antigravity dynamic endpoint). |
| F-050 | RP-06A/B | P0 | TODO | Per-app/per-group network routing independently of proxy support, Linux ADR compare cgroup v2/scopes/nftables/policy routing/TPROXY/TUN/namespaces/process tracking; narrow privileged helper, polkit. |
| F-051 | RP-06C | P0 | TODO | Whole-device routing, DNS/IPv4/IPv6/TCP/UDP capability-aware paths; unsupported traffic fails explicitly, no silent fallback; isolated simultaneous route tests. |
| F-052 | RP-06D | P0 | TODO | App/group/device kill switches, DNS and IPv6 leak prevention, failure/recovery, safe cleanup/firewall rollback/crash recovery; launch guard is not runtime kill switch. |
| F-053 | RP-06E | P0 | TODO | Domain/IP/CIDR/include/exclude/local/country/Iran bypass, DNS routing, split tunneling/process routing; deterministic precedence and conflict tests. |
| F-054 | RP-09 | P1 | TODO | Windows WFP/Wintun/process routing/service/interface ADR, isolation and supported mode tests; no implicit equivalence with Linux. |
| F-060 | RP-07 | P0 | TODO | Read-only legacy migration preview/backup/atomic conversion, stable references, no data loss, independent Rust parity checks. |
| F-061 | RP-03/RP-07 | P0 | TODO | Native minimal Apps/Connections/Whole Device/Advanced navigation, RTL/LTR, theme, keyboard/accessibility, responsive compact consistent spacing; advanced jargon hidden. |
| F-062 | RP-07 | P0 | TODO | App icons/status/saved connection, searchable add popover beside add group, inline rename/delete red icon only, confirmation, drag/drop; connection list group/last probe/time/latency/engine, details for technical fields, import source-specific forms. |
| F-070 | RP-12 | P2 | TODO | Automatic failover/fallback, proxy chaining, load balancing, smart selection, traffic analytics, quality scoring, extensible provider distribution; explicit fallback policy/no silent direct. |
| F-071 | RP-10 | P3 | TODO | Browser VPN provider evaluation and optional authorized Native Messaging bridge; preserve existing deferred roadmap. |
| F-072 | RP-13.01/RP-13.06 | P3 | TODO | Full menu-driven terminal client, Core lifecycle, settings, command palette, keyboard/mouse, terminal restore, live events/logs, reconnect; shared IPC and no duplicate backend. |
| F-073 | RP-13.02/RP-13.04 | P3 | TODO | Interactive connection CRUD/lifecycle, exact-route probes, application/group assignment and launch, subscriptions/import preview, engines and recovery dialogs; capability-aware actions. |
| F-074 | RP-13.02/RP-13.03 | P3 | TODO | btop-style live latency/throughput graphs, latency histogram and rolling statistics, attributable RX/TX counters, bounded opt-in download/upload speed tests, cancellation and explicit stale/unsupported states. |
| F-075 | RP-13.05 | P3 | TODO | Interactive routing, DNS, device mode and kill switch controls via authorized Core operations, confirmations and rollback; no direct privileged shell. |
| F-076 | RP-14.01/RP-14.02 | P3 (last) | TODO | Optional on-demand Engine Manager for all external engines; no default runtime payload/download/start; explicit consent, detection/reuse, pinned verified artifacts, sizes/requirements, progress/cancel/repair/update/rollback/disable/uninstall, preserve user data. |
| F-077 | RP-14.03 | P3 (last) | TODO | Optional Android headless providers ReDroid/Waydroid/AVD; isolated instances, resource limits, APK management, persistent private data, on-demand lifecycle and optional scrcpy UI. |
| F-078 | RP-14.04 | P3 (last) | TODO | Per-VPN automation adapters/profiles, ADB/UI Automator, consented permissions, legitimate ad dismissal, bounded state machine, manual fallback, semantic macro recorder, optional OCR/vision. |
| F-079 | RP-14.05/RP-14.06 | P3 (last) | TODO | Android VPN-to-proxy bridge, exact-route probes, fail-closed/leak prevention, verified protocol capabilities, shared IPC and UI/CLI/TUI integration with actual metrics. |

## Events and tests
Event contract: ConnectionStarting/Ready/Failed/Stopped, EngineStarted/Crashed, ProbeStarted/Completed, ApplicationLaunched/Exited, RecoveryRequired, SubscriptionUpdated; versioned DTOs, bounded subscriptions, cancellation. Real emitters belong to each implemented domain, not stub success events. Test unit/integration/IPC/provider contract/import/migration/engine lifecycle and concurrency/detection/launch guard/recovery/network isolation/DNS and IPv6 leak/crash/UI. Mock results never count as live internet tests. Live tests isolated, reproducible, and rollback-safe.

## Legacy evidence boundary
Tracked Python/QML snapshot contains discovery, runtime detection, groups, launch rules, import, provider integration, probes and TUN configuration; source review only. The supplied specification reports 32 passing Python tests, 23 Throne profiles in three groups (3/10/10), stable IDs and concurrent two sing-box plus one Xray instances, persistent last probe and launch recovery. These later-version results are recorded as user-reported, not independently reproduced from this snapshot; tracked snapshot has 20 named Python test methods and may predate those features. No live plugin, credentials or runtime data are copied. Establish sanitized parity fixtures before replacing Python.
