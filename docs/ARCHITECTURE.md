# Architecture standard

Action + DTO is the project-wide default. QML and GPUI are clients; CLI and IPC are transports; domain actions own use cases. Domain models do not become wire contracts by accident.

A request flows through handler -> request DTO -> action -> domain model / repository / adapter -> response DTO -> transport. For simple internal operations, typed parameters can be used without unnecessary wrappers; boundary DTOs remain explicit. Use a folder for every implemented category even if it has one file.

- actions/: application use cases, one operation per action.
- dto/: explicit request/response data and versioned boundary contracts.
- models/: domain models and invariants.
- handlers/: thin transport orchestration; commands/: CLI argument definitions.
- contracts/, adapters/, repositories/, services/: only when their respective responsibility exists.
- errors/: structured errors; never expose raw credentials or configuration contents in errors.
- main.rs: entrypoint only. No provider or routing business logic.

Crate dependencies point inward: CLI/daemon -> domain, IPC defines wire contract without UI coupling. Providers and platform adapters depend on domain contracts, not on QML. Introduce new crates only when useful. Legacy Python stays as a migration baseline until verified parity.

## Stage sequence
1. RP-01 foundations: workspace, config, CLI, IPC, daemon, discovery, integration.
2. RP-02 bootstrap: discover, verify signed artifacts, atomic install, user service, rollback.
3. RP-03 native onboarding and lifecycle UI.
4. RP-04 provider contracts/adapters, profile imports, subscriptions, health.
5. RP-05 application detection, groups and routing parity.
6. RP-06 privileged network helper, isolated TUN tests.
7. RP-07 migration, UX and parity gate.
8. RP-08 release pipeline, real Omarchy add/update/remove and rollback.
9. RP-09 independent GPUI client and platform adapters.

Every new action must have a test or an explicit reason, and every stage records test evidence. No new branches or worktrees by default.

## Product-wide architecture additions
Provider and platform contracts are capability-oriented, not tied to sing-box or a SOCKS endpoint. External plugins use versioned IPC, explicit trust and least privilege; no Rust ABI dependency. Domain actions own routing and storage; UI only sends DTOs and consumes events. Event-driven lifecycle, stable IDs, transactions, cancellation, backpressure, fail-closed routing, secure credentials and compatibility are cross-cutting requirements. Select platform and storage technology with ADRs and isolated evidence, not premature crate proliferation. See FEATURES.md for canonical acceptance scope. Linux per-app/group routing is a P0 gate; GPUI and provider expansion are P1, advanced intelligence P2 and browser VPN RP-10 remains P3.

## Terminal client
RoxiProxy TUI is a first-class client alongside QML and GPUI. Use Action + DTO, shared IPC and lifecycle API; render measured metrics and capability-aware menus. No direct storage, privileged routing or engine access. See TUI.md and RP-13 (P3, deferred).

## Engine Manager UI
RP-04 exposes an independent responsive Tile catalog for optional engines, backed by typed Core catalog/lifecycle APIs. Core installation does not download all engines. See ENGINE_MANAGER.md.

## Desktop environment independence
GPUI is the shared standalone client; optional KDE Plasma and GNOME native clients are deferred P2. Keep desktop-specific integration outside Core and retain authenticated IPC as the authoritative boundary. See DESKTOP_INTEGRATIONS.md.

## Provider registry and local storage
RP-04A adds shared typed catalog/adapter/repository contracts and Linux SQLite profile persistence with revision transactions and AES-256-GCM credentials. Planned metadata and actual executable candidates are not runtime support. See PROVIDER_REGISTRY.md for storage decision, threat model and acceptance limits.

## Engine supervisor
RP-04B.02 introduces a Linux daemon-owned state machine and signed shared version leases; local TCP listener inode/PID verification precedes endpoint publication, with bounded restart and independent owned-child stop. IPC v3 list/stop is opt-in; v1/v2 compatibility retained. Public profile start and route-specific readiness remain RP-04C. See ENGINE_SUPERVISOR.md.

RP-04C.04A adds opt-in IPC v4 read-only saved-profile inventory, separate from v3 owned instance observations; CLI and native QML Core tab consume bounded paginated metadata without credential decryption or activation. See CONNECTION_INVENTORY.md.

RP-04C.04B.01 adds profile-bound lifecycle observation and exact incarnation-fenced stop via IPC v5, CLI and QML. See CONNECTION_LIFECYCLE.md. Public start and actual route readiness remain open.
