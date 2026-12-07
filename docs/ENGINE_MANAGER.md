# Engine Manager — implementation design (RP-04A/B/C, P0)

Status: RP-04A registry and read-only discovery implemented (PROVIDER_REGISTRY.md); RP-04B.01 signed local installation and responsive Tile UI development implemented (ENGINE_INSTALLATION.md). Runtime, online acquisition and full version management remain open. Keep separate from RP-03 Core service management. User-approved UI requirement: **Tile-based engine catalog**, not a list/table as the default presentation.

## Catalog layout
Use a responsive grid of independent reusable EngineTile components (two or more columns when panel width permits, one column on narrow layouts). Compact uniform cards, Omarchy native theme colors, clear spacing, engine icon/name, short description, supported protocols/capability summary, detected installed version or unavailable state, and an explicit primary Install/Manage action. Show status and errors in text as well as color; keep tile state stable during refresh. Distinguish built-in/native providers (such as basic SOCKS/HTTP), external engines and OS-provided capabilities; do not offer a fake binary installation for a native provider. Search/filter by installed/available/attention and engine capability; installed and available engines may be separate groups of the same tile grid. Provide a details view or expanded tile for advanced controls without overcrowding the catalog.

Examples of future tiles: sing-box, Xray, Mihomo, Hysteria 2, TUIC, OpenVPN and WireGuard (availability and implementation depend on the provider roadmap, and protocol implementations may share an engine). Do not advertise unsupported engines as installed or available. Existing system installations and managed installations must have distinct provenance. Show real version, update availability only when verified, and explicit unknown or unsupported states. A tile may show number of running instances and measured health, not infer internet connectivity merely from process status.

## Operations and UX
- No mandatory engine downloads on Core install. Install each optional engine only on explicit request; show source, exact version, verification method, size if known, privilege needs and consent before any mutation.
- Per-engine Install/Manage, progress, Update, version selection, Repair and Uninstall where supported; external/package-managed engines are read-only unless an authorized adapter explicitly supports management. Never overwrite another installation.
- Details: instance list, connection references, ports/endpoints, status, supported protocols, redacted logs, resource metrics where actually measured. Start/stop/restart individual instances through Core; do not confuse installed engine with running instance.
- Prevent uninstall/update that would break active dependencies without explicit dependency review, consent and safe recovery. No silent proxy fallback or accidental direct routing.
- All error, queued, installing, installed, updating, unavailable, external, conflict and failure states derive from typed Core API and real progress. Avoid fabricated percentages/metrics. Confirm destructive or disruptive actions; keyboard/focus support and RTL/translation. Tiles share the same backend across QML, future GPUI and CLI/TUI; no separate engine state or direct shell in UI.
- Architecture follows Action + DTO: capability registry and persistent engine catalog in Rust, verified acquisition/installation with provenance and locking, lifecycle and instance supervision independent of UI. QML consumes DTOs and IPC; no provider credentials in tile metadata.

## Implementation and acceptance
RP-04A defines the typed engine catalog, provider capabilities and provenance. RP-04B implements optional verified engine installation/management, independent instances and the responsive Tile UI. RP-04C connects actual baseline provider adapters (sing-box/Xray and native/SSH where applicable). RP-11 adds additional engines later. Do not start these before current RP-03 work is complete unless explicitly reprioritized.
Acceptance: responsive tile layout at narrow/wide sizes, actual detected installations, install on demand without Core reinstall, exact source/version and correct action gating; verify dependency protection and real progress/health; test isolated managed and external installations, missing engines and failure states. No active-system engine installation during development acceptance without authorization.

## Shared installation experience
Each engine tile shows its real operation progress and opens the reusable installation card with optional sanitized Log Viewer. Match Core and Plugin installation visual language, measured download data and safe terminal presentation; INSTALLER_EXPERIENCE.md is a P0 acceptance requirement.

RP-03.UX01B implements measured per-file download telemetry and private bounded operation history with manual status refresh and fresh-process restoration. See INSTALLER_TELEMETRY.md for contract, evidence and remaining release gates.

RP-04B.01: nine actual catalog tiles, fixed signed local sing-box/Xray installation, independent post-install verification, filters and reusable InstallerProgressCard/Log Viewer. Actual engine instances, online signed acquisition, dependency-safe version management and full host acceptance remain RP-04B.02/.03 and RP-04C.

RP-04B.02 implements daemon-owned foreground instance supervision, signed version leases, exact local endpoint verification and v3 list/stop; see ENGINE_SUPERVISOR.md. Real isolated sing-box listener acceptance passed, not upstream route verification. RP-04B.03 online acquisition/version maintenance/Tile Manage remains next.

RP-04B.03 adds optional independently pinned HTTPS acquisition, observed transfer events, verified version selection/unselect, local repair quarantine, exact verified removal, durable runtime fences, explicit version probe and scoped history/Manage UI. See ENGINE_MAINTENANCE.md for evidence and outstanding acceptance gates.
