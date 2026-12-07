# Desktop environment integrations — deferred P2 (RP-09)

Support GNOME and KDE Plasma after Omarchy-first core/provider/routing work. No desktop environment owns domain state or requires a different daemon.

## Proposed libraries
- Standalone desktop: GPUI + GPUI Component; one Linux application for GNOME, KDE and Hyprland, later Windows. Pin compatible releases at implementation time. Benchmark memory, startup, Wayland/X11, graphics fallback, keyboard/accessibility and RTL. Qt 6 Quick/QML is a fallback candidate if GPUI compatibility is inadequate, not a second application.
- Omarchy: existing Quickshell/QML client, unchanged.
- KDE Plasma 6: optional native Plasmoid, QML with PlasmaComponents/PlasmoidItem. Share portable DTO/formatting logic, not Quickshell-specific Process, KeyboardPanel or qs.* imports.
- GNOME: optional native Shell extension with GJS, St and Quick Settings/PanelMenu APIs. Test Shell-version compatibility; no forced extension installation.
- Linux tray: optional Rust ksni StatusNotifierItem adapter. KDE can host it natively; GNOME needs a compatible host extension. Detect availability and always provide a standard desktop launcher.
- Optional zbus user-session D-Bus adapter for typed native desktop clients. Existing authenticated versioned Unix-socket IPC remains authoritative; review sender identity, access, event limits and secret redaction before introducing D-Bus mutations. No duplicated state, unrestricted shell or privileged operations on the session bus.

## Deferred milestones
RP-09 standalone desktop remains P1. Additional native desktop integration is P2:
- RP-09.DE01: desktop compatibility ADR, common tray/launcher and capability detection.
- RP-09.DE02: native KDE Plasma widget.
- RP-09.DE03: native GNOME Shell extension.
- RP-09.DE04: compatibility matrix, theme/keyboard/RTL/accessibility, packaging, version support, multi-client concurrency and real host acceptance.

Native clients provide quick status, connection/group selection, active route and launch of the common desktop application. Full Tile-based Engine Manager, graphs, profiles, logs and advanced settings remain accessible via the common app. All clients use typed DTOs and shared Core services. No new dependencies, engine downloads or desktop changes now. Android optional runtimes remain absolute last priority RP-14.
