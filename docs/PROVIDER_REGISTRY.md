# RP-04A — provider registry and transactional profile foundation

## Decision and architecture

Keep domain registry, profile models, redacted credential type, provider adapter/repository contracts, actions and explicit catalog DTOs in roxiproxy-core/providers. Linux-only persistence adapters live behind cfg(target_os=linux); there is no Qt or desktop-environment dependency. SQLite was selected for the local transactional repository (bundled rusqlite 0.43, pinned by Cargo.lock; no external database service). This is an implementation decision for the development foundation, not a networked database or a migration of legacy user data.

Nine engines and nineteen planned engine/protocol combinations are registered. Native proxy providers (SOCKS5, HTTP, HTTPS), OpenSSH, sing-box and Xray are baseline. Mihomo, Hysteria 2, TUIC, WireGuard and OpenVPN remain deferred. Route output kinds distinguish SOCKS5, HTTP CONNECT, HTTPS CONNECT, interfaces and native routing. Intended output is a design target, not a verified runtime capability. Each IPv4/IPv6/TCP/UDP/remote DNS capability is explicitly unknown until independently verified; eligibility also requires an implemented adapter. No adapters are runnable yet. The initial Rust trait provides validation, connect, disconnect and exact-session probe; default runtime operations return UNSUPPORTED_OPERATION. Status/stats/log/export/import/cleanup and richer operation DTOs will be developed with actual adapters instead of simulated results.

## Read-only inventory

    cd core
    cargo build --workspace --locked --offline
    target/debug/roxiproxy providers --json
    target/debug/roxiproxy engines --json

The catalog is schema v1; the Linux inventory uses existing fixed-name path discovery, bounded PATH candidates and read-only pacman metadata queries. It never executes a discovered binary, downloads anything or writes the profile store. Native planned, binary candidate detected, OS tool detected and not detected are distinct. A binary's name or package metadata is not executable identity or runtime health; version currently means package database version only. No custom/legacy bundled paths or managed signed engine install verification yet. IPC catalog methods and QML tile UI belong to RP-04B; this development CLI reads the shared registry directly. All managed-install-supported/runnable flags are false.

## Transactional profile and credential storage

Explicit SqliteProfiles::open(data_dir) initializes a dedicated profiles directory under the caller's data directory (future standard path ~/.local/share/roxiproxy/profiles/). No DB is initialized by engine discovery. Database is profiles.sqlite3, private directory mode 0700 and file mode 0600; schema v1 with application ID, strict tables and foreign/unknown schema refusal. Repository uses bounded pagination (1–100 per page), 10,000 profile cap, random 128-bit IDs, positive revision numbers, immediate write transactions, two-second busy timeout, full synchronous commits and optimistic revision checks. Insert/update/delete of profile and encrypted credential use one transaction. Host/port, engine/protocol, label, transport and security metadata undergo structural validation; full protocol-specific configuration and import schema are deliberately not implemented. Unsupported/deferred combinations fail explicitly. TLS/REALITY metadata does not prove correct connection behavior. Credentials are separate opaque bounded bytes, not part of ProfileSpec or catalog DTO; secret Debug is redacted and exposed only to authorized internal code. Label-only changes can keep credentials; endpoint/engine/protocol/transport/security changes require explicit replace or remove if credentials exist. Secret reads also require the expected profile revision.

AES-256-GCM via ring with a fresh random 96-bit nonce encrypts each credential blob, authenticating the stable profile ID and endpoint metadata as associated data. A local random 256-bit key is stored separately in owner-only credential.key, created atomically and synced. The DB stores its SHA-256 fingerprint to reject a missing/replaced key without silently generating a replacement. Ciphertext is format versioned; authentication failure returns a redacted error. Secret buffers use Zeroizing where applicable; not a guarantee of all process-memory erasure. This protects against casual DB-only disclosure and undetected ciphertext modification, not a malicious same-UID process, root, or theft of both DB and key. Profile metadata is not encrypted. No claim of secure deletion of disk pages, independent password-based protection, OS keyring integration, backup/restore, key rotation or cross-platform vault yet. Filesystem ownership, symlink, hard-link, mode and sidecar checks reject unsafe existing paths; same-UID races are out of scope. An interruption between first key publication and SQL commit can leave an unused key. User profiles remain untouched.

## Evidence

154 regular Rust tests passed (142 previous + 12 new), zero failed; four opt-in tests not part of this regular run. New tests include unique fail-closed registry, profile/host/credential validation, stable IDs and round trip across reopen, plaintext absence from DB file, owner permissions, optimistic conflicts, actual concurrent writers (one success, one revision conflict), bounded busy writer, endpoint credential protection, missing/replaced key rejection, ciphertext tamper and cross-profile/endpoint binding, foreign schema and symlink protection, default adapter failure and actual CLI candidate nonexecution/no DB writes. Strict Clippy, locked offline build and format passed.

Real read-only inventory on morteza-omarchi: OpenSSH package 10.6p2-1 (/usr/bin/ssh), sing-box 1.14.8-1 (/usr/bin/sing-box), wireguard-tools 1.0.20260223-1 (/usr/bin/wg), OpenVPN 2.7.10-1 (/usr/bin/openvpn). Xray/Mihomo/Hysteria2/TUIC not detected within searched locations. All runnable=false. Native provider planned only. No engine execution or traffic. Package version not a verified upstream engine version.

Regression: 10 real native bridge scenarios passed; real signed bundled QML file-install and fresh-shell history restoration passed again with deliberately unavailable isolated systemd. Official Omarchy manifest validation passed. Debug CLI 42,687,400 B, daemon 34,089,688 B, each under 64 MiB artifact cap. Bootstrap debug 74,493,448 B (separate plugin binary); optimized release sizing remains RP-08. Live plugin, permanent service, user profile data and network untouched.

## Remaining
RP-04A development foundation is done, not full F-003/F-020/F-021 acceptance. RP-04B next: verified managed engine releases, runtime process ownership/lifecycle and inventory IPC, reusable Tile UI with shared InstallerProgressCard/Log Viewer. RP-04C implements/test real protocol adapters and capability-specific readiness; RP-04D exposes complete profile/config CRUD/import/group schema. Further schema migrations, backup/restore and key management need explicit acceptance. No fake availability or silent direct fallback.

RP-04B.01 moved fixed-name discovery and the read-only engine inventory into shared Core modules, and added separately signed local version installation and QML catalog. See ENGINE_INSTALLATION.md. Runtime adapters and IPC remain pending.

RP-04C.01 implements native single-stream TCP tunnel connectors and a read-only exact saved-profile HTTPS probe; catalog adds tunnel_connector_implemented separately from route-session adapter_implemented and verified capabilities. See NATIVE_PROXY_ADAPTERS.md.

RP-04C.02 adds typed, supervised OS OpenSSH dynamic forwarding with strict pinned Ed25519 host key, key/agent credential resolution and actual local SSH acceptance. See OPENSSH_ADAPTER.md; public profile-start IPC and general route authorization remain open.

RP-04C.03 adds typed external proxy config generators and internal selected signed-version launch with actual binary version gate. Five sing-box configs accepted by check; route acceptance and real Xray validation remain open. See EXTERNAL_PROXY_ADAPTERS.md.
