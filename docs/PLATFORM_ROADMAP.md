# Platform roadmap and portability boundaries

Decision recorded 2026-12-10. Planning only: no new platform dependencies, code,
drivers, services, installers or deployment. The owner workstation and clean
Omarchy release remain P0; follow the delivery order in ROADMAP.md.

## Portable product contracts

Reuse Rust domain models, provider adapters where portable, profile/group
policy resolution, revision fencing, route lifecycle, probe/history, diagnostics,
events and capability DTOs. Keep platform-specific identity, discovery, launch,
privilege, routing, DNS, secret storage, IPC, packaging and recovery behind
narrow adapters when a second platform actually requires them. Do not equate
Linux cgroups with Windows jobs or Android UIDs. Keep UI independent from
routing; QML/GPUI/mobile clients consume typed domain interfaces. Use explicit
unsupported/unverified states, not fabricated parity.

## P0.1/P0.2 — owner workstation then clean Omarchy

Complete RP-06B production ownership/recovery, RP-05D launch/environment,
RP-06C/D/E real routing and leak/precedence gates. Test ChatGPT Desktop and
Codex together, separate user-data profiles, standard desktop launch, OAuth,
local SSH, TCP/UDP/DNS/IPv6, concurrent profile routes, crash and cleanup.
Verify exact application egress independently of interface counters. Do not
change the active legacy plugin without approved migration and rollback.
Then test clean Omarchy installation, upgrade/reboot/rollback and release.

## P1.1 — Ubuntu desktop

Reuse the Linux cgroup v2/nftables/policy routing/TUN backend if runtime
capabilities pass. Test supported LTS releases with GNOME, Wayland/X11,
systemd/polkit, AppArmor (including namespace restrictions), UFW/nftables,
NetworkManager/systemd-resolved, Snap/Flatpak and regular desktop apps.
Do not globally disable security controls or flush existing firewall rules.
Plan .deb packaging and standalone client independent of Omarchy shell.
Vanilla Arch (P1.3) and Fedora (P1.4) reuse the same backend; independently
validate rolling kernel/package changes, DE integration, Fedora SELinux
enforcing/firewalld coexistence and appropriate pacman/RPM distribution.
Minimum kernel and tool versions must follow capability tests, not distro names.

## P1.2 — Windows desktop (after Ubuntu)

Assess WFP Application Layer Enforcement for per-app identity and enforcement,
Wintun or reviewed equivalent for IP tunneling. Wintun alone does not classify
application traffic; WFP filtering alone does not implement a forwarding
tunnel. Evaluate user-mode filters first; transparent connect/bind redirection
may require a narrow signed kernel callout driver. Evaluate Win32/MSIX identity,
user/session SID, process handles/start time, Job Objects and breakaway/shared
helpers (a job is not a network route). Preserve existing app launch semantics
and only apply explicit app-local environment overlays. A privileged Windows
service with authenticated named pipes, firewall/VPN coexistence, DNS, IPv6,
UDP/QUIC, per-profile egress, recovery, upgrade/uninstall, driver-signing
and Secure Boot acceptance are mandatory before claiming parity. Validate
supported Windows versions in isolated VMs and on real hardware. Do not disable
driver signing, Defender or Secure Boot as a product prerequisite.

## Deferred — native Android client (distinct from RP-14)

Feasible without root using Android VpnService with user approval and a
foreground service. PackageManager visibility and Android user/profile plus UID
identity replace desktop executable discovery. Allowlist OR denylist packages
with VpnService.Builder; one active VPN per Android user/profile, not one
interface per selected app. Different proxy profiles in one VPN require an
internal flow dispatcher with verified attribution (getConnectionOwnerUid,
API 29+, active VPN, TCP/UDP only; unknown/ambiguous/shared UID must not silently
route direct). Protect upstream sockets from VPN recursion. Kotlin/Android
service owns permission and lifecycle, with Rust NDK/JNI core where useful.
Evaluate always-on/lockdown semantics, VPN conflicts, work profiles, package
visibility/store policy, battery, network changes, DNS/IPv6/UDP/QUIC, OAuth and
crash/reboot recovery. Do not promise unrestricted process inspection or
arbitrary other-app environment/argv changes; Android sandbox forbids the
desktop managed-launch model for ordinary third-party apps. No root dependency
or APK work now. RP-14 remains a separate optional Android-as-provider feature.

## Common acceptance

Per-platform supported modes must be independently demonstrated, including
selected-route evidence, multiple profiles, child/helper attribution where
available, DNS/IPv4/IPv6/TCP/UDP/QUIC, explicit LAN/loopback and policy exceptions,
fail-closed behavior, conflict handling and safe resource ownership/recovery.
Configured, Active and EffectivelyRouted are different states. Unsupported
traffic or identity must be blocked or explicitly reported according to the
reviewed policy, never silently downgraded to direct.

## Official technical references (reviewed 2026-12-10)

- Linux cgroup v2: https://docs.kernel.org/admin-guide/cgroup-v2.html
- nftables socket cgroupv2: https://man.archlinux.org/man/nft.8
- Ubuntu nftables: https://documentation.ubuntu.com/security/security-features/network/firewall/nftables/
- Ubuntu AppArmor: https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/
- Fedora firewall backend: https://fedoraproject.org/wiki/Changes/firewalld_default_to_nftables
- Windows WFP ALE: https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-
- Windows redirection: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection
- Windows Job Objects: https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects
- Windows driver signing: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-signing
- Wintun: https://www.wintun.net/
- Android VpnService: https://developer.android.com/reference/android/net/VpnService
- Android VPN builder: https://developer.android.com/reference/android/net/VpnService.Builder
- Android flow ownership: https://developer.android.com/reference/android/net/ConnectivityManager#getConnectionOwnerUid(int,%20java.net.InetSocketAddress,%20java.net.InetSocketAddress)
- Android package visibility: https://developer.android.com/training/package-visibility
