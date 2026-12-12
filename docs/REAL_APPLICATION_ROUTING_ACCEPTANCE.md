# Real Application Compatibility & End-to-End Routing Acceptance — P0

Date: 2026-12-12. Host: morteza-omarchi. Status: PARTIAL — legacy source and isolated real transport verified; live app/provider and Rust production gates remain open.

## Actual workstation findings

- Standard ChatGPT desktop entry: env CODEX_CLI_PATH=/usr/lib/chatgpt/resources/codex chatgpt %U. The installed /usr/bin/chatgpt wrapper forwards flags to /usr/lib/chatgpt/ChatGPT; the installed runtime detector identifies Electron with high confidence. It may add flags from codex-flags.conf; arbitrary external wrappers/config and already-running singleton instances are not controlled by this legacy patch.
- Antigravity detector: high-confidence Electron; the old smart-launcher scans common local proxy ports and can reintroduce a default proxy. Existing narrow Antigravity normalization retains the actual binary instead. Telegram detected medium-confidence WebView/WebEngine; that is not proof of proxy support, particularly for MTProto.
- Bundled actual Codex CLI 0.177.3 made no HTTP POST to the synthetic model endpoint with the SOCKS environment. With a local HTTP proxy it made six POSTs; each intentionally got HTTP 401. This is an observed version-specific difference, not a universal claim that Codex never supports SOCKS.

## Implementation

- Clean inherited proxy environment (case-insensitive), only strip inline assignments from the env launcher prefix, preserve app arguments and literal end-of-options payload, remove conflicting Chromium proxy/PAC/bypass/QUIC switches before applying one selected endpoint. Unsupported env switches/malformed proxy flags are refused.
- Narrow installed ChatGPT/Codex executable identity selects HTTP for legacy sing-box mixed inbounds. SSH and legacy Xray SOCKS-only selections are incompatible for these clients; recovery offers explicit alternative/system/cancel, starts no incompatible engine, and does not record app incompatibility as a failed profile probe. Other apps retain SOCKS behavior. No generic HTTP bridge is implied.
- Chromium and inherited child environment use the same selected HTTP endpoint for known mixed-compatible ChatGPT/Codex; HTTPS preflight checks that exact scheme/port with certificate verification, no curlrc or NO_PROXY override. Stored HTTP probe messages identify the protocol.
- Explicit Follow System keeps its previous known-TUN-state check and never starts another proxy engine. It remains a launch-level policy, not kernel containment.

## Independent QA evidence

74 Python tests passed (including actual source CLI cancellation without engine/probe mutation); Rust locked offline workspace: 330 passed, 0 failed, 16 default ignored; cargo fmt and Clippy passed. Rust source unchanged.

Opt-in private Bubblewrap net/PID/user/etc namespaces with loopback only, synthetic HTTP/TLS targets, fresh HOME/XDG/CODEX_HOME, no real provider credentials, no external traffic:

- Actual curl and Chromium transferred marked content through the selected SOCKS fixture despite stale environment/flags; SOCKS refusal prevented curl fallback; Follow System control contacted local target without a SOCKS request.
- Actual installed sing-box mixed inbound relayed HTTP traffic through an independently observed upstream SOCKS fixture. Actual Codex issued six denied POSTs to /v1/responses and Chromium transferred marked content via mixed HTTP.
- Exact selected HTTP CONNECT/TLS health probe validated a disposable certificate and observed HTTP 204. Refusal by the upstream failed the probe.
- Actual source proxyctl one-shot launch independently completed the mixed listener SOCKS readiness, exact HTTP/TLS preflight, persisted HTTP-specific success and exec of actual Codex. Six more deliberately denied POSTs observed. The systemctl active-status response was a fixture; actual systemd ownership/service activation was not certified by this test.
- Optional packaged Electron headless attempt: ChatGPT and Antigravity exposed CDP; ChatGPT had a page but Page.navigate WebSocket failed; Antigravity Target.createTarget WebSocket failed. No marked app request was observed. Neither application's GUI, authentication, browser OAuth, app-specific background/extension requests nor Telegram traffic is accepted. Chromium's separate success is not a substitute.
- No live app was restarted, installed plugin files or real user state changed, no actual TUN activated and no real account contacted. No packet-capture claim or full DNS/IPv6/UDP/kill-switch coverage.

Reproduce from repository root (requires installed Chromium, sing-box, curl, openssl and bundled Codex on Omarchy; optional Electron probe requires Node):

```bash
bwrap --unshare-all --die-with-parent --new-session \
  --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind /opt /opt \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --symlink usr/bin /bin \
  --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$PWD" /qa \
  --chdir /qa --clearenv --setenv PATH /usr/bin \
  /usr/bin/python3 /qa/omarchy-plugin/tests/qa_real_application_routing.py
```

Append --electron for the bounded packaged-app diagnostic. Chromium/Electron --no-sandbox is only used inside the isolated QA namespace because nested Chromium sandboxing is unavailable; do not copy it into production launchers.

## Remaining P0

1. Controlled deployment of the source patch with backup/rollback and explicit live provider/app test selection; do not modify saved rules implicitly. Complete real GUI/account and app-specific request path, independent renderer/child/singleton coverage and Telegram native traffic. HTTP bridge for SOCKS-only engines needs an owned, verified lifecycle if required.
2. Actual physical/TUN packet-path, DNS/IPv6/UDP, OAuth/LAN and restart/failover/revoke tests after production gates. Native Rust RP-06B.06B.03, guarded launch and RP-06D.02 remain open. No legacy observation waives these gates.
