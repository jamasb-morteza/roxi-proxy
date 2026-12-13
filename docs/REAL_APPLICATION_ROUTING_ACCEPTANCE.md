# Real Application Compatibility & End-to-End Routing Acceptance — P0

Date: 2026-12-13. Host: morteza-omarchi. Status: PARTIAL — legacy source, isolated real transport and application-specific live endpoint routes verified; authenticated GUI and Rust production gates remain open.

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
- For this original 2026-12-12 isolated QA run, no live app was restarted, no installed plugin files or user routing state were changed, no TUN was activated and no real account was contacted. The separate 2026-12-13 deployment and live-route evidence is recorded below. No packet-capture claim or full DNS/IPv6/UDP/kill-switch coverage is made.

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

## Application-specific live endpoint probes — 2026-12-13

- The system TUN was already active before this test (app-proxy-tun.service, omapp0). No TUN activation, restart, profile switch or route-policy edit was performed during acceptance.
- ChatGPT was added to the RoxiProxy application inventory because its desktop entry was installed but absent from the app list. No per-app profile or routing mode was assigned; its existing configured policy remained the already-active global Whole Device policy. The two fixed unauthenticated endpoints (api.openai.com/v1/models and auth.openai.com) both passed TLS verification and returned HTTP 401 and 200 respectively. The probe observed concurrent omapp0 RX/TX byte-counter increases during the two requests: 2/2 reachable, but shared interface activity is not a per-flow route proof.
- Antigravity used its existing saved application-proxy selection and the exact active local SOCKS5 endpoint. antigravity.google, cloudcode-pa.googleapis.com and accounts.google.com all passed TLS verification and returned HTTP 200, 404 and 200 respectively: 3/3. No profile selection or engine was changed.
- Telegram Desktop is explicitly reported as unsupported by this probe because it uses native MTProto/DC transport. No HTTPS substitute is treated as proof of Telegram connectivity.
- Results are persisted in a private, bounded application-probe-history.json store. Only app ID, target hostname, HTTP status, TLS outcome, latency and route metadata are stored; response bodies, credentials and account data are not.
- Fresh-profile process acceptance was also run without credentials or the user's existing application data. The packaged ChatGPT executable started headless in a temporary HOME/XDG/CODEX_HOME; its process tree included the bundled Codex child and established outbound sockets while omapp0 counters increased by 454 RX / 5,454 TX bytes. This is concurrent interface-level evidence, not per-process packet attribution. Owl did not support CDP Target.createTarget, so renderer navigation was not certified.
- Antigravity was started through the installed proxyctl default-run path with a temporary HOME/XDG/user-data-dir. Its process tree opened two established connections to the exact selected local SOCKS5 listener. This verifies the app process uses the selected local proxy; the endpoint probes above separately verify remote TLS reachability through that listener.
- The user's existing ChatGPT and Antigravity sessions were not restarted or interacted with. Temporary QA process groups and profiles were terminated and removed.
- The fixed endpoint probes are live unauthenticated requests through the resolved route, not requests generated by the authenticated application renderer. Shared TUN byte counters show only concurrent omapp0 activity, not that any specific probe used it; they do not establish per-process attribution or certify every app child, singleton, API, OAuth flow, DNS/UDP/QUIC path or kill switch.

## Remaining P0

1. Complete real authenticated GUI/account and app-originated request acceptance: independent renderer/network-service/Codex child/singleton coverage, browser OAuth, and Telegram native MTProto/DC transport. Application probes only establish reachability of the fixed unauthenticated endpoints listed above. RP-06D.04 separately adds a native MTProto challenge and socket attribution; see NATIVE_APPLICATION_TRAFFIC.md.
2. Actual physical/TUN packet-path attribution, DNS/IPv6/UDP/QUIC, OAuth/LAN and restart/failover/revoke tests after production gates. Native Rust RP-06B.06B.03, guarded launch and RP-06D.02 remain open. No legacy observation waives these gates.
