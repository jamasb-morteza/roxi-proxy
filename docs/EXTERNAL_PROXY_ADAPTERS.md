# RP-04C.03 — typed external proxy configuration and selected-version launch

Development slice delivered; actual protocol route acceptance remains open.

## Credential contract

Existing encrypted profile vault stores schema_version 1 with three
strictly typed objects: auth, transport and security. Schema version 2 adds
the optional VLESS `encryption` value and TLS fingerprint; version 1 cannot
carry either field. Authentication is VMess UUID, VLESS UUID with optional
Vision flow and, in version 2, Xray VLESS Encryption,
Trojan password, or
Shadowsocks password and explicit AEAD method. VMess uses AEAD alter_id=0
and automatic cipher selection. Supported Shadowsocks methods are
aes-128-gcm, aes-256-gcm and chacha20-ietf-poly1305. No SS2022/plugins,
legacy VMess alter-id, arbitrary protocol extensions or raw engine config.
Transport supports TCP, WebSocket path and optional host, or gRPC service
name. TLS uses explicit server name, optional bounded ALPN and, in version 2,
an optional allowlisted fingerprint. VLESS REALITY uses explicit server name, validated
public key, short ID and allowlisted fingerprint; Vision supports TCP with
TLS/REALITY or the Xray VLESS Encryption path. No
insecure certificate bypass. Plain VLESS/Trojan limited to literal
loopback server addresses in this development slice. Shadowsocks is
TCP with protocol encryption, no additional TLS/transport option here.
Unknown fields and metadata/credential mismatches fail before launch.
Transport/security compatibility is deliberately a restricted baseline.

## Config and launch

Separate sing-box and Xray serializers produce one loopback SOCKS inbound
and a single configured upstream outbound, no direct fallback. TCP only:
sing-box UDP reject rule and Xray SOCKS UDP disabled. The sing-box local
DNS resolver resolves configured upstream hostnames; system-wide DNS
leak guarantees are not established. Xray generator follows the current
official documented single-server settings, raw transport, ws/grpc
settings and REALITY password field. Compatibility with older releases
is not established. Sources consulted:
https://sing-box.sagernet.org/configuration/outbound/
https://sing-box.sagernet.org/configuration/shared/tls/
https://sing-box.sagernet.org/configuration/shared/v2ray-transport/
https://xtls.github.io/en/config/outbounds/
https://xtls.github.io/en/config/transport.html
https://xtls.github.io/en/config/transports/reality.html
https://xtls.github.io/en/config/transports/tls.html
https://xtls.github.io/en/config/outbounds/vless.html

Internal start_saved_external requires explicit consent, exact saved
profile revision and matching decrypted credential from read-only SQLite.
Supervisor resolves explicit selected-version using compiled trust policy,
acquires verified engine lease, rechecks selection under that lease,
probes actual binary version and refuses missing/invalid/mismatched
reported version before spawn. The trusted in-process policy injection
is for internal callers/tests, not IPC. Existing owned-child supervisor,
durable runtime marker, bounded restart and stop are reused. Restart
reverifies signed bytes. No runtime fallback to another binary/engine.
Config is written create-new mode 0600 under existing private 0700
instance directory, never in argv (only path), with output disabled.
Parsed secret fields and generated JSON string values are zeroized where
feasible. Plaintext config is unlinked after owned local listener
verification; failure to remove it prevents endpoint publication.
An abrupt crash before cleanup can retain private config files; secure
orphan recovery remains open. Same-UID threat and complete memory
zeroization are not guaranteed. Local listener observation is not
authenticated route readiness. Public profile-start IPC/UI still
deferred to RP-04C.04.

Catalog exposes config_generator_implemented independently of adapter
readiness and globally verified capabilities.

## Evidence

193 regular Rust tests passed, zero failed, nine default-ignored
opt-in/helper tests. Three new regular tests cover both engine generators
(five combinations each, no direct outbound, credential file permissions
and cleanup), invalid/mismatched settings rejection, and selected-engine
missing selection/invalid actual version refusal before spawn.
Actual installed sing-box 1.14.8 check command accepted five generated
configs: VMess TCP, VLESS WebSocket TLS, Trojan gRPC TLS, Shadowsocks TCP,
VLESS TCP REALITY Vision. This is config validation, not live routing.
Xray binary not present; its configs tested structurally only. A remote
tool request for the additional end-to-end isolated route test was
blocked and not executed. No new protocol byte relay or REALITY handshake
certified in this slice. Previous supervisor acceptance is not evidence
for these adapters. Locked offline build, strict Clippy, format and diff
checks passed. Debug CLI 63945672 B and daemon 66618432 B remain below
64 MiB per artifact, daemon close to limit; optimized release sizing
remains RP-08.

Reproduce:
    cd core
    cargo test --workspace --locked --offline
    cargo test --locked --offline -p roxiproxy-daemon --lib actual_sing_box_config_validation -- --ignored --nocapture

## Remaining

RP-04C.03 remains PARTIAL until real per-protocol route acceptance for
both engines, TLS and REALITY handshake, engine version/schema
compatibility matrix, credential import mapping and positive selected
profile launch are verified. No official engine download or production
trust key supplied. RP-04C.04 public daemon profile-start and exact
route readiness remains subsequent. No active plugin, user data or
host network changes.

## VLESS subscription import extension

The Rust Core now accepts VLESS share links from newline-separated or
standard/URL-safe base64 subscription bodies, plus bounded HTTPS fetch for a
one-shot import. It validates Xray's client-side
`mlkem768x25519plus.<mode>.<rtt>...<key>` value and preserves it in the Xray
outbound. The option is rejected for sing-box. The link importer uses the
encrypted credential vault and a reviewed, consented atomic append; preview
DTOs omit UUIDs and keys. See SUBSCRIPTION_IMPORT.md.

This does not certify actual Xray ML-KEM handshake support, installed engine
version compatibility or route connectivity. It does not import non-VLESS
share links/JSON, store the subscription URL in the registry, or refresh an
existing subscription. The native plugin UI now calls the Core CLI for
preview/apply; daemon IPC, application routing and activation remain open.

## Supplemental configuration-only acceptance

Added an independent internal validate_external_config action and typed
ConfigValidation DTO, with explicit consent, independently pinned signer,
selected-version resolution, shared lease and actual binary version
matching. Fixed official configuration-test arguments only: sing-box
check -c and Xray run -test -c with XRAY_JSON_STRICT=true. A private
0700 temporary directory and 0600 config, cleared environment, discarded
stdout/stderr, five-second check deadline, bounded termination and
durable fence protect the diagnostic. Successful validation removes the
temporary directory and returns config_valid=true, runtime_ready=false.
No listener or route is started by this operation. This is an independent
internal diagnostic, not yet exposed in CLI/QML and not automatically
invoked by the production launch path. The earlier abrupt-crash private
scratch recovery limitation still applies.

Official command references:
https://sing-box.sagernet.org/configuration/
https://xtls.github.io/en/document/command
https://xtls.github.io/en/config/env.html

Evidence: 194 regular tests passed, zero failed, 11 default-ignored.
New signed inert ELF test verifies both engines' exact config-only
arguments, refusal without consent or selected version, version mismatch,
nonzero check status, successful report without runtime readiness,
and cleanup of fences. An additional opt-in actual selected signed
sing-box 1.14.8 config-only diagnostic passed with disposable test
signer, no runtime directory created. An optional actual Xray config-only
test is defined but was not run because Xray is not installed. No binary
download or system installation was performed. Strict Clippy, locked
offline build, format and diff checks passed. Debug daemon 66721496 B
remains below the 64 MiB cap. Actual external-protocol traffic and Xray
runtime acceptance remain unverified; the previously blocked route-test
request was not retried. RP-04C.03 stays PARTIAL.

Reproduce signed config-only diagnostic:
    cd core
    cargo test --locked --offline -p roxiproxy-daemon --test instance_supervisor configuration_diagnostic_checks_only_selected_verified_binary
    cargo test --locked --offline -p roxiproxy-daemon --test instance_supervisor actual_selected_sing_box_config_diagnostic -- --ignored --nocapture
