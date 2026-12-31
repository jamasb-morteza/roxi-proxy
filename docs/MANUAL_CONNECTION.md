# RP-04D — Manual connection creation

Status: Rust Core + CLI + native Omarchy plugin UI implementation verified in isolated fixtures.
This action creates saved profiles with encrypted credentials in the Rust Core SQLite store; it does not activate connections, verify live connectivity, or enable application routing (`runtime_ready: false`).

## Supported providers and fields

Supports all 12 baseline `(engine, protocol)` pairs defined in the provider registry:

- **Native (`native`)**: `socks5`, `http`, `https` over TCP (optional username/password auth; HTTP/HTTPS Basic auth rejects `:` in usernames; HTTPS requires TLS with `server_name` matching `host`).
- **OpenSSH (`openssh`)**: `ssh` over TCP with required `username`, canonical pinned `ssh-ed25519` `host_key`, and one of `private_key` (safe absolute `path`), `agent` (safe absolute `socket` + canonical `ssh-ed25519` `identity`), or `password` (bounded non-empty UTF-8 up to 255 bytes without control characters; encrypted in the vault and delivered to `/usr/bin/ssh` via internal `--ssh-askpass` over a temporary `0600` file wiped on `endpoint_verified`, never via `argv` or env).
- **sing-box (`sing-box`) and Xray Core (`xray`)**:
  - `vless`: UUID, optional `vision` flow, optional Xray-only ML-KEM `encryption` (`mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>...`), `tcp` / `websocket` / `grpc`, and `tls` / `reality` (TCP only) / `none` (only with ML-KEM encryption or loopback host).
  - `vmess`: UUID, `tcp` / `websocket` / `grpc`, and `tls` / `none`.
  - `trojan`: password, `tcp` / `websocket` / `grpc`, and `tls` (or `none` on loopback host only).
  - `shadowsocks`: `aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305` cipher and password over TCP (`security: none`).

## Safety invariants

- **Strict bounded stdin input**: `ManualConnectionInput` (`schema_version: 1`, max 24 KiB, `deny_unknown_fields`) is supplied strictly via stdin, never CLI arguments. Secrets are zeroized on drop and never echoed in errors, previews, receipts, or `Debug` output.
- **Two-step review and consent**: `preview-manual` is strictly read-only and never creates or mutates the profile database. It returns sanitized metadata, `similar_existing` count, and a 64-hex SHA-256 `review_token` bound to the exact input and current profile snapshot. `create-manual` requires `--consent` and the exact `--review-token`, re-verifying the snapshot inside an `IMMEDIATE` SQLite transaction before encrypting credentials with AES-256-GCM bound to `(profile_id, spec)`.
- **Adapter compatibility**: Vault payloads use the exact schemas consumed by `native/credentials.rs`, `ssh/credentials.rs`, and `external/options.rs` (`schema_version: 2` when VLESS ML-KEM encryption or TLS uTLS fingerprint is used, `1` otherwise).
- **Native plugin UI**: Exposed under Connections → Add connection → Manual configuration (`BarWidget.qml`) and in the Core tab (`CoreStatus.qml`) via `CreateManualConnection.js`, `ManualConnection.js`, `ManualConnectionBridge.qml`, and `ManualConnection.qml` with English and Persian (`en.json` / `fa.json`) translations. Sensitive fields are masked and cleared automatically after commit or permission withdrawal.

## CLI usage

```sh
printf '%s' "$MANUAL_JSON" | roxiproxy --json profile preview-manual
printf '%s' "$MANUAL_JSON" | roxiproxy --json profile create-manual --review-token "$TOKEN" --consent
```

## Evidence and limitations

- Offline Rust Core tests (`core/crates/roxiproxy-core/tests/manual_connection.rs`) verify all baseline providers, sanitized preview/receipt redaction, read-only preview, consent/conflict fencing, invalid-input rejection, `similar_existing` detection, and encrypted SQLite storage.
- Daemon adapter compatibility test (`manual_connection_vault_payloads_are_accepted_by_external_launch_adapters`) verifies that manually created sing-box and Xray profiles decrypt and generate valid engine configs via `ExternalLaunch::new`.
- CLI integration test (`core/crates/roxiproxy-cli/tests/manual_connection.rs`) verifies `profile preview-manual`, `profile create-manual`, `profile show`, replay refusal, and redaction.
- Isolated Quickshell UI acceptance (`omarchy-plugin/tests/native/test_manual_connection.py`) exercises real QML → Rust CLI preview/create for Native SOCKS5 (with auth), Xray VLESS+ML-KEM, and OpenSSH (username + password + pinned host key), secret clearing, forged-response rejection, SQLite ciphertext verification, and `en.json`/`fa.json` parity; `test_bar_widget_dialogs.py` verifies real `BarWidget.qml` compilation.
- Limitations: this slice creates standalone profiles only; editing/rotating existing credentials, daemon IPC creation, group assignment during creation, live engine execution/probing, and live workstation deployment remain separate scope.
