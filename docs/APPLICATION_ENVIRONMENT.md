# Application launch environment integrity — RP-05D.01

Status: RP-05D.01 Rust environment integrity, redacted conflict detection, encrypted per-app override store (schema v10), tokenized argv/proxy overlay assembly, and CLI foundation implemented and isolated-acceptance verified; guarded application launch and launcher replacement remain gated by RP-05D.02/03 and RP-06B.

## Problem

An application's network route and its runtime environment are separate concerns.
The Omarchy ChatGPT Desktop/Codex incident demonstrated why this boundary matters:
a desktop-session-wide `CODEX_CLI_PATH` override forced ChatGPT Desktop to use an
external mise-managed Codex CLI instead of its bundled CLI. The app logged
`policy-read reason=protocol`; launching with that one variable unset allowed
the bundled CLI to initialize. Separately, a ChatGPT proxy wrapper referenced
a stale SOCKS endpoint (127.0.0.1:2080) while the inspected active listeners used
other ports.

This is not evidence that all application failures are proxy failures. RoxiProxy
must diagnose and keep these two dimensions separate.

## Contract

Application launch environment is assembled per launch, without mutating the
desktop session or another application's environment:

1. Capture the current desktop-session environment as the baseline. Do not run
   arbitrary login shells or source shell startup files to construct it.
2. Apply only explicit, revisioned per-application environment operations:
   inherit, set, or unset a named variable. The default is inherit.
3. Apply a runtime adapter's proxy-only overlay only when that adapter is
   selected and its capabilities are verified for the application/runtime.
4. Execute the reviewed argv as an argument vector; never concatenate desktop
   Exec data, flags, or user values into a shell command.
5. Keep the resulting environment private to the launched process tree. Never
   write it into global systemd user environment, shell profiles, /etc/environment,
   shared desktop files, or another application's launch context.

RoxiProxy must never set or rewrite application runtime variables such as
`CODEX_CLI_PATH` as a side effect of selecting a proxy. The same applies to
`NODE_OPTIONS`, `ELECTRON_RUN_AS_NODE`, `LD_PRELOAD`, `QT_PLUGIN_PATH`,
`PYTHONPATH`, `PATH`, and other application/runtime variables.

## Conflict detection and user control

- Detect a bounded set of known high-impact runtime overrides and report the
  variable name, source/scope and whether it is inherited or app-specific.
- Never expose environment values in normal inventory, IPC, diagnostics,
  logs, crash reports or operation history. Redact values and credentials.
- Preserve inherited runtime variables by default. Do not silently unset
  `CODEX_CLI_PATH` or other variables just because an application is recognized.
- Offer an explicit per-app unset/set operation with consent and revision
  checks. For ChatGPT Desktop/Codex, an explicit `CODEX_CLI_PATH=unset`
  compatibility override may select the bundled CLI without changing the
  user's global environment.
- A detected runtime conflict must be distinguishable from proxy reachability,
  route failure, unsupported runtime and account/authentication errors.

## Proxy environment adapters

Proxy variables are a separate, adapter-owned namespace:
`ALL_PROXY`, `all_proxy`, `HTTP_PROXY`, `http_proxy`, `HTTPS_PROXY`,
`https_proxy`, `NO_PROXY`, and `no_proxy`.

- Derive endpoint values from the exact selected connection/session at launch;
  never hardcode a port such as 2080 or reuse a stale listener.
- Set compatible uppercase/lowercase aliases consistently. Resolve inherited
  conflicting proxy variables through an explicit per-app policy; never silently
  append contradictory values.
- Do not place proxy credentials in argv, desktop files, logs or ordinary
  environment variables. A credential-bearing app adapter needs a separately
  reviewed one-shot credential channel.
- Environment proxy variables and Chromium/Electron flags are compatibility
  adapters only. They are not proof of route enforcement and may be bypassed
  by raw sockets, DNS, UDP/QUIC, helper processes or child processes.
- Chromium/Electron flags are tokenized argv operations. Detect an existing
  conflicting `--proxy-server` or bypass list; do not append duplicate flags
  or change unrelated arguments. Add runtime-specific flags (including QUIC
  behavior) only when the adapter's tested capability requires them.

The kernel-enforced RP-06 application route remains authoritative where enabled.
An environment adapter must not be advertised as transparent per-app routing.

## Acceptance

Use isolated fake desktop applications and synthetic environment values; do
not mutate the real Omarchy session or live desktop entries.

- A ChatGPT/Codex fixture inherits `CODEX_CLI_PATH` unchanged by default and
  reports a redacted runtime conflict.
- An explicitly consented per-app unset removes `CODEX_CLI_PATH` only from
  that app and its descendants; the parent session and another app retain it.
- Two applications launched concurrently with different selected profiles
  receive only their own resolved proxy endpoint; no stale hardcoded port or
  cross-application environment leakage.
- Proxy variable aliases are consistent; inherited conflicts and explicit
  overrides have deterministic precedence.
- Child processes inherit the resolved app environment and remain inside the
  same owned route/cgroup/scope. App exit, launcher failure, daemon/helper
  failure and cancellation revoke only RoxiProxy-owned resources.
- Existing desktop arguments, field-code handling, user environment and
  single-instance behavior are preserved. No shell injection or argv/env
  credential exposure.
- Test Chromium/Electron conflicting proxy flags, bypass lists, DNS, IPv4/IPv6,
  TCP and UDP/QUIC separately. Unsupported coverage is reported, not guessed.
- A route failure never falls back to direct unless the user explicitly chooses
  a separately reviewed Direct policy.

## Delivery boundary

This is RP-05D.01 and belongs to managed application launch/runtime integration.
It does not authorize application launch by itself. It depends on the reviewed
executable/argv contract and production ownership/authorization gates in
RP-06B. RP-06C/RP-06D remain responsible for kernel routing, coverage and
fail-closed behavior. Do not enable launcher replacement, global environment
mutation or real-user app launch until those gates and isolated acceptance pass.

## Observed Omarchy diagnostic — 2026-12-10

The running ChatGPT Desktop instance was launched without `CODEX_CLI_PATH`
and without proxy environment variables or a Chromium `--proxy-server` flag.
GNOME's manual proxy settings currently specify SOCKS at
`127.0.0.1:60217`; the active US VMess sing-box listener is on that port.
The separate HTTP/HTTPS/FTP proxy hosts are empty, so their stored port 2080
is not the active SOCKS route.

A legacy local `/usr/local/bin/chatgpt-proxy` wrapper still hardcodes
`127.0.0.1:2080` in both proxy environment variables and
`--proxy-server`. No listener exists on 2080. A direct curl through that
wrapper endpoint fails immediately with connection refused, while the active
60217 SOCKS route completes TLS and returns HTTP 200 from `chatgpt.com` and
`auth.openai.com`, HTTP 401 from unauthenticated `api.openai.com/v1/models`
and HTTP 403 from the bare `ab.chatgpt.com/` path. These are HTTP responses,
not transport/TLS failures.

Therefore the legacy wrapper is stale and must not be used as the source of
the application route. The running normal ChatGPT instance is not using that
wrapper; it is inheriting the desktop SOCKS configuration. Resolve the
application's selected profile/listener dynamically from RoxiProxy's
revision-bound runtime state. Never replace 2080 with another hardcoded
ephemeral port.

An earlier 25-second Chromium NetLog contained QUIC idle timeouts for Google
connectivity/update probes, followed by successful TCP/TLS fallback. It did
not contain a failing OpenAI URL request and is not evidence that the current
ChatGPT/OpenAI TCP route is broken. No sing-box ERROR/WARN was observed in
the sampled interval. A live application-action trace is still required to
identify the remaining failing endpoint and protocol.

## Incident resolution and acceptance boundary (2026-12-10)

With Entire Device enabled, app-proxy-tun.service remained active on omapp0.
A direct invocation of the mise shim with the desktop's startup arguments
returned exit 1, empty stdout and 'mise ERROR no tasks defined'; the shim
resolved to a shell wrapper for mise, not a Codex executable. The bundled
Codex app-server startup command returned valid JSON and exit 0.
The existing user chatgpt.desktop was adjusted to select the bundled
Codex only for that launch, not to inject any proxy setting. The original
global environment file was restored. The user confirmed successful login
and resolution. The app log previously reported local app-server protocol
failure and then, before login, workspace routing/authentication errors.
Do not infer a TUN failure or full route coverage from these errors.
Whole-interface counters and successful SOCKS probes are not proof of
ChatGPT-specific egress. Full per-app packet-path and child-scope acceptance
remains RP-06D.02, after production routing gates.

## RP-05D.01 — Implemented Rust foundation and isolated acceptance (2026-12-18)

Implemented the Rust `RP-05D.01` environment integrity and per-app policy foundation following Action + DTO:

- **Models, DTOs & Actions (`core/crates/roxiproxy-core/src/providers/`):** `models/application_environment.rs`, `dto/application_environment.rs`, and `actions/application_environment.rs` (`initialize_application_environment`, `list_application_env_overrides`, `set_application_env_override`, `remove_application_env_override`, `inspect_application_environment`, `assemble_launch_environment`).
- **Encrypted Storage & Schema v10 (`adapters/credential_vault.rs`, `repositories/sqlite_profiles/application_environment.rs`):** explicit consented v9→v10 SQLite migration creating `application_env_overrides` with `ON DELETE CASCADE` to `applications`, revision fencing (bumping `applications.revision`), proxy-managed variable override refusal, v1–v9 read backward compatibility, and AES-256-GCM value encryption (`encrypt_env_value` / `decrypt_env_value`, nonce + AAD bound to `("RoxiProxy app env v1", app_id, var_name)`). Raw environment values are redacted from reports, DTOs, errors, logs, `Debug` output, and plaintext SQLite columns.
- **CLI (`core/crates/roxiproxy-cli`):** added `roxiproxy application env-init`, `env-list`, `env-set` (`--value-stdin` bounded zeroized input), `env-unset`, `env-inherit`, `env-remove`, and `env-inspect`.

### Verified checks

- `cd core && cargo fmt --all -- --check` — passed.
- `cd core && cargo clippy --workspace --all-targets --offline --locked -- -D warnings` — passed.
- `cd core && cargo test --workspace --offline --locked` — passed (`361 passed; 0 failed; 19 ignored`).
- `cd core && cargo test -p roxiproxy-core --test application_environment --offline --locked` — passed (`6 passed; 0 failed`), plus `application_environment_cli_policy_inspection_and_redaction` in `core/crates/roxiproxy-cli/tests/profile_admin.rs`.

### Verified isolated invariants and remaining gates

- Default `CODEX_CLI_PATH` inheritance and redacted conflict reporting separate from network/auth diagnostics.
- Consented per-app `unset` isolation verified across spawned isolated Python child and grandchild fixture processes without mutating parent or sibling process environments.
- Concurrent applications receive distinct dynamic loopback HTTP/SOCKS5h proxy aliases and `NO_PROXY`/`no_proxy` overlays without hardcoded legacy wrapper ports (`2080`).
- Tokenized Chromium/Electron `--proxy-server`, `--proxy-bypass-list`, and `--host-resolver-rules` conflict stripping and injection preserving `--` end-of-options markers and failing closed on dangling value flags, shell-injection patterns, or `Exec=env -i`.
- Explicit `Direct` proxy env and Chromium proxy-flag stripping, AES-256-GCM at-rest encryption, revision fencing, proxy-variable override refusal, app-deletion cascade, and v9 database backward compatibility.
- **Remaining boundaries:** `execution_authorized: false`, `global_environment_mutated: false`, and no live user `.desktop` modifications or desktop application spawning. Launcher-to-real-executable resolution (`RP-05D.02`), transactional managed launch/restore (`RP-05D.03`), and production routing (`RP-06B`/`RP-06C`/`RP-06D`) remain open gates.
