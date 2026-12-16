# RP-04D/RP-04E — VLESS subscription import

Status: partial Rust Core implementation with native plugin UI integration.
This is a one-shot import action exposed by the local Core CLI; it does not
activate the imported profiles or enable application routing.

## Supported input and conversion

- Accepts newline-separated VLESS share links, standard base64 subscriptions,
  and URL-safe base64 subscriptions. A source may be supplied on stdin as raw
  text or as an HTTPS URL.
- The HTTPS reader has a 15-second deadline, 1 MiB body limit, rejects
  plaintext HTTP and embedded URL credentials, and does not follow redirects.
  A literal private/local IP address is rejected.
- Imports at most 250 VLESS rows per review. TCP/raw, WebSocket and gRPC are
  supported with TLS or REALITY settings. Unmapped parameters and transports
  fail the whole review instead of disappearing silently.
- VLESS Encryption strings using Xray's
  `mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>` form are validated
  before persistence. Missing, malformed or wrong-sized key segments are
  rejected before an Xray config can be generated. Encrypted VLESS is mapped
  to Xray; ordinary supported VLESS links are mapped to sing-box.
- Credentials, UUIDs and encryption keys are excluded from preview/receipt
  DTOs and stored using the existing encrypted credential vault under
  credential schema version 2. Schema version 1 remains valid for existing
  saved profiles and rejects the new encryption/fingerprint fields. Apply checks
  the exact subscription body and profile snapshot inside the write
  transaction, appends profiles atomically, and skips repeated rows within the
  same source. Applying requires explicit consent.
- The native plugin now provides the preview/consent/apply UI in its existing
  Connections → Add connection → Subscription path and sends the source only
  over stdin to the local Core CLI. The UI shows the resulting profiles as Core
  profiles, not as active connections, and does not claim route readiness.
- The importer creates standalone profiles. It does not save the source URL,
  associate rows with a subscription registry entry, or refresh/replace prior
  imports. Other share-link protocols, JSON exports, chains, daemon IPC,
  application routing and activation are not included in this slice.

Xray documents the outbound `encryption` grammar and ML-KEM-768 client key in
its [VLESS outbound reference](https://xtls.github.io/en/config/outbounds/vless.html).
The engine still must independently accept the generated config and support
that VLESS feature; parser acceptance does not verify the installed Xray
version or prove a live route.

## CLI use

Send the HTTPS subscription URL or the link/base64 body over stdin. This keeps
subscription tokens out of process arguments:

    printf '%s' "$SUBSCRIPTION_SOURCE" | roxiproxy --json subscription preview-import
    printf '%s' "$SUBSCRIPTION_SOURCE" | roxiproxy --json subscription apply-import --review-token TOKEN --consent

For a remote URL, apply fetches it again and rejects changed content with a
review conflict. For a body, provide the same body to both commands.

## Evidence and limits

Seven offline Rust tests cover multi-row VLESS import, standard and
URL-safe base64, duplicate rows, sanitized preview, explicit consent,
stale-review rejection, malformed ML-KEM rejection, encrypted storage,
HTTPS URL policy, and Xray config preservation. The full locked offline
workspace test suite and strict Clippy pass. An isolated Quickshell fixture
exercises the actual plugin preview/apply flow against the local Core CLI and
temporary profile database; no live subscription or installed plugin was used
for this acceptance.
They do not certify a supplied live subscription, a valid ML-KEM public-key
vector accepted by every Xray release, engine version compatibility, or live
connectivity. No installed plugin, live profile store, external engine,
firewall or host network was changed by this implementation.
