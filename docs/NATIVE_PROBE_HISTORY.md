# RP-04F.01 — persistent exact-target native probe observations

Explicit consented v6-to-v7 migration enables local history for the
existing one-shot native SOCKS5/HTTP/HTTPS probe CLI. No implicit
migration of v1-v6 stores, new network path, credential input, periodic
monitor, daemon session history or runtime route authorization.
Older v1-v6-only binaries cannot read v7.

    roxiproxy profile init-probe-history --consent --json
    roxiproxy profile probe-history PROFILE_ID --revision 1 --host TARGET --port 443 --limit 25 --json
    roxiproxy profile probe-history PROFILE_ID --revision 1 --host TARGET --before SEQUENCE --json

After explicit initialization, the existing consented probe-native
command records its result (when admitted to the native probe action)
against the exact stable profile ID/revision and requested destination.
The repository rechecks the full captured profile before writing.
Changed/deleted profiles cannot receive a stale observation. Failed
probe result records a stable error code and observed processing duration,
not fabricated HTTP status or latency. Non-2xx reports record HTTP
status, observed latency and PROBE_HTTP_STATUS_FAILED. Success requires
the trusted existing probe report to match the exact profile/revision,
protocol and destination. The history write is bounded and atomic;
64 newest attempts per profile across all revisions and destinations
are retained. Deleting a profile cascades history. No credential,
upstream proxy endpoint, raw response or error payload stored.

The read-only query separates destinations and revisions, orders by
sequence and paginates at most 50 rows. Latest always refers to the
queried scope, independent of pagination. Freshness distinguishes
unchecked, recent_success, recent_failure, expired (60 seconds),
stale_revision and clock_uncertain. Time is wall-clock epoch milliseconds
captured before persistence; age is advisory and not monotonic across
restarts. The result always has route_authorized=false. No history is
recorded before consent, missing/stale profile lookup or unavailable
credential. Unsupported engines are not admitted to this history.
If the observation cannot be committed, a successful probe returns
PROBE_HISTORY_UNCONFIRMED; a failed probe retains its original error
code with a history failure note. No automatic retry.

Three new tests: pure expiry/clock boundary; repository scoped retention,
pagination, stale revision, deletion and constructed-report validation
(not evidence of external traffic); actual isolated CLI loopback
refusal captured in SQLite without fallback, consent/no-history gates,
different-target isolation and read-only query. Full locked offline
Rust workspace: 256 passed, zero failed, 11 default-ignored. Clippy,
format and diff checks passed. No live migration or plugin rollout.
Remaining: daemon exact-session persistence, other engines' route
verification, aggregation, bounded opt-in monitoring, cancellation,
events and UI acceptance.
