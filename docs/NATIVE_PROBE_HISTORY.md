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

## RP-04F.02A/B — scoped retained-window quality metrics

The existing probe-history response includes metrics from the full
bounded retained snapshot for exactly the requested profile, revision
and destination, independent of page/cursor. Counts and success rate
use all recorded attempts (including non-2xx and transport errors).
No observations means an undefined (null) rate, not 0%. Consecutive
failures are counted from the newest attempt; if all retained attempts
failed the streak may be longer than the retained history.
Latency samples include only successful 2xx observations. Min/max,
arithmetic mean and nearest-rank P50/P95 are returned; with no samples
all latency statistics are null. Historical statistics are not current
health or permission to route. No schema migration for this addition.
Two pure metrics tests and extended repository pagination/retention
assertions passed. Full locked offline workspace: 258 passed, zero
failed, 11 default-ignored. Clippy, format, diff check passed.

## RP-04F.02C/D — daemon listener history and bounded manual admission

Explicit v7-to-v8 migration enables a separate durable table for
completed native listener diagnostic observations from the existing
consented IPC probe action. Earlier schemas remain readable and
diagnostics do not implicitly migrate or write history on them.
All earlier init commands report the actual schema version. Older
binaries without v8 support cannot read an upgraded store.

    roxiproxy profile init-session-history --consent --json
    roxiproxy profile session-history PROFILE_ID --revision 1 --instance-id INSTANCE_ID --incarnation INCARNATION --host TARGET --port 443 --limit 25 --json

The trusted daemon records the exact profile/revision, instance,
incarnation, listener generation and destination, upstream protocol,
completed-at timestamp, processing duration, observed HTTP status and
latency or stable error. The listener-facing probe uses the existing
SOCKS5 listener even for an HTTP/HTTPS upstream. Direct one-shot history
is separate. No credentials, local listener endpoint, raw payload or
upstream endpoint are stored. History is capped independently at 64
newest daemon observations per profile across incarnations and targets.
The read-only query returns exact-incarnation history, including each
listener generation, with cursor pagination and full scoped metrics.
It is historical only; it does not assert current listener freshness
or grant route authorization. Profile deletion cascades history.
The repository rechecks the full captured profile before recording.
A cancellation before network completion produces no invented result.
An observation already completed and admitted for persistence may
remain historical if the listener is stopped during the write.

Persistence runs off the async executor, retaining bounded admission
through completion. Optional history failure logs a stable error and
does not fabricate or override the real network observation. The IPC
acknowledgment is admission, not proof of completion or durable history.
A history write and a live session observation are not one atomic
transaction; the read-only history command is the durable evidence.

A separate nonwaiting admission budget limits manually scheduled IPC
native listener probes to four concurrently per daemon. Each session
continues to permit only one listener health probe at once, with the
existing shared 32-operation global budget and four-operation per-session
budget for probes and relays. Busy requests are rejected before network
activity. The admission permit is retained through the scheduled task
and optional history persistence, then released on completion/cancellation.
Existing five-second network deadlines are unchanged. This is bounded
manual concurrency for prepared native diagnostic sessions, not automatic
session creation, batch orchestration, cross-process CLI limits, other
engine support or periodic monitoring.

Four new tests passed: actual isolated daemon with five prepared native
sessions, four simultaneous held probes, fifth rejected without upstream
contact, cancellation with no fabricated history, renewed admission,
actual local upstream refusal persisted under the exact incarnation and
separate one-shot history; repository retention, identity/revision/target
guards, previous-schema no-write and cascading deletion; migration
collision rollback; actual CLI migration/consent/scope and unchanged
database reads. Full locked offline Rust workspace: 262 passed, zero
failed, 11 default-ignored. Clippy, formatting and git diff check passed.
No live database migration, installed plugin rollout or live traffic
claims. Periodic monitoring, bulk/group orchestration, health events,
other engines and UI remain open.
