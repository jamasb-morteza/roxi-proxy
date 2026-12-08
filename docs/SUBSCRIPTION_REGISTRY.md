# RP-04E.01 — local subscription source registry

Subscription management starts with manual metadata sources and stable
item-to-profile references. This is organizational source tracking,
not remote subscription retrieval, scheduling or connection activation.

## Storage and invariants

An explicit consented subscription init upgrades an existing v2 profile
SQLite store to schema v3, in one immediate transaction. It refuses
missing stores or v1; group init is the separate existing preparation
step. Current readers/writers support v1, v2 and v3. Ordinary reads do
not migrate. Group init reports the actual schema version and does not
downgrade v3. The older v1/v2-only binaries cannot read v3; compatible
release rollout and backup/restore must be reviewed before live migration.

Each subscription has a stable random ID, revision, label and up to
256 references (maximum 256 subscriptions). Source keys are opaque,
non-secret identifiers of 1–128 ASCII letters/digits/dot/underscore/
hyphen; no source URL or credentials are accepted. Each source key and
profile ID is unique within the source; profiles may be referenced by
multiple sources. References are returned in source-key order. Labels
are limited to 160 UTF-8 bytes, nonblank and control-free.

Create/rename/replace/delete require consent; mutations other than create
require exact revisions. Identical name/reference updates are no-ops.
Full replacement verifies all references before writing and rolls back
on failure. Foreign keys preserve profile identity: profile deletion
is blocked while a group or subscription reference remains. Removing
a subscription deletes only its reference rows, never profiles. Profile
metadata reimport preserves the stable references. No automatic changes
to profile membership or saved connections.

## CLI (manual metadata only)

    roxiproxy subscription init --consent --json
    roxiproxy subscription create --label Work --consent --json
    roxiproxy subscription list --limit 25 --json
    roxiproxy subscription show SUBSCRIPTION_ID --json
    roxiproxy subscription rename SUBSCRIPTION_ID --revision 1 --label Personal --consent --json
    roxiproxy subscription replace-references SUBSCRIPTION_ID --revision 2 --reference ITEM_KEY=PROFILE_ID --consent --json
    roxiproxy subscription delete SUBSCRIPTION_ID --revision 3 --consent --json

Replace-references replaces the complete set; repeat --reference for
multiple items, omit it to clear all references. Pagination is ordered
by ID with at most 50 entries; no cross-page snapshot is promised.
The source_kind field is explicitly manual_metadata. No URL fetch,
provider-specific subscription parsing, refresh attempts/history,
scheduled refresh, removal reconciliation, credentials, GUI or IPC
were implemented in this step.

## Evidence

Four new tests passed: actual SQLite v2-to-v3 migration, idempotency
and preserved profiles/groups; reference lifecycle with missing/duplicate/
stale reference refusal, no-op revision, foreign-key deletion protection
and injected failure rollback; migration collision rollback; actual CLI
initialization, pagination, reimport reference preservation and source
deletion preserving profiles. Full locked offline Rust workspace:
234 passed, 0 failed, 11 default-ignored. Strict Clippy, formatting
and diff checks passed. No live database migration or installed plugin
changes, no network fetches. Remaining RP-04E: reviewed source snapshots
and reconciliation, supported fetch adapters, refresh lifecycle/history,
scheduling and UI/IPC acceptance.

## RP-04E.02 — reviewed local metadata snapshot refresh

A strict version-1 JSON object carries subscription_id, expected_revision
and items (maximum 256 items and 65536 input bytes). Each item contains
source_key, expected_profile_revision and spec (structural ProfileSpec).
For a previously unseen key the expected profile revision is null.
Existing keys require the current profile revision. Duplicate keys,
stale source/profile revisions, invalid metadata and unknown fields
are refused. No credentials or external subscription payloads are accepted.

    roxiproxy subscription preview-refresh --json < snapshot.json
    roxiproxy subscription apply-refresh --review-token REVIEW_TOKEN --consent --json < snapshot.json

Preview is read-only and classifies added, updated, unchanged and
detached entries. Its checksum binds exact input bytes, source identity,
revision and references, all profile metadata/revisions and whether
current referenced profiles are shared by another subscription. Apply
checks consent, checksum and the complete plan inside an immediate
transaction. New source keys create independent metadata records;
there is no heuristic merging. Existing keys retain stable IDs.
Changed profiles shared by another source are refused, as are changes
to credential-bound endpoints. Group membership is never modified.
Missing source keys detach the reference only, preserving profiles,
including those still used elsewhere. An explicitly empty snapshot
detaches all entries after review and consent. Unchanged snapshots
do not advance revisions. Source revision advances on changed metadata
or references. A failed write rolls back both profile and reference
changes. A detached key reappearing later is treated as new; durable
historical source-key reconciliation is not yet implemented.

This is local reviewed metadata refresh, not external retrieval or
automatic synchronization. The checksum is a staleness fence, not
an authorization grant. No runtime readiness is asserted; continuous
daemon coordination, remote fetch, refresh history and scheduling
remain open.

Five additional tests passed: read-only preview, stable IDs, membership
preservation, detach/no-op, shared dependency and stale/duplicate refusal,
injected reference-write failure rollback, concurrent apply (one commit),
and actual CLI review/consent/exact-input/deletion-preservation checks.
Full locked offline workspace: 239 passed, zero failed, 11 default-ignored.
Strict Clippy, formatting and git diff check passed. No live database,
network or installed plugin changed.

## RP-04E.03A — durable local refresh attempt history

Explicit consented migration from schema v3 to v4 enables history.
Existing v1-v3 stores continue to operate with their previous behavior;
reads never migrate. Group and subscription initialization report the
actual current version, never downgrade v4. Previous v3-only binaries
cannot read v4. No automatic live migration or backup/restore rollout.

    roxiproxy subscription init-history --consent --json
    roxiproxy subscription history SUBSCRIPTION_ID --limit 25 --json
    roxiproxy subscription history SUBSCRIPTION_ID --before SEQUENCE --json

A successful local reviewed apply, including no-op apply, records the
requested and committed source revisions, UTC epoch milliseconds at
the end of processing (immediately before commit), monotonic processing
duration in milliseconds and added/updated/unchanged/detached counts.
Success history and profile/reference changes commit atomically.
History write failure rolls back the entire refresh. No-op history
writes do not change profile or source revisions. Preview remains
read-only. A consented, parsed request that reaches the existing writable
repository and fails apply may record the stable error code after rollback
in a separate transaction. Failure recording is best effort: unavailable
storage, deleted source, process termination, or failed history insertion
can prevent it; the original operation error is returned. Malformed input,
unconsented requests and preview failures are not recorded.

Only counts, revisions, timestamps and stable error codes are stored,
not raw input, credentials or endpoint data. History is source-scoped,
ordered by database sequence (not wall clock), cursor-paginated up to 50
rows, and bounded to the newest 64 plus the latest of each outcome when
older (at most 66 rows per source). Last success/failure timestamps
refer to the latest retained attempt of each kind; neither means
runtime connectivity. Source deletion cascades history; profiles remain.
A no-op can be explicitly repeated with the same review because the
review token covers metadata, not history.

Five new tests verified explicit migration/rollback, read-only paginated
history, stale failure recording, retention, no-op revision preservation,
injected success-history failure rolling back data, cascading history
deletion and actual CLI history. Full locked offline Rust workspace:
244 passed, zero failed, 11 default-ignored. Strict Clippy, formatting
and diff checks passed. No live database, installed plugin or network
changes. Remote retrieval, automatic retry/scheduling, historical key
reattachment, QML/IPC and full lifecycle acceptance remain open.

## RP-04E.03B — read-only subscription and history UI

CoreStatus source now exposes a collapsed Saved subscriptions & history
section. Explicit refresh reads five sources per page through fixed local
CLI arguments; the selected source's history reads ten attempts per page.
Shows labels, reference counts, revisions, last success/failure timestamps
(local display time), duration, outcome counts and stable error codes.
No automatic migration, source mutation, background refresh or runtime
connectivity claim. The DTO rejects malformed IDs, unordered/repeated
references, wrong source identities, invalid history outcomes and cursors.
The handler serializes read requests, bounds response decoding, clears
observations when access is withdrawn and distinguishes old schema from
empty history. No IPC changes or deployment to the active plugin.

Two actual isolated Quickshell/CLI scenarios passed: v3 history refusal
without migration and v4 history with 12 recorded attempts across two
pages, last outcome timestamps, wrong-source refusal and access
withdrawal. Both checked unchanged SQLite bytes after reads. Ten prior
group/profile/import/reimport QML scenarios passed. Initial test syntax
used unsupported object spread in QML; replaced with a plain cloned
object before rerunning successfully. Workspace build, handler qmllint,
view syntax, manifest validation and diff check passed. The previous
244-test Rust regression is unchanged; no Rust changes in this step.
Physical desktop-click acceptance, subscription mutations/refresh UI,
remote retrieval, scheduling and historical reattachment remain open.

## RP-04E.03C.01 — selected local source retrieval and review scheduling policy

A user-selected local regular metadata file can now be supplied directly
to the existing preview/apply commands, instead of stdin. File opening
uses NOFOLLOW on the final component, NONBLOCK and CLOEXEC; it refuses
nonregular files, foreign owners, group/world-writable files and input
over 65536 bytes. No network request, persistent source path, URL
interpretation or credential ingestion. Parent paths are resolved by
the OS; this is a selected-file reader, not a filesystem sandbox.
The exact bytes are reread on apply and the existing checksum/revision
fence and explicit consent still apply. The original stdin interface
remains supported.

    roxiproxy subscription preview-refresh --file snapshot.json --json
    roxiproxy subscription apply-refresh --file snapshot.json --review-token REVIEW_TOKEN --consent --json
    roxiproxy subscription refresh-schedule SUBSCRIPTION_ID --interval-seconds 3600 --retry-base-seconds 30 --retry-limit 3 --json

Refresh schedule is a read-only assessment of the existing v4 history.
The interval is bounded to 60–604800 seconds, retry base to 5–3600
seconds (not exceeding the interval), and retries to 0–5. Default
assessment parameters are 3600 seconds, 30 seconds and three retries.
No history means review is due now; success means the next review is
due after the configured interval. Only the known local storage-busy
error is retryable, with exponential delay capped at the interval.
Nontransient errors in the retained failure streak require manual review;
exhausted retries and a clock behind the latest recorded completion
produce explicit non-runnable states. The latest 50 attempts are examined;
a failure streak exceeding this bound necessarily exceeds the retry
limit. These decisions are advisory, not a persistent policy or a live
worker, and no retry is actually executed. Both automatic_apply_authorized
and background_worker_active are always false. A fresh review and
explicit consent are still required before applying changes.

Four pure policy tests plus one actual CLI integration test verified
interval and clock boundaries, retry timing/limit, permanent-error
review gates, selected-file reread, symlink/directory/permission/size
refusal, exact-byte stale review, consent, real history-based schedule
states and read-only assessment. Full locked offline Rust workspace:
249 passed, zero failed, 11 default-ignored. Strict Clippy, formatting
and diff checks passed. No live database, network or installed plugin
changes. Remote retrieval, persisted schedules, automatic execution,
historical reattachment, mutation UI and IPC remain open.

## RP-04E.03C.02A — persistent opt-in review policy

Explicit v4-to-v5 migration adds one durable review policy per source,
default disabled, with independent revision, interval, retry base and
retry limit. Set requires exact policy revision and consent; absent
settings are revision zero, unchanged settings are no-ops. Read does
not initialize or migrate; deleting a source removes its policy.
Existing schema v1-v4 behavior remains supported. Older binaries
without v5 support cannot read the upgraded store.

    roxiproxy subscription init-policy --consent --json
    roxiproxy subscription show-policy SUBSCRIPTION_ID --json
    roxiproxy subscription set-policy SUBSCRIPTION_ID --revision 0 --enabled --interval-seconds 120 --retry-base-seconds 5 --retry-limit 2 --consent --json
    roxiproxy subscription assess-policy SUBSCRIPTION_ID --json

Omit --enabled on an explicit SetPolicy operation to disable it.
Assessment requires an enabled saved policy and reuses actual recorded
history. It is advisory (point-in-time policy/history reads), not a
worker, authorization or executed retry. No remote retrieval or source
URL persistence in this step. Actual isolated CLI test covers migration,
consent, revision conflict, persistence across CLI processes, due/waiting,
disabled gate, read-only assessment and deletion. Full Rust workspace:
250 passed, zero failed, 11 default-ignored. Clippy, format, diff passed.

## RP-04E.03C.03A — historical reference reattachment

Explicit v5-to-v6 migration preserves up to 1024 detached source-key
to profile-ID relationships per subscription. Earlier detached records
cannot be reconstructed retroactively. A reviewed snapshot that omits
a key archives its relationship in the same transaction. The detached
listing returns current profile revisions. A returning key must identify
the exact current profile revision and identical structural metadata;
otherwise preview fails. Reattachment retains the ID, metadata,
revision and group membership and returns the explicit reattached
state. It is counted as an added reference in the existing history
aggregate, not as a new profile. No credential processing or mutation.
The review checksum includes archived relationships. Explicit profile
deletion cascades its detached identity; a deleted profile is never
resurrected. Subscription deletion cascades the archive. A changed
manual full reference replacement clears the source's detached archive
to respect the explicit reassignment. Capacity exhaustion rejects the
whole transaction rather than silently dropping historical identities.

    roxiproxy subscription init-detached --consent --json
    roxiproxy subscription detached SUBSCRIPTION_ID --limit 25 --json

Schema v1-v5 remain readable, no automatic live migration. Older
binaries without v6 support cannot read upgraded storage. Three new
tests verified exact historical reattachment, revision/spec rejection,
stable group relationships, explicit profile deletion, stale review
rejection and real CLI listing/apply. Workspace: 253 passed, zero
failed, 11 default-ignored. Clippy, format, diff passed. Mutation UI,
IPC, remote retrieval and automatic scheduling remain open.
