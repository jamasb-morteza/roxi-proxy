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
