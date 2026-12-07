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
