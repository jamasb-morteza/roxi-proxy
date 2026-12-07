# RP-04C.04B.02B.03A — diagnostic profile revision admission guard

Public IPC v6 native diagnostic probe admission now checks the exact
instance incarnation/profile/revision before loading current metadata,
then checks the same identity again under the supervisor mutex after
the bounded repository read. No credential decryption or database
initialization is performed. Confirmed profile edit/deletion revokes
that exact captured diagnostic session and withdraws its observation;
a replacement incarnation cannot be stopped by an older request.
An unavailable repository refuses admission without asserting a
confirmed edit. Existing stable v6 error codes are reused.

This is a point-in-time admission check, not a transactional lock
between a separate administrative writer and a daemon operation.
A mutation after the check can still race an admitted probe. Idle
inventory retains historical observations until reconciliation or expiry;
no continuous reconciliation, app-facing endpoint, route authorization,
or automatic restart has been added. Those remain open.

Evidence: actual isolated daemon test with disposable SQLite storage,
profile update/delete, identity reuse and an inert loopback upstream:
no new connection reached the upstream on rejected requests. All
217 regular Rust tests passed, zero failed, 11 default-ignored. Strict
Clippy, formatting and git diff check passed. No live plugin, real user
profiles, root helper or system network modified.
