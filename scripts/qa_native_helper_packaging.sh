#!/usr/bin/env bash
# Isolated kernel + real user-systemd QA for RP-06B.06B.03E.
# Part A exercises real bind+private+nosuid,nodev,noexec state mounts, shared-parent isolation,
# STATX_MNT_ID_UNIQUE verification, nsfs anchor unmount refusal, and non-lazy umount in a
# private user+mount namespace.
# Part B verifies the rendered production systemd units via systemd-analyze and exercises
# consented install, live SIGKILL -> restart + stale socket recovery, upgrade, failed upgrade
# auto-rollback, explicit rollback, crash recovery, unresolved-state refusal, and clean
# uninstall against a live user systemd manager; zero host root mutations.
set -euo pipefail
if [[ "$(id -u)" == 0 ]]; then
    echo "Run as an ordinary development user, never host root." >&2
    exit 1
fi
root="$(cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root/core"

cargo build -p roxiproxy-network-helper --example fixture_systemd_helper --locked --offline
fixture_bin="$PWD/target/debug/examples/fixture_systemd_helper"

manifest="$(mktemp)"
trap 'rm -f -- "$manifest"' EXIT
cargo test -p roxiproxy-installer --lib --locked --offline \
    --no-run --message-format=json > "$manifest"

binary="$(python3 - "$manifest" <<'PY'
import json
import sys
with open(sys.argv[1]) as source:
    for line in source:
        item = json.loads(line)
        if (
            item.get("reason") == "compiler-artifact"
            and item["target"]["name"] == "roxiproxy_installer"
            and item.get("executable")
        ):
            print(item["executable"])
            break
    else:
        raise SystemExit("Missing installer test executable")
PY
)"

echo "=== RP-06B.06B.03E Part A: isolated private non-propagating state mount ==="
/usr/bin/timeout --kill-after=5s 60s /usr/bin/unshare \
    --user --map-root-user --mount --propagation private \
    --fork --kill-child=SIGKILL "$binary" \
    --exact network_helper::actions::acceptance::actual_private_state_mount_on_shared_parent \
    --ignored --nocapture

echo "=== RP-06B.06B.03E Part B: systemd-analyze & live systemd SIGKILL/upgrade/rollback/recovery ==="
ROXI_QA_FIXTURE_HELPER_BIN="$fixture_bin" \
    /usr/bin/timeout --kill-after=5s 90s "$binary" \
    --exact network_helper::actions::acceptance::actual_systemd_helper_packaging_lifecycle_and_sigkill \
    --ignored --nocapture
