#!/usr/bin/env bash
# Isolated kernel QA for RP-06B.06B.03C. Exercises dual-stack selected-provider
# routing, direct-bypass prevention, revoke & clean release, real controller SIGKILL
# mid-Active with surviving live scope member and empty-scope release, foreign
# table/rule collisions, partial-install crash recovery, numeric-ID-only refusal,
# tampered table refusal, and prior-boot retirement inside a fresh private
# mount/user/network namespace; no host root required.
set -euo pipefail
if [[ "$(id -u)" == 0 ]]; then
    echo "Run as an ordinary development user, never host root." >&2
    exit 1
fi
root="$(cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$root/core"
manifest="$(mktemp)"
trap 'rm -f -- "$manifest"' EXIT
cargo test -p roxiproxy-network-helper --lib --locked --offline \
    --no-run --message-format=json > "$manifest"
binary="$(python3 - "$manifest" <<'PY'
import json
import sys
with open(sys.argv[1]) as source:
    for line in source:
        item = json.loads(line)
        if item.get("reason") == "compiler-artifact" and item["target"]["name"] == "roxiproxy_network_helper" and item.get("executable"):
            print(item["executable"])
            break
    else:
        raise SystemExit("Missing helper test executable")
PY
)"
export ROXI_QA_PARENT_NET="$(readlink /proc/self/ns/net)"
export ROXI_QA_PARENT_USER="$(readlink /proc/self/ns/user)"
export ROXI_QA_PARENT_MOUNT="$(readlink /proc/self/ns/mnt)"
systemd-run --user --scope -p Delegate=yes \
    /usr/bin/timeout --kill-after=5s 90s /usr/bin/unshare \
    --user --map-root-user --net --mount --propagation private \
    --fork --kill-child=SIGKILL "$binary" \
    --exact actions::anchored_route::tests::actual_anchored_selected_provider_route_lifecycle_and_sigkill_recovery \
    --ignored --nocapture
