#!/usr/bin/env bash
# Isolated kernel QA for AnchoredV2Controller (RP-06B.07).
# Exercises real ProvisionedNamespace + nsfs anchor + AnchoredRouteBackend +
# DaemonIncarnationVerifier + IPC v2 socket lifecycle inside a fresh private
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
    --exact adapters::v2_anchored_controller::tests::actual_v2_controller_full_kernel_lifecycle_and_daemon_degradation \
    --ignored --nocapture
