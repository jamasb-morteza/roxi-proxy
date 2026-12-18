#!/usr/bin/env bash
# Isolated kernel QA for RP-06D.01 (F-052). Exercises observable
# Configured/Active/EffectivelyRouted states backed by per-scope nftables counters,
# exact-route probe + non-zero counter gating, DNS/IPv6 leak prevention,
# independent 5-domain failure taxonomy with credential redaction, per-app/group/
# whole-device runtime kill switch (distinct from Launch Guard) against a live
# running process, and real controller SIGKILL crash recovery + foreign/prior-boot
# safeguards inside a private mount/user/network namespace; no host root required.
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
    /usr/bin/timeout --kill-after=5s 120s /usr/bin/unshare \
    --user --map-root-user --net --mount --propagation private \
    --fork --kill-child=SIGKILL "$binary" \
    --exact actions::kill_switch_recovery::tests::actual_observability_counters_kill_switch_leak_prevention_and_sigkill_recovery \
    --ignored --nocapture
