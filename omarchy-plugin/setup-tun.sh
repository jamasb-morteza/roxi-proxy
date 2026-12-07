#!/bin/bash
set -euo pipefail
plugin_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
omarchy pkg add sing-box
sudo install -d -m 0755 /usr/local/lib/omarchy-app-proxy
sudo install -m 0644 "$plugin_dir/privileged-tun.py" "$plugin_dir/tun_rules.py" /usr/local/lib/omarchy-app-proxy/
sudo install -m 0644 "$plugin_dir/app-proxy-tun.service" /etc/systemd/system/app-proxy-tun.service
sudo systemctl daemon-reload
printf '\nTUN support installed. Return to RoxiProxy Plugin and enable TUN mode.\n'
read -r -p "Press Enter to close…" _
