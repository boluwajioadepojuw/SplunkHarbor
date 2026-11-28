#!/bin/bash
# SplunkHarbor - deploy the repo app config on a bare-metal Splunk install
set -euo pipefail

# Deploys the whole splunkharbor_receiver app: default/app.conf, local/*.conf
# (inputs, props, transforms, indexes, saved searches), the dashboard views
# and the lookup CSVs. Then opens the S2S receiving port.
# Run from the repo root:
#   sudo bash setup/configure-inputs.sh

say() { printf '%s [lh] %s\n' "$(date +%H:%M:%S)" "$*"; }

LH_HOME="${SPLUNK_HOME:-/opt/splunk}"
LH_APP="$LH_HOME/etc/apps/splunkharbor_receiver"
LH_PORT="${LH_PORT:-9997}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
CONF_SRC="$REPO_ROOT/configs/logharbor"

[[ -d "$CONF_SRC" ]] || { say "configs not found under $REPO_ROOT - run from the repo root"; exit 1; }

say "deploying app config to $LH_APP"
mkdir -p "$LH_APP/default" "$LH_APP/local/data/ui/views" "$LH_APP/lookups"
cp "$CONF_SRC/default/app.conf" "$LH_APP/default/"
cp "$CONF_SRC/local/"*.conf "$LH_APP/local/"
cp "$CONF_SRC/local/data/ui/views/"*.xml "$LH_APP/local/data/ui/views/"
cp "$CONF_SRC/lookups/"*.csv "$LH_APP/lookups/"

say "ensuring the receiver listens on $LH_PORT"
if ! grep -q "splunktcp://$LH_PORT" "$LH_APP/local/inputs.conf"; then
  printf '\n[splunktcp://%s]\ndisabled = false\n' "$LH_PORT" >> "$LH_APP/local/inputs.conf"
fi

say "opening firewall port (ufw)"
if command -v ufw >/dev/null; then
  ufw allow "$LH_PORT/tcp" || say "ufw rule failed - open $LH_PORT manually"
fi

say "restarting splunk to load the app"
"$LH_HOME/bin/splunk" restart 2>/dev/null || true

say "done - endpoints can now send to <this-host>:$LH_PORT"
say "indexes: sysmon, wineventlog, powershell"
say "next: bash setup/start-alert-receiver.sh (or run the receiver on the host) and replay"
