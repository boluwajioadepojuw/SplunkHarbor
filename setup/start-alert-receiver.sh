#!/bin/bash
# SplunkHarbor - start the webhook receiver inside the Splunk container.
# The brute-force saved search posts its digest to http://127.0.0.1:9999/lh-alerts
# (savedsearches.conf), so the receiver has to listen on the container's loopback.
#
#   bash setup/start-alert-receiver.sh              # start
#   bash setup/start-alert-receiver.sh --logs       # show captured alerts
set -euo pipefail

CONTAINER="${LH_CONTAINER:-splunkharbor-splunk}"
OUT="${LH_ALERT_OUT:-/tmp/lh-alerts.jsonl}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "${1:-}" = "--logs" ]; then
  docker exec "$CONTAINER" sh -c "test -f $OUT && cat $OUT || echo 'no alerts captured yet'"
  exit 0
fi

docker cp "$SCRIPT_DIR/alert-receiver.py" "$CONTAINER":/tmp/alert-receiver.py
# docker cp keeps the host ownership/mode; the exec user is "splunk", so fix the mode
docker exec -u 0 "$CONTAINER" chmod 644 /tmp/alert-receiver.py
docker exec -d "$CONTAINER" python3 /tmp/alert-receiver.py --out "$OUT" --port 9999
sleep 1
if docker exec "$CONTAINER" python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9999/lh-alerts', data=b'ping').status)" >/dev/null 2>&1; then
  echo "[lh] alert receiver running inside $CONTAINER on 127.0.0.1:9999 -> $OUT"
else
  echo "[lh] receiver did not start - check: docker logs $CONTAINER" >&2
  exit 1
fi
