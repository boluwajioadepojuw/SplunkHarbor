#!/usr/bin/env python3
"""Tiny webhook receiver for the SplunkHarbor brute-force alert.

The saved search "LH - Brute Force Detection" posts its results here so the
alert-to-response loop is closed end to end without an external service.

Usage:
    python3 setup/alert-receiver.py            # listens on 0.0.0.0:9999
    python3 setup/alert-receiver.py --port 9999 --out /tmp/lh-alerts.jsonl

The Splunk container reaches the host as host.docker.internal:9999
(docker-compose extra_hosts) so the webhook URL in savedsearches.conf works
on Linux, macOS and Windows.
"""

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--out", default="/tmp/lh-alerts.jsonl")
    args = parser.parse_args()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - BaseHTTPRequestHandler API
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", "replace")
            record = {
                "received_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "path": self.path,
                "bytes": length,
                "body": body,
            }
            with open(args.out, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
            print(json.dumps(record)[:2000], flush=True)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        def log_message(self, *exc):  # keep the output clean
            return

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"[lh] webhook receiver listening on {args.host}:{args.port} -> {args.out}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
