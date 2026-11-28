# SplunkHarbor Guide

One-page guide for the lab. The scripts do the heavy lifting; this explains
what each piece is for and how to verify it works.

## What this lab is

Two roles: the Splunk receiver runs on Linux (this machine, Docker), and
the Windows endpoint sends Sysmon and Security logs through the Universal
Forwarder. Together they give you the same pipeline a real SOC L1 watches:
endpoint events land in Splunk, and you hunt with SPL.

Lab reality note: this repo was built on a single Linux machine, so the
live screenshots were produced with the receiver in Docker and Windows-shaped
events (Sysmon EID 1/13, Security 4624/4625) sent through the HTTP Event
Collector. The forwarder path (deploy-forwarder.ps1) is ready for the day a
Windows box is available.

## Setup order

1. Copy `.env.example` to `.env` and set `LH_PASSWORD` (Docker path), or
   download the Splunk .deb from a free splunk.com account (bare-metal path).
2. Docker: `docker compose up -d` - the stack mounts
   `configs/logharbor/local` into the receiver app, so inputs, index
   routing and the five saved searches are live on first boot.
   Bare-metal: run `install-splunk.sh`, then `configure-inputs.sh`
   (deploys the same repo configs and opens TCP 9997).
3. On the Windows endpoint, run `deploy-forwarder.ps1 -SplunkHost <linux-ip>`:
   installs the Universal Forwarder silently, points it at the receiver,
   enables Security/System/Application logs plus Sysmon.
4. Verify: in Splunk search `index=sysmon OR index=wineventlog
   | stats count by host` and you should see the endpoint name.
5. Optional, for the dataset replay: `setup/create-hec-token.sh` enables
   the HTTP Event Collector and creates a token (saved to
   /tmp/lh-hec-token.txt). Then run SOCAtelier's
   datasets/splunk-replay/replay_to_splunk.py with that token.

## Closing the alert loop

The five saved searches run every five minutes and carry a trigger condition
(the number of results must be greater than zero, see `savedsearches.conf`).
The brute-force search posts its digest to a local webhook receiver:

```bash
bash setup/start-alert-receiver.sh          # start it inside the container
bash setup/start-alert-receiver.sh --logs   # show received payloads
```

The receiver listens on `127.0.0.1:9999` inside the Splunk container, which is
where `action.webhook.param.url` points; this works without opening any host
firewall port. The same receiver can be run on the host when the container can
reach it (Docker `host-gateway` is already configured for that case).

## The detection part (spl/)

The spl/ folder holds the searches that turn this into a detection lab:

- brute force: failed logons (4625) clustered by source
- encoded powershell: -EncodedCommand or -enc on the command line
- scheduled tasks: schtasks /create from a shell
- lateral movement: network share access (5140) - the event that carries
  ShareName
- persistence: Run key and startup folder writes

Each search file starts with a backtick comment explaining what it catches
and what to tune. The same five searches ship as saved searches in
`configs/logharbor/local/savedsearches.conf` (cron every 5 minutes; the
brute-force search also fires a webhook - replace the placeholder URL).
See spl/triage-walkthrough.md for a worked example: an alert fires, you
confirm it, you scope it, you write it up.

## Index routing

Events land in three indexes: sysmon, wineventlog and powershell
(configs/logharbor/local: props.conf + transforms.conf + indexes.conf).
Searches use the index that matches their source - that keeps every query
scanning only the data it needs.

## Field extraction note

The searches coalesce `src_ip`/`IpAddress` and `user`/`SubjectUserName`,
so they return results with or without the Splunk Add-on for Windows
(TA-windows). The HEC demo path and the rendered-XML forwarder path are
both covered by the sourcetype stanzas in props.conf.

### TA-windows (recommended for the real forwarder path)

With a real Windows endpoint sending via the Universal Forwarder, install
Splunk_TA_windows on the receiver for full CIM-compliant extraction:

1. Download Splunk_TA_windows from splunkbase (free).
2. Install: Splunk Web -> Apps -> Manage Apps -> Install app from file,
   or copy the .spl into /opt/splunk/etc/apps/ and restart.
3. Verify extraction: search
   `index=wineventlog sourcetype="*WinEventLog:Security" EventCode=4625
   | table src_ip, user, LogonType` - with the TA installed, `src_ip`
   and `user` are populated by the add-on; without it, the coalesce
   fallbacks in the searches still keep the detections working.

The coalesce pattern means the five detections are correct in both modes;
the TA adds richer CIM fields (per-data-model user/src fields) for hunts.

## Why the pieces are named this way

The receiver app is 'splunkharbor_receiver' and the endpoint app is
'splunkharbor_forwarder', so everything this lab owns is visible in one place
under the splunkharbor namespace and easy to tell apart from stock Splunk apps.

## Lookups and enrichment

Three CSV lookups ship with the app in `configs/logharbor/lookups/` and
are defined in `transforms.conf`:

- `lh_assets` (`assets.csv`): host -> owner, criticality (lateral movement)
- `lh_watchlist_users` (`watchlist_users.csv`): privileged/service accounts
  (brute force, correlation, SOC metrics view)
- `lh_threat_intel_ip` (`threat_intel.csv`): lab indicator list with verdict
  and source (brute force, lateral movement, correlation)

They are small on purpose: in a real deployment these come from the CMDB
and a threat-intel platform instead of a CSV. The point is the pattern —
the detection returns enriched rows instead of raw IPs and usernames.

## SOC metrics dashboard

`LH - SOC Metrics` answers the questions a shift lead asks: how many
alerts fired in the last 24 hours, which rule is noisiest, which indexes
are growing, which sources fail authentication the most, and whether a
privileged account appears in failed logons. It reads `_audit` for alert
history and the two log indexes for event counts.

## Correlation rule

`LH - Brute Force to Success` looks for more than five failed logons and a
successful logon from the same source in one 5-minute bucket
(T1110 -> T1078). The demo dataset includes one labeled 4624 success from
`203.0.113.66` after the burst so the rule can be demonstrated; in a real
environment this is the search that decides whether a brute force became
a compromise.