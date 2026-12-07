# SplunkHarbor

[![CI](https://github.com/boluwajioadepojuw/SplunkHarbor/actions/workflows/ci.yml/badge.svg)](https://github.com/boluwajioadepojuw/SplunkHarbor/actions/workflows/ci.yml)

A Splunk SIEM lab that stands up on one Linux machine. Docker Compose
deployment, scripted forwarder setup, and a working ingestion path for
Windows endpoint logs. Six scheduled detection rules, four dashboards (three investigation views
plus a SOC metrics view), ATT&CK mapping and a webhook alert loop.

## What you get

Start the compose stack, open Splunk, and query the incoming events.
Every machine you point the forwarder at shows up in the index: logons,
process starts, PowerShell activity, registry writes. The same rules
run every five minutes, decorate results with asset and threat-intel
lookups, and post the alert digest to a local webhook receiver.

## Where each part runs

- Splunk receiver: Linux, Docker (this machine)
- Windows endpoint: via deploy-forwarder.ps1 when a Windows box is available
- Demo data: the replay dataset is Windows-shaped Sysmon/Security telemetry
  sent to the HTTP Event Collector from the Linux lab machine
- Replayable demo dataset: [demo/](demo/) ships real Mordor captures, a
  labeled 4625 burst and one labeled 4624 success; [demo/README.md](demo/README.md)
  has the commands that reproduce the detections and the attac
  correlation end to end

## Log sources

- **Sysmon**: process, network, file, registry, and DNS telemetry
  (event IDs 1, 3, 7, 8, 10, 11, 13, 22, 25) -> sysmon index
- **Windows Security**: authentication and account-management events
  (4624, 4625, 4672, 4688, 4720, 4728, 1102) -> wineventlog index

## What is inside

- `docker-compose.yml`: the full Splunk stack; it mounts the whole
  `configs/logharbor` app directory into the receiver
- `setup/`: install, configuration and alert-loop scripts
  - `install-splunk.sh`: unattended Splunk Enterprise install
  - `configure-inputs.sh`: deploys the app config, views and lookups (bare-metal)
  - `create-hec-token.sh`: enables HEC and creates the replay token
  - `deploy-forwarder.ps1`: Windows endpoint forwarder deployment
  - `fix-forwarder-sysmon.ps1`: finishes the Sysmon input on the Windows VM
  - `alert-receiver.py` / `start-alert-receiver.sh`: local webhook receiver
- `docs/`: setup guide, triage walkthrough, verification log
- `configs/logharbor/`:
  - `default/app.conf`: app metadata
  - `local/`: inputs, props/transforms (parsing, index routing, lookups),
    indexes, six saved searches
  - `local/data/ui/views/`: the four dashboards shipped as app views
  - `lookups/`: assets, privileged-account watchlist, lab threat intel
- `spl/`: the detections as standalone SPL plus the triage walkthrough
- `investigation-reports/`: IR-LH-001, a worked brute-force investigation

## Quick start

```bash
cp .env.example .env    # set LH_PASSWORD (8+ chars)
docker compose up -d    # first boot takes a few minutes
```

Splunk Web listens on port 8000 (admin / your LH_PASSWORD). Compose
refuses to start when LH_PASSWORD is unset. HEC (8088) and the REST API
(8089) are published too, so replay and saved-search dispatch work from
the host. If :8000 is taken (for example by the Lynx API), set
`SPLUNK_WEB_PORT=8001` in `.env`.

On Linux the container user must be able to write the mounted app dir,
because Splunk stores saved-search scheduling metadata there:

```bash
chmod -R o+w configs/logharbor
```

Then start the alert receiver and replay the dataset:

```bash
bash setup/start-alert-receiver.sh
python3 demo/replay_to_splunk.py demo/events \
    --hec-url https://localhost:8088 --hec-token <token> --now --insecure
```

## The detection rules

| Rule | Index | Source | ATT&CK | What it catches |
| --- | --- | --- | --- | --- |
| LH - Brute Force Detection | wineventlog | Security 4625 | T1110.001 | failed logons clustered per source over 5 minutes |
| LH - Encoded PowerShell | sysmon | Sysmon 1 | T1059.001, T1027 | -EncodedCommand / -enc command lines |
| LH - Scheduled Tasks | sysmon | Sysmon 1 | T1053.005 | schtasks /create executions |
| LH - Lateral Movement | wineventlog | Security 5140 | T1021.002 | network share access per source and share |
| LH - Persistence | sysmon | Sysmon 13 | T1547.001 | Run key and startup folder writes |
| LH - Brute Force to Success | wineventlog | Security 4624 + 4625 | T1110 -> T1078 | failed burst followed by a successful logon from the same source |

All six run every five minutes with a trigger condition and a webhook
action. The first five are also in `spl/` as standalone files.

A note on field names: the searches coalesce `src_ip`/`IpAddress` and
`user`/`TargetUserName` or `SubjectUserName` so they return rows with or
without the Splunk Add-on for Windows installed, and lateral movement
uses 5140 (share access) where `ShareName` actually exists. Brute force,
lateral movement and the correlation rule are enriched with the
`lh_watchlist_users`, `lh_assets` and `lh_threat_intel_ip` lookups.

## Verification status (28/11/2026)

What was executed end to end in the lab, not just written. Full evidence
log: [docs/VERIFICATION_2026-11-28.md](docs/VERIFICATION_2026-11-28.md).

| Check | Result |
| --- | --- |
| HEC replay of the bundled dataset | 16/16 events accepted |
| Index routing | 13 Security events -> `wineventlog`, 3 Sysmon -> `sysmon` |
| Detection rules | all return rows on the replayed data (brute-force cluster: 8 failures from 203.0.113.66 in a 5-minute bin) |
| Saved searches on cron | `search_type="scheduled"`, results 1-2 per rule 50 seconds after the boundary |
| Alert trigger + webhook | every rule fires; receiver answers HTTP 200 and logs the result |
| Correlation rule | fires on the labeled 4624 success that follows the 4625 burst |
| SOC metrics dashboard | alerts fired, events by index, noisiest sources, watchlist activity |
| Live XML field extraction | verified 07/12/2026: sample `XmlWinEventLog` Sysmon 1 / Security 4625 events produced `EventCode`, `Image`, `CommandLine`, `User`, `TargetUserName`, `IpAddress`; the encoded-PowerShell rule fired on the live XML event |
| Sysmon via forwarder | **verified live on 28/11/2026** from WIN-SOC-01: Sysmon64 -> Universal Forwarder -> `index=sysmon`, 28,468+ events (sourcetype `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`). Two live blockers found and fixed: `renderXml = false` in the forwarder input, and the virtual service account `NT SERVICE\SplunkForwarder` not being allowed to read the Sysmon channel (`errorCode=5`) - switched to LocalSystem in `setup/fix-forwarder-sysmon.ps1` |

### Live endpoint note

The live forwarder sends rendered XML, so it arrives as
`XmlWinEventLog:*` sourcetypes. Field extraction for that path is done by
the `REPORT-lhxml-*` regexes in `transforms.conf`, verified on 07/12/2026
with sample Sysmon 1 and Security 4625 XML events: `EventCode`, `Image`,
`ParentImage`, `CommandLine`, `User`, `TargetUserName`, `IpAddress` and
`ShareName` are extracted, and the encoded-PowerShell detection fires on
the live XML event. No Splunk Add-on for Windows is required. The replay
path (HEC JSON) keeps its own index-time extraction.
See [docs/VERIFICATION_2026-11-28.md](docs/VERIFICATION_2026-11-28.md).

## Alert loop (local, no external service)

```bash
bash setup/start-alert-receiver.sh        # receiver inside the container
bash setup/start-alert-receiver.sh --logs # show delivered payloads
```

All six rules post their digest to `http://127.0.0.1:9999/lh-alerts`.
`setup/alert-receiver.py` writes each POST to `/tmp/lh-alerts.jsonl`
inside the container, so the detection -> alert -> delivery loop is
visible without any external service.

## What it proves

Splunk administration (app packaging, inputs, indexes, props/transforms,
lookups, saved searches, alert actions, dashboards), Windows log
collection, SPL against real endpoint telemetry, index-time vs
search-time extraction, ATT&CK mapping and alert wiring via webhook.
The SIEM skills every junior SOC posting asks for.

## Author

Boluwaji Oluwaseyi Adepoju

## License

MIT

## Screenshots

Live Splunk from the compose stack (splunk/splunk:9.4, captured 28/11/2026
with the replayed dataset):

- [The detection searches in the live instance](screenshots/splunkharbor-splunk-searches.png)
- [Security overview dashboard](screenshots/splunkharbor-dashboard.png)
- [Endpoint threat dashboard](screenshots/splunkharbor-dashboard-endpoint.png)
- [Access and lateral movement dashboard](screenshots/splunkharbor-dashboard-access.png)
- [SOC metrics dashboard](screenshots/splunkharbor-soc-metrics.png)
- [Triggered alerts](screenshots/splunkharbor-alerts.png)

## Part of a three-project lab

SplunkHarbor is the Splunk arm of a three-project lab built around the same
Windows telemetry. The projects share the endpoint and the dataset, not code:
each one is deployable and demonstrable on its own.

```mermaid
flowchart LR
    W[Windows endpoint WIN-SOC-01] --> F[Universal Forwarder]
    W --> A[Elastic Agent]
    F --> S[SplunkHarbor: 6 SPL rules, alerts, dashboards]
    A --> O[SOCAtelier: cases, osTicket, IR reports]
    R[Sigma rules] --> O
    R --> G[SigScope: ATT&CK coverage gate]
```

- **SOCAtelier** - the Elastic-based SOC console: cases, osTicket, 29 Sigma rules
- **SigScope** - the ATT&CK coverage gate for the Sigma rules behind both stacks
- **SplunkHarbor** (this repo) - the same telemetry in Splunk: scheduled SPL
  detections, alert actions, dashboards and analysis reports

## Related projects

- [SOCAtelier](https://github.com/boluwajioadepojuw/SOCAtelier) - the SOC lab console that consumes the same telemetry
- [SigScope](https://github.com/boluwajioadepojuw/SigScope) - ATT&CK coverage gate for the Sigma rules behind these detections
- [IocVerdict](https://github.com/boluwajioadepojuw/IocVerdict) - IOC enrichment for the indicators these alerts surface
- [DomainSieve](https://github.com/boluwajioadepojuw/DomainSieve) - gateway rules from newly registered domains
- [ArpSieve](https://github.com/boluwajioadepojuw/ArpSieve) - ARP spoofing detection on the local segment

## Data flow

```mermaid
flowchart LR
    A[Windows endpoint] -->|Sysmon + Security logs| B[Universal Forwarder]
    B -->|splunktcp 9997| C[Splunk receiver]
    C --> D[(sysmon / wineventlog / powershell indexes)]
    D --> E[6 scheduled rules + lookups]
    E --> F[webhook alert -> receiver -> triage report]
    D --> G[dashboards + SOC metrics]
```