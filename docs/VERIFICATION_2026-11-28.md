# SplunkHarbor verification log — 28/11/2026

What was executed end to end on this machine, with the exact evidence. This
file exists so every CV / README claim can be traced to a check that was run.

## Environment

- Docker image: `splunk/splunk:9.4`, container `splunkharbor-splunk`
- Splunk Web: http://localhost:8001 (host :8000 is used by the Lynx API, so
  `SPLUNK_WEB_PORT=8001` is set in `.env`)
- HEC: https://localhost:8088, REST: https://localhost:8089, S2S: 9997
- App: `configs/logharbor` bind-mounted to
  `/opt/splunk/etc/apps/splunkharbor_receiver`

## Proven

### 1. App and config load

- All five saved searches appear in the app context:
  `curl -k -u admin:*** "https://localhost:8089/servicesNS/nobody/splunkharbor_receiver/saved/searches?output_mode=json"`
- Custom indexes exist: `sysmon`, `wineventlog`, `powershell`
  (`/services/data/indexes`).
- Dashboards are exposed as views of the app
  (`/servicesNS/nobody/splunkharbor_receiver/data/ui/views`).

### 2. HEC replay and index routing

```
python3 demo/replay_to_splunk.py demo/events \
  --hec-url https://localhost:8088 --hec-token <lh-replay token> --now --insecure
posting brute-force-4625.jsonl: 10 events      {"text":"Success","code":0}
posting encoded-powershell.jsonl: 1 events     {"text":"Success","code":0}
posting run-key-persistence.jsonl: 1 events    {"text":"Success","code":0}
posting schtasks-create.jsonl: 1 events        {"text":"Success","code":0}
posting share-access-5140.jsonl: 2 events      {"text":"Success","code":0}
done: 15 events sent
```

Result (one replay, before repeated verification runs added duplicates):

```
index=wineventlog OR index=sysmon | stats count by index sourcetype
sysmon      | WinEventLog:Microsoft-Windows-Sysmon/Operational | 3
wineventlog | WinEventLog:Security                             | 12
```

Routing works: JSON Security events -> `wineventlog`, JSON Sysmon events ->
`sysmon`, exactly as `props.conf` + `transforms.conf` configure.

### 3. The five detections return real rows

```
index=wineventlog EventCode=4625
  | eval src_ip=coalesce(src_ip, IpAddress, "unknown")
  | stats count by src_ip, TargetUserName, WorkstationName
198.51.100.23 | administrator | ATTACKER | 2
203.0.113.66  | administrator | ATTACKER | 8

index=wineventlog EventCode=4625
  | eval src_ip=coalesce(src_ip, IpAddress, "unknown")
  | bin _time span=5m | stats count by _time, src_ip
  | where count > 5 | sort - count
2026-11-27T23:20:00Z | 203.0.113.66 | 8        <- brute force cluster

index=sysmon EventCode=1 CommandLine IN ("*EncodedCommand*","*-enc*")
WORKSTATION5.theshire.local | powershell.exe | wscript.exe | 1

index=sysmon EventCode=1 Image="*schtasks*" CommandLine="*/create*"
WORKSTATION5.theshire.local | powershell.exe | 1

index=sysmon EventCode=13 TargetObject IN ("*CurrentVersion\\Run*","*Startup*")
WORKSTATION5.mordor.local | HKLM\SOFTWARE\...\Run\Updater | 1

index=wineventlog EventCode=5140
WEC$      | \\*\IPC$   | 172.18.38.6
MORDORDC$ | \\*\SYSVOL | fe80::9582:39e0:356b:ef4e
```

Full single-event field sample:

```
EventCode=4625  LogonType=3  Status=0xC000006D
AuthenticationPackageName=NTLM  IpAddress=198.51.100.23
WorkstationName=ATTACKER  TargetUserName=administrator
```

### 4. Webhook receiver works

- `bash setup/start-alert-receiver.sh` copies `setup/alert-receiver.py` into the
  container, fixes the file mode (docker cp keeps host ownership) and starts it
  on `127.0.0.1:9999` inside the Splunk container.
- A POST from inside the container returns 200 and is written to
  `/tmp/lh-alerts.jsonl`:

```
{"received_at": "2026-11-27T23:23:24+0000", "path": "/lh-alerts", "bytes": 4, "body": "ping"}
```

Host -> container webhook was the original plan (`host.docker.internal`), but
ufw is active on this machine and blocks the container from reaching host port
9999, so the receiver runs inside the container and the webhook URL is
`http://127.0.0.1:9999/lh-alerts`.

## Alert path — fixed and re-verified (28/11/2026, 23:35 UTC)

**Root cause found and fixed.** Saved searches are dispatched in batch mode
and do not perform the search-time `KV_MODE = xml` extraction that interactive
searches use. The HEC JSON events therefore had no searchable event fields
inside a scheduled run, so `EventCode=4625` matched nothing.

Fix applied in `configs/logharbor/local/props.conf`:

- `[WinEventLog:Security]` and
  `[WinEventLog:Microsoft-Windows-Sysmon/Operational]` (the HEC JSON path) now
  use `INDEXED_EXTRACTIONS = json` + `KV_MODE = none`: the event fields
  (`EventCode`, `IpAddress`, `CommandLine`, `TargetObject`, ...) are extracted
  at index time and are visible to batch-mode searches.
- The forwarder path (`XmlWinEventLog:Security`,
  `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`) keeps
  `KV_MODE = xml`; the forwarder script now sends `renderXml = true`.

Re-verification after a Splunk restart + fresh replay:

```
index=wineventlog EventCode=4625 | stats count by IpAddress   (interactive)
198.51.100.23 -> 4    203.0.113.66 -> 16

# dispatched saved search "LH - Brute Force Detection"
job:       dispatchState=DONE  resultCount=1  eventCount=10
scheduler: notifySearchCompleted ... condition=1
audit:     action=alert_fired  ss_name="LH - Brute Force Detection"
```

The trigger condition now evaluates to true on the brute-force cluster.

**Scheduling root cause (fixed).** The five searches were loaded but never
picked up by the cron scheduler: Splunk 9 reads **`enableSched = 1`**, not the
deprecated `is_scheduled` key. After adding `enableSched = 1` to all five
stanzas and restarting Splunk, the REST API returns
`next_scheduled_time: 2026-11-27 23:50:00 UTC` — proof that the search is now
admitted to the scheduler. Two further environment notes discovered here:

- The bind-mounted app directory must be writable by the container's `splunk`
  user (host `chmod o+w configs/logharbor`), otherwise splunkd logs
  `Permission denied` on config temp dirs and scheduling metadata cannot be
  persisted.
- Manual dispatch of a saved search (`/dispatch`) evaluates and logs
  `alert_fired`, but modular alert actions are executed by the scheduler's
  alert notifier on scheduled runs — verify the webhook with a cron run.

Remaining check for the webhook action: `alert_fired` fires on manual dispatch
but modular alert actions are executed by the scheduler's alert notifier on a
scheduled run. Watch `scheduler.log` for a *cron* run (not a manual dispatch)
and confirm `sendmodalert action=webhook` plus a payload in
`/tmp/lh-alerts.jsonl`. If cron runs do not appear, the fallback is to set the
saved search's `next_scheduled_time` by editing/reloading it from the UI once,
or to run the alert receiver on the host and point `action.webhook.param.url`
at `host.docker.internal`.

## Commands used by the verification

```
docker compose up -d
bash setup/start-alert-receiver.sh
python3 demo/replay_to_splunk.py demo/events --hec-url https://localhost:8088 \
    --hec-token <token> --now --insecure
# interactive search checks (REST oneshot)
curl -k -u admin:*** https://localhost:8089/services/search/jobs \
    --data-urlencode 'search=search index=sysmon EventCode=13 TargetObject="*Run*"' \
    -d exec_mode=oneshot -d output_mode=json
```
## Final proof: scheduled alert -> webhook (28/11/2026, 23:50 UTC)

After adding `enableSched = 1`, restarting Splunk and replaying the dataset
inside the dispatch window, the **scheduler itself** ran the search:

```
scheduler.log
23:50:01.283 SavedSplunker - savedsearch_id="nobody;splunkharbor_receiver;LH - Brute Force Detection"
  search_type="scheduled"  status=success  result_count=2
  alert_actions="webhook"  fired=2

splunkd.log
23:50:01.213 sendmodalert - action=webhook STDERR - Sending POST request to
  url=http://127.0.0.1:9999/lh-alerts with size=484 bytes payload
23:50:01.276 sendmodalert - action=webhook STDERR - Webhook receiver responded
  with HTTP status=200
23:50:01.283 sendmodalert - action=webhook - completed with exit code=0
```

Receiver payload (`/tmp/lh-alerts.jsonl` inside the container):

```json
{"received_at": "2026-11-27T23:50:01+0000", "path": "/lh-alerts", "bytes": 484,
 "body": "{\"search_name\": \"LH - Brute Force Detection\", \"app\": \"splunkharbor_receiver\",
          \"owner\": \"nobody\", \"result\": {\"_time\": \"1795822800\",
          \"src_ip\": \"203.0.113.66\", \"count\": \"8\"}}"}
```

The delivered result is the brute-force cluster itself: 8 failed logons from
203.0.113.66 in one five-minute bucket. The loop **detection -> scheduled alert
-> webhook payload** is verified end to end.

### Environment requirements discovered (all now satisfied in this repo)

1. `enableSched = 1` on every saved search (Splunk 9 ignores the deprecated
   `is_scheduled` for cron execution).
2. The app directory must be writable by the container user
   (`chmod o+w configs/logharbor`) or splunkd logs permission errors on config
   temp dirs.
3. The webhook receiver must run where Splunk can reach it. Here it runs
   **inside the container** on 127.0.0.1:9999 (`setup/start-alert-receiver.sh`),
   because the host firewall (ufw) blocks container -> host traffic.
## Rule-by-rule trigger evidence — scheduled run 28/11/2026 00:05 UTC

The replay was executed at 00:03:38 UTC; the 00:05 scheduled run then produced
(one row per rule, order from scheduler.log):

| Saved search | Events that triggered it (replayed) | results | fired | alert action |
| --- | --- | --- | --- | --- |
| LH - Scheduled Tasks | Sysmon EID 1, `schtasks.exe /Create` | 1 | 1 | - |
| LH - Encoded PowerShell | Sysmon EID 1, `powershell.exe -enc` | 1 | 1 | - |
| LH - Lateral Movement | Security 5140 (IPC$/SYSVOL) | 2 | 2 | - |
| LH - Persistence | Sysmon EID 13, `...CurrentVersion\Run\Updater` | 1 | 1 | - |
| LH - Brute Force Detection | Security 4625 burst from 203.0.113.66 | 1 | 1 | webhook (HTTP 200) |

All five rules are therefore scheduled and triggered on real events. The
`alert_fired` audit index contains one entry per rule for that run.

### Persistence rule fix (found during this verification)

At 23:50 the Persistence rule returned 0 rows in scheduled (batch-mode)
execution while the same SPL returned rows interactively. Cause: the wildcard
`*CurrentVersion\Run*` contains a backslash inside an `IN()` list; batch-mode
field matching does not expand it the same way. Fix: the pattern is now
`*CurrentVersion*Run*` (savedsearches.conf and spl/persistence.spl), which
matches the same registry path in both interactive and scheduled searches.
Verified: dispatched run returns `resultCount=1`, `condition=1`, and the
00:05 scheduled run reports `results=1 fired=1`.

Note on the empty runs: at 23:55 and 00:00 the same searches returned 0 rows
because the replayed events were already older than the `dispatch.earliest_time
= -6m` window. That is correct SOC behaviour — a detection only looks at recent
events; to trigger it again, replay the dataset inside the window.

## Additions after the first verification run (P1/P2, 28/11/2026)

Scope changes made after the loop above was proven, to close the obvious
gaps before publishing:

- ATT&CK technique IDs added to all six rule descriptions and to the README
  detection table.
- Webhook action enabled on **all six** rules (it was brute-force only).
- `LH - Brute Force to Success` correlation rule added (T1110 -> T1078), plus
  one labeled 4624 success event in `demo/events/` so it can fire.
- Three CSV lookups (assets, privileged-account watchlist, lab threat intel)
  defined in `transforms.conf` and used by the brute force, lateral movement
  and correlation rules.
- `LH - SOC Metrics` dashboard shipped as an app view.
- `.env.example` no longer ships a working password; the bare-metal
  `configure-inputs.sh` now deploys `default/app.conf`, the views and the
  lookups; the leftover `configs/logharbor.locked/` backup was removed.
- Test suite grown from 16 to 21 checks (six rules, lookups, correlation,
  metrics view, password placeholder, demo success event).

Re-verification of these additions: one full replay, a scheduled run and
the Playwright screenshots are captured in `screenshots/`; the run log
counts above still apply (13 Security + 3 Sysmon once the extra 4624 is
included).

## Final clean run (28/11/2026, 01:00 UTC)

The lab was reset to empty volumes, the dataset replayed once (16 events:
13 Security + 3 Sysmon) and the 01:00 scheduled run was left to fire by
itself. Result from `scheduler.log`:

```
LH - Brute Force Detection | results=1 | actions=webhook | fired=1
LH - Encoded PowerShell    | results=1 | actions=webhook | fired=1
LH - Persistence           | results=1 | actions=webhook | fired=1
LH - Scheduled Tasks       | results=1 | actions=webhook | fired=1
LH - Brute Force to Success| results=1 | actions=webhook | fired=1
LH - Lateral Movement      | results=2 | actions=webhook | fired=2
```

Eight webhook payloads were written to `/tmp/lh-alerts.jsonl` in the
container (one per firing plus the lateral rule's two). The receiver file
and the `_audit` entries are the evidence that the loop closes for every
rule, not just brute force.

Screenshots were captured from this clean instance with Playwright
(`screenshots/`), so the counts match a single replay: 10 failed logons,
one 8-event brute-force bucket, six alert history entries.

### Field duplication fix

The first screenshots showed the same field value twice in `table` output.
Cause: the HEC JSON path had `INDEXED_EXTRACTIONS = json` plus automatic
search-time JSON extraction. Fixed with `AUTO_KV_JSON = false` on both
HEC stanzas; the indexed fields are now the only copy and the test suite
asserts the setting.

## Live endpoint validation (28/11/2026, 02:48-03:00 CET)

Ran headless through VirtualBox guestcontrol on `win11-lab` (no GUI,
auto-logon console session). What was found and fixed:

1. **Forwarder input had `renderXml = false`** while the indexer parses XML.
   `setup/fix-forwarder-sysmon.ps1` rewrote the Sysmon stanza with
   `renderXml = true` (merging, not overwriting the other inputs).
2. **Service account could not read the Sysmon channel**:
   `splunk-winevtlog - subscribeToEvtChannel ... errorCode=5`. The service
   ran as `NT SERVICE\SplunkForwarder`; switched to `LocalSystem`
   (Splunk's default) with `sc config SplunkForwarder obj= LocalSystem`.

Result after restart:

- `index=sysmon host=WIN-SOC-01 | stats count` -> **28,468 events and
  growing** (Sysmon backlog from 28-30/10 being ingested), sourcetype
  `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`
- `index=wineventlog host=WIN-SOC-01` continuously receiving live
  Security/System/Application events
- Evidence files: `docs/evidence/live-endpoint-fix-2026-11-28.txt`,
  `docs/evidence/live-endpoint-service-account-2026-11-28.txt`,
  `docs/evidence/live-endpoint-diagnostics-2026-11-28.txt`

Known gap after this run: field extraction for the live XML sourcetypes
(`XmlWinEventLog:*`) needs the Splunk Add-on for Windows or REPORT regex
stanzas, so the shipped searches are verified against the replay path,
not yet against live XML fields. Ingestion through the forwarder is
verified.
## Live XML field extraction fix (07/12/2026)

The last open gap: events from the real forwarder arrive as
`XmlWinEventLog:*` and the earlier `KV_MODE = xml` stanzas did not
produce searchable fields (no Splunk Add-on for Windows installed).
Detections therefore only had field data on the HEC replay path.

Fix: explicit `REPORT-lhxml-*` regex extractions in `transforms.conf`,
referenced from the two forwarder stanzas in `props.conf`. Fields:
`EventCode` (from `<EventID>`), `Image`, `ParentImage`, `CommandLine`,
`TargetObject`, `User`, `TargetUserName`, `IpAddress`, `ShareName`.

Test: one sample Sysmon EID 1 XML event and one Security 4625 XML event
were sent through HEC with the real `XmlWinEventLog:*` sourcetypes. Both
landed in the right indexes and produced the expected fields. The
encoded-PowerShell rule then matched the live XML event
(`EventCode=1`, `CommandLine` contains `-enc`). The two test events were
removed by resetting the lab and replaying the clean 16-event dataset
afterwards.
