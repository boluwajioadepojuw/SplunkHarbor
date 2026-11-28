# Demo data — replay real Mordor captures through HEC

Mirror of the SOCAtelier `datasets/splunk-replay` dataset so the Splunk
lab is demoable from this repo alone, plus one extra labeled event so the
brute-force-to-success correlation rule has something to fire on. The
events are real Mordor Windows captures, a labeled, schema-accurate 4625
burst and one labeled 4624 success; each event carries its sourcetype, so
the lab's props routing lands Security events in `wineventlog` and Sysmon
events in `sysmon`.

## What is in events/

| File | Events | Source | Feeds rule |
| --- | --- | --- | --- |
| encoded-powershell.jsonl | 1 | Mordor empire_launcher_vbs (Sysmon 1) | LH - Encoded PowerShell |
| run-key-persistence.jsonl | 1 | Mordor empire persistence Run key (Sysmon 13) | LH - Persistence |
| schtasks-create.jsonl | 1 | Mordor empire schtasks creation (Sysmon 1) | LH - Scheduled Tasks |
| share-access-5140.jsonl | 2 | Mordor Security 5140 captures | LH - Lateral Movement |
| brute-force-4625.jsonl | 10 | generated 4625 burst (8x 203.0.113.66, 2x 198.51.100.23) | LH - Brute Force Detection |
| brute-force-success-4624.jsonl | 1 | generated 4624 success from 203.0.113.66 after the burst | LH - Brute Force to Success |

Total: 16 events. The 4624 event is the only addition on the SplunkHarbor
side (the SOCAtelier dataset has no successful logon) and is labeled
generated in the filename.

## Running it

The lab stack must be up (SplunkHarbor compose or bare-metal install with
configure-inputs.sh applied — the props routing and the three indexes):

```bash
# 1. enable HEC and create a token (Docker path: run the script inside the container)
docker cp setup/create-hec-token.sh splunkharbor-splunk:/tmp/
docker exec -u root -e LH_PASSWORD='your-admin-password' \
    splunkharbor-splunk bash /tmp/create-hec-token.sh

# 2. replay with timestamps rebased onto now
python3 demo/replay_to_splunk.py demo/events \
    --hec-url https://localhost:8088 --hec-token YOUR_TOKEN --now --insecure
```

`--now` rebases the historical capture timestamps onto the current time so
the shipped saved searches (dispatch.earliest_time=-6m) fire on their cron
schedules.

Expected: 16 events sent, then in Splunk
`index=wineventlog OR index=sysmon | stats count by index sourcetype`
shows 13 Security + 3 Sysmon events, and the 5-minute rules return rows.

## Evidence

Verified against the live lab on 28/11/2026; the full run log is in
[docs/VERIFICATION_2026-11-28.md](../docs/VERIFICATION_2026-11-28.md).
The brute-force search, the correlation rule, the dashboards and the
webhook payloads all come from this dataset.
