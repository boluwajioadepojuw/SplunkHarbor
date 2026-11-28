# IR-LH-001 — Brute force against a Windows host (4625 burst)

| Field | Value |
| --- | --- |
| Case ID | IR-LH-001 |
| Date of replay | 27-28/11/2026 (dataset captured 01/10/2026) |
| Analyst | Boluwaji Oluwaseyi Adepoju |
| Lab | SplunkHarbor (Splunk Enterprise 9.4, Docker) |
| Data | `demo/events/brute-force-4625.jsonl` + one labeled 4624 success + Sysmon/Security captures (Mordor), replayed through HEC |
| Detection | saved search `LH - Brute Force Detection` |
| MITRE ATT&CK | T1110 Brute Force, T1110.001 Password Guessing |
| Verdict | Benign lab replay (simulated); no successful authentication observed in the dataset |

## 1. Summary

Ten failed Windows logons (Security 4625) were replayed in a five-minute
window: eight from `203.0.113.66` and two from `198.51.100.23`, all targeting
the local `administrator` account from a workstation named `ATTACKER`, using
network logons (`LogonType=3`) over NTLM with status `0xC000006D`
(bad user name or password). The brute-force detection returns the eight-event
cluster from a single source over the five-minute threshold of five.

## 2. Detection

```spl
index=wineventlog sourcetype="*WinEventLog:Security" EventCode=4625
| eval src_ip = coalesce(src_ip, IpAddress, "unknown")
| bin _time span=5m
| stats count by _time, src_ip
| where count > 5
| sort - count
```

- Index: `wineventlog` (Security events are routed there by
  `transforms.conf` -> `route_wineventlog_to_index`).
- Schedule: every 5 minutes, dispatch window `-6m`, trigger when the number of
  events is greater than 0 (alert fields in `savedsearches.conf`).
- Alert action: webhook to `http://127.0.0.1:9999/lh-alerts` (receiver:
  `setup/alert-receiver.py`, started by `setup/start-alert-receiver.sh`).

## 3. Evidence (replayed data)

Failed logons by source:

| src_ip | account | workstation | count |
| --- | --- | --- | --- |
| 203.0.113.66 | administrator | ATTACKER | 8 |
| 198.51.100.23 | administrator | ATTACKER | 2 |

Detection output (5-minute buckets, threshold >5):

| _time (UTC) | src_ip | count |
| --- | --- | --- |
| 2026-11-27T23:20:00Z | 203.0.113.66 | 8 |

Representative event fields:

```
EventCode=4625  LogonType=3  Status=0xC000006D
AuthenticationPackageName=NTLM  IpAddress=198.51.100.23
WorkstationName=ATTACKER  TargetUserName=administrator
```

Context checks performed in the same lab:

| Check | Query | Result |
| --- | --- | --- |
| Successful logon from the same sources? | `index=wineventlog EventCode=4624 IpAddress IN ("203.0.113.66","198.51.100.23")` | 0 rows — no success in this dataset |
| Lateral movement from the same sources? | `index=wineventlog EventCode=5140 IpAddress IN ("203.0.113.66","198.51.100.23")` | 0 rows — the two 5140 events in the dataset come from other hosts |
| Sysmon execution on the target host? | `index=sysmon EventCode=1` | 3 events, unrelated host `WORKSTATION5` (separate detections) |

## 4. Timeline (dataset)

| Time (UTC) | Event |
| --- | --- |
| 2026-10-01 17:50:00 | first failed logon from 203.0.113.66 |
| 2026-10-01 17:50:00 - 17:52:20 | eight failures from 203.0.113.66, ~20 s apart |
| 2026-10-01 17:52:40 - 17:53:00 | two failures from 198.51.100.23 |
| (replay) | timestamps rebased onto "now" by `demo/replay_to_splunk.py --now` so the scheduled window applies |

## 5. Analysis

The pattern is a textbook password-guessing attempt against a privileged local
account: repeated network logons, same account, same workstation name, NTLM,
all failing with `0xC000006D`. The two source addresses are RFC 5737
documentation ranges, so the dataset is explicitly a controlled simulation.
No successful logon and no lateral movement from those sources appear in the
bundled data, so the kill chain stops at initial access attempts.

In a production SOC the next steps would be: block the source IPs on the
perimeter, verify no 4624 success from those IPs, check whether the account is
privileged/expected to receive network logons, rate-limit and lockout policy
review, and open a ticket if the source is internal.

## 5b. Correlation: did the brute force succeed?

The dataset includes one labeled **4624 success** from `203.0.113.66` for
`administrator` after the burst. The correlation rule
`LH - Brute Force to Success` counts failures and successes per source in
the same 5-minute bucket and fires when `failures > 5` **and**
`successes > 0`:

```spl
index=wineventlog sourcetype="*WinEventLog:Security" (EventCode=4625 OR EventCode=4624)
| eval ip = coalesce(src_ip, IpAddress, "unknown")
| eval user = coalesce(user, TargetUserName, "unknown")
| bin _time span=5m
| stats count(eval(EventCode=4625)) as failures count(eval(EventCode=4624)) as successes by _time, ip, user
| where failures > 5 AND successes > 0
```

In the replayed data this returns the `203.0.113.66 / administrator` bucket
with **8 failures and 1 success**. The scheduled run at 00:55 UTC fired the
rule (`result_count=1, fired=1`) and the webhook payload carried:

```json
{"search_name": "LH - Brute Force to Success",
 "result": {"ip": "203.0.113.66", "user": "administrator",
            "failures": "8", "successes": "1",
            "watchlist": "true", "verdict": "malicious"}}
```

That upgrades the verdict from "brute force attempt" to "likely successful
password guessing" — T1110 followed by T1078 Valid Accounts. In production
this is the point where the case becomes an incident, the account should be
disabled pending verification, and the source IP blocked.

## 6. Detection tuning notes

- Threshold: `count > 5` in 5 minutes catches bursts; tune to the environment's
  normal noise (VPN concentrators and scanners are typical false positives).
- Exclude known scanners/authorized test sources with an asset lookup.
- Add an escalation search: 4625 burst followed by 4624 success from the same
  `IpAddress` within 15 minutes (real compromise signal).
- The `bin _time span=5m` buckets are wall-clock aligned; a burst split across
  a bucket boundary can be counted as two smaller bursts. Consider
  `earliest=-6m@m` and a shorter span, or a streamstats-based sliding window.

## 7. ATT&CK mapping

| Technique | ID | Evidence |
| --- | --- | --- |
| Brute Force | T1110 | repeated 4625 failures in a short window |
| Password Guessing | T1110.001 | same account, many attempts |
| Valid Accounts | T1078 | only if a 4624 success follows (none in this dataset) |

## 8. Alert path verified

End-to-end proof captured on 28/11/2026 at 23:50 UTC:

```
scheduler.log: search_type="scheduled" result_count=2 alert_actions="webhook" fired=2
splunkd.log:   sendmodalert action=webhook -> HTTP 200, exit code=0
receiver:      {"search_name":"LH - Brute Force Detection",
                "result":{"_time":"1795822800","src_ip":"203.0.113.66","count":"8"}}
```

The webhook payload contains the detection result itself, so the full loop
(replay -> index routing -> scheduled SPL detection -> alert -> HTTP delivery)
is verified. Configuration notes: `enableSched = 1` is required for Splunk 9
cron execution, and the receiver runs inside the container on 127.0.0.1:9999.