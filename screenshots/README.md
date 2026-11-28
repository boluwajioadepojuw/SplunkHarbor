# Screenshot gallery

All captures are from the live Splunk instance started with this repo's
compose stack (`splunk/splunk:9.4`), taken on 28/11/2026 after a single
replay of `demo/events/` (16 events).

| File | What it shows |
| --- | --- |
| splunkharbor-splunk-searches.png | The 10 replayed failed logons (4625) in the search app: 8 from 203.0.113.66, 2 from 198.51.100.23 |
| splunkharbor-alerts.png | Alert history from `_audit`: one entry per rule that fired |
| splunkharbor-dashboard.png | Security overview: brute force, encoded PowerShell, persistence, total events |
| splunkharbor-dashboard-endpoint.png | Endpoint threat: encoded PowerShell, scheduled tasks, Run key, PowerShell count |
| splunkharbor-dashboard-access.png | Access and lateral movement: failed logons, share access with asset owner |
| splunkharbor-soc-metrics.png | SOC metrics: alerts by rule, events by index, top failed-logon sources, watchlist accounts |