# Live endpoint evidence (28/11/2026)

Collected over VirtualBox guestcontrol from `win11-lab` while validating
the Sysmon path end to end (SplunkHarbor `docs/VERIFICATION_2026-11-28.md`).

| File | What it is |
| --- | --- |
| live-endpoint-diagnostics-2026-11-28.txt | elevated diagnostics: services, forwarder inputs, Sysmon channel, UF log errors |
| live-endpoint-fix-2026-11-28.txt | run of setup/fix-forwarder-sysmon.ps1 (renderXml=true) |
| live-endpoint-service-account-2026-11-28.txt | service account change NT SERVICE\SplunkForwarder -> LocalSystem |
