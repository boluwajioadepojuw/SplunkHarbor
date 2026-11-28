# SplunkHarbor - finish the Sysmon path on the Windows endpoint (WIN-SOC-01)
# Run in an elevated PowerShell on the Windows VM:
#   .\fix-forwarder-sysmon.ps1
#
# Why: the indexer stanzas (props.conf) parse XML, so the forwarder must send
# rendered XML. The original deployment wrote renderXml = false, which is why
# "index=sysmon host=WIN-SOC-01" returned nothing. This script fixes the live
# forwarder config, restarts the service and prints what to verify in Splunk.

$ErrorActionPreference = "Stop"
$InputsPath = "C:\Program Files\SplunkUniversalForwarder\etc\apps\splunkharbor_forwarder\local"
$InputsFile = Join-Path $InputsPath "inputs.conf"

Write-Host "[lh] checking Sysmon" -ForegroundColor Cyan
$sysmon = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $sysmon) { throw "Sysmon is not installed. Install it first (sysmon64 -accepteula -i config.xml)" }
Write-Host "[lh] $($sysmon.Name) is $($sysmon.Status)"

Write-Host "[lh] writing forwarder inputs.conf (renderXml = true)" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InputsPath | Out-Null
$content = @"
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = sysmon
renderXml = true
"@
Set-Content -Path $InputsFile -Value $content -Encoding ASCII

Write-Host "[lh] restarting the forwarder" -ForegroundColor Cyan
Restart-Service SplunkForwarder
Start-Sleep -Seconds 5
Get-Service SplunkForwarder | Format-Table -AutoSize

Write-Host "[lh] done. Verify in Splunk Web (http://localhost:8000):" -ForegroundColor Green
Write-Host "     index=sysmon host=$env:COMPUTERNAME | stats count by sourcetype EventCode"
Write-Host "     index=sysmon host=$env:COMPUTERNAME EventCode=13 TargetObject IN (*Run*, *Startup*)"
Write-Host "     A count > 0 proves the forwarder -> props.conf XML path works."
