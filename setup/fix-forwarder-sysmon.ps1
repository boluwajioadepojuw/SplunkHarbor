# SplunkHarbor - finish the Sysmon path on the Windows endpoint (WIN-SOC-01)
# Run in an elevated PowerShell on the Windows VM:
#   .\fix-forwarder-sysmon.ps1
#
# Why: the indexer stanzas (props.conf) parse XML, so the forwarder must send
# rendered XML. The original deployment wrote renderXml = false, which is why
# "index=sysmon host=WIN-SOC-01" returned nothing. This script fixes the live
# forwarder config, restarts the service and prints what to verify in Splunk.
#
# It merges instead of overwriting: existing Windows event inputs (Security,
# System, Application) are preserved. Output is logged to the given path so
# the run can be driven headlessly through guestcontrol.

param(
    [string]$LogPath = "C:\Users\soc-lab\fix-forwarder-sysmon.log",
    [string]$ForwarderRoot = "C:\Program Files\SplunkUniversalForwarder"
)

$ErrorActionPreference = "Stop"
function Log($msg) {
    $line = "[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $msg
    Write-Host $line
    Add-Content -Path $LogPath -Value $line
}

Log "host=$env:COMPUTERNAME user=$env:USERNAME"

Log "checking Sysmon"
$sysmon = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $sysmon) { throw "Sysmon is not installed. Install it first (sysmon64 -accepteula -i config.xml)" }
Log "Sysmon: $($sysmon.Name) is $($sysmon.Status)"

Log "locating the forwarder app"
$appsRoot = Join-Path $ForwarderRoot "etc\apps"
$appPath = Join-Path $appsRoot "splunkharbor_forwarder\local"
if (-not (Test-Path $appPath)) {
    $existing = Get-ChildItem $appsRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName "local\inputs.conf") } |
        Select-Object -First 1
    if ($existing) {
        $appPath = Join-Path $existing.FullName "local"
        Log "splunkharbor_forwarder not found, using existing app: $($existing.Name)"
    } else {
        Log "no forwarder app with inputs.conf found, creating splunkharbor_forwarder"
    }
}
$InputsFile = Join-Path $appPath "inputs.conf"
New-Item -ItemType Directory -Force -Path $appPath | Out-Null

Log "current inputs.conf:"
if (Test-Path $InputsFile) {
    (Get-Content $InputsFile) | ForEach-Object { Log "  $_" }
} else {
    Log "  (missing)"
}

# Remove an existing Sysmon stanza, keep every other stanza untouched.
$text = ""
if (Test-Path $InputsFile) { $text = (Get-Content $InputsFile -Raw) }
$text = [regex]::Replace($text, '(?ms)^\[WinEventLog://Microsoft-Windows-Sysmon/Operational\].*?(?=^\[|\z)', '')
$text = $text.TrimEnd()
$text += @"


[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = sysmon
renderXml = true

"@
Set-Content -Path $InputsFile -Value $text -Encoding ASCII
Log "wrote $InputsFile"

# The virtual service account NT SERVICE\SplunkForwarder cannot read the
# Sysmon channel (errorCode=5 Access Denied). Splunk's default LocalSystem can.
$svc = Get-CimInstance Win32_Service -Filter "Name='SplunkForwarder'"
if ($svc.StartName -ne "LocalSystem") {
    Log "service account is $($svc.StartName), switching to LocalSystem"
    sc.exe config SplunkForwarder obj= LocalSystem | Out-Null
    Log "service account now: $((Get-CimInstance Win32_Service -Filter "Name='SplunkForwarder'").StartName)"
} else {
    Log "service account already LocalSystem"
}

Log "restarting the forwarder"
Restart-Service SplunkForwarder
Start-Sleep -Seconds 5
$svc = Get-Service SplunkForwarder
Log "SplunkForwarder is $($svc.Status)"

Log "done. Verify in Splunk:"
Log "  index=sysmon host=$env:COMPUTERNAME | stats count by EventCode"