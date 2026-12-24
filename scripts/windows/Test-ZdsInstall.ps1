#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Read-only checks of a ZDS Core server (and optional agent) MSI install on a
  Windows lab VM. Writes a JSON evidence file and exits non-zero on failure.

.DESCRIPTION
  Covers docs/WINDOWS_MSI_LAB_VALIDATION_2026-09-27.md checks 4-9 and 16.
  It never prints the API key; it only checks where the key lives and who can
  read it. Written on Linux and NOT yet run on Windows: treat the first run as
  part of the validation and fix the script if it misbehaves.

.EXAMPLE
  .\Test-ZdsInstall.ps1 -EvidencePath C:\zds-evidence\install.json
  .\Test-ZdsInstall.ps1 -Agent -EvidencePath C:\zds-evidence\agent.json
#>
param(
    [string]$EvidencePath = "$env:USERPROFILE\zds-install-evidence.json",
    [switch]$Agent,
    [int]$Port = 8443
)

$ErrorActionPreference = 'Stop'
$results = [System.Collections.Generic.List[object]]::new()
function Add-Check([string]$Name, [bool]$Pass, [string]$Detail) {
    $results.Add([pscustomobject]@{ check = $Name; pass = $Pass; detail = $Detail })
    $mark = if ($Pass) { 'PASS' } else { 'FAIL' }
    Write-Host ("[{0}] {1} - {2}" -f $mark, $Name, $Detail)
}

# Allowed principals on protected objects: SYSTEM and BUILTIN\Administrators
# (plus the account that created the file, when an admin ran the command).
$allowedSids = @('S-1-5-18', 'S-1-5-32-544')
function Test-OwnerOnlyAcl([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    $extra = @()
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        if ($allowedSids -notcontains $sid -and $sid -notlike 'S-1-5-21-*') { $extra += "$($ace.IdentityReference) ($sid)" }
        if ($sid -in @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545')) { $extra += "BROAD: $($ace.IdentityReference)" }
    }
    [pscustomobject]@{ Protected = $acl.AreAccessRulesProtected; Extra = ($extra | Select-Object -Unique) }
}

if (-not $Agent) {
    $svc = Get-CimInstance Win32_Service -Filter "Name='ZDSCore'"
    Add-Check 'service exists' ($null -ne $svc) "state=$($svc.State) start=$($svc.StartMode)"
    if ($svc) {
        Add-Check 'service account is LocalSystem' ($svc.StartName -eq 'LocalSystem') $svc.StartName
        $image = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\ZDSCore").ImagePath
        Add-Check 'ImagePath has no API key' ($image -notmatch 'api-key') ($image -replace '(?i)(api-key[= ]+)\S+', '$1<redacted>')
        Add-Check 'ImagePath has no --no-auth' ($image -notmatch 'no-auth') 'checked'
        Add-Check 'ImagePath binds explicitly' ($image -match '--bind') 'expects --bind 0.0.0.0'
        Add-Check 'no CHANGE_ME anywhere in ImagePath' ($image -notmatch 'CHANGE_ME') 'checked'
    }
    $data = Join-Path $env:ProgramData 'zds-core'
    foreach ($p in @($data, (Join-Path $data 'api.key'), (Join-Path $data 'zds-core.db'), (Join-Path $data 'tls\server.key'))) {
        if (-not (Test-Path -LiteralPath $p)) { Add-Check "exists: $p" $false 'missing (has the service started once?)'; continue }
        $r = Test-OwnerOnlyAcl $p
        Add-Check "ACL owner-only: $p" ($r.Extra.Count -eq 0) ("protected=$($r.Protected); extra=" + ($r.Extra -join ', '))
    }
    $keyFile = Join-Path $data 'api.key'
    if (Test-Path -LiteralPath $keyFile) {
        $len = (Get-Content -LiteralPath $keyFile -Raw).Trim().Length
        Add-Check 'generated API key length >= 64' ($len -ge 64) "length=$len (value not shown)"
    }
    $fw = Get-NetFirewallRule -DisplayName "ZDS Core Server (TCP $Port)" -ErrorAction SilentlyContinue
    Add-Check 'firewall rule present' ($null -ne $fw) "enabled=$($fw.Enabled) profile=$($fw.Profile)"
    $listen = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    Add-Check "listening on $Port" ($null -ne $listen) (($listen | ForEach-Object { $_.LocalAddress }) -join ',')
    $exe = Join-Path ${env:ProgramFiles} 'ZDS Core\zds-core.exe'
    if (Test-Path $exe) {
        $out = & $exe serve --no-auth --bind 0.0.0.0 --port 18999 2>&1 | Out-String
        Add-Check '--no-auth remote bind refused' ($LASTEXITCODE -ne 0 -and $out -match 'loopback') ($out.Trim() -split "`n" | Select-Object -First 1)
    }
} else {
    $svc = Get-CimInstance Win32_Service -Filter "Name='ZDSAgent'"
    Add-Check 'agent service exists' ($null -ne $svc) "state=$($svc.State)"
    if ($svc) {
        $image = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\ZDSAgent").ImagePath
        Add-Check 'agent ImagePath has no API key' ($image -notmatch 'api-key') ($image -replace '(?i)(api-key[= ]+)\S+', '$1<redacted>')
        Add-Check 'agent ImagePath has no CHANGE_ME' ($image -notmatch 'CHANGE_ME') 'checked'
    }
    $regKey = 'HKLM:\SOFTWARE\ZDS\Agent'
    if (Test-Path $regKey) {
        $acl = Get-Acl $regKey
        $broad = $acl.Access | Where-Object { $_.IdentityReference -match 'Users|Everyone|Authenticated' }
        Add-Check 'agent registry key restricted' ($null -eq $broad) ("protected=$($acl.AreAccessRulesProtected)")
    } else {
        Add-Check 'agent registry key (APIKEY installs only)' $true 'absent (expected with ENROLLSECRET-only install)'
    }
    $state = Join-Path $env:ProgramData 'ZDS\agent-state.json'
    if (Test-Path $state) {
        $r = Test-OwnerOnlyAcl $state
        Add-Check 'agent-state.json owner-only' ($r.Extra.Count -eq 0) ("extra=" + ($r.Extra -join ', '))
        $j = Get-Content $state -Raw | ConvertFrom-Json
        Add-Check 'agent holds per-agent token' ([bool]$j.token) "agent_id=$($j.agent_id) (token not shown)"
    } else {
        Add-Check 'agent-state.json' $false 'missing (has the agent enrolled?)'
    }
}

$doc = [pscustomobject]@{
    host = $env:COMPUTERNAME; when = (Get-Date).ToString('o'); os = (Get-CimInstance Win32_OperatingSystem).Caption
    mode = if ($Agent) { 'agent' } else { 'server' }; checks = $results
}
$doc | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $EvidencePath -Encoding UTF8
Write-Host "evidence: $EvidencePath  sha256: $((Get-FileHash $EvidencePath -Algorithm SHA256).Hash)"
if ($results | Where-Object { -not $_.pass }) { exit 1 } else { exit 0 }
