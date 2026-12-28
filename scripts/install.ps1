<#
.SYNOPSIS
    All-in-one Windows installer for ZDS Core (zds-core.exe + zds-agent.exe + optional Nmap).
.DESCRIPTION
    Installs ZDS Core standalone executables, adds them to PATH, optionally installs Nmap
    via winget for deep OS fingerprinting (ZDS Core also includes a built-in native Go
    scanner that works even without Nmap), and optionally registers ZDS Core as a Windows Service.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
    powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -InstallService
#>
param(
    [string]$Version = "latest",
    [string]$Repo = "saintzeroday/zds-core",
    [string]$InstallDir = "$env:LOCALAPPDATA\ZDSCore\bin",
    [switch]$SkipNmap,
    [switch]$InstallService
)

$ErrorActionPreference = "Stop"

Write-Host "[*] Installing ZDS Core for Windows..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# 1. Use local binaries if running from a release bundle, otherwise download from GitHub Releases
$localCore = if ($PSScriptRoot) { Join-Path $PSScriptRoot "..\zds-core.exe" } else { "" }
$localAgent = if ($PSScriptRoot) { Join-Path $PSScriptRoot "..\zds-agent.exe" } else { "" }

if ($localCore -and (Test-Path $localCore)) {
    Copy-Item -Force $localCore (Join-Path $InstallDir "zds-core.exe")
    Write-Host "[+] Installed local zds-core.exe -> $InstallDir" -ForegroundColor Green
} else {
    $baseUrl = if ($Version -eq "latest") { "https://github.com/$Repo/releases/latest/download" } else { "https://github.com/$Repo/releases/download/$Version" }
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("zds-install-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    try {
        $sumsFile = Join-Path $tmpDir "SHA256SUMS.txt"
        Write-Host "[*] Downloading SHA256SUMS.txt..."
        Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsFile
        $sumsLines = Get-Content -Path $sumsFile

        function Verify-AssetHash($filePath, $assetName) {
            $match = $sumsLines | Where-Object { $_ -match ("^([0-9a-fA-F]{64})\s+\*?" + [regex]::Escape($assetName) + "$") } | Select-Object -First 1
            if (-not $match) {
                throw "Refusing install: $assetName missing from SHA256SUMS.txt"
            }
            $expected = ($match -split "\s+")[0].ToLowerInvariant()
            $actual = (Get-FileHash -Path $filePath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -ne $expected) {
                throw "SHA-256 mismatch for $assetName (expected $expected, got $actual)"
            }
            Write-Host "[+] Verified SHA-256 for $assetName" -ForegroundColor Green
        }

        $coreAsset = "zds-core-windows-amd64.exe"
        $coreTmp = Join-Path $tmpDir $coreAsset
        Write-Host "[*] Downloading $coreAsset..."
        Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/$coreAsset" -OutFile $coreTmp
        Verify-AssetHash $coreTmp $coreAsset
        Move-Item -Force $coreTmp (Join-Path $InstallDir "zds-core.exe")

        $agentAsset = "zds-agent-windows-amd64.exe"
        $agentTmp = Join-Path $tmpDir $agentAsset
        Write-Host "[*] Downloading $agentAsset..."
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/$agentAsset" -OutFile $agentTmp
            Verify-AssetHash $agentTmp $agentAsset
            Move-Item -Force $agentTmp (Join-Path $InstallDir "zds-agent.exe")
        } catch {
            if ($_.Exception.Message -like "*SHA-256*" -or $_.Exception.Message -like "*SHA256SUMS*") {
                throw
            }
            Write-Host "[!] zds-agent binary not found in release (continuing with zds-core.exe)" -ForegroundColor Yellow
        }
    } finally {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
    }
}

if (Test-Path $localAgent) {
    Copy-Item -Force $localAgent (Join-Path $InstallDir "zds-agent.exe")
}

# 2. Add InstallDir to User PATH if not already present
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not ($userPath -split ";" | Where-Object { $_ -eq $InstallDir })) {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$InstallDir", "User")
    $env:Path = "$env:Path;$InstallDir"
    Write-Host "[+] Added $InstallDir to user PATH" -ForegroundColor Green
}

# 3. Install Nmap via winget for enhanced OS/service fingerprinting (built-in scanner works even without it)
if (-not $SkipNmap) {
    if (Get-Command nmap -ErrorAction SilentlyContinue) {
        Write-Host "[+] Nmap already installed" -ForegroundColor Green
    } elseif (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "[*] Installing Nmap via winget (optional deep fingerprinting upgrade)..."
        winget install -e --id Insecure.Nmap --accept-package-agreements --accept-source-agreements --silent | Out-Null
    } else {
        Write-Host "[i] winget not available — ZDS Core will use its built-in pure-Go network scanner automatically." -ForegroundColor Yellow
    }
}

# 4. Optionally register ZDS Core as a Windows Service
$coreExe = Join-Path $InstallDir "zds-core.exe"
if ($InstallService) {
    Write-Host "[*] Installing ZDS Core Windows Service..."
    & $coreExe serve --install
}

Write-Host ""
Write-Host "[+] ZDS Core installation complete!" -ForegroundColor Green
Write-Host "    Start dashboard:  zds-core serve"
Write-Host "    Show API key:     zds-core apikey show"
Write-Host "    Health check:     zds-core doctor"
