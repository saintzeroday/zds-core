<#
.SYNOPSIS
    Authenticode-sign ZDS Core Windows artifacts (.exe and .msi) with signtool.

.DESCRIPTION
    Two modes:

      -Dev          Create (if needed) a SELF-SIGNED code-signing certificate in
                    the CurrentUser store and sign with it. For LOCAL TESTING
                    ONLY: self-signed binaries are NOT trusted by other machines
                    and SmartScreen will still warn. Use this to verify the
                    signing/packaging pipeline end to end without a paid cert.

      (default)     Production signing with a REAL Authenticode certificate.
                    Provide the cert via -Thumbprint (cert already in a store /
                    on an HSM/token) OR -PfxPath + -PfxPassword.

    All signatures are SHA-256 with an RFC 3161 timestamp so they remain valid
    after the signing cert expires.

    *** THE ONE EXTERNAL / PAID STEP ***
    Production requires a real OV or EV Authenticode code-signing certificate
    from a recognized CA (DigiCert, Sectigo, etc.). This costs money and
    requires organization identity verification (and, for EV, a hardware token /
    HSM). It is the single step in this pipeline that cannot be automated away
    or self-served. Self-signed certs are fine for dev but will trip
    SmartScreen/Defender on real machines.

.PARAMETER Path
    One or more files (or globs) to sign, e.g. dist\*.exe, dist\zds-core.msi.

.PARAMETER Dev
    Use a self-signed dev certificate (creates one if absent). Testing only.

.PARAMETER Thumbprint
    SHA-1 thumbprint of a code-signing cert already present in a cert store
    (Cert:\CurrentUser\My or Cert:\LocalMachine\My), including HSM/token-backed.

.PARAMETER PfxPath
    Path to a .pfx containing the production code-signing cert + key.

.PARAMETER PfxPassword
    Password for the .pfx (SecureString or plain; plain is converted).

.PARAMETER TimestampUrl
    RFC 3161 timestamp server. Defaults to DigiCert's.

.EXAMPLE
    # Dev: self-signed, local testing
    .\sign-windows.ps1 -Dev -Path ..\dist\*.exe, ..\dist\*.msi

.EXAMPLE
    # Production via PFX
    .\sign-windows.ps1 -PfxPath C:\secrets\zds-cs.pfx -PfxPassword (Read-Host -AsSecureString) -Path ..\dist\*.exe

.EXAMPLE
    # Production via cert already in store / on token
    .\sign-windows.ps1 -Thumbprint 1A2B3C... -Path ..\dist\zds-core.msi
#>
[CmdletBinding(DefaultParameterSetName = 'Prod')]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]] $Path,

    [Parameter(ParameterSetName = 'Dev')]
    [switch] $Dev,

    [Parameter(ParameterSetName = 'Prod')]
    [string] $Thumbprint,

    [Parameter(ParameterSetName = 'Prod')]
    [string] $PfxPath,

    [Parameter(ParameterSetName = 'Prod')]
    [object] $PfxPassword,

    [string] $TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'

# Locate signtool.exe from the Windows SDK (newest version found wins).
function Get-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $roots = @(
        "${env:ProgramFiles(x86)}\Windows Kits\10\bin",
        "${env:ProgramFiles}\Windows Kits\10\bin"
    )
    foreach ($root in $roots) {
        if (Test-Path $root) {
            $found = Get-ChildItem -Path $root -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                     Where-Object { $_.FullName -match '\\x64\\' } |
                     Sort-Object FullName -Descending |
                     Select-Object -First 1
            if ($found) { return $found.FullName }
        }
    }
    throw "signtool.exe not found. Install the Windows 10/11 SDK (signing tools)."
}

# Create-or-get a self-signed code-signing cert for DEV. Returns its thumbprint.
function Get-DevCertThumbprint {
    $subject = 'CN=ZDS Security (DEV — NOT FOR PRODUCTION)'
    $existing = Get-ChildItem Cert:\CurrentUser\My |
                Where-Object { $_.Subject -eq $subject } |
                Select-Object -First 1
    if ($existing) { return $existing.Thumbprint }

    Write-Host "Creating self-signed DEV code-signing certificate..." -ForegroundColor Yellow
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $subject `
        -CertStoreLocation Cert:\CurrentUser\My `
        -KeyExportPolicy Exportable `
        -KeyUsage DigitalSignature `
        -NotAfter (Get-Date).AddYears(3)
    Write-Host "DEV cert thumbprint: $($cert.Thumbprint)" -ForegroundColor Yellow
    Write-Host "NOTE: this cert is trusted ONLY on this machine. Do not ship binaries signed with it." -ForegroundColor Yellow
    return $cert.Thumbprint
}

# Expand the Path arg (may contain globs) into a concrete file list.
function Resolve-Targets {
    param([string[]] $Patterns)
    $files = @()
    foreach ($p in $Patterns) {
        $resolved = Get-ChildItem -Path $p -File -ErrorAction SilentlyContinue
        if ($resolved) { $files += $resolved.FullName }
        else { Write-Warning "No files matched: $p" }
    }
    if (-not $files) { throw "No files to sign." }
    return $files
}

$signtool = Get-SignTool
$targets  = Resolve-Targets -Patterns $Path

# Common signtool args: SHA-256 file digest + RFC 3161 timestamp (sha256).
$common = @('sign', '/fd', 'sha256', '/tr', $TimestampUrl, '/td', 'sha256', '/v')

if ($Dev) {
    # ---- DEV PATH: self-signed, local testing only ----
    $thumb = Get-DevCertThumbprint
    foreach ($f in $targets) {
        Write-Host "Signing (DEV) $f" -ForegroundColor Cyan
        & $signtool @common '/sha1' $thumb $f
    }
}
elseif ($PfxPath) {
    # ---- PROD PATH: PFX file ----
    if (-not (Test-Path $PfxPath)) { throw "PFX not found: $PfxPath" }
    $pwArgs = @()
    if ($PfxPassword) {
        $plain = if ($PfxPassword -is [SecureString]) {
            [Runtime.InteropServices.Marshal]::PtrToStringAuto(
                [Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword))
        } else { [string]$PfxPassword }
        $pwArgs = @('/p', $plain)
    }
    foreach ($f in $targets) {
        Write-Host "Signing (PROD/PFX) $f" -ForegroundColor Green
        & $signtool @common '/f' $PfxPath @pwArgs $f
    }
}
elseif ($Thumbprint) {
    # ---- PROD PATH: cert already in a store / on an HSM or token ----
    foreach ($f in $targets) {
        Write-Host "Signing (PROD/store) $f" -ForegroundColor Green
        & $signtool @common '/sha1' $Thumbprint $f
    }
}
else {
    throw "Specify -Dev, or -PfxPath, or -Thumbprint. Production requires a real Authenticode cert (paid, identity-verified)."
}

# Verify every signature (default policy; for dev certs this reports an
# untrusted-root warning, which is expected).
foreach ($f in $targets) {
    Write-Host "Verifying $f" -ForegroundColor Cyan
    & $signtool 'verify' '/pa' '/v' $f
}

Write-Host "Done." -ForegroundColor Green
