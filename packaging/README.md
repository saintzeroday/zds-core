# ZDS Core — Packaging & Distribution

Build, sign, and package the ZDS Core **server** (`zds-core.exe`) and **agent**
(`zds-agent.exe`) for release. Both are pure-Go binaries (no CGO); the dev
environment is Fedora Linux and all cross-compilation happens there. Signing and
MSI packaging happen on Windows.

## Layout

| Path | Purpose |
|------|---------|
| `scripts/build.sh` | Cross-compile both binaries for all targets + SHA256SUMS. |
| `scripts/sign-windows.ps1` | Authenticode-sign `.exe`/`.msi` (dev self-signed or prod cert). |
| `packaging/windows/zds-core.wxs` | WiX v4 MSI source for the server. |
| `packaging/windows/zds-agent.wxs` | WiX v4 MSI source for the agent. |

## 1. Build (Fedora/Linux)

```bash
scripts/build.sh v2.0.0     # or omit the arg for "dev"
```

Output lands in `dist/`:

```
zds-core_v2.0.0_windows_amd64.exe
zds-agent_v2.0.0_windows_amd64.exe
zds-core_v2.0.0_linux_amd64
zds-agent_v2.0.0_linux_amd64
zds-core_v2.0.0_darwin_amd64
zds-agent_v2.0.0_darwin_amd64
zds-core_v2.0.0_darwin_arm64
zds-agent_v2.0.0_darwin_arm64
SHA256SUMS
```

Details:
- `CGO_ENABLED=0` for every target; no C toolchain needed.
- Version is stamped into `main.version` for both binaries via
  `-ldflags "-X main.version=$VERSION"`. Confirm with `zds-core.exe version`.
- Builds use the vendored dependency tree (`-mod=vendor` is implicit because
  `vendor/` exists).
- `-trimpath -s -w` produce reproducible, stripped release binaries.

Verify a download:
```bash
cd dist && sha256sum -c SHA256SUMS
```

## 2. Sign (Windows)

Signing requires `signtool.exe` (Windows 10/11 SDK). Run on a Windows box (or
Windows CI runner) with the `dist/` artifacts present.

**Dev / local testing** (self-signed — trusted only on the local machine,
SmartScreen will still warn; use only to validate the pipeline):
```powershell
scripts\sign-windows.ps1 -Dev -Path dist\*.exe, dist\*.msi
```

**Production** (real cert):
```powershell
# Cert in a store or on an EV token/HSM:
scripts\sign-windows.ps1 -Thumbprint <THUMBPRINT> -Path dist\zds-core.msi

# Or from a PFX:
scripts\sign-windows.ps1 -PfxPath C:\secrets\zds-cs.pfx -PfxPassword (Read-Host -AsSecureString) -Path dist\*.exe
```

All signatures are SHA-256 with an RFC 3161 timestamp, so they stay valid after
the cert expires.

> **The one paid, human step.** Production code signing needs a real **OV or EV
> Authenticode certificate** from a CA (DigiCert, Sectigo, …). It costs money and
> requires organization identity verification (EV adds a hardware token/HSM).
> Self-signed dev certs cannot be trusted on customer machines. This is the only
> step in the pipeline that cannot be self-served.

Recommended order: **sign the `.exe` files first**, then build the MSI (which
embeds them), then **sign the `.msi`**.

## 3. Build the MSI (Windows, WiX Toolset v4)

These `.wxs` files target **WiX Toolset v4** (`wix build`). Install once:
```powershell
dotnet tool install --global wix
wix extension add WixToolset.Util.wixext      # server MSI uses the firewall element
```

Stage the (signed) binary next to the `.wxs`, then build. The `Source=` paths in
the `.wxs` are `zds-core.exe` / `zds-agent.exe` relative to the build directory:

```powershell
# Server MSI
copy dist\zds-core_v2.0.0_windows_amd64.exe packaging\windows\zds-core.exe
cd packaging\windows
wix build zds-core.wxs -ext WixToolset.Util.wixext -d Version=2.0.0 -o zds-core.msi

# Agent MSI
copy ..\..\dist\zds-agent_v2.0.0_windows_amd64.exe zds-agent.exe
wix build zds-agent.wxs -d Version=1.0.0 -o zds-agent.msi
```

Then sign the MSIs (see step 2).

(WiX v3 users: the same elements exist under the v3 schema, but the build
command differs — `candle zds-core.wxs` then `light -ext WixUtilExtension
zds-core.wixobj`. The sources here are authored for v4.)

## 4. Install / Uninstall

### Server

**Via MSI** (registers the `ZDSCore` service as LocalSystem, auto-start, opens
an inbound firewall rule for the port, starts the service):
```powershell
msiexec /i zds-core.msi PORT=8443 /qn
msiexec /x zds-core.msi /qn           # uninstall (stops + removes service + rule)
```
Properties: `PORT` (default 8443), `USETLS` (`1` default, `0` for plain HTTP).
The service listens on all interfaces (`--bind 0.0.0.0`) so remote agents can
reach it. `APIKEY` is no longer accepted (the install fails if it is passed):
on first start the service generates a random key in
`%ProgramData%\zds-core\api.key`, readable only by SYSTEM and Administrators.
Read it from an elevated prompt:
```powershell
& "C:\Program Files\ZDS Core\zds-core.exe" apikey show
```

**Via the binary itself** (console install — captures whatever flags you type;
good for ad-hoc/manual installs, no MSI accounting):
```powershell
zds-core.exe serve --install --bind 0.0.0.0 --port 8443 --tls
zds-core.exe serve --uninstall
```
A key passed with `--api-key` (or `ZDS_API_KEY`) at install time is stored in
the protected key file, not in the service command line; with none, the
service generates one. Without `--bind` the service is loopback-only.

### Agent

**Via MSI** (registers the `ZDSAgent` service, LocalSystem, auto-start):
```powershell
msiexec /i zds-agent.msi SERVER=https://10.0.0.5:8443 TENANT=acme ENROLLSECRET=<secret> /qn
msiexec /x zds-agent.msi /qn
```
Properties: `SERVER` (required) plus `ENROLLSECRET` (recommended) or `APIKEY`;
the install fails if they are missing or `CHANGE_ME`. With `ENROLLSECRET` the
agent enrolls into that tenant and then authenticates with its own per-agent
token (scoped to agent routes, revoked with the agent) — it never holds the
admin API key. `TENANT` (default `default`; the default tenant has no
enrollment secret, so use `APIKEY` or a created tenant), `SERVERPIN`
(recommended for self-signed TLS). The key is written to
`HKLM\SOFTWARE\ZDS\Agent` (value `ApiKey`) with a SYSTEM/Administrators-only
DACL, not to the service arguments, and is hidden from MSI logs.

**Via the binary itself** (single-dash flags):
```powershell
zds-agent.exe -install -server https://10.0.0.5:8443 -api-key <KEY>
zds-agent.exe -uninstall
```
`-install` moves the key into `%ProgramData%\ZDS\agent-api.key` (owner-only
DACL) and keeps it out of the service command line.

> Why the MSI uses WiX `ServiceInstall` rather than shelling out to
> `serve --install`: the MSI path is transactional (rolled back if install
> fails) and the service is owned by Add/Remove Programs, so it is cleaned up on
> uninstall. The binary's own `--install` remains the right tool for manual
> console installs. See the comments in each `.wxs` for detail.

## Data location

On Windows the server stores everything under **`%ProgramData%\zds-core`**:
- `zds-core.db` (SQLite, auto-created on first run)
- chain ledger, agent CA, and scan artifacts under `runs/`

The binary creates this directory itself; the MSI also registers it so it is
tracked. Uninstall removes the registration but **does not delete the database
or `runs/`**, so history survives a reinstall. Delete `%ProgramData%\zds-core`
by hand for a full wipe.

## Nmap dependency

Nmap is an **optional external dependency** used only for network scans. It is
**not bundled** in these packages. To enable network scanning, install
[Nmap for Windows](https://nmap.org/download.html) separately and ensure
`nmap.exe` is on the system `PATH`. All other functionality works without it.
