# ZDS Core — Local VM Lab Guide

## Observed local lab — September 9, 2026 UTC

The local KVM lab exists and was used for live Core discovery and targeted service
scanning. Confirm addresses with `virsh -c qemu:///system net-dhcp-leases vm-lab`
before each run: observed DC01 was `10.10.10.102`, WS02 was `10.10.10.244`.
The static addresses in the historical setup examples below are not current leases.
Use DC01 and WS02 only; WS01 has a previously broken domain secure channel and
is intentionally excluded. Existing guests each use 4 GiB RAM; run at most these
two together, with one heavy build/test process and two Go threads.

The validation script now requires an explicitly reviewed `--binary` (or
`ZDS_BINARY`), fresh output/database paths, and never builds automatically.
Supply lab passwords through `--password-env NAME` on Core enrichment, AD and
pipeline commands; the script uses `ZDS_WINRM_PASS` without copying it to argv.
Credential access still needs the operator's authorization. Existing guest
provisioning instructions below are reference material, not part of validation.

Live discovery/scan evidence: two assets, eleven DC services and four WS02
services. XML and SQLite identities matched independently. These observations
establish service reachability, not authenticated enrichment, AD policy coverage,
or execution of Windows binaries. HTTPS WinRM5986 was closed on both guests;
open/tcpwrapped636 does not establish a usable LDAPS endpoint.

See [AD coverage](../scanner/AD_COVERAGE.md) for check prerequisites. Unknown
checks remain not_assessed and cannot produce a complete aggregate score.
Enrichment requires successful PowerShell exit, complete system info, explicit
software inventory, bounded output and successful persistence before completion.

## Overview

This guide describes how to set up and run ZDS Core against a local VM lab for validation testing. The lab provides real Windows/AD infrastructure to test the full scanning pipeline without touching production systems.

## Lab Architecture

| VM | Role | IP | OS | Purpose |
|----|------|-----|-----|---------|
| dc01 | Domain Controller | 10.10.10.20 | Server 2022 | AD DS, DNS, LDAP, Kerberos |
| ws01 | Domain Workstation | 10.10.10.30 | Win 11 LTSC | Domain-joined member |
| ws02 | Second Workstation | 10.10.10.31 | Win 11 LTSC | Domain-joined member |

**Network:** `10.10.10.0/24` (NAT via libvirt `vm-lab` network or Proxmox bridge)

## Prerequisites

- **nmap** installed on the scanner host
- **Go 1.26+** for building ZDS Core
- **sqlite3** CLI for database inspection (optional)
- **libvirt/KVM** or **Proxmox** for VM hosting

### Verify Prerequisites

```bash
which nmap && nmap --version | head -1
go version
which sqlite3
```

## VM Setup

### Option A: KVM/libvirt (Current Lab)

The lab uses KVM/libvirt with the `vm-lab` NAT network (10.10.10.0/24).

**Start VMs:**
```bash
for vm in zds-dc01 zds-ws02; do
  virsh -c qemu:///system start $vm
done
```

**Get IPs:**
```bash
virsh -c qemu:///system net-dhcp-leases vm-lab
```

**Stop VMs:**
```bash
for vm in zds-dc01 zds-ws02; do
  virsh -c qemu:///system shutdown $vm
done
```

### Option B: Proxmox

See `scripts/lab/` for automation scripts. Copy `scripts/lab/sample-lab.env.example` to `scripts/lab/.env` and fill in your Proxmox credentials.

```bash
cp scripts/lab/sample-lab.env.example scripts/lab/.env
# Edit .env with your values
./scripts/lab/proxmox-start-lab.sh
```

### Option C: Manual VMs

Create Windows VMs manually with these requirements:

1. **WinRM enabled** on all Windows VMs:
   ```powershell
   winrm quickconfig -force
   winrm set winrm/config/service/auth '@{Basic="true"}'
   winrm set winrm/config/service '@{AllowUnencrypted="true"}'
   Enable-PSRemoting -Force
   netsh advfirewall firewall add rule name="WinRM" dir=in action=allow protocol=TCP localport=5985
   ```

2. **AD Domain** (optional but recommended) on the DC:
   ```powershell
   Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
   Install-ADDSForest -DomainName "zdslab.local" -DomainNetBIOSName "ZDSLAB" -InstallDns -Force
   ```

3. **Join workstation to domain** (after DC promotion):
   ```powershell
   Set-DnsClientServerAddress -InterfaceAlias "Ethernet*" -ServerAddresses <DC_IP>
   Add-Computer -DomainName "zdslab.local" -Restart
   ```

## Safe Test Services

The lab VMs should expose these services for scanning (all are standard Windows services, not intentional vulnerabilities):

| Service | Port | Purpose |
|---------|------|---------|
| DNS | 53 | Domain name resolution (DC only) |
| Kerberos | 88 | AD authentication (DC only) |
| LDAP | 389 | Directory services (DC only) |
| LDAPS | 636 | Encrypted directory (DC only) |
| SMB | 445 | File sharing |
| RDP | 3389 | Remote desktop |
| WinRM | 5985 | Windows remote management |

**No exploitation.** ZDS Core performs safe discovery and assessment only.

## Credential Handling

- **Never hardcode credentials** in source code or config files checked into git
- Use environment variables or the CLI `--user`/`--password` flags
- The example config (`configs/local-vm-lab.example.yaml`) contains placeholders only
- `config/local-vm-lab.yaml` and `scripts/lab/.env` are in `.gitignore`

## Running the Validation

### Quick Start

```bash
cd ~/projects/zds-core
go build -o zds-core .
./scripts/run-local-vm-validation.sh --target 10.10.10.0/24
```

### With Enrichment

```bash
./scripts/run-local-vm-validation.sh \
  --target 10.10.10.0/24 \
  --user 'ZDSLAB\Administrator' \
  --password 'YourPassword' \
  --insecure
```

### Using Environment Variables

```bash
export ZDS_TARGET="10.10.10.0/24"
export ZDS_WINRM_USER="ZDSLAB\Administrator"
export ZDS_WINRM_PASS="YourPassword"
export ZDS_WINRM_INSECURE="true"
./scripts/run-local-vm-validation.sh
```

### Step-by-Step Manual Testing

See `TESTING.md` for individual command testing and `TEST_PLAN.md` for the full phase-by-phase plan.

## Expected Results

After a successful validation run:

1. **Discovery** finds 3+ hosts (DC, workstations, gateway)
2. **Port scan** identifies AD services on DC (DNS/Kerberos/LDAP/SMB/WinRM)
3. **Enrichment** pulls OS info, hostname, domain membership, installed software
4. **Reports** generate with real asset/finding data
5. **OSCAL export** produces valid compliance documents
6. **SBOM export** lists discovered software (requires enrichment)

## Output Location

Validation runs are saved under `runs/local-vm-lab/<timestamp>/`:

```
runs/local-vm-lab/20260519_225000/
├── 01_discovery.log
├── 02_portscan.log
├── 03_enrichment.log      (if --user/--password provided)
├── 04_reports.log
├── 05_exports.log
├── report_summary.json
├── report_assets.json
├── report_findings.json
├── report_compliance.json
├── report.pdf
├── export_oscal.json
├── export_sbom.json        (if software found)
├── export_csaf.json        (if CVE findings exist)
├── db_assets.txt
├── db_findings_by_severity.txt
├── db_scan_runs.txt
└── zds-lab.db
```

## Cleanup

To reset and retest:

```bash
rm -f zds-core.db
rm -rf runs/local-vm-lab/
```

To stop lab VMs:

```bash
./scripts/lab/proxmox-stop-lab.sh
# or
for vm in zds-dc01 zds-ws02; do virsh -c qemu:///system shutdown $vm; done
```

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `nmap: command not found` | `sudo dnf install nmap` or `sudo apt install nmap` |
| Discovery finds 0 hosts | Check VMs are running and on same network; try `ping <VM_IP>` |
| WinRM connection refused | Verify WinRM is enabled: `curl http://<IP>:5985/wsman` |
| Enrichment auth failure | Check username format (`DOMAIN\User`) and password |
| Build fails | Run `go mod tidy` then `go build ./...` |
| Permission denied on scan | nmap host discovery may need `sudo` for ARP ping |
| DB locked errors | Only one ZDS instance should write to the same DB at a time |
