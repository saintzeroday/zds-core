# ZDS Core — Manual Testing Guide

## Prerequisites

- nmap installed (`which nmap`)
- A Windows host on the network with WinRM enabled (for Phase 3 only)
- Build the binary:

```bash
cd ~/projects/zds-core
go build -o zds-core .
```

## Phase 1: Host Discovery

Pick a subnet you own. This does a ping sweep — no ports, no intrusion.

```bash
# Internal discovery
./zds-core internal discover --target 10.0.0.0/24

# External discovery (use a subnet you control)
./zds-core external discover --target 203.0.113.0/24
```

**What to check:**
- [ ] Hosts show up in the table (IP + hostname)
- [ ] Artifact saved message shows a path under `runs/`
- [ ] Artifact file exists: `ls runs/discovery_internal_*.xml`
- [ ] Database created: `ls zds-core.db`
- [ ] Run it again — assets should say "updated" not "new" on second run

**Verify DB:**
```bash
sqlite3 zds-core.db "SELECT ip_address, hostname, context FROM assets;"
```

## Phase 2: Port/Service Scanning

Pick a host from the discovery results.

```bash
# Scan a single host (all default ports)
./zds-core internal scan --target 10.0.0.15

# Scan specific ports
./zds-core internal scan --target 10.0.0.15 --ports 22,80,443,3389,5985

# Scan a subnet
./zds-core internal scan --target 10.0.0.0/24 --ports 22,80,443
```

**What to check:**
- [ ] Services show up in the table (IP, hostname, port, service)
- [ ] Artifact saved under `runs/portscan_internal_*.xml`
- [ ] Findings stored in DB
- [ ] Run it again — findings should duplicate (this is the bug Phase 4 fixes)

**Verify DB:**
```bash
sqlite3 zds-core.db "SELECT a.ip_address, f.title, f.severity FROM findings f JOIN assets a ON f.asset_id = a.id;"
```

## Phase 3: Windows Enrichment

Requires a Windows host with WinRM enabled on port 5985 and valid credentials.

```bash
# Enrich a Windows host (must have been discovered first)
./zds-core internal enrich --target 10.0.0.15 --user 'CORP\admin' --password 'P@ssw0rd'
```

**What to check:**
- [ ] Host details printed (hostname, OS, environment, domain)
- [ ] Software count printed
- [ ] Two artifacts saved: `runs/enrich_*_systeminfo.json` and `runs/enrich_*_software.json`
- [ ] Asset updated in DB with OS/domain info
- [ ] Software findings stored

**Verify DB:**
```bash
# Check enriched asset
sqlite3 zds-core.db "SELECT ip_address, hostname, os_family, environment, domain_name FROM assets WHERE hostname != '';"

# Check software findings
sqlite3 zds-core.db "SELECT f.title, f.severity FROM findings f WHERE f.scanner = 'winrm' LIMIT 10;"
```

## Error Cases to Try

```bash
# Missing target
./zds-core internal discover
# Expected: "error: --target is required"

# Enrich without prior discover
./zds-core internal enrich --target 192.168.99.99 --user x --password x
# Expected: "no asset found ... run discover first"

# Bad WinRM credentials (if you have a Windows host)
./zds-core internal enrich --target 10.0.0.15 --user 'BAD\user' --password 'wrong'
# Expected: error message, scan_run status = "failed"
```

## Clean Slate

To start fresh and retest:

```bash
rm -f zds-core.db
rm -rf runs/
```

## When Done

Let me know:
- What worked
- What broke
- Anything that felt wrong in the output

Then we start Phase 4.
