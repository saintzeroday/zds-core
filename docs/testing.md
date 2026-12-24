# ZDS Core — Testing Guide

## Test Categories

### Unit Tests (no external dependencies)
```bash
go test ./... -count=1
```
Runs all 63 packages. Covers parsers, store CRUD, model logic, CLI structure, export formatting, severity rules, and all Phase 10-20 scaffolded packages.

### Verbose with timing
```bash
go test ./... -count=1 -v
```

### Race detection
```bash
go test -race ./...
```
Slower but catches data races in concurrent code.

### Coverage
```bash
go test -cover ./scanner/
go test -cover ./store/
go test -cover ./export/
go test -cover ./report/
```

## Priority Test Order

When validating after changes, run in this order:

1. **Build + vet (mandatory):**
   ```bash
   go build ./...
   go vet ./...
   ```

2. **Core scanner pipeline:**
   ```bash
   go test ./scanner/ ./store/ ./model/ ./export/ ./report/
   ```

3. **CLI structure:**
   ```bash
   go test ./cmd/
   ```

4. **API + web:**
   ```bash
   go test ./api/ ./web/
   ```

5. **Full suite:**
   ```bash
   go test ./... -count=1
   ```

## Fixture Tests

Scanner parsers are tested against fixture files in `fixtures/`:

| Fixture | Tests | Purpose |
|---------|-------|---------|
| `nmap_discovery_small.xml` | `TestParseDiscoveryXML_Small` | 5-host discovery output |
| `nmap_discovery_large.xml` | `TestParseDiscoveryXML_Large` | 27-host discovery output |
| `nmap_service_small.xml` | `TestParseServiceXML_Small` | 3-host service scan |
| `nmap_service_large.xml` | `TestParseServiceXML_Large` | 12-host service scan |
| `winrm_systeminfo.json` | `TestParseSystemInfo` | Windows system info |
| `winrm_software.json` | `TestParseInstalledPrograms` | Installed software list |
| `kev_catalog.json` | KEV sync tests | CISA KEV feed |
| `epss_scores.csv` | EPSS sync tests | EPSS score data |
| `nvd_response.json` | NVD sync tests | NVD vulnerability data |
| `osv_response.json` | OSV sync tests | OSV vulnerability data |
| `vulnrichment_cve.json` | Vulnrichment tests | CISA Vulnrichment data |
| `mandiant_feed.xml` | Threat intel tests | Mandiant RSS |
| `talos_feed.xml` | Threat intel tests | Cisco Talos RSS |
| `dfir_feed.xml` | Threat intel tests | DFIR Report RSS |
| `unit42_feed.xml` | Threat intel tests | Palo Alto Unit 42 RSS |
| `ad_data.json` | AD scanner tests | Active Directory data |

Edge cases tested: empty XML, invalid XML/JSON, no open ports, filtered hosts, empty program lists, missing versions.

## Integration Tests (require live infrastructure)

These are NOT run by `go test ./...` — they require the VM lab:

```bash
# Full pipeline validation against lab VMs
./scripts/run-local-vm-validation.sh --target 10.10.10.0/24

# With Windows enrichment
./scripts/run-local-vm-validation.sh \
  --target 10.10.10.0/24 \
  --user 'ZDSLAB\Administrator' \
  --password 'YourPassword' \
  --insecure
```

See `docs/local-vm-lab.md` for setup.

## CLI Smoke Tests

```bash
# Build binary
go build -o zds-core .

# Basic commands
./zds-core --help
./zds-core -v

# Error handling
./zds-core internal discover              # should fail: --target required
./zds-core pipeline                       # should fail: --context required
./zds-core internal enrich --target 1.2.3.4 --user x --password x  # should fail: no asset

# Reports (work with empty DB)
./zds-core report summary
./zds-core report summary --json
./zds-core report assets --json
./zds-core report findings --json
./zds-core report compliance --json
./zds-core report pdf --output /tmp/test.pdf

# Exports (work with empty DB, some require data)
./zds-core export oscal --output /tmp/test-oscal.json --framework nist-171 --type all
./zds-core export sbom --output /tmp/test-sbom.json   # fails: needs software
./zds-core export csaf --output /tmp/test-csaf.json   # fails: needs CVE findings
```

## What Each Test Level Proves

| Level | What it proves | What it doesn't prove |
|-------|---------------|----------------------|
| `go build ./...` | Code compiles, dependencies resolve | Nothing runs correctly |
| `go vet ./...` | No suspicious constructs | No logic bugs |
| `go test ./...` | Parsers, CRUD, models, CLI structure work | Real tool execution, network I/O |
| Fixture tests | Parser handles known XML/JSON correctly | Real nmap/WinRM output may differ |
| CLI smoke tests | Commands accept/reject input correctly | End-to-end data flow |
| VM lab validation | Full pipeline works against real infra | Production scale, edge cases |
