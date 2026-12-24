# ZDS Core — Release Checklist

## Pre-Release

- [ ] `go build ./...` — clean, no errors
- [ ] `go vet ./...` — clean, no warnings
- [ ] `go test ./... -count=1` — all 63 packages pass
- [ ] `go test -race ./...` — no data races detected
- [ ] Binary builds: `go build -ldflags "-X main.version=vX.Y.Z" -o zds-core .`
- [ ] `./zds-core --help` — all commands listed
- [ ] `./zds-core -v` — correct version displayed

## Report & Export Validation

- [ ] `./zds-core report summary` — runs without error
- [ ] `./zds-core report summary --json` — valid JSON
- [ ] `./zds-core report assets --json` — valid JSON
- [ ] `./zds-core report findings --json` — valid JSON
- [ ] `./zds-core report compliance --json` — valid JSON
- [ ] `./zds-core report pdf --output test.pdf` — PDF generated
- [ ] `./zds-core export oscal --output test.json --framework nist-171 --type all` — valid JSON

## CLI Error Handling

- [ ] `./zds-core internal discover` — prints "error: --target is required", exits 1
- [ ] `./zds-core pipeline` — prints "error: --context is required", exits 1
- [ ] `./zds-core export sbom --output x.json` — prints "No software in database", exits 1
- [ ] `./zds-core export csaf --output x.json` — prints "No CVE findings", exits 1

## VM Lab Validation (when lab is available)

- [ ] VMs are running and reachable (`ping 10.10.10.20`)
- [ ] `./scripts/run-local-vm-validation.sh --target 10.10.10.0/24` — passes
- [ ] Discovery finds expected hosts
- [ ] Port scan identifies expected services (DNS, Kerberos, LDAP, SMB, WinRM on DC)
- [ ] Reports contain real scan data
- [ ] OSCAL export includes discovered assets
- [ ] Run output saved under `runs/local-vm-lab/`

## With Enrichment (requires WinRM credentials)

- [ ] Enrichment pulls OS info, hostname, domain from Windows hosts
- [ ] Software findings stored in DB
- [ ] SBOM export succeeds with software inventory
- [ ] Repeated pipeline run updates assets (not duplicates)

## Documentation

- [ ] PROGRESS.md accurately reflects tested vs scaffolded status
- [ ] CURRENT.md reflects actual current state
- [ ] No stale claims of "TESTED" for untested code

## Final

- [ ] No secrets in committed files
- [ ] `.gitignore` covers `*.db`, `runs/`, `scripts/lab/.env`, `config/local-vm-lab.yaml`
- [ ] Version tag applied: `git tag vX.Y.Z`
