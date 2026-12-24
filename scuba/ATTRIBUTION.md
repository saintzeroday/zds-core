# Attribution — CISA SCuBA (ScubaGear & ScubaGoggles)

The baseline policy IDs and titles in `baselines_m365.go` and `baselines_gws.go`
are derived from CISA's Secure Cloud Business Applications (SCuBA) Secure
Configuration Baselines:

- **ScubaGear** (Microsoft 365 baselines):
  https://github.com/cisagov/ScubaGear
- **ScubaGoggles** (Google Workspace baselines):
  https://github.com/cisagov/ScubaGoggles

Both projects are released by the U.S. Cybersecurity and Infrastructure
Security Agency (CISA) under the
**Creative Commons Zero v1.0 Universal (CC0-1.0)** license — effectively
dedicated to the public domain. No attribution is legally required, but we
acknowledge CISA here as the authoritative source of the baselines, and we
strongly recommend running the upstream assessment tools to produce the JSON
output that `scuba.ParseReportFile` ingests.

The Go code in this package is original ZDS Core work.
