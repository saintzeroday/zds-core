# CISA SCuBA (`scuba`)

`scuba` is ZDS Core's integration with CISA's **Secure Cloud Business
Applications** baselines. It bundles 263 policy IDs (126 Microsoft 365 +
137 Google Workspace), parses output from CISA's
[ScubaGear](https://github.com/cisagov/ScubaGear) (PowerShell, M365) and
[ScubaGoggles](https://github.com/cisagov/ScubaGoggles) (Python, GWS), and
projects the baselines into ZDS Core's GRC + OSCAL exports.

Bundled under CC0-1.0 (public domain). See `scuba/ATTRIBUTION.md`.

## CLI

```bash
# List bundled baselines
zds-core scuba list m365
zds-core scuba list gws
zds-core scuba list all --product "Entra ID"

# Ingest an existing ScubaResults.json
zds-core scuba import --file ./ScubaResults.json --tenant acme.onmicrosoft.com

# Run ScubaGear (M365) — requires pwsh + ScubaGear PowerShell module
zds-core scuba run --suite M365 --tenant acme.onmicrosoft.com \
  --products aad,exo,defender,sharepoint,teams

# Run ScubaGoggles (GWS) — requires the scubagoggles Python CLI
zds-core scuba run --suite GWS --tenant example.com \
  --products gmail,drive,calendar,meet,chat

# Coverage stats
zds-core scuba coverage --file ./ScubaResults.json
```

## API

| Method | Path | Purpose |
|--------|------|---------|
| GET    | `/api/v1/scuba/controls?suite=M365` | bundled baseline (filter by `suite` and `product`) |
| GET    | `/api/v1/scuba/controls/grc`        | same controls in the GRC schema |
| POST   | `/api/v1/scuba/import?tenant=X&filename=Y` | ingest a ScubaResults.json from the request body |
| POST   | `/api/v1/scuba/coverage?suite=M365` | coverage stats for a (optional) uploaded report |

## GRC + OSCAL

`grc.SCuBAControls()` returns ~263 controls projected into the GRC `Control`
shape. Pass them through `export.BuildSSPInput.Controls` to surface SCuBA
status in the SSP / SAR / POA&M alongside NIST 800-171 / CMMC L2.

## Dashboard

Navigate to `/scuba` for a summary view: per-product totals, criticality
breakdown, full baseline tables, and example commands.
