# Local Network Assurance report import

Core imports the existing standalone engine's exported JSON through
`connector/networkassurance`, `store.ImportNetworkAssessment` and the additive
`network-assessment import/show` CLI. No engine, collector, service, database,
router, HTTP endpoint, Proof receipt or shared model is introduced. The standalone
source remains independent; Core has no module dependency on its local path.
This is local configuration-report interoperability, not live device integration.

## Trusted host and untrusted evidence

The invoking local host explicitly supplies a positive tenant and an **existing**
asset ID. Within the same transaction as storage, Core resolves that exact asset
under the tenant. Missing/wrong-tenant assets fail without creation. Report
customer/asset labels and source fingerprints are untrusted metadata. This CLI is
not authentication or an API authorization boundary; the local operator controls
the database. Reports can contain private assertions despite the standalone
engine's redaction; never automatically forward them to AI or external services.

Supported wire schema: `zds.network-assurance/v1`, engine `0.4.0`. Exact field
names and the full documented envelope are parsed before persistence. Unknown,
case-aliased, duplicate/escaped-duplicate, missing required, trailing, invalid
UTF-8/surrogate, null scalar/object, noninteger and out-of-range data fail. Optional
fields may be absent; nil arrays match the standalone encoder. Bounds: 4 MiB exact
input, 4,096 checks, 16 KiB per text value, 50,000 source lines, 128 nonempty
limitations, 32 references per check, 512 bytes for scope, 80 for identifier labels.
No text/coverage truncation occurs. Counts must match statuses; duplicate check
ID/scope pairs, invalid line references, inconsistent guidance/benchmark counts
and successful manual-review assertions fail. Both coverage profiles together
are unsupported. This validates consistency, not the truth or completeness of
an untrusted report, reference URL, config digest, timestamp or engine assertion.
URLs in evidence are never fetched. Unsupported versions fail closed.

Only `fail` checks map to canonical `model.Finding`, scanner
`zds-network-assurance`, category `network_configuration`. Evidence is labeled
`untrusted_configuration_report` and retains config hash, engine and full check
(including scope, lines, remediation and references). Fingerprints use existing
`model.Fingerprint` with the resolved asset and a hex-encoded JSON tuple of
schema/platform/check/scope, avoiding delimiter ambiguity. Labels, source
fingerprints, check status and report timestamps do not define Core identity.
Profile is intentionally excluded so the same platform/check/scope observation
can recur across review profiles. The source check ID remains ScannerFindingID.

Pass/not_assessed checks remain assessment evidence. Entirely unknown, empty and
zero-failure reports still persist with all coverage and limitations. New reports
can update the existing finding's last-seen evidence/severity through unchanged
Core upsert SQL; they never close, reopen or remediate lifecycle state. A passed or
missing check cannot establish remediation. Configuration facts, observed traffic
and modeled reachability are distinct; this adapter supplies only configuration
assertions. No full security baseline, compliance or live reachability verdict.

## Existing SQLite transaction

Append-only migration **39** adds only `network_assessments` after accepted 37/38.
Each row stores the exact bounded report bytes (including complete coverage),
SHA-256 of those bytes, engine, fixed importer provenance, import time, trusted
tenant/asset and finding IDs. `scan_runs.artifact_paths` and audit logs are not
used as report storage. The exact report is retrievable through tenant-scoped
`GetNetworkAssessment`. Finding IDs link the import to findings whose mutable
current state/evidence may subsequently change; the envelope preserves history.

A SQLite writer lock is acquired before reading asset ownership/dedup state;
independent handles serialize as well as the existing in-process finding mutex.
Identical **bytes** for tenant+asset return the prior record/IDs after commit.
Whitespace, timestamp or assertion differences are new complete envelopes, while
matching check/scope findings are upserted. Nothing silently replaces an envelope.
The unique index applies only to the new assessment table. Legacy duplicate or
mismatched finding identity fails closed without collapsing historical rows.
The existing finding INSERT/UPDATE SQL is reused through a minimal transaction
helper; other scanners retain their behavior and existing concurrency limitations.

Envelope insert, finding upserts and linkage are one transaction. Statement,
linkage and deferred commit failures roll back all changes and return no result.
No input finding object or result ID is published before commit. Output failure
*after* a successful commit is reported as potentially committed; exact retry
recovers the same durable result. No distributed/power-loss guarantee is asserted.
A host with direct DB/file write access can bypass application controls. There is
no signature/authenticity claim, automatic background import, network transfer,
retention manager or encrypted-at-rest policy.

## Explicit local CLI

Examples assume a disposable, already initialized Core database with a known
existing asset. Creating a tenant or asset is outside this import command.

```text
zds-core network-assessment import --db /explicit/core.db --tenant 1 --asset 7 --file /explicit/report.json
zds-core network-assessment show --db /explicit/core.db --tenant 1 --id 1
```

`--db` and `--tenant` must be supplied; import additionally requires `--asset` and
`--file`. The normal default DB is not used. Existing regular local files only;
no remote URI, glob, SQLite URI/options, symlink or pipe input. Paths are literal;
no secret/config discovery. Reading uses a byte limit. Normal trusted filesystem
ownership is assumed; this is not protection against a hostile process changing
ancestor directories or the DB path between verification and SQLite open.
Both commands use existing `store.Open`, which applies pending migrations to the
explicit file. Show is a scoped evidence read after that ordinary schema opening.
Do not point this synthetic candidate at production/private databases.

Results and errors are JSON; invalid or failed storage exits nonzero without
raw SQL errors or input paths/bodies. Show contains the complete report as JSON;
JSON output formatting may differ from original bytes. `report_sha256` refers to
the exact original file, retained byte-for-byte by the store accessor, not to a
reformatted `show` output. Keep whole report output local and private.

## Validation and limits

`testdata/ios-report.json` and `asa-report.json` were generated by the actual
standalone 0.4.0 CLI using only the adjacent authored synthetic configs, CISA and
DISA profiles respectively. Their unknown coverage and guidance/benchmark inventory
survive parsing. Store/CLI tests use disposable SQLite and pre-seeded synthetic
assets; the compiled CLI test uses `ZDS_NETWORK_TEST_BINARY` supplied by the task's
finite validation runner. There is no live collector, target, customer or provider.

Tests cover strict JSON/bounds, identity, zero/unknown coverage, separate tenants
and assets, repeated/different/concurrent reports across two DB handles, rollback
at envelope/mid-finding/link/commit, lifecycle preservation, historical ambiguity,
fresh/prior38 migrations, retained actual 37/38 rows and reopen/idempotence.
Existing Finding, synthetic authority, Proof and assessment regressions are run
separately. New tests assert version 39. Two legacy tests outside this task's
allowed writes hardcode version/count 38 (`store/store_test.go` and
`store/coexistence_migration_test.go`); their failures require parent reconciliation,
not renumbering old migrations or silently skipping the failures. Exact results,
failures, hashes and source delta are in TASK-0050's assigned HANDOFF.md.

No assessment-snapshot bridge was added: any later bridge must use actual stored
Core IDs and explicit partial coverage, without minting a Proof receipt from
report self-assertion. No public schema or authority change is needed here.
