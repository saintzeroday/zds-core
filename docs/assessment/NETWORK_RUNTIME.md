# Local Network Assurance report inventory → drift → custody Proof

The existing `network-assessment import/show` CLI now connects to canonical
`pkg/assessment` snapshots and comparison through `network-assessment prove`.
`network-assessment verify` consumes the portable output offline without opening
SQLite, a ledger, or a network connection. This is one local JSON importer, not
a device collector, live connector, scheduler, or continuous service.

The trusted operator supplies an existing Core database and positive tenant and
asset IDs to import. Input is the existing bounded Network Assurance v1 report.
Exact input bytes, their SHA-256 and persisted finding identities remain in the
existing `network_assessments` table. No schema migration is needed. Import and
show behavior remains compatible, including exact-byte duplicate detection.

To compare, `prove` requires all of these explicit flags:

```
--db /absolute/disposable-core.db --tenant 1 --scope 1,2
--baseline-reports 1 --reports 2,3
--baseline-at 100 --observed-at 200 --ledger /absolute/private-ledger
```

Scope is the same bounded set of existing tenant-owned assets in both snapshots.
Report lists contain existing tenant-owned assessment IDs; an explicitly empty
list selects no reports. At most one report is allowed per asset per snapshot.
The two observation times come from trusted host configuration and must increase;
report-generated timestamps remain untrusted source metadata. The ledger must be
an explicit existing private directory (0700). Output is JSON on stdout. A retry
with identical selections and times re-exports the same content-addressed receipt
from that ledger; it does not append another event. No default application DB,
chain directory, remote endpoint, device path, or report-specified path is used.

The baseline is retained in the portable output with the changed snapshot and
canonical deterministic drift. Every snapshot reuses `model.Asset` and
`model.Finding`; there are no competing asset/finding schemas or allocations.
Asset IDs are the host's existing resource identities. Finding IDs are checked
against persisted tenant/asset/scanner/fingerprint identities. Source labels,
claimed source fingerprints and report identities cannot allocate or reassign
host IDs. Historical finding bodies are reconstructed from each exact original
report, so later upserts do not rewrite the baseline. Re-importing a historical
report remains an observation of that report, not a claim about current state.
Other scanner findings never enter this source snapshot.

Each observed asset represents a **selected configuration report**. Its platform
and version come from that report; Tags carries a canonical content hash covering
all checks, coverage and limitations. Pass and not-assessed controls remain in
that content commitment and the retained source bytes. Only failed controls
become Findings using the existing importer fingerprint function. Failed
service-scoped checks retain their original scope in finding evidence; the
adapter does not invent observed ports/services or infer service liveness.
Changing, adding or removing these checks yields canonical finding drift and/or
asset content drift. Exact report hashes, sorted by asset identity, are committed
in snapshot provenance. Original reports and identity mappings accompany Proof.
The repository has no `model.Observation`, `model.Evidence` or `model.Provenance`
structs: existing snapshot, report bytes, provenance fields and custody types
supply those roles; no parallel schemas were added for those names.

Coverage describes the selected report inventory, never full device security.
Within a present report, unassessed checks/lines or incompletely recognized input
make coverage partial. Canonical comparison retains unknown coverage and uses
`unknown` for omitted findings under partial current coverage. Omitting an asset
from an explicitly selected report inventory produces `no_longer_observed`, not
physical removal, resolution or remediation. A new asset requires its stable ID
already in the trusted scope; scope expansion requires a new baseline. The
public fixture tests exercise added/removed report assets and service/control
assertions, not physical network changes.

Before anchoring, the store rereads the original report bytes and host mappings,
renormalizes them, and rejects inconsistent readback. Verification recomputes
canonical snapshots and drift from retained source bytes; it does not trust a
claimed successful result. The signed content is the existing assessment document
(`version`, baseline, current, drift). The receipt is the existing
`chain.PortableProof` with `RecordCustody`, signed by embedded SaintChain. Record
ID is `assessment:` plus the document SHA-256. Tenant/source/scope/provenance are
inside signed content, not merely unsigned ledger metadata. No new signing
protocol, hash algorithm, database or service is introduced.

The existing `pkg/proof` lifecycle means verified **remediation** and is preserved
unchanged. A report transform cannot meet that contract. This path uses its
underlying canonical portable custody Proof instead of fabricating a remediation
action or changing Finding state. The new JSON transport merely carries existing
snapshots, drift, original report bytes and that existing receipt.

Offline verification requires `--file`, `--tenant`, `--scope`, `--baseline`,
`--snapshot`, and `--key` (hex Ed25519 public key). Snapshot hashes and the signing
key must come from trusted local policy/the producer's trusted ledger, not from
untrusted receipt fields. This command opens no DB or signing key. It checks
canonical bounded encoding, exact report hashes, original-to-normalized evidence,
recomputed drift, explicit scope/hash pins and the portable signature. Success is
`{"kind":"report_inventory_custody","remediation_verified":false,"verified":true}`.
Unknown/duplicate/aliased JSON members, tampered receipts or source bytes, changed
identity maps and mismatched pins are denied. A stdout write failure may follow
a successful anchor; retain/retry the exact request to recover its receipt.

Limits: canonical assessment bounds (128 scoped assets, 256 findings, 1 MiB per
snapshot), at most 4 MiB original reports per selected inventory and 12 MiB portable
transport. Original report text is private output: this slice establishes no
redaction or external export authorization. Existing local signer/filesystem trust,
key protection, unauthenticated timestamps, crash durability and signer rotation
limits remain. Re-read verification is independent of the submitted result, not
an authenticated independent organization, an alternate analyzer, or proof of
report/device truth. Concurrent ledger writers are not coordinated by this path;
use the existing single host writer. A custody receipt never authorizes effects,
settles Authority, remediates a finding, or marks a workflow accepted.

Runtime classification: LIVE_LOCAL_RUNTIME for this explicit CLI on disposable
public fixtures; live external connector and production readiness remain untested.
