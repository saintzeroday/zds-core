# Fixture assessment and local offline submission

The existing Network Assurance CLI now uses these canonical snapshots for a
real local report-inventory path. See [runtime custody Proof](NETWORK_RUNTIME.md)
for its separate observation-only receipt semantics, commands and limits. The
library and remediation-receipt contracts below remain unchanged.

`pkg/assessment` is a bounded local library for explicitly supplied synthetic
normalized observations. It does not collect, scan, remediate, schedule, open a
network connection, update Core finding state or persist a queue. No production
adapter, continuous appliance or end-to-end cloud/offline sync is implemented.

Reuse review found canonical `model.Finding`/`model.Asset`, signed manifests in
`offline`, and accepted lifecycle receipts in `pkg/proof`. Existing EDR event-rate
and ITDR behavioral baselines are different domains. `shadowbuilder.Diff` mutates
its specialized lifecycle and treats disappearance as resolved; those semantics
cannot supply this assessment contract. Existing collectors receive logs and
scanner/connectors normalize their own observations; none is invoked here. All
these existing implementations and shared schemas remain unchanged.

## Snapshot and comparison contract

Supply `Snapshot` with a positive tenant, a bounded source and provenance label,
explicit Unix observation time, stable asset-ID scope, existing model assets and
findings, and per-asset coverage for that source. `Baseline` validates and copies
it. This records an observation baseline; it is not acceptance of security state.
The source is one normalized scanner stream: every Finding.Scanner must match it.
Different streams must have separate snapshots; Compare rejects different source,
tenant or asset scope. Scope expansion needs a new baseline. The trusted host
owns identity allocation and source authenticity, not this library.

Coverage is `complete`, `partial` or `missing`, applying to the asset observation
and its finding set for this source. A missing row becomes `missing`. Observations
under missing coverage are contradictory and rejected; partial coverage can carry
observations. Each finding must reference an observed in-scope asset. Empty scope,
duplicate scope/coverage/assets/finding IDs/fingerprints, cross-tenant records,
source conflicts, malformed identity/hash/time/score/state, invalid UTF-8 and
oversized inputs fail. Existing fingerprints are preserved, not recomputed without
the scanner's original location/primary-ID inputs. Compare additionally rejects
reassignment of a Finding ID, fingerprint or asset across snapshots.

`Compare` requires a strictly later observation. Its deterministic output includes
assets and findings classified as `added`, `changed`, `unchanged`,
`no_longer_observed` or `unknown`. Absence from complete current coverage is only
`no_longer_observed`; missing/partial current coverage makes that absence unknown.
Newly observed items against missing/partial prior coverage are also unknown:
there is no evidence they were newly added. Items present at both times can be
compared even with partial coverage, but separate `UnknownCoverage` entries always
retain every incomplete scope, including empty sets. No aggregate clean/healthy,
compliant, secure, fixed or remediated verdict is produced.

All model fields are meaningful for comparison except Finding.DiscoveredAt and
UpdatedAt, and Asset.FirstSeen, LastSeen, AgentLastHeartbeat and
LastAuthenticatedScan. Those routine observation clocks are excluded from content
drift only. State/risk/remediation fields remain ordinary observed content, never
adapter instructions to change state. RawOutput/Evidence/Tags and other model
strings are opaque exact values; this package does not parse or reorder lists
encoded inside strings. Model times normalize to UTC. Source provenance and
ObservedAt describe the observation, not an object's stable identity.

`SnapshotBytes` includes **every** field, metadata and timestamp, in canonical
compact JSON. SHA-256 of those bytes is `SnapshotID`; metadata changes change this
commitment even if content drift is unchanged. Scope/coverage/assets/findings are
sorted; nil and empty observation lists normalize to empty lists. Reordering those
lists does not change snapshot or artifact identity. No current clock enters
snapshot identity. The schema is versioned `zds-assessment-fixture-v1`.

Limits: 128 scoped assets and coverage rows, 256 findings, 8192 bytes per model
string, 1 MiB aggregate model text and 1 MiB encoded snapshot. Labels are at most
256 bytes, valid UTF-8, no surrounding whitespace or control characters. Unix
observation time is positive through year 9999; nonzero model times range from
1970 through 9999 UTC. JSON encoding also rejects nonfinite scores. These are
bounded data contracts, not an arbitrary-code sandbox or a truth detector.
Arguments must not be concurrently mutated during calls.

## Portable artifact and existing Proof receipts

`Seal(baseline, current, receiptBytes, privateKey, expectations)` constructs a
canonical in-memory envelope using **existing** `offline.CreateManifest` and
`SignBundle`, then runs the same `Verify` path as a receiver. A nil current means
baseline only; otherwise the artifact carries both snapshots and recomputable
drift. The manifest uses existing `config` payload type and fixed names
`assessment.json` and optional `proof.json`. Fixture observation time replaces the
manifest's default wall clock for deterministic serialization. Same observations,
receipt bytes and signing key produce the same bytes and identity.

The host supplies `Expectations` out of band: tenant, source, exact baseline and
target SnapshotIDs, independently pinned bundle key, and optional exact existing
`proof.Expectations`. Never derive trusted pins or check policy from an incoming
artifact/receipt. Both Ed25519 public and private key lengths are checked before
calling existing APIs. Verify calls `offline.VerifyBundle`, validates canonical
manifest encoding and lowercase signature encoding, and checks every payload's exact hash, size, name, type and
metadata, total size, fixed ordered membership, snapshot scope and recomputed
drift. Extra, duplicate, missing, renamed or unsigned members fail. Unknown,
duplicate/case-aliased JSON fields, alternate encoding and trailing data fail the
canonical byte comparison. No filenames are opened or extracted.

The existing `offline.VerifyItem` accepts only filesystem paths. Production code
here deliberately performs its identical exact SHA-256 comparison in memory via
existing `chain.Hash`, rather than writing untrusted members to temporary files.
Tests separately verify interoperability using the real `VerifyItem` on disposable
fixture files. This is no new cryptography, manifest or receipt signing protocol.
The envelope merely transports the existing signed manifest and exact member bytes.
Encoded artifacts are capped at 4 MiB before decoding, manifests at 16 KiB,
assessment documents at 3 MiB and receipts at Proof's 64 KiB. Actual snapshot and
membership bounds are rechecked after decoding. No compressed/archive payloads.

`SnapshotEvidence(snapshot, findingID)` returns existing `proof.EvidenceInput`
with canonical snapshot bytes, exact Finding binding, source/provenance/time and
kind `transformation` (normalization of supplied observations). This helper does
**not** create a receipt, invoke a verifier or infer remediation from absence.
The host may use this evidence through the existing independent Proof lifecycle
only when it already has the actual action/check/evidence contract. This package
accepts the resulting existing receipt bytes, never collector self-report in place
of a receipt. No new generic assessment attestation protocol is invented.

An attached receipt requires trusted Proof expectations; supplied expectations
require an attached receipt. `proof.VerifyOffline` verifies the existing signature,
finding/record/verifier/check policy. Assessment additionally requires the exact
full Finding binding in the target snapshot and exact SnapshotEvidence reference
among the signed input evidence: bytes digest, ID, kind, source, provenance and
collection time all match. An authentic unrelated receipt fails even if canonical
Proof verification succeeds. For drift artifacts the receipt covers the **current**
snapshot, not the earlier baseline. A baseline-only artifact binds the baseline.

`Artifact.ReceiptBound()` means only that one existing independently verified
lifecycle receipt is bound to one finding and the supplied snapshot evidence. It
is **not** an assessment-wide verified label or proof of collection truth,
completeness, freshness, remediation effectiveness, authorization or security
health. Receipt-free baselines remain observation-only. Proof's existing
single-entry block, key rotation/pinning, trust and historical-statement limitations
still apply. The host retains responsibility for independent measurements and
actual trusted identity; distinct string labels are not authentication. Exact
snapshot evidence contains model bodies: fixture scope does not establish a safe
private-data export/redaction policy.

## Explicit one-shot submission

`Submit(ctx, bytes, expectations, trustedSink)` fully verifies the artifact before
calling the sink once. `Artifact` owns private copied bytes; `Bytes()` and each
Delivery return copies. Stable delivery ID is SHA-256 of the complete canonical
artifact bytes, not a mutable caller-selected operation ID. A changed signed
manifest, receipt or observation yields another content identity. That does not
imply a newer artifact supersedes an older one.

A trusted local sink receives ID, tenant, target snapshot ID and exact bytes, and
returns an explicit matching `Acknowledgement{ID, Accepted:true}`. Nil sink,
cancellation, receiver errors, missing/wrong/negative ACK all return an error and
`Acknowledged=false`. Errors remain available through error wrapping. Even an ACK
alongside an error stays unacknowledged. Cancellation after delivery also stays
unacknowledged: the receiver might already have stored it. Bytes are retained by
the caller; no automatic retry, deletion, loop or background work occurs.

The **receiver owns durable atomic idempotency**: bind ID to exact bytes, reject
conflicts, atomically store acceptance, and repeat the same ACK for exact retries.
The test receiver is a disposable mutex-protected in-memory map, including a
lost-ACK-after-store case and conflicting stored identity. It proves retry
semantics, not durable persistence, reboot/power-loss recovery or cloud sync. A
hostile sink can lie about acceptance; this is an explicit trusted callback, not
authentication or a network transport. Concurrent caller retries are race-tested.

Focused tests use synthetic models, disposable Ed25519 keys and actual local
Proof/chain fixtures. They cover reordered commitments, drift/coverage/identity
failures, signed payload attacks, unrelated authentic receipts, tampered Proof,
key pins and lengths, submission/ACK/error/retry and concurrent delivery. Exact
commands, results, source hashes and limitations are recorded in the TASK-0023
assigned run's HANDOFF.md for parent review. No dependency or database was added.
