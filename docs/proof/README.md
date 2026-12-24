# Portable lifecycle receipt adapter

`pkg/proof` is a local library slice over `model.Finding` and Core's embedded
`chain` adapter. It adds no endpoint, CLI, store, schema, scheduler, remediation
execution or Finding state update. Receipt references are confined to this
package; existing global identities and specialized evidence owners remain.

## Application contract

1. Obtain the existing tenant-scoped `model.Finding` through the application's
   authorized store boundary. `BindFinding` requires positive tenant/finding/asset
   IDs and the existing 64-character lowercase fingerprint. It hashes the full
   JSON snapshot, preserving identity and before-state. The adapter cannot prove
   that a caller actually read an authorized store, or recompute scanner identity
   without its original location/primary-ID inputs.
2. Supply one to sixteen evidence references with matching Finding binding,
   SHA-256 digest, source, provenance identifier, positive collection timestamp
   and source kind. Supply nonempty exact evidence bytes; each is limited to
   1 MiB. The adapter hashes those bytes before invoking verification. No files,
   URLs or databases are opened by this package. Redact at acquisition; hashes
   and short provenance identifiers are not permission to publish sensitive data.
3. Reference an existing remediation action (for example a repair run/attempt),
   its actor, the same Finding binding, and digest of its exact action-record
   bytes. Those bytes are also checked, bounded to 1 MiB, and not exported. This
   slice requires `tool_action`; a proposal or human assertion is insufficient.
   An action record is not itself proof that the action happened or worked.
4. Construct `TrustedVerifier` from trusted application wiring, independently of
   remediation/request/model input. Configure its identity, ordered nonempty
   check names and expected measurement hashes (at most sixteen). Its callback
   must acquire independent measurements, check the exact input digest, and
   return independently referenced evidence plus all required check results.
   Every check must pass, with actual digest equal to the trusted expected
   digest. This follows repair's independent evaluator, complete-check-set and
   exact expected-result semantics; it does not reuse repair's execution engine
   or reinterpret a `RepairRun` marked `awaiting_review` as deployment success.
   Evidence uses forensic's exact-bytes SHA-256 verification semantics without
   opening caller-supplied paths or adding a custody store.
5. Call `New(enabledLocalAnchor, verifier)` and `Create(ctx, request)`. Missing,
   failed, malformed, cross-scope or incomplete verification returns no receipt.
   The only successful receipt state is existing `model.StateRemediated`; this
   is an assertion about this bounded verification, not a persisted state change.
   Existing `risk_accepted`/`false_positive` findings are not remediation receipts.
6. Retain the returned lifecycle in the application's existing authorized record
   owner. The chain stores only its content digest. `Export(lifecycle)` performs
   a fresh lookup and export, including after reopening the fixture/local chain.
   Disabled anchors, absent records, append failures, lookup failures, unsupported
   export and inconsistent signed content all fail closed. The optional
   `chain.ProofExporter` does not change `chain.Anchor` or legacy best-effort seams.
7. `Encode` produces compact canonical v1 JSON. `VerifyOffline` requires the
   expected record ID, original Finding binding, verifier identity, expected
   checks and an independently trusted Ed25519 signing public key. Never populate
   these expectations from the untrusted receipt itself. Successful verification
   returns a receipt; any error returns nil. `Encode` alone is not verification.

`TrustedVerifier.ID` is a **trusted application boundary, not remote
authentication**. Distinct strings do not prove distinct principals or independent
work. Equal remediator/verifier names are rejected as an additional guard, but
the host must resolve real identities and prevent aliases, request-controlled
callbacks, remediator-selected expectations and self-report forwarding. No such
remote identity integration is implemented or claimed. A malicious trusted host
or verifier can lie; cryptographic receipt integrity cannot remedy that.

The six evidence kinds are `observation`, `transformation`, `inference`,
`human_assertion`, `proposal`, and `tool_action`. Input evidence may have any of
these kinds, recorded without promotion to fact. Verification evidence must be an
independent `observation` or `tool_action`. Provenance text and timestamps remain
source assertions, not authenticated collection clocks or causal proofs.

## SaintChain adaptation and bounds

Before implementation, the vendored `GetEntry`, `GetBlock`, `GetProof`, `LogEntry`,
`Block` and Merkle validation paths were inspected. Core seals each append into a
one-entry block. This adapter deliberately supports **only one-entry non-genesis
blocks**, with entry count one, entry index zero, and zero proof siblings/positions.
Multi-entry blocks (including recovered pending batches) fail closed. Supporting
them later requires a separately reviewed bound and positional-proof contract.

The vendor signs the block hash over height, block timestamp, previous hash,
Merkle root and entry count. Its Merkle leaves contain only content hashes;
LogEntry record/tenant/type/sequence/received-at metadata and key-generation
labels are not directly signed. Therefore the signed lifecycle content digest
contains record, tenant, finding, asset, fingerprint/snapshot digest, all evidence
and provenance references, remediation reference, verifier/check results and final
state. Unsigned entry labels must additionally match that content. Entry sequence,
entry clocks and key-generation labels are informational, not authenticated claims.

The vendor inclusion verifier does not check position-array length or bind the
leaf to caller content, and ignores the proof's root field. The adapter validates
shape first, derives the expected single-leaf proof with the existing vendor
function, checks both leaf/root, then invokes vendor block hash/signature/Merkle
and inclusion verification. No cryptographic construction or vendor edit was
introduced. Unrelated valid records/blocks or self-signed attacker blocks cannot
satisfy the pinned key plus exact lifecycle digest and expected identity.

SaintChain rotates its signing key after every sealed block. A pinned genesis key
does not authenticate arbitrary later keys. Operators must establish the specific
block signing key through an independently trusted channel; this slice does not
create a rotation certificate chain, trust-on-first-use or key distribution
service. Exported block public keys are public material, never trust anchors by
themselves. No private key/seed export API is introduced.

Portable input is capped at 64 KiB before JSON decoding. V1 accepts only exact
compact `Encode` output: strict unknown-field decoding and byte-for-byte
re-encoding reject duplicate/case-aliased fields, trailing data, alternate
whitespace/numeric encodings and malformed fixed-size hash arrays. Strings used
as identifiers/provenance are nonempty valid UTF-8, at most 256 bytes and contain
no surrounding whitespace or control characters. Finding snapshot strings are
bounded and invalid UTF-8 is rejected before hashing. Original Finding snapshots
must be retained: changing a timestamp, title or state changes their digest.
Evidence bodies are not embedded; offline verification proves commitments to
their digests, not availability. Use `VerifyEvidence` with separately retained
bytes to verify their content again.

The adapter serializes its verifier per instance; the embedded chain serializes
append/lookup/export. Arguments and callback-returned slices must not be mutated
concurrently. Callbacks must obey context cancellation and must not re-enter the
same adapter. No goroutine, scheduler or background work is started. Bounds cover
receipt/data shape; they do not sandbox arbitrary trusted callback execution.

## Limits and observed validation

This is a portable signed-block inclusion receipt, not verification of the entire
chain history, newest state, global uniqueness, rollback resistance or external
timestamp. Vendor record indexes can be superseded by later appends with the same
record ID; use application-owned unique lifecycle record IDs. Previously exported
receipts remain historical signed statements. Failure after append can leave an
anchored digest even though no receipt was returned: retain lifecycle/reconcile
through the existing owner; no transactional database integration is claimed.
Keep chain storage/signing access protected. Receipt integrity is distinct from
truth, completeness, authorization, current remediation effectiveness or production
readiness. This slice makes no live measurement, network, remote verifier, Windows,
power-loss, real customer record or deployment claim.

Focused synthetic tests exercise create/anchor/export/offline verification and
reopen, independent verification gates, missing/tampered data, exact scope/content
bindings, unknown/forged keys, malformed proofs/counts/indices, unrelated valid
signed content, adapter/export aliasing and concurrency. All chain directories
are `t.TempDir` fixtures. Exact commands/results, failures (if any), source hashes
and incoming-candidate delta are in the assigned TASK-0021 run's `HANDOFF.md`.

## Real bounded local execution adapter

`store.LocalExecution.CreateProof` now completes the existing Authority handoff
for the fixed disposable fixture action. It performs Go SHA-256 verification of
captured output and checks the host execution journal before receipt issuance.
See [the Authority/Proof contract](../core-contracts/PROOF_AUTHORITY.md#rt-004-verified-receipt-for-the-accepted-local-execution).

`VerifyEvidenceSet` complements `VerifyOffline`: after trusted signature and
scope verification, supply the exact retained remediation record, complete
ordered evidence bytes and verification measurement. It rejects missing,
changed or rehashed sidecars. Receipt references remain compact hashes; neither
method fetches evidence or opens paths. A valid signature without sidecars proves
integrity of the signed claims, not evidence availability or observation truth.
