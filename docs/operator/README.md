# Local supplied-status review adapter

This document describes the original **synthetic supplied-metadata** adapter.
The additional, explicit `operator` CLI and host API run exactly one real public
checksum diagnostic: [bounded local execution](LOCAL_DIAGNOSTIC.md). That slice
is `INTERNAL_PROTOTYPE_WITH_REAL_BOUNDED_EXECUTION`; it does not extend this
synthetic adapter's accepted inputs or turn its observations into signed Proof.

`pkg/operator` connects one fixed deterministic draft transformation to Core's
existing workflow engine, ActionRegistry and SQLite workflow rows. It is a local
library with an executable integration example, not a general personal assistant,
agent framework, UI, daemon or scheduler. It only accepts explicitly supplied,
bounded **synthetic** project-status metadata. No project files are scanned.

The local journey is real: prepare supplied data → persist frozen workflow →
authorize the local draft → persist draft → pause for host review → close/reopen
SQLite → approve the existing execution → resume → independently inspect stored
output → persist a measured observation. Cancellation preserves the draft/history.
No shell, filesystem action, network/model request, messaging, secret retrieval,
purchase, scanner or device action exists on this adapter's registry.

## Host and worker boundary

The trusted host retains the existing `*store.DB`, `*operator.Host`, authenticated
reviewer identity and original input/policy. It constructs `Config` with an exact
positive tenant, task ID, purpose, Core classification, approver and `AllowDraft`.
`AllowDraft` is only host authorization for this fixed local transformation. It
cannot name another action, grant a role or bypass the mandatory review step.
Neither model output nor supplied descriptions may construct host policy.

1. `NewHost(db, config)` copies trusted configuration.
2. `host.Prepare(input)` validates and copies explicitly supplied metadata.
3. `task.Start(ctx)` creates a **new** workflow/execution and returns a `Run` after
   the draft has been persisted and the measurement/review step has paused.
4. Give the worker only `Run`. Its methods are `ID`, `Snapshot`, `Resume` and a
   content-free `String`; no DB, engine, registry, principal/reviewer, arbitrary
   tool call, approval, tenant/action selector or legacy synthetic agent is exposed.
5. The host reads `run.Snapshot(ctx)` to review the draft and calls
   `host.Approve(ctx, run)` or `host.Deny(ctx, run)`. Approve checks the persisted
   draft independently, then records approval without dispatch. These identities
   are host assertions, not authenticated remote identities supplied by the library.
6. `run.Resume(ctx)` uses the existing execution and persists measurement. The
   host can reconstruct `NewHost` after reopening its DB and call
   `host.Open(ctx, executionID, originalInput)` before approving/resuming.

Open requires exact original host policy and input; it does not adopt persisted
input as authority. Task ID is a host correlation identity; execution ID identifies
each distinct Start. Start is **not idempotent**. Never retry it as recovery.
Workflow insertion and execution insertion are separate existing operations; a
storage error may leave a template or execution row. Host-only `ListExecutions`
can identify the ambiguous record. There is no automatic discovery/retry service.

All handles keep unexported state. Zero, nil and JSON-forged handles deny. Normal
returned values cannot mutate persistence. This is a Go application capability
boundary, not isolation from arbitrary same-process code, unsafe reflection,
malicious host code or a privileged DB owner. Supplying DB/Host/constructors to
untrusted code would defeat it. Do not mutate constructor inputs during calls.

## Frozen inputs and durability

Both existing execution steps contain versioned exact binding JSON in their
frozen config. This includes tenant/task/purpose/classification, host approver,
local action permission/name, optional Guardian policy digest and optional egress
precondition, plus the full input in supplied order. Exact action names, mandatory
approval, five-second cooperative timeout and stop-on-failure policy are frozen
by the existing engine. The registry has only the draft and measurement executors;
no default Core tool registry is installed.

Input version must be 1 and `Synthetic` must be true. There are 1–32 unique project
IDs (128 bytes each), one matching tenant, descriptions up to 1,024 bytes, and only
`planned`, `in_progress`, `blocked`, `complete` statuses. Purpose is at most 512
bytes; task/approver are at most 128. Strings must be valid UTF-8, nonempty, trimmed
and control-free. Host egress configuration is bounded (six classifications,
16 destinations/providers/endpoints) and frozen binding JSON is capped at 64 KiB.
Persisted steps are bounded at 1 MiB before decoding, including JSON escape growth.
Known credential-shaped strings are rejected through the existing detector;
this is defense in depth, **not** secret/PII detection completeness, authorization,
encryption or privacy proof. Ordinary persisted workflow data is not a vault.

Descriptions are JSON-quoted data, including embedded instructions and delimiters.
The executor neither interprets instructions nor fetches references. A supplied
status of `complete` is still a supplied assertion; the adapter verifies only its
faithful transformation, never the truth of the project's completion.

The accepted workflow CAS owns concurrent claims and terminal accounting.
Completed steps are never replayed. Two independent SQLite handles racing Resume
have at most one winner. Persisted in-flight/interrupted work is ambiguous and
never automatically retried, even for this inert action. Failed pre-dispatch writes
prevent dispatch. Failed output persistence leaves an ambiguous running step;
failed terminal accounting can resume without repeating completed steps.
Deny uses existing scoped cancellation and refuses in-flight work. A host pause,
approval and denial are not leases, distributed transactions or OS isolation.

## Independent measurement and Proof limits

The measurement executor rereads the existing persisted draft and checks its
fixed grammar and every original field against host-bound input, separately from
the draft renderer. It ignores executor success claims/digests. The result uses
existing `execution.Event`, `proof.Observation` and `chain.Hash` (SHA-256).
`Measurement` is this adapter's event payload, not a new shared Evidence schema.
The event's timestamp is the workflow's persisted measurement-step claim time.

- InputDigest hashes exact frozen binding bytes (including full input and policy).
- OutputDigest hashes exact stored draft bytes.
- BindingDigest hashes JSON of the Measurement with BindingDigest zeroed; it
  commits to those hashes plus version, kind, tenant, task, workflow and execution.

Measurement is stored as step two's output in existing `steps_json`, with approval
and original step history retained. Snapshot recalculates it and compares the
entire stored event before exposing an Observation. Paused or denied drafts have
no persisted observation. Results and evidence are detached values. Tampered
output, policy, event or a valid observation from another execution fails checking.
These hashes are commitments, not signatures or tamper protection from the DB owner.

Canonical Proof is a **remediation lifecycle** requiring genuine Finding,
remediation and independent verifier expectations. This draft has none. The
adapter therefore creates no Finding, EvidenceRef with a fictional finding,
remediation, signed Proof receipt or settlement. It does not call Proof.Create,
SyntheticAgent.Reserve/Settle or SyntheticProofSettlement. Missing/failed Proof
cannot settle anything: this adapter has no unit or settlement surface at all.
Legacy synthetic authority is unchanged.

## Existing authority and egress constraints

The existing Manager/Guardian and synthetic authority were inspected. Manager is
a single-use offline compute boundary, not a status-draft scheduler. Guardian's
current admitted action kinds concern offline commands; it does not admit the
local draft action. Configuring an optional Guardian calls its exact scoped
`Decide` before work and requires Allow; the current unsupported kind denies.
There is no invented shell command, fake image/runtime admission or fallback to
local approval after Guardian denial. This unsupported combination is explicit.
A future Guardian-supported non-command profile belongs to its owner's scope.
Synthetic grants/receipts remain separate simulation contracts, not permission
for this adapter or real financial actions.

By default there is no egress capability or external dispatch path. Optional
`EgressCheck` is only an additional eligibility **precondition** to local work.
It uses existing `egress.Apply` with exact frozen trusted metadata/endpoint
binding evidence before Start, approval and each action. Classification must
match host policy. Parent context narrowing is honored. A failed precondition
prevents subsequent local work; an allowed result still makes zero provider
requests. Its synthetic test fixture's endpoint assertions are not production
attestation. No endpoint is contacted to validate them. Missing independently
asserted isolation remains denial; `RESTRICTED`/`OFFLINE_ONLY` cannot acquire a
router isolation capability here. A local-looking provider name proves nothing.
Actual dispatch, endpoint attestation, fresh/revocable identity and policy services
are deferred, rather than represented by a pretend runtime.

## Executable evidence and remaining integration

`go test ./pkg/operator -run '^ExampleHost$' -count=1` executes the public host/worker
roundtrip on disposable in-memory SQLite. `TestOperatorRoundTripReopenAndDigests`
performs the complete file-backed close/reopen journey and independently hashes
stored input/result bytes using the standard library. Other tests cover denial,
forged handles, wrong scope/policy, copied input, concurrency across DB handles,
embedded instructions, malformed metadata, template mutation, output tampering,
observation replay, Guardian/egress denial, missing isolation, injected SQLite
failures and fail-closed restart. All are synthetic and make zero external calls.

Run with offline vendored dependencies, `GOMAXPROCS=2` and `-p=2`. The task handoff
records actual focused test/race/build/vet results and any failures. Existing broad
Core socket failures were not rerun and no full-suite success is claimed.

This is one local adapter slice. Full personal-operator UI, real input intake,
remote authentication, meaningful live action integration, model quality,
production identity, receipt/settlement consumption and production durability
remain unimplemented here. LOOM remains the separate existing capture/state app;
no private LOOM contents were accessed. The existing codex-autonomy parser-repair
pilot remains separate and unchanged. Nothing launches agents or schedules work.
