# One bounded local Operator diagnostic

Classification: `INTERNAL_PROTOTYPE_WITH_REAL_BOUNDED_EXECUTION`.

`zds-core operator` extends the existing `pkg/operator` and durable workflow
engine with one intent: `verify-public-fixture-checksum`. The tool is the existing
`LocalFixtureBackend`, which runs `/usr/bin/sha256sum` on the built-in public text
`ZDS Core public local diagnostic fixture v1\n` in its own temporary directory.
The Manager also runs its fixed readback validation. There are no caller-selected
commands, input paths, fixture bytes, network destinations or default tools.

The persistent path is selection/grant → optional approval pause → exact
Authority recheck/one-shot claim → actual tool → independent Go SHA-256 and full
execution-journal verification → existing SaintChain portable custody Proof →
durable workflow completion. The original supplied synthetic metadata adapter
and its labels remain compatible. No general assistant or scheduler is added.

## Local host boundary

The CLI requires an explicit absolute, private, initially empty `--workspace`.
It uses only its own `operator.sqlite`, `tools` and `ledger` beneath that directory;
it never opens Core's default application DB. The built-in identities
`local-owner`, `local-operator` and `local-reviewer` are trusted local host
assertions. CLI access is host authority; `--actor local-reviewer` is not remote
authentication or proof that a second person reviewed anything.

Every stateful invocation must repeat independently retained `--tenant`, `--task`,
`--not-before`, `--expires-at`, `--allow` and the same `--approval` policy. Times
are RFC3339; the policy interval is at most 24 hours. Persisted workflow policy
is compared byte-for-byte to this host policy, never adopted as a grant. Tenant
must already exist (the disposable Core DB initializes tenant 1). No service,
real user, customer database or credential is needed.

The host library exposes `NewDiagnosticHost`, `Start`, `Open`, `Approve`, `Deny`.
Workers receive only `DiagnosticRun` (`ID`, `Snapshot`, `Resume`). Host/store,
signing ledger, backend and Authority handles remain privileged. This is a Go
capability boundary, not confinement against arbitrary same-process code or a
host owning the DB and signing key.

## Entry points

`operator start` persists the selected fixed tool. Approval defaults to required;
`--approval=false` is an explicit trusted-host direct-ALLOW policy. `--allow=false`
persists a failed denied workflow with no tool effect. Record the execution ID.

`operator approve --execution ID --actor local-reviewer --approval-expires TIME`
records exact Authority approval and advances the existing frozen workflow step
without dispatch. `operator resume --execution ID` runs that exact task. Approval
and grant expiry are checked again at dispatch; an expired approval fails without
tool execution. Authority retains that denial under the immutable approval ID.
Changing its expiry cannot renew the same ID; a fresh logical task requires a
new task identity and trusted host authorization. `operator status --execution ID` verifies persisted receipt
bytes before returning completion. `operator deny --execution ID` cancels idle
work; ambiguous running work is refused.

`operator verify --receipt ABSOLUTE_FILE --tenant ID --task TASK --key HEX_PUBLIC_KEY`
requires a canonical JSON **receipt object** (the `receipt` field of status/resume
output), plus independently trusted pins. It opens no DB or ledger, performs no
tool execution and works after the original DB/ledger are unavailable. Never
promote a submitted receipt's public key into trust; retain a public pin through
the trusted local host before accepting portable data.

## Recovery and receipt semantics

Both steps use the existing workflow rows and CAS transitions. Approval pause
and approved-but-not-dispatched work survive process exit and DB reopen. Start
creates a new workflow; it is not a retry API. Retain the ID and use Open/Resume.
The Authority request key prevents a second execution even through another handle
or new workflow with the same task. The workflow claim is persisted before tool
dispatch. A running/interrupted step after a crash is ambiguous and cannot replay.
Failure to save output after tool execution also remains ambiguous; inspect it
manually rather than issuing another start. Workflow insertion and execution
insertion are existing separate operations, so failed starts can leave rows.

Receipt evidence includes exact workflow/execution IDs, frozen policy,
request/action, observed Manager
result, quarantined artifact, closed in-memory host journal, and independent
fixture/output hashes. `LocalExecution.VerifyDiagnostic` reuses the accepted
local Proof output/journal checker; it creates no Finding. The custody signature
binds this entire evidence payload and tenant/task. Offline verification checks
that signature against external pins and independently recomputes the fixed
fixture's expected output. A signer can still lie about host execution; neither
the journal nor local identity strings are external attestation.

This is observation custody, not the remediation lifecycle in `pkg/proof`.
No vulnerability, remediation, settlement, spending, Finding state change or
production readiness is asserted. The Manager result retains `awaiting_review`;
Operator completion means only that this bounded diagnostic and its independently
checked custody evidence completed. Existing integer Authority units remain a
simulation accounting primitive; the claim is retained, not financially settled.

The fixed backend performs two synchronous bounded tool calls, has a five-second
task timeout and 256-byte stdout/128-byte artifact bounds, then removes its private
tool directory. This backend is not an arbitrary-code sandbox and does not enforce
all nominal CPU/memory limits. The recovery validation runs the whole CLI/test
process in a loopback-only OS network namespace; the CLI itself does not claim
to establish that isolation. It exposes no network operation. Local ledger/DB
ownership, host clock, binary pin and workspace remain trusted. Single local
ledger writer, process-crash recovery and fail-closed ambiguity are demonstrated;
power-loss durability, malicious host resistance and production identity are not.
