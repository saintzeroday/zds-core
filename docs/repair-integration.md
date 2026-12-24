# Bounded repair integration

September 9, 2026. Local integration branch: `codex/repair-integration`.

The owner approved combining the local `codex-autonomy` pilot with ZDS Core.
This working copy combines inference-safety `af5ca350` and execution-plane
`33b84ff` in a local merge. Original checkouts, branches, prototype source and
measured attempts remain intact. GitHub publication is not part of this change.

## What was added

`pkg/repair` supplies a bounded, durable proposal/check loop using Core's existing
SQLite store, model router and offline execution backend. It adds no service,
external database, scheduler, installed agent or provider adapter.

1. A trusted contract supplies an objective, source snapshot, exact editable
   paths, acceptance cases, a fixed candidate command, immutable test image,
   tenant/classification, attempt limit and absolute deadline.
2. Baseline checks run before the first prompt. Each attempt's request contains
   the previous candidate and actual checker feedback.
3. A proposal names its exact base hash and complete file replacements/deletions.
   Unknown JSON fields, out-of-scope paths, duplicate changes and stale bases
   are rejected. Models cannot supply commands, tests, permissions or success.
4. Proposal and candidate bytes are persisted atomically before verification.
   Each check runs in a fresh disposable offline environment. The expected answer
   and scoring code stay in the trusted host process. The model never sees the
   full case suite in its request; development feedback does expose outcomes.
5. Passing all checks ends at `awaiting_review`. It does not merge, commit,
   apply changes to the source tree, push or deploy anything. Export reconstructs
   all additions, edits and deletions directly from trusted baseline/candidate
   bytes, without trusting worker-generated Git metadata.

This initial evaluator accepts bounded **text source trees with a JSON
stdin/stdout entry point**. It is not an arbitrary repository build/test runner.
The source limit is 96 KiB across at most 128 files, with 32 editable paths and
32 acceptance cases. Cases use exact JSON values (including exact number
representations), at most 8 KiB each for input and expected output. Program output
is bounded at 64 KiB. No binary files, symlinks, `.git` or reserved `.zds-*` paths
are admitted. The fixed trusted image must contain the chosen interpreter and
all dependencies; task execution never installs packages or pulls an image.

## Recovery and stopping

Migration 36 adds tenant-scoped repair state and content-free transition events
to the existing Core database. State and event are committed in one transaction;
revision comparison detects stale writers. State hashes detect accidental
corruption; they are not signatures against an attacker controlling the host.

A per-run Linux process lock spans dispatch and state writes, including across
separate DB handles. It is released by process death. A persisted proposal can be
verified after reopening the database without consuming a new attempt. Verification
restarts in fresh isolated environments; it does not resume a candidate process.

Pause is a separate durable database flag. Active calls/checks poll it and stop
on pause, deadline, store failure or caller cancellation. Resume never extends
the deadline or resets attempts. Repeated identical failures stop the loop.
An unfinished model dispatch remains `proposing` and requires explicit resume:
the provider might already have done work or charged for it. No silent replay or
automatic model fallback is performed.

Existing `execution.Manager` still admits zero per-task retries. The repair
coordinator creates separately bounded candidate evaluations; it does not replay
arbitrary workflow actions or remove that policy guard. Existing general workflow
approval/resume stubs and simulation fallback are not used by this coordinator.

The Podman backend still has its documented host-crash limitation: the container's
main lifetime is bounded, but unexpected controller death may leave stopped
container metadata requiring runtime cleanup. This change does not add a service
to reconcile orphan containers or introduce remote/networked shell workers.

## Model and evidence boundary

`RouterProposer` uses an explicitly configured existing Core router. The CLI
requires `--live`, `--provider`, and `--model-config` for `ask` or `run`.
Classification/provider checks precede credential lookup. It sends bounded
failure/source context with a task manifest and structured response schema;
provider tool calls and invented success fields are rejected. The router records
actual available usage in existing inference accounting. Proposal generation is
recorded as `executed`, never as `validated_pass`; independent checker outcomes
are retained in the repair run and its transition history.

Only PUBLIC, INTERNAL and CONFIDENTIAL contracts are currently supported by this
adapter. Public examples do not authorize sending real project/customer data.
Restricted/offline model inference is not added here; offline candidate execution
is a separate boundary from the chosen provider's network connection.

Repair state contains the supplied source, proposed changes and development
feedback. Use a private explicit database directory; it is not encrypted. The
database is never mounted into the candidate environment. Inference logs omit
request/response bodies. Execution evidence contains hashes and environment IDs,
not candidate stdout or raw prompts. Lessons stay `unvalidated` and are never
automatically installed as instructions.

## CLI composition

All commands require an explicit `--state-db`; the default operational Core
database is not silently selected. Operator-selected input files are bounded
regular JSON files; exports create new 0600 files exclusively.

```text
zds-core repair init   --state-db /private/core.db --spec contract.json
zds-core repair verify --state-db /private/core.db --run-id example --runtime-dir /private/runtime
zds-core repair next   --state-db /private/core.db --run-id example
zds-core repair submit --state-db /private/core.db --run-id example --proposal proposal.json
zds-core repair verify --state-db /private/core.db --run-id example --runtime-dir /private/runtime
zds-core repair status --state-db /private/core.db --run-id example
zds-core repair pause  --state-db /private/core.db --run-id example
zds-core repair resume --state-db /private/core.db --run-id example
zds-core repair export --state-db /private/core.db --run-id example --out candidate-review.json
```

`ask` makes one explicit proposal call for an already prepared attempt. `run`
performs the bounded baseline/propose/check loop. Both require explicit live
provider arguments. Neither command starts a scheduler or operates other repos.
The assistant handles these commands for the owner; they are documented for
reviewers and reproducibility, not as required owner instructions.

## Validation and provenance

The copied parser source, cases and original proposal in `pkg/repair/testdata/parser`
retain a SHA-256 provenance manifest. They are preserved development fixtures,
not an unseen benchmark. Replaying that proposal is labeled replay everywhere;
it is not a new live model repair.

Focused tests cover feedback, same-attempt recovery, an actual deliberately
terminated controller process, pause/cancellation, concurrent locks, budgets,
tenant isolation, tampering, failed persistence, fabricated success, model
policy/context/accounting, separate evaluator environments and complete diffs.
The optional Podman tests run the original pilot and real containment checks;
their image/runtime must be explicitly provisioned first.

The [final validation record](validation/repair-2026-09-09/README.md) contains
passing full-suite, build, vet, race, real offline pilot and actual CLI results. No real provider trial or general prompt-quality improvement
is implied by passing fixture tests. Live worker/model trials, held-out task
comparisons, broader repository validators and lesson promotion remain separate
work. Old source and measured evidence must remain until equivalent behavior is
verified in this integration.

## Isolation startup correction found during integration

The first full test run failed in the inherited isolated-model runtime before
its synthetic program could start. A minimal probe reported namespace creation
EAGAIN; the host had 773 user threads, while the outer launcher set NPROC=128.
Linux counts threads for this limit ([getrlimit manual](https://www.man7.org/linux/man-pages/man2/getrlimit.2.html)).
The fixed read-only limiter now applies the same hard ceiling after namespace
creation, before candidate runtime execution. Existing real integration tests
then passed, including their inspection of the unchanged hard resource limits.
CPU/address-space/file/output limits still wrap the launcher. No system setting
or user process was changed to make the test pass.

## Follow-up: fresh AI proposal verified

The owner subsequently authorized a fresh AI repair test. A newly authored
synthetic task improved from 1/4 to 4/4 after one unedited Claude proposal,
verified by Core in real offline containers. This used the subscription-backed
CLI through next/submit; direct Core ask/run API transport remains untested.
See [the complete evidence and limits](validation/fresh-ai-repair-2026-09-09/README.md).

## Direct signed-in providers

The owner requested completion of the direct connection and explicitly included
Codex. Core now has opt-in `claude-cli` and `codex-cli` providers in modelrouter,
selected by the normal repair ask/run command. They use existing CLI logins and
require explicit PUBLIC policy, executable and model configuration. See
[provider controls and accounting](../pkg/modelrouter/CLI_PROVIDERS.md).
