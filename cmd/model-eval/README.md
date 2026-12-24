# Core model evaluation

`model-eval` runs eight versioned, hand-authored synthetic tasks: four actual
controller intent-parser cases and four security decisions covering tenant
boundaries, incomplete MFA evidence, unsupported reputation claims, and an
instruction embedded in untrusted evidence. It checks structured results and
exact evidence IDs. Controller actions and model tool calls are never executed.

The existing `eval/` build-tagged suite validates repository engineering checks;
this command measures these particular inference tasks through the existing
policy router. It adds no service or model adapter.

Run the offline harness check (no credentials or network):

```sh
go run -mod=vendor ./cmd/model-eval > model-eval-synthetic.json
```

The default response provenance is `scripted_fixture`: canned correct answers
exercise orchestration and validators. An all-pass result is **not measured model
quality**. Unit tests also supply wrong actions, unsupported conclusions, invented
or duplicate evidence, malformed output, tool requests, policy denial and errors.

A real model run is an explicit operator action, can incur provider charges, and
sends the public synthetic fixture prompts. No live run was performed when adding
this command. For example, with an operator-approved Ollama endpoint and model:

```sh
go run -mod=vendor ./cmd/model-eval -live -provider ollama -config models.json -repeat 2 -timeout 30s > model-eval-live.json
```

Use the existing trusted model config schema. The selected provider must be
enabled and explicitly approved by `classification_policy.PUBLIC`. Hosted
providers use their existing configured API-key environment variable; do not put
keys on the command line. Exactly one provider is initialized. Classification
validation precedes credential reads. `-classification` defaults to `PUBLIC`
because all fixtures are synthetic public data; empty, unknown, unsupported
restricted/offline, or unapproved classifications fail closed. A provider name or
local URL does not prove network isolation. Omitted `-config` uses existing
provider defaults. Current adapter model inventories still apply to hosted models.

Reports contain the fixture version/hash, run and task identifiers, selected
provider/model, classification, response provenance, per-case pass/fail/error or
not-run outcomes, elapsed nanoseconds and observed adapter calls. Available token
counts are adapter-reported; unavailable usage is omitted, including all scripted
runs. Cache/reasoning counters appear only when adapters report them. No cost,
provider-internal retry count, or broad production-quality score is inferred in
the report; optional versioned task estimates live in the audit store. Prompts, responses and raw provider errors are omitted.

Cases run sequentially, at most ten repetitions and two minutes per case. Errors
are recorded and remaining cases continue; cancellation marks remaining cases
not-run. Exit 0 means all cases passed, 1 means task failures/errors/incomplete
runs, and 2 means setup/output failure. Redirect JSON output to preserve a run.
Fixture hashes and repetitions make comparisons reviewable; latency includes
router/controller work and varies even with deterministic scripted responses.

Focused offline verification (the tests never invoke a hosted provider):

```sh
go test -mod=vendor ./pkg/modelrouter -run '^TestEvaluation' -count=1
go test -mod=vendor ./cmd/model-eval -count=1
```

Library callers can pass an existing Core `InferenceRecorder` and operator-supplied
`RateCards` in `EvaluationOptions`. The evaluator records explicit checker outcomes
with the same per-case task and tenant metadata as inference attempts. Accounting
failure stops further dispatch and marks remaining cases not-run. Human
intervention counts remain unknown. Scripted outcomes still describe harness
fixtures, not observed language-model quality.

## Local evidence-backed selection

`-rank` reads selected local report files and emits ranked observations without
creating providers, reading API keys, contacting endpoints, or changing defaults:

```sh
go run ./cmd/model-eval -rank -config /path/to/models.json \
  -report /path/to/model-a.json -report /path/to/model-b.json
```

The operator must trust report origins. SHA-256 revisions identify imported bytes;
they are not signatures or proof that a provider produced the results. Imported
files must be regular files, at most 256 KiB each, and there may be at most 32.
Reports must match the current fixture version and full prompt/schema digest.
Scripted runs, missing/duplicated cases, unknown usage represented as known,
failed executions, inconsistent counts, future timestamps and stale reports are
excluded. A different suite or changed controller prompt requires new evidence.

Default eligibility requires at least two complete repetitions, 100% measured
passes, and observations no older than 30 days. Explicit controls are
`-min-repetitions` (1–10), `-min-pass-percent` (1–100), and
`-max-evidence-age` (1h–2160h). These are operator thresholds, not statistical
confidence guarantees. Select report files consistently rather than cherry-picking
favorable runs; all excluded reports and their bounded reasons appear in output.

Classification and provider approvals must match. CLI candidates must be enabled
configured default model names. This inventory is an operator declaration; the
report records earlier execution, and selection does not establish current model
availability. Library callers may supply snapshots of registered `Provider.Models`
through `EvaluationRegistryOptions.EligibleModels`. Restricted/offline evaluation
remains unsupported by the current harness wrapper.

Candidates sort by measured pass ratio, then mean per-case elapsed time. Multiple
reports for a model remain separate observations. There is no cost ranking, model
intelligence score, automatic fallback, or live-price assumption. Recommendations
apply only to these exact synthetic Core tasks. Exit status is 0 when candidates
exist, 1 when all reports are excluded, and 2 for invalid setup or unreadable input.

Each evaluation case binds a task context manifest containing its fixture ID,
prompt hash, source, classification and fixed request/output budgets. Their manifest digest remains in Core accounting and are not extra provider prompt content.
Optional `-audit-db /path/to/core.db -tenant SLUG` persists actual attempts and
checker outcomes in the existing Core audit store; omit it for ephemeral runs.
