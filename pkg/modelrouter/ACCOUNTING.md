# Task accounting and bounded context

Inference stays in Core's existing model router. `agent-chat`, `model-test` and
`model-eval` accept `-audit-db /path/to/core.db -tenant SLUG`. Omission preserves
explicitly ephemeral operation. Supplying a path opens/migrates the existing Core
SQLite store and requires the selected tenant; failures stop inference. No new
service or database technology is introduced.

The append-only `audit_events` table records content-free attempt starts,
finishes and explicit task outcomes, bound to tenant/task/trace/call IDs. A failed
start write prevents dispatch. A failed finish write stops fallback and sequential
comparison; already-running parallel calls cannot be retrospectively unsent.
Cancellation still gets a bounded two-second audit completion attempt. A crash or
lost finish remains visible as an unfinished call. SDK transport failures do not
prove the provider did no work or incurred no charge.

```sh
go run ./cmd/model-eval -audit-db /path/to/core.db -tenant default > evaluation.json
go run . audit inference --db /path/to/core.db --tenant default --task-id TASK_ID
```

`executed` means the controller/CLI returned successfully. Only an explicit
checker records `validated_pass` or `validated_fail`. Human intervention counts
remain absent unless the caller supplies them. Task wall duration is separately
reported from summed provider latency, which can exceed wall time for concurrent
calls. Summary counters identify known usage/cache/reasoning/cost coverage; totals
sum only known observations. `complete_estimated_usd_micros` appears only when all
finished calls have an estimate and no call is unfinished. It is still an estimate,
never a billing reconciliation. Router fallback attempts are counted separately;
they are not invented provider-internal retry statistics.

Usage includes cached/read/write tokens within input and reasoning within output.
Details are optional subsets, not amounts to add again. Missing counters remain
unknown, while explicitly reported zero remains known zero. Anthropic input is
normalized from uncached + cache read + cache creation. Gemini output includes
candidate + thought tokens; unsupported tool-use accounting stays unknown. OpenAI
cached and reasoning counters are subsets of prompt and completion, respectively.
Ollama presence is read from optional counters, including its cache-read field.

OpenAI and Anthropic constructors use bounded 8 MiB responses, fixed official
base URLs, no redirects, 60-second client timeouts and no automatic SDK retries.
Gemini responses are also bounded, scoped usage capture never persists bodies,
and malformed SDK response-converter panics become sanitized failures. The current
vendored Gemini generate-content path issues one request; upload retries are not
used by this adapter. Ollama keeps its configured endpoint boundary and timeout.
The text adapters reject unsupported tools instead of silently dropping them.
Structured-output constraints are sent to providers; unsupported schema subsets
fail locally. A syntactically valid response is not a domain-quality verdict.

## Versioned estimates

No current prices are invented or fetched during inference. The trusted config's
optional `rate_cards` supplies prices in **micro-USD per million tokens**, an exact
provider/model key, revision, public HTTPS source and non-future effective date:

```json
{
  "rate_cards": [{
    "provider": "synthetic",
    "model": "fixture-model",
    "revision": "example-only-v1",
    "source": "https://example.com/pricing",
    "effective_date": "2026-01-01",
    "input_usd_micros_per_million": 1000000,
    "output_usd_micros_per_million": 2000000
  }]
}
```

Those values are illustrative, not vendor prices. Optional
`cache_read_usd_micros_per_million` and
`cache_creation_usd_micros_per_million` apply only with known matching usage.
Positive cache usage without its price, configured cache prices without usage
presence, invalid counters or overflow leave the estimate unknown. A single cache
creation price does not model mixed retention TTLs. The source/revision and copied
rate snapshot persist with each estimate. Arithmetic rounds upward once to the
next micro-USD. Service tiers, batch discounts, long-context surcharges, taxes,
provider bills and amortized local hardware/electricity are not reconciled here;
operators must select rates suitable for their actual contract/workload. Unknown
cache detail with a simple input/output rate yields an explicitly labeled standard
uncached scenario estimate, not a claim that caching did not occur.

## Context manifests

`WithTaskContext` snapshots a versioned manifest of opaque evidence IDs, SHA-256,
source and collection time, plus trusted tenant/classification/task identity and
explicit request-byte/output-token budgets. It is not an authorization source,
a retrieval engine, or a repository of prompts. Invalid manifests fail before
copying oversized fields. At most 64 references and 32 KiB serialized metadata
are accepted; dispatch also bounds message/tool/stop counts. Nested scopes cannot
replace evidence or widen budgets. Controller history is bound to the manifest
hash and exact isolated runtime, in addition to tenant/classification/allowlist.

Each evaluation case uses a fresh manifest for its public synthetic fixture.
Only its digest enters the durable accounting event. Stable controller system
prefixes and bounded recent history permit provider-native prefix reuse without
creating cross-tenant caches or enabling new retention settings. Ephemeral history
remains capped at 21 messages/64 KiB with 16 KiB per message.

See [evaluation and local ranking](../../cmd/model-eval/README.md) and
[enforced isolation](ISOLATED_RUNTIME.md). The registry uses exact-suite pass rates
and observed latency under explicit eligibility; it does not invent dollar-based
rankings or automatically change provider defaults.

Primary semantics checked September 9, 2026 UTC:

- [OpenAI chat completion usage](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create)
- [Anthropic prompt cache accounting](https://platform.claude.com/docs/en/build-with-claude/prompt-caching)
- [Anthropic structured outputs](https://platform.claude.com/docs/en/build-with-claude/structured-outputs)
- [Gemini generate-content schema and usage](https://ai.google.dev/api/generate-content)
- [Ollama chat counters and format](https://docs.ollama.com/api/chat)
