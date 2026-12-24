# Optional xAI research adapter

Session 05, September 16, 2026. Requirements GROK-ADAPTER-001,
GROK-POLICY-001 and GROK-EVIDENCE-001. Implementation of the
[Session 03 research contract](../core-contracts/RESEARCH_CONTRACT.md), owned by
Core's existing `pkg/modelrouter`. Local deterministic verification only;
**no live xAI request, credential inspection, or quality evaluation**.

## Entry and policy

[NewXAIProvider](../../pkg/modelrouter/xai.go) is inert when configuration is
omitted or disabled. Enabled construction requires an explicit model, fixed
endpoint, environment-variable reference, and one or both native search tools.
It performs no I/O. It is not registered by DefaultConfig, repair, chat,
evaluation, fallback or any private-repository worker.

A trusted application can explicitly register this Provider on its existing
Router and call [Router.CompleteResearch](../../pkg/modelrouter/research.go).
The entry requires a PUBLIC classification with an intersected xAI allowlist,
opaque tenant/task/trace identifiers, valid TaskContextManifest, output budget
and configured InferenceRecorder. It delegates to Router.Complete, including its
prompt scanner. The selected recorder stays fixed for the complete call even if
another caller changes router configuration. A failed start prevents credential
resolution and dispatch; failed finish/task writes withhold the result.

Classification is a trusted caller assertion, not proof that arbitrary text is
public. Input selection/redaction and tenant authorization remain the caller's
responsibility; this adapter does not provide general secret detection.

INTERNAL, CONFIDENTIAL, CUSTOMER, RESTRICTED and OFFLINE_ONLY are denied even if
an operator includes xAI in their generic classification policy. Existing
isolated-process eligibility is unchanged. Direct provider, ordinary completion,
comparison and generic fallback cannot bypass the research entry. Denials happen
before configurable scanners, credentials and transport. Other eligible generic
fallback destinations keep the original classification and manifest.

Native research has no fallback. A completion-only provider returns
`ErrResearchUnavailable` before dispatch. No changes to other providers, store
schema, catalog, default routing, CLI commands or hosted endpoints are required.
The only additive completion field is `research,omitempty`; older responses keep
it absent. As with Core's existing provider interface, operator-owned Go code
and credential resolvers are trusted; this is not an OS security sandbox.

## Verified provider surface

Official documents were consulted September 16, 2026; these establish an API
mapping, not observed provider conformance:

- [Responses REST reference](https://docs.x.ai/developers/rest-api-reference/inference/responses)
  (page updated September 14): POST `https://api.x.ai/v1/responses`, request model,
  text input, output limit and storage/stream flags; response object/status,
  model, Unix-second creation time, output and token usage details. Its POST
  example uses current input/output token names; an older retrieval example
  uses a different usage shape. That older shape is not guessed into totals.
- [API parameter mapping](https://docs.x.ai/developers/model-capabilities/text/comparison)
  explicitly maps the output-token limit to `max_output_tokens`.
- [Web Search](https://docs.x.ai/developers/tools/web-search) and
  [X Search](https://docs.x.ai/developers/tools/x-search) (X page updated September 7):
  native `web_search` and `x_search` on Responses, with `grok-4.6` examples.
  The adapter supports exactly that configured model; a provider-reported
  resolved model is preserved separately in CompletionResponse.Model.
- [Citations](https://docs.x.ai/developers/tools/citations): native output-text
  annotations carry URL/title and optional character offsets. Model-authored
  links and date strings are not promoted into native metadata.
- [Tool usage](https://docs.x.ai/developers/tools/tool-usage-details)
  (updated May 27): native output types distinguish Web/X search from client
  function calls. Tool charges differ from token accounting, and turn counts
  are not individual tool-call caps. No monetary conversion is implemented.

Uses installed Go 1.26.8 and standard-library HTTP/JSON. Existing vendored
OpenAI SDK 1.12.0 is unchanged; its generic completion adapter is not used as
native search. No new dependencies or vendor changes.

Supported v1 response shape: successful `response`, at least one completed
requested `web_search_call` or `x_search_call`, and exactly one completed
assistant message containing one `output_text` block. Reasoning output is
ignored and never retained. Missing citations are allowed with non-exhaustive,
unverified coverage. Native tool availability does not prove a tool was used;
absence of a completed search record returns unavailable.

Returned client functions, code, MCP, file/collection tools, unknown output or
annotation variants, multiple final messages, incomplete/refusal responses,
ambiguous JSON and unsafe links are rejected. Search filters, images/video,
streaming, continuations, async jobs, assertion extraction and source-page
fetching are outside this adapter. Provider-managed search results remain data;
no returned tool is executed on the host.

## Evidence and usage

[ResearchEvidence](../../pkg/modelrouter/research.go) is a typed supplement to the
existing CompletionResponse. The response's provider/model/content/usage and
Core task/trace/inference identity remain authoritative. All generated content
is labeled `MODEL_SYNTHESIS`, `untrusted_research`, `unverified`; task outcome is
`needs_review`, never factual `validated_pass`.

Normalized sources retain exact safe URL, optional title and native character
offsets, field path, acquisition time and unverified attribution. Dates preserve
the original representation, field and precision when supported. The currently
supported native URL annotation supplies no publication/update/observation/
retrieval date: each stays null with a reason. A date in generated prose is not
publication metadata. Response.created_at remains a separate provider time in
Unix seconds. It never substitutes for a source date or acquisition time.

The exact bounded response bytes are SHA-256 hashed. Raw bodies are not retained
by the adapter; original-source hashes are unknown because sources were not
fetched. Source rights remain unknown/not authorized for redistribution. Safe
links are references, not permission to fetch them. Consumers must escape
content/titles/URLs when rendering. No research output can authorize a grant,
change classification, approve catalog content, create a finding or run tools.
Assertions remain empty: no guessed claim/source associations.

Complete native token totals use Core Usage; omitted/partial/legacy totals yield
Reported=false, not estimates. Optional cache/reasoning details remain nullable.
Malformed counters are rejected. Reported native tool/source counts and raw cost
ticks are retained with provider provenance. Total monetary cost stays unknown,
including when a token-only rate card is configured. Audit records carry only
identifiers, manifest digest, timings, usage and sanitized error category.
Research content is not stored in ordinary telemetry.

A caller choosing artifact custody must save CompletionResponse together with
the exact selected manifest and its digest in a permitted bounded location.
This adapter adds no automatic content store or tenant-shared archive.

## Bounds and error behavior

- Request content: existing manifest limits, at most 256 KiB, 64 messages,
  64 evidence references, 32 KiB manifest and 8192 output tokens. The caller's
  manifest can narrow these. User/system/assistant text only; function tools,
  JSON schema, stop sequences and nonzero temperature are unsupported.
- One HTTP POST, 30-second default timeout, configurable up to 60 seconds;
  caller deadline/cancellation can be shorter. No retries, redirects, cookies,
  environment proxy, compressed responses, pagination or streaming. Endpoint
  authority is fixed; transport replacement exists only inside package tests.
- Responses: 8 MiB maximum before JSON decoding, depth 32 with duplicate and
  case-fold duplicate key rejection, at most 128 native output items.
- Normalized response: 256 KiB including identifiers and latency, content 64 KiB,
  64 sources/assertions, 16 links/assertion, 4096 bytes/assertion, 2048 bytes/URL,
  512 bytes/title or attribution, 256 bytes/scalar and 8 KiB limitations.
- Disabled, unavailable credentials, HTTP/rate-limit/transport failure, oversize,
  invalid schema and unsupported native capability use sanitized sentinel errors.
  Context cancellation/deadline remain discoverable with errors.Is. Provider
  error bodies and Retry-After values are never echoed or retried.

`store:false` is a requested provider setting, not proof of zero retention.
A local timeout or token limit is not a spending cap and may not stop provider
work already accepted. Billing on failed/dispatched requests remains unknown.

## Separately gated live prerequisite

Live evaluation requires a new explicit owner authorization, an approved public
query set, approved credential handling and account/data-use terms, current
model/API/retention verification, and a bounded cost plan with provider-side
spending controls or another independently verified cost boundary. Recheck
native response variants, aliases, source-date availability, tool charges and
cancellation behavior before calling the adapter production-ready. No key is
needed for the deterministic suite. This document does not enable anything.

See [verification and limitations](../validation/xai-research-2026-09-16/README.md).
