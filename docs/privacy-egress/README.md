# Bounded application egress adapter

`pkg/egress` translates a trusted application's classification/destination
requirements and endpoint evidence into Core's existing provider allowlist. It
is a local, deterministic library candidate, with synthetic tests only. No Core
caller is wired to it. It does not send data, invoke providers, inspect a network,
or intercept browser, email, MCP, CLI, RAG, or agent traffic.

## Reuse and ownership

The September 23 `canonical-primitives.md` and `audit/TASK-0001/core-reconciliation.md`
identify Core routing policy and credential detection as the reuse boundaries.
Those reports describe Shroud's surveillance indicators/scoring/traffic shaping,
and distinguish Agentguard's browser bot detection from egress protection.
`audit/TASK-0003/REPORT.md` identifies PromptGuard as injection defense, not a
reversible privacy vault. These are inspected audit findings, not fresh live
verification of those products or an exhaustive claim that no other code exists.

Project Graph `before-build 'privacy egress'` was run before implementation. It
reported `wait` for this assigned TASK-0040 and its own held egress/Policy locks,
plus the already documented gateway gap. The current assignment explicitly
authorizes this adapter; the graph does not authorize work or release locks.
Its catalog's `pkg/shadowbuilder` path is stale: the actual reusable package is
`shadowbuilder/`. No central catalog/state was edited.

| Requirement | Existing implementation reused | Adapter behavior |
| --- | --- | --- |
| Provider eligibility | `pkg/modelrouter/policy.go` | Applies `WithProviderAllowlist`; checks effective eligibility with `ProviderAllowed` |
| Classification identity | `pkg/modelrouter/classification.go` | Uses existing type and `WithClassification`, preserving nested classification restrictions |
| Credential detection | `shadowbuilder/redact.go` | Calls `Redact` with a fixed source label; discards all fingerprint data |
| Text suppression | `pkg/execution/evidence.go`, `safeText` | Same whole-string suppression on a detector match; execution's helper is private and unchanged |
| Audit destination | Existing application recorder/store | Caller may record returned bounded `Decision`; adapter has no logging or persistence |

No engine, vault, tokenizer, router, proxy, agent framework, database or global
schema was introduced. Existing modelrouter, execution, store, model, chain,
Proof, and Shadow Builder sources are unchanged by this task. The incoming
candidate includes accepted migration coexistence changes and preserved dirty
source; those changes are not part of this adapter's diff.

## Caller contract

1. Trusted application code resolves classification for the **whole** request,
   including history, retrieval and attachments. Resolve the destination ID,
   policy, consent and evidence outside model proposals or unvalidated user data.
   A model's suggested classification, provider or claim of consent is not authority.
2. Supply a `Policy` entry for that exact Core classification and destination.
   Each provider name maps to an expected endpoint/configuration binding ID.
   Nil/empty provider maps deny all; absent classifications/destinations deny.
   There are no defaults, wildcard matching or automatic downgrades.
3. Supply trusted evidence for each candidate provider. Verification and exact,
   nonempty binding equality are always required. Locality, independently
   enforced offline isolation, retention and consent are additionally required
   when the matching entry says so. Provider names such as `ollama`, localhost
   addresses, or booleans copied from model output do not prove these properties.
4. Call `Apply` with the enclosing task context. Handle `ErrDenied` and pass the
   **returned context** to all subsequent router operations. Every error returns
   deny-all. Legacy omitted allowlists still mean unrestricted configured
   providers in modelrouter; this adapter always installs an explicit list.
   Nested scopes only narrow. An allowed count is eligibility, not dispatch,
   endpoint verification, authorization for tools, or proof of successful egress.
5. Keep policy and endpoint configuration/evidence fixed through dispatch.
   Binding IDs must cover the actual provider instance, model/runtime settings,
   endpoint and relevant isolation/retention configuration. Reverify/reapply
   after changes or revocation. Caller owns provenance, expiry, tenant/principal,
   purpose and consent validation; this library cannot authenticate its caller.
   Do not reuse a returned context for another request or tenant.
6. Record only `Decision` (fixed reason and count) plus independently validated
   task/trace identifiers in the existing audit mechanism. The adapter does not
   echo labels, endpoint IDs, provider names, text, fingerprints or input errors.
   **Do not log policy, metadata, evidence, returned context, or redacted text.**
   Context retains the parent's values; these are not audit metadata.

Maps are read only during a call and not retained. Do not mutate them concurrently
with `Apply`; concurrent read-only calls are tested. The resulting allowlist is
a snapshot, so later edits do not retroactively revoke an existing context.
Cancellation, deadlines and parent trace values remain attached. Cancellation
is enforced by the existing router, not counted as a new egress policy decision.

Core's ordinary `WithClassification` still rejects `RESTRICTED` and
`OFFLINE_ONLY`, including when this adapter receives positive evidence flags.
This adapter does not create or bind Core's isolated-runtime capability. A
trusted offline requirement for a supported class only filters supplied evidence;
it does not establish network isolation. Actual isolated-runtime integration
remains outside this task.

The allowlist is provider-name based. It cannot distinguish two endpoint
instances registered under the same name, bind a payload to a decision, prevent
endpoint replacement, or intercept a caller that bypasses the router or discards
the context. The application must prevent those cases before adopting this API.

## Redaction coverage and gaps

`RedactText` suppresses the **whole string** when `shadowbuilder.Redact` finds a
supported credential shape. It deliberately returns no hashes, last four
characters, source labels or token mappings. It is independent of `Apply`:
suppression does not change classification, consent or provider eligibility.
Callers must separately decide whether unmatched text is appropriate to send.

Current detector patterns cover AWS access-key shapes and labeled secret keys,
GitHub/Slack/Google key shapes, the existing OpenAI/Anthropic key regex shapes,
labeled Salesforce tokens, private-key headers, JWT shapes and labeled generic
secrets of the supported lengths/characters. These names describe **regex
patterns**, not current vendor key-format completeness or credential validity.
No vendor adapter or provider API is changed here.

Unmatched text is returned unchanged. Synthetic tests deliberately demonstrate
that PII (names, email and SSN-shaped text), short passwords and encoded secrets
survive. Unsupported key formats, obfuscation, contextual secrets and sensitive
attachments may also survive. Regex sanitization does not prove privacy.
There is no reversible restoration, secure memory erasure, encrypted token vault,
attachment processing, universal PII detector, traffic interception or external
privacy gateway. No data was transmitted to test these gaps.

## Validation and remaining adoption work

Focused `go test`, `go vet`, and race checks use vendored offline dependencies,
`GOMAXPROCS=2` and `-p=2`. Tests discriminate allow/deny, explicit empty versus
omitted allowlists, nested narrowing/reclassification, absent/unknown metadata,
endpoint mismatches and false locality, consent/retention/offline requirements,
fixed decision/error metadata, input immutability, context propagation,
concurrent reads and actual detector behavior/gaps. Only `pkg/egress` tests run;
dependencies are compiled but their test suites and provider calls are not run.

Exact commands, exits, hashes, incoming-candidate diff, preservation comparison
and any failures are in the assigned TASK-0040 run's `HANDOFF.md` and evidence
files. Parent review/acceptance remains outstanding. Future integration needs
an authorized caller, trustworthy evidence acquisition and configuration binding,
request-scoped consent, payload/history handling, audit wiring and end-to-end
dispatch tests. None is claimed complete by this library candidate.
