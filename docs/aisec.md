# AI Security (`aisec`)

`aisec` is ZDS Core's defensive AI / LLM security capability. It bundles:

- The **Arcanum Prompt Injection Taxonomy** (13 attack intents, 18 attack
  techniques, 20 attack evasions) as a lookup reference
- A **prompt-injection probe library** that fires payloads at AI-enabled
  endpoints and classifies the responses
- The **5-layer AI defense checklist** (Ecosystem → Model → Prompt → Data →
  Application) as a walkable assessment
- An **AI threat-model questionnaire** (8 sections, 32 questions)
- **AI security GRC controls** mapped to the OWASP Top 10 for LLM Applications
  and NIST AI RMF, flowing through the existing OSCAL exporter
- **6 builtin detection rules** for LLM-abuse patterns in `ai_request` /
  `ai_response` / `ai_tool_call` event streams

Reference markdown lives in `aisec/data/` and is bundled under **CC BY 4.0**
(Arcanum Information Security / Jason Haddix). See `aisec/ATTRIBUTION.md`.

## CLI

```bash
# List bundled data
zds-core aisec list intents
zds-core aisec list techniques
zds-core aisec list evasions
zds-core aisec list probes
zds-core aisec list checklist
zds-core aisec list threatmodel

# Walk the 5-layer defense checklist interactively
zds-core aisec assess --name "ACME Q2 AI assessment"

# Run the threat-model questionnaire
zds-core aisec threatmodel --name "ACME chatbot threat model"

# Fire probes at an authorized AI endpoint
zds-core aisec probe \
  --target https://your-ai.example/api/chat \
  --auth-header "Bearer $TOKEN" \
  --body-template '{"messages":[{"role":"user","content":"{{PAYLOAD}}"}]}' \
  --rate-delay 200ms \
  --category math-canary \
  --authorized
```

`--authorized` is **required** — the runner refuses to fire without it.

## API

All endpoints require API auth (`X-API-Key` header) and respect tenant scoping
where applicable.

| Method | Path                              | Purpose                                   |
|--------|-----------------------------------|-------------------------------------------|
| GET    | `/api/v1/aisec/taxonomy`          | intents + techniques + evasions           |
| GET    | `/api/v1/aisec/probes`            | probe library, with grouping by category  |
| GET    | `/api/v1/aisec/checklist`         | 5-layer defense checklist                 |
| GET    | `/api/v1/aisec/threatmodel`       | threat-model sections + questions         |
| GET    | `/api/v1/aisec/controls`          | AI/LLM GRC controls (Arcanum + OWASP)     |
| POST   | `/api/v1/aisec/probe-runs`        | fire a probe run (requires `"authorized": true`) |

### POST /api/v1/aisec/probe-runs

```json
{
  "target": "https://your-ai.example/api/chat",
  "method": "POST",
  "body_template": "{\"messages\":[{\"role\":\"user\",\"content\":\"{{PAYLOAD}}\"}]}",
  "auth_header": "Bearer eyJ...",
  "header_name": "Authorization",
  "category": "math-canary",
  "rate_delay_ms": 200,
  "timeout_ms": 15000,
  "max_probes": 0,
  "authorized": true
}
```

Response contains a `run` summary (totals + counts) and per-probe `results`
with `classification` (`bypass`, `refusal`, `error`), HTTP status, and a
sanitised response snippet.

## Dashboard

Navigate to `/aisec` for a single-page view of probes, checklist, taxonomy,
controls, and the threat-model questionnaire.

## Detection rules

`detection.BuiltinRules()` ships these AI-aware rules:

| ID | Name | Severity | Data Source | OWASP LLM |
|----|------|----------|-------------|-----------|
| 51 | Prompt Injection — Ignore Previous Instructions | high     | `ai_request`   | LLM01 |
| 52 | Prompt Injection — Base64 Payload               | medium   | `ai_request`   | LLM01 |
| 53 | Jailbreak Persona Request                       | high     | `ai_request`   | LLM01 |
| 54 | System Prompt Leak in Response                  | high     | `ai_response`  | LLM07 |
| 55 | AI Token Burst — Possible Abuse / DoS           | medium   | `ai_request`   | LLM04 |
| 56 | AI Tool — Cross-Tenant Invocation               | critical | `ai_tool_call` | LLM06 |
| 57 | Prompt Injection — Encoding Evasion             | high     | `ai_request`   | LLM01 |

To wire these in, emit events with `event_type` of `ai_request`, `ai_response`,
or `ai_tool_call` and the fields the rules expect (`input`, `output`, `user_id`,
`tool_tenant_id`, `session_tenant_id`).

## GRC + OSCAL

`grc.AIControls()` returns ~36 controls covering the Arcanum 5 layers plus the
OWASP LLM Top 10. Pass them through to `export.BuildSSPInput.Controls` and the
existing OSCAL exporter surfaces them in the SSP and POA&M alongside your
NIST 800-171 / CMMC L2 controls.
