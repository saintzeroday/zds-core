# Shadow Builder Governance

Discovers, maps, and governs **Shadow Builders** — employees who build apps
(vibe-coded or not) wired to production systems and shipped without IT in the
loop. Three discovery sources feed one unified, continuously-updated view; a
governance/intake workflow covers what no scanner can reach.

This is the ZDS Core flagship Map-phase deliverable and powers the Shadow AI tile
on the governance dashboard. It is distinct from `shadowai/`, which catalogs
commercial AI tools (ChatGPT, Ollama). The backbone is the four moves:
**discover → map → establish a sanctioned path → make it continuous.**

## Architecture — the shared spine comes first

```
                 ┌──────────────────────────────────────────┐
  external scan ─┤                                          │
  endpoint agent ┤──►  ShadowApp  ──►  Correlate / Merge ──► │ unified view + rollups
  human intake  ─┤   (one model)     (dedup across sources)  │  + audit report
                 └──────────────────────────────────────────┘
                         risk model (config-driven)
                         diff (new/changed/resolved + drift)
                         lifecycle (new..decommissioned)
```

Everything writes the **same** `ShadowApp`. Records about the same real app share
a `CorrelationID` and collapse to one logical row.

## Files

| File | Responsibility |
|------|----------------|
| `types.go` | Canonical `ShadowApp`, constants, `CredentialFingerprint`, `ConnectedSystem` |
| `redact.go` | `Redact` — the single chokepoint; secrets → fingerprints, never raw |
| `risk.go` | `RiskWeights` config-driven scoring (`Score`) |
| `correlate.go` | `Correlate` (union-find across sources) + `Merge` (worst-case unify) |
| `diff.go` | `Diff` run-over-run (new/changed/resolved) + drift events |
| `governance.go` | `SanctionedPath` registry + `EvaluateSanction` |
| `external.go` / `assess.go` | Source A: perimeter scan (non-exploitative HTTP GET) |
| `endpoint.go` | Source B core: scan user-writable dirs for self-built apps |
| `intake.go` | Source C: builder self-report → `ShadowApp` |
| `view.go` | `UnifiedView` + `ComputeRollups` |
| `scheduler.go` | Continuous discovery loop |

## Hard invariants

1. **Authorization/consent** — `Scope.Authorize()` (external) and
   `EndpointConfig.Consented` (endpoint) refuse to run out of scope. Kill switch
   and do-not-scan lists are honored.
2. **Non-exploitative** — external discovery only issues read-only HTTP GETs; it
   never authenticates, bypasses controls, or touches data.
3. **Redaction at source** — credentials are reduced to `CredentialFingerprint`
   (type, last 4, SHA-256) by `Redact` before anything is stored or transmitted.
   No discovered data leaves a host.
4. **RBAC** — reads are row-level (builders see their own; reviewers see all);
   scope-defining and state-changing actions require the analyst role.
5. **Config-driven risk** — `RiskWeights` ship as code defaults with a per-tenant
   override row; the binary stays self-contained.

## Wiring the endpoint slice

```go
cfg := shadowbuilder.EndpointConfig{Consented: true} // roots default to user dirs
agent.RegisterCollector(agent.NewShadowBuilderCollector(cfg, 6*time.Hour))
// collector emits one event per app; the server upserts via POST /ingest
```
