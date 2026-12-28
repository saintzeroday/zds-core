# ZDS Core — Architecture

A new-engineer orientation to the codebase: what the pieces are, how they fit
together, and where to look when something breaks. Pair this with the package doc
comments (`go doc ./<pkg>`) for detail. For coding rules see `AGENTS.md`; for
vulnerability reporting see `SECURITY.md`.

ZDS Core is a single self-contained Go binary (`zds-core`) — a security platform
that discovers assets, scans them, manages vulnerabilities, runs detection/IR,
and governs endpoints through an outbound-only agent (the RMM model). SQLite is
the only datastore (WAL mode, versioned migrations). There is also a separate
agent binary (`cmd/zds-agent`).

## 30-second mental model

```
        CLI (cmd/, Cobra)                         Endpoints (cmd/zds-agent)
              │                                          │  outbound WSS only
              ▼                                          ▼
   ┌──────────────────────┐   serve   ┌─────────────────────────────────────┐
   │  scan pipeline        │──────────▶│  api/  REST server (:8443)          │
   │  scanner/ easm/       │           │   ├─ middleware (auth, rate limit)  │
   │  discover→scan→enrich │           │   ├─ routes_*.go  (handlers)        │
   └──────────┬───────────┘           │   ├─ agenthub  (push to agents)     │
              │                        │   ├─ remote/   (terminal relay)     │
              ▼                        │   └─ mounts web/ dashboard          │
   ┌──────────────────────┐           └───────────────┬─────────────────────┘
   │  store/  (SQLite)     │◀──────────────────────────┘
   │  model/  (structs)    │   every subsystem reads/writes here
   └──────────────────────┘
```

Everything funnels through **`store/`**. The API server (**`api/`**) is the hub:
it owns the HTTP mux, mounts the web dashboard (**`web/`**), pushes commands to
agents (**`agenthub/`** + **`remote/`**), and exposes every capability package as
routes.

## Core lifecycles (follow these to understand any flow)

- **Scan pipeline:** `discover → scan → enrich → normalize → store`. Code:
  `scanner/` (nmap discovery + port scan + WinRM enrich), results normalized to
  `model.Finding` and persisted via `store.UpsertFinding` (fingerprint dedup).
  Triggered by the CLI (`cmd/`) or async API actions (`api/routes_actions.go`,
  which return a `job_id` and run in a goroutine tracked by `api/jobs.go`).
- **API request:** `securityHeaders → maxBodySize → rateLimit → requestLogger →
  mux → requireAuth → handler` (see `api/middleware.go` and `api/server.go`
  `Start()`). Handlers live in `api/routes_*.go`, return JSON via `writeJSON`.
- **Agent C2 (RMM):** the agent (`cmd/zds-agent`) dials OUT to the server and
  holds a persistent WebSocket (`/api/v1/agents/{id}/stream`). The operator
  dispatches a task → server pushes it via `agenthub` → agent runs it locally and
  POSTs the result back. Offline fallback: the agent also polls. Live terminal:
  server brokers a session, the agent opens a PTY/ConPTY and bridges it through
  `remote/`. Trust: agent pins the server cert; optional per-agent mTLS.
- **Web page:** `web/handlers.go` renders an `embed`ed `html/template` (auto-
  escaped) from `web/templates/`; static assets (Tailwind, htmx, xterm…) are
  vendored in `web/static/` and embedded. Dashboard fetch/WS calls to `/api/v1`
  are authorized by the dashboard session cookie (the API accepts it — see the
  auth bridge in `api/middleware.go`).
- **Detection:** an event (`{event_type, ...}`) is matched against rules whose
  `DataSource` equals the event type (`detection/engine.go`). ITDR runs identity
  events through `itdr.Detector` (server holds one; wired in
  `api/routes_itdr.go`). UEBA scores observations against a baseline.

## Package map (by subsystem)

**Entry / serving**
- `cmd/` — Cobra command tree; each verb is a file. `cmd/serve.go` boots the server.
- `api/` — REST server, middleware/auth, all `/api/v1` handlers, async jobs, CA/TLS, mounts web.
- `web/` — dashboard: handlers, embedded templates + static assets, session + CSRF.

**Persistence**
- `store/` — SQLite layer; `sqlite.go` holds the DSN, connection pool, and **all migrations (V1..N)**. One file per domain (`findings.go`, `agents.go`, …).
- `model/` — plain data structs shared across packages (Finding, Asset, Agent, Vulnerability, …).

**Agent C2**
- `cmd/zds-agent/` — the endpoint agent binary (register, heartbeat, collect, task stream, terminal, TLS/pin/mTLS).
- `agent/` — shared agent protocol types + server-side collectors.
- `agenthub/` — process-wide registry of live agent push channels (`Push`, `Register`, `Online`).
- `remote/` — WebSocket relay for live terminal/desktop sessions (browser ↔ server ↔ agent).

**Scanning / discovery**
- `scanner/` — nmap discovery + port scan + WinRM enrichment; parse/run split (parsers are pure + tested).
- `easm/` — external attack surface (cert transparency, passive DNS, vibe-platform host patterns).
- `connector/` — import third-party scanner output (Nessus/Nuclei/OpenVAS) → findings.
- `enrichment/` — IOC matching + threat-intel correlation onto findings.

**Detection / incident response**
- `detection/` — YAML/struct rule engine (`builtin.go` rules, `engine.go` matcher; gated by `event_type`==`DataSource`).
- `itdr/` — identity threat detection (impossible travel, brute force, spray, priv-esc); stateful `Detector`.
- `ueba/` — user/entity behavior baselines + anomaly scoring.
- `hunting/` — threat-hunting hypotheses/query library.
- `diamond/` — Diamond Model events + activity threading.
- `incident/`, `casemgmt/`, `cirp/` — incident lifecycle, investigative cases, response-plan generation.
- `redteam/`, `edrshield/` — ATT&CK coverage / red-team posture; EDR tamper detection.

**Data ingestion / events**
- `threatintel/` — feed poller + IOC store + matching.
- `feed/` — vuln/CVE feed sources (NVD/OSV/KEV/EPSS).
- `eventbus/` — in-process pub/sub (built, **not started** by `serve`). `eventstore/` — searchable event log (FTS) and `collector/` — syslog/CEF/JSON receiver (both **not linked into any binary**). See CAPABILITIES.md for status.

**GRC / compliance / output**
- `grc/` — AI-security controls + framework crosswalk + compliance summary.
- `scuba/` — CISA SCuBA (ScubaGear/Goggles) baseline parsing.
- `export/` — CSAF advisory, CycloneDX SBOM, OSCAL compliance. `report/` — PDF/summary reports.
- `offline/` — signed evidence bundles. `integrity/` — Merkle-tree scan verification. `auditlog/` — immutable audit log.
- `chain/` — facade over **SaintChain**, the embedded immutable tamper-evidence ledger. Anchors a content HASH of audit events + scan Merkle roots so tampering with the SQLite record is detectable. Two modes: embedded Go ledger (default) or a remote **SaintChain daemon** (`--chain-endpoint`, tamper-PROOF: separate process/owner holds the key). Verify: `zds-core chain verify` / `audit-verify` / `status`.

**Cloud / network / endpoint integrations**
- `cloud/` — AWS/Azure/M365 posture. `network/` — firewall/IDS parsers. `edr/` — EDR providers (Wazuh/CrowdStrike/SentinelOne/Defender). `email/` — DMARC/SPF/DKIM. `datasec/` — FIM / data classification.

**Capabilities / platform**
- `shadowbuilder/` — Shadow Builder governance (flagship; discover→map→sanction→continuous). `shadowai/` — commercial-AI-tool governance.
- `attackpath/` — attack-path graph + tier-0 scoring. `appsec/` — SARIF/SBOM/secrets. `forensic/` — evidence hashing + YARA. `riskscore/` — composite risk scoring.
- `workflow/` — trigger→action automation. (CLI: `schedule`, `patch`, `vuln`, `eol`.) `topology/` — network topology. `portal/` — client portal.
- `notify/` — Slack/webhook alerts. `integration/` — Jira/Slack. `vault/` — credential retrieval (env/CyberArk/HashiCorp). `update/` — Ed25519-signed updates.
- `auth/` — password hashing, JWT, user/session types. `config/` — config loading. `backup/` — evidence backup. `aisec/` — LLM prompt-injection assessment.
- `module/` — **product catalog** (which dashboard capabilities exist + which are core vs. toggleable add-ons). Drives per-customer enable/disable: `store.tenant_modules` holds entitlements, `web.hasModule` hides disabled nav, `requireWebAuth` + `ProductForPath` 404 disabled routes, and the Settings → Products panel toggles them.

## Local bounded repair coordinator

`pkg/repair` combines modelrouter proposals, store-backed repair transitions and
fresh `pkg/execution` environments. The command entry is `zds-core repair`.
SQLite migration 36 uses the existing Core DB. Cases are scored outside the
candidate; only source and the current input enter its offline environment.
This first adapter is for bounded text source with JSON stdin/stdout, not arbitrary
repository build tests. No existing endpoint/scanner workflow is rerouted.
See [the integration contract](docs/repair-integration.md). The general workflow
approval/resume stubs are not relied on for repair continuation.

## AI execution boundary — observed September 9, 2026 UTC

`pkg/modelrouter` owns provider adapters, model lookup, fallback chains, scoped
context, durable accounting interfaces and the conversational controller. Its
executable callers are `cmd/agent-chat`, `cmd/model-test`, and `cmd/model-eval`.
Classifier bridge types exist; no production classifier/API AI service was added.
`aisec/` assesses AI targets rather than executing Core's inference tasks.

Direct, comparison and fallback calls share deterministic provider/classification,
context-budget, cancellation and scanner checks. Nested policy cannot widen
permissions. Ordinary classification rejects restricted/offline execution; the
explicit isolated-process capability binds the exact CPU runtime instance and
enforces Linux namespaces, no host network/home, read-only model/runtime mounts,
resource limits and bounded JSON IPC. Its real synthetic subprocess tests prove
that boundary; they do not validate a language model. The runtime has no privileged
tool execution loop, GPU provisioning or unsandboxed fallback.

Controller context is bounded, ephemeral and bound to tenant, classification,
provider policy, manifest digest and isolated runtime. Evaluation tasks attach
bounded evidence manifests and record exact fixture/schema hashes. Optional CLI
`-audit-db` reuses Core's existing append-only `audit_events`; absence is explicitly
ephemeral. Start/finish/outcome events contain identifiers, normalized optional
usage, versioned operator cost estimates and timing, never prompt/response bodies.
Failed accounting prevents dispatch or stops further sequential attempts. Task
wall time and summed provider latency are distinct; unknown cost is not free.

Eight synthetic cases exercise actual intent parsing and security-evidence
checks. Scripted mode proves the harness only. The bounded local report registry
can recommend eligible models from matching actual-provider observations using
explicit pass/repetition/age thresholds; it does not call providers or change
configuration. No live quality ranking or billing result has been invented.

See [accounting/context contracts](pkg/modelrouter/ACCOUNTING.md),
[isolated runtime](pkg/modelrouter/ISOLATED_RUNTIME.md), and
[evaluation/registry](cmd/model-eval/README.md). Further dynamic quality/cost routing,
batch queues, serving benchmarks and GPU infrastructure require actual workload
and outcome evidence. Contractual retention and real endpoint/model eligibility
still require operator evidence; provider names do not establish them.

M365 assessment uses verified Graph normalization plus explicit offline management
exports. Missing or unsupported evidence remains not_assessed. SQLite migration35
preserves evidence source and collection time separately from scan time, without
changing legacy check-result JSON arrays. See [import contract](scanner/cloud/EVIDENCE_IMPORT.md).
The existing layer hierarchy, self-contained Core and SQLite remain unchanged.

## Key seams & gotchas (the non-obvious wiring)

- **Routes are registered in TWO places.** `api/server.go` `registerRoutes()` defines `/api/v1/*`, and `mountWeb()` HAND-MOUNTS each web route (`/edr/agents/dispatch`, etc.) onto the API mux. **Add a new web route in both the web package AND the `mountWeb` mount list, or it 404s.**
- **Build the binary, not just the packages.** `go build ./...` compiles packages; it does NOT produce the `zds-core` binary. Use `go build -o zds-core .`. A stale binary is the #1 "my change didn't take" cause (e.g. migration not applied).
- **Auth bridge.** The API's `requireAuth` accepts the dashboard's `zds_web_session` cookie as an admin principal (so the browser UI can call `/api/v1`). API key / web session = full admin (no multi-user store yet). See `api/middleware.go`.
- **Single operator, many customers.** One install can host many customers (tenants); the operator (admin) picks the active customer and switches between them. Clients never log in. The API key is the operator credential, NOT a tenant boundary — isolation is enforced per query (read side) and per enroll-secret + mTLS cert (agent write side).
- **Agent push vs poll.** Real-time dispatch goes through `agenthub.Push` (in-memory; only works if the agent's stream is connected). The DB task queue + agent poll is the offline fallback. A long-lived WS isn't logged until it closes (don't read "no stream line" as "not connected").
- **Migrations** are append-only, idempotent, and each runs in its own transaction (`store/sqlite.go`). Bump the schema-version test when you add one.
- **Fingerprint dedup:** `SHA256("scanner|asset_id|location|primary_identifier")`; `UpsertFinding` is serialized by an in-process mutex to avoid a double-insert race.
- **Tenant isolation (airtight, both directions).** Read side: the operator's selected customer lives in the web session (`web.currentTenant`) / API request context (`api.tenantID(r)`, set by `resolveTenant` from the session cookie or `X-Tenant-ID` admin header); it defaults to tenant 1, so single-install is unchanged. EVERY per-tenant store accessor is scoped `AND tenant_id = ?` — a foreign/guessed id returns nil/no-op (`store/isolation_test.go` proves it across domains; `api.TestEndToEndTenantIsolation` proves it over HTTP). **Gotcha:** operator-facing agent endpoints (`api/routes_agents.go`) must gate via `agentInTenant` (agent tables key off the agent's tenant, not their own column); a handler that takes a client id must scope it. Write side: agents enroll with a per-tenant `enroll_secret` (migration V33; an agent only joins the customer it was issued) and every ingest call binds the body `agent_id` to the mTLS cert CN (`agentCertMatches`) — so an agent can't report as another agent/tenant. **Requires mTLS ON** (`serve --ca …`); with it off, the cert binding is a passthrough.
- **Per-tenant products.** Add-on entitlements are cached per tenant (`web/modules.go` `hasModuleForTenant`); the nav, the route gate, and the Settings → Products toggle all key off the *current* customer. `Server.render` clones each page template and rebinds the `hasModule`/`tenantList`/`currentTenantID`/`csrf` funcs to the request's tenant (`web/templates.go` `tenantTemplate`).

## Where to look when X breaks

| Symptom | Start here |
|---|---|
| A web page 404s / route not found | `api/server.go` `mountWeb()` — is the route hand-mounted? + the web handler registration |
| "My code change didn't take" / schema stuck | rebuild `go build -o zds-core .` (stale binary); check `store/sqlite.go` migrations |
| API returns 401/403 | `api/middleware.go` `requireAuth`/`requireRole`; API key (`ZDS_API_KEY`) or session cookie |
| Agent not receiving commands | `agenthub` (is it `Online`?), `api/routes_agents.go` stream handler, agent `cmd/zds-agent/stream.go` |
| Live terminal won't open | `remote/` relay, `api/routes_remote.go`, agent `terminal_unix.go`/`terminal_windows.go`; TLS pin/cert |
| Detection rule never fires | event needs `event_type` == a rule's `DataSource` (`detection/engine.go`); `detection eval` warns if missing |
| ITDR/UEBA produces no alerts | needs an event stream; ITDR detector is wired in `api/routes_itdr.go` (`RecordEvent`) |
| Scan finds nothing / errors | `scanner/` (nmap/winrm invocation + parsers), `api/routes_actions.go` job goroutine |
| Vuln/CVE data missing | `feed/` sources + `store/vulnerabilities.go`; `vuln sync` populates the table |
| Export (CSAF/SBOM) empty | `export/`; CSAF needs findings carrying a `cve_id` (run a scan/import first) |
| Dashboard styling broken | `web/static/tailwind.css` (regenerate via the command in `web/tailwind.config.js`) |
| Background work stuck | `api/jobs.go` (JobTracker), `threatintel` poller (the `eventbus` is not started) |
| A product is missing/extra in the dashboard | `module/catalog.go` (catalog + core flag), `store.tenant_modules` (per-tenant entitlements), Settings → Products toggle; nav guard `web.hasModuleForTenant`, route guard `requireWebAuth`+`ProductForPath` |
| Wrong customer's data shows / switcher not working | `web.currentTenant` + session `tenantID` (set by `handleSwitchTenant`); API `tenantID(r)`/`resolveTenant` (`api/middleware.go`); Customers page `/tenants` (`web.handleTenants`) |
| Agent can't enroll into a customer | per-tenant `enroll_secret` (`store/tenants.go`, migration V33) must match the agent's `-enroll-secret`; rotate via the Customers page "new token". Cross-tenant agent access denied → check `agentInTenant` |
| Tamper-evidence ledger / `chain verify` fails | `chain/` facade + SaintChain (`../agentic-ai-linux/saintchain`); ledger dir `<db>/zds-chain`; seams in `auditlog`/`store.SetScanMerkleRoot` |

## Build / test / run

```bash
go build -o zds-core .            # build the binary (NOT just ./...)
go vet ./...                      # vet
go test ./... -count=1            # all tests
./zds-core serve --tls --api-key $KEY   # run the server + dashboard (prefer ZDS_API_KEY env)
```

## Conventions (see CLAUDE.md for the full list)
- Go style: lowercase error strings, table-driven tests, stdlib only (no assertion libs).
- Context-aware scanning: "internal" vs "external"; assets unique by (context, ip).
- Comments explain **why**, not what. Package docs + exported-symbol godoc + seam comments.

## Symbol-loader dependency boundary (September 2026)

Memory-image ISF loading retains the existing XZ decoder and JSON model. The
loader bounds encoded/decoded bytes to 256 MiB and opts into a local 64 MiB XZ
dictionary-capacity ceiling. This checks actual block allocation and propagates
across concatenated streams; no parallel decompression service or custom
container parser was introduced. See `vendor-patches/README.md` for the preserved
patch and re-vendoring checks. Total process memory/CPU and real-image coverage
remain separate validation requirements.

The repair router also supports explicitly configured, signed-in Claude and Codex
CLI text providers. These bounded Linux adapters retain the same policy and
inference ledger; they introduce no service or separate execution plane.
See [CLI provider boundaries](pkg/modelrouter/CLI_PROVIDERS.md).
