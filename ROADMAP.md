# ZDS Core — Roadmap

> Future direction. Nothing here is current state — see `PROGRESS.md` for what exists, `CURRENT.md` for what's active.

## Core continuation priorities — September 9, 2026 UTC

Implemented locally: reviewed security/dependency fixes; complete Graph and offline
management normalization contracts; durable inference accounting in the audit
store; versioned optional usage/cost data; task evidence manifests; representative
synthetic evaluation and report-based model recommendations; enforced isolated
CPU process runtime; CLI/store integration with honest incomplete outcomes.

Next work requires evidence or authorization, not another unmeasured architecture:

1. Obtain operator-approved model/runtime and live provider configuration; run the
   existing versioned suite with repetitions. Scripted and synthetic HTTP tests
   establish harness/adapter behavior, not model quality. Reconcile rate estimates
   with actual usage/bills before cost-based routing or service-tier decisions.
2. Run existing M365 import against approved representative management exports and
   Graph collection against an authorized tenant. Resolve unsupported policy
   scope only from actual evidence; do not convert not_assessed into pass.
3. Complete authenticated WinRM/LDAP and native Windows execution on the existing
   local DC01/WS02 lab after the pending credential approval. Live discovery,
   service scanning, repeat identities, reporting and API serving are verified.
   Address unsupported AD mappings from verified collection contracts (see
   scanner/AD_COVERAGE.md); do not count unknown checks as passes. Validate memory
   analysis on authorized representative Windows captures separately. Preserve
   the documented XZ dictionary-ceiling vendor extension.
4. Keep dependency evidence current. OTel advisory update is applied; prior four-
   platform offline scans found no reachable/imported-package vulnerabilities.
   Module-only SSH/OpenPGP/DNS advisories remain tracked. Broader dependency
   updates need actual imported exposure and reproducible private-module sources.
5. Use measured workload demand before dynamic cost routing, bulk/batch queues,
   production local-model serving benchmarks or GPU infrastructure. No new
   top-level plane/service/DB is justified by the current evidence.
6. Preserve competing branches and local originals. Pushes, merges, deployment,
   production/cloud/customer changes and credentials require explicit approval.

The historical roadmap below is preserved. Its task list is not authorization
to provision infrastructure or repeat completed work.

---

## Product Completion — Built but Unwired

Code audit 2026-09-26/27 (branch `stabilize/2026-09-27`). Each item is real
code with tests but no production entry point, or only part of it is
connected. None of it is dead code. Status definitions are in CAPABILITIES.md.

| Capability | Code exists | Tests | Production wiring today | Security blockers | Next step |
|---|---|---|---|---|---|
| EDR Shield detection (`edrshield`) | 12 rules, baselines, canaries, fleet status | 22 unit tests, one per rule | Events stored, LOLDrivers sync; rules never run | None found | Call `Detector.RecordEvent` in `handleIngestShieldEvent`, persist via `InsertShieldAlert`, load LOLDrivers at start |
| Agent continuous telemetry (`agent` collectors) | FIM, process, netconn, Shadow Builder collectors, registry | 23 tests (fake readers, temp-dir FIM) | `zds-agent` uses its own one-shot collectors | Agent must send over its per-agent token | Register collectors in `cmd/zds-agent`, add a server ingest route and storage |
| Workflow real executors (`workflow`) | Slack, Jira, EDR isolate, patch deploy, SSRF-guarded webhook, run scan | Unit tests with fakes | Production steps are simulated (no registry set) | Isolation and approval gating for destructive actions | Set `DefaultRegistry` in `serve` behind per-action approval |
| Event bus (`eventbus`) | Workers, publish/subscribe | 8 tests | Linked, never started | None | `eventbus.New` in `serve`; publish from scan/finding/alert paths |
| Notifications (`notify`) | Email notifier, rule-based `Dispatch` | Unit tests | Slack and webhook only | SMTP credentials handling | Wire email + rules from config |
| Multi-user auth (`auth`) | Passwords, JWT, sessions, roles | Unit tests | No user store or `AuthManager`; single shared admin key | Needs a users table, lockout, audit | Implement the store-backed `AuthManager`, then `WithAuthManager` in `serve` |
| Remote desktop / file transfer (`remote`) | Frame codec for desktop, input, file chunks | 43 codec round-trip tests | Terminal only | Agent-side capture/input is high risk; needs consent and audit | Build the agent side on `agent/capture*` and `input*` |
| GRC risk register / maturity (`grc`) | Risk math, heat map, CMMI maturity, crosswalks | 17 tests | Crosswalks used by SCuBA GRC | None | Store tables plus `grc risk` / `grc maturity` commands or routes |
| Severity auto-upgrade (`store`) | Rules for EOL/remote-access/P2P software, cleartext ports | Unit tests | Inserts/upserts do not call it | None | Apply in `UpsertFinding` / `InsertFinding` |
| Red team / BAS import (`redteam`) | Heat map, actor↔technique lookup, Atomic/CSV/JSON import | Unit tests | Dashboard uses catalogs and gaps only | Validate imported files | Add an import route/command |
| Diamond builders (`diamond`) | Builders for EDR, ITDR, AD and attack-path events | Unit tests | `diamond build` uses findings only | None | Call the other builders from `diamond build` |
| Forensic custody / timeline (`forensic`) | Hash-chained custody entries, incident timeline | Unit tests | Not connected | None | Surface via `forensic` commands and incident pages |
| Shadow Builder endpoint + scheduler (`shadowbuilder`) | `ScanEndpoint`, `Scheduler`, `EvaluateSanction` | Unit tests | Perimeter and intake only | Depends on agent telemetry | Wire after agent collectors |
| M365 extra collectors (`scanner/cloud`) | Conditional access, SharePoint, security defaults | — | Not called by `cloud scan-m365` | Graph permissions | Add to the `*Context` collection path |
| Enrichment registry (`enrichment`) | IOC, asset, GeoIP, DNS, tag, risk enrichers | Unit tests | Only the Shodan enricher and correlation chains are live | Stub-level logic in several enrichers | Finish enricher logic, then `RegisterDefaults` |
| Postgres backend (`store`) | Dialect SQL helpers and migrations | — | Not selectable | — | Owner decision: finish or drop |
| Unlinked packages | `appsec`, `datasec`, `eventstore`, `network`, `portal`, `update`, `collector`, `cloud` (aws, azure), `vault` (hashicorp, cyberark) | All have passing tests | Not in any binary; never wired in git history | `portal` needs a store implementation; `update` needs a signing-key policy | Owner decision matrix: wire, park or cut each |

Other backlog from the same work:
- **Attack paths:** weighted k-shortest-path selection (Yen) with route
  diversity. Today selection is hop-count only, a credential edge that
  parallels a network edge never appears as the route action, and risk is
  scored after selection, so a longer but more realistic credential chain
  can be hidden behind shorter routes.
- **Default tenant enrollment:** the default tenant has no enrollment secret
  until one is issued on the Tenants page, so its agents still need the
  admin key.
- **Container:** the Docker image runs as root; running as non-root needs
  raw-socket capability handling for nmap.
- **Installers:** the WiX changes are not build-tested; add a Windows CI job
  that builds and installs both MSIs.

---

## Gate: Prove the Foundation

Nothing below starts until Phases 1-9 are validated against real infrastructure (TEST_PLAN.md). Scaffolded code (Phases 10-20) must be validated before being extended.

---

## Near-Term

1. **Lab standup** — Provision dc01 (AD DC), ws01 (Windows workstation), linux01 (Ubuntu) per TEST_PLAN.md
2. **Phase 1-9 validation** — Run full pipeline (discover → scan → enrich → vuln sync → correlate → report) against lab hosts, fix what breaks
3. **Scaffolding audit** — Run Phase 10-20 packages against real data, decide what survives vs gets cut
4. **Package cleanup** — Audit undocumented packages (agent/, diamond/, edrshield/, shadowai/, etc.), keep or remove

## Mid-Term

5. **Vulnerability scanner imports** — Validate connector/ (Nessus/Nuclei/OpenVAS) against real scan output, normalize to ZDS findings
6. **AD assessment** — Validate SaintKnight (32 LDAP checks) against real Active Directory
7. **Cloud security** — Validate cloud/ CSPM providers against real AWS/Azure accounts
8. **PDF reports** — Validate go-pdf report generation, executive summary + technical findings
9. **REST API hardening** — Validate API auth, tenant isolation, rate limiting under real load
10. **Web dashboard** — Validate HTMX dashboard with real data, scan progress via WebSocket

## Long-Term

11. **EDR integration** — Validate provider framework against real Wazuh/CrowdStrike/Defender endpoints
12. **SIEM ingestion** — Validate collector + event store against real syslog/CEF/JSON streams
13. **M365 assessment** — Validate Microsoft Graph scanner against real tenant
14. **Patch management** — Policy engine, deployment tracking, compliance reporting
15. **Detection engine** — Validate YAML rule engine against real event data
16. **Customer-facing multi-tenancy** — Org provisioning, scoping wizard, license tiers
17. **Burp Suite integration** — Pull scan results via GraphQL API, correlate with findings
