# ZDS Core — Capabilities

A map of what is in the platform, and what state each piece is in. Counts as of
2026-09-27 (branch `stabilize/2026-09-27`): **89 Go packages, ~1,035 Go files,
50 top-level CLI commands, 198 API routes, 36 dashboard pages.**

**Surfaces:** **[CLI]** `zds-core` subcommands · **[API]** `/api/v1/...` ·
**[Dashboard]** HTMX web page.

**Status** (verified by code audit, 2026-09-26/27):

| Status | Meaning |
|---|---|
| LIVE | Wired into the shipped binaries and reachable from a surface above |
| PARTIAL | Some of it is live; the rest is built but not connected (see note) |
| UNWIRED | Built and tested, but no production entry point calls it yet |
| LIBRARY | Internal code other live modules use; no surface of its own by design |
| EXPERIMENTAL | Not linked into any binary; kept for product completion |

Unwired and experimental items are real code with tests, not dead code. The
work to connect them is tracked in ROADMAP.md, "Product Completion — Built but
Unwired".

---

## 🔍 Discover & Scan — find what you have and what's exposed

| Module | What it does | Surfaces | Status |
|---|---|---|---|
| `scanner` | Network + Active Directory scanning ("SaintKnight" AD scanner: accounts, GPO, ADCS, Kerberos, delegation) | [CLI][API][Dashboard] | LIVE |
| pipeline | `discover → scan → enrich → normalize → store`; internal (credentialed) + external context | [CLI] | LIVE |
| `easm` | External Attack Surface Management — finds internet-facing assets via DNS + crt.sh, scores risk | [CLI][API][Dashboard] | LIVE |
| `connector` | Pulls findings from Nessus, Nuclei, OpenVAS; imports Network Assurance reports | [CLI] | LIVE |
| `scanner/cloud` | Microsoft 365 posture collection via Graph + offline evidence import | [CLI] | PARTIAL — conditional access, SharePoint and security-defaults collectors are built but not called |
| `cloud` (aws, azure) | AWS (20 checks) and Azure (16 checks + NSG analysis) CSPM on supplied data | — | EXPERIMENTAL — no data collection, not in any binary |
| `network` | Firewall (FortiGate, Palo Alto, pfSense) and IDS (Snort/Suricata) log parsing, segmentation analysis | — | EXPERIMENTAL — not in any binary |
| `appsec` | SARIF, CycloneDX/SPDX SBOM and secret-scan ingest | — | EXPERIMENTAL — not in any binary |
| `datasec` | File integrity baselines, PII/PCI content classification | — | EXPERIMENTAL — not in any binary |
| `scuba` | CISA SCuBA baselines for M365 + Google Workspace (ScubaGear/ScubaGoggles) | [CLI][API][Dashboard] | LIVE (needs `pwsh` / `scubagoggles`) |

## 🛡️ Vulnerabilities — know what's dangerous and fix it first

| Module | What it does | Surfaces | Status |
|---|---|---|---|
| `feed` | Vuln data feeds: KEV, EPSS, NVD, OSV, DFIR, Mandiant, Talos, Unit42 | [CLI] | LIVE |
| `riskscore` | Composite 0–100 risk score (CVSS + EPSS + KEV + exposure + threat intel) | — | LIBRARY |
| `enrichment` | Correlation chains that propagate CVSS/EPSS/KEV onto findings; Shodan enricher | [CLI] | PARTIAL — the generic enricher registry (IOC, asset, GeoIP, DNS, tag, risk) is stub-level and not registered |
| patch mgmt | Scan, policy, approve, deploy, install, status (Windows patching) | [CLI][API][Dashboard] | LIVE |
| EOL | End-of-life software detection + reporting | [CLI] | LIVE |
| `model` | Core data types: findings, assets, software, vulnerabilities | — | LIBRARY |
| severity auto-upgrade | Raise finding severity from KEV/EPSS rules | — | UNWIRED — the rules exist but finding inserts/upserts do not call them |

## 💻 Endpoint & EDR — agents on machines, alerts off them

| Module | What it does | Surfaces | Status |
|---|---|---|---|
| `zds-agent` | Endpoint agent: system info, software, ports, services and patches on a schedule; task execution; push channel; remote terminal | [CLI][API][Dashboard] | LIVE |
| `agent` (collector framework) | Continuous FIM, process and network-connection collectors, Shadow Builder endpoint collector | — | UNWIRED — `zds-agent` uses its own one-shot collectors and never runs this framework |
| `edr` | Universal EDR provider: Wazuh, CrowdStrike, SentinelOne, Microsoft Defender | [CLI][API][Dashboard] | LIVE |
| `edrshield` | Built-in EDR-tamper layer: LOLDrivers baselines, 12 detection rules (BYOVD, EDR kill, ETW/WFP/callback tamper, silencing, fleet outage) | [CLI][API][Dashboard] | PARTIAL — events are stored and LOLDrivers syncs, but the 12 detection rules never run on ingested events |
| `collector` | Syslog UDP/TCP receiver, CEF and JSON log parsers | — | EXPERIMENTAL — not in any binary |

## 🎯 Detection, Hunting & Threat — catch the bad stuff

| Module | What it does | Surfaces | Status |
|---|---|---|---|
| `detection` | YAML detection-rule engine | — | LIBRARY |
| `hunting` | Threat-hunting notebooks | — | LIBRARY |
| `ueba` | User/entity behavior baselines + anomalies | — | LIBRARY |
| `redteam` | ATT&CK coverage + Breach-and-Attack Simulation catalogs | [API][Dashboard] | PARTIAL — coverage heat map and Atomic/CSV/JSON result import are built but not connected |
| `threatintel` | IOC feeds, IOC matching against findings | [CLI][API][Dashboard] | LIVE |
| `attackpath` | Shortest attack routes from internet-facing assets to Tier-0 assets (bounded: one per reachable pair guaranteed, up to 3 per pair) | [CLI][API][Dashboard] | LIVE |
| `diamond` | Diamond-model threat analysis (events, threads, coverage) | [CLI][API][Dashboard] | PARTIAL — builds events from findings only; EDR/ITDR/AD/attack-path builders are not used |
| `eventstore` | Searchable (FTS5) security event store | — | EXPERIMENTAL — not in any binary |
| `eventbus` | Internal pub/sub for events | — | UNWIRED — linked, but never started |

## 🤖 AI Security

| Module | What it does | Surfaces | Status |
|---|---|---|---|
| `shadowai` | Detects commercial AI tools in use (ChatGPT, Ollama, Copilot…) + policy | [CLI][API][Dashboard] | LIVE |
| `shadowbuilder` | Shadow Builder Governance — employee-built apps wired to prod: perimeter + intake, one risk model & lifecycle | [API][Dashboard] | PARTIAL — endpoint scan, scheduler and sanction grading are not connected |
| `aisec` | AI/LLM security testing: prompt-injection probes, OWASP LLM checklist, threat model, Arcanum taxonomy | [API][Dashboard] | LIVE |
| `pkg/modelrouter` | Model-agnostic LLM routing with fallback + telemetry, prompt-injection defense | [CLI] (`repair --live`) | LIVE (providers optional) |

## 🆔 Identity & Access

| Module | What it does | Surfaces | Status |
|---|---|---|---|
| `itdr` | Identity Threat Detection & Response (identity baselines, alerts) | [CLI][API][Dashboard] | LIVE |
| API / dashboard auth | Shared admin API key (generated and stored owner-only), dashboard sessions, per-agent tokens | [API][Dashboard] | LIVE |
| `auth` (multi-user) | Named users, roles, JWT, sessions, password hashing | — | UNWIRED — no user store or `AuthManager` is configured, so the only operator credential is the shared key |

## 🚨 Incident & Response — when something happens

| Module | What it does | Surfaces | Status |
|---|---|---|---|
| `incident` | Incident response lifecycle | [CLI][API][Dashboard] | LIVE |
| `casemgmt` | Case management | — | LIBRARY |
| `cirp` | Cyber Incident Response Plan generation + tabletop exercises | [API][Dashboard] | LIVE |
| `workflow` | Automation / SOAR-style workflows | [CLI][API][Dashboard] | PARTIAL — workflows run, but production steps are simulated: the real executors (Slack, Jira, EDR isolate, patch deploy, webhook, run scan) are not registered |
| `forensic` | Memory-image forensics (EDR hooks, EDR silencing), YARA, hashing | [CLI] | PARTIAL — chain of custody and incident timeline are built but not connected |
| `notify` | Alerting channels | [backend of `serve`] | PARTIAL — Slack and webhook are live; the email notifier and rule-based routing are not connected |
| `remote` | WebSocket remote terminal / desktop | [API][Dashboard] | PARTIAL — terminal is live; remote desktop and file transfer have the protocol but no agent side |

## 📋 Compliance & Reporting — prove it

| Module | What it does | Surfaces | Status |
|---|---|---|---|
| `grc` | Compliance crosswalks (NIST/CMMC/SOC 2), risk register and maturity math | [CLI][API][Dashboard] (SCuBA GRC) | PARTIAL — risk register and maturity have no storage or surface |
| `export` | OSCAL (SSP/AR/POA&M), CycloneDX SBOM, CSAF VEX, Shadow Builder audit | [CLI] | LIVE |
| `report` | Client-facing PDF reports | [CLI][API][Dashboard] | LIVE |
| `auditlog` | Audit log of security-relevant actions | [API][Dashboard] | LIVE |
| `chain` | Tamper-evidence ledger (SaintChain) for audit/finding/backup/custody events | [CLI] | LIVE |
| `integrity` | Scan-result integrity via Merkle trees | — | LIBRARY |

## ⚙️ Platform & Infrastructure — the foundation

| Module | What it does | Surfaces | Status |
|---|---|---|---|
| `store` | SQLite persistence (WAL, FK, 41 migrations, multi-tenant, owner-only files) | — | LIBRARY |
| store (Postgres) | Postgres dialect and migrations | — | UNWIRED — partial backend, not selectable |
| `api` | HTTP server — 198 REST routes, auth middleware | [API] | LIVE |
| `web` | HTMX + Tailwind dashboard — 36 pages | [Dashboard] | LIVE |
| data directory | Platform data dir, `data where`, `data migrate` | [CLI] | LIVE |
| `doctor` | Read-only installation diagnostics | [CLI] | LIVE |
| `portal` | Read-only tenant-scoped client portal | — | EXPERIMENTAL — not in any binary |
| `vault` (hashicorp, cyberark) | Pluggable external secrets retrieval | — | EXPERIMENTAL — not in any binary |
| `update` | Ed25519-signed self-update (sign/verify/apply/rollback) | — | EXPERIMENTAL — not in any binary |
| `backup` | Signed, hash-chained evidence backups + verify | [CLI] | LIVE |
| `offline` / `pkg/assessment` / `pkg/proof` | Signed offline evidence bundles, sealed drift artifacts, portable proofs | [CLI] (partly) | LIBRARY — `Seal`/`Verify` of sealed artifacts are reached only from tests |
| `integration` | Outbound integrations (send to external tools) | [CLI][API][Dashboard] | LIVE |
| tenancy | Multi-tenant isolation (every table has `tenant_id`), per-tenant enrollment secrets | [CLI][Dashboard] | LIVE |
| `eval` | Evaluation harness | — | LIBRARY |
| `schedule` | Cron scheduler for recurring scans/jobs | [CLI] | LIVE |

---

## Separate but related projects
- **ZDS Intel** (`zds-intel/`, its own Go module) — standalone threat-intel platform (honeypots, connectors, enrichment API)
- **SaintChain** (`internal/saintchain`) — the embedded hash-chained ledger library ZDS Core uses
- **PromptGuard** (`internal/promptguard`) — prompt-injection defense used by the model router
- **Aegis** — AI agent access control / edge bot blocking

## The shape of it
Single self-contained `zds-core` binary. SQLite, no external DB. Everything runs
through: **discover → scan → enrich → normalize → store**, surfaced via CLI, a REST
API, and an HTMX dashboard, with multi-tenancy throughout. Operator access is a
single shared admin key; named multi-user RBAC exists in code but is not wired.
