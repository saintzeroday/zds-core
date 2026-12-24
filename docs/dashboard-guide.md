# ZDS Core — Operator Dashboard Guide

How to run everything in the ZDS Core dashboard: starting the server, logging in,
setting up customers and their agents, populating data, and operating each of the
tools. This is the operator manual — for the developer's-eye view of how it's wired
see `ARCHITECTURE.md`, and for a one-line map of every module see `CAPABILITIES.md`.

---

## 1. Start the server

ZDS Core is a single binary. Build it, then run `serve`:

```bash
go build -o zds-core .

# Minimal (HTTP, dev only):
ZDS_API_KEY='your-long-random-key' ./zds-core serve --port 8443

# Recommended production — HTTPS + per-agent mTLS + tamper-evidence ledger:
ZDS_API_KEY='your-long-random-key' ./zds-core serve \
  --port 8443 \
  --tls \
  --mtls \
  --tls-hosts 'zds.example.com,10.0.0.10' \
  --chain
```

Key flags (`serve --help` for all):

| Flag | What it does |
|------|--------------|
| `--api-key` / `ZDS_API_KEY` | The operator login key (min 16 chars; `CHANGE_ME` is rejected). If neither is set, serve uses `<data dir>/api.key`, generating a random one (owner-only file) on first run. Read it with `zds-core apikey show`; replace it with `zds-core apikey rotate`. Prefer the env var or key file so it stays out of the process list. |
| `--db` / `--data-dir` (global) | Where the database and all state live (ledger, agent CA, TLS identity, `api.key`, `backup.key`, `runs/`). Order: `--db`/`--data-dir`, `ZDS_DB`/`ZDS_DATA_DIR`, a legacy `./zds-core.db` (warned), else the platform default — Linux `~/.local/share/zds-core` (or `$XDG_DATA_HOME`), macOS `~/Library/Application Support/zds-core`, Windows `%ProgramData%\zds-core`. `zds-core data where` shows the choice; `zds-core data migrate --to <dir>` copies everything to a new directory (source kept). |
| `--port` | Listen port (default `8443`). |
| `--bind` / `ZDS_BIND` | Listen address. Default `127.0.0.1` (this machine only). Use `0.0.0.0` or `::` for remote agents and dashboards, with `--tls`. A non-loopback bind without TLS prints a warning. |
| `--tls` | Serve HTTPS with a self-signed cert and **print the cert pin** (agents pin it to defeat MITM). The cert and key are stored in `<data dir>/tls/` (key owner-only), so the pin survives restarts. `--tls-regenerate` replaces them (new pin). |
| `--tls-cert` / `--tls-key` | Use your own PEM cert/key instead of self-signed. |
| `--tls-hosts` | Extra SAN hosts (IPs/DNS) for the self-signed cert. |
| `--mtls` | Issue each agent its own client cert at enrollment and require it. **Turn this ON for multi-tenant** — it's what binds an agent's reports to its identity/tenant. Needs `--tls`. |
| `--chain` | Anchor audit/finding/backup events to the tamper-evidence ledger (on by default). `--chain-endpoint` points at a standalone SaintChain daemon for tamper-PROOF mode. |
| `--wazuh-url` / `--wazuh-user` / `--wazuh-password` | Wire the EDR page to a Wazuh manager. |
| `--no-auth` | Disable auth entirely (development only — prints a warning). Refused on a non-loopback `--bind`. |

> **Multi-tenant note:** run with `--tls --mtls`. Without mTLS, the agent-identity
> binding that keeps one customer's agents from reporting as another's is a
> passthrough. See §5.

---

## 2. Log in

Open `https://<host>:8443/` in a browser. You'll get the login page — enter the
**API key**. That establishes a dashboard session (a server-side `zds_web_session`
cookie, 24-hour expiry, HttpOnly/Secure/SameSite=Strict). The same key is the
single operator credential; there is no per-customer login — *you* run everything
and switch between customers (see §4).

---

## 3. The dashboard layout

- **Left sidebar** — navigation, grouped: Overview, Detection, Assets, Threat
  Intel, Response, Compliance, System. Only the **products enabled for the current
  customer** show here (see §6).
- **Customer switcher** (top of the sidebar) — the dropdown that scopes the entire
  dashboard to one customer. See §4.
- **Main panel** — the selected page.

Two kinds of pages:
- **Core** — always present: Dashboard, Findings, Inventory, Scans, Actions,
  Reports, Integrations, Audit Log, Settings, Customers.
- **Add-ons** — toggled per customer in **Settings → Products**: EDR, EDR Shield,
  ITDR, Shadow AI, Shadow Builders, AI Security, SCuBA, AD Assessment, EASM,
  Patches, Threat Intel, Diamond, Red Team, Attack Paths, Incidents, Workflows,
  CIRP, Tabletop, Remote.

---

## 4. Multi-tenant: set up a customer and deploy its agent

One install can host many customers, each fully isolated. The flow:

1. **Create the customer.** Sidebar → **Customers** (`/tenants`) → fill **Add
   customer** (Name + Slug; slug is lowercase letters/numbers/hyphens, used by the
   agent at enrollment). Submit. A banner shows the **one-time enrollment token** —
   copy it now, it's shown once and never logged.
2. **Switch to the customer.** Use the sidebar switcher (or "Switch to" on the
   Customers page). Every page and action now scopes to that customer until you
   switch again.
3. **Choose its products.** Settings → Products — enable only what that customer
   bought. New customers start with the core pages only.
4. **Deploy the agent on the customer's domain controller** with that customer's
   slug + token (see §5). Its data reports back into this customer's tenant.

**Rotate a token:** Customers page → **New token** next to a customer. Existing
agents keep working; only *new* enrollments need the new token.

**Single-customer install?** Do nothing special — everything defaults to the
"Default" customer (tenant 1). The multi-tenant machinery is invisible.

---

## 5. Deploy and manage agents

Agents are how endpoints (especially the customer's domain controller) report in.
They dial **out** to the server over TLS — no inbound ports on the endpoint.

**Enroll an agent** (on the target host):

```bash
zds-agent \
  -server https://zds.example.com:8443 \
  -api-key 'your-long-random-key' \
  -tenant acme \
  -enroll-secret '<the token from the Customers page>' \
  -server-pin '<sha256 printed by serve --tls>'
```

- `-tenant` is the customer slug; `-enroll-secret` is that customer's token. An
  agent can only enroll into the customer it was issued for.
- With `--mtls` on the server, the agent is issued its own client cert at
  enrollment; every later report is bound to that identity.

**Operate agents** from **EDR → Agents** (`/edr/agents`):
- **Dispatch a command/scan** — pick an agent and a command (`run_command`,
  `scan_ports`, `collect_software`, `collect_patches`, `collect_services`,
  `collect_now`, `ad_scan`) with optional params. The agent runs it on its next
  poll (instant if its live channel is connected) and reports the result back. The
  task activity table live-refreshes.
- **Revoke an agent** — tells it to stand down; it stops receiving work and a
  heartbeat won't resurrect it.

> Cross-customer safety: you can only see and command agents belonging to the
> customer you're currently viewing.

---

## 6. Populate data: the Actions hub

`/actions` is the "do things" page — most other pages are empty until you run
something here.

- **Scanning** — Host discovery, Port scan, or the full Pipeline
  (discover → scan → enrich). Enter a context (internal/external) and target;
  enrichment/pipeline take optional WinRM credentials for Windows hosts.
- **Vulnerability intelligence** — one-click sync of CISA **KEV**, **EPSS**,
  **NVD**, then **Correlate** to propagate CVSS/EPSS/KEV onto your findings.
- **Threat-intel IOCs** — sync blocklists (Spamhaus DROP, DShield, Tor exit nodes).
- **Job status** — the live table polls running jobs every couple seconds.

Everything launched here is scoped to the current customer.

---

## 7. Tool reference

Each entry: what the page shows, what it needs before it's useful, and what you do
on it. **(core)** = always present; **(add-on)** = enable in Settings → Products.

### Overview & platform

**Dashboard `/`** (core) — Risk score, severity breakdown, top assets, SLA
breaches, patch status, AD score, compliance and asset counts. Read-only.
*Prereq:* populated by your scans; empty-ish on a fresh customer.

**Findings `/findings`** (core) — All vulnerability/config findings; filter by
severity. *Prereq:* run a scan (Actions). Read-only list (state changes via API).

**Inventory `/assets`** (core) — Every discovered asset (IP, OS, context,
criticality, finding count). *Prereq:* run discovery.

**Scans `/scans`** (core) — Scan-run history (type, target, status, result count).
*Prereq:* none; fills as you run scans.

**Reports `/reports`** (core) — Risk/compliance summary + **Download PDF report**
(signed). *Prereq:* none; richer with data.

**Audit Log `/audit`** (core) — Immutable log of auth, state changes, and API
actions; filter by action; summary stats. Read-only.

**Integrations `/integrations`** (core) — Outbound integrations (Jira, Slack).
Create, test, and send via the integration; the page lists them and their last
sync. *Prereq:* create an integration first.

**Settings `/settings`** (core) — DB/schema info, auth config, SLA windows, build
version, and the **Products** toggles. Shows the **active customer** you're scoped
to. Toggle add-ons on/off here (applies immediately, per customer).

**Customers `/tenants`** (core) — Create customers, switch between them, rotate
enrollment tokens. See §4.

### Discover, scan & external surface

**AD Assessment `/ad-results`** (add-on) — Active Directory security score and
failed checks (accounts, GPO, ADCS, Kerberos, delegation). *Prereq:* run an AD scan
(`ad_scan` via an agent on the DC, or credentialed `internal scan`). Read-only.

**Attack Surface / EASM `/easm`** (add-on) — Internet-facing assets (domains, IPs,
certs, risk) + expiring-cert alerts. *Prereq:* run **Discover external assets**
(DNS + crt.sh) or add an asset. Actions: discover, add, score, enrich, delete.

**Attack Paths `/attackpath`** (add-on) — Paths from entry points to Tier-0 assets.
*Prereq:* at least one internal scan (needs asset data). Action: **Analyze** a
target; review/remediate results.

### Vulnerabilities & patching

**Patch Management `/patches`** (add-on) — Patch inventory (KB, severity, status,
CVE links, reboot) + stats. *Prereq:* collect patches from an agent
(`collect_patches`) or WinRM scan. Actions: approve a patch, create a policy,
create/track a deployment.

### Endpoint & EDR

**EDR `/edr`** (add-on) — Agent connection status, recent Wazuh alerts, top noisy
agents. *Prereq:* configure Wazuh (`--wazuh-url …`) and enroll agents. Read-only
overview; detail under Agents/Alerts/FIM.

**EDR → Agents `/edr/agents`** (add-on) — Agent inventory + dispatch commands +
revoke (see §5).

**EDR Shield `/edr/shield`** (add-on) — Built-in anomaly layer: alerts (with
unacknowledged/critical counts), recent events, baselined agents, malicious-driver
(LOLDrivers) count. *Prereq:* none — baselines build automatically as agents run.
Action: acknowledge alerts; sync the LOLDrivers list.

### Detection, threat & hunting

**Threat Intel & IOCs `/threatintel`** (add-on) — Feeds + IOC stats + sample IOCs.
*Prereq:* add a feed. Actions: add/delete feed, search IOCs, **match** an
indicator to findings, poll feeds, enrich a finding.

**Diamond Model `/diamond`** (add-on) — Adversary activity threads (adversary /
infrastructure / capability / victim) and kill-chain events. *Prereq:* record
events/threads. Actions: create event/thread, set thread status, link an incident,
**build** a campaign model, view ATT&CK coverage.

**Red Team `/redteam`** (add-on) — Engagements, BAS results, ATT&CK coverage matrix
(tested/detected/blocked), detection gaps, threat-actor profiles. *Prereq:* none —
built-in actors/techniques shown; create engagements / upload pentest results.

### Identity

**Identity Threats / ITDR `/itdr`** (add-on) — Identity alerts + recent identity
events + summary. *Prereq:* feed identity events in (`/api/v1/itdr/events`);
baselines build automatically. Action: acknowledge alerts.

### Incident & response

**Incidents `/incidents`** (add-on) — IR lifecycle board (open → investigating →
containing → resolved/closed). *Prereq:* none. Actions: create incident, change
status, link findings, view timeline, reference playbooks.

**Workflows `/workflows`** (add-on) — Automation workflows + execution history.
*Prereq:* none. Actions: create, enable/disable, execute; view runs.

**CIRP `/cirp`** (add-on) — Cyber Incident Response Plan authoring (sections,
escalation, contacts) + tabletop completion stats. *Prereq:* none. Actions: create
plan, edit sections, approve, manage contacts.

**Tabletop Exercises `/tabletop`** (add-on) — Scenarios + exercises with timed
injects and response capture. *Prereq:* create or seed a scenario from a template.
Actions: create scenario/exercise, advance injects, record responses, add findings,
complete.

**Remote Access / RMM `/remote`** (add-on) — Live terminal / desktop sessions to
agents over WebSocket. *Prereq:* an enrolled agent. Actions: open a terminal or
desktop session, close sessions.

### AI & cloud security

**Shadow AI `/shadow-ai`** (add-on) — Discovered AI tools (ChatGPT/Ollama/Copilot…)
by user/status + policies. *Prereq:* scan agents or self-report. Actions: scan,
approve/block a discovery, create/delete policy, manage the catalog.

**Shadow Builders `/shadow-builders`** (add-on) — Employee-built apps wired to prod
(from external scan, endpoint agent, and human intake), with risk tiers and
lifecycle. *Prereq:* run a scan, enroll agents, or take intake. Actions: review an
app (accept/sanction/decommission), manage sanctioned paths, generate an audit
report, tune risk weights.

**AI Security `/aisec`** (add-on) — Reference + tooling: OWASP LLM Top-10 checklist,
Arcanum prompt-injection taxonomy, threat-model questionnaire, AI GRC controls.
*Prereq:* none. Action: run a prompt-injection **probe** against an LLM endpoint.

### Compliance & reporting

**CISA SCuBA `/scuba`** (add-on) — M365 + Google Workspace baseline controls
(SHALL/SHOULD) and compliance status. *Prereq:* import a ScubaGear/ScubaGoggles
report (needs M365/Google access to generate it). Actions: import results, assess
coverage, export to GRC (OSCAL/CycloneDX).

---

## 8. Common workflows

- **Stand up a new customer:** Customers → create → copy token → switch to it →
  Settings → Products (enable what they bought) → deploy the agent on their DC with
  the slug + token → run Actions → Discover/Pipeline → review Findings.
- **Vulnerability triage:** Actions → Pipeline (scan) → Actions → sync KEV/EPSS/NVD
  → Correlate → Findings (sort by severity) → create Incidents for the worst.
- **Investigate an EDR alert:** EDR Shield / EDR → Alerts → acknowledge →
  (if real) Incidents → create incident → link findings → Remote → open a terminal
  to the host → dispatch `collect_now` for fresh data.
- **AD hardening:** deploy agent on the DC → dispatch `ad_scan` → AD Assessment →
  work the failed checks → Attack Paths → Analyze to confirm Tier-0 exposure closed.

---

## 9. When something doesn't work

- A page is missing from the nav → the product is disabled for this customer
  (Settings → Products), or you're on the wrong customer (check the switcher).
- A page is empty → it needs data; run the relevant Actions item or enroll an agent
  (see the *Prereq* note per tool).
- Agent won't enroll → wrong/expired token for that customer (rotate on the
  Customers page) or the slug doesn't match.
- Deeper wiring / failure modes → `ARCHITECTURE.md` ("Where to look when X breaks").
