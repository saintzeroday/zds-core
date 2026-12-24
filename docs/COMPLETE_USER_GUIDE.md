# ZDS Core — Complete Start-to-Finish Operator & Defender Guide

**Zero Day Security | Created by Saint Zero Day**
**Release:** v1.0.0 (Open Source — AGPL-3.0 / Commercial Dual License)

ZDS Core is a single-binary, zero-CGO cybersecurity defense platform built for real-world defenders across **Windows, macOS, and Linux**. Everything — the pure-Go SQLite database (WAL mode), self-hosted web dashboard, built-in network scanner, threat-intel feed poller, endpoint agent hub, Sentinel Swarm, identity/cloud/AI/supply-chain defenses, and compliance report generators — ships inside one standalone executable with zero external database or CDN dependencies.

> **Operating Architecture:**
> **MODELS PROPOSE / POLICY AUTHORIZES / TOOLS EXECUTE / EVIDENCE VERIFIES / SYSTEM STATE RECORDS**

---

## Table of Contents

1. [Installation & 60-Second Quick Start](#1-installation--60-second-quick-start)
2. [Dashboard Tour & Command Bridge](#2-dashboard-tour--command-bridge)
3. [Network Discovery, Port Scanning & Interactive Network Map](#3-network-discovery-port-scanning--interactive-network-map)
4. [Findings Triage, SLA Tracking & Threat Feed Enrichment](#4-findings-triage-sla-tracking--threat-feed-enrichment)
5. [Endpoint Agents (`zds-agent`) & Remote Terminal / Desktop](#5-endpoint-agents-zds-agent--remote-terminal--desktop)
6. [Sentinel Swarm, EDR Shield & 2026 Active Threat Defense](#6-sentinel-swarm-edr-shield--2026-active-threat-defense)
7. [Identity, Active Directory, Cloud, Shadow AI & Supply-Chain Security](#7-identity-active-directory-cloud-shadow-ai--supply-chain-security)
8. [Threat Intelligence, 3D/2D Global Threat Map, EASM & Red Team](#8-threat-intelligence-3d2d-global-threat-map-easm--red-team)
9. [Incidents, Workflows, Cases, Forensics & Tamper-Evident Audit Chain](#9-incidents-workflows-cases-forensics--tamper-evident-audit-chain)
10. [1-Click Reports & Federal Compliance Exports](#10-1-click-reports--federal-compliance-exports)
11. [Attaching Local & Frontier AI Models + Custom Agents](#11-attaching-local--frontier-ai-models--custom-agents)
12. [Multi-Tenant MSP Mode, Hardening & Diagnostics](#12-multi-tenant-msp-mode-hardening--diagnostics)
13. [Complete CLI Quick-Reference](#13-complete-cli-quick-reference)

---

## 1. Installation & 60-Second Quick Start

### Windows (Primary Platform — All-in-One Installer)

Open PowerShell and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

What this does automatically:
- Installs `zds-core.exe` and `zds-agent.exe` into `%LOCALAPPDATA%\ZDSCore\bin` and adds them to your `PATH`.
- Automatically installs Nmap via `winget` for deeper OS fingerprinting (optional — ZDS Core also includes a built-in pure-Go network scanner that works even without Nmap).
- Add `-InstallService` to register ZDS Core as a native Windows Service (`zds-core.exe serve --install`).

Start the server manually anytime:

```powershell
zds-core serve
```

In a second terminal, display your auto-generated login API key:

```powershell
zds-core apikey show
```

### macOS & Linux (All-in-One Installer)

```bash
./scripts/install.sh
zds-core serve
```

### Docker Compose

```bash
docker compose up -d --build
docker exec zds-core zds-core apikey show
```

### Build From Source (Go 1.26+)

```bash
go build -ldflags="-s -w" -o zds-core .
go build -ldflags="-s -w" -o zds-agent ./cmd/zds-agent
./zds-core serve
```

### First-Run Health Check & Data Location

```bash
# Verify database, permissions, TLS, network bindings, and tools (exit 0=ok, 1=warn, 2=error)
zds-core doctor

# See exactly where ZDS Core stores its SQLite DB, TLS certs, API key, and scan artifacts
zds-core data where

# Rotate your API key anytime
zds-core apikey rotate
```

Open the URL printed at startup (default: `http://127.0.0.1:8443/` or `https://127.0.0.1:8443/` with `--tls`) in **Chrome, Edge, Safari, or Firefox** and sign in with your API key.

> **Local-only dev shortcut:** `zds-core serve --no-auth` disables sign-in on `127.0.0.1` only (ZDS Core refuses `--no-auth` on non-loopback binds).

---

## 2. Dashboard Tour & Command Bridge

The ZDS Core web interface is self-hosted inside the binary and works 100% offline/air-gapped.

### Navigation Architecture
- **Top Horizon Bar:** Live status pulse, **`⌘K` Command Palette** (jump instantly to any of 37+ workspaces, scans, or reports), Multi-Tenant Customer Switcher (appears automatically when you have >1 tenant), quick **Scan** button, and Sign Out.
- **Floating Bottom Dock (7 Workspaces):**
  1. **Bridge (`/`)** — Threat Index gauge (0–100), live **Network Topology Map**, Node Inspector (or 60-second First-Run Setup card on an empty install), severity counters, Active Directory score, Patch posture, Compliance summary, Top Assets by Risk, and SLA Breaches.
  2. **Findings (`/findings`)** — Filterable vulnerability triage with instant search, HTMX severity pills, and a click-any-row smoked-glass slide-over detail drawer.
  3. **Fleet (`/assets`)** — Inventory, **Network Map**, Attack Surface (EASM), Patches, EDR, Agents, Alerts, **Sentinel Swarm**, **EDR Shield**, and File Integrity Monitoring (FIM).
  4. **Identity & AI (`/itdr`)** — Identity Threats (ITDR), AI Security (Arcanum), Shadow AI & MCP Audit, Shadow Builders, CISA SCuBA, and Active Directory Assessment.
  5. **Intel (`/threatintel`)** — Threat Feeds & IOCs, **3D/2D Global Threat Map**, Diamond Model, Attack Paths, and Red Team.
  6. **Response (`/incidents`)** — Incidents, Automation Workflows, CIRP Plans, Tabletop Exercises, and Remote Access (Terminal & Desktop).
  7. **System (`/scans`)** — Scan History, Actions, **Reports Studio**, Tamper-Evident Audit Log, Integrations, CALDERA, Malcolm, Customers (Tenants), and Settings.

---

## 3. Network Discovery, Port Scanning & Interactive Network Map

### Built-In Standalone Scanner + Automatic Nmap Upgrade
ZDS Core scans networks out of the box with **zero external tools installed**:
- If `nmap` is **not** installed, ZDS Core automatically runs its built-in pure-Go concurrent TCP host discovery, 42-port security scanner, reverse-DNS resolver, and live service banner grabber (`SSH`, `HTTP Server:`, `FTP`, `SMTP`, etc.).
- If `nmap` **is** installed, ZDS Core automatically uses it for full `-sn` discovery and `-sV` service/OS fingerprinting.

### Running Scans From the Web UI
1. Click **Scan** (top right) or go to **System → Actions** (`/actions`).
2. Enter a target IP or CIDR (e.g., `10.0.0.0/24` or `192.168.1.10`), choose **Internal** or **External** context, and click:
   - **Run Discovery** — finds live hosts and adds them to Inventory + Network Map.
   - **Run Port Scan** — detects open ports and grabs service banners.
   - **Run Full Pipeline** — discovers hosts, scans ports, enriches (optional WinRM credentials), and correlates CVEs in one job.
3. Watch live job progress in the **Job Status** table at the bottom of `/actions`.

### Running Scans From the CLI

```bash
# Discover live hosts on an internal subnet
zds-core internal discover --target 10.0.0.0/24

# Scan ports and banners on a host or subnet
zds-core internal scan --target 10.0.0.10 --ports 22,80,443,445,3389

# Run external perimeter scan
zds-core external scan --target 203.0.113.10

# Full automated pipeline (discover -> scan -> enrich -> correlate)
zds-core pipeline --target 10.0.0.0/24 --context internal

# Schedule recurring unattended scans
zds-core schedule create --name nightly-lan --cron "0 2 * * *" --command "pipeline --target 10.0.0.0/24"
zds-core schedule list
```

### Interactive Network Topology Map (`/network-map` & Command Bridge)
Open **Fleet → Network Map** to visualize your real scanned environment:
- Automatically organizes discovered hosts into **Perimeter (External)** and real **`/24` Internal Subnets**.
- Highlights exposed open ports (`443/https`, `88/kerberos`, `22/ssh`, `3389/rdp`, etc.) and pulsing red lateral-movement paths on hosts carrying critical/high risk.
- **Drag any host** to rearrange, **scroll to zoom**, **drag empty canvas to pan**, use **Critical Paths / Perimeter / Subnets** filter pills, or **click any node** to inspect its ports and attached findings on the right panel.

### Attack Path Analysis & Tier-0 Posture

```bash
# Compute shortest attack routes from internet-facing hosts to Tier-0 / crown jewels
zds-core attackpath analyze
```

Inspect shortest routes, coverage ratios, and Tier-0 recommendations under **Intel → Attack Paths** (`/attackpath`).

---

## 4. Findings Triage, SLA Tracking & Threat Feed Enrichment

### Automatic Threat Feed Updates
When `zds-core serve` runs, the built-in background threat-intel poller automatically keeps feeds fresh. You can also trigger any sync manually from **System → Actions** or via CLI:

```bash
# Vulnerability & Exploitation Feeds
zds-core vuln sync-kev             # CISA Known Exploited Vulnerabilities + BOD 26-04 72h edge SLA
zds-core vuln sync-epss            # FIRST EPSS exploit probability scores
zds-core vuln sync-nvd             # NIST NVD CVE database
zds-core vuln sync-osv             # Open Source Vulnerabilities (OSV.dev)
zds-core vuln sync-vulnrichment    # CISA Vulnrichment SSVC data
zds-core vuln sync-dfir            # The DFIR Report advisories
zds-core vuln sync-mandiant        # Mandiant threat advisories
zds-core vuln sync-talos           # Cisco Talos advisories
zds-core vuln sync-unit42          # Palo Alto Unit 42 advisories

# Correlate synced vulnerability feeds against your discovered assets & software
zds-core vuln correlate

# Import findings from external scanners (Nessus, Nuclei, OpenVAS)
zds-core connector import --scanner nuclei --file scan.jsonl
```

### CISA BOD 26-04 (72-Hour Edge-Device KEV SLA) & EOL Tracking
ZDS Core automatically classifies internet-facing perimeter/edge devices (VPNs, firewalls, load balancers, routers) and flags KEV vulnerabilities under CISA BOD 26-04's 72-hour remediation window alongside End-of-Life hardware/software (`zds-core eol`).

### Triaging Findings in the Web UI
1. Open **Findings** (`/findings`) from the bottom dock.
2. Click any severity pill (**All**, **Critical**, **High**, **Medium**, **Low**) for instant HTMX filtering, or type an IP, CVE, or keyword into the live search box.
3. **Click any finding row** to open the smoked-glass slide-over triage inspector with host IP, CVE ID, state, discovery date, quick copy, and 1-click **Escalate to Incident**.

---

## 5. Endpoint Agents (`zds-agent`) & Remote Terminal / Desktop

ZDS Core includes a lightweight cross-platform endpoint agent (`zds-agent` / `zds-agent.exe`, ~13 MB standalone) that connects **outbound** to ZDS Core — no inbound firewall holes required on endpoints.

### Step 1: Start ZDS Core With TLS (Recommended for Remote Agents)

```bash
zds-core serve --bind 0.0.0.0 --port 8443 --tls --mtls
```

ZDS Core generates a persistent self-signed TLS identity, prints its SHA-256 certificate pin, and issues per-agent client certs during enrollment.

### Step 2: Get Your Tenant Enrollment Secret
Create or inspect a tenant under **System → Customers** (`/tenants`) or via CLI:

```bash
zds-core tenant create --name "Production" --slug prod
```

### Step 3: Enroll & Install `zds-agent` on Endpoints

```powershell
# Windows (runs as a native Windows Service)
zds-agent.exe --server https://<core-ip>:8443 --enroll-secret <secret> --install
```

```bash
# Linux / macOS
./zds-agent --server https://<core-ip>:8443 --enroll-secret <secret>
```

### Managing Agents & Running Remote Commands
- **Fleet → Agents (`/edr/agents`):** View active agents, OS, version, last heartbeat, revoke compromised agents, or dispatch live endpoint tasks (`scan_ports`, `collect_software`, `collect_patches`, `collect_services`, `collect_now`, `ad_scan`, `run_command`).
- **Response → Remote Access (`/remote`):** Launch an interactive browser **Terminal** (`/remote/terminal`) or **Remote Desktop** (`/remote/desktop`) session directly over the agent's outbound WebSocket tunnel.

---

## 6. Sentinel Swarm, EDR Shield & 2026 Active Threat Defense

### Sentinel Behavioral Engine & Multi-Host Swarm (`/edr/sentinel`)
ZDS Core ships deterministic cross-OS behavioral rules built against late-2026 adversary tradecraft:
- **ClickFix / Run-Dialog Social Engineering (`clickfix_run_dialog_exec`):** Catches `mshta`, `powershell -enc`, `curl | sh`, and clipboard-pasted LOLBin one-liners.
- **Rogue RMM Abuse (`rogue_rmm_direct_exec` + `EvaluateRMMAllowlist`):** Detects unauthorized AnyDesk, ScreenConnect, RustDesk, MeshAgent, Splashtop, or Atera installs outside your approved RMM allowlist.
- **BYOVD & EDR Killers (`byovd_or_edr_killer`):** Detects vulnerable kernel driver drops (`EDRKillShifter`, `Terminator`, `RTCore64`, `dbutil_2_3`, `procexp152`, etc.) backed by an offline built-in LOLDrivers baseline (`edrshield`).
- **Browser & Developer Infostealers (`infostealer_browser_or_dev_harvest`):** Catches Lumma/StealC-style harvesting of Chrome/Edge Login Data, `.aws/credentials`, `.ssh/id_*`, `.npmrc`, and `.kube/config`.
- **Agentic LLM-Assisted C2 (`agentic_malware_llm_c2`):** Detects suspicious local processes making unauthorized outbound calls to LLM APIs for polymorphic payload generation.
- **CI/CD Secret Exfiltration (`cicd_worm_secret_exfil`):** Flags runner secret dumping and outbound exfiltration.

### Human-Authorized Signed Containment & 1-Click Rollback
When Sentinel detects a multi-host campaign:
1. It correlates affected hosts into a **Swarm Campaign** and renders the **Polymorphic Kill-Chain Progression** on `/edr/sentinel`.
2. **Control Barrier Function (CBF) safety checks** automatically block overly wide blast-radius actions or protected hosts.
3. Operators explicitly **Approve** (`quarantine_file`, `block_ip`, `terminate_pid`, or sweep-only) or **Dismiss**.
4. Approved orders are cryptographically signed, dispatched over WebSocket, verified with before/after SHA-256 evidence receipts, and reversible with **1-Click Rollback**.

### EDR Shield, FIM & Third-Party EDR Connectors
- **Fleet → EDR Shield (`/edr/shield`):** Driver baseline protection, LOLDrivers counter, and tamper alerts.
- **Fleet → FIM (`/edr/fim`):** File Integrity Monitoring events.
- **External EDR Sync:** Connect Wazuh, CrowdStrike, Microsoft Defender, or SentinelOne (`zds-core edr --help`).

---

## 7. Identity, Active Directory, Cloud, Shadow AI & Supply-Chain Security

### Identity Threat Detection & Response — ITDR (`/itdr`)
Detects modern identity attacks including:
- **Entra ID / OAuth Device-Code Phishing** (`ThreatDeviceCodePhishing`)
- **Rogue Passkey / MFA Method Enrollment** (`ThreatRogueMFAEnrollment`)
- **High-Privilege Third-Party OAuth App Consent** (`ThreatOAuthAbuse`)
- **Post-Password-Reset Refresh-Token Replay** (`ThreatPostResetTokenReplay`)
- Impossible travel, brute-force sprays, and privilege escalation (`zds-core itdr --help`).

### Active Directory Security — SaintKnight (`/ad-results`)
Runs 32 LDAP-based security checks across 6 categories (Kerberos delegation, ACL abuse, GPO hardening, password policy, legacy protocols, Tier-0 hygiene) and computes a 0–100 posture score:

```bash
zds-core ad scan --dc dc01.corp.local --domain corp.local --user DOMAIN\\auditor
```

### CISA SCuBA Cloud Baselines (`/scuba`)
Assess Microsoft 365 (ScubaGear) and Google Workspace (ScubaGoggles) security baselines:

```bash
zds-core scuba list all
zds-core scuba run --tenant default
zds-core scuba coverage
```

### Shadow AI, MCP Config Auditing & AI Security (`/shadow-ai`, `/shadow-builders`, `/aisec`)
- **MCP & Shadow AI Audit:** Inspects `mcp.json` / `claude_desktop_config.json` and endpoints for hardcoded API secrets (automatically redacted in reports), unencrypted remote MCP servers, shell pipes, unpinned `npx -y` commands, root filesystem mounts, and `sudo` escalation (`zds-core shadowai scan`).
- **Shadow Builders (`/shadow-builders`):** Tracks unsanctioned internally built web/AI apps (`zds-core shadow-audit`).
- **AI / LLM Security (`/aisec`):** Arcanum-mapped prompt-injection probing and AI threat modeling (`zds-core aisec --help`).

### 2026 Supply-Chain Auditor (`supplychain-audit`)
Audit any local repository or workspace in under a second for:
- Unpinned GitHub Actions tags (`uses: actions/checkout@v4` instead of 40-char commit SHAs)
- Dangerous `permissions: write-all` and `pull_request_target` workflows
- Malicious npm `preinstall`/`postinstall` hook worms (GlassWorm / Shai-Hulud patterns)
- Unsafe MCP server configurations

```bash
zds-core supplychain-audit .
zds-core supplychain-audit /path/to/repo --json
```

---

## 8. Threat Intelligence, 3D/2D Global Threat Map, EASM & Red Team

- **Threat Feeds & IOCs (`/threatintel`):** Add custom STIX/CSV/TXT feeds, sync Spamhaus DROP, DShield, and Tor exit lists, and match IOCs against your assets (`zds-core threatintel --help`, `zds-core ioc --help`).
- **Standalone 3D/2D Global Threat Map (`/global-intel`):** Built-in 60fps interactive **3D Globe**, **2D Tactical World Map**, and **ASCII Atlas** plotting only your real managed hosts and real synced threat IOCs (zero synthetic/fake dots). Automatically upgrades if you also run the optional SignalHunter console on port `8789`.
- **External Attack Surface Management (`/easm`):** Discover internet-facing subdomains, exposed ports, expired or weak TLS certificates (`zds-core easm --help`), and click **Investigate** on any external asset to open its interactive Cytoscape evidence relationship graph (`/easm/graph/{id}`).
- **Diamond Model (`/diamond`), Threat Hunting (`/hunting`), Red Team / BAS (`/redteam`):** Structure adversary campaigns, run built-in hunting hypotheses (`zds-core hunting`), and track MITRE ATT&CK detection/blocking coverage.
- **MITRE CALDERA (`/caldera`) & Malcolm PCAP Analysis (`/malcolm`):** Connect local CALDERA adversary emulation and Malcolm/Arkime packet analysis straight into ZDS Core tenants.

---

## 9. Incidents, Workflows, Cases, Forensics & Tamper-Evident Audit Chain

- **Incidents (`/incidents`) & Cases (`/case`):** Track open → investigating → containing → resolved incidents and group evidence into formal investigations (`zds-core incident`, `zds-core case`).
- **CIRP & Tabletop Exercises (`/cirp`, `/tabletop`):** Manage Cyber Incident Response Plans and run compliance-ready tabletop exercises.
- **Workflow Automation (`/workflows`):** Build trigger-based response playbooks with SSRF-protected webhooks, Slack, and Jira integrations (`zds-core workflow`, `zds-core integration`).
- **Forensics (`zds-core forensic`):** Evidence SHA-256 hashing, YARA rule validation, and memory image helpers.
- **Tamper-Evident Audit Log & Merkle Verification (`/audit`):** Every state-changing action is logged and anchored to an embedded cryptographic hash chain (`zds-core chain`, `zds-core verify`, `zds-core backup`). Filter the audit log live by action type on `/audit`.

---

## 10. 1-Click Reports & Federal Compliance Exports

Open **System → Reports** (`/reports`) for instant 1-click browser downloads (all tenant-scoped):

| Format | Endpoint / Button | Best For |
| --- | --- | --- |
| **Executive PDF** | `Download PDF` (`/reports/download-pdf`) | Board decks, leadership reviews, client deliverables |
| **Executive HTML** | `Download HTML` (`/reports/download-html`) | Single-file shareable / browser-printable report |
| **Findings CSV** | `All CSV` / `Critical Only` (`/reports/download-csv`) | Excel, Sheets, ticketing triage (formula-injection safe) |
| **OSCAL 1.1.2** | `Export` (`/reports/download-oscal`) | Machine-readable NIST SP 800-171 / CMMC L2 (SSP, AR, POA&M) |
| **CycloneDX 1.4 SBOM** | `CycloneDX SBOM` (`/reports/download-sbom`) | Software Bill of Materials compliance & supply-chain tracking |
| **CSAF 2.0 VEX** | `CSAF 2.0` (`/reports/download-csaf`) | Standardized vulnerability exploitability advisories |
| **Full Assessment JSON** | `Download JSON` (`/reports/download-json`) | SIEM ingestion, custom dashboards, automation pipelines |

All reports are also scriptable from the CLI (`zds-core report pdf|summary|assets|findings|compliance|breaches` and `zds-core export oscal|sbom|csaf`).

---

## 11. Attaching Local & Frontier AI Models + Custom Agents

ZDS Core uses lightweight built-in HTTP clients (zero bloated cloud SDKs) configured in `configs/models.json` and environment variables.

### Supported Local & Frontier Providers
- **Local Models (100% Private / Air-Gapped):**
  - **Ollama** (`http://localhost:11434` — Llama, Qwen, Mistral, DeepSeek, etc.)
  - **Any OpenAI-compatible local server** (LM Studio, vLLM, llama.cpp) by setting `"base_url"` under the `"openai"` provider in `configs/models.json`.
  - **Local CLI providers:** Claude CLI / Codex CLI (strictly isolated, never model-selected).
- **Frontier Cloud Models (Bring Your Own Key):**
  - **Anthropic Claude** (`ANTHROPIC_API_KEY`)
  - **OpenAI** (`OPENAI_API_KEY`)
  - **Google Gemini** (`GEMINI_API_KEY`)
  - **xAI Grok** (`XAI_API_KEY`)

### Example `configs/models.json` Snippet

```json
{
  "providers": {
    "ollama": {
      "base_url": "http://localhost:11434",
      "default_model": "llama3",
      "enabled": true
    },
    "anthropic": {
      "api_key_env": "ANTHROPIC_API_KEY",
      "default_model": "claude-sonnet-4-6",
      "enabled": true
    },
    "openai": {
      "api_key_env": "OPENAI_API_KEY",
      "base_url": "http://localhost:1234/v1",
      "default_model": "local-model",
      "enabled": true
    }
  },
  "fallback_chains": {
    "default": ["ollama", "anthropic", "openai"],
    "private_only": ["ollama"]
  }
}
```

### Attaching Your Own Custom Agents & Integrations
- **Endpoint Agent Protocol:** Register via `POST /api/v1/agents/register` using a tenant enrollment secret, then stream tasks over `GET /api/v1/agents/{id}/stream` and post telemetry to `POST /api/v1/agents/results/v2`.
- **REST Automation:** Authenticate with `X-API-Key: <key>` (and optional `X-Tenant-ID: <id>` for multi-tenant automation) against `/api/v1/*`.
- **Optional External Intel (Shodan, etc.):** ZDS Core ships with zero hardcoded personal API keys — set your own keys (e.g., `SHODAN_API_KEY`) in your host environment whenever you want optional enrichment.

---

## 12. Multi-Tenant MSP Mode, Hardening & Diagnostics

### Multi-Tenant Management (`/tenants`)
- Create separate isolated customers under **System → Customers** or via `zds-core tenant create --name "Acme" --slug acme`.
- Each customer gets isolated assets, findings, agents, reports, compliance posture, module toggles (**System → Settings**), and its own agent enrollment token.
- Once 2+ customers exist, the **Customer Switcher** appears automatically in the top horizon bar.

### Production Security Hardening Checklist
1. Always run with `--tls` (or `--tls-cert` / `--tls-key`) when binding to `0.0.0.0`.
2. Enable `--mtls` for per-agent client certificate authentication.
3. Never use `--no-auth` outside loopback development.
4. Run `zds-core doctor` after every upgrade to verify DB integrity, permissions, and bindings.
5. Periodically verify your tamper-evident chain (`zds-core chain verify`) and create encrypted custody backups (`zds-core backup`).

---

## 13. Complete CLI Quick-Reference

| Command | Purpose |
| --- | --- |
| `zds-core serve` | Start API + Web Dashboard + background threat-intel poller |
| `zds-core doctor` | Read-only health & configuration diagnostics |
| `zds-core apikey show \| rotate` | View or rotate your dashboard/API key |
| `zds-core internal discover \| scan` | Host discovery and port/banner scanning (native Go or Nmap) |
| `zds-core external scan` | External perimeter scanning |
| `zds-core pipeline` | Full discover → scan → enrich → correlate pipeline |
| `zds-core vuln sync-* \| correlate` | Sync KEV, EPSS, NVD, OSV, DFIR, Mandiant, Talos, Unit 42 |
| `zds-core supplychain-audit [dir]` | Audit GitHub Actions, npm hooks, and MCP configs |
| `zds-core ad scan` | 32-check Active Directory security assessment |
| `zds-core scuba run \| list \| coverage` | CISA SCuBA M365 & Google Workspace baselines |
| `zds-core shadowai scan \| list` | Shadow AI & MCP config governance |
| `zds-core aisec` | AI / LLM prompt-injection probing & threat modeling |
| `zds-core itdr` | Identity threat detection & response |
| `zds-core easm` | External attack surface discovery & certificates |
| `zds-core attackpath analyze` | Shortest attack paths & Tier-0 posture scoring |
| `zds-core report pdf \| compliance \| findings \| summary` | Generate CLI reports |
| `zds-core export oscal \| sbom \| csaf` | Export OSCAL 1.1.2, CycloneDX 1.4 SBOM, CSAF 2.0 |
| `zds-core edr` | Sync Wazuh, CrowdStrike, Defender, SentinelOne |
| `zds-core incident \| case \| workflow \| schedule` | Incident response, cases, playbooks, and cron automation |
| `zds-core tenant create \| list \| show` | Multi-tenant customer management |
| `zds-core chain \| verify \| backup` | Tamper-evident audit chain & encrypted backups |

---

*Zero Day Security — Built by Saint Zero Day. Free and open source for defenders everywhere.*
