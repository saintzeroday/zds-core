# ZDS Core

**Open-source cybersecurity defense platform — single standalone executable for Windows, macOS, and Linux, zero external database dependencies, built for real-world defenders.**

ZDS Core unifies cross-platform endpoint behavioral detection (**Sentinel Swarm**), live **Network Topology Mapping**, built-in host/port scanning, CISA KEV/EPSS/BOD 26-04 triage, identity threat detection (ITDR), AI/MCP security, supply-chain auditing, EDR integrations, incident response, and 1-click executive/compliance reporting into one self-hosted Go executable with an embedded web dashboard.

---

## Quick Start (30 Seconds)

### Option 1: Windows All-in-One Installer (Recommended for Windows)

```powershell
irm https://raw.githubusercontent.com/saintzeroday/zds-core/main/scripts/install.ps1 | iex
zds-core serve
```

Or from a local clone (`-InstallService` registers ZDS Core as a native Windows Service):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -InstallService
```

Works standalone out of the box (built-in pure-Go scanner included; installs Nmap automatically via `winget` when available).

### Option 2: macOS & Linux All-in-One Installer

```bash
curl -fsSL https://raw.githubusercontent.com/saintzeroday/zds-core/main/scripts/install.sh | bash
zds-core serve
```

### Option 3: Docker Compose

```bash
docker compose up -d --build
docker exec zds-core zds-core apikey show
```

### Option 4: Build from Source (Go 1.26+)

```bash
go build -ldflags="-s -w" -o zds-core .
./zds-core serve
```

Open the printed dashboard URL (`http://127.0.0.1:8443/` or `https://127.0.0.1:8443/`) and sign in with the key from `zds-core apikey show`.

### Deployment & Security Notes

- **Authentication model:** Current releases authenticate operators with one shared admin API key (`zds-core apikey show`) and dashboard session cookies; multi-user RBAC and MFA are tracked on the roadmap (`ROADMAP.md`).
- **Docker Compose & remote agents:** `docker-compose.yml` binds `127.0.0.1:8443:8443` by default so only the local host can reach it. To allow remote `zds-agent` endpoints on other machines to connect, change the port mapping to `8443:8443` and keep `--tls` enabled.
- **Docker Desktop network discovery:** Running LAN host discovery from inside Docker Desktop (Windows/macOS) can return false-positive live hosts (including `.0` and `.255`) because Docker Desktop's virtual networking synthesizes TCP RST replies. Run network discovery natively on the host or via Linux host networking for accurate LAN results.
- **Tamper-evident ledger:** Embedded mode detects accidental corruption and simple edits. For strong tamper resistance against local file access, pin the genesis public key via `ZDS_CHAIN_ROOT_PUBKEY` and anchor checkpoints externally (`zds-core chain checkpoint`) or run a separate remote ledger daemon (`--chain-endpoint`).

---

## Core Capabilities

- **Command Bridge & Interactive Network Topology Map** — Drag/zoom `/24` subnet topology, open-port badges, lateral-movement exposure paths, Ferrari-grade risk index, `⌘K` command palette, and built-in 3D/2D Global Threat Map (zero external CDNs, works 100% air-gapped in Chrome, Edge, Safari, and Firefox).
- **Sentinel Behavioral Detection & Swarm Containment** — Deterministic cross-OS (Windows, Linux, macOS) rules covering ClickFix Run-dialog attacks, rogue RMM tools, BYOVD/EDR killers (with built-in offline LOLDrivers baseline), browser/developer infostealers, agentic LLM C2, and CI/CD secret exfiltration — with multi-host correlation and signed, reversible containment (*Models Propose / Policy Authorizes / Tools Execute*).
- **Built-in Standalone Scanner & Vulnerability Feeds** — Pure-Go host discovery and TCP port/banner scanner (automatically uses Nmap when installed) paired with background CISA KEV, BOD 26-04 72-hour SLA tracking, EPSS, NVD, OSV, and threat blocklist sync.
- **Identity, Cloud, AI & Supply-Chain Defense** — ITDR rules for device-code phishing, rogue MFA/passkey enrollment, third-party OAuth abuse, and post-reset token replay; CISA SCuBA baselines; Shadow AI & MCP config auditing; and `zds-core supplychain-audit` for GitHub Actions and npm `postinstall` attacks.
- **1-Click Reports & Compliance Exports** — Generate Executive PDF, Executive HTML, formula-safe CSV, Full Assessment JSON, OSCAL 1.1.2 (NIST SP 800-171 / CMMC L2 SSP, Assessment Results, POA&M), CycloneDX 1.4 SBOM, and CSAF 2.0 VEX straight from the web dashboard.
- **Zero-CGO Single-Binary Architecture** — Embedded pure-Go SQLite (WAL mode), self-hosted fonts/CSS/JS/HTMX, and tamper-evident hash-chained audit logging.

---

## Testing & Verification

```bash
go vet ./...
go test -short -count=1 ./...
go test -race -count=1 ./sentinel/... ./itdr/... ./scanner/... ./web/... ./api/... ./store/...
./zds-core supplychain-audit .
```

---

## Documentation

- [**Complete Start-to-Finish Operator & Defender Guide**](./docs/COMPLETE_USER_GUIDE.md)
- [Architecture Overview](./ARCHITECTURE.md)
- [Capabilities](./CAPABILITIES.md)
- [Dashboard Guide](./docs/dashboard-guide.md)
- [Contributing](./CONTRIBUTING.md)
- [Security Policy](./SECURITY.md)

---

## Licensing

ZDS Core is dual-licensed:

- **Open Source:** [GNU Affero General Public License v3.0 (AGPL-3.0)](./LICENSE) — free for defenders, teams, and organizations to self-host, inspect, and modify.
- **Commercial / OEM:** Available for proprietary embedding, closed-source SaaS hosting, and enterprise support/SLAs — see [COMMERCIAL-LICENSE.md](./COMMERCIAL-LICENSE.md).

Third-party attributions are listed in [NOTICE](./NOTICE).
