# ZDS Core — Capability Overview

*A single self-contained security platform. One Go binary, one embedded database,
no agents required to start. This is the map of what it does.*

Built by Zero Day Security. Module `github.com/saintzeroday/zds-core`, Go 1.25+,
SQLite (WAL). Ships as one binary with a CLI, a REST API, and a web dashboard.

---

## Maturity legend

Everything below is labeled so you know what's proven vs. on the roadmap:

- **✅ Validated** — built, unit-tested, and run against real infrastructure (a live
  Windows AD lab, real memory captures, real scan data).
- **🧪 Scaffolded** — built and unit-tested, not yet exercised against live infra.

---

## 1. Asset Discovery & Scanning ✅

The core pipeline: **discover → scan → enrich → normalize → store.**

- **Host discovery** — nmap-based sweep (`-sn`, with `-Pn` for hosts that block ping).
- **Port & service scanning** — nmap `-sV`; populates port/protocol/service per host.
- **Windows enrichment** — credentialed WinRM/PowerShell pull of OS, domain role,
  and installed software (feeds the SBOM).
- **Context-aware** — every asset is scoped `internal` or `external`; the same IP can
  live in both. Findings dedupe by SHA-256 fingerprint so re-scans don't pile up.

## 2. Vulnerability Management ✅

- **Multi-source vuln feeds** — KEV (known-exploited), EPSS (exploit probability),
  NVD, OSV, and CISA Vulnrichment. Each source updates only its own fields.
- **Correlation** — propagates CVSS / EPSS / KEV data onto your findings.
- **End-of-life tracking** — endoflife.date integration, BOD 25-01/26-02 style reporting.
- **Air-gap ready** — every feed sync supports `--file` for offline/classified use.

## 3. Active Directory Security — "SaintKnight" ✅

- **31 LDAP security checks** across 6 categories: account security, Kerberos,
  delegation, GPO, infrastructure, certificate services.
- 0–100 hardening score, MITRE ATT&CK IDs on every finding.
- *Validated against a real domain controller: caught weak password policy, excessive
  admins, missing LAPS, LDAP signing disabled.*

## 4. Patch Management ✅

- **Scan** for missing Windows updates (WUA COM over WinRM).
- **Deploy & install** remotely via scheduled task (runs as SYSTEM).
- Full workflow: scan → approve → deploy → verify, with policies and dedup.
- *Validated: installed a real KB on a live DC in 97 seconds and confirmed on re-scan.*

## 5. Memory Forensics ✅  *(the part your friend cares about)*

Two layers, both pure-Go, no external dependencies at runtime:

- **`forensic memscan`** — streams a raw memory image (any size, flat memory use) for
  anti-EDR / injection indicators, a mini pure-Go YARA matcher, entropy regions, and a
  **clean-vs-dirty diff**.
- **`forensic edrhook`** — a native Windows kernel forensics engine: finds the page-table
  base and kernel with no hardcoded offsets, enumerates processes, walks VADs and
  loaded modules, detects injected executable memory (malfind) and inline ntdll hooks,
  and returns an **INFECTED/CLEAN verdict + offending PID + malware location**.
- *Validated against real 13.75 GB Windows 11 captures — auto-detected values matched
  Volatility exactly. See `docs/edr-hook-writeup.md`.*

## 6. Endpoint / EDR Integration 🧪

- Universal provider interface for **Wazuh, CrowdStrike, SentinelOne, Microsoft Defender**.
- Endpoint agent collectors: file-integrity (FIM), process list, network connections,
  with OS-specific readers. Windows service + macOS agent.

## 7. Cloud & Microsoft 365 Posture 🧪

- **CSPM** for AWS and Azure (misconfiguration checks).
- **M365 scanner** — Microsoft Graph, 18 checks (SCuBA-aligned) for tenant posture.

## 8. Network & Email Security 🧪

- Firewall config parsers, IDS alert ingestion.
- **Email auth analyzer** — DMARC / SPF / DKIM.

## 9. Threat Intelligence & IOCs ✅

- IOC model + storage (type, value, source, severity, tags).
- RSS/feed parsers: Mandiant, Talos, DFIR Report, Unit 42; IP blocklists (Spamhaus,
  DShield, Tor exits).
- Correlates IOCs against your findings.

## 10. Detection Engineering & Threat Hunting 🧪

- **Detection rules** — YAML-based engine with 20+ built-ins.
- **Hunting** — saved searches and notebooks over an FTS5 event store.
- **UEBA** — behavioral baselines for anomaly detection.

## 11. Red Team / ATT&CK 🧪

- ATT&CK technique coverage heat-map, breach-and-attack-simulation result tracking,
  detection-gap analysis, threat-actor → technique mapping.

## 12. Digital Forensics & Incident Response 🧪 / ✅

- **Evidence handling** ✅ — SHA-256 hashing with a tamper-evident chain of custody.
- **YARA** ✅ — rule parse/validate, plus the pure-Go matcher in memscan.
- **Timeline** ✅ — reconstruct events across sources.
- **Case management** 🧪 — case lifecycle, workflow automation, notifications.

## 13. Governance, Risk & Compliance ✅

- **OSCAL 1.1.2 exports** — System Security Plan, Assessment Results, POA&M.
- **Frameworks** — NIST 800-171 R2 / CMMC L2 gap analysis; selectable methodology
  scanning (NIST / HIPAA / CIS).
- **SBOM** — CycloneDX 1.4 from real enrichment data.
- **VEX** — CSAF 2.0 (gated on real CVE findings).
- Risk register and policy lifecycle 🧪.

## 14. Application Security 🧪

- SARIF ingestion (static-analysis results), SBOM analysis.

## 15. Shadow IT / Shadow AI Governance 🧪

- **Shadow Builder** — discovers employee-built apps wired to prod without IT, across
  three sources (external scan, endpoint agent, human intake) merged into one model,
  with a sanctioned-path workflow. Consent-gated, secrets redacted at source.
- **Shadow AI** — catalogs commercial AI tool usage (ChatGPT, Ollama, etc.).

---

## Platform & Interfaces

- **CLI** — every capability is a subcommand (`discover`, `scan`, `enrich`, `ad`,
  `patch`, `vuln`, `report`, `export`, `forensic`, …).
- **REST API** ✅ — 105+ endpoints, API-key / session / JWT auth, tenant-scoped.
- **Web dashboard** ✅ — 24 pages, HTMX + server-rendered templates + self-hosted
  compiled Tailwind (no third-party requests; strict CSP). Monochrome "instrument
  panel" design where severity is the only color.
- **Reports** ✅ — summary, assets, findings, compliance, breaches; text, JSON, and PDF.
- **Multi-tenancy** ✅ — every table is tenant-scoped; airtight isolation for hosting
  many customers on one install.
- **Air-gap / offline** ✅ — Ed25519-signed update manifests and offline data bundles.
- **Self-contained** — one binary, embedded SQLite (with a PostgreSQL driver
  abstraction), no config files required to run.

---

## The design philosophy

Defense in depth, no shortcuts. Findings state exactly what was inspected so downstream
claims stay truthful — the tool says "no hooks present" when that's the truth, not
"clean" to look good. Built to protect the people who trust it with their security.

*Overview generated from the ZDS Core `PROGRESS.md` capability tracker.*
