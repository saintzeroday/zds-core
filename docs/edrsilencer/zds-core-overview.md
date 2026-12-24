# ZDS Core — What It Is, What It Does, Where It's Going

*Built by Zero Day Security LLC. One self-contained Go binary — a CLI, a REST API, and a
web dashboard — with an embedded SQLite database and no agents required to get started.*

---

## The idea in one line

Most shops stitch together a dozen tools — a scanner here, a vuln feed there, an AD
auditor, an EDR console, a forensics suite — and pay for the seams. **ZDS Core folds the
core of that stack into a single binary** you can run internally, externally, or air-gapped,
and it produces evidence-grade output (SHA-256 fingerprinted findings, MITRE ATT&CK IDs,
OSCAL/compliance exports).

## Maturity legend
- **✅ Validated** — built, unit-tested, and run against real infrastructure (a live Windows
  AD lab, real 12–14 GB memory captures, real scan data).
- **🧪 Scaffolded** — built and unit-tested, not yet exercised against live infrastructure.

---

## What it does today

**Asset discovery & scanning ✅** — `discover → scan → enrich → normalize → store`. nmap
sweeps, service/version detection, credentialed Windows enrichment (WinRM/PowerShell) that
builds a software SBOM. Every asset is scoped internal/external; findings dedupe by
fingerprint so re-scans don't pile up.

**Vulnerability management ✅** — multi-source feeds: KEV (known-exploited), EPSS (exploit
probability), NVD, OSV, CISA Vulnrichment. Correlates CVSS/EPSS/KEV onto your findings,
tracks end-of-life software, and every sync supports an offline `--file` mode for
classified/air-gapped use.

**Active Directory security ("SaintKnight") ✅** — 31 LDAP checks across account security,
Kerberos, delegation, GPO, infrastructure, and AD Certificate Services. 0–100 hardening
score. *Validated against a real domain controller — caught weak password policy, excessive
admins, missing LAPS, LDAP signing disabled.*

**Patch management ✅** — scans for missing Windows updates over WinRM, then approves,
deploys, and verifies remotely. *Validated: installed a real KB on a live DC in 97 seconds.*

**Memory forensics ✅** — a pure-Go Windows kernel forensics engine, no runtime dependencies:
- `forensic edrhook` — finds injected code (malfind) and inline ntdll hooks; INFECTED/CLEAN
  verdict with the offending PID and malware location.
- `forensic edrsilencer` — detects EDRSilencer / WFP-based EDR silencing straight from the
  BFE registry policy store, with `netscan`/`svcscan` corroboration.
- `forensic memscan` — byte-level anti-EDR/injection triage with a clean-vs-dirty diff.
- Reads flat raw images **and** Windows crash dumps (.dmp). *Validated against real 12–14 GB
  Windows 11 captures; auto-detected values match Volatility exactly.*

**Endpoint / EDR integration 🧪** — one provider interface for Wazuh, CrowdStrike,
SentinelOne, and Microsoft Defender, plus endpoint collectors (file integrity, process list,
network connections).

**Cloud & M365 posture 🧪** — CSPM for AWS/Azure and an 18-check, SCuBA-aligned Microsoft 365
scanner over Graph.

**Governance & reporting ✅/🧪** — Shadow-Builder / Shadow-AI discovery (find employee-built
and AI tools wired to prod without IT), OSCAL exports (SSP, assessment results, POA&M), and a
multi-tenant model so one install can serve many customers with airtight isolation.

---

## Where it's going

- **From assessment to continuous** — scheduled re-scans, drift detection, and a live posture
  score rather than point-in-time reports.
- **Forensics depth** — broaden the native memory engine (bitmap crash dumps, more evasion
  classes beyond injection/hooks/WFP-silencing), and grow the build-independent auto-discovery
  approach so detections survive Windows updates without waiting on symbol tables.
- **Blue-team automation** — turn findings into guided remediation and, where safe, one-click
  fixes (the patch-management workflow is the template).
- **Compliance on tap** — expand OSCAL and framework mappings (NIST 800-53/171, CMMC) so an
  assessment produces the paperwork, not just the findings.
- **Air-gap and regulated markets first** — the single-binary, offline-capable design is aimed
  squarely at environments where SaaS security tooling isn't allowed.

---

## Why it's built the way it is

- **One binary, one database, no mandatory agents.** Easy to drop into hard environments.
- **Evidence-grade by default.** Fingerprinted findings, ATT&CK IDs, exportable compliance
  artifacts — output you can hand to an auditor.
- **Validated, not just written.** The ✅ items ran against real infrastructure, and the
  labels above tell you exactly what's proven vs. scaffolded — no inflated claims.
- **Defense in depth as a design principle.** Systems fail and people fail; the tooling
  assumes it and layers checks accordingly.
