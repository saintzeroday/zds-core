# Free Self-Serve External Assessment — Design

**Goal:** Lead generation. A visitor enters their domain + email on a public page. We run **passive-only** recon, email them a report, and capture a consented lead for the paid product. No login, no payment, no active scanning.

**Non-negotiables (carried from the brief):**
- Passive-only. No packet ever hits the visitor's hosts. Shodan/crt.sh/WHOIS/DNS resolvers only. Never `easm.DiscoverPorts`, `easm.FullDiscovery`, or `scanner.RunPortScan`.
- Shodan is a lookup of pre-existing scan data (`/shodan/host/{ip}`). **Never** `/shodan/scan`.
- Double opt-in before any report is sent.
- Hard denylist: `.gov`, `.mil`, critical-infra ranges, IP literals, internal/reserved space.
- Cache aggressively — Shodan credits are finite and the same domains recur.

Companion doc: `docs/passive-recon-inventory.md` (what already exists, reuse-vs-build classification).

---

## 1. Request flow

Nine states, persisted in a `free_assessment` row (see §4). Arrows are the happy path; every state can go to `rejected` or `failed`.

```
[public landing page]
   │  POST /api/v1/free-assessment  { domain, email }
   ▼
(1) validate & screen  ── fail ──▶  rejected  (400, generic reason; details logged not leaked)
   │  pass: domain valid, not denylisted, not IP literal, resolves to public IP,
   │        per-IP + per-email rate limits OK
   ▼
(2) submitted          ── send confirmation email with signed opt-in token (TTL 24h)
   │                       *** NO RECON YET — we do not spend Shodan credits pre-consent ***
   ▼   visitor clicks link:  GET /api/v1/free-assessment/confirm?token=...
(3) confirmed          ── consent_state = confirmed, consented_at = now
   │                       enqueue recon job (idempotent on assessment id)
   ▼
(4) queued  ─▶ (5) running  ── orchestrator runs all passive modules concurrently
   │                             (per-check timeout; partial results OK)
   ▼
(6) assessed           ── structured result persisted; posture score computed
   │                       render HTML + PDF report
   ▼
(7) report_ready ─▶ send report email (HTML inline body + PDF attachment) + unsubscribe link
   ▼
(8) delivered          ── lead is now nurture-eligible for the paid product
```

Status endpoint: `GET /api/v1/free-assessment/status?id=...` returns `{ state, submitted_at, message }` only — never the findings (findings go by email, gated on the click). This keeps the status endpoint safe to poll from the landing page without leaking recon results to an unconfirmed party.

**Key ordering decision — recon runs only after the click.** Spending Shodan credits before the email is confirmed is exactly the credit-burn abuse vector Phase 9 must defend. Deferring recon to `confirmed` means an attacker who submits `victim@example.com` with someone else's domain can't make us spend credits — the real mailbox owner has to click first. This is the single most important flow decision.

---

## 2. Job queue

**Reuse the in-repo pattern, add persistence.** `api/jobs.go` `JobTracker` is an in-memory map (live status, auto-reaped) — good for the dashboard's transient scans but **not durable**. The free assessment spans an email round-trip (minutes to hours between confirm and click) and must survive restarts, so the queue is **store-backed**.

Design:
- **Queue = the `free_assessment` table itself**, driven by `consent_state`/`state` columns. No external broker (Redis/NATS) — the repo is SQLite/Postgres single-binary; adding a broker violates the deployment model.
- A **worker pool** (bounded, e.g. 2–4 goroutines) started in `cmd/serve.go` polls for rows in `state = queued`, claims one via a transactional `UPDATE ... SET state='running', worker_claimed_at=now WHERE id=? AND state='queued'` (optimistic claim, safe for multiple workers / multiple app instances against Postgres).
- **Concurrency budget is global, not per-request.** A single semaphore caps total in-flight Shodan-touching assessments so a burst of confirmations can't fan out into a credit spike. Per-assessment, the orchestrator fans out its own checks (Phase 4) under per-check timeouts.
- **Retry:** transient failures (Shodan 429/5xx after backoff, DNS timeout) → requeue with attempt counter, capped (e.g. 3). Exhausted → `failed`, and we still ship a partial report if any module succeeded (brief: partial report must ship).
- **Live status** for the polling endpoint is read straight from the row; optionally mirror into `JobTracker` for the existing dashboard's job list so ops can see free assessments alongside scans.
- **Stale-claim reaper:** rows stuck in `running` past a deadline (worker crashed) are reset to `queued`.

Idempotency: enqueue keys on assessment id; a double-click on the confirm link doesn't enqueue twice (guarded by the `state='queued' WHERE state='confirmed'` transition).

---

## 3. Reuse vs. new — per module

Pulled from the Phase 1 inventory. "Reuse" = call existing exported code. "Extend" = build on an existing type. "New" = build fresh.

| Module | Decision | Detail |
|--------|----------|--------|
| SPF / DKIM / DMARC parsing | **Reuse** | `email.ParseSPF/AnalyzeSPF`, `ParseDKIM/AnalyzeDKIM`, `ParseDMARC/AnalyzeDMARC`, `ScoreDomain`. Pure parsers, zero network. |
| DNS record retrieval (TXT/MX/NS) | **New (thin)** | No `LookupTXT` in repo. Build a small resolver helper: TXT at apex (SPF), TXT at `_dmarc.<domain>` (DMARC), TXT at `<selector>._domainkey.<domain>` (DKIM, common selectors), MX, NS, A/AAAA. Feed strings into the reused parsers. Use an SSRF-guarded resolver. |
| Subdomain enum | **Reuse (resolver-only)** | `easm.DiscoveryEngine.DiscoverSubdomains` — resolver brute-force, no host contact. Inject the guarded resolver via the overridable `lookupHost`/`lookupCNAME` fields. |
| Cert Transparency | **Reuse** | `easm.DiscoveryEngine.CheckCertTransparency` (crt.sh). Passive. |
| TLS / cert analysis | **Reuse (offline)** | `easm.Engine.CheckCertificate`, `ScoreAsset`. Operates on cert metadata sourced from **crt.sh + Shodan `ShodanCert`** — we do NOT dial the target for a live cert (that's active). |
| Shodan host data | **Extend** | Extend `enrichment.ShodanEnricher` (Client A — already has LRU cache + rich `Services`/`SSL`/`HTTP` types) with rate-limiting + backoff (borrow Client B's `common` pattern) and a **store-backed** cache (Phase 3). |
| Service fingerprint / ports / vulns | **Reuse (via Shodan only)** | All open-port / product-version / CVE data comes from Shodan's pre-existing scan data. No active nmap. |
| WHOIS | **Reuse or copy** | `zds-intel/.../whois.Client.LookupDomain`. Cross-module dep or copy the small connector. Registrar, age, expiry, nameservers. |
| Risk / posture scoring | **Reuse + wrap** | `easm.Engine.ScoreAsset` for per-asset; a new top-level posture aggregator (Phase 6) rolls asset scores + email score + Shodan exposure into one 0–100 grade. |
| Breach / credential exposure | **New / deferred** | Does not exist. HIBP domain search needs a subscribed key + domain-ownership proof. Design decision: **defer to a labeled "not checked in free tier" line** unless a key is configured; if configured, only report counts, never credentials. |
| Orchestrator | **New** | `easm.FullDiscovery` is serial + active. Build a new concurrent, per-check-timeout, partial-result orchestrator that composes only the passive blocks above (Phase 4). |
| Report (HTML/PDF) | **Reuse infra + new template** | `report/pdf.go` exists for the paid product; add a new standalone, email-safe template (Phase 6). |
| Email send | **Reuse** | `notify.EmailNotifier` (SMTP + STARTTLS). Confirmation + report + unsubscribe. |
| HTTP endpoint / middleware | **Reuse** | `api/middleware.go` `rateLimit`, `clientIP`, `securityHeaders`, `maxBodySize`, `requestLogger`. Add public (unauthenticated) routes following existing `routes_*.go` shape. |
| Persistence | **New table + migration** | New `free_assessment` (+ optional `free_assessment_result`) table as migration **V34** in `store/sqlite.go` and the Postgres path. |

---

## 4. Data retention

We collect the minimum for the lead + consent audit trail, and we age it out.

**Stored per submission (`free_assessment`):**
- `id` (uuid/ulid), `domain`, `email`, `requester_ip`, `user_agent`
- `state`, `consent_state` (`pending` → `confirmed` → `unsubscribed`), `consented_at`
- `confirm_token_hash` (store a **hash**, not the token), `token_expires_at`
- `submitted_at`, `assessed_at`, `delivered_at`
- `attempt_count`, `last_error`
- `unsubscribe_token_hash`

**Recon results (`free_assessment_result`)** — the structured orchestrator output + rendered report blob (or a path). This is derived, regenerable data.

**Retention policy:**
- **Recon results + rendered reports: 30 days**, then purged (regenerable; no reason to hold internet-exposure snapshots of third parties long-term). A background sweep deletes.
- **Lead record (domain, email, consent state, timestamps): retained** as long as consent stands — this is the business purpose. On unsubscribe, we keep a suppression record (hashed email + unsubscribed flag) and drop the rest.
- **Raw requester IP: 90 days** for abuse investigation, then truncated/hashed.
- **Shodan cache: TTL-based** (see Phase 3), independent of the assessment lifecycle — keyed by IP, shared across all submissions, aged by `last_seen`.
- **No secrets stored.** API keys are env-only. Confirmation/unsubscribe tokens stored **hashed**.
- **Consent audit:** never hard-delete the consent transition history for a delivered report (proof of double opt-in) — soft-retain minimal `{email_hash, domain, consented_at, ip}` even after content purge.

Compliance posture: double opt-in + unsubscribe + minimal retention + "publicly available data only" disclosure aligns with CAN-SPAM (unsubscribe, physical address in footer) and GDPR-style consent capture. Legal review is an operator action item, not a code concern.

---

## 5. Abuse controls (design-level; Phase 9 attacks these)

The three threats to defend: **scanning proxy**, **email spam relay**, **Shodan credit burn**.

**Input screening (before anything else):**
- Strict domain validation: RFC-1035 label rules, registrable-domain shape, max length, lowercase-normalized, punycode-aware. Reject anything that isn't a hostname.
- **Reject IP literals** (v4/v6) outright.
- **Resolve then re-check:** after resolution, reject if any resolved IP is in **private/loopback/link-local/reserved/CGNAT** space (RFC 1918, 127/8, 169.254/16, ::1, fc00::/7, 100.64/10, 0.0.0.0/8, etc.). Prevents SSRF/internal-target abuse. Re-validate at use time (DNS-rebinding defense — don't trust the pre-check resolution).
- **Hard denylist:** `.gov`, `.mil`, and known critical-infrastructure IP ranges. Configurable list, fail-closed.

**Anti-spam-relay (the email vector):**
- **Recon and the report email are gated on the confirmation click** — we email a *confirmation* to an address the submitter typed, exactly one message, and nothing else unless they click. An attacker can't use us to blast arbitrary victims with report content because content only goes to a confirmed mailbox.
- **Per-email rate limit** (e.g. N confirmations per email per day) and **per-IP rate limit** on submissions (reuse the token-bucket pattern from `api/middleware.go`, but persistent/coarser since these are expensive ops).
- **Per-(email,domain) dedupe:** a repeat submission returns the cached result / existing pending state, doesn't re-trigger.
- Confirmation email itself is plain, single, non-recurring, with the domain and an unsubscribe/ignore instruction — so even the one pre-consent email isn't weaponizable at scale (rate-limited + generic).

**Anti-credit-burn (the Shodan vector):**
- **No Shodan call before confirmation.** Unconfirmed submissions cost zero credits.
- **Store-backed aggressive cache** keyed by IP with a long TTL; the same domain/IP resubmitted serves from cache. Recurring domains ≈ free.
- **Global daily Shodan budget cap** — a hard ceiling on host lookups/day across all assessments; over budget → queue/defer, never overspend.
- **Per-domain IP fan-out cap** — a domain with hundreds of subdomains can't translate into hundreds of Shodan lookups; cap the number of distinct IPs we look up per assessment.
- **`/shodan/host/{ip}` only**, enforced in code; on-demand scan endpoint is never called.

**Anti-scanning-proxy:**
- Passive-only by construction: the only "target contact" is DNS resolution (unavoidable, cheap, non-intrusive) and resolver-only subdomain guessing. No TCP connect, no TLS dial, no HTTP GET to the target. So we can't be turned into a port scanner or a request cannon aimed at a victim.
- The denylist + private-range rejection also stop someone from pointing us at internal infrastructure.

**Observability:**
- **Log every submission** with requester IP, domain, email (hashed in logs), timestamp, decision (accepted/rejected + reason). Reuse `requestLogger`.
- Metrics: submissions, confirmations, reports sent, Shodan credits spent/day, rejections by reason — so credit burn or abuse spikes are visible.

---

## 6. Component/package layout (proposed, no code yet)

- `freeassess/` (new package) — orchestrator, types, posture aggregation, report rendering. Depends on `email`, `easm`, `enrichment`, `store`, `notify`.
- `api/routes_freeassess.go` — public POST/GET/confirm/unsubscribe handlers, following `routes_*.go` conventions.
- `store/` — migration V34 + `FreeAssessment*` CRUD methods, both SQLite and Postgres paths.
- `web/templates/` — landing page (Phase 8) in the existing ZDS design system; report template (Phase 6) standalone/email-safe.
- Env: `SHODAN_API_KEY` (already the convention), plus SMTP settings already wired in `cmd/serve.go`. New optional: `ZDS_FREEASSESS_DAILY_SHODAN_BUDGET`, `ZDS_FREEASSESS_BASE_URL` (for building confirm/unsubscribe links).

---

## Open decisions for maintainers

1. **Breach check in free tier?** Deferred-and-labeled (default) vs. wire a HIBP key. I'll build the labeled-"not checked" line and leave a config hook.
2. **Cross-module WHOIS:** import `zds-intel` as a dependency vs. copy the ~small whois connector into `freeassess/`. Leaning copy (keeps the free feature self-contained, no cross-module coupling).

Neither blocks Phases 3–8; I'll proceed with the defaults above and flag them again if you want the other path.
