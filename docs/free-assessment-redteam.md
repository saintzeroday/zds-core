# Free Assessment — Red-Team Notes (Phase 9)

I attacked my own public endpoint against three abuse goals: **scanning proxy**, **email spam relay**, and **Shodan credit burn**. Below is what held, what didn't, and what I fixed.

## Scanning proxy — held, no change needed

The feature never opens a connection to the target or to any resolved IP. Every outbound path was traced:

- **DNS** (`freeassess/dns.go`, `subdomains.go`) uses `net.DefaultResolver` — packets go to the host's recursive resolver, never to a victim. Wildcard/rebinding DNS only changes the *answer*; it cannot steer traffic at a victim.
- **CT lookup** hits a fixed host (`crt.sh`); the domain is charset-restricted by `ValidateDomain`, so no host/URL injection.
- **WHOIS** dials a server from a fixed TLD map (unknown → `whois.iana.org`), never attacker-controllable.
- **Shodan** is queried *by IP* — it never dials the IP. Cert data comes from Shodan banners, not a live TLS handshake.

Resolved target IPs are used **only** as Shodan lookup keys, and `publicIPs`/`isPublicIP` filters private/reserved space first. Since nothing ever dials a resolved IP, there is no scanning-proxy primitive even if the filter missed a range. **Verdict: not achievable.**

## Email spam relay — one finding, FIXED (M1)

**M1 (Medium): the pre-consent confirmation email was an unsolicited, no-opt-out message reflecting an attacker-chosen domain string to any victim address.**

An attacker could POST `{"domain":"attacker-chosen.com","email":"victim@target.com"}` and the server would email the victim, from the trusted sender, a confirmation referencing the attacker's domain — with no way to opt out (the unsubscribe token was only minted at report time). Bounded to `PerEmailPerDay` per address, and the domain was charset-limited (no HTML/markup injection), but still a real low-volume harassment vector.

**Fix (`freeassess/service.go`, `mailer.go`):**
- The unsubscribe token is now minted at **submit** time and its link is included in the confirmation email itself. A victim who never confirms can suppress all further contact with one click (`TestConfirmationHasWorkingOptOut`).
- Clicking it adds the address to the suppression list, so any later submission for that address is refused (`ErrSuppressed`).
- Lowered the default `PerEmailPerDay` from 3 → 2.

**Verified as already-safe (no change):**
- **CRLF header injection:** `To` is a validated bare address (`mail.ParseAddress`), `Subject` contains only the CRLF-rejecting validated domain, `From` is static. No newline reaches a header.
- **Report to a non-opt-in party:** the report sends only after `Confirm`, which requires the raw token that exists only in the email sent to the submitted address. An attacker cannot confirm on a victim's behalf. Report body is `html/template` auto-escaped (`TestRenderHTML_EscapesInjection`).

## Shodan credit burn — one finding, FIXED (L1)

Recon is genuinely gated on confirmation (`Submit` runs none; only the worker → `Assess` does, over `ClaimQueued` confirmed rows). Per-assessment fan-out is capped (`MaxShodanIPs`, default 10, de-duplicated). A global daily budget hard-caps live spend.

**L1 (Low): the daily budget was consumed by cache hits — a cheap way to deny the feature.**

The budget originally lived in `freeassess` and was decremented *before* the enricher's cache was consulted, so repeatedly assessing already-cached IPs (via disposable emails) burned the daily budget at zero credit cost, exhausting it for real prospects.

**Fix:** moved the budget into the Shodan enricher (`enrichment/shodan.go` + `WithDailyBudget`), where it is checked **after** both cache layers miss and only before a live API call. Cache hits are now exempt (`TestShodanEnricher_DailyBudget`). The orchestrator detects `ErrDailyBudgetExhausted` and records `BudgetExhausted` on the report without failing the check (`TestDailyShodanBudget`).

## Minor items

- **`isPublicIP` reserved-range gaps** (`192.88.99.0/24`, IPv6 `2002::/16`, `64:ff9b::/96`): not exploitable (no dial), but added to the reserved list as defense-in-depth in case a live probe is ever introduced.
- **`clientIP` ignores `X-Forwarded-For`** — deliberate (matches the repo). Header spoofing cannot bypass the rate limiters. **Deployment caveat:** if this is fronted by a load balancer/CDN, all clients collapse to the LB IP and share one bucket. Terminate the public listener directly, or add trusted-proxy handling before trusting XFF. Documented, not code-fixed.
- **`dailyBudget` is in-memory/per-process** — resets on restart. Accepted: only an operator can restart the server. Persisting the counter is possible future work.
- **TOCTOU on the store rate-limit count** — concurrent submits from one IP can each pass the count check before rows commit, marginally exceeding the hourly cap. The in-memory burst limiter (10/min) blunts this; not worth a lock.
- **Numeric-TLD domains** pass `ValidateDomain` — harmless under the no-dial model.

## Independent security audit (3 reviewers)

A follow-up security pass ran three independent reviews: a passive-egress trace, an
appsec deep-dive, and the security-review skill's identification pass.

**Passive-safety: PASSIVE-SAFE.** Every outbound call reachable from the feature was
traced. No code path connects to an assessed target's own host or IP — the target
only appears as payload (DNS query name, crt.sh query param, WHOIS query string, or
the IP path segment sent to api.shodan.io). `easm.DiscoverPorts`, `easm.FullDiscovery`,
`scanner.RunPortScan`, and `/shodan/scan` have **zero call sites**. We cannot scan or
damage a target's website.

**AppSec: no HIGH/MEDIUM exploitable vulns.** SQLi (parameterized), SMTP header/body
injection (bare-address + `[a-z0-9.-]` domain validation), XSS (`html/template` +
escapers), SSRF (host/protocol not attacker-controllable; private/reserved IPs filtered
before use), token security (256-bit crypto/rand, SHA-256-hashed, expiry, state-guarded),
secrets, and access control all independently confirmed defended.

Fixes applied from the audit:
- **Confirm/unsubscribe URL vs route mismatch (functional):** email links targeted
  `/free-assessment/*` but routes were under `/api/v1/free-assessment/*` — the opt-in
  links would 404. Moved the user-facing confirm/unsubscribe routes to `/free-assessment/*`
  to match the emails; JSON API (submit/status) stays under `/api/v1`.
- **Shodan key leak (low):** a transport-error `*url.Error` carried `?key=<SHODAN_API_KEY>`
  in its string; now the error is rebuilt from the IP only, so the key can never reach logs.
- **Burst limiter coverage (low):** status and unsubscribe now also go through the per-IP
  burst limiter.
- **crypto/rand error (hygiene):** token/ID generation now panics on RNG failure instead
  of silently producing a predictable token.
- **Confirm idempotency (UX):** a double-click on a confirmation link is now a clean no-op
  success instead of "link invalid"; the state guard still makes confirmation single-execution.
- **Defense-in-depth:** pinned `CheckRedirect` on the Shodan client (never follow a redirect
  to another host); capped total CT names tracked.

## Test coverage added
- `TestConfirmationHasWorkingOptOut` — M1 opt-out from the confirmation email.
- `TestShodanEnricher_DailyBudget` — L1 cache-hit exemption.
- `TestDailyShodanBudget` — orchestrator records budget exhaustion, keeps a partial result.
- `TestEndToEndDoubleOptIn` — no recon / no report before the opt-in click.
