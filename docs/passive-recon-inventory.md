# Passive Recon Capability Inventory

**Purpose:** Catalog every passive reconnaissance capability already in `zds-core`, so the free self-serve external assessment feature reuses what exists instead of rebuilding it. Classification of each capability as **PASSIVE** (queries third-party data only) vs **ACTIVE** (connects to the target's own infrastructure) is the load-bearing distinction — the free assessment is **passive-only**.

Date: 2026-08-01. Module: `github.com/saintzeroday/zds-core`.

---

## Classification legend

- **PASSIVE — third-party**: queries a data provider (Shodan, crt.sh, WHOIS registry, public CT logs, reputation DBs). Never sends a packet to the target's hosts.
- **PASSIVE — resolver**: performs DNS resolution against public/configured resolvers. Queries the target's *records* but does not connect to the target's *hosts*. Safe for passive-only.
- **BORDERLINE**: DNS brute-force enumeration. Uses only resolvers (no host contact), but is an active enumeration *technique* against the target namespace. Acceptable for passive-only if we keep it resolver-only; flagged so we make the call deliberately.
- **ACTIVE — DO NOT USE**: opens TCP/TLS connections to the target's hosts (port scan, banner grab, live cert fetch). Excluded from the free assessment.

---

## Summary table

| # | Capability | Package | Entrypoint | Class | Cache | Rate-limit/backoff |
|---|-----------|---------|-----------|-------|-------|--------------------|
| 1 | SPF parse/score | `email` | `ParseSPF` / `AnalyzeSPF` | PASSIVE (pure parser) | no | n/a |
| 2 | DKIM parse/score | `email` | `ParseDKIM` / `AnalyzeDKIM` | PASSIVE (pure parser) | no | n/a |
| 3 | DMARC parse/score | `email` | `ParseDMARC` / `AnalyzeDMARC` | PASSIVE (pure parser) | no | n/a |
| 4 | DMARC aggregate report parse | `email` | `ParseDMARCReport` | PASSIVE (pure parser) | no | n/a |
| 5 | Combined email posture score | `email` | `ScoreDomain` / `DomainPosture` | PASSIVE (pure compute) | no | n/a |
| 6 | Subdomain enum (DNS brute-force) | `easm` | `DiscoveryEngine.DiscoverSubdomains` | BORDERLINE (resolver brute-force) | no | 100ms gate |
| 7 | Cert Transparency (crt.sh) | `easm` | `DiscoveryEngine.CheckCertTransparency` | PASSIVE — third-party | no | 100ms gate |
| 8 | Cert / TLS analysis (offline) | `easm` | `Engine.CheckCertificate`, `ScoreAsset` | PASSIVE (in-memory) | no | n/a |
| 9 | DNS resolve enricher (A/PTR) | `enrichment` | `DNSResolveEnricher.Enrich` | PASSIVE — resolver | no | no |
| 10 | Shodan enricher (client A) | `enrichment` | `ShodanEnricher.LookupHost` / `.Enrich` | PASSIVE — third-party | **yes** (LRU 256, 24h) | **no** |
| 11 | Shodan connector (client B) | `zds-intel/.../shodan` | `Client.LookupHost` | PASSIVE — third-party | no | **yes** (1rps, 3× backoff) |
| 12 | WHOIS | `zds-intel/.../whois` | `Client.LookupDomain` | PASSIVE — third-party | no | yes (1rps) |
| 13 | Passive DNS | `zds-intel/.../passive_dns` | `Client.QueryDomain` | PASSIVE — third-party | no | yes (1rps, 3× backoff) |
| 14 | CT log monitor (stream) | `zds-intel/.../ct_logs` | `Client.Start` | PASSIVE — third-party | cursor state | yes (2rps) |
| 15 | Censys host lookup | `zds-intel/.../censys` | `Client.LookupHost` | PASSIVE — third-party | no | yes + monthly quota |
| 16 | AbuseIPDB reputation | `zds-intel/.../abuseipdb` | `Client.CheckIP` | PASSIVE — third-party | no | yes + daily quota |
| 17 | GreyNoise reputation | `zds-intel/.../greynoise` | `Client.LookupIP` | PASSIVE — third-party | no | yes |
| 18 | VirusTotal IP reputation | `zds-intel/.../virustotal` | `Client.LookupIP` | PASSIVE — third-party | no | yes |
| 19 | OTX threat pulses | `zds-intel/.../otx` | `Client.GetSubscribedPulses` | PASSIVE — third-party | no | yes |
| — | Port scan (EASM) | `easm` | `DiscoveryEngine.DiscoverPorts` | **ACTIVE — DO NOT USE** | — | — |
| — | Port/service scan (nmap) | `scanner` | `RunPortScan` | **ACTIVE — DO NOT USE** | — | — |
| — | EASM full pipeline | `easm` | `DiscoveryEngine.FullDiscovery` | **ACTIVE overall — DO NOT USE** | — | — |
| — | Breach / credential exposure | — | none | **DOES NOT EXIST — must build** | — | — |

---

## 1–5. Email authentication (`email/`)

All of `email/` is **pure string parsing and scoring** — no network I/O. It accepts a raw record already in hand.

- `email/spf.go`
  - `func ParseSPF(record string) (*SPFAnalysis, error)`
  - `func AnalyzeSPF(record string) (valid bool, score int, issues []string)`
  - `SPFAnalysis{ Version, Mechanisms []string, AllQualifier, Includes []string, IPNets []string, Redirects []string, LookupCount int, Issues []string }`. Counts DNS-incurring mechanisms and flags >10 (RFC 7208 limit); flags `+all`/`~all`/`?all`.
- `email/dkim.go`
  - `func ParseDKIM(record string) (*DKIMAnalysis, error)`
  - `func AnalyzeDKIM(record string) (valid bool, score int, issues []string)`
  - `DKIMAnalysis{ Version, KeyType, PublicKey, HashAlgorithms []string, ServiceType, Flags, Issues []string }`. Base64-decodes `p=`; flags keys <1024 bit.
- `email/dmarc.go`
  - `func ParseDMARC(record string) (*DMARCAnalysis, error)`
  - `func AnalyzeDMARC(record string) (valid bool, score int, issues []string)`
  - `func ParseDMARCReport(xmlData []byte) (*DMARCReport, error)`
  - `DMARCAnalysis{ Version, Policy, SubdomainPolicy, Pct int, RUA, RUF, ADKIM, ASPF, Issues []string }`. Flags `p=none`/`p=quarantine`, `pct<100`, missing `rua`.
- `email/scorer.go`, `email/email.go`
  - `func ScoreDomain(posture DomainPosture) int` — weights SPF 30% / DMARC 40% / DKIM 30%.
  - `type DomainPosture struct{...}` — holds the record strings + results.
  - `func ExtractSenderIP(headers string) string`.

**GAP (critical for the feature):** there is **no DNS retrieval of these records anywhere in the repo** — a repo-wide grep finds no `LookupTXT`. The parsers require the caller to supply the TXT record string. To use SPF/DKIM/DMARC in the assessment we must add a thin `net.Resolver.LookupTXT` fetch (SPF/DMARC) and selector-based TXT lookup (DKIM) and feed the results into these existing parsers. **Reuse the parsers, build the fetch.**

---

## 6–8. EASM (`easm/`)

Two cooperating types.

### `Engine` (`easm/engine.go`) — PASSIVE, in-memory. Reuse directly.
- `func NewEngine() *Engine`
- `func (e *Engine) ScoreAsset(asset *ExternalAsset) int` — weighted risk score (expired cert +30, weak TLS +25, expiring +20, known-vuln service +20, DB port +25, admin port +15, shadow IT +15). Buckets: info/low/medium/high/critical.
- `func (e *Engine) CheckCertificate(cert *Certificate)` and `CheckCertificateAlgorithm(cert, algorithm string)` — flag expiry / expiring-soon (30d) / weak algorithm (SHA1/MD5).
- No network I/O. Operates on structs populated elsewhere (expects cert/TLS metadata from Shodan enrichment — note the `SourceShodanEnrichment` source constant in `types.go`).

### `DiscoveryEngine` (`easm/discovery.go`) — mixed.
- `func NewDiscoveryEngine(store AssetStore, opts ...DiscoveryOption) *DiscoveryEngine`
  - Options: `WithTenantID`, `WithHTTPClient`, `WithRateInterval`. `AssetStore` may be nil.
  - Resolver fields `lookupHost`/`lookupCNAME` (default `net.LookupHost`/`net.LookupCNAME`) are **overridable — good for tests and for injecting an SSRF-guarded resolver.**
- `DiscoverSubdomains(ctx, domain) ([]SubdomainResult, error)` — **BORDERLINE.** Brute-forces ~28 `commonSubdomainPrefixes` via A/CNAME resolution. Resolver-only (no host contact). `SubdomainResult{ Subdomain, IPs []string, CNAME, Source }`.
- `CheckCertTransparency(ctx, domain) ([]SubdomainResult, error)` — **PASSIVE.** `GET https://crt.sh/?q=%25.<domain>&output=json`, 10MB cap, UA `ZDS-Core/2.0 EASM Discovery`. Pure parser `parseCrtShResponse` is separately testable.
- `DiscoverPorts(ctx, host, ports) ([]PortResult, error)` — **ACTIVE. `net.DialTimeout` TCP connect scan. DO NOT USE.**
- `FullDiscovery(ctx, domain) (*DiscoveryResult, error)` — **ACTIVE overall** because step 4 is `DiscoverPorts`. Serial (not concurrent); single 100ms rate gate; best-effort (CT failure swallowed, per-IP errors `continue`); checks `ctx.Done()` between units and returns partial results. **Do not call unmodified.** The concurrency model our orchestrator needs is not here — we build fan-out ourselves and cherry-pick the passive sub-steps (`DiscoverSubdomains` resolver-only + `CheckCertTransparency`).

---

## 9. DNS resolve enricher (`enrichment/enrichers.go`) — PASSIVE resolver
- `func (e *DNSResolveEnricher) Enrich(ctx, data *EnrichmentData) error` — `net.DefaultResolver.LookupHost` (A/AAAA) + `LookupAddr` (PTR). Writes `resolved_ip`/`resolved_hostname`. No cache.

DNS record types resolvable anywhere in-repo: **A/AAAA, CNAME, PTR only.** No MX/NS/TXT/SRV — those must be added for the assessment (MX and TXT are needed for a full email-posture check).

SSRF-guard resolver helpers already exist (reuse the pattern for the endpoint's denylist): `workflow/actions.go` `isPrivateHost`, `threatintel/poller.go` `isPrivateHost`, `api/routes_integration.go` inline `net.LookupHost` URL validation.

---

## 10–11. Shodan — two clients, both PASSIVE, both `/shodan/host/{ip}` only

Confirmed via grep: **neither client references `/shodan/scan` or POST.** Both read pre-existing scan data. Neither touches the target. Both skip private IPs.

### Client A — `enrichment/shodan.go` (zds-core module)
- `func NewShodanEnricher(config map[string]string) (*ShodanEnricher, error)`
- `func (e *ShodanEnricher) LookupHost(ctx, ip string) (*ShodanHostResult, error)` — exported direct lookup.
- `func (e *ShodanEnricher) Enrich(ctx, data *EnrichmentData) error` — chain entrypoint.
- `ShodanHostResult{ IP, Ports []int, Hostnames, Org, ISP, ASN, OS, Country, City, Vulns []string, LastUpdate, Services []ShodanService, Tags, Raw }`; `ShodanService{ Port, Transport, Product, Version, CPE []string, Banner(json:"data"), Module, SSL, HTTP }`; plus `ShodanSSL`, `ShodanCert`, `ShodanHTTP`.
- Endpoint: `GET {baseURL}/shodan/host/{ip}?key={apiKey}`. `base_url` default `https://api.shodan.io`. 404 → empty (not error). 5MB cap. `http.Client{Timeout:15s}`.
- **Key:** `config["api_key"]`, documented fallback to `SHODAN_API_KEY` env (env→config mapping is the caller's job).
- **Cache: YES** — `enrichment/cache.go` LRU (`NewCache(256)`), key `"shodan:"+ip`, TTL default `24h` (config `cache_ttl`). Marks `shodan_cached=true` on hit.
- **Rate-limit/backoff: NO.**

### Client B — `zds-intel/connectors/shodan/` (separate zds-intel module)
- `func New(cfg Config) *Client` where `Config{ APIKey, BaseURL }`. Implements `common.Connector`.
- `func (c *Client) LookupHost(ctx, ip string) (*HostResponse, *model.Observation, error)` — validates `net.ParseIP`. `HostResponse{ IP, IPStr, Ports, Hostnames, Org, ISP, OS, Vulns, Data []Banner, Country, ASN }`.
- Normalizer risk score: `ports×2 (cap40) + vulns×10 (cap60)`; tags `high-exposure`(≥10)/`moderate-exposure`(≥5)/`vulnerable`.
- Endpoint: `GET {baseURL}/shodan/host/{ip}`. 10MB cap. `http.Client{Timeout:30s}`.
- **Key:** `Config.APIKey` (caller-set, no env fallback). Sent via `url.Values` (not format-logged).
- **Cache: NO.**
- **Rate-limit/backoff: YES** — `common.NewRateLimiter(1.0)` + `common.RetryWithBackoff(ctx, 3, fn)` on 429/5xx.

### Reuse decision for Phase 3
Client A has the caching we need; Client B has the rate-limiting/backoff we need. **Neither alone satisfies Phase 3's "cache aggressively + respect rate limits with backoff."** Phase 3 will extend **Client A** (`enrichment/shodan.go`, same module — no cross-module dependency, already has the LRU cache and richer `Services`/`SSL`/`HTTP` types) by adding rate-limiting + backoff borrowed from Client B's pattern, plus a persistent cache layer (in-memory LRU is per-process and 256 entries — too small for "same domains submitted repeatedly"). Aggressive caching should be **store-backed** so credits survive restarts.

---

## 12–19. zds-intel connectors (`zds-intel/connectors/`)

Separate module `zds-intel` (its CLAUDE.md declares it integrated via REST, "NOT part of the ZDS codebase"). Reuse means a cross-module dependency or copying the connector. All implement `common.Connector` (`Name`/`Start`/`Healthy`) and share `common.RateLimiter` + `common.RetryWithBackoff`. All keys are `Config.APIKey` (caller-set, no per-connector env fallback).

- **whois** — `Client.LookupDomain(ctx, domain) (*WhoisRecord, *model.Observation, error)`. TCP/43 to `whois.iana.org` (overridable `DialFunc`). `WhoisRecord{ Domain, Registrar, CreationDate, ExpiryDate, RegistrantOrg, NameServers[], RawText }`. Flags newly-registered (<30d). Domain input validated (1–253 chars, no control chars). **PASSIVE** — queries registry, not the target.
- **passive_dns** — `Client.QueryDomain(ctx, domain) ([]DNSRecord, []model.Observation, error)`. Returns historically-observed records. Concrete upstream provider is a pluggable interface (only `StubProvider` present in-repo — a real provider must be wired). **PASSIVE.**
- **ct_logs** — `Client.Start(ctx)` streaming monitor of Google/Cloudflare/Let's Encrypt CT logs (RFC 6962), callbacks `OnObservation`/`OnCertObservation`. Brand-mimicry + DGA (entropy) + short-lived + self-signed detection. Per-log cursor state. **PASSIVE.** (Stream-oriented; not a per-domain lookup — lower priority for the assessment.)
- **censys** — `Client.LookupHost(ctx, ip)` → `GET /api/v2/hosts/{ip}`, monthly quota gate. Per-host service data (alternative/supplement to Shodan). **PASSIVE.**
- **abuseipdb** — `Client.CheckIP(ctx, ip)` (+ `GetBlacklist`) → `GET /api/v2/check`, daily quota gate. IP abuse confidence. **PASSIVE.**
- **greynoise** — `Client.LookupIP(ctx, ip)` → `GET /v3/community/{ip}`. Noise/reputation. **PASSIVE.**
- **virustotal** — `Client.LookupIP(ctx, ip)` → `GET /ip_addresses/{ip}`. Reputation/detections. **PASSIVE.**
- **otx** — `Client.GetSubscribedPulses` / `GetPulseIndicators` + background poll. Community threat pulses/IOCs. **PASSIVE.** (Feed-oriented; low priority.)
- **bgp** — `Client.Start(ctx)` WebSocket to RIPE RIS Live. Route-announcement telemetry feed. **PASSIVE.** (Not a per-domain lookup; out of scope for the assessment.)

---

## Gaps the feature must build

1. **DNS record retrieval** — no `LookupTXT`/`LookupMX`/`LookupNS` in-repo. Need TXT (SPF at apex, DMARC at `_dmarc`, DKIM at `selector._domainkey`) and MX to feed the `email/` parsers, plus NS. Reuse the `email/` parsers as-is.
2. **Breach / credential exposure** — does not exist. Must build a new HIBP (or equivalent) client if we want it. Design decision for Phase 2 (HIBP domain search requires a paid/subscribed API + domain ownership verification — likely deferred or clearly labeled).
3. **Passive-only orchestrator** — `FullDiscovery` is active and serial. Build a new concurrent, per-check-timeout, partial-result orchestrator (Phase 4) that composes only the passive/borderline building blocks above.
4. **Shodan hardening** — extend Client A with rate-limit + backoff + store-backed aggressive cache (Phase 3).
5. **A live-cert alternative** — we do NOT `tls.Dial` the target (that would be active). Cert data for the report comes from **crt.sh + Shodan `ShodanCert`/SSL** only. This is a stated limitation the report must disclose.

## Building blocks safe to reuse as-is
`email.*` parsers/scorers, `easm.Engine` (scoring + cert analysis), `easm.DiscoveryEngine.CheckCertTransparency`, `easm.DiscoveryEngine.DiscoverSubdomains` (resolver-only), `enrichment.ShodanEnricher`, `enrichment/cache.go`, WHOIS connector. **Never** `DiscoverPorts`, `FullDiscovery`, or `scanner.RunPortScan`.
