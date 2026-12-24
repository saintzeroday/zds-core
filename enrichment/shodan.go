package enrichment

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ShodanService represents a single service/banner from Shodan.
type ShodanService struct {
	Port      int      `json:"port"`
	Transport string   `json:"transport"`
	Product   string   `json:"product,omitempty"`
	Version   string   `json:"version,omitempty"`
	CPE       []string `json:"cpe,omitempty"`
	Banner    string   `json:"data,omitempty"`
	Module    string   `json:"_shodan_module,omitempty"`

	// SSL/TLS details (nested in Shodan response).
	SSL *ShodanSSL `json:"ssl,omitempty"`

	// HTTP details (nested in Shodan response).
	HTTP *ShodanHTTP `json:"http,omitempty"`
}

// ShodanSSL holds TLS certificate metadata from a Shodan banner.
type ShodanSSL struct {
	Versions []string       `json:"versions,omitempty"`
	Cipher   map[string]any `json:"cipher,omitempty"`
	Cert     *ShodanCert    `json:"cert,omitempty"`
}

// ShodanCert holds certificate subject/issuer/expiry from Shodan.
type ShodanCert struct {
	Subject map[string]string `json:"subject,omitempty"`
	Issuer  map[string]string `json:"issuer,omitempty"`
	Expires string            `json:"expires,omitempty"`
	Serial  json.Number       `json:"serial,omitempty"`
	SigAlg  string            `json:"sig_alg,omitempty"`
}

// ShodanHTTP holds HTTP response metadata from a Shodan banner.
type ShodanHTTP struct {
	Status    int    `json:"status,omitempty"`
	Title     string `json:"title,omitempty"`
	Server    string `json:"server,omitempty"`
	Redirects []any  `json:"redirects,omitempty"`
}

// ShodanHostResult is the normalized result from a Shodan /shodan/host/{ip} lookup.
type ShodanHostResult struct {
	IP         string          `json:"ip_str"`
	Ports      []int           `json:"ports"`
	Hostnames  []string        `json:"hostnames"`
	Org        string          `json:"org"`
	ISP        string          `json:"isp"`
	ASN        string          `json:"asn"`
	OS         string          `json:"os"`
	Country    string          `json:"country_name"`
	City       string          `json:"city"`
	Vulns      []string        `json:"vulns"`
	LastUpdate string          `json:"last_update"`
	Services   []ShodanService `json:"data"`
	Tags       []string        `json:"tags"`
	Raw        json.RawMessage `json:"-"` // full API response preserved
}

// ShodanEnricher queries the Shodan API to enrich external assets with
// internet-visible service, banner, and vulnerability data.
//
// Config keys:
//   - api_key: Shodan API key (required, or set SHODAN_API_KEY env var)
//   - base_url: override API base (default https://api.shodan.io)
//   - cache_ttl: cache duration (default 24h)
type ShodanEnricher struct {
	apiKey  string
	baseURL string
	client  *http.Client
	cache   *Cache
	ttl     time.Duration

	// Hardening (all optional, configured via ShodanOption).
	limiter    *minIntervalLimiter // paces outbound calls; Shodan paid API is 1 rps
	maxRetries int                 // retries on 429/5xx with exponential backoff
	persistent HostStore           // durable cache checked before the in-memory LRU
	budget     *dailyBudget        // caps live API calls per day (cache hits exempt)
}

// NewShodanEnricher creates a Shodan enricher from config. Falls back to
// SHODAN_API_KEY env var if api_key is not in config.
//
// Optional ShodanOptions add rate limiting, retry/backoff, and a persistent
// cache — used by the free assessment feature to protect finite Shodan credits.
// With no options the behavior is unchanged from the original enricher.
func NewShodanEnricher(config map[string]string, opts ...ShodanOption) (*ShodanEnricher, error) {
	apiKey := config["api_key"]
	if apiKey == "" {
		return nil, fmt.Errorf("shodan api_key is required (config or SHODAN_API_KEY env)")
	}

	baseURL := config["base_url"]
	if baseURL == "" {
		baseURL = "https://api.shodan.io"
	}
	baseURL = strings.TrimRight(baseURL, "/")

	ttl := 24 * time.Hour
	if v, ok := config["cache_ttl"]; ok {
		if parsed, err := time.ParseDuration(v); err == nil && parsed > 0 {
			ttl = parsed
		}
	}

	e := &ShodanEnricher{
		apiKey:  apiKey,
		baseURL: baseURL,
		client: &http.Client{
			Timeout: 15 * time.Second,
			// Refuse to follow redirects. The Shodan API returns 200/404 directly;
			// a redirect could only be issued by api.shodan.io, but pinning this
			// guarantees we never follow a Location header to any other host.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		cache: NewCache(256),
		ttl:   ttl,
	}
	for _, opt := range opts {
		opt(e)
	}
	return e, nil
}

// Name returns the enricher instance name.
func (e *ShodanEnricher) Name() string { return "shodan" }

// Type returns the enricher type identifier.
func (e *ShodanEnricher) Type() string { return "shodan" }

// Enrich looks for an IP in data.Fields and queries Shodan for host details.
// Results are stored in data.Enrichments under shodan_* keys.
func (e *ShodanEnricher) Enrich(ctx context.Context, data *EnrichmentData) error {
	if data.Enrichments == nil {
		data.Enrichments = make(map[string]any)
	}

	ip := extractIP(data.Fields)
	if ip == "" {
		data.Enrichments["shodan_skipped"] = "no ip address found"
		return nil
	}

	parsed := net.ParseIP(ip)
	if parsed == nil {
		return fmt.Errorf("invalid ip: %s", ip)
	}
	if isPrivateIP(parsed) {
		data.Enrichments["shodan_skipped"] = "private/internal ip"
		return nil
	}

	// Note whether this is served from the in-memory cache so callers can
	// distinguish fresh from cached enrichment (used by the dashboard).
	if _, ok := e.cache.Get("shodan:" + ip); ok {
		data.Enrichments["shodan_cached"] = true
	}

	result, err := e.LookupHost(ctx, ip)
	if err != nil {
		return fmt.Errorf("shodan lookup %s: %w", ip, err)
	}
	applyShodanEnrichments(data, result)
	return nil
}

// LookupHost queries Shodan for a single IP. Exported so callers outside the
// enrichment chain (e.g. API handlers) can use it directly.
//
// Lookup order: in-memory LRU → persistent cache (if configured) → live API.
// A live call is rate-limited and retried with backoff (when those options are
// set), then written back to both cache layers. Caching is aggressive on
// purpose: the same IP submitted repeatedly must not re-spend Shodan credits.
func (e *ShodanEnricher) LookupHost(ctx context.Context, ip string) (*ShodanHostResult, error) {
	cacheKey := "shodan:" + ip

	// 1. In-memory LRU (fastest, per-process).
	if cached, ok := e.cache.Get(cacheKey); ok {
		if result, ok := cached.(*ShodanHostResult); ok {
			return result, nil
		}
	}

	// 2. Persistent cache (survives restarts; shared across submissions).
	if e.persistent != nil {
		if result, ok, err := e.persistent.GetShodanHost(ctx, ip); err == nil && ok && result != nil {
			e.cache.Set(cacheKey, result, e.ttl)
			return result, nil
		}
	}

	// 3. Live API — the only path that spends a credit. The daily budget is
	// checked HERE, after both cache layers miss, so cache hits never consume it.
	if e.budget != nil && !e.budget.allow() {
		return nil, ErrDailyBudgetExhausted
	}
	result, err := e.lookupHost(ctx, ip)
	if err != nil {
		return nil, err
	}

	e.cache.Set(cacheKey, result, e.ttl)
	if e.persistent != nil {
		// Best-effort persistence; a cache-write failure must not fail the lookup.
		_ = e.persistent.PutShodanHost(ctx, ip, result, e.ttl)
	}
	return result, nil
}

// lookupHost performs the live Shodan call, applying rate limiting and
// exponential backoff on transient failures (HTTP 429 / 5xx) when configured.
func (e *ShodanEnricher) lookupHost(ctx context.Context, ip string) (*ShodanHostResult, error) {
	maxAttempts := e.maxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			// Exponential backoff: 500ms, 1s, 2s, ... capped at 30s.
			delay := time.Duration(500*(1<<(attempt-1))) * time.Millisecond
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}

		// Pace outbound calls to respect Shodan's 1 rps paid-API limit.
		if e.limiter != nil {
			if err := e.limiter.wait(ctx); err != nil {
				return nil, err
			}
		}

		result, retryable, err := e.fetchHost(ctx, ip)
		if err == nil {
			return result, nil
		}
		lastErr = err
		if !retryable {
			return nil, err
		}
	}
	return nil, fmt.Errorf("shodan lookup %s failed after %d attempts: %w", ip, maxAttempts, lastErr)
}

// fetchHost is a single HTTP attempt against /shodan/host/{ip}. It returns
// whether the error (if any) is retryable. This is the ONLY Shodan endpoint we
// ever call — a lookup of pre-existing scan data. The on-demand /shodan/scan
// endpoint is never used, keeping this strictly passive.
func (e *ShodanEnricher) fetchHost(ctx context.Context, ip string) (result *ShodanHostResult, retryable bool, err error) {
	// Build the query with url.Values so the API key is never spliced into a
	// format string that could leak into logs.
	reqURL := fmt.Sprintf("%s/shodan/host/%s?%s", e.baseURL, ip, url.Values{"key": {e.apiKey}}.Encode())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "ZDS-Core/2.0")

	resp, err := e.client.Do(req)
	if err != nil {
		// Discard the *url.Error: its .URL field contains the ?key=<SHODAN_API_KEY>
		// query param (Go redacts only userinfo, not query params), which must
		// never reach logs. Report by IP only. Network errors are transient.
		return nil, true, fmt.Errorf("shodan request failed for %s", ip)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024)) // 5 MB max
	if err != nil {
		return nil, true, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode == http.StatusNotFound {
		// Shodan returns 404 when no data exists for this IP — not an error.
		return &ShodanHostResult{IP: ip}, false, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return nil, true, fmt.Errorf("shodan api returned %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("shodan api returned %d: %s", resp.StatusCode, truncate(string(body), 200))
	}

	var parsed ShodanHostResult
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, false, fmt.Errorf("parsing shodan response: %w", err)
	}
	parsed.Raw = json.RawMessage(body)

	// Extract vulns from service banners if top-level vulns is empty.
	if len(parsed.Vulns) == 0 {
		seen := make(map[string]bool)
		// Shodan sometimes nests vulns in banner data.
		var topLevel struct {
			Vulns []string `json:"vulns"`
		}
		_ = json.Unmarshal(body, &topLevel)
		for _, v := range topLevel.Vulns {
			if !seen[v] {
				parsed.Vulns = append(parsed.Vulns, v)
				seen[v] = true
			}
		}
	}

	return &parsed, false, nil
}

// applyShodanEnrichments populates data.Enrichments with normalized Shodan fields.
func applyShodanEnrichments(data *EnrichmentData, result *ShodanHostResult) {
	data.Enrichments["shodan_source"] = "shodan"
	data.Enrichments["shodan_ip"] = result.IP
	data.Enrichments["shodan_ports"] = result.Ports
	data.Enrichments["shodan_hostnames"] = result.Hostnames
	data.Enrichments["shodan_org"] = result.Org
	data.Enrichments["shodan_isp"] = result.ISP
	data.Enrichments["shodan_asn"] = result.ASN
	data.Enrichments["shodan_os"] = result.OS
	data.Enrichments["shodan_country"] = result.Country
	data.Enrichments["shodan_city"] = result.City
	data.Enrichments["shodan_last_update"] = result.LastUpdate

	// Collect services summary.
	var services []map[string]any
	var allCPEs []string
	cpeSet := make(map[string]bool)
	for _, svc := range result.Services {
		entry := map[string]any{
			"port":      svc.Port,
			"transport": svc.Transport,
		}
		if svc.Product != "" {
			entry["product"] = svc.Product
		}
		if svc.Version != "" {
			entry["version"] = svc.Version
		}
		if svc.SSL != nil && svc.SSL.Cert != nil {
			entry["ssl_subject"] = svc.SSL.Cert.Subject
			entry["ssl_issuer"] = svc.SSL.Cert.Issuer
			entry["ssl_expires"] = svc.SSL.Cert.Expires
			entry["ssl_sig_alg"] = svc.SSL.Cert.SigAlg
		}
		if svc.HTTP != nil {
			entry["http_status"] = svc.HTTP.Status
			entry["http_title"] = svc.HTTP.Title
			entry["http_server"] = svc.HTTP.Server
		}
		for _, cpe := range svc.CPE {
			if !cpeSet[cpe] {
				allCPEs = append(allCPEs, cpe)
				cpeSet[cpe] = true
			}
		}
		services = append(services, entry)
	}
	data.Enrichments["shodan_services"] = services
	data.Enrichments["shodan_cpes"] = allCPEs

	// CVEs/vulns — mark as observed, not confirmed.
	if len(result.Vulns) > 0 {
		data.Enrichments["shodan_vulns"] = result.Vulns
		data.Enrichments["shodan_vuln_note"] = "cves observed by shodan — may be inferred from version/cpe, not confirmed exploitable"
	}

	data.Enrichments["shodan_tags"] = result.Tags
}

// extractIP pulls the first usable IP from enrichment data fields.
func extractIP(fields map[string]any) string {
	for _, key := range []string{"ip_address", "ip", "src_ip", "dst_ip", "value"} {
		if v, ok := fields[key]; ok {
			if s, ok := v.(string); ok && s != "" {
				// Validate it looks like an IP, not a domain.
				if net.ParseIP(s) != nil {
					return s
				}
			}
		}
	}
	return ""
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
