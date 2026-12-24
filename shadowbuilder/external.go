package shadowbuilder

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Scope is the authorization boundary for a discovery run. NOTHING is probed
// outside it. A run refuses to start unless Enabled is true and at least one
// authorized domain or brand term is supplied. DoNotScan hosts are always
// skipped (honored as a do-not-scan list / kill switch per host).
type Scope struct {
	Enabled           bool     // master kill switch; false = refuse to run
	AuthorizedDomains []string // domains the client owns / authorized us to probe
	BrandTerms        []string // company/brand terms used to match + seed platform hosts
	DoNotScan         []string // explicit host exclusions (substring match)
}

// Authorize validates a scope and returns an error if a run must be refused.
func (s Scope) Authorize() error {
	if !s.Enabled {
		return fmt.Errorf("shadowbuilder: external discovery disabled (kill switch); refusing to run")
	}
	if len(s.AuthorizedDomains) == 0 && len(s.BrandTerms) == 0 {
		return fmt.Errorf("shadowbuilder: no authorized domains or brand terms in scope; refusing to run")
	}
	return nil
}

// permits reports whether a host is in scope and not excluded.
func (s Scope) permits(host string) bool {
	host = strings.ToLower(host)
	for _, bad := range s.DoNotScan {
		if bad != "" && strings.Contains(host, strings.ToLower(bad)) {
			return false
		}
	}
	return true
}

// ProbeResponse is the minimal, non-exploitative result of an HTTP GET. The
// scanner reads only what the server volunteers — it never authenticates,
// bypasses controls, or touches data.
type ProbeResponse struct {
	StatusCode int
	FinalURL   string
	Body       string // truncated served HTML/JS
	Headers    http.Header
}

// Prober performs a single read-only HTTP GET. Injectable so tests run offline.
type Prober func(ctx context.Context, rawURL string) (*ProbeResponse, error)

// CTLookup returns candidate hostnames for a domain (e.g. from certificate
// transparency). Injectable; production wires this to easm.CheckCertTransparency.
type CTLookup func(ctx context.Context, domain string) ([]string, error)

// ExternalScanner discovers published-to-web shadow apps on a client's
// perimeter. It is non-exploitative by construction: the only network action is
// a read-only HTTP GET via the Prober.
type ExternalScanner struct {
	prober       Prober
	ctLookup     CTLookup
	rateInterval time.Duration
	tenantID     int64
}

// ExternalOption configures an ExternalScanner.
type ExternalOption func(*ExternalScanner)

// WithProber sets the HTTP prober used to fingerprint discovered hosts.
func WithProber(p Prober) ExternalOption { return func(s *ExternalScanner) { s.prober = p } }

// WithCTLookup sets the certificate-transparency lookup used for subdomain discovery.
func WithCTLookup(c CTLookup) ExternalOption { return func(s *ExternalScanner) { s.ctLookup = c } }

// WithExternalTenant sets the tenant that owns discovered apps.
func WithExternalTenant(id int64) ExternalOption { return func(s *ExternalScanner) { s.tenantID = id } }

// WithExternalRateInterval overrides the per-host rate limit (0 disables it,
// useful in tests).
func WithExternalRateInterval(d time.Duration) ExternalOption {
	return func(s *ExternalScanner) { s.rateInterval = d }
}

// NewExternalScanner builds a scanner with a default HTTP prober. Pass
// WithProber / WithCTLookup to inject test doubles.
func NewExternalScanner(opts ...ExternalOption) *ExternalScanner {
	s := &ExternalScanner{
		prober:       defaultProber(&http.Client{Timeout: 15 * time.Second}),
		rateInterval: 200 * time.Millisecond,
		tenantID:     1,
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

// defaultProber returns a Prober backed by an http.Client. It issues a single
// GET, follows redirects, and reads a bounded body. No request ever carries
// credentials.
func defaultProber(c *http.Client) Prober {
	return func(ctx context.Context, rawURL string) (*ProbeResponse, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "ZDS-Core/2.0 Shadow Builder Discovery")
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024)) // 512KB cap
		final := rawURL
		if resp.Request != nil && resp.Request.URL != nil {
			final = resp.Request.URL.String()
		}
		return &ProbeResponse{
			StatusCode: resp.StatusCode,
			FinalURL:   final,
			Body:       string(body),
			Headers:    resp.Header,
		}, nil
	}
}

// Discover runs external discovery within scope and returns ShadowApp records
// (source=external). It refuses to run on an unauthorized scope. Risk is scored
// with the supplied weights. The caller persists the results.
func (s *ExternalScanner) Discover(ctx context.Context, scope Scope, w RiskWeights) ([]*ShadowApp, error) {
	if err := scope.Authorize(); err != nil {
		return nil, err
	}

	candidates := s.candidateURLs(ctx, scope)

	var apps []*ShadowApp
	for _, raw := range candidates {
		select {
		case <-ctx.Done():
			return apps, ctx.Err()
		default:
		}
		host := hostOf(raw)
		if !scope.permits(host) {
			continue
		}
		if s.rateInterval > 0 {
			time.Sleep(s.rateInterval)
		}

		resp, err := s.prober(ctx, raw)
		if err != nil {
			// Unreachable candidate — record nothing; absence is not a finding.
			continue
		}
		if isPlatformPlaceholder(resp) {
			// A brand×platform guess that hit the platform's "no such project"
			// page (e.g. replit's "you found a glitch"). Not a real app — skipping
			// keeps false positives out of the client report.
			continue
		}
		app := s.assess(raw, resp, scope)
		app.TenantID = s.tenantID
		w.Score(app)
		apps = append(apps, app)
	}
	return apps, nil
}

// candidateURLs builds the set of URLs to probe: CT-discovered hostnames under
// authorized domains, plus brand×platform permutations on known vibe-coding
// hosts (e.g. "acme" -> https://acme.replit.app).
func (s *ExternalScanner) candidateURLs(ctx context.Context, scope Scope) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(host string) {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" || seen[host] {
			return
		}
		seen[host] = true
		out = append(out, "https://"+host)
	}

	// Certificate-transparency hostnames under each authorized domain.
	if s.ctLookup != nil {
		for _, dom := range scope.AuthorizedDomains {
			hosts, err := s.ctLookup(ctx, dom)
			if err != nil {
				continue
			}
			for _, h := range hosts {
				add(h)
			}
		}
	}

	// Brand × vibe-platform permutations. Slugify each brand term (preserving
	// hyphens, as project slugs use them) and try it as a project on each known
	// platform host.
	for _, term := range scope.BrandTerms {
		slug := hostSlug(term)
		if len(slug) < 3 {
			continue
		}
		for _, suf := range vibePlatformSuffixes {
			add(slug + suf)
		}
	}
	return out
}

// hostSlugRe collapses any run of characters invalid in a hostname label into a
// single hyphen.
var hostSlugRe = regexp.MustCompile(`[^a-z0-9]+`)

// hostSlug converts a brand term into a hostname label: lowercased, with runs of
// invalid characters replaced by a single hyphen ("Acme CRM" and "acme-crm" both
// become "acme-crm").
func hostSlug(term string) string {
	return strings.Trim(hostSlugRe.ReplaceAllString(strings.ToLower(term), "-"), "-")
}

// placeholderSignatures are strings that vibe-coding platforms serve when a
// project/deployment does not exist. A brand×platform guess that lands on one of
// these is not a real app — recording it would put a false positive in front of
// a client. Matched case-insensitively against the served body.
var placeholderSignatures = []string{
	"you found a glitch",              // replit (project not found)
	"repl not found", "run this repl", // replit
	"404: not_found", "deployment_not_found", "the deployment could not be found", // vercel
	"there's nothing here, yet", "is not deployed", // generic host
	"this app has gone to sleep", "app does not exist", // streamlit
	"no such app", "site not found", // netlify / generic
	"the page you were looking for doesn't exist",
}

// isPlatformPlaceholder reports whether a probe response is a hosting platform's
// "no such project" page rather than a real app. A 404 status is also treated as
// a placeholder (the platform answered, but nothing is deployed there).
func isPlatformPlaceholder(resp *ProbeResponse) bool {
	if resp.StatusCode == 404 {
		return true
	}
	body := strings.ToLower(resp.Body)
	for _, sig := range placeholderSignatures {
		if strings.Contains(body, sig) {
			return true
		}
	}
	return false
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
