package freeassess

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/easm"
)

const (
	defaultPerCheckTimeout = 15 * time.Second
	defaultOverallTimeout  = 60 * time.Second
	defaultMaxShodanIPs    = 10
)

var (
	errShodanUnavailable = errors.New("shodan lookup not configured")
	errWhoisDisabled     = errors.New("whois lookup disabled")
)

// Config tunes the assessor. Zero values fall back to sensible defaults.
type Config struct {
	PerCheckTimeout   time.Duration // per individual check (default 15s)
	OverallTimeout    time.Duration // wall-clock cap for the whole assessment (default 60s)
	MaxShodanIPs      int           // per-assessment fan-out cap for Shodan lookups (default 10)
	ShodanConcurrency int           // concurrent Shodan lookups (default 4)
	SubdomainPrefixes []string      // override the brute-force prefix list
	EnableWhois       bool          // WHOIS is off unless explicitly enabled
}

// CTLookup returns subdomain names for domain from Certificate Transparency
// logs. Passive (queries crt.sh / CT data, not the target).
type CTLookup func(ctx context.Context, domain string) ([]string, error)

// Assessor composes the passive recon modules. Construct with New.
type Assessor struct {
	resolver Resolver
	shodan   ShodanLookup
	ctLookup CTLookup
	whois    func(ctx context.Context, domain string) (*WhoisInfo, error)
	engine   *easm.Engine
	cfg      Config
}

// Option configures an Assessor.
type Option func(*Assessor)

// WithResolver injects a DNS resolver (default net.DefaultResolver).
func WithResolver(r Resolver) Option { return func(a *Assessor) { a.resolver = r } }

// WithShodan injects the Shodan lookup. Without it, the Shodan check is skipped.
func WithShodan(s ShodanLookup) Option { return func(a *Assessor) { a.shodan = s } }

// WithCTLookup overrides the Certificate Transparency lookup.
func WithCTLookup(f CTLookup) Option { return func(a *Assessor) { a.ctLookup = f } }

// WithWhois overrides the WHOIS lookup function.
func WithWhois(f func(ctx context.Context, domain string) (*WhoisInfo, error)) Option {
	return func(a *Assessor) { a.whois = f }
}

// WithConfig sets tuning parameters.
func WithConfig(c Config) Option { return func(a *Assessor) { a.cfg = c } }

// New builds an Assessor with defaults, then applies opts.
func New(opts ...Option) *Assessor {
	a := &Assessor{
		resolver: net.DefaultResolver,
		engine:   easm.NewEngine(),
		whois:    defaultWhois,
		cfg:      Config{},
	}
	a.ctLookup = defaultCTLookup
	for _, opt := range opts {
		opt(a)
	}
	return a
}

func (a *Assessor) perCheckTimeout() time.Duration {
	if a.cfg.PerCheckTimeout > 0 {
		return a.cfg.PerCheckTimeout
	}
	return defaultPerCheckTimeout
}

// Assess runs the full passive assessment for a domain and returns a structured
// result. This is the single entrypoint the feature calls: domain in, result
// out. Individual check failures are non-fatal; a partial result is always
// returned when the domain is valid.
func (a *Assessor) Assess(ctx context.Context, rawDomain string) (*Result, error) {
	domain, err := ValidateDomain(rawDomain)
	if err != nil {
		return nil, err
	}

	overall := a.cfg.OverallTimeout
	if overall <= 0 {
		overall = defaultOverallTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, overall)
	defer cancel()

	r := &Result{
		Domain:    domain,
		StartedAt: time.Now(),
		Checks:    make(map[string]*CheckStatus),
	}

	var mu sync.Mutex
	record := func(cs *CheckStatus) {
		mu.Lock()
		r.Checks[cs.Name] = cs
		mu.Unlock()
	}

	// --- Phase A: independent checks, concurrent, each with its own timeout ---
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		record(a.timed(ctx, CheckDNS, func(c context.Context) error {
			res, err := a.runDNS(c, domain)
			r.DNS = res
			return err
		}))
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		record(a.timed(ctx, CheckEmail, func(c context.Context) error {
			res, err := a.runEmail(c, domain)
			r.Email = res
			return err
		}))
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		record(a.timed(ctx, CheckSubdomains, func(c context.Context) error {
			subs, err := a.runSubdomains(c, domain)
			r.Subdomains = subs
			return err
		}))
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		record(a.timed(ctx, CheckWhois, func(c context.Context) error {
			if !a.cfg.EnableWhois || a.whois == nil {
				return errWhoisDisabled
			}
			info, err := a.whois(c, domain)
			r.Whois = info
			return err
		}))
	}()

	wg.Wait()

	// --- Phase B: Shodan fan-out over the discovered public IPs ---
	ips := a.collectIPs(r)
	record(a.timed(ctx, CheckShodan, func(c context.Context) error {
		res, certs, err := a.runShodan(c, ips)
		r.Shodan = res
		r.Certificates = certs
		return err
	}))

	// --- Phase C: synthesize findings, score, limitations ---
	r.Findings = a.synthesizeFindings(r)
	r.PostureScore, r.PostureGrade = a.scorePosture(r)
	r.Limitations = limitations()
	r.FinishedAt = time.Now()

	return r, nil
}

// timed runs fn under a per-check timeout and records the outcome. Sentinel
// "unavailable"/"disabled" errors are marked skipped rather than failed.
// Panics in any check are recovered so a malformed external response never
// brings down the server.
func (a *Assessor) timed(ctx context.Context, name string, fn func(context.Context) error) (cs *CheckStatus) {
	cs = &CheckStatus{Name: name}
	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, a.perCheckTimeout())
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			cs.OK = false
			cs.Duration = time.Since(start)
			cs.Error = fmt.Sprintf("check panicked: %v", r)
		}
	}()

	err := fn(cctx)
	cs.Duration = time.Since(start)
	switch {
	case err == nil:
		cs.OK = true
	case errors.Is(err, errShodanUnavailable), errors.Is(err, errWhoisDisabled):
		cs.Skipped = true
		cs.Error = err.Error()
	default:
		cs.Error = err.Error()
	}
	return cs
}

// collectIPs gathers de-duplicated public IPs from the apex A records and all
// discovered subdomains, for Shodan lookup.
func (a *Assessor) collectIPs(r *Result) []string {
	var all []string
	if r.DNS != nil {
		all = append(all, r.DNS.A...)
	}
	for _, s := range r.Subdomains {
		all = append(all, s.IPs...)
	}
	return publicIPs(all)
}

// defaultCTLookup wraps the existing easm crt.sh lookup.
func defaultCTLookup(ctx context.Context, domain string) ([]string, error) {
	eng := easm.NewDiscoveryEngine(nil)
	subs, err := eng.CheckCertTransparency(ctx, domain)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(subs))
	for _, s := range subs {
		names = append(names, s.Subdomain)
	}
	return names, nil
}
