package freeassess

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/enrichment"
)

// fakeResolver is a fixture Resolver backed by static maps.
type fakeResolver struct {
	hosts map[string][]string
	txt   map[string][]string
	mx    map[string][]*net.MX
	ns    map[string][]*net.NS
	cname map[string]string
	fail  bool
}

func (f *fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if f.fail {
		return nil, errors.New("dns failure")
	}
	if v, ok := f.hosts[host]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}
func (f *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if f.fail {
		return nil, errors.New("dns failure")
	}
	if v, ok := f.txt[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}
func (f *fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if f.fail {
		return nil, errors.New("dns failure")
	}
	if v, ok := f.mx[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}
func (f *fakeResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	if f.fail {
		return nil, errors.New("dns failure")
	}
	if v, ok := f.ns[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}
func (f *fakeResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	if f.fail {
		return "", errors.New("dns failure")
	}
	if v, ok := f.cname[host]; ok {
		return v, nil
	}
	return host, nil
}

// fakeShodan is a fixture ShodanLookup.
type fakeShodan struct {
	byIP   map[string]*enrichment.ShodanHostResult
	callsN atomic.Int32
	err    error
}

// calls exposes the concurrent-safe call count for assertions.
func (f *fakeShodan) calls() int { return int(f.callsN.Load()) }

func (f *fakeShodan) LookupHost(_ context.Context, ip string) (*enrichment.ShodanHostResult, error) {
	f.callsN.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	if v, ok := f.byIP[ip]; ok {
		return v, nil
	}
	return &enrichment.ShodanHostResult{IP: ip}, nil
}

// exampleFixture builds a resolver + shodan pair for example.com with a public
// IP (93.184.216.34 is globally routable, so it survives publicIPs filtering).
func exampleFixture() (*fakeResolver, *fakeShodan) {
	res := &fakeResolver{
		hosts: map[string][]string{
			"example.com":     {"93.184.216.34"},
			"www.example.com": {"93.184.216.34"},
			"vpn.example.com": {"93.184.216.35"},
		},
		txt: map[string][]string{
			"example.com":        {"v=spf1 include:_spf.google.com ~all"},
			"_dmarc.example.com": {"v=DMARC1; p=none; rua=mailto:dmarc@example.com"},
		},
		mx: map[string][]*net.MX{
			"example.com": {{Host: "aspmx.l.google.com.", Pref: 10}},
		},
		ns: map[string][]*net.NS{
			"example.com": {{Host: "ns1.example.com."}},
		},
	}
	sho := &fakeShodan{byIP: map[string]*enrichment.ShodanHostResult{
		"93.184.216.35": {
			IP:         "93.184.216.35",
			Hostnames:  []string{"vpn.example.com"},
			Org:        "Example Org",
			Ports:      []int{3389, 443},
			Vulns:      []string{"CVE-2019-0708"},
			LastUpdate: "2026-07-20",
			Services: []enrichment.ShodanService{
				{Port: 443, Product: "nginx", Version: "1.18.0"},
			},
		},
	}}
	return res, sho
}

func TestAssess(t *testing.T) {
	tests := []struct {
		name          string
		domain        string
		build         func() (*fakeResolver, *fakeShodan)
		enableWhois   bool
		wantErr       bool
		wantChecks    map[string]bool // check name -> want OK
		wantSkipped   []string
		wantFindingID string // at least one finding with this ID must exist
		minGrade      string
	}{
		{
			name:   "full happy path finds RDP exposure and email gaps",
			domain: "example.com",
			build:  exampleFixture,
			wantChecks: map[string]bool{
				CheckDNS: true, CheckEmail: true, CheckSubdomains: true, CheckShodan: true,
			},
			wantSkipped:   []string{CheckWhois}, // whois disabled by default
			wantFindingID: "exposure-93.184.216.35-3389",
		},
		{
			name:   "dns failure still returns partial result",
			domain: "example.com",
			build: func() (*fakeResolver, *fakeShodan) {
				r, s := exampleFixture()
				r.fail = true // all LookupHost calls fail
				return r, s
			},
			wantChecks: map[string]bool{CheckDNS: false},
		},
		{
			name:   "shodan unavailable is skipped not failed",
			domain: "example.com",
			build: func() (*fakeResolver, *fakeShodan) {
				r, _ := exampleFixture()
				return r, nil
			},
			wantSkipped: []string{CheckShodan, CheckWhois},
		},
		{
			name:    "invalid domain rejected",
			domain:  "192.168.1.1",
			build:   exampleFixture,
			wantErr: true,
		},
		{
			name:    "gov domain rejected",
			domain:  "whitehouse.gov",
			build:   exampleFixture,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, sho := tt.build()
			opts := []Option{
				WithResolver(res),
				WithCTLookup(func(context.Context, string) ([]string, error) { return nil, nil }),
				WithConfig(Config{
					PerCheckTimeout: 5 * time.Second,
					OverallTimeout:  10 * time.Second,
					EnableWhois:     tt.enableWhois,
				}),
			}
			if sho != nil {
				opts = append(opts, WithShodan(sho))
			}
			a := New(opts...)

			r, err := a.Assess(context.Background(), tt.domain)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Assess(%q) error = nil, want error", tt.domain)
				}
				return
			}
			if err != nil {
				t.Fatalf("Assess(%q) unexpected error: %v", tt.domain, err)
			}
			if r == nil {
				t.Fatal("Assess() returned nil result without error")
			}

			for name, wantOK := range tt.wantChecks {
				cs, ok := r.Checks[name]
				if !ok {
					t.Errorf("check %q missing from result", name)
					continue
				}
				if cs.OK != wantOK {
					t.Errorf("check %q OK = %v, want %v (err=%q)", name, cs.OK, wantOK, cs.Error)
				}
			}
			for _, name := range tt.wantSkipped {
				cs, ok := r.Checks[name]
				if !ok || !cs.Skipped {
					t.Errorf("check %q skipped = %v, want true", name, ok && cs.Skipped)
				}
			}
			if tt.wantFindingID != "" {
				if !hasFinding(r.Findings, tt.wantFindingID) {
					t.Errorf("expected finding %q, findings: %v", tt.wantFindingID, findingIDs(r.Findings))
				}
			}
			// Findings must be severity-ranked (non-increasing).
			for i := 1; i < len(r.Findings); i++ {
				if severityRank[r.Findings[i-1].Severity] < severityRank[r.Findings[i].Severity] {
					t.Errorf("findings not severity-ranked at %d: %s before %s",
						i, r.Findings[i-1].Severity, r.Findings[i].Severity)
				}
			}
			if len(r.Limitations) == 0 {
				t.Error("result has no limitations section")
			}
			if r.PostureScore < 0 || r.PostureScore > 100 {
				t.Errorf("PostureScore = %d, want 0..100", r.PostureScore)
			}
		})
	}
}

func TestAssess_ShodanFanoutCap(t *testing.T) {
	// 5 subdomains resolving to 5 distinct public IPs, cap of 2.
	res := &fakeResolver{hosts: map[string][]string{"example.com": {"93.184.216.34"}}}
	sho := &fakeShodan{byIP: map[string]*enrichment.ShodanHostResult{}}
	for i, ip := range []string{"93.184.216.40", "93.184.216.41", "93.184.216.42", "93.184.216.43"} {
		host := string(rune('a'+i)) + ".example.com"
		res.hosts[host] = []string{ip}
	}
	// point the brute-force prefixes at names that resolve
	a := New(
		WithResolver(res),
		WithShodan(sho),
		WithCTLookup(func(context.Context, string) ([]string, error) { return nil, nil }),
		WithConfig(Config{
			MaxShodanIPs:      2,
			SubdomainPrefixes: []string{"a", "b", "c", "d"},
			PerCheckTimeout:   5 * time.Second,
		}),
	)
	r, err := a.Assess(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Assess() error: %v", err)
	}
	if r.Shodan == nil {
		t.Fatal("Shodan result nil")
	}
	if !r.Shodan.IPsCapped {
		t.Error("expected IPsCapped = true when fan-out exceeds cap")
	}
	if sho.calls() > 2 {
		t.Errorf("shodan called %d times, want <= 2 (cap)", sho.calls())
	}
}

func TestDailyShodanBudget(t *testing.T) {
	// The enricher owns the budget and signals exhaustion via a sentinel error;
	// the orchestrator must record BudgetExhausted rather than fail the check.
	res := &fakeResolver{hosts: map[string][]string{
		"example.com":   {"93.184.216.34"},
		"a.example.com": {"93.184.216.40"},
	}}
	sho := &budgetShodan{}
	a := New(
		WithResolver(res),
		WithShodan(sho),
		WithCTLookup(func(context.Context, string) ([]string, error) { return nil, nil }),
		WithConfig(Config{SubdomainPrefixes: []string{"a"}, PerCheckTimeout: 5 * time.Second}),
	)
	r, err := a.Assess(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Assess() error: %v", err)
	}
	if r.Shodan == nil || !r.Shodan.BudgetExhausted {
		t.Error("expected BudgetExhausted = true when the enricher reports the daily budget spent")
	}
	// The Shodan check itself is still OK (partial result), not failed.
	if cs := r.Checks[CheckShodan]; cs == nil || !cs.OK {
		t.Errorf("Shodan check should be OK with a partial result, got %+v", cs)
	}
}

// budgetShodan always reports the daily budget as exhausted.
type budgetShodan struct{}

func (budgetShodan) LookupHost(context.Context, string) (*enrichment.ShodanHostResult, error) {
	return nil, enrichment.ErrDailyBudgetExhausted
}

func TestPublicIPsFiltering(t *testing.T) {
	in := []string{
		"93.184.216.34", // public
		"10.0.0.5",      // private
		"127.0.0.1",     // loopback
		"192.168.1.1",   // private
		"169.254.1.1",   // link-local
		"100.64.0.1",    // CGNAT
		"203.0.113.9",   // TEST-NET-3 reserved
		"8.8.8.8",       // public
		"not-an-ip",
	}
	got := publicIPs(in)
	want := map[string]bool{"93.184.216.34": true, "8.8.8.8": true}
	if len(got) != len(want) {
		t.Fatalf("publicIPs() = %v, want 2 public IPs", got)
	}
	for _, ip := range got {
		if !want[ip] {
			t.Errorf("publicIPs() leaked non-public IP %q", ip)
		}
	}
}

func hasFinding(fs []Finding, id string) bool {
	for _, f := range fs {
		if f.ID == id {
			return true
		}
	}
	return false
}

func findingIDs(fs []Finding) string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	return strings.Join(ids, ",")
}
