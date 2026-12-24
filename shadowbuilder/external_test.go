package shadowbuilder

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestExternalScopeRefusesWithoutAuthorization(t *testing.T) {
	s := NewExternalScanner()
	w := DefaultRiskWeights()

	if _, err := s.Discover(context.Background(), Scope{Enabled: false, BrandTerms: []string{"acme"}}, w); err == nil {
		t.Error("Discover with kill switch off returned nil error, want refusal")
	}
	if _, err := s.Discover(context.Background(), Scope{Enabled: true}, w); err == nil {
		t.Error("Discover with empty scope returned nil error, want refusal")
	}
}

// fakeProber maps URLs to canned responses for offline testing.
func fakeProber(responses map[string]*ProbeResponse) Prober {
	return func(_ context.Context, rawURL string) (*ProbeResponse, error) {
		if r, ok := responses[rawURL]; ok {
			r.FinalURL = rawURL
			return r, nil
		}
		return nil, http.ErrServerClosed // simulate unreachable
	}
}

func TestExternalDiscoverDefaultAdminWorstCase(t *testing.T) {
	url := "https://acme.replit.app"
	prober := fakeProber(map[string]*ProbeResponse{
		url: {StatusCode: 200, Body: `<html><title>Acme Admin</title><body>Admin Dashboard - Manage Users - delete record</body></html>`},
	})
	s := NewExternalScanner(WithProber(prober), WithExternalRateInterval(0))
	scope := Scope{Enabled: true, BrandTerms: []string{"acme"}}

	apps, err := s.Discover(context.Background(), scope, DefaultRiskWeights())
	if err != nil {
		t.Fatalf("Discover() error = %v", err)
	}
	var found *ShadowApp
	for _, a := range apps {
		if a.URL == url {
			found = a
		}
	}
	if found == nil {
		t.Fatalf("did not discover %s; got %d apps", url, len(apps))
	}
	if found.AuthPosture != AuthDefaultAdmin {
		t.Errorf("auth posture = %q, want default_admin", found.AuthPosture)
	}
	if found.Platform != "replit" {
		t.Errorf("platform = %q, want replit", found.Platform)
	}
	if found.Confidence != ConfidenceLikely {
		t.Errorf("confidence = %q, want likely (brand in host)", found.Confidence)
	}
	if found.Reachability != ReachReachable {
		t.Errorf("reachability = %q, want reachable", found.Reachability)
	}
}

func TestExternalDiscoverLoginWallAndSensitive(t *testing.T) {
	url := "https://acme.vercel.app"
	prober := fakeProber(map[string]*ProbeResponse{
		url: {StatusCode: 200, Body: `<title>Payroll</title> Please sign in. <input type="password"> SSN: <input name="ssn">`},
	})
	s := NewExternalScanner(WithProber(prober), WithExternalRateInterval(0))
	scope := Scope{Enabled: true, BrandTerms: []string{"acme"}}

	apps, _ := s.Discover(context.Background(), scope, DefaultRiskWeights())
	var found *ShadowApp
	for _, a := range apps {
		if a.URL == url {
			found = a
		}
	}
	if found == nil {
		t.Fatal("payroll app not discovered")
	}
	if found.AuthPosture != AuthLoginWall {
		t.Errorf("auth posture = %q, want login_wall", found.AuthPosture)
	}
	if !found.SensitiveSurface {
		t.Error("sensitive surface = false, want true (SSN field present)")
	}
}

func TestExternalDiscoverConnectedSystemsAndRedaction(t *testing.T) {
	url := "https://acme-crm.replit.app"
	rawSecret := "sk-" + strings.Repeat("a", 30)
	body := `<title>CRM</title>
		fetch("https://api.openai.com/v1/chat")
		var sf = "https://acme.my.salesforce.com/services"
		const KEY = "` + rawSecret + `"
		login form here with password`
	prober := fakeProber(map[string]*ProbeResponse{
		url: {StatusCode: 200, Body: body},
	})
	s := NewExternalScanner(WithProber(prober), WithExternalRateInterval(0))
	scope := Scope{Enabled: true, AuthorizedDomains: []string{"acme.com"}, BrandTerms: []string{"acme-crm"}}

	apps, _ := s.Discover(context.Background(), scope, DefaultRiskWeights())
	var found *ShadowApp
	for _, a := range apps {
		if a.URL == url {
			found = a
		}
	}
	if found == nil {
		t.Fatal("crm app not discovered")
	}

	kinds := map[string]bool{}
	for _, c := range found.ConnectedSystems {
		kinds[c.Kind] = true
	}
	if !kinds["ai_api"] || !kinds["crm"] {
		t.Errorf("connected systems kinds = %v, want ai_api and crm", kinds)
	}
	// Redaction: a secret was in the body but must only survive as a fingerprint.
	if len(found.EmbeddedCredentials) == 0 {
		t.Error("expected a redacted credential fingerprint from served content")
	}
	for _, fp := range found.EmbeddedCredentials {
		if strings.Contains(fp.Hash, rawSecret) || fp.Last4 == rawSecret {
			t.Errorf("raw secret leaked into fingerprint: %+v", fp)
		}
	}
}

func TestExternalDoNotScanHonored(t *testing.T) {
	url := "https://acme.replit.app"
	prober := fakeProber(map[string]*ProbeResponse{
		url: {StatusCode: 200, Body: "<title>x</title>"},
	})
	s := NewExternalScanner(WithProber(prober), WithExternalRateInterval(0))
	scope := Scope{Enabled: true, BrandTerms: []string{"acme"}, DoNotScan: []string{"acme.replit.app"}}

	apps, _ := s.Discover(context.Background(), scope, DefaultRiskWeights())
	for _, a := range apps {
		if a.URL == url {
			t.Errorf("scanned do-not-scan host %s", url)
		}
	}
}

func TestExternalSkipsPlatformPlaceholders(t *testing.T) {
	// A brand guess that hits replit's "you found a glitch" page must not be
	// recorded as a discovered app.
	glitch := "https://acme.replit.app"
	prober := fakeProber(map[string]*ProbeResponse{
		glitch: {StatusCode: 200, Body: `<title>Well, you found a glitch.</title> the Repl you are looking for`},
	})
	s := NewExternalScanner(WithProber(prober), WithExternalRateInterval(0))
	scope := Scope{Enabled: true, BrandTerms: []string{"acme"}}
	apps, _ := s.Discover(context.Background(), scope, DefaultRiskWeights())
	for _, a := range apps {
		if a.URL == glitch {
			t.Errorf("recorded a platform placeholder page as an app: %s", a.URL)
		}
	}

	// A 404 placeholder is likewise skipped.
	if isPlatformPlaceholder(&ProbeResponse{StatusCode: 404}) == false {
		t.Error("404 should be treated as a placeholder")
	}
	// A real app is not.
	if isPlatformPlaceholder(&ProbeResponse{StatusCode: 200, Body: "<title>Acme CRM</title> dashboard"}) {
		t.Error("real app wrongly flagged as placeholder")
	}
}
