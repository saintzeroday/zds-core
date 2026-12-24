package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type globalIntelRoundTrip func(*http.Request) (*http.Response, error)

func (fn globalIntelRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestFetchGlobalIntelHealthIsBoundedAndValidated(t *testing.T) {
	valid := `{"status":"serving","schema_version":"1.0","global_intel":"1.0"}`
	cases := []struct {
		name, contentType, body string
		status                  int
		wantErr                 bool
	}{
		{"valid", "application/json", valid, http.StatusOK, false},
		{"wrong content type", "text/html", valid, http.StatusOK, true},
		{"redirect", "application/json", valid, http.StatusFound, true},
		{"not serving", "application/json", `{"status":"starting","schema_version":"1.0","global_intel":"1.0"}`, http.StatusOK, true},
		{"unknown field", "application/json", `{"status":"serving","extra":true}`, http.StatusOK, true},
		{"extra json", "application/json", valid + `{}`, http.StatusOK, true},
		{"oversized", "application/json", strings.Repeat("x", globalIntelHealthLimit+1), http.StatusOK, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: globalIntelRoundTrip(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.URL.String() != globalIntelHealthURL || len(r.Header) != 0 {
					t.Errorf("backend request = %s %s %#v, want GET %s with no headers", r.Method, r.URL, r.Header, globalIntelHealthURL)
				}
				return &http.Response{
					StatusCode: tc.status,
					Header:     http.Header{"Content-Type": []string{tc.contentType}},
					Body:       io.NopCloser(strings.NewReader(tc.body)),
				}, nil
			})}
			got, err := fetchGlobalIntelHealth(context.Background(), client)
			if (err != nil) != tc.wantErr {
				t.Errorf("fetchGlobalIntelHealth() error = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && got.Status != "serving" {
				t.Errorf("fetchGlobalIntelHealth().Status = %q, want %q", got.Status, "serving")
			}
		})
	}
}

func TestGlobalIntelFrameTargetAllowlist(t *testing.T) {
	cases := []struct {
		input    string
		wantMode string
		wantURL  string
	}{
		{"", "globe", "http://127.0.0.1:8789/?view=map&map=globe"},
		{"globe", "globe", "http://127.0.0.1:8789/?view=map&map=globe"},
		{"2d", "2d", "http://127.0.0.1:8789/?view=map&map=2d"},
		{"map", "2d", "http://127.0.0.1:8789/?view=map&map=2d"},
		{"ascii", "ascii", "http://127.0.0.1:8789/?view=map&map=ascii"},
		{"matrix", "matrix", "http://127.0.0.1:8789/?view=matrix"},
		{"graph", "graph", "http://127.0.0.1:8789/?view=graph"},
		{"briefs", "briefs", "http://127.0.0.1:8789/?view=briefs"},
		{"exposure", "exposure", "http://127.0.0.1:8789/?view=exposure"},
		{"remediation", "remediation", "http://127.0.0.1:8789/?view=remediation"},
		{"https://evil.example", "globe", "http://127.0.0.1:8789/?view=map&map=globe"},
	}

	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			gotMode, gotURL := globalIntelFrameTarget(tc.input)
			if gotMode != tc.wantMode || gotURL != tc.wantURL {
				t.Errorf("globalIntelFrameTarget(%q) = (%q, %q), want (%q, %q)", tc.input, gotMode, gotURL, tc.wantMode, tc.wantURL)
			}
		})
	}
}

func TestGlobalIntelPageRequiresAuthAndSetsFrameCSP(t *testing.T) {
	db := testDB(t)
	srv := NewServer(db, "test-key")

	req := httptest.NewRequest(http.MethodGet, "/global-intel", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther && rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated GET /global-intel status = %d, want 303 or 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/global-intel?mode=2d", nil)
	req.Header.Set("X-API-Key", "test-key")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("authenticated GET /global-intel status = %d, want 200", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-src http://127.0.0.1:8789") {
		t.Errorf("CSP = %q, want frame-src http://127.0.0.1:8789", csp)
	}
	body := rec.Body.String()
	for _, want := range []string{`id="zds-global-canvas"`, `id="zds-global-intel-data"`, `/static/global_intel.js`} {
		if !strings.Contains(body, want) {
			t.Errorf("standalone global-intel page missing %q", want)
		}
	}
}
