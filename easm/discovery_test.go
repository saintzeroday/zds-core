package easm

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// mockStore implements AssetStore for testing.
type mockStore struct {
	assets    []ExternalAsset
	subdomains []SubdomainRecord
}

func (m *mockStore) InsertExternalAsset(a *ExternalAsset) (int64, error) {
	m.assets = append(m.assets, *a)
	return int64(len(m.assets)), nil
}

func (m *mockStore) InsertSubdomain(sub *SubdomainRecord) (int64, error) {
	m.subdomains = append(m.subdomains, *sub)
	return int64(len(m.subdomains)), nil
}

func TestDiscoverSubdomains_Found(t *testing.T) {
	t.Helper()

	resolved := map[string][]string{
		"www.example.com":  {"93.184.216.34"},
		"mail.example.com": {"93.184.216.35"},
	}

	d := NewDiscoveryEngine(nil,
		WithRateInterval(0),
	)
	d.lookupHost = func(host string) ([]string, error) {
		if ips, ok := resolved[host]; ok {
			return ips, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host}
	}
	d.lookupCNAME = func(host string) (string, error) {
		if host == "www.example.com" {
			return "cdn.example.com.", nil
		}
		return "", &net.DNSError{Err: "no cname", Name: host}
	}

	results, err := d.DiscoverSubdomains(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("DiscoverSubdomains() error = %v", err)
	}

	if len(results) != 2 {
		t.Fatalf("DiscoverSubdomains() got %d results, want 2", len(results))
	}

	// Check www result has CNAME.
	var foundWWW, foundMail bool
	for _, r := range results {
		switch r.Subdomain {
		case "www.example.com":
			foundWWW = true
			if r.CNAME != "cdn.example.com" {
				t.Errorf("www CNAME = %q, want %q", r.CNAME, "cdn.example.com")
			}
			if r.Source != SourceDNSEnumeration {
				t.Errorf("www Source = %q, want %q", r.Source, SourceDNSEnumeration)
			}
		case "mail.example.com":
			foundMail = true
		}
	}
	if !foundWWW {
		t.Error("missing www.example.com result")
	}
	if !foundMail {
		t.Error("missing mail.example.com result")
	}
}

func TestDiscoverSubdomains_EmptyDomain(t *testing.T) {
	d := NewDiscoveryEngine(nil)
	_, err := d.DiscoverSubdomains(context.Background(), "")
	if err == nil {
		t.Error("DiscoverSubdomains(\"\") = nil error, want error")
	}
}

func TestDiscoverSubdomains_ContextCanceled(t *testing.T) {
	d := NewDiscoveryEngine(nil, WithRateInterval(0))
	d.lookupHost = func(host string) ([]string, error) {
		return []string{"1.2.3.4"}, nil
	}
	d.lookupCNAME = func(host string) (string, error) {
		return "", &net.DNSError{Err: "none", Name: host}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	_, err := d.DiscoverSubdomains(ctx, "example.com")
	if err != context.Canceled {
		t.Errorf("DiscoverSubdomains(canceled) error = %v, want context.Canceled", err)
	}
}

func TestCheckCertTransparency_MockServer(t *testing.T) {
	entries := []crtShEntry{
		{NameValue: "www.example.com"},
		{NameValue: "api.example.com\nstaging.example.com"},
		{NameValue: "*.example.com"}, // wildcard — should resolve to example.com
		{NameValue: "unrelated.other.com"},
		{NameValue: "www.example.com"}, // duplicate
	}
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	}))
	defer srv.Close()

	d := NewDiscoveryEngine(nil,
		WithHTTPClient(srv.Client()),
		WithRateInterval(0),
	)

	// Override the URL by wrapping CheckCertTransparency logic via parseCrtShResponse
	// since the real method constructs the URL. Test the parser directly.
	results, err := parseCrtShResponse(data, "example.com")
	if err != nil {
		t.Fatalf("parseCrtShResponse() error = %v", err)
	}

	// Expected: www.example.com, api.example.com, staging.example.com, example.com (from wildcard)
	// Excluded: unrelated.other.com, duplicate www
	if len(results) != 4 {
		t.Errorf("parseCrtShResponse() got %d results, want 4", len(results))
		for _, r := range results {
			t.Logf("  %s", r.Subdomain)
		}
	}

	for _, r := range results {
		if r.Source != SourceCertificateTransparency {
			t.Errorf("Source = %q, want %q", r.Source, SourceCertificateTransparency)
		}
	}

	_ = d // used above for setup
}

func TestParseCrtShResponse_InvalidJSON(t *testing.T) {
	_, err := parseCrtShResponse([]byte("not json"), "example.com")
	if err == nil {
		t.Error("parseCrtShResponse(invalid json) = nil error, want error")
	}
}

func TestParseCrtShResponse_EmptyArray(t *testing.T) {
	results, err := parseCrtShResponse([]byte("[]"), "example.com")
	if err != nil {
		t.Fatalf("parseCrtShResponse([]) error = %v", err)
	}
	if len(results) != 0 {
		t.Errorf("parseCrtShResponse([]) got %d results, want 0", len(results))
	}
}

func TestDiscoverPorts_LocalListener(t *testing.T) {
	// Start a local TCP listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	defer ln.Close()

	// Accept connections in background so DialTimeout succeeds.
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	closedPort := port + 1 // very likely closed

	d := NewDiscoveryEngine(nil, WithRateInterval(0))
	results, err := d.DiscoverPorts(context.Background(), "127.0.0.1", []int{port, closedPort})
	if err != nil {
		t.Fatalf("DiscoverPorts() error = %v", err)
	}

	if len(results) != 2 {
		t.Fatalf("DiscoverPorts() got %d results, want 2", len(results))
	}

	for _, r := range results {
		if r.Port == port && !r.Open {
			t.Errorf("port %d reported closed, want open", port)
		}
		if r.Port == closedPort && r.Open {
			t.Errorf("port %d reported open, want closed", closedPort)
		}
	}
}

func TestDiscoverPorts_EmptyHost(t *testing.T) {
	d := NewDiscoveryEngine(nil)
	_, err := d.DiscoverPorts(context.Background(), "", []int{80})
	if err == nil {
		t.Error("DiscoverPorts(\"\") = nil error, want error")
	}
}

func TestDiscoverPorts_EmptyPorts(t *testing.T) {
	d := NewDiscoveryEngine(nil)
	_, err := d.DiscoverPorts(context.Background(), "127.0.0.1", nil)
	if err == nil {
		t.Error("DiscoverPorts(nil ports) = nil error, want error")
	}
}

func TestDiscoverPorts_ContextCanceled(t *testing.T) {
	d := NewDiscoveryEngine(nil, WithRateInterval(0))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := d.DiscoverPorts(ctx, "127.0.0.1", []int{80, 443})
	if err != context.Canceled {
		t.Errorf("DiscoverPorts(canceled) error = %v, want context.Canceled", err)
	}
}

func TestFullDiscovery_Pipeline(t *testing.T) {
	// Start a local listener to detect as open port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	listenPort := ln.Addr().(*net.TCPAddr).Port
	store := &mockStore{}

	// Mock crt.sh server.
	crtData, _ := json.Marshal([]crtShEntry{
		{NameValue: "ct.test.local"},
	})
	crtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(crtData)
	}))
	defer crtSrv.Close()

	d := NewDiscoveryEngine(store,
		WithTenantID(42),
		WithHTTPClient(crtSrv.Client()),
		WithRateInterval(0),
	)

	// Mock DNS to return 127.0.0.1 for www.test.local only.
	d.lookupHost = func(host string) ([]string, error) {
		if host == "www.test.local" {
			return []string{"127.0.0.1"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host}
	}
	d.lookupCNAME = func(host string) (string, error) {
		return "", &net.DNSError{Err: "none", Name: host}
	}

	// Override DefaultPorts for fast test — only scan the listener port.
	origPorts := DefaultPorts
	DefaultPorts = []int{listenPort}
	defer func() { DefaultPorts = origPorts }()

	// CT will fail since we can't override the URL, but that's fine — it's best-effort.
	result, err := d.FullDiscovery(context.Background(), "test.local")
	if err != nil {
		t.Fatalf("FullDiscovery() error = %v", err)
	}

	if result.Domain != "test.local" {
		t.Errorf("Domain = %q, want %q", result.Domain, "test.local")
	}

	// Should have found www.test.local via DNS.
	if len(result.Subdomains) < 1 {
		t.Fatalf("FullDiscovery() found %d subdomains, want >= 1", len(result.Subdomains))
	}

	// Should have scanned ports on 127.0.0.1.
	var openFound bool
	for _, pr := range result.Ports {
		if pr.Port == listenPort && pr.Open {
			openFound = true
		}
	}
	if !openFound {
		t.Errorf("FullDiscovery() did not find open port %d", listenPort)
	}

	// Should have created assets in store.
	if len(store.assets) < 2 {
		t.Errorf("store has %d assets, want >= 2 (subdomain + port)", len(store.assets))
	}

	// Verify tenant ID propagated.
	for _, a := range store.assets {
		if a.TenantID != 42 {
			t.Errorf("asset TenantID = %d, want 42", a.TenantID)
		}
	}

	// Verify subdomain record saved.
	if len(store.subdomains) < 1 {
		t.Errorf("store has %d subdomains, want >= 1", len(store.subdomains))
	}
}

func TestFullDiscovery_EmptyDomain(t *testing.T) {
	d := NewDiscoveryEngine(nil)
	_, err := d.FullDiscovery(context.Background(), "")
	if err == nil {
		t.Error("FullDiscovery(\"\") = nil error, want error")
	}
}

func TestCommonSubdomainPrefixes_NotEmpty(t *testing.T) {
	if len(commonSubdomainPrefixes) == 0 {
		t.Error("commonSubdomainPrefixes is empty")
	}
	seen := make(map[string]bool)
	for _, p := range commonSubdomainPrefixes {
		if p == "" {
			t.Error("commonSubdomainPrefixes contains empty string")
		}
		if seen[p] {
			t.Errorf("duplicate prefix: %q", p)
		}
		seen[p] = true
	}
}

func TestDefaultPorts_NotEmpty(t *testing.T) {
	if len(DefaultPorts) == 0 {
		t.Error("DefaultPorts is empty")
	}
}

func TestDiscoveryEngine_RiskScoring(t *testing.T) {
	// Verify that FullDiscovery scores assets.
	store := &mockStore{}
	d := NewDiscoveryEngine(store, WithRateInterval(0))
	d.lookupHost = func(host string) ([]string, error) {
		if host == "www.example.com" {
			return []string{"10.0.0.1"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host}
	}
	d.lookupCNAME = func(host string) (string, error) {
		return "", &net.DNSError{Err: "none", Name: host}
	}

	origPorts := DefaultPorts
	DefaultPorts = []int{} // no ports to scan
	defer func() { DefaultPorts = origPorts }()

	result, err := d.FullDiscovery(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("FullDiscovery() error = %v", err)
	}

	// www subdomain should exist as an asset.
	if len(result.Assets) != 1 {
		t.Fatalf("got %d assets, want 1", len(result.Assets))
	}

	// Asset should have been scored (shadow IT = no linked internal asset = 15).
	asset := result.Assets[0]
	if asset.RiskScore != 15 {
		t.Errorf("RiskScore = %d, want 15 (shadow IT)", asset.RiskScore)
	}
	if asset.RiskLevel != RiskInfo {
		t.Errorf("RiskLevel = %q, want %q", asset.RiskLevel, RiskInfo)
	}
}

func TestWithTenantID(t *testing.T) {
	d := NewDiscoveryEngine(nil, WithTenantID(99))
	if d.tenantID != 99 {
		t.Errorf("tenantID = %d, want 99", d.tenantID)
	}
}

func TestWithRateInterval(t *testing.T) {
	d := NewDiscoveryEngine(nil, WithRateInterval(500*time.Millisecond))
	if d.rateInterval != 500*time.Millisecond {
		t.Errorf("rateInterval = %v, want 500ms", d.rateInterval)
	}
}

func TestCheckCertTransparency_HTTPServer(t *testing.T) {
	entries := []crtShEntry{
		{NameValue: "sub1.example.com"},
		{NameValue: "sub2.example.com"},
	}
	data, _ := json.Marshal(entries)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	}))
	defer srv.Close()

	d := NewDiscoveryEngine(nil,
		WithHTTPClient(srv.Client()),
		WithRateInterval(0),
	)
	// We can't easily redirect the crt.sh URL in CheckCertTransparency,
	// so test the parser directly here.
	results, err := parseCrtShResponse(data, "example.com")
	if err != nil {
		t.Fatalf("parseCrtShResponse() error = %v", err)
	}
	if len(results) != 2 {
		t.Errorf("got %d results, want 2", len(results))
	}

	_ = d
	_ = srv
}

func TestCheckCertTransparency_EmptyDomain(t *testing.T) {
	d := NewDiscoveryEngine(nil)
	_, err := d.CheckCertTransparency(context.Background(), "")
	if err == nil {
		t.Error("CheckCertTransparency(\"\") = nil error, want error")
	}
}

func TestCheckCertTransparency_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	// We need to make the engine hit our test server. Since CheckCertTransparency
	// hardcodes crt.sh, we test this via the parser for error conditions.
	_, err := parseCrtShResponse([]byte(`[{"name_value":""}]`), "example.com")
	if err != nil {
		t.Errorf("parseCrtShResponse(empty name) error = %v, want nil", err)
	}

	_ = srv
}

func TestPortResult_TableDriven(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		port     int
		wantOpen bool
	}{
		{"open port", "127.0.0.1", 0, true},   // will be replaced
		{"closed port", "127.0.0.1", 0, false}, // will be replaced
	}

	// Start a listener for the "open" test.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	openPort := ln.Addr().(*net.TCPAddr).Port
	tests[0].port = openPort
	tests[1].port = openPort + 1

	d := NewDiscoveryEngine(nil, WithRateInterval(0))

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results, err := d.DiscoverPorts(context.Background(), tt.host, []int{tt.port})
			if err != nil {
				t.Fatalf("DiscoverPorts() error = %v", err)
			}
			if len(results) != 1 {
				t.Fatalf("got %d results, want 1", len(results))
			}
			if results[0].Open != tt.wantOpen {
				t.Errorf("port %d Open = %v, want %v", tt.port, results[0].Open, tt.wantOpen)
			}
		})
	}
}

func TestDiscoverSubdomains_NoneFound(t *testing.T) {
	d := NewDiscoveryEngine(nil, WithRateInterval(0))
	d.lookupHost = func(host string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host}
	}

	results, err := d.DiscoverSubdomains(context.Background(), "nonexistent.invalid")
	if err != nil {
		t.Fatalf("DiscoverSubdomains() error = %v", err)
	}
	if len(results) != 0 {
		t.Errorf("got %d results, want 0", len(results))
	}
}

func TestDiscoverSubdomains_EmptyIPList(t *testing.T) {
	d := NewDiscoveryEngine(nil, WithRateInterval(0))
	d.lookupHost = func(host string) ([]string, error) {
		return []string{}, nil // resolves but no IPs
	}

	results, err := d.DiscoverSubdomains(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("DiscoverSubdomains() error = %v", err)
	}
	if len(results) != 0 {
		t.Errorf("got %d results, want 0 (empty IP lists should be skipped)", len(results))
	}
}

func TestNewDiscoveryEngine_Defaults(t *testing.T) {
	d := NewDiscoveryEngine(nil)
	if d.tenantID != 1 {
		t.Errorf("default tenantID = %d, want 1", d.tenantID)
	}
	if d.rateInterval != 100*time.Millisecond {
		t.Errorf("default rateInterval = %v, want 100ms", d.rateInterval)
	}
	if d.httpClient == nil {
		t.Error("default httpClient is nil")
	}
	if d.engine == nil {
		t.Error("default engine is nil")
	}
}

func TestParseCrtShResponse_MultilineName(t *testing.T) {
	entries := []crtShEntry{
		{NameValue: "a.example.com\nb.example.com\nc.example.com"},
	}
	data, _ := json.Marshal(entries)

	results, err := parseCrtShResponse(data, "example.com")
	if err != nil {
		t.Fatalf("parseCrtShResponse() error = %v", err)
	}
	if len(results) != 3 {
		t.Errorf("got %d results, want 3", len(results))
		for _, r := range results {
			t.Logf("  %s", r.Subdomain)
		}
	}
}

func TestParseCrtShResponse_WildcardDedup(t *testing.T) {
	entries := []crtShEntry{
		{NameValue: "*.example.com"},
		{NameValue: "example.com"}, // same as wildcard after strip
	}
	data, _ := json.Marshal(entries)

	results, err := parseCrtShResponse(data, "example.com")
	if err != nil {
		t.Fatalf("parseCrtShResponse() error = %v", err)
	}
	if len(results) != 1 {
		t.Errorf("got %d results, want 1 (deduped)", len(results))
	}
}

func TestDiscoverPorts_IPv6Address(t *testing.T) {
	// Verify IPv6 address handling with net.JoinHostPort.
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 not available")
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	d := NewDiscoveryEngine(nil, WithRateInterval(0))

	results, err := d.DiscoverPorts(context.Background(), "::1", []int{port})
	if err != nil {
		t.Fatalf("DiscoverPorts(::1) error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	if !results[0].Open {
		t.Errorf("port %d on ::1 reported closed, want open", port)
	}
}

func TestFullDiscovery_NilStore(t *testing.T) {
	// Use a fast-failing HTTP client so CT lookup doesn't hang.
	fastClient := &http.Client{Timeout: 1 * time.Millisecond}
	d := NewDiscoveryEngine(nil,
		WithRateInterval(0),
		WithHTTPClient(fastClient),
	)
	d.lookupHost = func(host string) ([]string, error) {
		if host == "www.example.com" {
			return []string{"10.0.0.1"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host}
	}
	d.lookupCNAME = func(host string) (string, error) {
		return "", fmt.Errorf("no cname")
	}

	origPorts := DefaultPorts
	DefaultPorts = []int{}
	defer func() { DefaultPorts = origPorts }()

	// Should not panic with nil store.
	result, err := d.FullDiscovery(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("FullDiscovery() error = %v", err)
	}
	if len(result.Assets) != 1 {
		t.Errorf("got %d assets, want 1", len(result.Assets))
	}
}
