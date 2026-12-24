package enrichment

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func shodanFixture() []byte {
	resp := map[string]any{
		"ip_str":       "203.0.113.50",
		"ports":        []int{22, 80, 443},
		"hostnames":    []string{"example.com"},
		"org":          "Example Corp",
		"isp":          "Example ISP",
		"asn":          "AS64496",
		"os":           "Ubuntu",
		"country_name": "United States",
		"city":         "Ashburn",
		"last_update":  "2026-03-20T12:00:00.000000",
		"vulns":        []string{"CVE-2024-1234"},
		"tags":         []string{"cloud"},
		"data": []map[string]any{
			{
				"port":      80,
				"transport": "tcp",
				"product":   "nginx",
				"version":   "1.24.0",
				"cpe":       []string{"cpe:2.3:a:nginx:nginx:1.24.0"},
				"data":      "HTTP/1.1 200 OK\r\n",
				"http": map[string]any{
					"status": 200,
					"title":  "Welcome",
					"server": "nginx/1.24.0",
				},
			},
			{
				"port":      443,
				"transport": "tcp",
				"product":   "nginx",
				"version":   "1.24.0",
				"data":      "",
				"ssl": map[string]any{
					"versions": []string{"TLSv1.2", "TLSv1.3"},
					"cert": map[string]any{
						"subject": map[string]string{"CN": "example.com"},
						"issuer":  map[string]string{"O": "Let's Encrypt"},
						"expires": "2026-06-20T00:00:00",
						"sig_alg": "sha256WithRSAEncryption",
					},
				},
			},
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

func TestShodanEnricher_Enrich(t *testing.T) {
	fixture := shodanFixture()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/shodan/host/203.0.113.50" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("key") != "test-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(fixture)
	}))
	defer srv.Close()

	tests := []struct {
		name     string
		fields   map[string]any
		wantKey  string
		wantSkip bool
		wantErr  bool
	}{
		{
			name:     "enrich public ip",
			fields:   map[string]any{"ip_address": "203.0.113.50"},
			wantKey:  "shodan_org",
			wantSkip: false,
		},
		{
			name:     "skip private ip",
			fields:   map[string]any{"ip_address": "192.168.1.1"},
			wantSkip: true,
		},
		{
			name:     "skip no ip",
			fields:   map[string]any{"hostname": "example.com"},
			wantSkip: true,
		},
		{
			name:     "invalid ip",
			fields:   map[string]any{"ip_address": "not-an-ip"},
			wantSkip: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enricher, err := NewShodanEnricher(map[string]string{
				"api_key":  "test-key",
				"base_url": srv.URL,
			})
			if err != nil {
				t.Fatalf("NewShodanEnricher() error: %v", err)
			}

			data := &EnrichmentData{
				Fields:      tt.fields,
				Enrichments: make(map[string]any),
			}

			err = enricher.Enrich(context.Background(), data)
			if (err != nil) != tt.wantErr {
				t.Errorf("Enrich() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantSkip {
				if _, ok := data.Enrichments["shodan_skipped"]; !ok {
					// For invalid IPs that return error, skip check is fine.
					if err == nil {
						t.Error("expected shodan_skipped enrichment")
					}
				}
				return
			}

			if tt.wantKey != "" {
				if _, ok := data.Enrichments[tt.wantKey]; !ok {
					t.Errorf("missing enrichment key %q", tt.wantKey)
				}
			}

			// Verify specific enrichment values.
			if org, ok := data.Enrichments["shodan_org"].(string); ok {
				if org != "Example Corp" {
					t.Errorf("shodan_org = %q, want %q", org, "Example Corp")
				}
			}
			if asn, ok := data.Enrichments["shodan_asn"].(string); ok {
				if asn != "AS64496" {
					t.Errorf("shodan_asn = %q, want %q", asn, "AS64496")
				}
			}
			if ports, ok := data.Enrichments["shodan_ports"].([]int); ok {
				if len(ports) != 3 {
					t.Errorf("shodan_ports count = %d, want 3", len(ports))
				}
			}
			if svcs, ok := data.Enrichments["shodan_services"].([]map[string]any); ok {
				if len(svcs) != 2 {
					t.Errorf("shodan_services count = %d, want 2", len(svcs))
				}
			}
		})
	}
}

func TestShodanEnricher_CacheHit(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Write(shodanFixture())
	}))
	defer srv.Close()

	enricher, err := NewShodanEnricher(map[string]string{
		"api_key":  "test-key",
		"base_url": srv.URL,
	})
	if err != nil {
		t.Fatalf("NewShodanEnricher() error: %v", err)
	}

	fields := map[string]any{"ip_address": "203.0.113.50"}

	// First call hits the API.
	data1 := &EnrichmentData{Fields: fields, Enrichments: make(map[string]any)}
	if err := enricher.Enrich(context.Background(), data1); err != nil {
		t.Fatalf("first Enrich() error: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected 1 API call, got %d", calls)
	}

	// Second call should be cached.
	data2 := &EnrichmentData{Fields: fields, Enrichments: make(map[string]any)}
	if err := enricher.Enrich(context.Background(), data2); err != nil {
		t.Fatalf("second Enrich() error: %v", err)
	}
	if calls != 1 {
		t.Errorf("expected still 1 API call after cache hit, got %d", calls)
	}
	if cached, ok := data2.Enrichments["shodan_cached"].(bool); !ok || !cached {
		t.Error("expected shodan_cached = true on second call")
	}
}

func TestShodanEnricher_404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error": "No information available for that IP."}`))
	}))
	defer srv.Close()

	enricher, err := NewShodanEnricher(map[string]string{
		"api_key":  "test-key",
		"base_url": srv.URL,
	})
	if err != nil {
		t.Fatalf("NewShodanEnricher() error: %v", err)
	}

	data := &EnrichmentData{
		Fields:      map[string]any{"ip_address": "203.0.113.99"},
		Enrichments: make(map[string]any),
	}
	if err := enricher.Enrich(context.Background(), data); err != nil {
		t.Errorf("Enrich() should not error on 404, got: %v", err)
	}
	// Should still set source marker.
	if _, ok := data.Enrichments["shodan_source"]; !ok {
		t.Error("expected shodan_source even for empty result")
	}
}

func TestNewShodanEnricher_MissingKey(t *testing.T) {
	_, err := NewShodanEnricher(map[string]string{})
	if err == nil {
		t.Error("expected error when api_key is missing")
	}
}

func TestExtractIP(t *testing.T) {
	tests := []struct {
		name   string
		fields map[string]any
		want   string
	}{
		{"ip_address field", map[string]any{"ip_address": "1.2.3.4"}, "1.2.3.4"},
		{"value field", map[string]any{"value": "5.6.7.8"}, "5.6.7.8"},
		{"not an ip", map[string]any{"value": "example.com"}, ""},
		{"empty", map[string]any{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractIP(tt.fields)
			if got != tt.want {
				t.Errorf("extractIP() = %q, want %q", got, tt.want)
			}
		})
	}
}
