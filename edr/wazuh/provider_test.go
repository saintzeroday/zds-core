package wazuh

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newMockWazuhServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.URL.Path == "/security/user/authenticate" && r.Method == http.MethodPost:
			json.NewEncoder(w).Encode(AuthResponse{Data: struct {
				Token string `json:"token"`
			}{Token: "test-jwt-token"}})

		case r.URL.Path == "/agents" && r.Method == http.MethodGet:
			resp := ListResponse[Agent]{}
			resp.Data.TotalAffected = 3
			resp.Data.AffectedItems = []Agent{
				{ID: "000", Name: "manager", IP: "127.0.0.1", Status: "active", Version: "4.7.0"},
				{ID: "001", Name: "web01", IP: "10.0.0.10", Status: "active", OS: AgentOS{Platform: "ubuntu", Version: "22.04"}, Version: "4.7.0", Group: []string{"web"}, LastKeepAlive: "2026-03-13T12:00:00Z"},
				{ID: "002", Name: "db01", IP: "10.0.0.20", Status: "disconnected", OS: AgentOS{Platform: "centos", Version: "8"}, Version: "4.7.0"},
			}
			json.NewEncoder(w).Encode(resp)

		case r.URL.Path == "/alerts" && r.Method == http.MethodGet:
			resp := ListResponse[Alert]{}
			resp.Data.TotalAffected = 1
			resp.Data.AffectedItems = []Alert{
				{
					ID:        "alert-001",
					Timestamp: "2026-03-13T10:00:00Z",
					Rule: AlertRule{
						ID:          "5502",
						Level:       10,
						Description: "Brute force attack detected",
						MITRE:       &MITRE{ID: []string{"T1110"}},
					},
					Agent: AlertAgent{ID: "001", Name: "web01", IP: "10.0.0.10"},
				},
			}
			json.NewEncoder(w).Encode(resp)

		case strings.HasSuffix(r.URL.Path, "/_search") && r.Method == http.MethodPost:
			// Wazuh Indexer (OpenSearch) alert search — same alert as above in
			// OpenSearch hit format.
			w.Write([]byte(`{"hits":{"total":{"value":1},"hits":[{"_source":{
				"id":"alert-001",
				"timestamp":"2026-03-13T10:00:00Z",
				"rule":{"id":"5502","level":10,"description":"Brute force attack detected","mitre":{"id":["T1110"]}},
				"agent":{"id":"001","name":"web01","ip":"10.0.0.10"}
			}}]}}`))

		case r.URL.Path == "/vulnerability/001" && r.Method == http.MethodGet:
			resp := ListResponse[AgentVuln]{}
			resp.Data.TotalAffected = 2
			resp.Data.AffectedItems = []AgentVuln{
				{CVE: "CVE-2023-44487", Name: "nginx", Version: "1.18.0", Severity: "High", CVSS3Score: 7.5},
				{CVE: "CVE-2024-1234", Name: "openssl", Version: "1.1.1", Severity: "Critical", CVSS3Score: 9.8},
			}
			json.NewEncoder(w).Encode(resp)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestProviderName(t *testing.T) {
	p := &Provider{client: NewClient("http://localhost", "u", "p", true)}
	if got := p.Name(); got != "wazuh" {
		t.Errorf("Name() = %q, want %q", got, "wazuh")
	}
}

func TestProviderListEndpoints(t *testing.T) {
	srv := newMockWazuhServer(t)
	defer srv.Close()

	c := NewClient(srv.URL, "admin", "pass", true)
	c.httpClient = srv.Client()
	p := &Provider{client: c}

	endpoints, total, err := p.ListEndpoints(10, 0)
	if err != nil {
		t.Fatalf("ListEndpoints() error = %v", err)
	}
	if total != 3 {
		t.Errorf("total = %d, want 3", total)
	}
	// manager agent (ID=000) should be filtered out
	if len(endpoints) != 2 {
		t.Fatalf("len(endpoints) = %d, want 2 (manager filtered)", len(endpoints))
	}
	if endpoints[0].Hostname != "web01" {
		t.Errorf("endpoints[0].Hostname = %q, want %q", endpoints[0].Hostname, "web01")
	}
	if endpoints[0].IP != "10.0.0.10" {
		t.Errorf("endpoints[0].IP = %q, want %q", endpoints[0].IP, "10.0.0.10")
	}
	if endpoints[0].OSFamily != "ubuntu" {
		t.Errorf("endpoints[0].OSFamily = %q, want %q", endpoints[0].OSFamily, "ubuntu")
	}
	if len(endpoints[0].Tags) != 1 || endpoints[0].Tags[0] != "web" {
		t.Errorf("endpoints[0].Tags = %v, want [web]", endpoints[0].Tags)
	}
	if endpoints[1].ExternalID != "002" {
		t.Errorf("endpoints[1].ExternalID = %q, want %q", endpoints[1].ExternalID, "002")
	}
}

func TestProviderListAlerts(t *testing.T) {
	srv := newMockWazuhServer(t)
	defer srv.Close()

	c := NewClient(srv.URL, "admin", "pass", true)
	c.httpClient = srv.Client()
	c.SetIndexer(srv.URL, "admin", "pass")
	p := &Provider{client: c}

	alerts, total, err := p.ListAlerts(10, 0)
	if err != nil {
		t.Fatalf("ListAlerts() error = %v", err)
	}
	if total != 1 {
		t.Errorf("total = %d, want 1", total)
	}
	if len(alerts) != 1 {
		t.Fatalf("len(alerts) = %d, want 1", len(alerts))
	}
	a := alerts[0]
	if a.ExternalID != "alert-001" {
		t.Errorf("ExternalID = %q, want %q", a.ExternalID, "alert-001")
	}
	if a.EndpointID != "001" {
		t.Errorf("EndpointID = %q, want %q", a.EndpointID, "001")
	}
	if a.Title != "[5502] Brute force attack detected" {
		t.Errorf("Title = %q, want %q", a.Title, "[5502] Brute force attack detected")
	}
	if len(a.MITREIDs) != 1 || a.MITREIDs[0] != "T1110" {
		t.Errorf("MITREIDs = %v, want [T1110]", a.MITREIDs)
	}
	if a.Category != "behavior" {
		t.Errorf("Category = %q, want %q", a.Category, "behavior")
	}
}

func TestProviderListVulnerabilities(t *testing.T) {
	srv := newMockWazuhServer(t)
	defer srv.Close()

	c := NewClient(srv.URL, "admin", "pass", true)
	c.httpClient = srv.Client()
	p := &Provider{client: c}

	vulns, total, err := p.ListVulnerabilities("001", 10, 0)
	if err != nil {
		t.Fatalf("ListVulnerabilities() error = %v", err)
	}
	if total != 2 {
		t.Errorf("total = %d, want 2", total)
	}
	if len(vulns) != 2 {
		t.Fatalf("len(vulns) = %d, want 2", len(vulns))
	}
	if vulns[0].CVE != "CVE-2023-44487" {
		t.Errorf("vulns[0].CVE = %q, want %q", vulns[0].CVE, "CVE-2023-44487")
	}
	if vulns[0].Severity != "high" {
		t.Errorf("vulns[0].Severity = %q, want %q (should be lowercased)", vulns[0].Severity, "high")
	}
	if vulns[1].Severity != "critical" {
		t.Errorf("vulns[1].Severity = %q, want %q", vulns[1].Severity, "critical")
	}
	if vulns[0].PackageName != "nginx" {
		t.Errorf("vulns[0].PackageName = %q, want %q", vulns[0].PackageName, "nginx")
	}
}

func TestProviderListAlertsDefaultLimit(t *testing.T) {
	srv := newMockWazuhServer(t)
	defer srv.Close()

	c := NewClient(srv.URL, "admin", "pass", true)
	c.httpClient = srv.Client()
	p := &Provider{client: c}

	// limit=0 should default to 500
	_, _, err := p.ListAlerts(0, 0)
	if err != nil {
		t.Fatalf("ListAlerts(0,0) error = %v", err)
	}
}

func TestNewProviderViaFactory(t *testing.T) {
	config := map[string]string{
		"url":      "https://wazuh.local:55000",
		"user":     "admin",
		"password": "secret",
		"insecure": "true",
	}

	p, err := NewProvider(config)
	if err != nil {
		t.Fatalf("NewProvider() error = %v", err)
	}
	if p.Name() != "wazuh" {
		t.Errorf("Name() = %q, want %q", p.Name(), "wazuh")
	}
}
