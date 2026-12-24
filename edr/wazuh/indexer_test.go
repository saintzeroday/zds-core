package wazuh

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestListAlertsNoIndexer verifies that without an indexer configured, alerts are
// skipped (no error) rather than hitting the removed Manager API /alerts endpoint.
func TestListAlertsNoIndexer(t *testing.T) {
	c := NewClient("https://localhost:55000", "wazuh", "wazuh", true)
	alerts, total, err := c.ListAlerts(500, 0)
	if err != nil {
		t.Fatalf("ListAlerts() without indexer error = %v, want nil", err)
	}
	if len(alerts) != 0 || total != 0 {
		t.Errorf("ListAlerts() = %d alerts/%d total, want 0/0", len(alerts), total)
	}
}

// TestListAlertsFromIndexer verifies the OpenSearch _search query path: the
// request targets the wazuh-alerts-* index and each hit's _source maps onto the
// Alert struct.
func TestListAlertsFromIndexer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/wazuh-alerts-*/_search") {
			t.Errorf("indexer path = %q, want wazuh-alerts-*/_search", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("method = %q, want POST", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{
			"hits": {
				"total": {"value": 1},
				"hits": [
					{"_source": {
						"timestamp": "2026-05-30T03:00:00.000Z",
						"rule": {"id": "5710", "level": 5, "description": "sshd: authentication failed"},
						"agent": {"id": "001", "name": "web-01"},
						"location": "/var/log/secure",
						"full_log": "Failed password for root"
					}}
				]
			}
		}`))
	}))
	defer srv.Close()

	c := NewClient("https://localhost:55000", "wazuh", "wazuh", true)
	c.SetIndexer(srv.URL, "admin", "admin")

	alerts, total, err := c.ListAlerts(500, 0)
	if err != nil {
		t.Fatalf("ListAlerts() from indexer error = %v", err)
	}
	if total != 1 || len(alerts) != 1 {
		t.Fatalf("ListAlerts() = %d/%d, want 1 alert/1 total", len(alerts), total)
	}
	a := alerts[0]
	if a.Rule.Description != "sshd: authentication failed" {
		t.Errorf("rule description = %q", a.Rule.Description)
	}
	if a.Agent.Name != "web-01" {
		t.Errorf("agent name = %q, want web-01", a.Agent.Name)
	}
}
