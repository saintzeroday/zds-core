package wazuh

import (
	"encoding/json"
	"os"
	"testing"
)

func TestNewClient(t *testing.T) {
	t.Run("secure client", func(t *testing.T) {
		c := NewClient("https://localhost:55000", "admin", "secret", false)
		if c.baseURL != "https://localhost:55000" {
			t.Errorf("NewClient baseURL = %q, want %q", c.baseURL, "https://localhost:55000")
		}
		if c.user != "admin" {
			t.Errorf("NewClient user = %q, want %q", c.user, "admin")
		}
		if c.password != "secret" {
			t.Errorf("NewClient password = %q, want %q", c.password, "secret")
		}
		if c.httpClient == nil {
			t.Error("NewClient httpClient is nil")
		}
	})

	t.Run("insecure client", func(t *testing.T) {
		c := NewClient("https://localhost:55000", "admin", "secret", true)
		if c.httpClient == nil {
			t.Error("NewClient httpClient is nil")
		}
	})
}

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../fixtures/" + name)
	if err != nil {
		t.Fatalf("loading fixture %s: %v", name, err)
	}
	return data
}

func TestParseAgentsResponse(t *testing.T) {
	data := loadFixture(t, "wazuh_agents.json")

	var resp ListResponse[Agent]
	if err := json.Unmarshal(data, &resp); err != nil {
		t.Fatalf("json.Unmarshal agents: %v", err)
	}

	if resp.Data.TotalAffected != 2 {
		t.Errorf("TotalAffected = %d, want 2", resp.Data.TotalAffected)
	}

	if len(resp.Data.AffectedItems) != 2 {
		t.Fatalf("len(AffectedItems) = %d, want 2", len(resp.Data.AffectedItems))
	}

	agent := resp.Data.AffectedItems[0]
	tests := []struct {
		field string
		got   string
		want  string
	}{
		{"ID", agent.ID, "001"},
		{"Name", agent.Name, "web-server-01"},
		{"IP", agent.IP, "10.0.1.10"},
		{"Status", agent.Status, "active"},
		{"OS.Name", agent.OS.Name, "Ubuntu"},
		{"OS.Platform", agent.OS.Platform, "ubuntu"},
		{"OS.Version", agent.OS.Version, "20.04.6 LTS"},
		{"OS.Arch", agent.OS.Arch, "x86_64"},
		{"Version", agent.Version, "Wazuh v4.7.2"},
		{"Manager", agent.Manager, "wazuh-manager"},
	}

	for _, tt := range tests {
		t.Run(tt.field, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("Agent.%s = %q, want %q", tt.field, tt.got, tt.want)
			}
		})
	}

	if len(agent.Group) != 2 {
		t.Errorf("len(Agent.Group) = %d, want 2", len(agent.Group))
	}

	// second agent
	agent2 := resp.Data.AffectedItems[1]
	if agent2.Status != "disconnected" {
		t.Errorf("Agent2.Status = %q, want %q", agent2.Status, "disconnected")
	}
}

func TestParseAlertsResponse(t *testing.T) {
	data := loadFixture(t, "wazuh_alerts.json")

	var resp ListResponse[Alert]
	if err := json.Unmarshal(data, &resp); err != nil {
		t.Fatalf("json.Unmarshal alerts: %v", err)
	}

	if resp.Data.TotalAffected != 2 {
		t.Errorf("TotalAffected = %d, want 2", resp.Data.TotalAffected)
	}

	if len(resp.Data.AffectedItems) != 2 {
		t.Fatalf("len(AffectedItems) = %d, want 2", len(resp.Data.AffectedItems))
	}

	alert := resp.Data.AffectedItems[0]
	if alert.Rule.ID != "5710" {
		t.Errorf("Alert.Rule.ID = %q, want %q", alert.Rule.ID, "5710")
	}
	if alert.Rule.Level != 5 {
		t.Errorf("Alert.Rule.Level = %d, want 5", alert.Rule.Level)
	}
	if alert.Agent.Name != "web-server-01" {
		t.Errorf("Alert.Agent.Name = %q, want %q", alert.Agent.Name, "web-server-01")
	}
	if alert.Rule.MITRE == nil {
		t.Fatal("Alert.Rule.MITRE is nil")
	}
	if len(alert.Rule.MITRE.ID) != 1 || alert.Rule.MITRE.ID[0] != "T1110" {
		t.Errorf("Alert.Rule.MITRE.ID = %v, want [T1110]", alert.Rule.MITRE.ID)
	}

	// second alert has syscheck
	alert2 := resp.Data.AffectedItems[1]
	if alert2.SyscheckEvent == nil {
		t.Fatal("Alert2.SyscheckEvent is nil")
	}
	if alert2.SyscheckEvent.Path != "/etc/passwd" {
		t.Errorf("SyscheckEvent.Path = %q, want %q", alert2.SyscheckEvent.Path, "/etc/passwd")
	}
	if alert2.SyscheckEvent.Event != "modified" {
		t.Errorf("SyscheckEvent.Event = %q, want %q", alert2.SyscheckEvent.Event, "modified")
	}
	if alert2.Rule.Level != 13 {
		t.Errorf("Alert2.Rule.Level = %d, want 13", alert2.Rule.Level)
	}
}

func TestParseVulnsResponse(t *testing.T) {
	data := loadFixture(t, "wazuh_vulns.json")

	var resp ListResponse[AgentVuln]
	if err := json.Unmarshal(data, &resp); err != nil {
		t.Fatalf("json.Unmarshal vulns: %v", err)
	}

	if resp.Data.TotalAffected != 3 {
		t.Errorf("TotalAffected = %d, want 3", resp.Data.TotalAffected)
	}

	if len(resp.Data.AffectedItems) != 3 {
		t.Fatalf("len(AffectedItems) = %d, want 3", len(resp.Data.AffectedItems))
	}

	vuln := resp.Data.AffectedItems[0]
	if vuln.CVE != "CVE-2023-44487" {
		t.Errorf("Vuln.CVE = %q, want %q", vuln.CVE, "CVE-2023-44487")
	}
	if vuln.Severity != "High" {
		t.Errorf("Vuln.Severity = %q, want %q", vuln.Severity, "High")
	}
	if vuln.CVSS3Score != 7.5 {
		t.Errorf("Vuln.CVSS3Score = %f, want 7.5", vuln.CVSS3Score)
	}
	if vuln.Name != "nginx" {
		t.Errorf("Vuln.Name = %q, want %q", vuln.Name, "nginx")
	}

	// critical vuln
	vuln2 := resp.Data.AffectedItems[1]
	if vuln2.Severity != "Critical" {
		t.Errorf("Vuln2.Severity = %q, want %q", vuln2.Severity, "Critical")
	}
}

