package sentinelone

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// parseAgentsJSON parses a SentinelOne agents response from JSON bytes.
func parseAgentsJSON(data []byte) ([]Agent, error) {
	var resp AgentResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing agents json: %w", err)
	}
	return resp.Data, nil
}

// parseThreatsJSON parses a SentinelOne threats response from JSON bytes.
func parseThreatsJSON(data []byte) ([]Threat, error) {
	var resp ThreatResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing threats json: %w", err)
	}
	for i := range resp.Data {
		resp.Data[i].Flatten()
	}
	return resp.Data, nil
}

func TestParseAgentsJSON(t *testing.T) {
	data, err := os.ReadFile("../../fixtures/sentinelone_agents.json")
	if err != nil {
		t.Fatal(err)
	}

	agents, err := parseAgentsJSON(data)
	if err != nil {
		t.Fatalf("parseAgentsJSON() error = %v", err)
	}

	if len(agents) != 3 {
		t.Errorf("parseAgentsJSON() returned %d agents, want 3", len(agents))
	}

	a := agents[0]
	if a.ID != "s1-agent-001" {
		t.Errorf("agents[0].ID = %q, want %q", a.ID, "s1-agent-001")
	}
	if a.ComputerName != "DESKTOP-ACCT01" {
		t.Errorf("agents[0].ComputerName = %q, want %q", a.ComputerName, "DESKTOP-ACCT01")
	}
	if a.LastIPToMgmt != "10.0.1.100" {
		t.Errorf("agents[0].LastIPToMgmt = %q, want %q", a.LastIPToMgmt, "10.0.1.100")
	}
	if !a.IsActive {
		t.Error("agents[0].IsActive = false, want true")
	}
	if a.OSType != "windows" {
		t.Errorf("agents[0].OSType = %q, want %q", a.OSType, "windows")
	}

	// Check tags parsing
	if a.Tags == nil {
		t.Fatal("agents[0].Tags is nil")
	}
	if len(a.Tags.SentinelOne) != 2 {
		t.Errorf("agents[0].Tags.SentinelOne has %d items, want 2", len(a.Tags.SentinelOne))
	}

	// Verify offline agent
	offline := agents[2]
	if offline.IsActive {
		t.Error("agents[2].IsActive = true, want false")
	}
	if offline.NetworkStatus != "disconnected" {
		t.Errorf("agents[2].NetworkStatus = %q, want %q", offline.NetworkStatus, "disconnected")
	}
}

func TestParseThreatsJSON(t *testing.T) {
	data, err := os.ReadFile("../../fixtures/sentinelone_threats.json")
	if err != nil {
		t.Fatal(err)
	}

	threats, err := parseThreatsJSON(data)
	if err != nil {
		t.Fatalf("parseThreatsJSON() error = %v", err)
	}

	if len(threats) != 2 {
		t.Errorf("parseThreatsJSON() returned %d threats, want 2", len(threats))
	}

	th := threats[0]
	if th.ID != "threat-001" {
		t.Errorf("threats[0].ID = %q, want %q", th.ID, "threat-001")
	}
	if th.ThreatName != "Trojan.GenericKD.46584321" {
		t.Errorf("threats[0].ThreatName = %q, want %q", th.ThreatName, "Trojan.GenericKD.46584321")
	}
	if th.Classification != "Malware" {
		t.Errorf("threats[0].Classification = %q, want %q", th.Classification, "Malware")
	}
}

func TestNewProvider_RequiresConfig(t *testing.T) {
	_, err := NewProvider(map[string]string{})
	if err == nil {
		t.Error("NewProvider({}) should fail, got nil error")
	}

	_, err = NewProvider(map[string]string{"base_url": "https://example.com"})
	if err == nil {
		t.Error("NewProvider({base_url}) should fail without api_token")
	}

	p, err := NewProvider(map[string]string{
		"base_url":  "https://example.sentinelone.net",
		"api_token": "test-token",
	})
	if err != nil {
		t.Errorf("NewProvider() with valid config error = %v", err)
	}
	if p.Name() != "sentinelone" {
		t.Errorf("Name() = %q, want %q", p.Name(), "sentinelone")
	}
}
