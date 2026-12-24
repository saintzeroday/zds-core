package defender

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// parseMachinesJSON parses a Defender machines response from JSON bytes.
func parseMachinesJSON(data []byte) ([]Machine, error) {
	var resp MachineListResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing machines json: %w", err)
	}
	return resp.Value, nil
}

// parseAlertsJSON parses a Defender alerts response from JSON bytes.
func parseAlertsJSON(data []byte) ([]Alert, error) {
	var resp AlertListResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing alerts json: %w", err)
	}
	return resp.Value, nil
}

func TestParseMachinesJSON(t *testing.T) {
	data, err := os.ReadFile("../../fixtures/defender_machines.json")
	if err != nil {
		t.Fatal(err)
	}

	machines, err := parseMachinesJSON(data)
	if err != nil {
		t.Fatalf("parseMachinesJSON() error = %v", err)
	}

	if len(machines) != 3 {
		t.Errorf("parseMachinesJSON() returned %d machines, want 3", len(machines))
	}

	m := machines[0]
	if m.ID != "mde-machine-001" {
		t.Errorf("machines[0].ID = %q, want %q", m.ID, "mde-machine-001")
	}
	if m.ComputerDNSName != "DC01.contoso.com" {
		t.Errorf("machines[0].ComputerDNSName = %q, want %q", m.ComputerDNSName, "DC01.contoso.com")
	}
	if m.LastIPAddress != "10.0.0.1" {
		t.Errorf("machines[0].LastIPAddress = %q, want %q", m.LastIPAddress, "10.0.0.1")
	}
	if m.HealthStatus != "Active" {
		t.Errorf("machines[0].HealthStatus = %q, want %q", m.HealthStatus, "Active")
	}
	if m.OSPlatform != "WindowsServer2022" {
		t.Errorf("machines[0].OSPlatform = %q, want %q", m.OSPlatform, "WindowsServer2022")
	}
	if len(m.MachineTags) != 2 {
		t.Errorf("machines[0].MachineTags has %d items, want 2", len(m.MachineTags))
	}

	// Verify inactive machine
	inactive := machines[2]
	if inactive.HealthStatus != "Inactive" {
		t.Errorf("machines[2].HealthStatus = %q, want %q", inactive.HealthStatus, "Inactive")
	}
}

func TestParseAlertsJSON(t *testing.T) {
	data, err := os.ReadFile("../../fixtures/defender_alerts.json")
	if err != nil {
		t.Fatal(err)
	}

	alerts, err := parseAlertsJSON(data)
	if err != nil {
		t.Fatalf("parseAlertsJSON() error = %v", err)
	}

	if len(alerts) != 3 {
		t.Errorf("parseAlertsJSON() returned %d alerts, want 3", len(alerts))
	}

	a := alerts[0]
	if a.ID != "mde-alert-001" {
		t.Errorf("alerts[0].ID = %q, want %q", a.ID, "mde-alert-001")
	}
	if a.Severity != "High" {
		t.Errorf("alerts[0].Severity = %q, want %q", a.Severity, "High")
	}
	if a.MachineID != "mde-machine-001" {
		t.Errorf("alerts[0].MachineID = %q, want %q", a.MachineID, "mde-machine-001")
	}
	if len(a.MitreTechniques) != 2 {
		t.Errorf("alerts[0].MitreTechniques has %d items, want 2", len(a.MitreTechniques))
	}
	if a.MitreTechniques[0] != "T1003.001" {
		t.Errorf("alerts[0].MitreTechniques[0] = %q, want %q", a.MitreTechniques[0], "T1003.001")
	}

	// Verify informational alert
	info := alerts[2]
	if info.Severity != "Informational" {
		t.Errorf("alerts[2].Severity = %q, want %q", info.Severity, "Informational")
	}
}

func TestNewProvider_RequiresConfig(t *testing.T) {
	_, err := NewProvider(map[string]string{})
	if err == nil {
		t.Error("NewProvider({}) should fail, got nil error")
	}

	_, err = NewProvider(map[string]string{"tenant_id": "t", "client_id": "c"})
	if err == nil {
		t.Error("NewProvider({tenant_id, client_id}) should fail without client_secret")
	}

	p, err := NewProvider(map[string]string{
		"tenant_id":     "test-tenant",
		"client_id":     "test-client",
		"client_secret": "test-secret",
	})
	if err != nil {
		t.Errorf("NewProvider() with valid config error = %v", err)
	}
	if p.Name() != "defender" {
		t.Errorf("Name() = %q, want %q", p.Name(), "defender")
	}
}
