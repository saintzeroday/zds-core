package crowdstrike

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// parseDevicesJSON parses a CrowdStrike devices detail response from JSON bytes.
func parseDevicesJSON(data []byte) ([]Device, error) {
	var resp DeviceDetailResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing devices json: %w", err)
	}
	return resp.Resources, nil
}

// parseDetectionsJSON parses a CrowdStrike detections detail response from JSON bytes.
func parseDetectionsJSON(data []byte) ([]Detection, error) {
	var resp DetectionDetailResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing detections json: %w", err)
	}
	return resp.Resources, nil
}

func TestParseDevicesJSON(t *testing.T) {
	data, err := os.ReadFile("../../fixtures/crowdstrike_devices.json")
	if err != nil {
		t.Fatal(err)
	}

	devices, err := parseDevicesJSON(data)
	if err != nil {
		t.Fatalf("parseDevicesJSON() error = %v", err)
	}

	if len(devices) != 3 {
		t.Errorf("parseDevicesJSON() returned %d devices, want 3", len(devices))
	}

	// Verify first device
	d := devices[0]
	if d.DeviceID != "abc123def456" {
		t.Errorf("devices[0].DeviceID = %q, want %q", d.DeviceID, "abc123def456")
	}
	if d.Hostname != "WORKSTATION-01" {
		t.Errorf("devices[0].Hostname = %q, want %q", d.Hostname, "WORKSTATION-01")
	}
	if d.LocalIP != "10.0.1.50" {
		t.Errorf("devices[0].LocalIP = %q, want %q", d.LocalIP, "10.0.1.50")
	}
	if d.PlatformName != "Windows" {
		t.Errorf("devices[0].PlatformName = %q, want %q", d.PlatformName, "Windows")
	}
	if d.Status != "normal" {
		t.Errorf("devices[0].Status = %q, want %q", d.Status, "normal")
	}

	// Verify contained device
	contained := devices[2]
	if contained.ContainmentStatus != "contained" {
		t.Errorf("devices[2].ContainmentStatus = %q, want %q", contained.ContainmentStatus, "contained")
	}
}

func TestParseDetectionsJSON(t *testing.T) {
	data, err := os.ReadFile("../../fixtures/crowdstrike_detections.json")
	if err != nil {
		t.Fatal(err)
	}

	detections, err := parseDetectionsJSON(data)
	if err != nil {
		t.Fatalf("parseDetectionsJSON() error = %v", err)
	}

	if len(detections) != 2 {
		t.Errorf("parseDetectionsJSON() returned %d detections, want 2", len(detections))
	}

	d := detections[0]
	if d.DetectionID != "ldt:abc123def456:1001" {
		t.Errorf("detections[0].DetectionID = %q, want %q", d.DetectionID, "ldt:abc123def456:1001")
	}
	if d.MaxSeverityDisplayName != "High" {
		t.Errorf("detections[0].MaxSeverityDisplayName = %q, want %q", d.MaxSeverityDisplayName, "High")
	}
	if d.TechniqueID != "T1059.001" {
		t.Errorf("detections[0].TechniqueID = %q, want %q", d.TechniqueID, "T1059.001")
	}
	if len(d.Behaviors) != 1 {
		t.Errorf("detections[0].Behaviors has %d items, want 1", len(d.Behaviors))
	}

	// Verify critical detection
	crit := detections[1]
	if crit.MaxSeverityDisplayName != "Critical" {
		t.Errorf("detections[1].MaxSeverityDisplayName = %q, want %q", crit.MaxSeverityDisplayName, "Critical")
	}
}

func TestNewProvider_RequiresCredentials(t *testing.T) {
	_, err := NewProvider(map[string]string{})
	if err == nil {
		t.Error("NewProvider({}) should fail, got nil error")
	}

	_, err = NewProvider(map[string]string{"client_id": "id"})
	if err == nil {
		t.Error("NewProvider({client_id}) should fail without client_secret")
	}

	p, err := NewProvider(map[string]string{"client_id": "id", "client_secret": "secret"})
	if err != nil {
		t.Errorf("NewProvider() with valid config error = %v", err)
	}
	if p.Name() != "crowdstrike" {
		t.Errorf("Name() = %q, want %q", p.Name(), "crowdstrike")
	}
}
