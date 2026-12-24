package agent

import (
	"encoding/json"
	"testing"
)

func TestRegistrationRequestRoundTrip(t *testing.T) {
	req := RegistrationRequest{
		Hostname:     "server-01",
		IPAddress:    "10.0.0.5",
		OSFamily:     "windows",
		OSVersion:    "10.0.19045",
		AgentVersion: "1.0.0",
		TenantSlug:   "acme",
	}

	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Marshal(RegistrationRequest) error = %v", err)
	}

	var got RegistrationRequest
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal(RegistrationRequest) error = %v", err)
	}

	if got.Hostname != req.Hostname {
		t.Errorf("Hostname = %q, want %q", got.Hostname, req.Hostname)
	}
	if got.IPAddress != req.IPAddress {
		t.Errorf("IPAddress = %q, want %q", got.IPAddress, req.IPAddress)
	}
	if got.TenantSlug != req.TenantSlug {
		t.Errorf("TenantSlug = %q, want %q", got.TenantSlug, req.TenantSlug)
	}
}

func TestRegistrationResponseRoundTrip(t *testing.T) {
	resp := RegistrationResponse{
		AgentID:  "550e8400-e29b-41d4-a716-446655440000",
		Token:    "abc123token",
		Accepted: true,
	}

	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("Marshal(RegistrationResponse) error = %v", err)
	}

	var got RegistrationResponse
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal(RegistrationResponse) error = %v", err)
	}

	if got.AgentID != resp.AgentID {
		t.Errorf("AgentID = %q, want %q", got.AgentID, resp.AgentID)
	}
	if !got.Accepted {
		t.Error("Accepted = false, want true")
	}
}

func TestHeartbeatRequestRoundTrip(t *testing.T) {
	req := HeartbeatRequest{
		AgentID:       "550e8400-e29b-41d4-a716-446655440000",
		Status:        "healthy",
		Uptime:        86400,
		LastScanTime:  "2026-03-09T12:00:00Z",
		FindingCount:  42,
		SoftwareCount: 150,
	}

	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Marshal(HeartbeatRequest) error = %v", err)
	}

	var got HeartbeatRequest
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal(HeartbeatRequest) error = %v", err)
	}

	if got.AgentID != req.AgentID {
		t.Errorf("AgentID = %q, want %q", got.AgentID, req.AgentID)
	}
	if got.Status != "healthy" {
		t.Errorf("Status = %q, want %q", got.Status, "healthy")
	}
	if got.Uptime != 86400 {
		t.Errorf("Uptime = %d, want %d", got.Uptime, 86400)
	}
	if got.FindingCount != 42 {
		t.Errorf("FindingCount = %d, want %d", got.FindingCount, 42)
	}
}

func TestHeartbeatResponseRoundTrip(t *testing.T) {
	resp := HeartbeatResponse{
		Acknowledged: true,
		Commands:     []string{"scan-software", "scan-vulns"},
	}

	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("Marshal(HeartbeatResponse) error = %v", err)
	}

	var got HeartbeatResponse
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal(HeartbeatResponse) error = %v", err)
	}

	if !got.Acknowledged {
		t.Error("Acknowledged = false, want true")
	}
	if len(got.Commands) != 2 {
		t.Errorf("Commands length = %d, want 2", len(got.Commands))
	}
}

func TestHeartbeatRequestOmitsEmptyLastScan(t *testing.T) {
	req := HeartbeatRequest{
		AgentID: "test-agent",
		Status:  "healthy",
	}

	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Marshal error = %v", err)
	}

	var m map[string]interface{}
	json.Unmarshal(data, &m)
	if _, ok := m["last_scan_time"]; ok {
		t.Error("last_scan_time should be omitted when empty")
	}
}

func TestResultSubmissionRoundTrip(t *testing.T) {
	results := json.RawMessage(`{"findings":[{"title":"test"}]}`)
	sub := ResultSubmission{
		AgentID:  "test-agent",
		ScanType: "vulnerability_scan",
		Results:  results,
	}

	data, err := json.Marshal(sub)
	if err != nil {
		t.Fatalf("Marshal(ResultSubmission) error = %v", err)
	}

	var got ResultSubmission
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal(ResultSubmission) error = %v", err)
	}

	if got.ScanType != "vulnerability_scan" {
		t.Errorf("ScanType = %q, want %q", got.ScanType, "vulnerability_scan")
	}
	if got.AgentID != "test-agent" {
		t.Errorf("AgentID = %q, want %q", got.AgentID, "test-agent")
	}
	if got.Results == nil {
		t.Error("Results = nil, want non-nil")
	}
}
