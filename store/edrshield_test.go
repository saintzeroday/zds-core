package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/edrshield"
)

func TestShieldEventCRUD(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()

	evt := &edrshield.ShieldEvent{
		TenantID:   1,
		AssetID:    "host1",
		Hostname:   "WS-01",
		Category:   edrshield.CategoryDriverLoad,
		Provider:   "defender",
		DriverHash: "abc123",
		Timestamp:  time.Now(),
	}

	id, err := db.InsertShieldEvent(evt)
	if err != nil {
		t.Fatalf("InsertShieldEvent() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertShieldEvent() returned id 0")
	}

	events, err := db.ListShieldEvents(1, 10)
	if err != nil {
		t.Fatalf("ListShieldEvents() error = %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("ListShieldEvents() returned %d events, want 1", len(events))
	}
	if events[0].DriverHash != "abc123" {
		t.Errorf("DriverHash = %q, want %q", events[0].DriverHash, "abc123")
	}

	byAsset, err := db.ListShieldEventsByAsset(1, "host1", 10)
	if err != nil {
		t.Fatalf("ListShieldEventsByAsset() error = %v", err)
	}
	if len(byAsset) != 1 {
		t.Errorf("ListShieldEventsByAsset() returned %d, want 1", len(byAsset))
	}
}

func TestShieldAlertCRUD(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()

	alert := &edrshield.ShieldAlert{
		TenantID:    1,
		AssetID:     "host1",
		Hostname:    "WS-01",
		ThreatType:  edrshield.ThreatBYOVDLoad,
		Severity:    "critical",
		Description: "vulnerable driver loaded",
		Evidence:    []string{"driver: RTCore64.sys"},
		MITREIDs:    []string{"T1068", "T1562.001"},
		RiskScore:   95,
		CreatedAt:   time.Now(),
	}

	id, err := db.InsertShieldAlert(alert)
	if err != nil {
		t.Fatalf("InsertShieldAlert() error = %v", err)
	}

	got, err := db.GetShieldAlert(id, 1)
	if err != nil {
		t.Fatalf("GetShieldAlert() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetShieldAlert() returned nil")
	}
	if got.ThreatType != edrshield.ThreatBYOVDLoad {
		t.Errorf("ThreatType = %q, want %q", got.ThreatType, edrshield.ThreatBYOVDLoad)
	}
	if len(got.MITREIDs) != 2 {
		t.Errorf("MITREIDs length = %d, want 2", len(got.MITREIDs))
	}

	alerts, err := db.ListShieldAlerts(1)
	if err != nil {
		t.Fatalf("ListShieldAlerts() error = %v", err)
	}
	if len(alerts) != 1 {
		t.Fatalf("ListShieldAlerts() returned %d, want 1", len(alerts))
	}

	bySev, err := db.ListShieldAlertsBySeverity(1, "critical")
	if err != nil {
		t.Fatalf("ListShieldAlertsBySeverity() error = %v", err)
	}
	if len(bySev) != 1 {
		t.Errorf("ListShieldAlertsBySeverity() returned %d, want 1", len(bySev))
	}

	unacked, err := db.ListUnacknowledgedShieldAlerts(1)
	if err != nil {
		t.Fatalf("ListUnacknowledgedShieldAlerts() error = %v", err)
	}
	if len(unacked) != 1 {
		t.Errorf("ListUnacknowledgedShieldAlerts() returned %d, want 1", len(unacked))
	}

	if err := db.AcknowledgeShieldAlert(id, "admin", 1); err != nil {
		t.Fatalf("AcknowledgeShieldAlert() error = %v", err)
	}

	acked, err := db.GetShieldAlert(id, 1)
	if err != nil {
		t.Fatalf("GetShieldAlert() after ack error = %v", err)
	}
	if !acked.Acknowledged {
		t.Error("alert should be acknowledged after AcknowledgeShieldAlert()")
	}
	if acked.AcknowledgedBy != "admin" {
		t.Errorf("AcknowledgedBy = %q, want %q", acked.AcknowledgedBy, "admin")
	}
}

func TestAgentBaselineCRUD(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()

	bl := &edrshield.AgentBaseline{
		TenantID:     1,
		AssetID:      "host1",
		Provider:     "crowdstrike",
		AgentVersion: "7.0.0",
		AvgEventRate: 50.0,
		EventCount:   100,
		LastSeen:     time.Now(),
	}

	if err := db.UpsertAgentBaseline(bl); err != nil {
		t.Fatalf("UpsertAgentBaseline() error = %v", err)
	}

	got, err := db.GetAgentBaseline(1, "host1")
	if err != nil {
		t.Fatalf("GetAgentBaseline() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetAgentBaseline() returned nil")
	}
	if got.AgentVersion != "7.0.0" {
		t.Errorf("AgentVersion = %q, want %q", got.AgentVersion, "7.0.0")
	}

	// Update
	bl.AgentVersion = "7.1.0"
	if err := db.UpsertAgentBaseline(bl); err != nil {
		t.Fatalf("UpsertAgentBaseline() update error = %v", err)
	}

	updated, err := db.GetAgentBaseline(1, "host1")
	if err != nil {
		t.Fatalf("GetAgentBaseline() after update error = %v", err)
	}
	if updated.AgentVersion != "7.1.0" {
		t.Errorf("AgentVersion after update = %q, want %q", updated.AgentVersion, "7.1.0")
	}

	baselines, err := db.ListAgentBaselines(1)
	if err != nil {
		t.Fatalf("ListAgentBaselines() error = %v", err)
	}
	if len(baselines) != 1 {
		t.Errorf("ListAgentBaselines() returned %d, want 1", len(baselines))
	}
}

func TestLOLDriverCRUD(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()

	d := &edrshield.LOLDriver{
		SHA256:      "abc123",
		MD5:         "md5hash",
		FileName:    "RTCore64.sys",
		Description: "test driver",
		Category:    "vulnerable",
		Commands:    []string{"sc create"},
	}

	if err := db.UpsertLOLDriver(d); err != nil {
		t.Fatalf("UpsertLOLDriver() error = %v", err)
	}

	got, err := db.LookupLOLDriverByHash("abc123")
	if err != nil {
		t.Fatalf("LookupLOLDriverByHash() error = %v", err)
	}
	if got == nil {
		t.Fatal("LookupLOLDriverByHash() returned nil")
	}
	if got.FileName != "RTCore64.sys" {
		t.Errorf("FileName = %q, want %q", got.FileName, "RTCore64.sys")
	}

	count, err := db.CountLOLDrivers()
	if err != nil {
		t.Fatalf("CountLOLDrivers() error = %v", err)
	}
	if count != 1 {
		t.Errorf("CountLOLDrivers() = %d, want 1", count)
	}

	drivers, err := db.ListLOLDrivers(0)
	if err != nil {
		t.Fatalf("ListLOLDrivers() error = %v", err)
	}
	if len(drivers) != 1 {
		t.Errorf("ListLOLDrivers() returned %d, want 1", len(drivers))
	}
}

func TestHealthCheckCRUD(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()

	hc := &edrshield.HealthCheck{
		TenantID:     1,
		AssetID:      "host1",
		Provider:     "wazuh",
		Status:       "active",
		AgentVersion: "4.7.0",
		EventRate:    75.0,
		Timestamp:    time.Now(),
	}

	id, err := db.InsertHealthCheck(hc)
	if err != nil {
		t.Fatalf("InsertHealthCheck() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertHealthCheck() returned id 0")
	}

	checks, err := db.ListHealthChecks(1, 10)
	if err != nil {
		t.Fatalf("ListHealthChecks() error = %v", err)
	}
	if len(checks) != 1 {
		t.Fatalf("ListHealthChecks() returned %d, want 1", len(checks))
	}
	if checks[0].Status != "active" {
		t.Errorf("Status = %q, want %q", checks[0].Status, "active")
	}
}

func TestShieldAlertCounts(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()

	// Insert 2 alerts: 1 critical, 1 high
	db.InsertShieldAlert(&edrshield.ShieldAlert{
		TenantID: 1, AssetID: "h1", ThreatType: "byovd_load",
		Severity: "critical", RiskScore: 95, CreatedAt: time.Now(),
	})
	db.InsertShieldAlert(&edrshield.ShieldAlert{
		TenantID: 1, AssetID: "h2", ThreatType: "telemetry_gap",
		Severity: "high", RiskScore: 80, CreatedAt: time.Now(),
	})

	total, critical, unacked, err := db.ShieldAlertCounts(1)
	if err != nil {
		t.Fatalf("ShieldAlertCounts() error = %v", err)
	}
	if total != 2 {
		t.Errorf("total = %d, want 2", total)
	}
	if critical != 1 {
		t.Errorf("critical = %d, want 1", critical)
	}
	if unacked != 2 {
		t.Errorf("unacked = %d, want 2", unacked)
	}
}

// openTestDB opens a temporary test database.
func openTestDB(t *testing.T) *DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open(%q) error = %v", path, err)
	}
	return db
}
