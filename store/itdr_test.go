package store

import (
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/itdr"
)

func TestInsertAndGetIdentityAlert(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	alert := &itdr.IdentityAlert{
		TenantID:    1,
		UserID:      "user1",
		ThreatType:  itdr.ThreatBruteForce,
		Severity:    "high",
		Description: "brute force: 15 failures in 5 minutes",
		Evidence:    []string{"user: user1", "failures: 15"},
		RiskScore:   70,
		CreatedAt:   now,
	}

	id, err := db.InsertIdentityAlert(alert)
	if err != nil {
		t.Fatalf("InsertIdentityAlert() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertIdentityAlert() returned id 0")
	}

	got, err := db.GetIdentityAlert(id, 1)
	if err != nil {
		t.Fatalf("GetIdentityAlert() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetIdentityAlert() = nil")
	}
	if got.ThreatType != itdr.ThreatBruteForce {
		t.Errorf("ThreatType = %q, want %q", got.ThreatType, itdr.ThreatBruteForce)
	}
	if got.Severity != "high" {
		t.Errorf("Severity = %q, want %q", got.Severity, "high")
	}
	if len(got.Evidence) != 2 {
		t.Errorf("Evidence count = %d, want 2", len(got.Evidence))
	}
	if got.RiskScore != 70 {
		t.Errorf("RiskScore = %f, want 70", got.RiskScore)
	}
}

func TestGetIdentityAlert_NotFound(t *testing.T) {
	db := mustOpen(t)
	got, err := db.GetIdentityAlert(999, 1)
	if err != nil {
		t.Fatalf("GetIdentityAlert(999) error = %v", err)
	}
	if got != nil {
		t.Errorf("GetIdentityAlert(999) = %+v, want nil", got)
	}
}

func TestListIdentityAlerts(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	for i := 0; i < 3; i++ {
		db.InsertIdentityAlert(&itdr.IdentityAlert{
			TenantID:   1,
			UserID:     "user1",
			ThreatType: itdr.ThreatBruteForce,
			Severity:   "high",
			CreatedAt:  now.Add(time.Duration(i) * time.Minute),
		})
	}

	alerts, err := db.ListIdentityAlerts(1)
	if err != nil {
		t.Fatalf("ListIdentityAlerts() error = %v", err)
	}
	if len(alerts) != 3 {
		t.Errorf("ListIdentityAlerts() count = %d, want 3", len(alerts))
	}
}

func TestListIdentityAlertsByUser(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	db.InsertIdentityAlert(&itdr.IdentityAlert{TenantID: 1, UserID: "user1", ThreatType: itdr.ThreatBruteForce, CreatedAt: now})
	db.InsertIdentityAlert(&itdr.IdentityAlert{TenantID: 1, UserID: "user2", ThreatType: itdr.ThreatBruteForce, CreatedAt: now})
	db.InsertIdentityAlert(&itdr.IdentityAlert{TenantID: 1, UserID: "user1", ThreatType: itdr.ThreatImpossibleTravel, CreatedAt: now})

	alerts, err := db.ListIdentityAlertsByUser(1, "user1")
	if err != nil {
		t.Fatalf("ListIdentityAlertsByUser() error = %v", err)
	}
	if len(alerts) != 2 {
		t.Errorf("ListIdentityAlertsByUser(user1) count = %d, want 2", len(alerts))
	}
}

func TestListUnacknowledgedAlerts(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	id1, _ := db.InsertIdentityAlert(&itdr.IdentityAlert{TenantID: 1, UserID: "user1", ThreatType: itdr.ThreatBruteForce, CreatedAt: now})
	db.InsertIdentityAlert(&itdr.IdentityAlert{TenantID: 1, UserID: "user2", ThreatType: itdr.ThreatBruteForce, CreatedAt: now})

	// Acknowledge one
	db.AcknowledgeIdentityAlert(id1, "admin", 1)

	alerts, err := db.ListUnacknowledgedAlerts(1)
	if err != nil {
		t.Fatalf("ListUnacknowledgedAlerts() error = %v", err)
	}
	if len(alerts) != 1 {
		t.Errorf("ListUnacknowledgedAlerts() count = %d, want 1", len(alerts))
	}
}

func TestAcknowledgeIdentityAlert(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	id, _ := db.InsertIdentityAlert(&itdr.IdentityAlert{
		TenantID:   1,
		UserID:     "user1",
		ThreatType: itdr.ThreatBruteForce,
		CreatedAt:  now,
	})

	if err := db.AcknowledgeIdentityAlert(id, "admin", 1); err != nil {
		t.Fatalf("AcknowledgeIdentityAlert() error = %v", err)
	}

	got, _ := db.GetIdentityAlert(id, 1)
	if !got.Acknowledged {
		t.Error("Acknowledged = false, want true")
	}
	if got.AcknowledgedBy != "admin" {
		t.Errorf("AcknowledgedBy = %q, want %q", got.AcknowledgedBy, "admin")
	}
}

// --- Identity Events ---

func TestInsertAndListIdentityEvents(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	evt := &itdr.IdentityEvent{
		TenantID:        1,
		UserID:          "user1",
		Username:        "jdoe",
		Category:        itdr.CategoryAuthentication,
		Action:          "login",
		SourceIP:        "10.0.0.1",
		SourceGeo:       &itdr.GeoLocation{Lat: 40.71, Lon: -74.00, Country: "US", City: "NYC"},
		DestinationHost: "dc01.corp.local",
		Success:         true,
		RiskScore:       10.5,
		Metadata:        map[string]string{"mfa": "true"},
		Timestamp:       now,
	}

	id, err := db.InsertIdentityEvent(evt)
	if err != nil {
		t.Fatalf("InsertIdentityEvent() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertIdentityEvent() returned id 0")
	}

	events, err := db.ListIdentityEvents(1)
	if err != nil {
		t.Fatalf("ListIdentityEvents() error = %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("ListIdentityEvents() count = %d, want 1", len(events))
	}
	if events[0].Username != "jdoe" {
		t.Errorf("Username = %q, want %q", events[0].Username, "jdoe")
	}
	if !events[0].Success {
		t.Error("Success = false, want true")
	}
	if events[0].SourceGeo == nil {
		t.Fatal("SourceGeo = nil, want non-nil")
	}
	if events[0].SourceGeo.Country != "US" {
		t.Errorf("SourceGeo.Country = %q, want %q", events[0].SourceGeo.Country, "US")
	}
	if events[0].Metadata["mfa"] != "true" {
		t.Errorf("Metadata[mfa] = %q, want %q", events[0].Metadata["mfa"], "true")
	}
}

func TestListIdentityEventsByTimeRange(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	db.InsertIdentityEvent(&itdr.IdentityEvent{TenantID: 1, UserID: "u1", Category: "auth", Action: "login", Timestamp: now.Add(-2 * time.Hour)})
	db.InsertIdentityEvent(&itdr.IdentityEvent{TenantID: 1, UserID: "u1", Category: "auth", Action: "login", Timestamp: now.Add(-30 * time.Minute)})
	db.InsertIdentityEvent(&itdr.IdentityEvent{TenantID: 1, UserID: "u1", Category: "auth", Action: "login", Timestamp: now})

	events, err := db.ListIdentityEventsByTimeRange(1, now.Add(-1*time.Hour), now)
	if err != nil {
		t.Fatalf("ListIdentityEventsByTimeRange() error = %v", err)
	}
	if len(events) != 2 {
		t.Errorf("ListIdentityEventsByTimeRange() count = %d, want 2", len(events))
	}
}

// --- Identity Baselines ---

func TestUpsertAndGetIdentityBaseline(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	bl := &itdr.IdentityBaseline{
		TenantID:           1,
		UserID:             "user1",
		TypicalIPs:         []string{"10.0.0.1", "10.0.0.2"},
		TypicalGeos:        []itdr.GeoLocation{{Lat: 40.71, Lon: -74.00, Country: "US", City: "NYC"}},
		TypicalHours:       []int{9, 10, 11, 12, 13, 14, 15, 16, 17},
		AuthMethods:        []string{"mfa=true"},
		DeviceFingerprints: []string{"fp-abc123"},
		LastSeen:           now,
	}

	if err := db.UpsertIdentityBaseline(bl); err != nil {
		t.Fatalf("UpsertIdentityBaseline() error = %v", err)
	}

	got, err := db.GetIdentityBaseline(1, "user1")
	if err != nil {
		t.Fatalf("GetIdentityBaseline() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetIdentityBaseline() = nil")
	}
	if len(got.TypicalIPs) != 2 {
		t.Errorf("TypicalIPs count = %d, want 2", len(got.TypicalIPs))
	}
	if len(got.TypicalGeos) != 1 {
		t.Errorf("TypicalGeos count = %d, want 1", len(got.TypicalGeos))
	}
	if len(got.TypicalHours) != 9 {
		t.Errorf("TypicalHours count = %d, want 9", len(got.TypicalHours))
	}
	if len(got.AuthMethods) != 1 {
		t.Errorf("AuthMethods count = %d, want 1", len(got.AuthMethods))
	}

	// Upsert again to verify update
	bl.TypicalIPs = append(bl.TypicalIPs, "10.0.0.3")
	if err := db.UpsertIdentityBaseline(bl); err != nil {
		t.Fatalf("UpsertIdentityBaseline(update) error = %v", err)
	}

	got, _ = db.GetIdentityBaseline(1, "user1")
	if len(got.TypicalIPs) != 3 {
		t.Errorf("TypicalIPs after update = %d, want 3", len(got.TypicalIPs))
	}
}

func TestGetIdentityBaseline_NotFound(t *testing.T) {
	db := mustOpen(t)
	got, err := db.GetIdentityBaseline(1, "nobody")
	if err != nil {
		t.Fatalf("GetIdentityBaseline(nobody) error = %v", err)
	}
	if got != nil {
		t.Errorf("GetIdentityBaseline(nobody) = %+v, want nil", got)
	}
}
