package itdr

import (
	"math"
	"testing"
	"time"
)

func TestHaversine_NYCToLondon(t *testing.T) {
	// NYC: 40.7128 N, 74.0060 W
	// London: 51.5074 N, 0.1278 W
	dist := Haversine(40.7128, -74.0060, 51.5074, -0.1278)
	// Expected ~5570 km
	if math.Abs(dist-5570) > 30 {
		t.Errorf("Haversine(NYC, London) = %.0f km, want ~5570 km", dist)
	}
}

func TestHaversine_SamePoint(t *testing.T) {
	dist := Haversine(40.7128, -74.0060, 40.7128, -74.0060)
	if dist != 0 {
		t.Errorf("Haversine(same, same) = %f, want 0", dist)
	}
}

func TestHaversine_Antipodal(t *testing.T) {
	// North pole to south pole ~ 20015 km
	dist := Haversine(90, 0, -90, 0)
	if math.Abs(dist-20015) > 50 {
		t.Errorf("Haversine(north pole, south pole) = %.0f km, want ~20015 km", dist)
	}
}

func TestDetector_ImpossibleTravel(t *testing.T) {
	d := NewDetector()
	now := time.Now()

	// First event from NYC
	evt1 := &IdentityEvent{
		TenantID:  1,
		UserID:    "user1",
		Username:  "jdoe",
		Category:  CategoryAuthentication,
		Action:    "login",
		SourceIP:  "1.2.3.4",
		SourceGeo: &GeoLocation{Lat: 40.7128, Lon: -74.0060, Country: "US", City: "New York"},
		Success:   true,
		Timestamp: now,
	}
	alert := d.RecordEvent(evt1)
	if alert != nil {
		t.Error("first event should not trigger alert")
	}

	// Second event from London, 30 min later (~5570 km away)
	evt2 := &IdentityEvent{
		TenantID:  1,
		UserID:    "user1",
		Username:  "jdoe",
		Category:  CategoryAuthentication,
		Action:    "login",
		SourceIP:  "5.6.7.8",
		SourceGeo: &GeoLocation{Lat: 51.5074, Lon: -0.1278, Country: "GB", City: "London"},
		Success:   true,
		Timestamp: now.Add(30 * time.Minute),
	}
	alert = d.RecordEvent(evt2)
	if alert == nil {
		t.Fatal("expected impossible travel alert")
	}
	if alert.ThreatType != ThreatImpossibleTravel {
		t.Errorf("ThreatType = %q, want %q", alert.ThreatType, ThreatImpossibleTravel)
	}
	if alert.Severity != "high" {
		t.Errorf("Severity = %q, want %q", alert.Severity, "high")
	}
}

func TestDetector_ImpossibleTravel_NoAlert_ShortDistance(t *testing.T) {
	d := NewDetector()
	now := time.Now()

	// Two events from nearby cities
	d.RecordEvent(&IdentityEvent{
		TenantID:  1,
		UserID:    "user1",
		Category:  CategoryAuthentication,
		Action:    "login",
		SourceIP:  "1.2.3.4",
		SourceGeo: &GeoLocation{Lat: 40.7128, Lon: -74.0060, Country: "US", City: "New York"},
		Success:   true,
		Timestamp: now,
	})

	alert := d.RecordEvent(&IdentityEvent{
		TenantID:  1,
		UserID:    "user1",
		Category:  CategoryAuthentication,
		Action:    "login",
		SourceIP:  "5.6.7.8",
		SourceGeo: &GeoLocation{Lat: 40.7580, Lon: -73.9855, Country: "US", City: "New York"},
		Success:   true,
		Timestamp: now.Add(30 * time.Minute),
	})
	if alert != nil {
		t.Error("expected no alert for short distance travel")
	}
}

func TestDetector_CredentialSpray(t *testing.T) {
	d := NewDetector()
	now := time.Now()

	// 6 unique users fail from same IP in 5 minutes
	for i := 0; i < 6; i++ {
		evt := &IdentityEvent{
			TenantID:  1,
			UserID:    "user" + string(rune('a'+i)),
			Username:  "user" + string(rune('a'+i)),
			Category:  CategoryAuthentication,
			Action:    "login",
			SourceIP:  "10.0.0.1",
			Success:   false,
			Timestamp: now.Add(time.Duration(i) * 30 * time.Second),
		}
		alert := d.RecordEvent(evt)
		if i < 5 && alert != nil {
			t.Errorf("event %d: unexpected alert before threshold", i)
		}
		if i == 5 && alert == nil {
			t.Fatal("expected credential spray alert on 6th unique user")
		}
		if i == 5 && alert != nil && alert.ThreatType != ThreatCredentialSpray {
			t.Errorf("ThreatType = %q, want %q", alert.ThreatType, ThreatCredentialSpray)
		}
	}
}

func TestDetector_BruteForce(t *testing.T) {
	d := NewDetector()
	now := time.Now()

	// 11 failures for same user in 5 minutes
	var lastAlert *IdentityAlert
	for i := 0; i < 11; i++ {
		evt := &IdentityEvent{
			TenantID:  1,
			UserID:    "victim",
			Username:  "victim",
			Category:  CategoryAuthentication,
			Action:    "login",
			SourceIP:  "10.0.0.1",
			Success:   false,
			Timestamp: now.Add(time.Duration(i) * 20 * time.Second),
		}
		lastAlert = d.RecordEvent(evt)
	}
	if lastAlert == nil {
		t.Fatal("expected brute force alert")
	}
	if lastAlert.ThreatType != ThreatBruteForce {
		t.Errorf("ThreatType = %q, want %q", lastAlert.ThreatType, ThreatBruteForce)
	}
}

func TestDetector_PrivilegeEscalation(t *testing.T) {
	d := NewDetector()

	evt := &IdentityEvent{
		TenantID: 1,
		UserID:   "attacker",
		Username: "attacker",
		Category: CategoryPrivilegeChange,
		Action:   "role_add",
		Metadata: map[string]string{"role": "Domain Admins"},
	}
	alert := d.RecordEvent(evt)
	if alert == nil {
		t.Fatal("expected privilege escalation alert")
	}
	if alert.ThreatType != ThreatPrivilegeEscalation {
		t.Errorf("ThreatType = %q, want %q", alert.ThreatType, ThreatPrivilegeEscalation)
	}
	if alert.Severity != "critical" {
		t.Errorf("Severity = %q, want %q", alert.Severity, "critical")
	}
}

func TestDetector_PrivilegeEscalation_NonAdmin(t *testing.T) {
	d := NewDetector()

	evt := &IdentityEvent{
		TenantID: 1,
		UserID:   "user1",
		Username: "user1",
		Category: CategoryPrivilegeChange,
		Action:   "group_add",
		Metadata: map[string]string{"group": "Users"},
	}
	alert := d.RecordEvent(evt)
	if alert != nil {
		t.Error("expected no alert for non-admin group add")
	}
}

func TestDetector_ServiceAccountAbuse(t *testing.T) {
	d := NewDetector()

	evt := &IdentityEvent{
		TenantID: 1,
		UserID:   "svc_backup",
		Username: "svc_backup",
		Category: CategoryAuthentication,
		Action:   "login",
		SourceIP: "10.0.0.5",
		Success:  true,
		Metadata: map[string]string{"login_type": "interactive"},
	}
	alert := d.RecordEvent(evt)
	if alert == nil {
		t.Fatal("expected service account abuse alert")
	}
	if alert.ThreatType != ThreatServiceAccountAbuse {
		t.Errorf("ThreatType = %q, want %q", alert.ThreatType, ThreatServiceAccountAbuse)
	}
}

func TestDetector_MFABypass(t *testing.T) {
	d := NewDetector()
	now := time.Now()

	// Establish baseline with MFA=true
	d.RecordEvent(&IdentityEvent{
		TenantID:  1,
		UserID:    "user1",
		Username:  "user1",
		Category:  CategoryAuthentication,
		Action:    "login",
		SourceIP:  "10.0.0.1",
		Success:   true,
		Metadata:  map[string]string{"mfa": "true"},
		Timestamp: now,
	})

	// Now login without MFA
	alert := d.RecordEvent(&IdentityEvent{
		TenantID:  1,
		UserID:    "user1",
		Username:  "user1",
		Category:  CategoryAuthentication,
		Action:    "login",
		SourceIP:  "10.0.0.1",
		Success:   true,
		Metadata:  map[string]string{"mfa": "false"},
		Timestamp: now.Add(1 * time.Minute),
	})
	if alert == nil {
		t.Fatal("expected MFA bypass alert")
	}
	if alert.ThreatType != ThreatMFABypass {
		t.Errorf("ThreatType = %q, want %q", alert.ThreatType, ThreatMFABypass)
	}
	if alert.Severity != "critical" {
		t.Errorf("Severity = %q, want %q", alert.Severity, "critical")
	}
}

func TestDetector_AssessRisk(t *testing.T) {
	d := NewDetector()

	// Trigger an impossible travel alert
	now := time.Now()
	d.RecordEvent(&IdentityEvent{
		TenantID:  1,
		UserID:    "user1",
		Category:  CategoryAuthentication,
		Action:    "login",
		SourceIP:  "1.2.3.4",
		SourceGeo: &GeoLocation{Lat: 40.7128, Lon: -74.0060, Country: "US", City: "New York"},
		Success:   true,
		Timestamp: now,
	})
	d.RecordEvent(&IdentityEvent{
		TenantID:  1,
		UserID:    "user1",
		Category:  CategoryAuthentication,
		Action:    "login",
		SourceIP:  "5.6.7.8",
		SourceGeo: &GeoLocation{Lat: 51.5074, Lon: -0.1278, Country: "GB", City: "London"},
		Success:   true,
		Timestamp: now.Add(30 * time.Minute),
	})

	risk := d.AssessRisk(1, "user1")
	if risk < 70 {
		t.Errorf("AssessRisk() = %f, want >= 70", risk)
	}
}

func TestDetector_AssessRisk_NoAlerts(t *testing.T) {
	d := NewDetector()
	risk := d.AssessRisk(1, "nobody")
	if risk != 0 {
		t.Errorf("AssessRisk(nobody) = %f, want 0", risk)
	}
}

func TestDetector_Baseline(t *testing.T) {
	d := NewDetector()

	d.RecordEvent(&IdentityEvent{
		TenantID:  1,
		UserID:    "user1",
		Username:  "user1",
		Category:  CategoryAuthentication,
		Action:    "login",
		SourceIP:  "10.0.0.1",
		SourceGeo: &GeoLocation{Lat: 40.7, Lon: -74.0, Country: "US", City: "NYC"},
		Success:   true,
		Metadata:  map[string]string{"mfa": "true"},
	})

	bl := d.GetBaseline(1, "user1")
	if bl == nil {
		t.Fatal("GetBaseline() = nil, want baseline")
	}
	if len(bl.TypicalIPs) != 1 || bl.TypicalIPs[0] != "10.0.0.1" {
		t.Errorf("TypicalIPs = %v, want [10.0.0.1]", bl.TypicalIPs)
	}
	if len(bl.TypicalGeos) != 1 {
		t.Errorf("TypicalGeos count = %d, want 1", len(bl.TypicalGeos))
	}
}
