package ueba

import (
	"math"
	"testing"
	"time"
)

func TestUpdateBaseline(t *testing.T) {
	t.Helper()
	b := &Baseline{
		EntityType: EntityUser,
		EntityID:   "alice",
	}

	ts := time.Date(2026, 3, 18, 9, 0, 0, 0, time.UTC) // Wednesday
	obs := Observation{
		EntityType:  EntityUser,
		EntityID:    "alice",
		Timestamp:   ts,
		SourceIP:    "10.0.0.1",
		GeoLocation: "US-LA",
		Resource:    "/dashboard",
		EventCount:  50,
	}
	UpdateBaseline(b, obs)

	if b.DataPoints != 1 {
		t.Errorf("DataPoints = %d, want 1", b.DataPoints)
	}
	if !containsInt(b.LoginHours, 9) {
		t.Errorf("LoginHours should contain 9, got %v", b.LoginHours)
	}
	if !containsInt(b.LoginDays, 3) {
		t.Errorf("LoginDays should contain 3 (Wednesday), got %v", b.LoginDays)
	}
	if !containsStr(b.SourceIPs, "10.0.0.1") {
		t.Errorf("SourceIPs should contain 10.0.0.1, got %v", b.SourceIPs)
	}
	if !containsStr(b.GeoLocations, "US-LA") {
		t.Errorf("GeoLocations should contain US-LA, got %v", b.GeoLocations)
	}
	if !containsStr(b.Resources, "/dashboard") {
		t.Errorf("Resources should contain /dashboard, got %v", b.Resources)
	}

	// second observation
	ts2 := time.Date(2026, 3, 19, 10, 0, 0, 0, time.UTC)
	obs2 := Observation{
		EntityType: EntityUser,
		EntityID:   "alice",
		Timestamp:  ts2,
		SourceIP:   "10.0.0.2",
		EventCount: 60,
	}
	UpdateBaseline(b, obs2)

	if b.DataPoints != 2 {
		t.Errorf("DataPoints = %d, want 2", b.DataPoints)
	}
	if b.AvgEventsPerDay != 55 {
		t.Errorf("AvgEventsPerDay = %f, want 55", b.AvgEventsPerDay)
	}
}

func TestDetectAnomaliesUnusualHour(t *testing.T) {
	b := Baseline{
		TenantID:        1,
		EntityType:      EntityUser,
		EntityID:        "bob",
		LoginHours:      []int{8, 9, 10, 11, 12, 13, 14, 15, 16, 17},
		LoginDays:       []int{1, 2, 3, 4, 5},
		GeoLocations:    []string{"US-LA"},
		Resources:       []string{"/dashboard", "/reports"},
		AvgEventsPerDay: 50,
		StdDevEvents:    10,
		DataPoints:      30,
	}

	obs := Observation{
		EntityType:  EntityUser,
		EntityID:    "bob",
		Timestamp:   time.Date(2026, 3, 18, 3, 0, 0, 0, time.UTC),
		GeoLocation: "US-LA",
		Resource:    "/dashboard",
		EventCount:  50,
	}

	anomalies := DetectAnomalies(b, obs)
	found := false
	for _, a := range anomalies {
		if a.AnomalyType == "unusual_hour" {
			found = true
			if a.Score != 40 {
				t.Errorf("unusual_hour score = %f, want 40", a.Score)
			}
			if a.Severity != "medium" {
				t.Errorf("unusual_hour severity = %s, want medium", a.Severity)
			}
		}
	}
	if !found {
		t.Error("expected unusual_hour anomaly, got none")
	}
}

func TestDetectAnomaliesUnusualLocation(t *testing.T) {
	b := Baseline{
		TenantID:     1,
		EntityType:   EntityUser,
		EntityID:     "carol",
		LoginHours:   []int{9, 10, 11},
		GeoLocations: []string{"US-LA", "US-TX"},
		DataPoints:   30,
	}

	obs := Observation{
		EntityType:  EntityUser,
		EntityID:    "carol",
		Timestamp:   time.Date(2026, 3, 18, 10, 0, 0, 0, time.UTC),
		GeoLocation: "RU-MOW",
		EventCount:  10,
	}

	anomalies := DetectAnomalies(b, obs)
	found := false
	for _, a := range anomalies {
		if a.AnomalyType == "unusual_location" {
			found = true
			if a.Score != 70 {
				t.Errorf("unusual_location score = %f, want 70", a.Score)
			}
			if a.Severity != "high" {
				t.Errorf("unusual_location severity = %s, want high", a.Severity)
			}
		}
	}
	if !found {
		t.Error("expected unusual_location anomaly, got none")
	}
}

func TestDetectAnomaliesUnusualVolume(t *testing.T) {
	b := Baseline{
		TenantID:        1,
		EntityType:      EntityUser,
		EntityID:        "dave",
		LoginHours:      []int{9},
		GeoLocations:    []string{"US-LA"},
		AvgEventsPerDay: 50,
		StdDevEvents:    10,
		DataPoints:      30,
	}

	obs := Observation{
		EntityType:  EntityUser,
		EntityID:    "dave",
		Timestamp:   time.Date(2026, 3, 18, 9, 0, 0, 0, time.UTC),
		GeoLocation: "US-LA",
		EventCount:  200, // z-score = (200-50)/10 = 15
	}

	anomalies := DetectAnomalies(b, obs)
	found := false
	for _, a := range anomalies {
		if a.AnomalyType == "unusual_volume" {
			found = true
			if a.Score != 50 {
				t.Errorf("unusual_volume score = %f, want 50", a.Score)
			}
		}
	}
	if !found {
		t.Error("expected unusual_volume anomaly, got none")
	}
}

func TestDetectAnomaliesNoAnomaly(t *testing.T) {
	b := Baseline{
		TenantID:        1,
		EntityType:      EntityUser,
		EntityID:        "eve",
		LoginHours:      []int{9, 10, 11},
		LoginDays:       []int{1, 2, 3, 4, 5},
		GeoLocations:    []string{"US-LA"},
		Resources:       []string{"/dashboard"},
		AvgEventsPerDay: 50,
		StdDevEvents:    10,
		DataPoints:      30,
	}

	obs := Observation{
		EntityType:  EntityUser,
		EntityID:    "eve",
		Timestamp:   time.Date(2026, 3, 18, 10, 0, 0, 0, time.UTC),
		GeoLocation: "US-LA",
		Resource:    "/dashboard",
		EventCount:  55,
	}

	anomalies := DetectAnomalies(b, obs)
	if len(anomalies) != 0 {
		t.Errorf("expected no anomalies, got %d: %+v", len(anomalies), anomalies)
	}
}

func TestDetectAnomaliesInsufficientData(t *testing.T) {
	b := Baseline{
		TenantID:   1,
		EntityType: EntityUser,
		EntityID:   "frank",
		LoginHours: []int{9},
		DataPoints: 5, // below threshold
	}

	obs := Observation{
		EntityType:  EntityUser,
		EntityID:    "frank",
		Timestamp:   time.Date(2026, 3, 18, 3, 0, 0, 0, time.UTC),
		GeoLocation: "RU-MOW",
		EventCount:  9999,
	}

	anomalies := DetectAnomalies(b, obs)
	if len(anomalies) != 0 {
		t.Errorf("expected no anomalies with insufficient data, got %d", len(anomalies))
	}
}

func TestCalculateEntityRisk(t *testing.T) {
	now := time.Now()
	anomalies := []Anomaly{
		{EntityType: EntityUser, EntityID: "alice", AnomalyType: "unusual_hour", Score: 40, DetectedAt: now},
		{EntityType: EntityUser, EntityID: "alice", AnomalyType: "unusual_location", Score: 70, DetectedAt: now},
	}

	risk := CalculateEntityRisk(anomalies)

	if risk.RiskScore != 100 {
		t.Errorf("RiskScore = %f, want 100 (capped)", risk.RiskScore)
	}
	if risk.RiskLevel != "critical" {
		t.Errorf("RiskLevel = %s, want critical", risk.RiskLevel)
	}
	if risk.AnomalyCount != 2 {
		t.Errorf("AnomalyCount = %d, want 2", risk.AnomalyCount)
	}
	if len(risk.TopAnomalies) != 2 {
		t.Errorf("TopAnomalies len = %d, want 2", len(risk.TopAnomalies))
	}
}

func TestZScore(t *testing.T) {
	tests := []struct {
		name   string
		value  float64
		mean   float64
		stddev float64
		want   float64
	}{
		{"normal", 60, 50, 10, 1.0},
		{"high", 100, 50, 10, 5.0},
		{"zero stddev", 60, 50, 0, 0},
		{"negative", 40, 50, 10, -1.0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ZScore(tt.value, tt.mean, tt.stddev)
			if math.Abs(got-tt.want) > 0.001 {
				t.Errorf("ZScore(%v, %v, %v) = %v, want %v", tt.value, tt.mean, tt.stddev, got, tt.want)
			}
		})
	}
}

func TestCompareToPeers(t *testing.T) {
	entity := EntityRisk{
		EntityType: EntityUser,
		EntityID:   "target",
		RiskScore:  80,
	}

	peers := []EntityRisk{
		{RiskScore: 10},
		{RiskScore: 20},
		{RiskScore: 30},
		{RiskScore: 40},
		{RiskScore: 50},
		{RiskScore: 60},
		{RiskScore: 70},
		{RiskScore: 80},
		{RiskScore: 90},
		{RiskScore: 100},
	}

	pct := CompareToPeers(entity, peers)
	// 7 peers below 80: 7/10 * 100 = 70
	if math.Abs(pct-70) > 0.001 {
		t.Errorf("CompareToPeers = %f, want 70", pct)
	}
}
