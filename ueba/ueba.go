// Package ueba is ZDS Core's User and Entity Behavior Analytics engine. It
// builds per-entity behavioral Baselines (login hours/days, source IPs,
// geolocations, resources, and an event-rate mean/stddev maintained via
// Welford's online algorithm) from a stream of Observations, then flags
// deviations as Anomalies and rolls them up into an EntityRisk score. The
// core functions live in analyzer.go: UpdateBaseline, DetectAnomalies,
// CalculateEntityRisk, and CompareToPeers. Detection is statistical, not
// rule-based (contrast the detection package) — anomaly thresholds require
// a minimum number of baseline data points (7, or 14 for resources) before
// firing, so a fresh entity will not alert. If unusual_volume alerts seem
// off, check ZScore and StdDevEvents in the baseline.
package ueba

import (
	"time"
)

// EntityType classifies entities being tracked.
type EntityType string

const (
	EntityUser    EntityType = "user"
	EntityHost    EntityType = "host"
	EntityService EntityType = "service"
)

// Baseline captures normal behavior patterns for an entity.
type Baseline struct {
	ID              int64      `json:"id"`
	TenantID        int64      `json:"tenant_id"`
	EntityType      EntityType `json:"entity_type"`
	EntityID        string     `json:"entity_id"`
	LoginHours      []int      `json:"login_hours"`
	LoginDays       []int      `json:"login_days"`
	SourceIPs       []string   `json:"source_ips"`
	GeoLocations    []string   `json:"geo_locations"`
	Resources       []string   `json:"resources"`
	AvgEventsPerDay float64    `json:"avg_events_per_day"`
	StdDevEvents    float64    `json:"std_dev_events"`
	PeerGroup       string     `json:"peer_group"`
	UpdatedAt       time.Time  `json:"updated_at"`
	DataPoints      int        `json:"data_points"`

	// internal state for Welford's algorithm
	welfordM2 float64
}

// Anomaly is a detected behavioral deviation.
type Anomaly struct {
	ID          int64      `json:"id"`
	TenantID    int64      `json:"tenant_id"`
	EntityType  EntityType `json:"entity_type"`
	EntityID    string     `json:"entity_id"`
	AnomalyType string     `json:"anomaly_type"`
	Severity    string     `json:"severity"`
	Score       float64    `json:"score"`
	Description string     `json:"description"`
	Evidence    string     `json:"evidence"`
	DetectedAt  time.Time  `json:"detected_at"`
}

// EntityRisk aggregates risk for an entity.
type EntityRisk struct {
	EntityType   EntityType `json:"entity_type"`
	EntityID     string     `json:"entity_id"`
	RiskScore    float64    `json:"risk_score"`
	RiskLevel    string     `json:"risk_level"`
	AnomalyCount int        `json:"anomaly_count"`
	TopAnomalies []string   `json:"top_anomalies"`
	LastAnomaly  time.Time  `json:"last_anomaly"`
	PeerRankPct  float64    `json:"peer_rank_pct"`
}

// Observation is a single data point for baseline building.
type Observation struct {
	EntityType  EntityType `json:"entity_type"`
	EntityID    string     `json:"entity_id"`
	Timestamp   time.Time  `json:"timestamp"`
	SourceIP    string     `json:"source_ip"`
	GeoLocation string     `json:"geo_location"`
	Resource    string     `json:"resource"`
	EventCount  int        `json:"event_count"`
}
