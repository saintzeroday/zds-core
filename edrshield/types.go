package edrshield

import "time"

// Event category constants.
const (
	CategoryDriverLoad        = "driver_load"
	CategoryAgentHealth       = "agent_health"
	CategoryTelemetryGap      = "telemetry_gap"
	CategoryCallbackIntegrity = "callback_integrity"
	CategoryNetworkFilter     = "network_filter"
	CategoryFleetAnomaly      = "fleet_anomaly"
	CategoryProcessTampering  = "process_tampering"
	CategoryCanaryMissing     = "canary_missing"
)

// Threat type constants.
const (
	ThreatBYOVDLoad          = "byovd_load"
	ThreatEDRProcessKill     = "edr_process_kill"
	ThreatEDRSilencing       = "edr_silencing"
	ThreatTelemetryGap       = "telemetry_gap"
	ThreatCallbackTampering  = "callback_tampering"
	ThreatDriverExploit      = "driver_exploit"
	ThreatWFPFilterTampering = "wfp_filter_tampering"
	ThreatETWTampering       = "etw_tampering"
	ThreatFleetEDROutage     = "fleet_edr_outage"
	ThreatCanaryViolation    = "canary_violation"
	ThreatAgentDowngrade     = "agent_downgrade"
	ThreatMiniFilterDetach   = "minifilter_detach"
	ThreatDriverExploitChain = "driver_exploit_chain"
)

// ShieldEvent represents a single EDR-related event ingested by the detector.
type ShieldEvent struct {
	ID          int64             `json:"id"`
	TenantID    int64             `json:"tenant_id"`
	AssetID     string            `json:"asset_id"`
	Hostname    string            `json:"hostname"`
	Category    string            `json:"category"`
	Provider    string            `json:"provider"` // wazuh, crowdstrike, sentinelone, defender
	DriverHash  string            `json:"driver_hash,omitempty"`
	DriverName  string            `json:"driver_name,omitempty"`
	ProcessName string            `json:"process_name,omitempty"`
	EventRate   float64           `json:"event_rate,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Timestamp   time.Time         `json:"timestamp"`
}

// ShieldAlert represents a detected EDR tampering threat.
type ShieldAlert struct {
	ID             int64     `json:"id"`
	TenantID       int64     `json:"tenant_id"`
	AssetID        string    `json:"asset_id"`
	Hostname       string    `json:"hostname"`
	ThreatType     string    `json:"threat_type"`
	Severity       string    `json:"severity"`
	Description    string    `json:"description"`
	Evidence       []string  `json:"evidence"`
	MITREIDs       []string  `json:"mitre_ids"`
	RiskScore      float64   `json:"risk_score"`
	Acknowledged   bool      `json:"acknowledged"`
	AcknowledgedBy string    `json:"acknowledged_by"`
	CreatedAt      time.Time `json:"created_at"`
}

// AgentBaseline represents the normal behavioral profile for an EDR agent.
type AgentBaseline struct {
	TenantID     int64     `json:"tenant_id"`
	AssetID      string    `json:"asset_id"`
	Provider     string    `json:"provider"`
	AgentVersion string    `json:"agent_version"`
	AvgEventRate float64   `json:"avg_event_rate"` // events per minute EMA
	EventCount   int64     `json:"event_count"`
	LastSeen     time.Time `json:"last_seen"`
}

// LOLDriver represents a known vulnerable driver from loldrivers.io.
type LOLDriver struct {
	SHA256      string   `json:"sha256"`
	MD5         string   `json:"md5,omitempty"`
	FileName    string   `json:"file_name"`
	Description string   `json:"description"`
	Category    string   `json:"category"` // "vulnerable", "malicious"
	Commands    []string `json:"commands,omitempty"`
}

// HealthCheck represents a periodic agent health snapshot.
type HealthCheck struct {
	ID           int64     `json:"id"`
	TenantID     int64     `json:"tenant_id"`
	AssetID      string    `json:"asset_id"`
	Provider     string    `json:"provider"`
	Status       string    `json:"status"` // "active", "inactive", "isolated"
	AgentVersion string    `json:"agent_version"`
	EventRate    float64   `json:"event_rate"`
	Timestamp    time.Time `json:"timestamp"`
}
