package model

import "time"

// Asset represents a discovered network host or device.
type Asset struct {
	ID          int64     `json:"id"`
	TenantID    int64     `json:"tenant_id"`
	Context     string    `json:"context"`      // "internal" or "external"
	IPAddress   string    `json:"ip_address"`
	MACAddress  string    `json:"mac_address"`
	Hostname    string    `json:"hostname"`
	FQDN        string    `json:"fqdn"`
	Environment string    `json:"environment"`
	DomainName  string    `json:"domain_name"`
	OSFamily    string    `json:"os_family"`
	OSVersion   string    `json:"os_version"`
	OSBuild     string    `json:"os_build"`

	// Classification
	AssetType       string `json:"asset_type"`        // "server", "workstation", "network", "printer", "iot", "unknown"
	Criticality     string `json:"criticality"`       // "critical", "high", "medium", "low"
	IsInternetFacing bool  `json:"is_internet_facing"`
	NetworkZone     string `json:"network_zone"`      // "dmz", "internal", "guest", "management"

	// Lifecycle
	EOLDate          string `json:"eol_date"`           // YYYY-MM-DD or empty
	LifecycleStatus  string `json:"lifecycle_status"`   // "active", "eol", "decommissioning", "decommissioned"
	WarrantyExpiry   string `json:"warranty_expiry"`    // YYYY-MM-DD or empty

	// Compliance
	InScopeCMMC   bool   `json:"in_scope_cmmc"`
	AssetCategory string `json:"asset_category"`   // "cui", "security-protection", "contractor-risk-managed", "specialized"

	// Agent
	AgentInstalled      bool      `json:"agent_installed"`
	AgentVersion        string    `json:"agent_version"`
	AgentLastHeartbeat  time.Time `json:"agent_last_heartbeat"`

	// Scan metadata
	LastAuthenticatedScan time.Time `json:"last_authenticated_scan"`
	CredentialedScan      bool      `json:"credentialed_scan"`

	// Tags (comma-separated for SQLite simplicity)
	Tags string `json:"tags"`

	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}
