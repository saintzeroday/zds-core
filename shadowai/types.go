package shadowai

import "time"

// Category constants for AI tool classification.
const (
	CategoryChatAssistant  = "chat_assistant"
	CategoryCodingAssist   = "coding_assistant"
	CategoryImageGen       = "image_gen"
	CategoryLocalLLM       = "local_llm"
	CategoryAIPlugin       = "ai_plugin"
	CategoryAIAPI          = "ai_api"
)

// Source constants for how a tool was detected.
const (
	SourceSoftwareInventory = "software_inventory"
	SourceRunningProcess    = "running_process"
	SourceRunningService    = "running_service"
	SourceOpenPort          = "open_port"
	SourceNetworkConnection = "network_connection"
)

// Status constants for discovery review state.
const (
	StatusApproved      = "approved"
	StatusUnauthorized  = "unauthorized"
	StatusPendingReview = "pending_review"
)

// CatalogEntry represents a known AI tool signature.
type CatalogEntry struct {
	ID               int64    `json:"id"`
	Name             string   `json:"name"`
	Vendor           string   `json:"vendor"`
	Category         string   `json:"category"`
	SoftwarePatterns []string `json:"software_patterns"`
	ProcessNames     []string `json:"process_names"`
	Domains          []string `json:"domains"`
	DefaultPorts     []int    `json:"default_ports"`
	DataCapable      bool     `json:"data_capable"`
	CloudBased       bool     `json:"cloud_based"`
	EnterpriseAvail  bool     `json:"enterprise_avail"`
	BuiltIn          bool     `json:"built_in"`
}

// Discovery represents a detected AI tool on an asset.
type Discovery struct {
	ID             int64     `json:"id"`
	TenantID       int64     `json:"tenant_id"`
	AssetID        int64     `json:"asset_id"`
	CatalogID      int64     `json:"catalog_id"`
	ToolName       string    `json:"tool_name"`
	Category       string    `json:"category"`
	Source         string    `json:"source"`
	Evidence       string    `json:"evidence"`
	Status         string    `json:"status"`
	RiskScore      int       `json:"risk_score"`
	Hostname       string    `json:"hostname"`
	IPAddress      string    `json:"ip_address"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
	AcknowledgedBy string    `json:"acknowledged_by"`
}

// Policy represents an organization's stance on a tool or category.
type Policy struct {
	ID           int64     `json:"id"`
	TenantID     int64     `json:"tenant_id"`
	CatalogID    int64     `json:"catalog_id"`
	Category     string    `json:"category"`
	ToolName     string    `json:"tool_name"`
	Action       string    `json:"action"`
	RiskOverride int       `json:"risk_override"`
	AutoAlert    bool      `json:"auto_alert"`
	CreatedBy    string    `json:"created_by"`
	CreatedAt    time.Time `json:"created_at"`
}

// ScanResult is returned by a detection scan.
type ScanResult struct {
	NewDiscoveries     int          `json:"new_discoveries"`
	UpdatedDiscoveries int          `json:"updated_discoveries"`
	TotalMatches       int          `json:"total_matches"`
	Discoveries        []*Discovery `json:"discoveries"`
}

// Stats holds dashboard summary counts.
type Stats struct {
	TotalDiscoveries int `json:"total_discoveries"`
	Unauthorized     int `json:"unauthorized"`
	Approved         int `json:"approved"`
	PendingReview    int `json:"pending_review"`
	HighRisk         int `json:"high_risk"`
	CriticalRisk     int `json:"critical_risk"`
	UniqueTools      int `json:"unique_tools"`
	AssetsWithAI     int `json:"assets_with_ai"`
}
