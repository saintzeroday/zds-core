package model

import "time"

// EDRSync records a sync event between Wazuh and ZDS.
type EDRSync struct {
	ID          int64     `json:"id"`
	TenantID    int64     `json:"tenant_id"`
	SyncType    string    `json:"sync_type"`    // "agents", "alerts", "vulns", "fim"
	Status      string    `json:"status"`       // "completed", "failed"
	ItemsSynced int       `json:"items_synced"`
	ErrorMsg    string    `json:"error_msg"`
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
}

// EDRAgentMapping maps a Wazuh agent ID to a ZDS asset ID.
type EDRAgentMapping struct {
	ID           int64  `json:"id"`
	TenantID     int64  `json:"tenant_id"`
	WazuhAgentID string `json:"wazuh_agent_id"`
	AssetID      int64  `json:"asset_id"`
	LastSyncedAt string `json:"last_synced_at"`
}
