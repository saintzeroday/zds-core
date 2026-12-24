package model

import "time"

// Agent represents a registered ZDS agent.
type Agent struct {
	ID            int64     `json:"id"`
	AgentID       string    `json:"agent_id"`       // UUID
	TenantID      int64     `json:"tenant_id"`
	Hostname      string    `json:"hostname"`
	IPAddress     string    `json:"ip_address"`
	OSFamily      string    `json:"os_family"`
	OSVersion     string    `json:"os_version"`
	AgentVersion  string    `json:"agent_version"`
	Status        string    `json:"status"`          // "active", "inactive", "deregistered"
	LastHeartbeat time.Time `json:"last_heartbeat"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}
