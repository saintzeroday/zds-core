package model

import "time"

// RemoteSession represents a remote desktop/terminal session.
type RemoteSession struct {
	ID          int64     `json:"id"`
	SessionID   string    `json:"session_id"`
	AgentID     string    `json:"agent_id"`
	TenantID    int64     `json:"tenant_id"`
	SessionType string    `json:"session_type"`
	Status      string    `json:"status"`
	InitiatedBy string    `json:"initiated_by"`
	Width       int       `json:"width"`
	Height      int       `json:"height"`
	BytesSent   int64     `json:"bytes_sent"`
	BytesRecv   int64     `json:"bytes_recv"`
	StartedAt   time.Time `json:"started_at"`
	EndedAt     time.Time `json:"ended_at"`
	CreatedAt   time.Time `json:"created_at"`
}
