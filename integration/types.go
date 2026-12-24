// Package integration sends outbound security data to external ticketing and
// chat systems: Jira (create issues), Slack (post alerts), and a generic
// webhook. Each provider exposes a small client (NewJiraClient, NewSlackClient,
// NewWebhookClient) with SendAlert/CreateTicket plus TestConnection.
//
// An Integration row holds per-tenant config (URL, token, project, etc.); every
// client validates required config fields before any network call and reports
// outcomes as a SyncResult (success flag + ExternalID + error). Severity is
// mapped to each system's vocabulary (JiraSeverityToPriority,
// SlackSeverityToColor).
//
// This is distinct from package notify: notify is the internal alert-fan-out
// engine; integration is the outbound connector layer to third-party tools.
//
// Where to look if it breaks: most failures are config validation (missing
// url/token/project, non-https Slack webhook) returned before the HTTP call, or
// a non-2xx status captured in SyncResult.Error.
package integration

import "time"

// Provider type constants.
const (
	ProviderJira    = "jira"
	ProviderSlack   = "slack"
	ProviderWebhook = "webhook"
)

// Integration represents a configured external integration (Jira, Slack, etc.).
type Integration struct {
	ID         int64             `json:"id"`
	TenantID   int64             `json:"tenant_id"`
	Name       string            `json:"name"`
	Provider   string            `json:"provider"`
	Enabled    bool              `json:"enabled"`
	Config     map[string]string `json:"config"`
	LastSyncAt *time.Time        `json:"last_sync_at,omitempty"`
	LastError  string            `json:"last_error"`
	CreatedAt  time.Time         `json:"created_at"`
}

// SyncResult records the outcome of an integration action.
type SyncResult struct {
	IntegrationID int64     `json:"integration_id"`
	Action        string    `json:"action"`
	ExternalID    string    `json:"external_id"`
	Success       bool      `json:"success"`
	Error         string    `json:"error,omitempty"`
	Timestamp     time.Time `json:"timestamp"`
}

// AlertMessage represents a security alert to send via an integration.
type AlertMessage struct {
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Details  string `json:"details"`
	URL      string `json:"url"`
}
