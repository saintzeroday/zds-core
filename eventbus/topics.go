package eventbus

// Well-known event topics.
const (
	TopicFindingCreated    = "finding.created"
	TopicFindingUpdated    = "finding.updated"
	TopicIncidentCreated   = "incident.created"
	TopicIncidentUpdated   = "incident.updated"
	TopicWorkflowTriggered = "workflow.triggered"
	TopicWorkflowCompleted = "workflow.completed"
	TopicEDRAlert          = "edr.alert"
	TopicEDRSync           = "edr.sync"
	TopicScanStarted       = "scan.started"
	TopicScanCompleted     = "scan.completed"
	TopicAgentHeartbeat    = "agent.heartbeat"
	TopicAgentOffline      = "agent.offline"
	TopicThreatIntelMatch  = "threatintel.match"
	TopicCertExpiring      = "cert.expiring"
	TopicAuthLogin         = "auth.login"
	TopicAuthLoginFailed   = "auth.login_failed"
	TopicConfigChanged     = "config.changed"
)
