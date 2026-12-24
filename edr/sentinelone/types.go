package sentinelone

import "time"

// AgentResponse is the response from /web/api/v2.1/agents.
type AgentResponse struct {
	Data       []Agent    `json:"data"`
	Pagination Pagination `json:"pagination"`
}

// Agent represents a SentinelOne agent.
type Agent struct {
	ID                string    `json:"id"`
	ComputerName      string    `json:"computerName"`
	LastIPToMgmt      string    `json:"lastIpToMgmt"`
	ExternalIP        string    `json:"externalIp"`
	OSName            string    `json:"osName"`
	OSType            string    `json:"osType"`
	OSVersion         string    `json:"osRevision"`
	AgentVersion      string    `json:"agentVersion"`
	IsActive          bool      `json:"isActive"`
	NetworkStatus     string    `json:"networkStatus"` // "connected", "disconnected", "connecting"
	MachineType       string    `json:"machineType"`
	LastActiveDate    time.Time `json:"lastActiveDate"`
	Tags              *TagInfo  `json:"tags"`
	GroupName         string    `json:"groupName"`
	SiteName          string    `json:"siteName"`
}

// TagInfo holds tag sentinels info.
type TagInfo struct {
	SentinelOne []Tag `json:"sentinelone"`
}

// Tag is a single tag.
type Tag struct {
	Name string `json:"name"`
}

// ThreatResponse is the response from /web/api/v2.1/threats.
type ThreatResponse struct {
	Data       []Threat   `json:"data"`
	Pagination Pagination `json:"pagination"`
}

// Threat represents a SentinelOne threat/alert.
type Threat struct {
	ID                 string             `json:"id"`
	AgentDetectionInfo AgentDetectionInfo `json:"agentDetectionInfo"`
	ThreatInfo         ThreatInfo         `json:"threatInfo"`

	// Convenience accessors populated after parsing.
	AgentID             string    `json:"-"`
	AgentComputerName   string    `json:"-"`
	Classification      string    `json:"-"`
	ClassificationSource string  `json:"-"`
	ConfidenceLevel     string    `json:"-"`
	DetectionType       string    `json:"-"`
	MITRETechniques     []MITREInfo `json:"-"`
	ThreatName          string    `json:"-"`
	CreatedAt           time.Time `json:"-"`
	AnalystVerdict      string    `json:"-"`
	IncidentStatus      string    `json:"-"`
}

// Flatten populates convenience fields from nested structs.
func (t *Threat) Flatten() {
	t.AgentID = t.AgentDetectionInfo.AgentID
	t.AgentComputerName = t.AgentDetectionInfo.Name
	t.Classification = t.ThreatInfo.Classification
	t.ClassificationSource = t.ThreatInfo.ClassificationSource
	t.ConfidenceLevel = t.ThreatInfo.ConfidenceLevel
	t.DetectionType = t.ThreatInfo.DetectionType
	t.MITRETechniques = t.ThreatInfo.MITRETechniques
	t.ThreatName = t.ThreatInfo.ThreatName
	t.CreatedAt = t.ThreatInfo.CreatedAt
	t.AnalystVerdict = t.ThreatInfo.AnalystVerdict
	t.IncidentStatus = t.ThreatInfo.IncidentStatus
}

// AgentDetectionInfo holds the agent detection context.
type AgentDetectionInfo struct {
	AgentID string `json:"agentId"`
	Name    string `json:"name"`
}

// ThreatInfo holds the threat details.
type ThreatInfo struct {
	Classification       string      `json:"classification"`
	ClassificationSource string      `json:"classificationSource"`
	ConfidenceLevel      string      `json:"confidenceLevel"`
	DetectionType        string      `json:"detectionType"`
	MITRETechniques      []MITREInfo `json:"mitreTechniques"`
	ThreatName           string      `json:"threatName"`
	CreatedAt            time.Time   `json:"createdAt"`
	AnalystVerdict       string      `json:"analystVerdict"`
	IncidentStatus       string      `json:"incidentStatus"`
}

// MITREInfo holds a MITRE technique reference.
type MITREInfo struct {
	Technique   MITRETechnique `json:"technique"`
}

// MITRETechnique holds a single technique.
type MITRETechnique struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// Pagination holds cursor-based pagination info.
type Pagination struct {
	TotalItems int    `json:"totalItems"`
	NextCursor string `json:"nextCursor"`
}
