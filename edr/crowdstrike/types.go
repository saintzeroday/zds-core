package crowdstrike

import "time"

// TokenResponse is the OAuth2 token response.
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	TokenType   string `json:"token_type"`
}

// DeviceQueryResponse is the response from /devices/queries/devices/v1.
type DeviceQueryResponse struct {
	Resources []string `json:"resources"`
	Errors    []APIError `json:"errors"`
	Meta      Meta     `json:"meta"`
}

// DeviceDetailResponse is the response from /devices/entities/devices/v2.
type DeviceDetailResponse struct {
	Resources []Device `json:"resources"`
	Errors    []APIError `json:"errors"`
}

// Device represents a CrowdStrike Falcon endpoint.
type Device struct {
	DeviceID        string `json:"device_id"`
	Hostname        string `json:"hostname"`
	LocalIP         string `json:"local_ip"`
	ExternalIP      string `json:"external_ip"`
	MacAddress      string `json:"mac_address"`
	OSVersion       string `json:"os_version"`
	PlatformName    string `json:"platform_name"`
	Status          string `json:"status"`
	AgentVersion    string `json:"agent_version"`
	LastSeen        string `json:"last_seen"`
	Tags            []string `json:"tags"`
	GroupingTags    []string `json:"grouping_tags"`
	ContainmentStatus string `json:"containment_status"`
}

// DetectionQueryResponse is the response from /detects/queries/detects/v1.
type DetectionQueryResponse struct {
	Resources []string `json:"resources"`
	Errors    []APIError `json:"errors"`
	Meta      Meta     `json:"meta"`
}

// DetectionDetailResponse is the response from /detects/entities/summaries/GET/v1.
type DetectionDetailResponse struct {
	Resources []Detection `json:"resources"`
	Errors    []APIError  `json:"errors"`
}

// Detection represents a CrowdStrike detection/alert.
type Detection struct {
	DetectionID string      `json:"detection_id"`
	DeviceID    string      `json:"device.device_id"`
	Timestamp   time.Time   `json:"created_timestamp"`
	MaxSeverity int         `json:"max_severity"`
	MaxSeverityDisplayName string `json:"max_severity_displayname"`
	Status      string      `json:"status"`
	Description string      `json:"description"`
	Tactic      string      `json:"tactic"`
	TacticID    string      `json:"tactic_id"`
	Technique   string      `json:"technique"`
	TechniqueID string      `json:"technique_id"`
	Behaviors   []Behavior  `json:"behaviors"`
}

// Behavior represents one behavior within a detection.
type Behavior struct {
	BehaviorID  string `json:"behavior_id"`
	Description string `json:"description"`
	Tactic      string `json:"tactic"`
	TacticID    string `json:"tactic_id"`
	Technique   string `json:"technique"`
	TechniqueID string `json:"technique_id"`
	Severity    int    `json:"severity"`
}

// VulnQueryResponse is the response from /spotlight/queries/vulnerabilities/v1.
type VulnQueryResponse struct {
	Resources []string   `json:"resources"`
	Errors    []APIError `json:"errors"`
	Meta      Meta       `json:"meta"`
}

// VulnDetailResponse is the response from /spotlight/entities/vulnerabilities/v2.
type VulnDetailResponse struct {
	Resources []SpotlightVuln `json:"resources"`
	Errors    []APIError      `json:"errors"`
}

// SpotlightVuln represents a CrowdStrike Spotlight vulnerability.
type SpotlightVuln struct {
	ID     string `json:"id"`
	AID    string `json:"aid"`
	CVE    CVERef `json:"cve"`
	App    AppRef `json:"app"`
	Status string `json:"status"`
}

// CVERef is the CVE reference inside a Spotlight vulnerability.
type CVERef struct {
	ID              string  `json:"id"`
	BaseScore       float64 `json:"base_score"`
	Severity        string  `json:"severity"`
	ExploitStatus   int     `json:"exploit_status"`
}

// AppRef is the application reference inside a Spotlight vulnerability.
type AppRef struct {
	ProductNameVersion string `json:"product_name_version"`
}

// Meta holds pagination metadata.
type Meta struct {
	Pagination Pagination `json:"pagination"`
}

// Pagination holds offset/total for paginated responses.
type Pagination struct {
	Offset int `json:"offset"`
	Limit  int `json:"limit"`
	Total  int `json:"total"`
}

// APIError represents an API error from CrowdStrike.
type APIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
