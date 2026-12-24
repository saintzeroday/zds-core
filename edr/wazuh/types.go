package wazuh

// AuthResponse holds the JWT token from Wazuh authentication.
type AuthResponse struct {
	Data struct {
		Token string `json:"token"`
	} `json:"data"`
}

// Agent represents a Wazuh agent.
type Agent struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	IP            string   `json:"ip"`
	Status        string   `json:"status"` // "active", "disconnected", "never_connected", "pending"
	OS            AgentOS  `json:"os"`
	Version       string   `json:"version"` // Wazuh agent version
	Group         []string `json:"group"`
	DateAdd       string   `json:"dateAdd"`
	LastKeepAlive string   `json:"lastKeepAlive"`
	NodeName      string   `json:"node_name"`
	RegisterIP    string   `json:"registerIP"`
	Manager       string   `json:"manager"`
	ConfigSum     string   `json:"configSum"`
	MergedSum     string   `json:"mergedSum"`
}

// AgentOS describes the operating system of a Wazuh agent.
type AgentOS struct {
	Arch     string `json:"arch"`
	Codename string `json:"codename"`
	Major    string `json:"major"`
	Minor    string `json:"minor"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	Uname    string `json:"uname"`
	Version  string `json:"version"`
}

// Alert represents a Wazuh alert.
type Alert struct {
	ID            string            `json:"id"`
	Timestamp     string            `json:"timestamp"`
	Rule          AlertRule         `json:"rule"`
	Agent         AlertAgent        `json:"agent"`
	Data          map[string]string `json:"data"`
	Location      string            `json:"location"`
	FullLog       string            `json:"full_log"`
	Decoder       AlertDecoder      `json:"decoder"`
	SyscheckEvent *SyscheckEvent    `json:"syscheck,omitempty"`
}

// AlertRule describes the rule that triggered an alert.
type AlertRule struct {
	ID          string   `json:"id"`
	Level       int      `json:"level"`
	Description string   `json:"description"`
	Groups      []string `json:"groups"`
	MITRE       *MITRE   `json:"mitre,omitempty"`
	PCIDSS      []string `json:"pci_dss,omitempty"`
	HIPAA       []string `json:"hipaa,omitempty"`
	NIST80053   []string `json:"nist_800_53,omitempty"`
	GDPR        []string `json:"gdpr,omitempty"`
}

// MITRE holds ATT&CK mapping data.
type MITRE struct {
	ID        []string `json:"id"`
	Tactic    []string `json:"tactic"`
	Technique []string `json:"technique"`
}

// AlertAgent identifies the agent that generated an alert.
type AlertAgent struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	IP   string `json:"ip"`
}

// AlertDecoder identifies the decoder used to parse the alert.
type AlertDecoder struct {
	Name   string `json:"name"`
	Parent string `json:"parent"`
}

// SyscheckEvent represents a file integrity monitoring event.
type SyscheckEvent struct {
	Path    string   `json:"path"`
	Mode    string   `json:"mode"` // "whodata", "realtime", "scheduled"
	Size    int64    `json:"size_after"`
	Perm    string   `json:"perm_after"`
	UID     string   `json:"uid_after"`
	GID     string   `json:"gid_after"`
	MD5     string   `json:"md5_after"`
	SHA1    string   `json:"sha1_after"`
	SHA256  string   `json:"sha256_after"`
	Event   string   `json:"event"` // "added", "modified", "deleted"
	Changed []string `json:"changed_attributes"`
	Date    string   `json:"date"`
}

// AgentVuln represents a vulnerability detected on an agent.
type AgentVuln struct {
	CVE          string   `json:"cve"`
	Name         string   `json:"name"`    // package name
	Version      string   `json:"version"`
	Architecture string   `json:"architecture"`
	Severity     string   `json:"severity"` // "Critical", "High", "Medium", "Low"
	CVSS2Score   float64  `json:"cvss2_score"`
	CVSS3Score   float64  `json:"cvss3_score"`
	Status       string   `json:"status"` // "VALID", "OBSOLETE"
	Title        string   `json:"title"`
	Published    string   `json:"published"`
	Updated      string   `json:"updated"`
	Reference    string   `json:"reference"`
	Detection    string   `json:"detection_time"`
	ExternalRef  []string `json:"external_references"`
	Condition    string   `json:"condition"`
	Type         string   `json:"type"`
}

// ManagerStatus holds daemon status information from the Wazuh manager.
type ManagerStatus struct {
	Data struct {
		AffectedItems []struct {
			Daemon string `json:"daemon"`
			Status string `json:"status"` // "running", "stopped"
		} `json:"affected_items"`
	} `json:"data"`
}

// ManagerInfo holds manager metadata.
type ManagerInfo struct {
	Data struct {
		AffectedItems []struct {
			Version string `json:"tz_name"`
			Type    string `json:"type"`
			Path    string `json:"path"`
		} `json:"affected_items"`
	} `json:"data"`
}

// ListResponse is a generic wrapper for paginated Wazuh API responses.
type ListResponse[T any] struct {
	Data struct {
		AffectedItems []T `json:"affected_items"`
		TotalAffected int `json:"total_affected_items"`
		TotalFailed   int `json:"total_failed_items"`
	} `json:"data"`
}

// AgentOverview holds agent status summary counts.
type AgentOverview struct {
	Active       int `json:"active"`
	Disconnected int `json:"disconnected"`
	NeverConn    int `json:"never_connected"`
	Pending      int `json:"pending"`
	Total        int `json:"total"`
}

// Rule represents a Wazuh detection rule.
type Rule struct {
	ID          int      `json:"id"`
	Level       int      `json:"level"`
	Description string   `json:"description"`
	Groups      []string `json:"groups"`
	Filename    string   `json:"filename"`
	Status      string   `json:"status"` // "enabled", "disabled"
}

// AgentGroup represents a Wazuh agent group.
type AgentGroup struct {
	Name      string `json:"name"`
	Count     int    `json:"count"`
	ConfigSum string `json:"configSum"`
	MergedSum string `json:"mergedSum"`
}
