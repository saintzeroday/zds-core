package defender

import "time"

// TokenResponse is the OAuth2 token response from Azure AD.
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	TokenType   string `json:"token_type"`
}

// MachineListResponse is the response from /api/machines.
type MachineListResponse struct {
	Value    []Machine `json:"value"`
	NextLink string    `json:"@odata.nextLink"`
	Count    int       `json:"@odata.count"`
}

// Machine represents a Microsoft Defender for Endpoint device.
type Machine struct {
	ID                 string    `json:"id"`
	ComputerDNSName    string    `json:"computerDnsName"`
	LastIPAddress      string    `json:"lastIpAddress"`
	LastExternalIP     string    `json:"lastExternalIpAddress"`
	OSPlatform         string    `json:"osPlatform"`
	OSVersion          string    `json:"version"`
	OSBuild            int64     `json:"osBuild"`
	HealthStatus       string    `json:"healthStatus"` // "Active", "Inactive", "ImpairedCommunication", "NoCommunication"
	OnboardingStatus   string    `json:"onboardingStatus"`
	AgentVersion       string    `json:"agentVersion"`
	LastSeen           time.Time `json:"lastSeen"`
	MachineTags        []string  `json:"machineTags"`
	RBACGroupName      string    `json:"rbacGroupName"`
	ExposureLevel      string    `json:"exposureLevel"` // "None", "Low", "Medium", "High"
	IsAADJoined        bool      `json:"isAadJoined"`
	AADDeviceID        string    `json:"aadDeviceId"`
}

// AlertListResponse is the response from /api/alerts.
type AlertListResponse struct {
	Value    []Alert `json:"value"`
	NextLink string  `json:"@odata.nextLink"`
	Count    int     `json:"@odata.count"`
}

// Alert represents a Microsoft Defender for Endpoint alert.
type Alert struct {
	ID                string    `json:"id"`
	Title             string    `json:"title"`
	Description       string    `json:"description"`
	Severity          string    `json:"severity"` // "High", "Medium", "Low", "Informational"
	Status            string    `json:"status"`   // "New", "InProgress", "Resolved"
	Category          string    `json:"category"`
	ThreatFamilyName  string    `json:"threatFamilyName"`
	MachineID         string    `json:"machineId"`
	AlertCreationTime time.Time `json:"alertCreationTime"`
	MitreTechniques   []string  `json:"mitreTechniques"`
	Evidence          []Evidence `json:"evidence"`
}

// Evidence holds alert evidence.
type Evidence struct {
	EntityType string `json:"entityType"`
	FileName   string `json:"fileName"`
	FilePath   string `json:"filePath"`
	SHA256     string `json:"sha256"`
	IPAddress  string `json:"ipAddress"`
	URL        string `json:"url"`
}

// VulnListResponse is the response from /api/vulnerabilities/machinesVulnerabilities.
type VulnListResponse struct {
	Value    []MachineVuln `json:"value"`
	NextLink string        `json:"@odata.nextLink"`
	Count    int           `json:"@odata.count"`
}

// MachineVuln represents a vulnerability on a machine from Defender TVM.
type MachineVuln struct {
	ID               string  `json:"id"`
	CVEID            string  `json:"cveId"`
	MachineID        string  `json:"machineId"`
	ProductName      string  `json:"productName"`
	ProductVersion   string  `json:"productVersion"`
	Severity         string  `json:"severity"` // "Critical", "High", "Medium", "Low"
	CVSSv3           float64 `json:"cvssV3"`
	ExposedMachines  int     `json:"exposedMachines"`
	ExploitVerified  bool    `json:"exploitVerified"`
}
