package redteam

import "time"

// Engagement represents a pentest or red team engagement.
type Engagement struct {
	ID                int64     `json:"id"`
	TenantID          int64     `json:"tenant_id"`
	Name              string    `json:"name"`
	Type              string    `json:"type"`
	Scope             string    `json:"scope"`
	RulesOfEngagement string    `json:"rules_of_engagement"`
	StartDate         string    `json:"start_date"`
	EndDate           string    `json:"end_date"`
	Status            string    `json:"status"`
	LeadTester        string    `json:"lead_tester"`
	Methodology       string    `json:"methodology"`
	FindingsCount     int       `json:"findings_count"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// PentestFinding is a finding from a pentest.
type PentestFinding struct {
	ID               int64     `json:"id"`
	TenantID         int64     `json:"tenant_id"`
	EngagementID     int64     `json:"engagement_id"`
	Title            string    `json:"title"`
	Description      string    `json:"description"`
	Severity         string    `json:"severity"`
	CVSSScore        float64   `json:"cvss_score"`
	CVSSVector       string    `json:"cvss_vector"`
	CVEID            string    `json:"cve_id"`
	CWEID            string    `json:"cwe_id"`
	AffectedAssets   []string  `json:"affected_assets"`
	StepsToReproduce string    `json:"steps_to_reproduce"`
	Evidence         string    `json:"evidence"`
	Remediation      string    `json:"remediation"`
	MitreIDs         []string  `json:"mitre_ids"`
	Status           string    `json:"status"`
	DiscoveredAt     time.Time `json:"discovered_at"`
}

// AttackCoverage tracks ATT&CK technique coverage.
type AttackCoverage struct {
	TechniqueID   string     `json:"technique_id"`
	TechniqueName string     `json:"technique_name"`
	Tactic        string     `json:"tactic"`
	Tested        bool       `json:"tested"`
	Detected      bool       `json:"detected"`
	Blocked       bool       `json:"blocked"`
	Source        string     `json:"source"`
	LastTested    *time.Time `json:"last_tested"`
}

// BASResult from a breach and attack simulation run.
type BASResult struct {
	ID            int64     `json:"id"`
	TenantID      int64     `json:"tenant_id"`
	EngagementID  int64     `json:"engagement_id"`
	Tool          string    `json:"tool"`
	TechniqueID   string    `json:"technique_id"`
	TechniqueName string    `json:"technique_name"`
	TestName      string    `json:"test_name"`
	Result        string    `json:"result"`
	DetectionTime float64   `json:"detection_time"`
	Details       string    `json:"details"`
	ExecutedAt    time.Time `json:"executed_at"`
}
