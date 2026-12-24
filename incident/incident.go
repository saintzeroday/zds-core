// Package incident implements the security incident response lifecycle.
//
// Incidents follow a strict state machine modeled after NIST SP 800-61:
//
//	open -> investigating -> containing -> eradicating -> recovering -> resolved -> closed
//
// Key design decisions:
//   - Status transitions are forward-only (can't go backward) except that any
//     status can jump directly to "closed" for false positives or duplicate incidents
//   - Each incident tracks MTTD (mean time to detect), MTTA (mean time to acknowledge),
//     and MTTR (mean time to resolve) via timestamp fields
//   - Incidents link to findings via FindingIDs (JSON array stored as string)
//   - Timeline entries create an immutable audit trail of all actions taken
//   - DefaultPlaybooks() provides pre-built response procedures for ransomware,
//     data breach, malware, and unauthorized access
//
// Categories: malware, ransomware, data_breach, insider_threat, ddos,
// unauthorized_access, phishing, other
package incident

import "time"

// Status lifecycle: open -> investigating -> containing -> eradicating -> recovering -> resolved -> closed
var validStatuses = map[string]bool{
	"open":          true,
	"investigating": true,
	"containing":    true,
	"eradicating":   true,
	"recovering":    true,
	"resolved":      true,
	"closed":        true,
}

// Categories for incident classification.
var validCategories = map[string]bool{
	"malware":             true,
	"ransomware":          true,
	"data_breach":         true,
	"insider_threat":      true,
	"ddos":                true,
	"unauthorized_access": true,
	"phishing":            true,
	"other":               true,
}

// statusOrder defines valid forward transitions using ordinal values.
// A status can only move to a higher ordinal (or jump to "closed" from any state).
// This prevents re-opening incidents or skipping phases without going through "closed".
var statusOrder = map[string]int{
	"open":          0,
	"investigating": 1,
	"containing":    2,
	"eradicating":   3,
	"recovering":    4,
	"resolved":      5,
	"closed":        6,
}

// ValidStatus returns true if s is a valid incident status.
func ValidStatus(s string) bool {
	return validStatuses[s]
}

// ValidCategory returns true if c is a valid incident category.
func ValidCategory(c string) bool {
	return validCategories[c]
}

// ValidTransition returns true if moving from current to next is allowed.
// Any status can transition to closed. Otherwise, must move forward.
func ValidTransition(current, next string) bool {
	if !ValidStatus(current) || !ValidStatus(next) {
		return false
	}
	if next == "closed" {
		return true
	}
	return statusOrder[next] > statusOrder[current]
}

// Incident represents a security incident.
type Incident struct {
	ID             int64
	TenantID       int64
	Title          string
	Description    string
	Severity       string
	Status         string
	Category       string
	AssignedTo     string
	LeadAnalyst    string
	FindingIDs     string // JSON array
	Tags           string
	DetectedAt     *time.Time
	AcknowledgedAt *time.Time
	ContainedAt    *time.Time
	ResolvedAt     *time.Time
	ClosedAt       *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// TimelineEntry records a discrete event in an incident's history.
type TimelineEntry struct {
	ID          int64
	IncidentID  int64
	Timestamp   time.Time
	Actor       string
	Action      string
	Description string
}

// Playbook defines a response procedure for a category of incidents.
type Playbook struct {
	ID       int64
	Name     string
	Category string
	Steps    []PlaybookStep
}

// PlaybookStep is a single step within a playbook.
type PlaybookStep struct {
	StepNumber  int
	Phase       string
	Title       string
	Description string
	Required    bool
}

// PostIncidentReport captures closure details and time-to metrics.
type PostIncidentReport struct {
	IncidentID   int64
	Title        string
	Category     string
	Severity     string
	Summary      string
	RootCause    string
	LessonsLearned string
	MTTD         time.Duration // mean time to detect
	MTTA         time.Duration // mean time to acknowledge
	MTTR         time.Duration // mean time to resolve
	TimelineCount int
	ClosedAt     time.Time
}

// DefaultPlaybooks returns pre-built playbooks for common incident types.
func DefaultPlaybooks() []Playbook {
	return []Playbook{
		{
			Name:     "Ransomware Response",
			Category: "ransomware",
			Steps: []PlaybookStep{
				{StepNumber: 1, Phase: "investigating", Title: "Identify affected systems", Description: "Determine which hosts are encrypted or showing ransom notes", Required: true},
				{StepNumber: 2, Phase: "containing", Title: "Isolate infected hosts", Description: "Disconnect affected systems from network immediately", Required: true},
				{StepNumber: 3, Phase: "containing", Title: "Preserve evidence", Description: "Capture memory dumps and disk images before remediation", Required: true},
				{StepNumber: 4, Phase: "eradicating", Title: "Identify ransomware variant", Description: "Analyze samples to determine family and potential decryptors", Required: true},
				{StepNumber: 5, Phase: "eradicating", Title: "Remove malware", Description: "Clean infected systems using EDR or reimaging", Required: true},
				{StepNumber: 6, Phase: "recovering", Title: "Restore from backups", Description: "Restore data from verified clean backups", Required: true},
				{StepNumber: 7, Phase: "recovering", Title: "Validate restoration", Description: "Verify data integrity and system functionality", Required: true},
			},
		},
		{
			Name:     "Data Breach Response",
			Category: "data_breach",
			Steps: []PlaybookStep{
				{StepNumber: 1, Phase: "investigating", Title: "Determine scope of breach", Description: "Identify what data was accessed or exfiltrated", Required: true},
				{StepNumber: 2, Phase: "investigating", Title: "Identify attack vector", Description: "Determine how the breach occurred", Required: true},
				{StepNumber: 3, Phase: "containing", Title: "Block exfiltration channels", Description: "Shut down unauthorized data transfer paths", Required: true},
				{StepNumber: 4, Phase: "containing", Title: "Revoke compromised credentials", Description: "Reset passwords and API keys for affected accounts", Required: true},
				{StepNumber: 5, Phase: "eradicating", Title: "Patch vulnerabilities", Description: "Fix the vulnerability or misconfiguration that enabled the breach", Required: true},
				{StepNumber: 6, Phase: "recovering", Title: "Notify affected parties", Description: "Prepare and send breach notifications per regulatory requirements", Required: true},
				{StepNumber: 7, Phase: "recovering", Title: "Enhance monitoring", Description: "Deploy additional detection for similar attack patterns", Required: false},
			},
		},
		{
			Name:     "Malware Response",
			Category: "malware",
			Steps: []PlaybookStep{
				{StepNumber: 1, Phase: "investigating", Title: "Identify malware type", Description: "Determine malware family, capabilities, and indicators of compromise", Required: true},
				{StepNumber: 2, Phase: "investigating", Title: "Determine infection scope", Description: "Scan environment for additional infected hosts", Required: true},
				{StepNumber: 3, Phase: "containing", Title: "Quarantine infected systems", Description: "Isolate affected hosts from the network", Required: true},
				{StepNumber: 4, Phase: "eradicating", Title: "Remove malware", Description: "Use EDR tools to remove malicious files and persistence mechanisms", Required: true},
				{StepNumber: 5, Phase: "eradicating", Title: "Block IOCs", Description: "Add hashes, domains, and IPs to blocklists", Required: true},
				{StepNumber: 6, Phase: "recovering", Title: "Restore systems", Description: "Reimage or restore from clean backups if needed", Required: false},
			},
		},
		{
			Name:     "Unauthorized Access Response",
			Category: "unauthorized_access",
			Steps: []PlaybookStep{
				{StepNumber: 1, Phase: "investigating", Title: "Identify compromised accounts", Description: "Determine which accounts were used for unauthorized access", Required: true},
				{StepNumber: 2, Phase: "investigating", Title: "Review access logs", Description: "Analyze authentication and activity logs for the compromised accounts", Required: true},
				{StepNumber: 3, Phase: "containing", Title: "Disable compromised accounts", Description: "Lock or disable all compromised user accounts", Required: true},
				{StepNumber: 4, Phase: "containing", Title: "Terminate active sessions", Description: "Kill all active sessions for compromised accounts", Required: true},
				{StepNumber: 5, Phase: "eradicating", Title: "Reset credentials", Description: "Force password resets and rotate any exposed secrets", Required: true},
				{StepNumber: 6, Phase: "recovering", Title: "Restore access controls", Description: "Re-enable accounts with new credentials and verify MFA", Required: true},
			},
		},
	}
}
