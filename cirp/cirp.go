// Package cirp provides Cyber Incident Response Plan generation and
// tabletop exercise facilitation for ZDS Core customers.
//
// A CIRP is structured per NIST SP 800-61 with 12 sections covering
// preparation through post-incident review. Tabletop exercises test
// the plan using inject-based scenarios aligned to NIST 800-171 3.6.3.
package cirp

import "time"

// Plan status values.
const (
	StatusDraft    = "draft"
	StatusActive   = "active"
	StatusArchived = "archived"
)

// ValidPlanStatus reports whether s is a valid plan status.
func ValidPlanStatus(s string) bool {
	switch s {
	case StatusDraft, StatusActive, StatusArchived:
		return true
	}
	return false
}

// Contact roles within a CIRP.
const (
	RoleIncidentCommander = "incident_commander"
	RoleLeadAnalyst       = "lead_analyst"
	RoleSecurityAnalyst   = "security_analyst"
	RoleSysAdmin          = "sys_admin"
	RoleNetworkAdmin      = "network_admin"
	RoleLegal             = "legal"
	RoleHR                = "hr"
	RoleCommunications    = "communications"
	RoleExecutive         = "executive"
	RoleVendor            = "vendor"
	RoleLawEnforcement    = "law_enforcement"
)

// ValidContactRole reports whether r is a valid contact role.
func ValidContactRole(r string) bool {
	switch r {
	case RoleIncidentCommander, RoleLeadAnalyst, RoleSecurityAnalyst,
		RoleSysAdmin, RoleNetworkAdmin, RoleLegal, RoleHR,
		RoleCommunications, RoleExecutive, RoleVendor, RoleLawEnforcement:
		return true
	}
	return false
}

// Plan represents a Cyber Incident Response Plan for a tenant.
type Plan struct {
	ID       int64
	TenantID int64
	Version  int
	Status   string

	// Organization details
	OrgName  string
	Industry string

	// Plan content (JSON-encoded sections)
	Scope               string // JSON: systems, data, networks in scope
	Objectives          string // JSON: plan objectives
	ClassificationJSON  string // JSON: severity definitions and thresholds
	EscalationJSON      string // JSON: escalation matrix/decision tree
	CommunicationJSON   string // JSON: notification templates and procedures
	DetectionJSON       string // JSON: detection and reporting procedures
	ContainmentJSON     string // JSON: containment/eradication/recovery steps
	ToolsJSON           string // JSON: tools and resources inventory
	TrainingJSON        string // JSON: training schedule and requirements
	RegulatoryJSON      string // JSON: regulatory reporting requirements

	// Approval
	ApprovedBy string
	ApprovedAt *time.Time
	ReviewDate string // YYYY-MM-DD, next review due

	CreatedAt time.Time
	UpdatedAt time.Time
}

// Contact represents a person in the CIRP contact tree.
type Contact struct {
	ID              int64
	PlanID          int64
	Name            string
	Title           string
	Role            string
	Email           string
	Phone           string
	EscalationOrder int // 1 = first contact, 2 = backup, etc.
	CreatedAt       time.Time
}

// SeverityDefinition describes what each severity level means for this org.
type SeverityDefinition struct {
	Level           string `json:"level"`            // critical, high, medium, low
	Description     string `json:"description"`      // what qualifies
	ResponseTime    string `json:"response_time"`    // e.g. "15 minutes"
	EscalationTime  string `json:"escalation_time"`  // e.g. "30 minutes"
	NotifyExecutive bool   `json:"notify_executive"` // auto-notify C-suite
	Examples        string `json:"examples"`         // example incidents
}

// EscalationRule defines when and how to escalate.
type EscalationRule struct {
	Condition   string `json:"condition"`    // e.g. "severity >= high"
	NotifyRoles string `json:"notify_roles"` // JSON array of roles
	TimeLimit   string `json:"time_limit"`   // e.g. "30m"
	Action      string `json:"action"`       // e.g. "page on-call, notify legal"
}

// CommTemplate is a pre-built communication template.
type CommTemplate struct {
	Name      string `json:"name"`      // e.g. "Initial Internal Alert"
	Audience  string `json:"audience"`  // e.g. "IR Team"
	Channel   string `json:"channel"`   // e.g. "email", "slack", "phone"
	Subject   string `json:"subject"`   // email subject / message title
	Body      string `json:"body"`      // template with {{placeholders}}
	SendWhen  string `json:"send_when"` // e.g. "on detection", "on containment"
}

// RegulatoryRequirement captures a reporting obligation.
type RegulatoryRequirement struct {
	Framework    string `json:"framework"`     // e.g. "CMMC", "HIPAA", "state_breach_law"
	Requirement  string `json:"requirement"`   // what must be reported
	Timeframe    string `json:"timeframe"`     // e.g. "72 hours"
	ReportTo     string `json:"report_to"`     // e.g. "DIBCAC", "HHS OCR", "State AG"
	ContactInfo  string `json:"contact_info"`  // phone/email/url
}
