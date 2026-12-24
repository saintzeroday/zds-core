// Package grc provides governance, risk, and compliance primitives for ZDS Core:
// a risk register, policy/exception tracking, a CMMI maturity model, and an
// AI-security controls catalog crosswalked to multiple compliance frameworks.
//
// Entry points:
//   - AIControls / SCuBAControls — the built-in control catalogs (consumed by the
//     OSCAL exporter as ComplianceControls).
//   - SummarizeCompliance / ControlsByFramework — score and filter controls.
//   - AIControlFrameworks vs. ListFrameworks — TWO DIFFERENT NAMESPACES. The
//     `grc compliance`/`grc frameworks` commands score against AIControlFrameworks
//     (the frameworks the bundled AIControls are actually tagged with).
//     ListFrameworks/DefaultFrameworkMappings is a separate NIST/CMMC/SOC2/etc.
//     reference crosswalk keyed by classic control IDs (AC-1, AU-1, ...) — scoring
//     the AI controls against it would always yield 0% because the ID namespaces
//     do not overlap. Keep the two straight when wiring new commands.
//   - CalculateInherentScore/CalculateResidualScore/ClassifyRiskLevel — risk math.
//
// Where to look if it breaks: framework.go (crosswalk + summary), ai_controls.go
// and scuba_controls.go (catalogs), risk.go (scoring), maturity.go (CMMI).
package grc

import "time"

// Risk represents an entry in the risk register.
type Risk struct {
	ID              int64     `json:"id"`
	TenantID        int64     `json:"tenant_id"`
	Title           string    `json:"title"`
	Description     string    `json:"description"`
	Category        string    `json:"category"`       // "operational", "technical", "compliance", "strategic", "financial"
	Likelihood      int       `json:"likelihood"`     // 1-5
	Impact          int       `json:"impact"`         // 1-5
	InherentScore   int       `json:"inherent_score"` // likelihood * impact
	ResidualScore   int       `json:"residual_score"` // after controls
	Treatment       string    `json:"treatment"`      // "accept", "mitigate", "transfer", "avoid"
	Owner           string    `json:"owner"`
	Status          string    `json:"status"`      // "open", "in_treatment", "closed", "accepted"
	ReviewDate      string    `json:"review_date"` // YYYY-MM-DD
	MitigationPlan  string    `json:"mitigation_plan"`
	RelatedFindings []int64   `json:"related_findings"` // finding IDs
	Tags            string    `json:"tags"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Exception is a temporary risk acceptance.
type Exception struct {
	ID            int64      `json:"id"`
	TenantID      int64      `json:"tenant_id"`
	RiskID        int64      `json:"risk_id"`
	Title         string     `json:"title"`
	Justification string     `json:"justification"`
	ApprovedBy    string     `json:"approved_by"`
	ApprovedAt    *time.Time `json:"approved_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	Status        string     `json:"status"` // "pending", "approved", "expired", "revoked"
	Conditions    string     `json:"conditions"`
	CreatedAt     time.Time  `json:"created_at"`
}

// Policy represents a security policy document.
type Policy struct {
	ID            int64      `json:"id"`
	TenantID      int64      `json:"tenant_id"`
	Title         string     `json:"title"`
	Description   string     `json:"description"`
	Category      string     `json:"category"` // "security", "privacy", "acceptable_use", "incident_response", "access_control"
	Version       string     `json:"version"`
	Status        string     `json:"status"` // "draft", "review", "approved", "active", "retired"
	Owner         string     `json:"owner"`
	ApprovedBy    string     `json:"approved_by"`
	ApprovedAt    *time.Time `json:"approved_at"`
	EffectiveDate string     `json:"effective_date"`
	ReviewDate    string     `json:"review_date"` // next review
	Content       string     `json:"content"`     // markdown body
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// Control represents a security control mapped to one or more frameworks.
type Control struct {
	ID          int64    `json:"id"`
	ControlID   string   `json:"control_id"` // e.g., "AC-1", "3.1.1"
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Family      string   `json:"family"` // "access_control", "audit", "identification", etc.
	Frameworks  []string `json:"frameworks"`
	Status      string   `json:"status"` // "implemented", "partially_implemented", "planned", "not_applicable"
	Evidence    string   `json:"evidence"`
	Owner       string   `json:"owner"`
}

// FrameworkMapping maps a control to a specific framework requirement.
type FrameworkMapping struct {
	ControlID     string `json:"control_id"`
	Framework     string `json:"framework"`      // "nist-800-171", "cmmc-l2", "soc2-cc", "iso27001", "cis-v8", "hipaa"
	RequirementID string `json:"requirement_id"` // framework-specific ID
	Description   string `json:"description"`
}

// MaturityAssessment tracks maturity level per domain.
type MaturityAssessment struct {
	ID         int64     `json:"id"`
	TenantID   int64     `json:"tenant_id"`
	Domain     string    `json:"domain"` // "access_control", "audit_logging", etc.
	Level      int       `json:"level"`  // 1-5 (CMMI)
	Notes      string    `json:"notes"`
	Assessor   string    `json:"assessor"`
	AssessedAt time.Time `json:"assessed_at"`
}

// ComplianceSummary aggregates compliance status for a framework.
type ComplianceSummary struct {
	Framework            string  `json:"framework"`
	TotalControls        int     `json:"total_controls"`
	Implemented          int     `json:"implemented"`
	PartiallyImplemented int     `json:"partially_implemented"`
	Planned              int     `json:"planned"`
	NotApplicable        int     `json:"not_applicable"`
	CompliancePercent    float64 `json:"compliance_percent"`
}
