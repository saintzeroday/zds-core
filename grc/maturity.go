package grc

// MaturityLevel describes a CMMI maturity level.
type MaturityLevel struct {
	Level       int
	Name        string
	Description string
}

// MaturityLevels returns the five CMMI maturity levels.
var MaturityLevels = []MaturityLevel{
	{Level: 1, Name: "Initial", Description: "ad hoc, unpredictable"},
	{Level: 2, Name: "Managed", Description: "reactive, project-level"},
	{Level: 3, Name: "Defined", Description: "proactive, organization-wide"},
	{Level: 4, Name: "Quantitatively Managed", Description: "measured, controlled"},
	{Level: 5, Name: "Optimizing", Description: "continuous improvement"},
}

// MaturityDomains returns the list of assessment domains.
func MaturityDomains() []string {
	return []string{
		"access_control",
		"audit_logging",
		"incident_response",
		"vulnerability_management",
		"configuration_management",
		"identity_management",
		"data_protection",
		"network_security",
		"security_awareness",
		"risk_management",
		"compliance",
		"business_continuity",
	}
}

// AverageMaturity returns the average level across all assessments.
func AverageMaturity(assessments []MaturityAssessment) float64 {
	if len(assessments) == 0 {
		return 0
	}
	total := 0
	for _, a := range assessments {
		total += a.Level
	}
	return float64(total) / float64(len(assessments))
}

// MaturityByDomain returns the latest assessment level per domain.
// If multiple assessments exist for a domain, the one with the latest AssessedAt wins.
func MaturityByDomain(assessments []MaturityAssessment) map[string]int {
	result := map[string]int{}
	latest := map[string]MaturityAssessment{}
	for _, a := range assessments {
		prev, exists := latest[a.Domain]
		if !exists || a.AssessedAt.After(prev.AssessedAt) {
			latest[a.Domain] = a
			result[a.Domain] = a.Level
		}
	}
	return result
}
