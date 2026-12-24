package cloud

import "fmt"

// M365Check defines a single M365 security check.
type M365Check struct {
	ID             string
	Category       string
	Title          string
	Severity       string
	Description    string
	Remediation    string
	MITREAttackTID string
	Run            func(config *M365Config) *M365CheckResult
}

// M365CheckResult holds the output of a single check execution.
type M365CheckResult struct {
	Passed      bool   `json:"passed"`
	NotAssessed bool   `json:"not_assessed,omitempty"`
	Evidence    string `json:"evidence"`
	Details     string `json:"details"`
}

// M365CheckResultRow is the serializable result of a check.
type M365CheckResultRow struct {
	CheckID        string `json:"check_id"`
	Category       string `json:"category"`
	Title          string `json:"title"`
	Severity       string `json:"severity"`
	Status         string `json:"status"`
	Evidence       string `json:"evidence"`
	Remediation    string `json:"remediation"`
	MITREAttackTID string `json:"mitre_attack_tid,omitempty"`
	Details        string `json:"details,omitempty"`
}

// M365ScanResult holds the aggregate output of a full M365 scan.
type M365ScanResult struct {
	TenantID            string               `json:"tenant_id,omitempty"`
	EvidenceCollectedAt string               `json:"evidence_collected_at,omitempty"`
	OverallScore        int                  `json:"overall_score"`
	CategoryScores      map[string]int       `json:"category_scores"`
	Results             []M365CheckResultRow `json:"results"`
	TotalChecks         int                  `json:"total_checks"`
	PassedChecks        int                  `json:"passed_checks"`
	FailedChecks        int                  `json:"failed_checks"`
	NotAssessedChecks   int                  `json:"not_assessed_checks"`
}

// AllM365Checks returns all registered M365 security checks.
func AllM365Checks() []M365Check {
	var all []M365Check
	all = append(all, IdentityChecks()...)
	all = append(all, EmailChecks()...)
	all = append(all, CollaborationChecks()...)
	return all
}

// RunM365Scan executes all M365 security checks against the collected config.
func RunM365Scan(config *M365Config) *M365ScanResult {
	checks := AllM365Checks()

	var results []M365CheckResultRow
	categoryTotals := make(map[string]int)
	categoryPassed := make(map[string]int)
	categoryIncomplete := make(map[string]bool)

	for _, check := range checks {
		result := check.Run(config)

		status := "fail"
		if result.NotAssessed {
			status = "not_assessed"
		} else if result.Passed {
			status = "pass"
		}

		row := M365CheckResultRow{
			CheckID:        check.ID,
			Category:       check.Category,
			Title:          check.Title,
			Severity:       check.Severity,
			Status:         status,
			Evidence:       result.Evidence,
			Remediation:    check.Remediation,
			MITREAttackTID: check.MITREAttackTID,
			Details:        result.Details,
		}
		results = append(results, row)

		if result.NotAssessed {
			categoryIncomplete[check.Category] = true
			continue
		}
		categoryTotals[check.Category]++
		if result.Passed {
			categoryPassed[check.Category]++
		}
	}

	catScores := make(map[string]int)
	for cat, total := range categoryTotals {
		if total == 0 {
			catScores[cat] = 100
			continue
		}
		catScores[cat] = (categoryPassed[cat] * 100) / total
	}

	for cat := range categoryIncomplete {
		catScores[cat] = -1
	}
	passed := 0
	failed := 0
	notAssessed := 0
	for _, r := range results {
		if r.Status == "pass" {
			passed++
		} else if r.Status == "not_assessed" {
			notAssessed++
		} else {
			failed++
		}
	}

	tenantID, collectedAt := "", ""
	if config != nil {
		tenantID, collectedAt = config.TenantID, config.EvidenceCollectedAt
	}
	return &M365ScanResult{
		TenantID:            tenantID,
		EvidenceCollectedAt: collectedAt,
		OverallScore:        computeM365Score(results),
		CategoryScores:      catScores,
		Results:             results,
		TotalChecks:         len(results),
		PassedChecks:        passed,
		FailedChecks:        failed,
		NotAssessedChecks:   notAssessed,
	}
}

func computeM365Score(results []M365CheckResultRow) int {
	score := 100
	for _, r := range results {
		if r.Status == "not_assessed" {
			return -1
		}
		if r.Status == "fail" {
			switch r.Severity {
			case "critical":
				score -= 15
			case "high":
				score -= 10
			case "medium":
				score -= 5
			case "low":
				score -= 2
			}
		}
	}
	if score < 0 {
		score = 0
	}
	return score
}

// FormatScore returns a human-readable score label.
func FormatScore(score int) string {
	switch {
	case score < 0:
		return "not assessed (incomplete evidence)"
	case score >= 90:
		return fmt.Sprintf("%d/100 (Excellent)", score)
	case score >= 70:
		return fmt.Sprintf("%d/100 (Good)", score)
	case score >= 50:
		return fmt.Sprintf("%d/100 (Fair)", score)
	default:
		return fmt.Sprintf("%d/100 (Poor)", score)
	}
}

// Dataset names describe normalized evidence, not raw Graph endpoints. Offline
// importers must attest coverage explicitly; Graph collectors set only the
// datasets they actually normalize. A missing required dataset makes no claim.
var m365Requirements = map[string][]string{
	"MFA-001":   {"conditional_access"},
	"MFA-002":   {"security_defaults", "conditional_access"},
	"MFA-003":   {"conditional_access"},
	"IAM-001":   {"users", "directory_roles"},
	"IAM-002":   {"users", "directory_roles", "mfa_enforcement"},
	"IAM-003":   {"users", "conditional_access"},
	"IAM-004":   {"sspr"},
	"IAM-005":   {"conditional_access"},
	"EMAIL-001": {"dkim"}, "EMAIL-002": {"mail_flow"},
	"EMAIL-003": {"anti_phish"}, "EMAIL-004": {"safe_attachments"},
	"EMAIL-005": {"transport_rules"}, "EMAIL-006": {"audit_log"},
	"SHARE-001": {"sharepoint"}, "SHARE-002": {"sharepoint"},
	"TEAMS-001": {"teams"}, "TEAMS-002": {"teams"},
}

func withCollectionRequirements(checks []M365Check) []M365Check {
	for i := range checks {
		check := checks[i]
		checks[i].Run = func(config *M365Config) *M365CheckResult {
			required := m365Requirements[check.ID]
			if check.ID == "EMAIL-005" && config != nil && config.Collected["mail_flow"] {
				required = []string{"mail_flow"} // Existing normalized evidence contract.
			}
			if check.ID == "TEAMS-002" && config != nil && config.Collected["teams"] {
				for _, policy := range config.TeamsPolicies {
					if policy.AllowGuestAccess && !policy.GuestAccessRestricted && !config.Collected["conditional_access"] {
						return &M365CheckResult{NotAssessed: true, Evidence: "Teams guest access is enabled; complete conditional access evidence is required to assess restrictions"}
					}
				}
			}
			if check.ID == "MFA-002" && config != nil && config.Collected["security_defaults"] && config.SecurityDefaults.IsEnabled {
				required = []string{"security_defaults"}
			}
			if config == nil || len(required) == 0 {
				return &M365CheckResult{NotAssessed: true, Evidence: "required normalized evidence was not collected"}
			}
			for _, dataset := range required {
				if !config.Collected[dataset] {
					return &M365CheckResult{NotAssessed: true, Evidence: fmt.Sprintf("%s evidence was not collected or normalized", dataset)}
				}
			}
			return check.Run(config)
		}
	}
	return checks
}
