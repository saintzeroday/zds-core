package scanner

import (
	"fmt"
	"strings"
)

// DelegationChecks returns all delegation security checks.
func DelegationChecks() []ADCheck {
	return []ADCheck{
		checkDELEG001(),
		checkDELEG002(),
		checkDELEG003(),
		checkDELEG004(),
	}
}

// DELEG-001: Unconstrained delegation (delegation category view).
func checkDELEG001() ADCheck {
	return ADCheck{
		ID:          "DELEG-001",
		Category:    "delegation",
		Title:       "Unconstrained delegation",
		Description: "Computers with unconstrained delegation can impersonate any user to any service",
		Severity:    "critical",
		MITREIDs:    []string{"T1558"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, c := range data.Computers {
				if c.Enabled && c.UnconstrainedDeleg && !c.IsDomainController {
					found = append(found, c.SAMAccountName)
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no non-DC computers with unconstrained delegation",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d computer(s) with unconstrained delegation", len(found)),
				Remediation: "replace unconstrained delegation with constrained delegation or resource-based constrained delegation (RBCD)",
				Details:     found,
			}, nil
		},
	}
}

// DELEG-002: RBCD abuse vectors.
func checkDELEG002() ADCheck {
	return ADCheck{
		ID:          "DELEG-002",
		Category:    "delegation",
		Title:       "Resource-based constrained delegation configured",
		Description: "Computers with msDS-AllowedToActOnBehalfOfOtherIdentity may be abused for privilege escalation",
		Severity:    "high",
		MITREIDs:    []string{"T1550"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, c := range data.Computers {
				if c.Enabled && len(c.RBCD) > 0 {
					found = append(found, fmt.Sprintf("%s (delegates: %d)", c.SAMAccountName, len(c.RBCD)))
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no computers with RBCD configured",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d computer(s) with RBCD configured", len(found)),
				Remediation: "audit msDS-AllowedToActOnBehalfOfOtherIdentity entries and remove unnecessary delegations",
				Details:     found,
			}, nil
		},
	}
}

// DELEG-003: AdminSDHolder modifications.
func checkDELEG003() ADCheck {
	return ADCheck{
		ID:          "DELEG-003",
		Category:    "delegation",
		Title:       "AdminSDHolder ACL modifications",
		Description: "Non-default entries in the AdminSDHolder ACL propagate to all protected accounts",
		Severity:    "critical",
		MITREIDs:    []string{"T1484"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			// Default AdminSDHolder has limited ACEs; flag any beyond a baseline count
			if len(data.AdminSDHolderACL) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no AdminSDHolder ACL data collected or no modifications detected",
				}, nil
			}

			var suspicious []string
			// Default principals that should have ACEs on AdminSDHolder
			defaults := map[string]bool{
				"domain admins":       true,
				"enterprise admins":   true,
				"system":              true,
				"administrators":      true,
				"account operators":   true,
				"server operators":    true,
				"print operators":     true,
				"backup operators":    true,
			}

			for _, ace := range data.AdminSDHolderACL {
				lower := strings.ToLower(ace.Principal)
				if !defaults[lower] {
					suspicious = append(suspicious, fmt.Sprintf("%s (access mask: 0x%x)", ace.Principal, ace.AccessMask))
				}
			}

			if len(suspicious) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "AdminSDHolder ACL contains only default entries",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d non-default AdminSDHolder ACL entrie(s) found", len(suspicious)),
				Remediation: "remove non-default ACEs from the AdminSDHolder object to prevent unauthorized privilege persistence",
				Details:     suspicious,
			}, nil
		},
	}
}

// DELEG-004: DCSync-capable accounts.
func checkDELEG004() ADCheck {
	return ADCheck{
		ID:          "DELEG-004",
		Category:    "delegation",
		Title:       "DCSync-capable accounts",
		Description: "Non-default accounts with Replicating Directory Changes permissions can perform DCSync attacks",
		Severity:    "critical",
		MITREIDs:    []string{"T1003.006"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			// DS-Replication-Get-Changes: 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2
			// DS-Replication-Get-Changes-All: 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2
			const dsReplGetChanges = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
			const dsReplGetChangesAll = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"

			defaults := map[string]bool{
				"domain controllers":        true,
				"enterprise domain controllers": true,
				"administrators":            true,
				"enterprise admins":         true,
				"domain admins":             true,
			}

			var found []string
			for _, ace := range data.AdminSDHolderACL {
				if ace.ObjectType == dsReplGetChanges || ace.ObjectType == dsReplGetChangesAll {
					lower := strings.ToLower(ace.Principal)
					if !defaults[lower] {
						found = append(found, fmt.Sprintf("%s (object type: %s)", ace.Principal, ace.ObjectType))
					}
				}
			}

			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no non-default accounts with DCSync permissions",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d non-default account(s) with DCSync permissions", len(found)),
				Remediation: "remove Replicating Directory Changes permissions from non-default accounts",
				Details:     found,
			}, nil
		},
	}
}

