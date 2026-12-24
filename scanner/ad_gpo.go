package scanner

import (
	"fmt"
	"strings"
)

// GPOChecks returns all GPO security checks.
func GPOChecks() []ADCheck {
	return []ADCheck{
		checkGPO001(),
		checkGPO002(),
		checkGPO003(),
		checkGPO004(),
	}
}

// GPO-001: Autologon credentials in GPOs.
func checkGPO001() ADCheck {
	return ADCheck{
		ID:          "GPO-001",
		Category:    "gpo",
		Title:       "Autologon credentials in GPO",
		Description: "Registry autologon keys (DefaultPassword) in GPOs expose credentials in SYSVOL",
		Severity:    "critical",
		MITREIDs:    []string{"T1552.001"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, gpo := range data.GPOs {
				lower := strings.ToLower(gpo.Extensions)
				if strings.Contains(lower, "defaultpassword") ||
					strings.Contains(lower, "autoadminlogon") {
					found = append(found, fmt.Sprintf("%s (%s)", gpo.DisplayName, gpo.GpcFileSysPath))
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no autologon credentials detected in GPO data",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d GPO(s) with potential autologon credentials", len(found)),
				Remediation: "remove autologon registry settings from GPOs and use LAPS or certificate-based authentication",
				Details:     found,
			}, nil
		},
	}
}

// GPO-002: Passwords in SYSVOL (cpassword).
func checkGPO002() ADCheck {
	return ADCheck{
		ID:          "GPO-002",
		Category:    "gpo",
		Title:       "Passwords in SYSVOL (GPP)",
		Description: "Group Policy Preferences may contain cpassword values that are trivially decryptable",
		Severity:    "critical",
		MITREIDs:    []string{"T1552.006"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, gpo := range data.GPOs {
				lower := strings.ToLower(gpo.Extensions)
				if strings.Contains(lower, "cpassword") {
					found = append(found, fmt.Sprintf("%s (%s)", gpo.DisplayName, gpo.GpcFileSysPath))
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no cpassword patterns detected in GPO data",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d GPO(s) with potential cpassword values", len(found)),
				Remediation: "delete GPP XML files containing cpassword from SYSVOL and rotate affected credentials (MS14-025)",
				Details:     found,
			}, nil
		},
	}
}

// GPO-003: Weak audit policy.
func checkGPO003() ADCheck {
	return ADCheck{
		ID:          "GPO-003",
		Category:    "gpo",
		Title:       "Weak audit policy",
		Description: "Audit policy not configured reduces ability to detect attacks",
		Severity:    "medium",
		MITREIDs:    []string{"T1562.002"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			// Check if any GPO has audit policy extensions
			hasAudit := false
			for _, gpo := range data.GPOs {
				lower := strings.ToLower(gpo.Extensions)
				if strings.Contains(lower, "audit") ||
					strings.Contains(lower, "{f312195e-3d9d-447a-a3f5-08dffa24735e}") { // audit policy extension GUID
					hasAudit = true
					break
				}
			}
			if hasAudit {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "audit policy configuration detected in GPOs",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    "no audit policy configuration detected in GPOs",
				Remediation: "configure advanced audit policy to log account logon, logon/logoff, object access, privilege use, and system events",
			}, nil
		},
	}
}

// GPO-004: LAPS not deployed.
func checkGPO004() ADCheck {
	return ADCheck{
		ID:          "GPO-004",
		Category:    "gpo",
		Title:       "LAPS not deployed",
		Description: "Local Administrator Password Solution (LAPS) not detected means local admin passwords may be shared",
		Severity:    "high",
		MITREIDs:    []string{"T1078.003"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			// Check for LAPS schema attributes (ms-Mcs-AdmPwd or ms-LAPS-Password)
			// by looking at computer attributes
			for _, c := range data.Computers {
				for _, spn := range c.SPNs {
					if strings.Contains(strings.ToLower(spn), "laps") {
						return &ADCheckResult{
							Status:  "pass",
							Evidence: "LAPS deployment indicators detected",
						}, nil
					}
				}
			}
			// Also check GPO extensions
			for _, gpo := range data.GPOs {
				lower := strings.ToLower(gpo.Extensions)
				if strings.Contains(lower, "laps") ||
					strings.Contains(lower, "ms-mcs-admpwd") ||
					strings.Contains(lower, "ms-laps") {
					return &ADCheckResult{
						Status:  "pass",
						Evidence: "LAPS configuration detected in GPO data",
					}, nil
				}
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    "no LAPS deployment detected",
				Remediation: "deploy Microsoft LAPS (or Windows LAPS) to manage local administrator passwords on all domain-joined computers",
			}, nil
		},
	}
}
