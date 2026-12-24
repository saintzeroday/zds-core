package cloud

import "fmt"

// IdentityChecks returns all identity and access management checks.
func IdentityChecks() []M365Check {
	return withCollectionRequirements([]M365Check{
		checkMFA001(),
		checkMFA002(),
		checkMFA003(),
		checkIAM001(),
		checkIAM002(),
		checkIAM003(),
		checkIAM004(),
		checkIAM005(),
	})
}

// MFA-001: MFA not enforced for all users via conditional access.
func checkMFA001() M365Check {
	return M365Check{
		ID:             "MFA-001",
		Category:       "identity",
		Title:          "MFA not enforced for all users",
		Severity:       "critical",
		Description:    "No conditional access policy enforces MFA for all users",
		Remediation:    "create a conditional access policy requiring MFA for all users and all cloud applications",
		MITREAttackTID: "T1078",
		Run: func(config *M365Config) *M365CheckResult {
			for _, p := range config.ConditionalAccessPolicies {
				if p.State != "enabled" {
					continue
				}
				if p.RequireMFA && broadPolicy(p) && allClients(p) {
					return &M365CheckResult{
						Passed:   true,
						Evidence: fmt.Sprintf("policy %q enforces MFA for all users", p.DisplayName),
					}
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: "no conditional access policy enforces MFA for all users",
			}
		},
	}
}

// MFA-002: Security defaults disabled.
func checkMFA002() M365Check {
	return M365Check{
		ID:             "MFA-002",
		Category:       "identity",
		Title:          "Security defaults disabled",
		Severity:       "high",
		Description:    "Azure AD security defaults are not enabled",
		Remediation:    "enable security defaults in Azure AD or use equivalent conditional access policies",
		MITREAttackTID: "T1078",
		Run: func(config *M365Config) *M365CheckResult {
			if config.SecurityDefaults.IsEnabled {
				return &M365CheckResult{
					Passed:   true,
					Evidence: "security defaults are enabled",
				}
			}
			// Security defaults can be disabled if CA policies are in use
			hasMFAPolicy := false
			for _, p := range config.ConditionalAccessPolicies {
				if p.State == "enabled" && p.RequireMFA && broadPolicy(p) && allClients(p) {
					hasMFAPolicy = true
					break
				}
			}
			if hasMFAPolicy {
				return &M365CheckResult{
					Passed:   true,
					Evidence: "security defaults disabled; conditional access requires MFA for all users and applications (other security-default protections not assessed)",
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: "security defaults are disabled and no conditional access MFA policies found",
			}
		},
	}
}

// MFA-003: Legacy authentication not blocked.
func checkMFA003() M365Check {
	return M365Check{
		ID:             "MFA-003",
		Category:       "identity",
		Title:          "Legacy authentication not blocked",
		Severity:       "high",
		Description:    "Legacy authentication protocols (POP3, IMAP, SMTP) bypass MFA",
		Remediation:    "create a conditional access policy to block legacy authentication protocols",
		MITREAttackTID: "T1078.004",
		Run: func(config *M365Config) *M365CheckResult {
			for _, p := range config.ConditionalAccessPolicies {
				if p.State == "enabled" && p.BlockLegacyAuth {
					return &M365CheckResult{
						Passed:   true,
						Evidence: fmt.Sprintf("policy %q blocks legacy authentication", p.DisplayName),
					}
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: "no conditional access policy blocks legacy authentication",
			}
		},
	}
}

// IAM-001: More than 5 global admins.
func checkIAM001() M365Check {
	return M365Check{
		ID:             "IAM-001",
		Category:       "identity",
		Title:          "Excessive global administrators",
		Severity:       "high",
		Description:    "More than 5 global admin accounts increases attack surface",
		Remediation:    "reduce global admin count to 5 or fewer and use least-privilege role assignments",
		MITREAttackTID: "T1078.004",
		Run: func(config *M365Config) *M365CheckResult {
			count := 0
			var admins []string
			for _, u := range config.Users {
				if u.IsGlobalAdmin && u.AccountEnabled {
					count++
					admins = append(admins, u.UserPrincipalName)
				}
			}
			if count <= 5 {
				return &M365CheckResult{
					Passed:   true,
					Evidence: fmt.Sprintf("%d global admin(s) found (threshold: <=5)", count),
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: fmt.Sprintf("%d global admin(s) found (threshold: <=5)", count),
				Details:  fmt.Sprintf("admins: %v", admins),
			}
		},
	}
}

// IAM-002: Global admin accounts without MFA.
func checkIAM002() M365Check {
	return M365Check{
		ID:             "IAM-002",
		Category:       "identity",
		Title:          "Global admins without MFA",
		Severity:       "critical",
		Description:    "Global admin accounts without MFA are high-value targets",
		Remediation:    "enable MFA for all global admin accounts immediately",
		MITREAttackTID: "T1078.004",
		Run: func(config *M365Config) *M365CheckResult {
			var noMFA []string
			for _, u := range config.Users {
				if u.IsGlobalAdmin && u.AccountEnabled && !u.MFAEnabled {
					noMFA = append(noMFA, u.UserPrincipalName)
				}
			}
			if len(noMFA) == 0 {
				return &M365CheckResult{
					Passed:   true,
					Evidence: "all global admins have MFA enabled",
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: fmt.Sprintf("%d global admin(s) without MFA", len(noMFA)),
				Details:  fmt.Sprintf("accounts: %v", noMFA),
			}
		},
	}
}

// IAM-003: Guest user access not restricted.
func checkIAM003() M365Check {
	return M365Check{
		ID:             "IAM-003",
		Category:       "identity",
		Title:          "Guest user access not restricted",
		Severity:       "medium",
		Description:    "Guest users have unrestricted access to the tenant",
		Remediation:    "restrict guest user permissions and review guest access regularly",
		MITREAttackTID: "T1078.004",
		Run: func(config *M365Config) *M365CheckResult {
			guestCount := 0
			for _, u := range config.Users {
				if u.UserType == "Guest" && u.AccountEnabled {
					guestCount++
				}
			}
			if guestCount == 0 {
				return &M365CheckResult{
					Passed:   true,
					Evidence: "no active guest users found",
				}
			}
			// Check if there's a CA policy restricting guest access
			for _, p := range config.ConditionalAccessPolicies {
				if p.State == "enabled" && broadResources(p) && allClients(p) && (p.RequireMFA || p.RequireCompliantDevice || p.BlocksAccess) {
					for _, u := range p.IncludeUsers {
						if u == "GuestsOrExternalUsers" || u == "All" {
							return &M365CheckResult{
								Passed:   true,
								Evidence: fmt.Sprintf("%d guest user(s) found but conditional access policy restricts access", guestCount),
							}
						}
					}
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: fmt.Sprintf("%d unrestricted guest user(s) found", guestCount),
			}
		},
	}
}

// IAM-004: Self-service password reset not configured.
func checkIAM004() M365Check {
	return M365Check{
		ID:             "IAM-004",
		Category:       "identity",
		Title:          "Self-service password reset not configured",
		Severity:       "medium",
		Description:    "SSPR not enabled increases helpdesk burden and delays password resets",
		Remediation:    "enable self-service password reset for all users with MFA verification",
		MITREAttackTID: "T1078",
		Run: func(config *M365Config) *M365CheckResult {
			if config.SSPREnabled {
				return &M365CheckResult{
					Passed:   true,
					Evidence: "self-service password reset policy permits all assessed active members (registration readiness not assessed)",
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: "self-service password reset policy does not permit every assessed active member",
			}
		},
	}
}

// IAM-005: No conditional access policy requiring compliant devices.
func checkIAM005() M365Check {
	return M365Check{
		ID:             "IAM-005",
		Category:       "identity",
		Title:          "No compliant device requirement",
		Severity:       "medium",
		Description:    "No conditional access policy requires device compliance",
		Remediation:    "create a conditional access policy requiring device compliance for access to corporate resources",
		MITREAttackTID: "T1078",
		Run: func(config *M365Config) *M365CheckResult {
			unresolved := false
			for _, p := range config.ConditionalAccessPolicies {
				if p.State == "enabled" && p.RequireCompliantDevice {
					if p.ScopeLimited || len(p.ExcludeUsers) > 0 || len(p.ExcludeGroups) > 0 || len(p.ExcludeRoles) > 0 || len(p.ExcludeApplications) > 0 {
						unresolved = true
						continue
					}
					hasUsers, hasApps := false, false
					for _, target := range p.IncludeUsers {
						hasUsers = hasUsers || (target != "" && target != "None")
					}
					for _, target := range p.IncludeApplications {
						hasApps = hasApps || (target != "" && target != "None")
					}
					if !hasUsers || !hasApps {
						unresolved = unresolved || len(p.IncludeRoles) > 0
						continue
					}
					return &M365CheckResult{
						Passed:   true,
						Evidence: fmt.Sprintf("policy %q requires compliant devices for configured user and resource targets (effective sign-in coverage not assessed)", p.DisplayName),
					}
				}
			}
			if unresolved {
				return &M365CheckResult{NotAssessed: true, Evidence: "compliant-device policy exists but its targeting or exclusions require additional scope evidence"}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: "no conditional access policy requires device compliance",
			}
		},
	}
}

// containsAll checks if the user list targets all users.
func containsAll(users []string) bool {
	for _, u := range users {
		if u == "All" || u == "all" {
			return true
		}
	}
	return false
}

// containsAllApps checks if the app list targets all applications.
func containsAllApps(apps []string) bool {
	for _, a := range apps {
		if a == "All" || a == "all" {
			return true
		}
	}
	return false
}
