package cloud

import "fmt"

// CollaborationChecks returns all collaboration security checks.
func CollaborationChecks() []M365Check {
	return withCollectionRequirements([]M365Check{
		checkSHARE001(),
		checkSHARE002(),
		checkTEAMS001(),
		checkTEAMS002(),
	})
}

// SHARE-001: External sharing enabled on SharePoint.
func checkSHARE001() M365Check {
	return M365Check{
		ID:             "SHARE-001",
		Category:       "collaboration",
		Title:          "External sharing enabled on SharePoint",
		Severity:       "medium",
		Description:    "SharePoint sites allow external sharing which can expose sensitive data",
		Remediation:    "restrict external sharing to specific domains or disable for sensitive sites",
		MITREAttackTID: "T1567",
		Run: func(config *M365Config) *M365CheckResult {
			var shared []string
			for _, p := range config.SharingPolicies {
				if p.ExternalSharingEnabled {
					label := p.SiteURL
					if label == "" {
						label = "tenant-wide"
					}
					shared = append(shared, label)
				}
			}
			if len(shared) == 0 {
				return &M365CheckResult{
					Passed:   true,
					Evidence: "external sharing is disabled on all SharePoint sites",
				}
			}
			for _, scope := range shared {
				if scope == "tenant-wide" {
					return &M365CheckResult{Passed: false, Evidence: "tenant SharePoint settings permit external sharing", Details: "tenant setting assessed; individual sites were not enumerated"}
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: fmt.Sprintf("external sharing enabled on %d site(s)", len(shared)),
				Details:  fmt.Sprintf("sites: %v", shared),
			}
		},
	}
}

// SHARE-002: Anonymous sharing links allowed.
func checkSHARE002() M365Check {
	return M365Check{
		ID:             "SHARE-002",
		Category:       "collaboration",
		Title:          "Anonymous sharing links allowed",
		Severity:       "high",
		Description:    "SharePoint allows anonymous (anyone) sharing links",
		Remediation:    "disable anonymous sharing links and require authentication for shared content",
		MITREAttackTID: "T1567",
		Run: func(config *M365Config) *M365CheckResult {
			for _, p := range config.SharingPolicies {
				if p.AnonymousLinksAllowed {
					return &M365CheckResult{
						Passed:   false,
						Evidence: "anonymous sharing links are allowed",
					}
				}
			}
			return &M365CheckResult{
				Passed:   true,
				Evidence: "anonymous sharing links are disabled",
			}
		},
	}
}

// TEAMS-001: External access enabled in Teams.
func checkTEAMS001() M365Check {
	return M365Check{
		ID:             "TEAMS-001",
		Category:       "collaboration",
		Title:          "External access enabled in Teams",
		Severity:       "medium",
		Description:    "Microsoft Teams allows communication with external organizations",
		Remediation:    "restrict external access to specific trusted domains or disable if not needed",
		MITREAttackTID: "T1566",
		Run: func(config *M365Config) *M365CheckResult {
			for _, p := range config.TeamsPolicies {
				if p.AllowExternalAccess {
					return &M365CheckResult{
						Passed:   false,
						Evidence: "external access is enabled in Teams",
					}
				}
			}
			return &M365CheckResult{
				Passed:   true,
				Evidence: "external access is disabled in Teams",
			}
		},
	}
}

// TEAMS-002: Guest access enabled in Teams without restrictions.
func checkTEAMS002() M365Check {
	return M365Check{
		ID:             "TEAMS-002",
		Category:       "collaboration",
		Title:          "Guest access enabled without restrictions",
		Severity:       "medium",
		Description:    "Teams guest access is enabled without additional restrictions",
		Remediation:    "restrict guest access with conditional access policies or disable if not needed",
		MITREAttackTID: "T1566",
		Run: func(config *M365Config) *M365CheckResult {
			for _, p := range config.TeamsPolicies {
				if p.AllowGuestAccess && !p.GuestAccessRestricted {
					return &M365CheckResult{
						Passed:   false,
						Evidence: "guest access is enabled in Teams without restrictions",
					}
				}
			}
			return &M365CheckResult{
				Passed:   true,
				Evidence: "guest access is either disabled or properly restricted in Teams",
			}
		},
	}
}
