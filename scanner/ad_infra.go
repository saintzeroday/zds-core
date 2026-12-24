package scanner

import (
	"fmt"
	"strings"
)

// InfraChecks returns all infrastructure security checks.
func InfraChecks() []ADCheck {
	return []ADCheck{
		checkINFRA001(),
		checkINFRA002(),
		checkINFRA003(),
		checkINFRA004(),
		checkINFRA005(),
		checkINFRA006(),
	}
}

// INFRA-001: Tombstone lifetime too short.
func checkINFRA001() ADCheck {
	return ADCheck{
		ID:          "INFRA-001",
		Category:    "infrastructure",
		Title:       "Tombstone lifetime",
		Description: "A short tombstone lifetime reduces the window for recovering deleted objects and detecting changes",
		Severity:    "medium",
		MITREIDs:    nil,
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			if data.DomainPolicy.TombstoneLifetime == 0 {
				return &ADCheckResult{
					Status:  "warning",
					Evidence: "tombstone lifetime not available",
				}, nil
			}
			if data.DomainPolicy.TombstoneLifetime >= 180 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: fmt.Sprintf("tombstone lifetime is %d days (threshold: >= 180)", data.DomainPolicy.TombstoneLifetime),
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("tombstone lifetime is %d days (threshold: >= 180)", data.DomainPolicy.TombstoneLifetime),
				Remediation: "increase the tombstone lifetime to at least 180 days to allow proper AD recovery and forensic analysis",
			}, nil
		},
	}
}

// INFRA-002: LDAP signing not required.
func checkINFRA002() ADCheck {
	return ADCheck{
		ID:          "INFRA-002",
		Category:    "infrastructure",
		Title:       "LDAP signing not required",
		Description: "Without required LDAP signing, LDAP traffic is vulnerable to man-in-the-middle attacks",
		Severity:    "high",
		MITREIDs:    []string{"T1557"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			if data.DomainPolicy.LDAPSigningRequired {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "LDAP signing is required",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    "LDAP signing is not required",
				Remediation: "enable LDAP signing requirement via Group Policy: Domain controller: LDAP server signing requirements = Require signing",
			}, nil
		},
	}
}

// INFRA-003: LDAP channel binding disabled.
func checkINFRA003() ADCheck {
	return ADCheck{
		ID:          "INFRA-003",
		Category:    "infrastructure",
		Title:       "LDAP channel binding disabled",
		Description: "Without LDAP channel binding, LDAPS connections are vulnerable to relay attacks",
		Severity:    "high",
		MITREIDs:    []string{"T1557"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			if data.DomainPolicy.ChannelBindingEnabled {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "LDAP channel binding is enabled",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    "LDAP channel binding is not enabled",
				Remediation: "enable LDAP channel binding via registry: HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters\\LdapEnforceChannelBinding = 2",
			}, nil
		},
	}
}

// INFRA-004: SMBv1 on DCs.
func checkINFRA004() ADCheck {
	return ADCheck{
		ID:          "INFRA-004",
		Category:    "infrastructure",
		Title:       "SMBv1 on domain controllers",
		Description: "SMBv1 on domain controllers is vulnerable to EternalBlue and other exploits",
		Severity:    "critical",
		MITREIDs:    []string{"T1210"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			seen := make(map[string]bool)
			var found []string
			for _, c := range data.Computers {
				if !c.IsDomainController || !c.Enabled {
					continue
				}
				for _, spn := range c.SPNs {
					if strings.Contains(strings.ToLower(spn), "smbv1") {
						seen[c.SAMAccountName] = true
						found = append(found, c.SAMAccountName)
						break
					}
				}
			}
			// Also check OS version for older systems known to have SMBv1
			for _, c := range data.Computers {
				if !c.IsDomainController || !c.Enabled {
					continue
				}
				os := strings.ToLower(c.OperatingSystem)
				if strings.Contains(os, "2008") || strings.Contains(os, "2003") {
					if !seen[c.SAMAccountName] {
						seen[c.SAMAccountName] = true
						found = append(found, fmt.Sprintf("%s (%s)", c.SAMAccountName, c.OperatingSystem))
					}
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no SMBv1 indicators detected on domain controllers",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d domain controller(s) with potential SMBv1", len(found)),
				Remediation: "disable SMBv1 on all domain controllers: Set-SmbServerConfiguration -EnableSMB1Protocol $false",
				Details:     found,
			}, nil
		},
	}
}

// INFRA-005: Print spooler on DCs.
func checkINFRA005() ADCheck {
	return ADCheck{
		ID:          "INFRA-005",
		Category:    "infrastructure",
		Title:       "Print spooler on domain controllers",
		Description: "Print spooler on DCs enables PrintNightmare and coerced authentication attacks",
		Severity:    "high",
		MITREIDs:    []string{"T1547"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, c := range data.Computers {
				if !c.IsDomainController || !c.Enabled {
					continue
				}
				for _, spn := range c.SPNs {
					if strings.HasPrefix(strings.ToLower(spn), "print/") ||
						strings.Contains(strings.ToLower(spn), "spooler") {
						found = append(found, c.SAMAccountName)
						break
					}
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no print spooler SPNs detected on domain controllers",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d domain controller(s) with print spooler SPN", len(found)),
				Remediation: "disable the print spooler service on all domain controllers: Stop-Service Spooler; Set-Service Spooler -StartupType Disabled",
				Details:     found,
			}, nil
		},
	}
}

// INFRA-006: Null session / anonymous access.
func checkINFRA006() ADCheck {
	return ADCheck{
		ID:          "INFRA-006",
		Category:    "infrastructure",
		Title:       "Anonymous access configured",
		Description: "Anonymous/null session access allows unauthenticated enumeration of domain objects",
		Severity:    "high",
		MITREIDs:    []string{"T1087"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			if !data.DomainPolicy.AnonymousAccess {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "anonymous access is not configured",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    "anonymous/null session access is configured",
				Remediation: "restrict anonymous access via Group Policy: Network access: Restrict anonymous access to Named Pipes and Shares = Enabled",
			}, nil
		},
	}
}
