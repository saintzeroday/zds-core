package cloud

import "fmt"

// EmailChecks returns all email security checks.
func EmailChecks() []M365Check {
	return withCollectionRequirements([]M365Check{
		checkEMAIL001(),
		checkEMAIL002(),
		checkEMAIL003(),
		checkEMAIL004(),
		checkEMAIL005(),
		checkEMAIL006(),
	})
}

// EMAIL-001: DKIM not enabled for all domains.
func checkEMAIL001() M365Check {
	return M365Check{
		ID:             "EMAIL-001",
		Category:       "email",
		Title:          "DKIM not enabled for all domains",
		Severity:       "high",
		Description:    "DKIM signing is not enabled for one or more domains",
		Remediation:    "enable DKIM signing for all domains in Exchange Online",
		MITREAttackTID: "T1566",
		Run: func(config *M365Config) *M365CheckResult {
			if len(config.DKIMConfigs) == 0 {
				return &M365CheckResult{
					Passed:   false,
					Evidence: "no DKIM configurations found",
				}
			}
			var disabled []string
			for _, d := range config.DKIMConfigs {
				if !d.Enabled {
					disabled = append(disabled, d.Domain)
				}
			}
			if len(disabled) == 0 {
				return &M365CheckResult{
					Passed:   true,
					Evidence: fmt.Sprintf("DKIM enabled for all %d domain(s)", len(config.DKIMConfigs)),
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: fmt.Sprintf("DKIM disabled for %d domain(s)", len(disabled)),
				Details:  fmt.Sprintf("domains: %v", disabled),
			}
		},
	}
}

// EMAIL-002: External email forwarding allowed.
func checkEMAIL002() M365Check {
	return M365Check{
		ID:             "EMAIL-002",
		Category:       "email",
		Title:          "External email forwarding allowed",
		Severity:       "high",
		Description:    "Mail flow rules allow external email forwarding which can exfiltrate data",
		Remediation:    "disable external email forwarding or restrict to approved addresses only",
		MITREAttackTID: "T1114.003",
		Run: func(config *M365Config) *M365CheckResult {
			var forwarding []string
			for _, r := range config.MailFlowRules {
				if r.State == "Enabled" && r.AllowExternalForward {
					forwarding = append(forwarding, r.Name)
				}
			}
			if len(forwarding) == 0 {
				return &M365CheckResult{
					Passed:   true,
					Evidence: "no enforced transport rules redirect to external recipients (mailbox and outbound-policy forwarding not assessed)",
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: fmt.Sprintf("%d mail flow rule(s) allow external forwarding", len(forwarding)),
				Details:  fmt.Sprintf("rules: %v", forwarding),
			}
		},
	}
}

// EMAIL-003: Anti-phishing policy not configured.
func checkEMAIL003() M365Check {
	return M365Check{
		ID:             "EMAIL-003",
		Category:       "email",
		Title:          "Anti-phishing policy not configured",
		Severity:       "high",
		Description:    "No anti-phishing policy is configured or enabled",
		Remediation:    "configure and enable anti-phishing policies with impersonation protection",
		MITREAttackTID: "T1566.002",
		Run: func(config *M365Config) *M365CheckResult {
			for _, p := range config.AntiPhishPolicies {
				if p.Enabled && p.ImpersonationProtection {
					return &M365CheckResult{
						Passed:   true,
						Evidence: fmt.Sprintf("anti-phishing policy %q is enabled with impersonation protection (recipient coverage not assessed)", p.Name),
					}
				}
			}
			if len(config.AntiPhishPolicies) == 0 {
				return &M365CheckResult{
					Passed:   false,
					Evidence: "no anti-phishing policies configured",
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: "anti-phishing policies exist but none have impersonation protection enabled",
			}
		},
	}
}

// EMAIL-004: Safe attachments not enabled.
func checkEMAIL004() M365Check {
	return M365Check{
		ID:             "EMAIL-004",
		Category:       "email",
		Title:          "Safe attachments not enabled",
		Severity:       "high",
		Description:    "Microsoft Defender safe attachments is not enabled",
		Remediation:    "enable safe attachments policy in Microsoft Defender for Office 365",
		MITREAttackTID: "T1566.001",
		Run: func(config *M365Config) *M365CheckResult {
			if config.SafeAttachmentsEnabled {
				return &M365CheckResult{
					Passed:   true,
					Evidence: "an enabled safe attachments policy and rule enforce a protective action (recipient coverage not assessed)",
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: "safe attachments is not enabled",
			}
		},
	}
}

// EMAIL-005: Mail flow rules bypassing spam filter.
func checkEMAIL005() M365Check {
	return M365Check{
		ID:             "EMAIL-005",
		Category:       "email",
		Title:          "Mail flow rules bypass spam filter",
		Severity:       "medium",
		Description:    "Mail flow rules that bypass spam filtering increase phishing risk",
		Remediation:    "review and remove mail flow rules that bypass spam filtering",
		MITREAttackTID: "T1566",
		Run: func(config *M365Config) *M365CheckResult {
			var bypassing []string
			for _, r := range config.MailFlowRules {
				if r.State == "Enabled" && r.BypassSpamFilter {
					bypassing = append(bypassing, r.Name)
				}
			}
			if len(bypassing) == 0 {
				return &M365CheckResult{
					Passed:   true,
					Evidence: "no mail flow rules bypass spam filtering",
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: fmt.Sprintf("%d mail flow rule(s) bypass spam filtering", len(bypassing)),
				Details:  fmt.Sprintf("rules: %v", bypassing),
			}
		},
	}
}

// EMAIL-006: Audit logging not enabled.
func checkEMAIL006() M365Check {
	return M365Check{
		ID:             "EMAIL-006",
		Category:       "email",
		Title:          "Audit logging not enabled",
		Severity:       "high",
		Description:    "Unified audit logging is not enabled for the tenant",
		Remediation:    "enable unified audit logging in the Microsoft 365 compliance center",
		MITREAttackTID: "T1562.008",
		Run: func(config *M365Config) *M365CheckResult {
			if config.AuditLogEnabled {
				return &M365CheckResult{
					Passed:   true,
					Evidence: "unified audit logging is enabled",
				}
			}
			return &M365CheckResult{
				Passed:   false,
				Evidence: "unified audit logging is not enabled",
			}
		},
	}
}
