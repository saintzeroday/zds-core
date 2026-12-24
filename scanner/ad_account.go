package scanner

import (
	"fmt"
	"strings"
	"time"
)

// AccountChecks returns all account security checks.
func AccountChecks() []ADCheck {
	return []ADCheck{
		checkACCT001(),
		checkACCT002(),
		checkACCT003(),
		checkACCT004(),
		checkACCT005(),
		checkACCT006(),
		checkACCT007(),
		checkACCT008(),
	}
}

// ACCT-001: Kerberoastable accounts — users with SPNs set.
func checkACCT001() ADCheck {
	return ADCheck{
		ID:          "ACCT-001",
		Category:    "account_security",
		Title:       "Kerberoastable accounts",
		Description: "Users with Service Principal Names (SPNs) are vulnerable to Kerberoasting attacks where an attacker can request and offline-crack service tickets",
		Severity:    "high",
		MITREIDs:    []string{"T1558.003"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, u := range data.Users {
				if u.Enabled && len(u.SPNs) > 0 {
					found = append(found, fmt.Sprintf("%s (SPNs: %s)", u.SAMAccountName, strings.Join(u.SPNs, ", ")))
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no enabled users with SPNs found",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d kerberoastable account(s) found", len(found)),
				Remediation: "remove unnecessary SPNs from user accounts or use group managed service accounts (gMSA) with strong passwords",
				Details:     found,
			}, nil
		},
	}
}

// ACCT-002: AS-REP roastable accounts — users with pre-auth disabled.
func checkACCT002() ADCheck {
	return ADCheck{
		ID:          "ACCT-002",
		Category:    "account_security",
		Title:       "AS-REP roastable accounts",
		Description: "Users with Kerberos pre-authentication disabled are vulnerable to offline password cracking",
		Severity:    "high",
		MITREIDs:    []string{"T1558.004"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, u := range data.Users {
				if u.Enabled && u.PreAuthNotRequired {
					found = append(found, u.SAMAccountName)
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no enabled users with pre-auth disabled",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d AS-REP roastable account(s) found", len(found)),
				Remediation: "enable Kerberos pre-authentication for all user accounts",
				Details:     found,
			}, nil
		},
	}
}

// ACCT-003: Password never expires.
func checkACCT003() ADCheck {
	return ADCheck{
		ID:          "ACCT-003",
		Category:    "account_security",
		Title:       "Password never expires",
		Description: "User accounts with passwords that never expire increase the risk of credential compromise over time",
		Severity:    "medium",
		MITREIDs:    []string{"T1078"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, u := range data.Users {
				if u.Enabled && u.PasswordNeverExpires {
					found = append(found, u.SAMAccountName)
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no enabled users with password never expires",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d account(s) with password never expires", len(found)),
				Remediation: "configure password expiration policies or implement passwordless authentication",
				Details:     found,
			}, nil
		},
	}
}

// ACCT-004: Excessive admins — groups with AdminCount.
func checkACCT004() ADCheck {
	return ADCheck{
		ID:          "ACCT-004",
		Category:    "account_security",
		Title:       "Excessive privileged accounts",
		Description: "Too many accounts with administrative privileges increases attack surface",
		Severity:    "high",
		MITREIDs:    []string{"T1078.002"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, u := range data.Users {
				if u.Enabled && u.AdminCount {
					found = append(found, u.SAMAccountName)
				}
			}
			if len(found) <= 2 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: fmt.Sprintf("%d privileged account(s) found (threshold: >2)", len(found)),
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d privileged account(s) found (threshold: >2)", len(found)),
				Remediation: "reduce the number of privileged accounts and implement tiered administration",
				Details:     found,
			}, nil
		},
	}
}

// ACCT-005: Inactive accounts — enabled users not logged in 90+ days.
func checkACCT005() ADCheck {
	return ADCheck{
		ID:          "ACCT-005",
		Category:    "account_security",
		Title:       "Inactive accounts",
		Description: "Enabled accounts that have not logged in for 90+ days are potential targets for abuse",
		Severity:    "medium",
		MITREIDs:    []string{"T1078"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			cutoff := time.Now().AddDate(0, 0, -90)
			var found []string
			for _, u := range data.Users {
				if !u.Enabled {
					continue
				}
				lastLogon := filetimeToTime(u.LastLogon)
				if lastLogon.IsZero() || lastLogon.Before(cutoff) {
					found = append(found, u.SAMAccountName)
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no inactive enabled accounts found",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d inactive account(s) (no logon in 90+ days)", len(found)),
				Remediation: "disable or delete inactive accounts and implement an account review process",
				Details:     found,
			}, nil
		},
	}
}

// ACCT-006: Reversible encryption — users with this flag.
func checkACCT006() ADCheck {
	return ADCheck{
		ID:          "ACCT-006",
		Category:    "account_security",
		Title:       "Reversible encryption enabled",
		Description: "Accounts storing passwords with reversible encryption allow plaintext recovery",
		Severity:    "critical",
		MITREIDs:    []string{"T1003"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, u := range data.Users {
				if u.Enabled && u.ReversibleEncryption {
					found = append(found, u.SAMAccountName)
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no accounts with reversible encryption",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d account(s) with reversible encryption enabled", len(found)),
				Remediation: "disable 'store password using reversible encryption' and reset affected passwords",
				Details:     found,
			}, nil
		},
	}
}

// ACCT-007: Weak password policy.
func checkACCT007() ADCheck {
	return ADCheck{
		ID:          "ACCT-007",
		Category:    "account_security",
		Title:       "Weak password policy",
		Description: "Password policy does not meet minimum security requirements",
		Severity:    "high",
		MITREIDs:    []string{"T1110"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var issues []string
			if data.DomainPolicy.MinPasswordLength < 12 {
				issues = append(issues, fmt.Sprintf("minimum password length is %d (should be >= 12)", data.DomainPolicy.MinPasswordLength))
			}
			if !data.DomainPolicy.PasswordComplexity {
				issues = append(issues, "password complexity requirement is disabled")
			}
			if data.DomainPolicy.LockoutThreshold == 0 {
				issues = append(issues, "account lockout threshold is not configured")
			}
			if data.DomainPolicy.PasswordHistoryCount < 12 {
				issues = append(issues, fmt.Sprintf("password history is %d (should be >= 12)", data.DomainPolicy.PasswordHistoryCount))
			}
			if len(issues) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "password policy meets minimum requirements",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d password policy issue(s) found", len(issues)),
				Remediation: "strengthen domain password policy: minimum 12 characters, enable complexity, configure lockout threshold, enforce password history",
				Details:     issues,
			}, nil
		},
	}
}

// ACCT-008: Default admin enabled — built-in Administrator (RID 500).
func checkACCT008() ADCheck {
	return ADCheck{
		ID:          "ACCT-008",
		Category:    "account_security",
		Title:       "Default administrator account enabled",
		Description: "The built-in Administrator account (RID 500) is a well-known target",
		Severity:    "medium",
		MITREIDs:    []string{"T1078.001"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			for _, u := range data.Users {
				// RID 500 is identified by SAMAccountName ending with $
				// or having the well-known SID suffix -500
				if !u.Enabled {
					continue
				}
				if strings.EqualFold(u.SAMAccountName, "Administrator") {
					return &ADCheckResult{
						Status:      "fail",
						Evidence:    "built-in Administrator account is enabled",
						Remediation: "disable the built-in Administrator account and use named admin accounts with individual accountability",
						Details:     []string{u.SAMAccountName},
					}, nil
				}
			}
			return &ADCheckResult{
				Status:  "pass",
				Evidence: "built-in Administrator account is disabled or renamed",
			}, nil
		},
	}
}
