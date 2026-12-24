package scanner

import (
	"fmt"
	"strings"
	"time"
)

// KerberosChecks returns all Kerberos security checks.
func KerberosChecks() []ADCheck {
	return []ADCheck{
		checkKERB002(),
		checkKERB003(),
		checkKERB004(),
		checkKERB005(),
		checkKERB006(),
	}
}

// KERB-002: DES-only encryption types.
func checkKERB002() ADCheck {
	return ADCheck{
		ID:          "KERB-002",
		Category:    "kerberos",
		Title:       "DES encryption enabled",
		Description: "Accounts configured to use DES encryption are vulnerable to offline cracking",
		Severity:    "high",
		MITREIDs:    []string{"T1558"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			// DES encryption types: 1 = DES_CBC_CRC, 2 = DES_CBC_MD5
			const desMask = 0x03
			var found []string
			for _, u := range data.Users {
				if u.Enabled && u.EncryptionTypes&desMask != 0 {
					found = append(found, u.SAMAccountName)
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no accounts with DES encryption enabled",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d account(s) with DES encryption enabled", len(found)),
				Remediation: "disable DES encryption types and update msDS-SupportedEncryptionTypes to use AES only",
				Details:     found,
			}, nil
		},
	}
}

// KERB-003: Pre-auth disabled (Kerberos perspective).
func checkKERB003() ADCheck {
	return ADCheck{
		ID:          "KERB-003",
		Category:    "kerberos",
		Title:       "Kerberos pre-authentication disabled",
		Description: "Accounts without Kerberos pre-authentication allow AS-REP roasting attacks",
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
					Evidence: "all accounts require Kerberos pre-authentication",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d account(s) without Kerberos pre-authentication", len(found)),
				Remediation: "enable Kerberos pre-authentication on all accounts unless there is a documented business requirement",
				Details:     found,
			}, nil
		},
	}
}

// KERB-004: krbtgt password age — golden ticket risk.
func checkKERB004() ADCheck {
	return ADCheck{
		ID:          "KERB-004",
		Category:    "kerberos",
		Title:       "krbtgt password age",
		Description: "A stale krbtgt password increases the risk of golden ticket attacks",
		Severity:    "critical",
		MITREIDs:    []string{"T1558.001"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			if data.DomainPolicy.KrbtgtLastSet == 0 {
				return &ADCheckResult{
					Status:  "warning",
					Evidence: "krbtgt last password set time not available",
				}, nil
			}
			lastSet := filetimeToTime(data.DomainPolicy.KrbtgtLastSet)
			age := time.Since(lastSet)
			days := int(age.Hours() / 24)
			if days <= 180 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: fmt.Sprintf("krbtgt password was changed %d days ago (threshold: 180)", days),
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("krbtgt password is %d days old (threshold: 180)", days),
				Remediation: "rotate the krbtgt password twice (with replication between resets) to invalidate all existing tickets",
				Details:     []string{fmt.Sprintf("last set: %s", lastSet.Format("2006-01-02"))},
			}, nil
		},
	}
}

// KERB-005: Admin SPNs — privileged accounts with SPNs.
func checkKERB005() ADCheck {
	return ADCheck{
		ID:          "KERB-005",
		Category:    "kerberos",
		Title:       "Privileged accounts with SPNs",
		Description: "Admin accounts with SPNs are high-value kerberoasting targets",
		Severity:    "critical",
		MITREIDs:    []string{"T1558.003"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, u := range data.Users {
				if u.Enabled && u.AdminCount && len(u.SPNs) > 0 {
					found = append(found, fmt.Sprintf("%s (SPNs: %s)", u.SAMAccountName, strings.Join(u.SPNs, ", ")))
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no privileged accounts with SPNs",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d privileged account(s) with SPNs", len(found)),
				Remediation: "remove SPNs from admin accounts and use group managed service accounts (gMSA) for services",
				Details:     found,
			}, nil
		},
	}
}

// KERB-006: RC4 usage — msDS-SupportedEncryptionTypes allows RC4.
func checkKERB006() ADCheck {
	return ADCheck{
		ID:          "KERB-006",
		Category:    "kerberos",
		Title:       "RC4 encryption allowed",
		Description: "Accounts configured to allow RC4 (HMAC-MD5) are vulnerable to faster offline cracking",
		Severity:    "medium",
		MITREIDs:    []string{"T1558"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			// RC4 encryption type: 4 = RC4_HMAC_MD5
			const rc4Mask = 0x04
			var found []string
			for _, u := range data.Users {
				if u.Enabled && u.EncryptionTypes&rc4Mask != 0 {
					found = append(found, u.SAMAccountName)
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no accounts with RC4 encryption enabled",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d account(s) with RC4 encryption enabled", len(found)),
				Remediation: "disable RC4 encryption and enforce AES-only in msDS-SupportedEncryptionTypes",
				Details:     found,
			}, nil
		},
	}
}
