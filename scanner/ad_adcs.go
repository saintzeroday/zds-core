package scanner

import (
	"fmt"
	"strings"
)

// ADCSChecks returns all certificate services security checks.
func ADCSChecks() []ADCheck {
	return []ADCheck{
		checkADCS001(),
		checkADCS002(),
		checkADCS003(),
		checkADCS004(),
	}
}

// ADCS-001: ESC1 — templates allowing requestor-supplied SAN.
func checkADCS001() ADCheck {
	return ADCheck{
		ID:          "ADCS-001",
		Category:    "certificate_services",
		Title:       "ESC1: Requestor-supplied SAN in templates",
		Description: "Certificate templates allowing the requestor to specify a Subject Alternative Name enable impersonation",
		Severity:    "critical",
		MITREIDs:    []string{"T1649"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			// CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
			const enrolleeSuppliesSubject int64 = 0x01
			var found []string
			for _, tmpl := range data.CertTemplates {
				if tmpl.SuppliedInRequest || tmpl.CertificateNameFlag&enrolleeSuppliesSubject != 0 {
					if !tmpl.RequiresManagerApproval {
						found = append(found, tmpl.DisplayName)
					}
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no certificate templates allow requestor-supplied SAN without manager approval",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d template(s) allow requestor-supplied SAN without manager approval", len(found)),
				Remediation: "remove CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT from template certificate name flags or require CA manager approval",
				Details:     found,
			}, nil
		},
	}
}

// ADCS-002: ESC4 — template ACL abuse (writeable by non-admins).
func checkADCS002() ADCheck {
	return ADCheck{
		ID:          "ADCS-002",
		Category:    "certificate_services",
		Title:       "ESC4: Certificate template ACL abuse",
		Description: "Certificate templates writeable by non-admin users can be modified to enable ESC1-style attacks",
		Severity:    "critical",
		MITREIDs:    []string{"T1649"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, tmpl := range data.CertTemplates {
				sd := strings.ToLower(tmpl.SecurityDescriptor)
				// Check for WriteDACL, WriteOwner, or WriteProperty permissions for non-admin principals
				if strings.Contains(sd, "writedacl") ||
					strings.Contains(sd, "writeowner") ||
					strings.Contains(sd, "genericall") ||
					strings.Contains(sd, "genericwrite") {
					found = append(found, fmt.Sprintf("%s (overly permissive ACL)", tmpl.DisplayName))
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no certificate templates with overly permissive ACLs detected",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d template(s) with potentially exploitable ACLs", len(found)),
				Remediation: "remove write permissions for non-admin users on certificate templates",
				Details:     found,
			}, nil
		},
	}
}

// ADCS-003: ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2 on CA.
func checkADCS003() ADCheck {
	return ADCheck{
		ID:          "ADCS-003",
		Category:    "certificate_services",
		Title:       "ESC6: CA allows SAN in all requests",
		Description: "The EDITF_ATTRIBUTESUBJECTALTNAME2 flag on the CA allows any requestor to specify a SAN",
		Severity:    "critical",
		MITREIDs:    []string{"T1649"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			// EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000
			const editfSAN2 int64 = 0x00040000
			var found []string
			for _, ca := range data.CAs {
				if ca.Flags&editfSAN2 != 0 {
					found = append(found, ca.DisplayName)
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no CAs with EDITF_ATTRIBUTESUBJECTALTNAME2 enabled",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d CA(s) with EDITF_ATTRIBUTESUBJECTALTNAME2 enabled", len(found)),
				Remediation: "disable EDITF_ATTRIBUTESUBJECTALTNAME2: certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2",
				Details:     found,
			}, nil
		},
	}
}

// ADCS-004: ESC8 — HTTP enrollment (NTLM relay to ADCS).
func checkADCS004() ADCheck {
	return ADCheck{
		ID:          "ADCS-004",
		Category:    "certificate_services",
		Title:       "ESC8: HTTP enrollment enabled",
		Description: "CAs with web enrollment enabled are vulnerable to NTLM relay attacks (PetitPotam)",
		Severity:    "high",
		MITREIDs:    []string{"T1187"},
		CheckFunc: func(data *ADData) (*ADCheckResult, error) {
			var found []string
			for _, ca := range data.CAs {
				if ca.WebEnrollment {
					found = append(found, ca.DisplayName)
				}
			}
			if len(found) == 0 {
				return &ADCheckResult{
					Status:  "pass",
					Evidence: "no CAs with HTTP web enrollment detected",
				}, nil
			}
			return &ADCheckResult{
				Status:      "fail",
				Evidence:    fmt.Sprintf("%d CA(s) with HTTP web enrollment enabled", len(found)),
				Remediation: "disable HTTP enrollment and require HTTPS with EPA, or remove the web enrollment role entirely",
				Details:     found,
			}, nil
		},
	}
}
