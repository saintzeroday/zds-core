// ad.go implements the AD security scanner ("SaintKnight").
//
// The scanner runs 31 registered security checks across 6 categories:
//   - Account security (8 checks): password policy, stale accounts, admin sprawl, etc.
//   - Kerberos (6 checks): Kerberoasting, AS-REP roasting, encryption types, krbtgt age
//   - Delegation (4 checks): unconstrained, constrained, RBCD misconfigurations
//   - GPO (4 checks): empty GPOs, unlinked GPOs, script-based attacks
//   - Infrastructure (6 checks): LDAP signing, channel binding, trust relationships,
//     tombstone lifetime, anonymous access, NTLM restrictions
//   - ADCS (4 checks): ESC1/4/6/8 certificate template attacks
//
// Each check implements ADCheck.CheckFunc and returns an ADCheckResult with
// pass/fail status, evidence, remediation guidance, and MITRE ATT&CK IDs.
// RunADScan gates each predicate on explicit coverage and emits not_assessed
// when the collector cannot establish its prerequisites.
//
// Scoring: weighted 0-100 score computed per-category and overall.
// Higher scores indicate better assessed posture; -1 means incomplete coverage.
//
// Data collection: ad_collect.go gathers LDAP data into the ADData struct.
// All checks operate on this pre-collected snapshot, avoiding repeated LDAP queries.
package scanner

import (
	"fmt"
	"time"
)

// ADCheck is the interface all AD security checks implement.
type ADCheck struct {
	ID          string
	Category    string
	Title       string
	Description string
	Severity    string
	MITREIDs    []string
	CheckFunc   func(data *ADData) (*ADCheckResult, error)
}

// ADCheckResult holds the output of a single check.
type ADCheckResult struct {
	CheckID     string   `json:"check_id"`
	Category    string   `json:"category"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Status      string   `json:"status"`
	Evidence    string   `json:"evidence"`
	Remediation string   `json:"remediation"`
	MITREIDs    []string `json:"mitre_ids,omitempty"`
	Details     []string `json:"details,omitempty"`
}

// ADScanResult holds the aggregate output of a full AD scan.
type ADScanResult struct {
	NotAssessedChecks int             `json:"not_assessed_checks"`
	OverallScore      int             `json:"overall_score"`
	CategoryScores    map[string]int  `json:"category_scores"`
	Results           []ADCheckResult `json:"results"`
	TotalChecks       int             `json:"total_checks"`
	PassedChecks      int             `json:"passed_checks"`
	FailedChecks      int             `json:"failed_checks"`
}

// ADData holds all collected LDAP data for checks to evaluate.
// ADCheckCoverage is an explicit caller assertion that a check's normalized
// prerequisites were collected. Absence never means an empty, healthy dataset.
// The LDAP collector marks only evidence it actually maps; raw LDAP metadata is
// insufficient for endpoint policy, effective permissions or SYSVOL checks.
type ADCheckCoverage struct {
	Complete bool
	Reason   string // bounded collection category, never a raw remote error
}

type ADData struct {
	Coverage map[string]ADCheckCoverage

	BaseDN           string
	DomainFQDN       string
	Users            []ADUser
	Computers        []ADComputer
	Groups           []ADGroup
	GPOs             []ADGPO
	CertTemplates    []ADCertTemplate
	CAs              []ADCA
	DomainPolicy     ADDomainPolicy
	TrustRelations   []ADTrust
	AdminSDHolderACL []ADACEEntry
}

// ADUser represents an AD user account with security-relevant attributes.
type ADUser struct {
	encryptionTypesKnown bool
	DN                   string
	SAMAccountName       string
	UPN                  string
	Enabled              bool
	PasswordNeverExpires bool
	PasswordNotRequired  bool
	PreAuthNotRequired   bool
	ReversibleEncryption bool
	SPNs                 []string
	AdminCount           bool
	LastLogon            int64
	MemberOf             []string
	UserAccountControl   int64
	EncryptionTypes      int
}

// ADComputer represents an AD computer account.
type ADComputer struct {
	DN                     string
	SAMAccountName         string
	Enabled                bool
	OperatingSystem        string
	OperatingSystemVersion string
	IsDomainController     bool
	SPNs                   []string
	UnconstrainedDeleg     bool
	ConstrainedDeleg       []string
	RBCD                   []string
	LastLogon              int64
}

// ADGroup represents an AD security group.
type ADGroup struct {
	DN             string
	SAMAccountName string
	Members        []string
	AdminCount     bool
}

// ADGPO represents a Group Policy Object.
type ADGPO struct {
	DN             string
	DisplayName    string
	GpcFileSysPath string
	Extensions     string
	VersionNumber  int
}

// ADCertTemplate represents an AD CS certificate template.
type ADCertTemplate struct {
	DN                      string
	DisplayName             string
	CertificateNameFlag     int64
	EnrollmentFlag          int64
	SecurityDescriptor      string
	SuppliedInRequest       bool
	RequiresManagerApproval bool
}

// ADCA represents an AD Certificate Authority.
type ADCA struct {
	DN              string
	DisplayName     string
	CACertificateDN string
	Flags           int64
	WebEnrollment   bool
}

// ADDomainPolicy holds domain-level security settings.
type ADDomainPolicy struct {
	krbtgtKnown           bool
	MinPasswordLength     int
	PasswordComplexity    bool
	LockoutThreshold      int
	LockoutDuration       int
	MaxPasswordAge        int
	MinPasswordAge        int
	PasswordHistoryCount  int
	LDAPSigningRequired   bool
	NTLMRestrictions      int
	KrbtgtLastSet         int64
	TombstoneLifetime     int
	ChannelBindingEnabled bool
	AnonymousAccess       bool
}

// ADTrust represents an AD trust relationship.
type ADTrust struct {
	DN             string
	TargetDomain   string
	TrustType      int
	TrustDirection int
}

// ADACEEntry represents an ACE in an access control list.
type ADACEEntry struct {
	Principal  string
	AccessMask int64
	ObjectType string
}

// filetimeToTime converts a Windows FILETIME (100ns intervals since 1601-01-01)
// to a Go time.Time. Windows FILETIME epoch differs from Unix epoch by
// 116444736000000000 100-nanosecond intervals (about 369 years).
func filetimeToTime(ft int64) time.Time {
	if ft <= 0 {
		return time.Time{}
	}
	const epochDiff = 116444736000000000
	unixNano := (ft - epochDiff) * 100
	return time.Unix(0, unixNano)
}

// RunADScan executes all AD security checks against the collected data
// and returns the results with an overall score.
func RunADScan(data *ADData) (*ADScanResult, error) {
	if data == nil {
		return nil, fmt.Errorf("AD data is required")
	}
	checks := AllChecks()
	results := make([]ADCheckResult, 0, len(checks))
	categoryScores := make(map[string]*categoryScore)
	for _, check := range checks {
		coverage := data.Coverage[check.ID]
		var result *ADCheckResult
		if !coverage.Complete {
			reason := "required evidence was not collected"
			switch coverage.Reason {
			case "collection_failed":
				reason = "required evidence collection failed"
			case "unsupported_mapping":
				reason = "collected LDAP metadata does not establish this check's prerequisites"
			case "missing_attribute":
				reason = "required attributes are unavailable or invalid"
			}
			result = &ADCheckResult{Status: "not_assessed", Evidence: reason}
		} else {
			var err error
			result, err = check.CheckFunc(data)
			if err != nil || result == nil {
				result = &ADCheckResult{Status: "not_assessed", Evidence: "check could not assess the available evidence"}
			} else if result.Status != "pass" && result.Status != "fail" {
				result.Status = "not_assessed"
			}
		}
		result.CheckID, result.Category, result.Title, result.Severity = check.ID, check.Category, check.Title, check.Severity
		result.MITREIDs = check.MITREIDs
		results = append(results, *result)
		cs := categoryScores[check.Category]
		if cs == nil {
			cs = &categoryScore{}
			categoryScores[check.Category] = cs
		}
		cs.total++
		if result.Status == "pass" {
			cs.passed++
		} else if result.Status != "fail" {
			cs.incomplete = true
		}
	}
	passed, failed := countPassed(results), countFailed(results)
	return &ADScanResult{
		OverallScore: computeOverallScore(results), CategoryScores: buildCategoryScores(categoryScores), Results: results,
		TotalChecks: len(results), PassedChecks: passed, FailedChecks: failed, NotAssessedChecks: len(results) - passed - failed,
	}, nil
}

type categoryScore struct {
	incomplete bool
	total      int
	passed     int
}

// AllChecks returns all registered AD security checks.
func AllChecks() []ADCheck {
	var all []ADCheck
	all = append(all, AccountChecks()...)
	all = append(all, KerberosChecks()...)
	all = append(all, DelegationChecks()...)
	all = append(all, GPOChecks()...)
	all = append(all, InfraChecks()...)
	all = append(all, ADCSChecks()...)
	return all
}
