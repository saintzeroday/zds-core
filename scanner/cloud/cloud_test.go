package cloud

import (
	"encoding/json"
	"os"
	"testing"
)

func loadFixture(t *testing.T) *M365Config {
	t.Helper()
	data, err := os.ReadFile("../../fixtures/m365_config.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	var config M365Config
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatalf("parsing fixture: %v", err)
	}
	return &config
}

func TestAllM365Checks_Count(t *testing.T) {
	checks := AllM365Checks()
	if len(checks) != 18 {
		t.Errorf("AllM365Checks() returned %d checks, want 18", len(checks))
	}
}

func TestRunM365Scan_GoodConfig(t *testing.T) {
	config := loadFixture(t)
	result := RunM365Scan(config)

	if result.TotalChecks != 18 {
		t.Errorf("TotalChecks = %d, want 18", result.TotalChecks)
	}
	if result.PassedChecks+result.FailedChecks != result.TotalChecks {
		t.Errorf("PassedChecks(%d) + FailedChecks(%d) != TotalChecks(%d)",
			result.PassedChecks, result.FailedChecks, result.TotalChecks)
	}
	// The fixture is a "good" config — most checks should pass
	if result.PassedChecks < 15 {
		t.Errorf("PassedChecks = %d, want >= 15 for good config", result.PassedChecks)
	}
	if result.OverallScore < 70 {
		t.Errorf("OverallScore = %d, want >= 70 for good config", result.OverallScore)
	}
}

func TestRunM365Scan_BadConfig(t *testing.T) {
	config := &M365Config{
		Collected: loadFixture(t).Collected,
		// No CA policies — MFA-001, MFA-003, IAM-005 fail
		ConditionalAccessPolicies: nil,
		Users: []M365User{
			// 6 global admins (IAM-001 fail), some without MFA (IAM-002 fail)
			{ID: "1", UserPrincipalName: "admin1@bad.com", AccountEnabled: true, IsGlobalAdmin: true, MFAEnabled: false, UserType: "Member"},
			{ID: "2", UserPrincipalName: "admin2@bad.com", AccountEnabled: true, IsGlobalAdmin: true, MFAEnabled: false, UserType: "Member"},
			{ID: "3", UserPrincipalName: "admin3@bad.com", AccountEnabled: true, IsGlobalAdmin: true, MFAEnabled: true, UserType: "Member"},
			{ID: "4", UserPrincipalName: "admin4@bad.com", AccountEnabled: true, IsGlobalAdmin: true, MFAEnabled: true, UserType: "Member"},
			{ID: "5", UserPrincipalName: "admin5@bad.com", AccountEnabled: true, IsGlobalAdmin: true, MFAEnabled: true, UserType: "Member"},
			{ID: "6", UserPrincipalName: "admin6@bad.com", AccountEnabled: true, IsGlobalAdmin: true, MFAEnabled: true, UserType: "Member"},
			// Guest user without CA restriction (IAM-003 fail)
			{ID: "7", UserPrincipalName: "guest@external.com", AccountEnabled: true, IsGlobalAdmin: false, MFAEnabled: false, UserType: "Guest"},
		},
		SecurityDefaults: SecurityDefaultsConfig{IsEnabled: false}, // MFA-002 fail
		SSPREnabled:      false,                                    // IAM-004 fail
		// DKIM disabled (EMAIL-001 fail)
		DKIMConfigs: []DKIMConfig{
			{Domain: "bad.com", Enabled: false},
		},
		// External forwarding allowed (EMAIL-002 fail)
		MailFlowRules: []MailFlowRule{
			{ID: "r1", Name: "Forward All", State: "Enabled", AllowExternalForward: true, BypassSpamFilter: true},
		},
		// No anti-phish (EMAIL-003 fail)
		AntiPhishPolicies:      nil,
		SafeAttachmentsEnabled: false, // EMAIL-004 fail
		AuditLogEnabled:        false, // EMAIL-006 fail
		// External sharing + anonymous links (SHARE-001, SHARE-002 fail)
		SharingPolicies: []SharingPolicy{
			{SiteURL: "https://bad.sharepoint.com", ExternalSharingEnabled: true, AnonymousLinksAllowed: true},
		},
		// Teams wide open (TEAMS-001, TEAMS-002 fail)
		TeamsPolicies: []TeamsPolicy{
			{ID: "t1", AllowExternalAccess: true, AllowGuestAccess: true, GuestAccessRestricted: false},
		},
	}

	result := RunM365Scan(config)

	if result.TotalChecks != 18 {
		t.Errorf("TotalChecks = %d, want 18", result.TotalChecks)
	}
	// All 18 checks should fail with this bad config
	if result.FailedChecks != 18 {
		t.Errorf("FailedChecks = %d, want 18 for bad config", result.FailedChecks)
		for _, r := range result.Results {
			t.Logf("  %s [%s]: %s (evidence: %s)", r.CheckID, r.Status, r.Title, r.Evidence)
		}
	}
	if result.OverallScore > 0 {
		t.Errorf("OverallScore = %d, want 0 for all-fail config", result.OverallScore)
	}
}

// Test individual identity checks.

func TestCheckMFA001_Pass(t *testing.T) {
	config := &M365Config{
		ConditionalAccessPolicies: []ConditionalAccessPolicy{
			{State: "enabled", RequireMFA: true, IncludeUsers: []string{"All"}, IncludeApplications: []string{"All"}},
		},
	}
	check := checkMFA001()
	result := check.Run(config)
	if !result.Passed {
		t.Errorf("MFA-001 should pass when MFA policy exists for all users")
	}
}

func TestCheckMFA001_Fail(t *testing.T) {
	config := &M365Config{}
	check := checkMFA001()
	result := check.Run(config)
	if result.Passed {
		t.Errorf("MFA-001 should fail when no MFA policy exists")
	}
}

func TestCheckMFA002_SecurityDefaultsEnabled(t *testing.T) {
	config := &M365Config{
		SecurityDefaults: SecurityDefaultsConfig{IsEnabled: true},
	}
	check := checkMFA002()
	result := check.Run(config)
	if !result.Passed {
		t.Errorf("MFA-002 should pass when security defaults enabled")
	}
}

func TestCheckMFA002_CAFallback(t *testing.T) {
	config := &M365Config{
		SecurityDefaults: SecurityDefaultsConfig{IsEnabled: false},
		ConditionalAccessPolicies: []ConditionalAccessPolicy{
			{State: "enabled", RequireMFA: true, IncludeUsers: []string{"All"}, IncludeApplications: []string{"All"}},
		},
	}
	check := checkMFA002()
	result := check.Run(config)
	if !result.Passed {
		t.Errorf("MFA-002 should pass when CA MFA policy replaces security defaults")
	}
}

func TestCheckIAM001_ExcessiveAdmins(t *testing.T) {
	users := make([]M365User, 6)
	for i := range users {
		users[i] = M365User{AccountEnabled: true, IsGlobalAdmin: true}
	}
	config := &M365Config{Users: users}
	check := checkIAM001()
	result := check.Run(config)
	if result.Passed {
		t.Errorf("IAM-001 should fail with 6 global admins")
	}
}

func TestCheckIAM002_AdminsWithoutMFA(t *testing.T) {
	config := &M365Config{
		Users: []M365User{
			{AccountEnabled: true, IsGlobalAdmin: true, MFAEnabled: false, UserPrincipalName: "admin@test.com"},
		},
	}
	check := checkIAM002()
	result := check.Run(config)
	if result.Passed {
		t.Errorf("IAM-002 should fail when admin lacks MFA")
	}
}

// Test individual email checks.

func TestCheckEMAIL001_DKIMDisabled(t *testing.T) {
	config := &M365Config{
		DKIMConfigs: []DKIMConfig{
			{Domain: "test.com", Enabled: false},
		},
	}
	check := checkEMAIL001()
	result := check.Run(config)
	if result.Passed {
		t.Errorf("EMAIL-001 should fail when DKIM is disabled")
	}
}

func TestCheckEMAIL001_NoDKIM(t *testing.T) {
	config := &M365Config{}
	check := checkEMAIL001()
	result := check.Run(config)
	if result.Passed {
		t.Errorf("EMAIL-001 should fail when no DKIM configs exist")
	}
}

func TestCheckEMAIL002_ExternalForwarding(t *testing.T) {
	config := &M365Config{
		MailFlowRules: []MailFlowRule{
			{Name: "Forward", State: "Enabled", AllowExternalForward: true},
		},
	}
	check := checkEMAIL002()
	result := check.Run(config)
	if result.Passed {
		t.Errorf("EMAIL-002 should fail when external forwarding is allowed")
	}
}

func TestCheckEMAIL005_SpamBypass(t *testing.T) {
	config := &M365Config{
		MailFlowRules: []MailFlowRule{
			{Name: "Bypass", State: "Enabled", BypassSpamFilter: true},
		},
	}
	check := checkEMAIL005()
	result := check.Run(config)
	if result.Passed {
		t.Errorf("EMAIL-005 should fail when spam filter is bypassed")
	}
}

// Test individual collaboration checks.

func TestCheckSHARE001_ExternalSharing(t *testing.T) {
	config := &M365Config{
		SharingPolicies: []SharingPolicy{
			{ExternalSharingEnabled: true},
		},
	}
	check := checkSHARE001()
	result := check.Run(config)
	if result.Passed {
		t.Errorf("SHARE-001 should fail when external sharing is enabled")
	}
}

func TestCheckSHARE002_AnonymousLinks(t *testing.T) {
	config := &M365Config{
		SharingPolicies: []SharingPolicy{
			{AnonymousLinksAllowed: true},
		},
	}
	check := checkSHARE002()
	result := check.Run(config)
	if result.Passed {
		t.Errorf("SHARE-002 should fail when anonymous links are allowed")
	}
}

func TestCheckTEAMS001_ExternalAccess(t *testing.T) {
	config := &M365Config{
		TeamsPolicies: []TeamsPolicy{
			{AllowExternalAccess: true},
		},
	}
	check := checkTEAMS001()
	result := check.Run(config)
	if result.Passed {
		t.Errorf("TEAMS-001 should fail when external access is enabled")
	}
}

func TestCheckTEAMS002_GuestNoRestriction(t *testing.T) {
	config := &M365Config{
		TeamsPolicies: []TeamsPolicy{
			{AllowGuestAccess: true, GuestAccessRestricted: false},
		},
	}
	check := checkTEAMS002()
	result := check.Run(config)
	if result.Passed {
		t.Errorf("TEAMS-002 should fail when guest access has no restrictions")
	}
}

// Test scoring engine.

func TestComputeM365Score_AllPass(t *testing.T) {
	results := []M365CheckResultRow{
		{Status: "pass", Severity: "critical"},
		{Status: "pass", Severity: "high"},
		{Status: "pass", Severity: "medium"},
	}
	score := computeM365Score(results)
	if score != 100 {
		t.Errorf("computeM365Score(all pass) = %d, want 100", score)
	}
}

func TestComputeM365Score_Deductions(t *testing.T) {
	results := []M365CheckResultRow{
		{Status: "fail", Severity: "critical"}, // -15
		{Status: "fail", Severity: "high"},     // -10
		{Status: "fail", Severity: "medium"},   // -5
		{Status: "fail", Severity: "low"},      // -2
	}
	score := computeM365Score(results)
	want := 100 - 15 - 10 - 5 - 2
	if score != want {
		t.Errorf("computeM365Score() = %d, want %d", score, want)
	}
}

func TestComputeM365Score_FloorAtZero(t *testing.T) {
	var results []M365CheckResultRow
	for i := 0; i < 10; i++ {
		results = append(results, M365CheckResultRow{Status: "fail", Severity: "critical"})
	}
	score := computeM365Score(results)
	if score != 0 {
		t.Errorf("computeM365Score(10 critical fails) = %d, want 0", score)
	}
}

func TestWeightedScore(t *testing.T) {
	catScores := map[string]int{
		"identity":      100,
		"email":         100,
		"collaboration": 100,
	}
	score := WeightedScore(catScores)
	if score != 100 {
		t.Errorf("WeightedScore(all 100) = %d, want 100", score)
	}
}

func TestWeightedScore_Mixed(t *testing.T) {
	catScores := map[string]int{
		"identity":      50,
		"email":         50,
		"collaboration": 50,
	}
	score := WeightedScore(catScores)
	if score != 50 {
		t.Errorf("WeightedScore(all 50) = %d, want 50", score)
	}
}

func TestFormatScore(t *testing.T) {
	tests := []struct {
		score int
		want  string
	}{
		{95, "95/100 (Excellent)"},
		{75, "75/100 (Good)"},
		{55, "55/100 (Fair)"},
		{30, "30/100 (Poor)"},
	}
	for _, tt := range tests {
		got := FormatScore(tt.score)
		if got != tt.want {
			t.Errorf("FormatScore(%d) = %q, want %q", tt.score, got, tt.want)
		}
	}
}
