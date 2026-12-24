package scanner

import (
	"testing"
	"time"
)

func testADData() *ADData {
	return &ADData{
		Coverage:   syntheticADCoverage(),
		BaseDN:     "DC=corp,DC=local",
		DomainFQDN: "corp.local",
		Users: []ADUser{
			{
				DN:                   "CN=Administrator,CN=Users,DC=corp,DC=local",
				SAMAccountName:       "Administrator",
				Enabled:              true,
				PasswordNeverExpires: true,
				AdminCount:           true,
				LastLogon:            133500000000000000,
				EncryptionTypes:      24, // AES128+AES256
			},
			{
				DN:                   "CN=svc_sql,CN=Users,DC=corp,DC=local",
				SAMAccountName:       "svc_sql",
				Enabled:              true,
				PasswordNeverExpires: true,
				SPNs:                 []string{"MSSQLSvc/sql01.corp.local:1433"},
				AdminCount:           true,
				LastLogon:            133500000000000000,
				EncryptionTypes:      4, // RC4 only
			},
			{
				DN:                 "CN=jdoe,CN=Users,DC=corp,DC=local",
				SAMAccountName:     "jdoe",
				Enabled:            true,
				PreAuthNotRequired: true,
				LastLogon:          132000000000000000, // old
				EncryptionTypes:    0,
			},
			{
				DN:                   "CN=old_user,CN=Users,DC=corp,DC=local",
				SAMAccountName:       "old_user",
				Enabled:              true,
				ReversibleEncryption: true,
				LastLogon:            130000000000000000, // very old
				EncryptionTypes:      3,                  // DES
			},
			{
				DN:              "CN=backup_admin,CN=Users,DC=corp,DC=local",
				SAMAccountName:  "backup_admin",
				Enabled:         true,
				AdminCount:      true,
				LastLogon:       133500000000000000,
				EncryptionTypes: 24,
			},
		},
		Computers: []ADComputer{
			{
				DN:                 "CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
				SAMAccountName:     "DC01$",
				Enabled:            true,
				OperatingSystem:    "Windows Server 2022",
				IsDomainController: true,
				SPNs:               []string{"ldap/dc01.corp.local", "print/dc01.corp.local"},
				UnconstrainedDeleg: true,
			},
			{
				DN:                 "CN=WEB01,CN=Computers,DC=corp,DC=local",
				SAMAccountName:     "WEB01$",
				Enabled:            true,
				OperatingSystem:    "Windows Server 2019",
				IsDomainController: false,
				SPNs:               []string{"HTTP/web01.corp.local"},
				UnconstrainedDeleg: true,
				RBCD:               []string{"CN=SVC01,CN=Computers,DC=corp,DC=local"},
			},
		},
		Groups: []ADGroup{
			{
				DN:             "CN=Domain Admins,CN=Users,DC=corp,DC=local",
				SAMAccountName: "Domain Admins",
				Members:        []string{"CN=Administrator,CN=Users,DC=corp,DC=local", "CN=svc_sql,CN=Users,DC=corp,DC=local"},
				AdminCount:     true,
			},
		},
		GPOs: []ADGPO{
			{
				DN:             "CN={GPO-001},CN=Policies,CN=System,DC=corp,DC=local",
				DisplayName:    "Default Domain Policy",
				GpcFileSysPath: "\\\\corp.local\\SYSVOL\\corp.local\\Policies\\{GPO-001}",
			},
			{
				DN:             "CN={GPO-002},CN=Policies,CN=System,DC=corp,DC=local",
				DisplayName:    "Legacy Autologon",
				GpcFileSysPath: "\\\\corp.local\\SYSVOL\\corp.local\\Policies\\{GPO-002}",
				Extensions:     "DefaultPassword=P@ssw0rd",
			},
		},
		CertTemplates: []ADCertTemplate{
			{
				DN:                      "CN=WebServer,CN=Certificate Templates",
				DisplayName:             "WebServer",
				CertificateNameFlag:     1,
				SuppliedInRequest:       true,
				RequiresManagerApproval: false,
			},
		},
		CAs: []ADCA{
			{
				DN:            "CN=Corp-CA",
				DisplayName:   "Corp-CA",
				Flags:         0x00040000, // EDITF_ATTRIBUTESUBJECTALTNAME2
				WebEnrollment: true,
			},
		},
		DomainPolicy: ADDomainPolicy{
			MinPasswordLength:     8,
			PasswordComplexity:    true,
			LockoutThreshold:      0,
			PasswordHistoryCount:  6,
			KrbtgtLastSet:         132000000000000000, // old
			TombstoneLifetime:     60,
			LDAPSigningRequired:   false,
			ChannelBindingEnabled: false,
			AnonymousAccess:       true,
		},
		AdminSDHolderACL: []ADACEEntry{
			{
				Principal:  "Domain Admins",
				AccessMask: 983551,
				ObjectType: "",
			},
			{
				Principal:  "HelpDesk",
				AccessMask: 131220,
				ObjectType: "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
			},
		},
	}
}

func TestAllChecksCount(t *testing.T) {
	checks := AllChecks()
	// 8 account + 5 kerberos + 4 delegation + 4 GPO + 6 infra + 4 ADCS = 31
	want := 31
	if len(checks) != want {
		t.Errorf("AllChecks() returned %d checks, want %d", len(checks), want)
	}
}

func TestRunADScan(t *testing.T) {
	data := testADData()
	result, err := RunADScan(data)
	if err != nil {
		t.Fatalf("RunADScan() error = %v", err)
	}
	if result.TotalChecks == 0 {
		t.Error("RunADScan() TotalChecks = 0, want > 0")
	}
	if result.OverallScore < 0 || result.OverallScore > 100 {
		t.Errorf("RunADScan() OverallScore = %d, want 0-100", result.OverallScore)
	}
	if result.PassedChecks+result.FailedChecks == 0 {
		t.Error("RunADScan() no passed or failed checks")
	}
	if len(result.CategoryScores) == 0 {
		t.Error("RunADScan() CategoryScores is empty")
	}
}

func TestAccountChecks(t *testing.T) {
	data := testADData()

	tests := []struct {
		name       string
		checkID    string
		wantStatus string
	}{
		{"ACCT-001 kerberoastable", "ACCT-001", "fail"},
		{"ACCT-002 AS-REP roastable", "ACCT-002", "fail"},
		{"ACCT-003 password never expires", "ACCT-003", "fail"},
		{"ACCT-004 excessive admins", "ACCT-004", "fail"}, // 3 admin users > threshold of 2
		{"ACCT-005 inactive accounts", "ACCT-005", "fail"},
		{"ACCT-006 reversible encryption", "ACCT-006", "fail"},
		{"ACCT-007 weak password policy", "ACCT-007", "fail"},
		{"ACCT-008 default admin", "ACCT-008", "fail"},
	}

	checks := AccountChecks()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var check ADCheck
			found := false
			for _, c := range checks {
				if c.ID == tt.checkID {
					check = c
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("check %s not found", tt.checkID)
			}
			result, err := check.CheckFunc(data)
			if err != nil {
				t.Fatalf("check %s error = %v", tt.checkID, err)
			}
			if result.Status != tt.wantStatus {
				t.Errorf("check %s status = %q, want %q (evidence: %s)", tt.checkID, result.Status, tt.wantStatus, result.Evidence)
			}
		})
	}
}

func TestKerberosChecks(t *testing.T) {
	data := testADData()

	tests := []struct {
		name       string
		checkID    string
		wantStatus string
	}{
		{"KERB-002 DES encryption", "KERB-002", "fail"},
		{"KERB-003 pre-auth disabled", "KERB-003", "fail"},
		{"KERB-004 krbtgt password age", "KERB-004", "fail"},
		{"KERB-005 admin SPNs", "KERB-005", "fail"},
		{"KERB-006 RC4 usage", "KERB-006", "fail"},
	}

	checks := KerberosChecks()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var check ADCheck
			found := false
			for _, c := range checks {
				if c.ID == tt.checkID {
					check = c
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("check %s not found", tt.checkID)
			}
			result, err := check.CheckFunc(data)
			if err != nil {
				t.Fatalf("check %s error = %v", tt.checkID, err)
			}
			if result.Status != tt.wantStatus {
				t.Errorf("check %s status = %q, want %q (evidence: %s)", tt.checkID, result.Status, tt.wantStatus, result.Evidence)
			}
		})
	}
}

func TestDelegationChecks(t *testing.T) {
	data := testADData()

	tests := []struct {
		name       string
		checkID    string
		wantStatus string
	}{
		{"DELEG-001 unconstrained", "DELEG-001", "fail"},
		{"DELEG-002 RBCD", "DELEG-002", "fail"},
		{"DELEG-003 AdminSDHolder", "DELEG-003", "fail"},
		{"DELEG-004 DCSync", "DELEG-004", "fail"},
	}

	checks := DelegationChecks()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var check ADCheck
			found := false
			for _, c := range checks {
				if c.ID == tt.checkID {
					check = c
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("check %s not found", tt.checkID)
			}
			result, err := check.CheckFunc(data)
			if err != nil {
				t.Fatalf("check %s error = %v", tt.checkID, err)
			}
			if result.Status != tt.wantStatus {
				t.Errorf("check %s status = %q, want %q (evidence: %s)", tt.checkID, result.Status, tt.wantStatus, result.Evidence)
			}
		})
	}
}

func TestInfraChecks(t *testing.T) {
	data := testADData()

	tests := []struct {
		name       string
		checkID    string
		wantStatus string
	}{
		{"INFRA-001 tombstone", "INFRA-001", "fail"},
		{"INFRA-002 LDAP signing", "INFRA-002", "fail"},
		{"INFRA-003 channel binding", "INFRA-003", "fail"},
		{"INFRA-005 print spooler", "INFRA-005", "fail"},
		{"INFRA-006 anonymous access", "INFRA-006", "fail"},
	}

	checks := InfraChecks()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var check ADCheck
			found := false
			for _, c := range checks {
				if c.ID == tt.checkID {
					check = c
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("check %s not found", tt.checkID)
			}
			result, err := check.CheckFunc(data)
			if err != nil {
				t.Fatalf("check %s error = %v", tt.checkID, err)
			}
			if result.Status != tt.wantStatus {
				t.Errorf("check %s status = %q, want %q (evidence: %s)", tt.checkID, result.Status, tt.wantStatus, result.Evidence)
			}
		})
	}
}

func TestADCSChecks(t *testing.T) {
	data := testADData()

	tests := []struct {
		name       string
		checkID    string
		wantStatus string
	}{
		{"ADCS-001 ESC1", "ADCS-001", "fail"},
		{"ADCS-003 ESC6", "ADCS-003", "fail"},
		{"ADCS-004 ESC8", "ADCS-004", "fail"},
	}

	checks := ADCSChecks()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var check ADCheck
			found := false
			for _, c := range checks {
				if c.ID == tt.checkID {
					check = c
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("check %s not found", tt.checkID)
			}
			result, err := check.CheckFunc(data)
			if err != nil {
				t.Fatalf("check %s error = %v", tt.checkID, err)
			}
			if result.Status != tt.wantStatus {
				t.Errorf("check %s status = %q, want %q (evidence: %s)", tt.checkID, result.Status, tt.wantStatus, result.Evidence)
			}
		})
	}
}

func TestGPOChecks(t *testing.T) {
	data := testADData()

	tests := []struct {
		name       string
		checkID    string
		wantStatus string
	}{
		{"GPO-001 autologon", "GPO-001", "fail"},
		{"GPO-003 weak audit", "GPO-003", "fail"},
		{"GPO-004 no LAPS", "GPO-004", "fail"},
	}

	checks := GPOChecks()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var check ADCheck
			found := false
			for _, c := range checks {
				if c.ID == tt.checkID {
					check = c
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("check %s not found", tt.checkID)
			}
			result, err := check.CheckFunc(data)
			if err != nil {
				t.Fatalf("check %s error = %v", tt.checkID, err)
			}
			if result.Status != tt.wantStatus {
				t.Errorf("check %s status = %q, want %q (evidence: %s)", tt.checkID, result.Status, tt.wantStatus, result.Evidence)
			}
		})
	}
}

func TestPassingChecks(t *testing.T) {
	data := &ADData{
		Coverage:   syntheticADCoverage(),
		BaseDN:     "DC=secure,DC=local",
		DomainFQDN: "secure.local",
		Users: []ADUser{
			{
				SAMAccountName:  "secureadmin",
				Enabled:         true,
				AdminCount:      true,
				LastLogon:       filetimeFromTime(time.Now().Add(-24 * time.Hour)),
				EncryptionTypes: 24,
			},
		},
		Computers: []ADComputer{
			{
				SAMAccountName:     "DC01$",
				Enabled:            true,
				OperatingSystem:    "Windows Server 2022",
				IsDomainController: true,
				SPNs:               []string{"ldap/dc01.secure.local"},
				UnconstrainedDeleg: true,
			},
		},
		DomainPolicy: ADDomainPolicy{
			MinPasswordLength:     14,
			PasswordComplexity:    true,
			LockoutThreshold:      5,
			PasswordHistoryCount:  24,
			KrbtgtLastSet:         filetimeFromTime(time.Now().Add(-30 * 24 * time.Hour)),
			TombstoneLifetime:     180,
			LDAPSigningRequired:   true,
			ChannelBindingEnabled: true,
			AnonymousAccess:       false,
		},
	}

	result, err := RunADScan(data)
	if err != nil {
		t.Fatalf("RunADScan() error = %v", err)
	}
	if result.OverallScore < 80 {
		t.Errorf("RunADScan() on clean data OverallScore = %d, want >= 80", result.OverallScore)
		for _, r := range result.Results {
			if r.Status == "fail" {
				t.Logf("  failed: [%s] %s -- %s", r.CheckID, r.Title, r.Evidence)
			}
		}
	}
}

func TestFiletimeToTime(t *testing.T) {
	tests := []struct {
		name string
		ft   int64
		want time.Time
	}{
		{
			name: "zero",
			ft:   0,
			want: time.Time{},
		},
		{
			name: "negative",
			ft:   -1,
			want: time.Time{},
		},
		{
			name: "known epoch",
			// 2024-01-01 00:00:00 UTC in Windows FILETIME
			ft:   133485408000000000,
			want: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := filetimeToTime(tt.ft)
			if tt.ft <= 0 {
				if !got.IsZero() {
					t.Errorf("filetimeToTime(%d) = %v, want zero time", tt.ft, got)
				}
				return
			}
			if !got.Equal(tt.want) {
				t.Errorf("filetimeToTime(%d) = %v, want %v", tt.ft, got, tt.want)
			}
		})
	}
}

func TestScoring(t *testing.T) {
	tests := []struct {
		name    string
		results []ADCheckResult
		want    int
	}{
		{
			name:    "all pass",
			results: []ADCheckResult{{Status: "pass"}, {Status: "pass"}},
			want:    100,
		},
		{
			name:    "one critical fail",
			results: []ADCheckResult{{Status: "fail", Severity: "critical"}},
			want:    85,
		},
		{
			name:    "one high fail",
			results: []ADCheckResult{{Status: "fail", Severity: "high"}},
			want:    90,
		},
		{
			name:    "empty results",
			results: []ADCheckResult{},
			want:    -1,
		},
	}

	// Add many critical failures for floor test
	manyFails := make([]ADCheckResult, 10)
	for i := range manyFails {
		manyFails[i] = ADCheckResult{Status: "fail", Severity: "critical"}
	}
	tests = append(tests, struct {
		name    string
		results []ADCheckResult
		want    int
	}{"floor at zero", manyFails, 0})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := computeOverallScore(tt.results)
			if got != tt.want {
				t.Errorf("computeOverallScore() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestCountPassedFailed(t *testing.T) {
	results := []ADCheckResult{
		{Status: "pass"},
		{Status: "fail"},
		{Status: "pass"},
		{Status: "warning"},
		{Status: "fail"},
	}
	if got := countPassed(results); got != 2 {
		t.Errorf("countPassed() = %d, want 2", got)
	}
	if got := countFailed(results); got != 2 {
		t.Errorf("countFailed() = %d, want 2", got)
	}
}

func TestBuildCategoryScores(t *testing.T) {
	cats := map[string]*categoryScore{
		"account_security": {total: 4, passed: 2},
		"kerberos":         {total: 3, passed: 3},
		"empty":            {total: 0, passed: 0},
	}
	got := buildCategoryScores(cats)
	if got["account_security"] != 50 {
		t.Errorf("account_security score = %d, want 50", got["account_security"])
	}
	if got["kerberos"] != 100 {
		t.Errorf("kerberos score = %d, want 100", got["kerberos"])
	}
	if got["empty"] != -1 {
		t.Errorf("empty score = %d, want -1", got["empty"])
	}
}

func TestDnToFQDN(t *testing.T) {
	tests := []struct {
		dn   string
		want string
	}{
		{"DC=corp,DC=local", "corp.local"},
		{"DC=sub,DC=corp,DC=local", "sub.corp.local"},
		{"CN=Users,DC=corp,DC=local", "corp.local"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.dn, func(t *testing.T) {
			got := dnToFQDN(tt.dn)
			if got != tt.want {
				t.Errorf("dnToFQDN(%q) = %q, want %q", tt.dn, got, tt.want)
			}
		})
	}
}

// filetimeFromTime converts a Go time to a Windows FILETIME for test data.
func filetimeFromTime(t time.Time) int64 {
	const epochDiff = 116444736000000000
	return t.UnixNano()/100 + epochDiff
}
