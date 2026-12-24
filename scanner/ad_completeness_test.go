package scanner

import (
	"fmt"
	"strings"
	"testing"

	ldap "github.com/go-ldap/ldap/v3"
)

// Only synthetic, explicitly supplied normalized fixtures use blanket coverage.
// CollectADData must derive its own narrower evidence coverage.
func syntheticADCoverage() map[string]ADCheckCoverage {
	coverage := map[string]ADCheckCoverage{}
	for _, check := range AllChecks() {
		coverage[check.ID] = ADCheckCoverage{Complete: true}
	}
	return coverage
}

func TestADMissingCoverageCannotBecomeHealthy(t *testing.T) {
	result, err := RunADScan(&ADData{})
	if err != nil {
		t.Fatal(err)
	}
	if result.OverallScore != -1 || result.NotAssessedChecks != len(AllChecks()) || result.PassedChecks != 0 || result.FailedChecks != 0 {
		t.Fatalf("unknown data assessed: %+v", result)
	}
	for _, score := range result.CategoryScores {
		if score != -1 {
			t.Fatal("unknown category scored")
		}
	}
	if _, err := RunADScan(nil); err == nil {
		t.Fatal("nil input accepted")
	}
	data := testADData()
	delete(data.Coverage, "INFRA-002")
	result, err = RunADScan(data)
	if err != nil {
		t.Fatal(err)
	}
	if result.OverallScore != -1 || result.CategoryScores["infrastructure"] != -1 || result.NotAssessedChecks != 1 {
		t.Fatalf("missing prerequisite lost: %+v", result)
	}
	for _, row := range result.Results {
		if row.CheckID == "INFRA-002" && row.Status != "not_assessed" {
			t.Fatal("uncollected signing reported disabled")
		}
	}
}

func TestADWarningsRemainIncomplete(t *testing.T) {
	data := testADData()
	data.DomainPolicy.KrbtgtLastSet = 0
	data.DomainPolicy.TombstoneLifetime = 0
	result, err := RunADScan(data)
	if err != nil {
		t.Fatal(err)
	}
	if result.OverallScore != -1 || result.NotAssessedChecks != 2 || result.CategoryScores["kerberos"] != -1 {
		t.Fatal("warnings became healthy")
	}
	if computeOverallScore([]ADCheckResult{{Status: "error"}}) != -1 {
		t.Fatal("errors became healthy")
	}
}

// No LDAP socket: the seam returns synthetic protocol objects only.
type adCollectionFixture struct{ failADCS, failKrbtgt, missingEncryption, zeroEncryption, missingUAC, missingPolicy bool }

func (f adCollectionFixture) SearchWithPaging(req *ldap.SearchRequest, _ uint32) (*ldap.SearchResult, error) {
	return f.Search(req)
}
func (f adCollectionFixture) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	var attrs map[string][]string
	switch req.Filter {
	case "(&(objectCategory=person)(objectClass=user))":
		attrs = map[string][]string{"sAMAccountName": {"synthetic-user"}, "userAccountControl": {"512"}, "msDS-SupportedEncryptionTypes": {"24"}}
		if f.zeroEncryption {
			attrs["msDS-SupportedEncryptionTypes"] = []string{"0"}
		}
		if f.missingEncryption {
			delete(attrs, "msDS-SupportedEncryptionTypes")
		}
		if f.missingUAC {
			delete(attrs, "userAccountControl")
		}
	case "(objectCategory=computer)":
		attrs = map[string][]string{"sAMAccountName": {"DC01$"}, "userAccountControl": {"8192"}}
	case "(objectClass=*)":
		attrs = map[string][]string{"minPwdLength": {"14"}, "pwdProperties": {"1"}, "lockoutThreshold": {"5"}, "pwdHistoryLength": {"24"}}
		if f.missingPolicy {
			delete(attrs, "minPwdLength")
		}
	case "(&(objectClass=user)(sAMAccountName=krbtgt))":
		if f.failKrbtgt {
			return nil, fmt.Errorf("synthetic-private-ldap-error")
		}
		attrs = map[string][]string{"pwdLastSet": {"133485408000000000"}}
	case "(objectClass=pKICertificateTemplate)", "(objectClass=pKIEnrollmentService)":
		if f.failADCS {
			return nil, fmt.Errorf("synthetic-private-ldap-error")
		}
		return &ldap.SearchResult{}, nil
	default:
		return &ldap.SearchResult{}, nil
	}
	return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=synthetic,DC=synthetic", attrs)}}, nil
}

func TestADCollectorNeverTreatsMetadataOrFailedADCSAsComplete(t *testing.T) {
	for _, failed := range []bool{false, true} {
		data, err := collectADData(adCollectionFixture{failADCS: failed}, "DC=synthetic")
		if err != nil {
			t.Fatal(err)
		}
		result, err := RunADScan(data)
		if err != nil {
			t.Fatal(err)
		}
		if result.OverallScore != -1 || result.PassedChecks == 0 || result.NotAssessedChecks == 0 {
			t.Fatalf("wrong coverage: %+v", result)
		}
		for _, row := range result.Results {
			unsupported := strings.HasPrefix(row.CheckID, "INFRA-") || strings.HasPrefix(row.CheckID, "GPO-") || strings.HasPrefix(row.CheckID, "ADCS-") || row.CheckID == "DELEG-002" || row.CheckID == "DELEG-003" || row.CheckID == "DELEG-004" || row.CheckID == "ACCT-004" || row.CheckID == "ACCT-005" || row.CheckID == "ACCT-008" || row.CheckID == "KERB-005"
			if unsupported && row.Status != "not_assessed" {
				t.Fatalf("unsupported metadata assessed %s: %+v", row.CheckID, row)
			}
			if strings.Contains(row.Evidence, "synthetic-private") {
				t.Fatal("LDAP error leaked")
			}
			if failed && strings.HasPrefix(row.CheckID, "ADCS-") && !strings.Contains(row.Evidence, "collection failed") {
				t.Fatal("ADCS failure hidden")
			}
		}
	}
}

func TestADMissingNumericAttributesAndOptionalFailures(t *testing.T) {
	for _, f := range []adCollectionFixture{{missingUAC: true}, {missingPolicy: true}} {
		if _, err := collectADData(f, "DC=synthetic"); err == nil {
			t.Fatal("missing mandatory number became zero")
		}
	}
	data, err := collectADData(adCollectionFixture{missingEncryption: true, failKrbtgt: true}, "DC=synthetic")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"KERB-002", "KERB-004", "KERB-006"} {
		if data.Coverage[id].Complete {
			t.Fatalf("missing %s became known", id)
		}
	}
	zero, err := collectADData(adCollectionFixture{zeroEncryption: true}, "DC=synthetic")
	if err != nil {
		t.Fatal(err)
	}
	if zero.Coverage["KERB-002"].Complete || zero.Coverage["KERB-006"].Complete {
		t.Fatal("zero encryption flags bypassed unresolved domain defaults")
	}
	for _, raw := range []string{"", "not-a-number", "9223372036854775808"} {
		if _, err := requiredADInteger(ldap.NewEntry("", map[string][]string{"n": {raw}}), "n"); err == nil {
			t.Fatal("malformed integer accepted")
		}
	}
}
