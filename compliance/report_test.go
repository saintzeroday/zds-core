package compliance

import "testing"

func TestReportOneCheckManyFrameworks(t *testing.T) {
	// INFRA-002 (LDAP signing) maps into NIST 800-53, NIST 800-171, HIPAA, CIS.
	// A single failing check must register a gap in every framework it maps to.
	results := map[string]string{"INFRA-002": "fail"}

	for _, fwID := range []string{"nist-800-53", "hipaa", "cis-v8"} {
		fw, _ := FrameworkByID(fwID)
		rep := Report(fw, results)
		if rep.Assessed == 0 {
			t.Errorf("%s: no controls assessed for a mapped check", fwID)
		}
		if rep.Failed == 0 {
			t.Errorf("%s: failing check produced no failed controls", fwID)
		}
		if rep.Score != 0 {
			t.Errorf("%s: score = %d, want 0 (all assessed controls failed)", fwID, rep.Score)
		}
	}
}

func TestReportControlFailsIfAnyCheckFails(t *testing.T) {
	// SC-8 is contributed to by both INFRA-002 (LDAP signing) and INFRA-004
	// (SMBv1). One failing check fails the control even if the other passes —
	// the conservative auditor posture.
	fw, _ := FrameworkByID("nist-800-53")
	rep := Report(fw, map[string]string{
		"INFRA-002": "fail", // -> SC-8, AC-17, SC-23 ...
		"INFRA-004": "pass", // -> SC-8, CM-7 ...
	})
	var sc8 *ControlResult
	for i := range rep.Controls {
		if rep.Controls[i].Control == "SC-8" {
			sc8 = &rep.Controls[i]
		}
	}
	if sc8 == nil {
		t.Fatal("SC-8 control not present")
	}
	if sc8.Status != "fail" {
		t.Errorf("SC-8 status = %q, want fail (INFRA-002 failing)", sc8.Status)
	}
	if len(sc8.Checks) != 2 {
		t.Errorf("SC-8 contributing checks = %v, want both INFRA-002 and INFRA-004", sc8.Checks)
	}
}

func TestReportScore(t *testing.T) {
	fw, _ := FrameworkByID("cis-v8")
	// One passing check, no failures -> 100%.
	rep := Report(fw, map[string]string{"INFRA-002": "pass"})
	if rep.Score != 100 {
		t.Errorf("score = %d, want 100", rep.Score)
	}
}

func TestEveryMappedFrameworkExists(t *testing.T) {
	// Guard against a mapping referencing a framework that isn't registered.
	for checkID, refs := range ControlMap {
		for _, r := range refs {
			if _, ok := FrameworkByID(r.Framework); !ok {
				t.Errorf("check %s maps to unregistered framework %q", checkID, r.Framework)
			}
		}
	}
}
