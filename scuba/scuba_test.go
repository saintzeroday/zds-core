package scuba

import (
	"strings"
	"testing"
)

func TestBaselineCounts(t *testing.T) {
	if got := len(M365Baseline()); got < 100 {
		t.Errorf("M365Baseline count = %d, want >= 100", got)
	}
	if got := len(GWSBaseline()); got < 100 {
		t.Errorf("GWSBaseline count = %d, want >= 100", got)
	}
}

func TestBaselineUniqueIDs(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range AllControls() {
		if seen[c.ID] {
			t.Errorf("duplicate baseline ID %q", c.ID)
		}
		seen[c.ID] = true
		if c.Title == "" {
			t.Errorf("control %s has empty title", c.ID)
		}
		if c.Product == "" {
			t.Errorf("control %s has empty product", c.ID)
		}
	}
}

func TestBaselinePrefixes(t *testing.T) {
	for _, c := range M365Baseline() {
		if !strings.HasPrefix(c.ID, "MS.") {
			t.Errorf("M365 control %s does not start with MS.", c.ID)
		}
		if c.Suite != SuiteM365 {
			t.Errorf("M365 control %s suite = %q", c.ID, c.Suite)
		}
	}
	for _, c := range GWSBaseline() {
		if !strings.HasPrefix(c.ID, "GWS.") {
			t.Errorf("GWS control %s does not start with GWS.", c.ID)
		}
		if c.Suite != SuiteGWS {
			t.Errorf("GWS control %s suite = %q", c.ID, c.Suite)
		}
	}
}

func TestControlByID(t *testing.T) {
	if c := ControlByID("MS.AAD.1.1v1"); c == nil {
		t.Error("MS.AAD.1.1v1 missing from bundled baseline")
	} else if !strings.Contains(strings.ToLower(c.Title), "legacy") {
		t.Errorf("MS.AAD.1.1v1 title = %q, expected legacy auth text", c.Title)
	}
	if c := ControlByID("GWS.GMAIL.1.1v1"); c == nil {
		t.Error("GWS.GMAIL.1.1v1 missing from bundled baseline")
	}
	if c := ControlByID("MS.NONEXISTENT.999v9"); c != nil {
		t.Errorf("ControlByID returned non-nil for bogus id: %+v", c)
	}
}

func TestNormalizeStatus(t *testing.T) {
	tests := map[string]string{
		"Pass":                  StatusPass,
		"failed":                StatusFail,
		"WARNING":               StatusWarning,
		"Error":                 StatusError,
		"manual":                StatusManual,
		"requires manual review": StatusManual,
		"n/a":                   StatusNA,
		"":                      "",
	}
	for in, want := range tests {
		if got := normalizeStatus(in); got != want {
			t.Errorf("normalizeStatus(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseScubaGearJSON(t *testing.T) {
	src := `{
	  "MetaData": {"ToolVersion": "1.5.0", "TenantName": "acme.onmicrosoft.com"},
	  "AAD": {"Results": [
	    {"PolicyId": "MS.AAD.1.1v1", "Result": "Pass", "Details": "all good"},
	    {"PolicyId": "MS.AAD.2.1v1", "Result": "Fail", "Details": "high-risk users not blocked"}
	  ]},
	  "EXO": {"Results": [
	    {"PolicyId": "MS.EXO.1.1v1", "Result": "Warning"}
	  ]}
	}`
	rep, err := ParseScubaGearJSON(strings.NewReader(src), "")
	if err != nil {
		t.Fatalf("ParseScubaGearJSON: %v", err)
	}
	if rep.Suite != SuiteM365 || rep.Tool != "ScubaGear" || rep.ToolVersion != "1.5.0" {
		t.Errorf("metadata mismatch: %+v", rep)
	}
	if rep.Tenant != "acme.onmicrosoft.com" {
		t.Errorf("tenant fallback failed: %q", rep.Tenant)
	}
	if rep.Summary.Total != 3 || rep.Summary.Pass != 1 || rep.Summary.Fail != 1 || rep.Summary.Warning != 1 {
		t.Errorf("summary = %+v", rep.Summary)
	}
}

func TestParseScubaGogglesJSON(t *testing.T) {
	src := `{
	  "MetaData": {"ToolVersion": "0.2.0", "Organization": "example.com"},
	  "GMAIL": {"Results": [
	    {"PolicyId": "GWS.GMAIL.1.1v1", "Result": "pass"},
	    {"PolicyId": "GWS.GMAIL.2.1v1", "Result": "fail"}
	  ]}
	}`
	rep, err := ParseScubaGogglesJSON(strings.NewReader(src), "")
	if err != nil {
		t.Fatalf("ParseScubaGogglesJSON: %v", err)
	}
	if rep.Suite != SuiteGWS || rep.Tool != "ScubaGoggles" {
		t.Errorf("metadata mismatch: %+v", rep)
	}
	if rep.Summary.Pass != 1 || rep.Summary.Fail != 1 {
		t.Errorf("summary = %+v", rep.Summary)
	}
}

func TestParseReportFileAutoDetect(t *testing.T) {
	m365 := `{"AAD":{"Results":[{"PolicyId":"MS.AAD.1.1v1","Result":"Pass"}]}}`
	gws := `{"GMAIL":{"Results":[{"PolicyId":"GWS.GMAIL.1.1v1","Result":"Pass"}]}}`
	if rep, err := ParseReportFile(strings.NewReader(m365), "unknown.json", ""); err != nil || rep.Suite != SuiteM365 {
		t.Errorf("M365 auto-detect failed: %v %v", rep, err)
	}
	if rep, err := ParseReportFile(strings.NewReader(gws), "unknown.json", ""); err != nil || rep.Suite != SuiteGWS {
		t.Errorf("GWS auto-detect failed: %v %v", rep, err)
	}
}

func TestCoverage(t *testing.T) {
	rep := &Report{Results: []AssessmentResult{
		{ID: "MS.AAD.1.1v1", Status: StatusPass},
		{ID: "MS.AAD.2.1v1", Status: StatusFail},
		{ID: "MS.NOTINBASELINE.9.9v9", Status: StatusPass},
	}}
	c := Coverage(SuiteM365, rep)
	if c.TotalBaseline < 100 {
		t.Errorf("TotalBaseline = %d", c.TotalBaseline)
	}
	if c.Assessed != 2 || c.Passing != 1 || c.Failing != 1 {
		t.Errorf("coverage = %+v", c)
	}
	if c.CoveragePct <= 0 || c.CoveragePct > 100 {
		t.Errorf("CoveragePct out of range: %v", c.CoveragePct)
	}
	if c.PassPct != 50 {
		t.Errorf("PassPct = %v, want 50", c.PassPct)
	}
}
