package grc

import (
	"testing"
	"time"
)

func TestCalculateInherentScore(t *testing.T) {
	t.Helper()
	tests := []struct {
		name       string
		likelihood int
		impact     int
		want       int
	}{
		{"max", 5, 5, 25},
		{"min", 1, 1, 1},
		{"mixed", 3, 4, 12},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := CalculateInherentScore(tc.likelihood, tc.impact)
			if got != tc.want {
				t.Errorf("CalculateInherentScore(%d, %d) = %d, want %d", tc.likelihood, tc.impact, got, tc.want)
			}
		})
	}
}

func TestCalculateResidualScore(t *testing.T) {
	got := CalculateResidualScore(25, 0.8)
	if got != 5 {
		t.Errorf("CalculateResidualScore(25, 0.8) = %d, want 5", got)
	}

	got = CalculateResidualScore(20, 0.0)
	if got != 20 {
		t.Errorf("CalculateResidualScore(20, 0.0) = %d, want 20", got)
	}

	got = CalculateResidualScore(10, 1.0)
	if got != 0 {
		t.Errorf("CalculateResidualScore(10, 1.0) = %d, want 0", got)
	}
}

func TestClassifyRiskLevel(t *testing.T) {
	tests := []struct {
		name  string
		score int
		want  string
	}{
		{"critical_25", 25, "critical"},
		{"critical_20", 20, "critical"},
		{"high_19", 19, "high"},
		{"high_15", 15, "high"},
		{"medium_14", 14, "medium"},
		{"medium_10", 10, "medium"},
		{"low_9", 9, "low"},
		{"low_5", 5, "low"},
		{"info_4", 4, "info"},
		{"info_1", 1, "info"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyRiskLevel(tc.score)
			if got != tc.want {
				t.Errorf("ClassifyRiskLevel(%d) = %q, want %q", tc.score, got, tc.want)
			}
		})
	}
}

func TestRiskHeatMap(t *testing.T) {
	risks := []Risk{
		{InherentScore: 25}, // critical
		{InherentScore: 15}, // high
		{InherentScore: 8},  // low
	}
	got := RiskHeatMap(risks)
	if got["critical"] != 1 {
		t.Errorf("RiskHeatMap critical = %d, want 1", got["critical"])
	}
	if got["high"] != 1 {
		t.Errorf("RiskHeatMap high = %d, want 1", got["high"])
	}
	if got["low"] != 1 {
		t.Errorf("RiskHeatMap low = %d, want 1", got["low"])
	}
	if got["medium"] != 0 {
		t.Errorf("RiskHeatMap medium = %d, want 0", got["medium"])
	}
	if got["info"] != 0 {
		t.Errorf("RiskHeatMap info = %d, want 0", got["info"])
	}
}

func TestValidateTreatment(t *testing.T) {
	valid := []string{"accept", "mitigate", "transfer", "avoid"}
	for _, v := range valid {
		t.Run("valid_"+v, func(t *testing.T) {
			if err := ValidateTreatment(v); err != nil {
				t.Errorf("ValidateTreatment(%q) = %v, want nil", v, err)
			}
		})
	}

	t.Run("invalid", func(t *testing.T) {
		if err := ValidateTreatment("ignore"); err == nil {
			t.Error("ValidateTreatment(\"ignore\") = nil, want error")
		}
	})
}

func TestIsExceptionExpired(t *testing.T) {
	t.Run("expired", func(t *testing.T) {
		e := Exception{ExpiresAt: time.Now().Add(-24 * time.Hour)}
		if !IsExceptionExpired(e) {
			t.Error("IsExceptionExpired() = false, want true for past date")
		}
	})

	t.Run("not_expired", func(t *testing.T) {
		e := Exception{ExpiresAt: time.Now().Add(24 * time.Hour)}
		if IsExceptionExpired(e) {
			t.Error("IsExceptionExpired() = true, want false for future date")
		}
	})
}

func TestDefaultFrameworkMappings(t *testing.T) {
	mappings := DefaultFrameworkMappings()
	if len(mappings) == 0 {
		t.Fatal("DefaultFrameworkMappings() returned empty")
	}
	frameworks := map[string]bool{}
	for _, m := range mappings {
		frameworks[m.Framework] = true
	}
	expected := []string{"nist-800-171", "cmmc-l2", "soc2-cc", "iso27001", "cis-v8", "hipaa"}
	for _, f := range expected {
		if !frameworks[f] {
			t.Errorf("DefaultFrameworkMappings() missing framework %q", f)
		}
	}
}

func TestSummarizeCompliance(t *testing.T) {
	controls := []Control{
		{ControlID: "AC-1", Frameworks: []string{"nist-800-171"}, Status: "implemented"},
		{ControlID: "AU-1", Frameworks: []string{"nist-800-171"}, Status: "partially_implemented"},
		{ControlID: "IR-1", Frameworks: []string{"nist-800-171"}, Status: "planned"},
	}
	summary := SummarizeCompliance(controls, "nist-800-171")
	if summary.TotalControls != 3 {
		t.Errorf("TotalControls = %d, want 3", summary.TotalControls)
	}
	if summary.Implemented != 1 {
		t.Errorf("Implemented = %d, want 1", summary.Implemented)
	}
	if summary.PartiallyImplemented != 1 {
		t.Errorf("PartiallyImplemented = %d, want 1", summary.PartiallyImplemented)
	}
	if summary.Planned != 1 {
		t.Errorf("Planned = %d, want 1", summary.Planned)
	}
	// 1 implemented / 3 applicable = 33.33...%
	wantPct := 100.0 / 3.0
	if summary.CompliancePercent < wantPct-0.01 || summary.CompliancePercent > wantPct+0.01 {
		t.Errorf("CompliancePercent = %f, want ~%f", summary.CompliancePercent, wantPct)
	}
}

func TestListFrameworks(t *testing.T) {
	frameworks := ListFrameworks()
	if len(frameworks) < 6 {
		t.Errorf("ListFrameworks() returned %d frameworks, want at least 6", len(frameworks))
	}
	// Verify sorted
	for i := 1; i < len(frameworks); i++ {
		if frameworks[i] < frameworks[i-1] {
			t.Errorf("ListFrameworks() not sorted: %q before %q", frameworks[i-1], frameworks[i])
		}
	}
}

func TestControlsByFramework(t *testing.T) {
	controls := []Control{
		{ControlID: "AC-1", Title: "access control"},
		{ControlID: "AU-1", Title: "audit"},
		{ControlID: "ZZ-1", Title: "not mapped"},
	}
	mappings := []FrameworkMapping{
		{ControlID: "AC-1", Framework: "hipaa", RequirementID: "§164.312(a)(1)"},
		{ControlID: "AU-1", Framework: "hipaa", RequirementID: "§164.312(b)"},
		{ControlID: "AC-1", Framework: "soc2-cc", RequirementID: "CC6.1"},
	}
	got := ControlsByFramework(controls, mappings, "hipaa")
	if len(got) != 2 {
		t.Errorf("ControlsByFramework() returned %d controls, want 2", len(got))
	}
}

func TestMaturityDomains(t *testing.T) {
	domains := MaturityDomains()
	if len(domains) < 10 {
		t.Errorf("MaturityDomains() returned %d domains, want at least 10", len(domains))
	}
}

func TestAverageMaturity(t *testing.T) {
	assessments := []MaturityAssessment{
		{Domain: "access_control", Level: 3},
		{Domain: "audit_logging", Level: 4},
		{Domain: "incident_response", Level: 2},
	}
	got := AverageMaturity(assessments)
	want := 3.0
	if got != want {
		t.Errorf("AverageMaturity() = %f, want %f", got, want)
	}

	// Empty case
	if avg := AverageMaturity(nil); avg != 0 {
		t.Errorf("AverageMaturity(nil) = %f, want 0", avg)
	}
}

func TestMaturityByDomain(t *testing.T) {
	now := time.Now()
	assessments := []MaturityAssessment{
		{Domain: "access_control", Level: 2, AssessedAt: now.Add(-48 * time.Hour)},
		{Domain: "access_control", Level: 4, AssessedAt: now},                      // latest
		{Domain: "audit_logging", Level: 3, AssessedAt: now.Add(-24 * time.Hour)},
		{Domain: "audit_logging", Level: 1, AssessedAt: now.Add(-72 * time.Hour)},  // older
	}
	got := MaturityByDomain(assessments)
	if got["access_control"] != 4 {
		t.Errorf("MaturityByDomain()[\"access_control\"] = %d, want 4", got["access_control"])
	}
	if got["audit_logging"] != 3 {
		t.Errorf("MaturityByDomain()[\"audit_logging\"] = %d, want 3", got["audit_logging"])
	}
}
