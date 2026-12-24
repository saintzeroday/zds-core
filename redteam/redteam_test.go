package redteam

import (
	"math"
	"testing"
	"time"
)

func TestEngagementStruct(t *testing.T) {
	now := time.Now()
	e := Engagement{
		ID:            1,
		TenantID:      1,
		Name:          "Q1 2026 Pentest",
		Type:          "pentest",
		Scope:         "External network",
		StartDate:     "2026-01-15",
		EndDate:       "2026-01-30",
		Status:        "completed",
		LeadTester:    "alice",
		Methodology:   "PTES",
		FindingsCount: 5,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	if e.Name != "Q1 2026 Pentest" {
		t.Errorf("Name = %s, want Q1 2026 Pentest", e.Name)
	}
	if e.Type != "pentest" {
		t.Errorf("Type = %s, want pentest", e.Type)
	}
	if e.FindingsCount != 5 {
		t.Errorf("FindingsCount = %d, want 5", e.FindingsCount)
	}
}

func TestImportCSV(t *testing.T) {
	csv := `title,severity,cvss_score,cve_id,cwe_id,affected_assets,description,remediation,mitre_ids
SQL Injection,critical,9.8,CVE-2026-1234,CWE-89,10.0.0.1;10.0.0.2,SQLi in login form,Use parameterized queries,T1190;T1059
XSS Stored,high,7.5,CVE-2026-5678,CWE-79,10.0.0.1,Stored XSS in comments,Encode output,T1059
`

	findings, err := ImportCSV([]byte(csv), 1, 1)
	if err != nil {
		t.Fatalf("ImportCSV() error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("ImportCSV() returned %d findings, want 2", len(findings))
	}

	f := findings[0]
	if f.Title != "SQL Injection" {
		t.Errorf("Title = %s, want SQL Injection", f.Title)
	}
	if f.CVSSScore != 9.8 {
		t.Errorf("CVSSScore = %f, want 9.8", f.CVSSScore)
	}
	if len(f.AffectedAssets) != 2 {
		t.Errorf("AffectedAssets len = %d, want 2", len(f.AffectedAssets))
	}
	if len(f.MitreIDs) != 2 {
		t.Errorf("MitreIDs len = %d, want 2", len(f.MitreIDs))
	}
	if f.Status != "open" {
		t.Errorf("Status = %s, want open", f.Status)
	}
}

func TestImportJSON(t *testing.T) {
	jsonData := `[
		{"title":"RCE via deserialization","severity":"critical","cvss_score":9.1,"cve_id":"CVE-2026-9999","affected_assets":["web01"]},
		{"title":"Missing HSTS","severity":"low","cvss_score":2.0,"affected_assets":["web01","web02"]}
	]`

	findings, err := ImportJSON([]byte(jsonData), 2, 1)
	if err != nil {
		t.Fatalf("ImportJSON() error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("ImportJSON() returned %d findings, want 2", len(findings))
	}

	if findings[0].EngagementID != 2 {
		t.Errorf("EngagementID = %d, want 2", findings[0].EngagementID)
	}
	if findings[1].Status != "open" {
		t.Errorf("Status = %s, want open", findings[1].Status)
	}
}

func TestImportAtomicRedTeam(t *testing.T) {
	jsonData := `[
		{"technique_id":"T1059","technique_name":"Command and Scripting Interpreter","test_name":"PowerShell","result":"success","detection_time":0,"details":"executed successfully"},
		{"technique_id":"T1003","technique_name":"OS Credential Dumping","test_name":"Mimikatz","result":"blocked","detection_time":1.5,"details":"blocked by EDR"}
	]`

	results, err := ImportAtomicRedTeam([]byte(jsonData), 1, 1)
	if err != nil {
		t.Fatalf("ImportAtomicRedTeam() error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	if results[0].Tool != "atomic_red_team" {
		t.Errorf("Tool = %s, want atomic_red_team", results[0].Tool)
	}
	if results[1].Result != "blocked" {
		t.Errorf("Result = %s, want blocked", results[1].Result)
	}
}

func TestDefaultTechniques(t *testing.T) {
	techs := DefaultTechniques()
	if len(techs) < 30 {
		t.Errorf("DefaultTechniques() returned %d, want >= 30", len(techs))
	}

	// verify none are pre-marked as tested
	for _, tech := range techs {
		if tech.Tested || tech.Detected || tech.Blocked {
			t.Errorf("technique %s should not be pre-marked", tech.TechniqueID)
		}
	}
}

func TestCoverageHeatMap(t *testing.T) {
	techs := DefaultTechniques()
	// mark some as tested/detected
	for i := range techs {
		if techs[i].Tactic == TacticInitialAccess {
			techs[i].Tested = true
			techs[i].Detected = true
		}
	}

	heatmap := CoverageHeatMap(techs)
	ia, ok := heatmap[TacticInitialAccess]
	if !ok {
		t.Fatal("heatmap missing initial_access")
	}
	if ia.Tested != ia.Total {
		t.Errorf("initial_access tested = %d, want %d", ia.Tested, ia.Total)
	}
	if ia.CoveragePercent != 100 {
		t.Errorf("initial_access coverage = %f, want 100", ia.CoveragePercent)
	}

	// check a tactic that wasn't marked
	disc, ok := heatmap[TacticDiscovery]
	if !ok {
		t.Fatal("heatmap missing discovery")
	}
	if disc.Tested != 0 {
		t.Errorf("discovery tested = %d, want 0", disc.Tested)
	}
}

func TestOverallCoverage(t *testing.T) {
	coverages := make([]AttackCoverage, 10)
	for i := 0; i < 10; i++ {
		coverages[i] = AttackCoverage{TechniqueID: "T" + string(rune('0'+i))}
	}
	// 5 tested, 3 detected, 2 blocked
	for i := 0; i < 5; i++ {
		coverages[i].Tested = true
	}
	for i := 0; i < 3; i++ {
		coverages[i].Detected = true
	}
	for i := 0; i < 2; i++ {
		coverages[i].Blocked = true
	}

	testedPct, detectedPct, blockedPct := OverallCoverage(coverages)

	if math.Abs(testedPct-50) > 0.001 {
		t.Errorf("testedPct = %f, want 50", testedPct)
	}
	if math.Abs(detectedPct-30) > 0.001 {
		t.Errorf("detectedPct = %f, want 30", detectedPct)
	}
	if math.Abs(blockedPct-20) > 0.001 {
		t.Errorf("blockedPct = %f, want 20", blockedPct)
	}
}

func TestTacticNames(t *testing.T) {
	tactics := TacticNames()
	if len(tactics) != 14 {
		t.Errorf("TacticNames() returned %d, want 14", len(tactics))
	}
	if tactics[0] != TacticReconnaissance {
		t.Errorf("first tactic = %s, want %s", tactics[0], TacticReconnaissance)
	}
	if tactics[13] != TacticImpact {
		t.Errorf("last tactic = %s, want %s", tactics[13], TacticImpact)
	}
}

func TestImportCSVEmpty(t *testing.T) {
	findings, err := ImportCSV([]byte(""), 1, 1)
	if err != nil {
		t.Fatalf("ImportCSV empty error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}
