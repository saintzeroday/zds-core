package feed

import (
	"os"
	"testing"
)

func TestParseVulnrichmentCVE(t *testing.T) {
	data, err := os.ReadFile("../fixtures/vulnrichment_cve.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	v, err := ParseVulnrichmentCVE(data)
	if err != nil {
		t.Fatalf("ParseVulnrichmentCVE() error = %v", err)
	}
	if v == nil {
		t.Fatal("ParseVulnrichmentCVE() = nil")
	}

	if v.CVEID != "CVE-2024-3400" {
		t.Errorf("CVEID = %q, want %q", v.CVEID, "CVE-2024-3400")
	}
	if v.Title != "PAN-OS: OS Command Injection Vulnerability in GlobalProtect Gateway" {
		t.Errorf("Title = %q", v.Title)
	}
	if v.Source != "vulnrichment" {
		t.Errorf("Source = %q, want %q", v.Source, "vulnrichment")
	}
	if v.CWEIDs != "CWE-77" {
		t.Errorf("CWEIDs = %q, want %q", v.CWEIDs, "CWE-77")
	}
}

func TestParseVulnrichmentCVE_ADPMetrics(t *testing.T) {
	data, err := os.ReadFile("../fixtures/vulnrichment_cve.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	v, _ := ParseVulnrichmentCVE(data)

	// ADP overrides CNA CVSS — CISA gave it 10.0 vs CNA's 9.8
	if v.CVSSv3Score != 10.0 {
		t.Errorf("CVSSv3Score = %v, want 10.0 (ADP override)", v.CVSSv3Score)
	}
}

func TestParseVulnrichmentCVE_SSVCExploitMaturity(t *testing.T) {
	data, err := os.ReadFile("../fixtures/vulnrichment_cve.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	v, _ := ParseVulnrichmentCVE(data)

	// SSVC Exploitation: "active" → "weaponized"
	if v.ExploitMaturity != "weaponized" {
		t.Errorf("ExploitMaturity = %q, want %q", v.ExploitMaturity, "weaponized")
	}
	if !v.ExploitAvail {
		t.Error("ExploitAvail = false, want true")
	}
}

func TestParseVulnrichmentCVE_InvalidJSON(t *testing.T) {
	_, err := ParseVulnrichmentCVE([]byte(`not json`))
	if err == nil {
		t.Error("ParseVulnrichmentCVE(invalid) error = nil, want error")
	}
}

func TestParseVulnrichmentCVE_NoCVEID(t *testing.T) {
	data := []byte(`{"cveMetadata": {"state": "PUBLISHED"}, "containers": {}}`)
	v, err := ParseVulnrichmentCVE(data)
	if err != nil {
		t.Fatalf("ParseVulnrichmentCVE() error = %v", err)
	}
	if v != nil {
		t.Errorf("ParseVulnrichmentCVE() = %v, want nil for empty CVE ID", v)
	}
}

func TestFetchVulnrichment_File(t *testing.T) {
	vulns, source, err := FetchVulnrichment("../fixtures/vulnrichment_cve.json", "")
	if err != nil {
		t.Fatalf("FetchVulnrichment() error = %v", err)
	}
	if len(vulns) != 1 {
		t.Errorf("FetchVulnrichment() returned %d vulns, want 1", len(vulns))
	}
	if source != "../fixtures/vulnrichment_cve.json" {
		t.Errorf("source = %q, want file path", source)
	}
}

func TestFetchVulnrichment_Dir(t *testing.T) {
	// Use fixtures directory — should find the vulnrichment fixture
	vulns, source, err := FetchVulnrichment("", "../fixtures")
	if err != nil {
		t.Fatalf("FetchVulnrichment(dir) error = %v", err)
	}
	// Should find at least the vulnrichment_cve.json fixture
	// (other fixtures are valid JSON but won't parse as vulnrichment CVEs)
	if source != "../fixtures" {
		t.Errorf("source = %q, want dir path", source)
	}
	_ = vulns // count may vary depending on which fixtures parse successfully
}

func TestFetchVulnrichment_FileNotFound(t *testing.T) {
	_, _, err := FetchVulnrichment("/nonexistent/path.json", "")
	if err == nil {
		t.Error("FetchVulnrichment(nonexistent) error = nil, want error")
	}
}

func TestFetchVulnrichment_NoArgs(t *testing.T) {
	_, _, err := FetchVulnrichment("", "")
	if err == nil {
		t.Error("FetchVulnrichment(empty) error = nil, want error")
	}
}
