package feed

import (
	"os"
	"testing"
)

func TestParseKEVCatalog(t *testing.T) {
	data, err := os.ReadFile("../fixtures/kev_catalog.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	vulns, err := ParseKEVCatalog(data)
	if err != nil {
		t.Fatalf("ParseKEVCatalog() error = %v", err)
	}
	if len(vulns) != 5 {
		t.Fatalf("ParseKEVCatalog() returned %d vulns, want 5", len(vulns))
	}

	// Spot check first entry
	v := vulns[0]
	if v.CVEID != "CVE-2021-44228" {
		t.Errorf("CVEID = %q, want %q", v.CVEID, "CVE-2021-44228")
	}
	if v.KEVDateAdded != "2021-12-10" {
		t.Errorf("KEVDateAdded = %q, want %q", v.KEVDateAdded, "2021-12-10")
	}
	if v.KEVDueDate != "2021-12-24" {
		t.Errorf("KEVDueDate = %q, want %q", v.KEVDueDate, "2021-12-24")
	}
	if !v.InKEV {
		t.Error("InKEV = false, want true")
	}
	if !v.ExploitAvail {
		t.Error("ExploitAvail = false, want true")
	}
	if v.ExploitMaturity != "weaponized" {
		t.Errorf("ExploitMaturity = %q, want %q", v.ExploitMaturity, "weaponized")
	}
	if v.Source != "kev" {
		t.Errorf("Source = %q, want %q", v.Source, "kev")
	}
}

func TestParseKEVCatalog_Empty(t *testing.T) {
	data := []byte(`{"vulnerabilities": []}`)
	vulns, err := ParseKEVCatalog(data)
	if err != nil {
		t.Fatalf("ParseKEVCatalog() error = %v", err)
	}
	if len(vulns) != 0 {
		t.Errorf("ParseKEVCatalog() returned %d, want 0", len(vulns))
	}
}

func TestParseKEVCatalog_InvalidJSON(t *testing.T) {
	_, err := ParseKEVCatalog([]byte(`not json`))
	if err == nil {
		t.Error("ParseKEVCatalog(invalid) error = nil, want error")
	}
}

func TestParseKEVCatalog_FieldMapping(t *testing.T) {
	data := []byte(`{
		"vulnerabilities": [{
			"cveID": "CVE-2024-1709",
			"vendorProject": "ConnectWise",
			"product": "ScreenConnect",
			"vulnerabilityName": "ConnectWise ScreenConnect Auth Bypass",
			"dateAdded": "2024-02-22",
			"shortDescription": "Auth bypass vuln.",
			"dueDate": "2024-02-29"
		}]
	}`)

	vulns, err := ParseKEVCatalog(data)
	if err != nil {
		t.Fatalf("ParseKEVCatalog() error = %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("got %d vulns, want 1", len(vulns))
	}

	v := vulns[0]
	if v.Title != "ConnectWise ScreenConnect Auth Bypass" {
		t.Errorf("Title = %q, want vulnerability name", v.Title)
	}
	if v.Description != "Auth bypass vuln." {
		t.Errorf("Description = %q, want short description", v.Description)
	}
}

func TestFetchKEV_File(t *testing.T) {
	vulns, source, err := FetchKEV("../fixtures/kev_catalog.json")
	if err != nil {
		t.Fatalf("FetchKEV() error = %v", err)
	}
	if len(vulns) != 5 {
		t.Errorf("FetchKEV() returned %d vulns, want 5", len(vulns))
	}
	if source != "../fixtures/kev_catalog.json" {
		t.Errorf("source = %q, want file path", source)
	}
}

func TestFetchKEV_FileNotFound(t *testing.T) {
	_, _, err := FetchKEV("/nonexistent/path.json")
	if err == nil {
		t.Error("FetchKEV(nonexistent) error = nil, want error")
	}
}
