package feed

import (
	"os"
	"testing"
)

func TestParseNVDResponse(t *testing.T) {
	data, err := os.ReadFile("../fixtures/nvd_response.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	vulns, err := ParseNVDResponse(data)
	if err != nil {
		t.Fatalf("ParseNVDResponse() error = %v", err)
	}
	if len(vulns) != 3 {
		t.Fatalf("ParseNVDResponse() returned %d vulns, want 3", len(vulns))
	}

	// Check first: Log4j with CVSS v3.1 only
	v := vulns[0]
	if v.CVEID != "CVE-2021-44228" {
		t.Errorf("CVEID = %q, want %q", v.CVEID, "CVE-2021-44228")
	}
	if v.CVSSv3Score != 10.0 {
		t.Errorf("CVSSv3Score = %v, want 10.0", v.CVSSv3Score)
	}
	if v.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" {
		t.Errorf("CVSSv3Vector = %q", v.CVSSv3Vector)
	}
	if v.Source != "nvd" {
		t.Errorf("Source = %q, want %q", v.Source, "nvd")
	}
}

func TestParseNVDResponse_CVSSv3Extraction(t *testing.T) {
	data, err := os.ReadFile("../fixtures/nvd_response.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	vulns, _ := ParseNVDResponse(data)

	// Second CVE: CVE-2024-3400, CVSS v3.1 = 9.8
	v := vulns[1]
	if v.CVSSv3Score != 9.8 {
		t.Errorf("CVE-2024-3400 CVSSv3Score = %v, want 9.8", v.CVSSv3Score)
	}
}

func TestParseNVDResponse_CVSSv4Extraction(t *testing.T) {
	data, err := os.ReadFile("../fixtures/nvd_response.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	vulns, _ := ParseNVDResponse(data)

	// Third CVE: CVE-2024-21762, has both v3.1 and v4.0
	v := vulns[2]
	if v.CVSSv4Score != 9.3 {
		t.Errorf("CVE-2024-21762 CVSSv4Score = %v, want 9.3", v.CVSSv4Score)
	}
	if v.CVSSv3Score != 9.8 {
		t.Errorf("CVE-2024-21762 CVSSv3Score = %v, want 9.8", v.CVSSv3Score)
	}
}

func TestParseNVDResponse_CWEMapping(t *testing.T) {
	data, err := os.ReadFile("../fixtures/nvd_response.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	vulns, _ := ParseNVDResponse(data)

	// First: Log4j has CWE-502,CWE-400
	if vulns[0].CWEIDs != "CWE-502,CWE-400" {
		t.Errorf("Log4j CWEIDs = %q, want %q", vulns[0].CWEIDs, "CWE-502,CWE-400")
	}

	// Second: PAN-OS has CWE-77
	if vulns[1].CWEIDs != "CWE-77" {
		t.Errorf("PAN-OS CWEIDs = %q, want %q", vulns[1].CWEIDs, "CWE-77")
	}
}

func TestParseNVDResponse_CPEAffectedPackages(t *testing.T) {
	data, err := os.ReadFile("../fixtures/nvd_response.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	vulns, _ := ParseNVDResponse(data)

	// First: Log4j should have affected CPE
	if vulns[0].AffectedPkgs == "" || vulns[0].AffectedPkgs == "[]" {
		t.Error("Log4j AffectedPkgs is empty, want CPE entries")
	}

	// Second: PAN-OS has no configurations
	if vulns[1].AffectedPkgs != "" {
		t.Errorf("PAN-OS AffectedPkgs = %q, want empty (no configurations)", vulns[1].AffectedPkgs)
	}
}

func TestParseNVDResponse_EmptyResponse(t *testing.T) {
	data := []byte(`{"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []}`)
	vulns, err := ParseNVDResponse(data)
	if err != nil {
		t.Fatalf("ParseNVDResponse() error = %v", err)
	}
	if len(vulns) != 0 {
		t.Errorf("ParseNVDResponse() returned %d, want 0", len(vulns))
	}
}

func TestParseNVDResponse_InvalidJSON(t *testing.T) {
	_, err := ParseNVDResponse([]byte(`not json`))
	if err == nil {
		t.Error("ParseNVDResponse(invalid) error = nil, want error")
	}
}

func TestFetchNVD_File(t *testing.T) {
	vulns, source, err := FetchNVD("../fixtures/nvd_response.json", "", "", 0)
	if err != nil {
		t.Fatalf("FetchNVD() error = %v", err)
	}
	if len(vulns) != 3 {
		t.Errorf("FetchNVD() returned %d vulns, want 3", len(vulns))
	}
	if source != "../fixtures/nvd_response.json" {
		t.Errorf("source = %q, want file path", source)
	}
}

func TestFetchNVD_FileNotFound(t *testing.T) {
	_, _, err := FetchNVD("/nonexistent/path.json", "", "", 0)
	if err == nil {
		t.Error("FetchNVD(nonexistent) error = nil, want error")
	}
}
