package feed

import (
	"os"
	"testing"
)

func TestParseOSVBatch(t *testing.T) {
	data, err := os.ReadFile("../fixtures/osv_response.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	vulns, err := ParseOSVBatch(data)
	if err != nil {
		t.Fatalf("ParseOSVBatch() error = %v", err)
	}
	if len(vulns) != 2 {
		t.Fatalf("ParseOSVBatch() returned %d vulns, want 2", len(vulns))
	}

	// First vuln
	v := vulns[0]
	if v.CVEID != "CVE-2021-44228" {
		t.Errorf("CVEID = %q, want %q", v.CVEID, "CVE-2021-44228")
	}
	if v.Title != "Log4j Remote Code Execution" {
		t.Errorf("Title = %q, want %q", v.Title, "Log4j Remote Code Execution")
	}
	if v.Source != "osv" {
		t.Errorf("Source = %q, want %q", v.Source, "osv")
	}
	if v.AffectedPkgs == "" {
		t.Error("AffectedPkgs is empty, want package entries")
	}
}

func TestParseOSVVuln_Single(t *testing.T) {
	data := []byte(`{
		"id": "GHSA-jfh8-c2jp-5v3q",
		"summary": "Test Vuln",
		"aliases": ["CVE-2024-00001"],
		"published": "2024-01-01T00:00:00Z",
		"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		"affected": [{"package": {"ecosystem": "npm", "name": "test-pkg"}}]
	}`)

	v, err := ParseOSVVuln(data)
	if err != nil {
		t.Fatalf("ParseOSVVuln() error = %v", err)
	}
	if v == nil {
		t.Fatal("ParseOSVVuln() = nil")
	}
	if v.CVEID != "CVE-2024-00001" {
		t.Errorf("CVEID = %q, want %q", v.CVEID, "CVE-2024-00001")
	}
	if v.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("CVSSv3Vector = %q", v.CVSSv3Vector)
	}
}

// TestParseOSVVuln_CVEInID covers the real OSV API response shape when queried
// by CVE: the record's own id IS the CVE and the alias is the GHSA. The CVE id
// must be read from the id field, not only from aliases (regression for a bug
// where CVE-keyed lookups silently returned zero vulnerabilities).
func TestParseOSVVuln_CVEInID(t *testing.T) {
	data := []byte(`{
		"id": "CVE-2021-44228",
		"summary": "Log4Shell",
		"aliases": ["GHSA-jfh8-c2jp-5v3q"],
		"published": "2021-12-10T00:00:00Z",
		"affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"}}]
	}`)

	v, err := ParseOSVVuln(data)
	if err != nil {
		t.Fatalf("ParseOSVVuln() error = %v", err)
	}
	if v == nil {
		t.Fatal("ParseOSVVuln() = nil, want a vulnerability (CVE is in id field)")
	}
	if v.CVEID != "CVE-2021-44228" {
		t.Errorf("CVEID = %q, want CVE-2021-44228 (read from id)", v.CVEID)
	}
}

func TestParseOSVVuln_NoCVEAlias(t *testing.T) {
	data := []byte(`{
		"id": "GHSA-xxxx-yyyy-zzzz",
		"summary": "No CVE",
		"aliases": ["GHSA-xxxx-yyyy-zzzz"]
	}`)

	v, err := ParseOSVVuln(data)
	if err != nil {
		t.Fatalf("ParseOSVVuln() error = %v", err)
	}
	if v != nil {
		t.Errorf("ParseOSVVuln() = %v, want nil for vuln without CVE alias", v)
	}
}

func TestParseOSVBatch_AffectedPackageRanges(t *testing.T) {
	data, err := os.ReadFile("../fixtures/osv_response.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	vulns, _ := ParseOSVBatch(data)

	// Second vuln should have npm package
	v := vulns[1]
	if v.CVEID != "CVE-2021-44906" {
		t.Errorf("CVEID = %q, want %q", v.CVEID, "CVE-2021-44906")
	}
	if v.AffectedPkgs == "" {
		t.Error("AffectedPkgs is empty, want npm package entry")
	}
}

func TestFetchOSV_File(t *testing.T) {
	vulns, source, err := FetchOSV("../fixtures/osv_response.json", "")
	if err != nil {
		t.Fatalf("FetchOSV() error = %v", err)
	}
	if len(vulns) != 2 {
		t.Errorf("FetchOSV() returned %d vulns, want 2", len(vulns))
	}
	if source != "../fixtures/osv_response.json" {
		t.Errorf("source = %q, want file path", source)
	}
}

func TestFetchOSV_FileNotFound(t *testing.T) {
	_, _, err := FetchOSV("/nonexistent/path.json", "")
	if err == nil {
		t.Error("FetchOSV(nonexistent) error = nil, want error")
	}
}

func TestFetchOSV_NoCVENoFile(t *testing.T) {
	_, _, err := FetchOSV("", "")
	if err == nil {
		t.Error("FetchOSV(empty) error = nil, want error")
	}
}
