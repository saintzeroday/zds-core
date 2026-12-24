package feed

import (
	"os"
	"testing"
)

func TestParseEPSSCSV(t *testing.T) {
	data, err := os.ReadFile("../fixtures/epss_scores.csv")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	records, err := ParseEPSSCSV(data)
	if err != nil {
		t.Fatalf("ParseEPSSCSV() error = %v", err)
	}
	if len(records) != 10 {
		t.Fatalf("ParseEPSSCSV() returned %d records, want 10", len(records))
	}

	// Spot check first entry
	r := records[0]
	if r.CVEID != "CVE-2021-44228" {
		t.Errorf("CVEID = %q, want %q", r.CVEID, "CVE-2021-44228")
	}
	if r.Score != 0.97565 {
		t.Errorf("Score = %v, want 0.97565", r.Score)
	}
	if r.Percentile != 0.99990 {
		t.Errorf("Percentile = %v, want 0.99990", r.Percentile)
	}
}

func TestParseEPSSCSV_SkipComments(t *testing.T) {
	data := []byte(`#model_version:v2023.03.01
#comment line 2
cve,epss,percentile
CVE-2021-44228,0.97565,0.99990
`)
	records, err := ParseEPSSCSV(data)
	if err != nil {
		t.Fatalf("ParseEPSSCSV() error = %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("ParseEPSSCSV() returned %d records, want 1", len(records))
	}
}

func TestParseEPSSCSV_Empty(t *testing.T) {
	records, err := ParseEPSSCSV([]byte(""))
	if err != nil {
		t.Fatalf("ParseEPSSCSV() error = %v", err)
	}
	if records != nil {
		t.Errorf("ParseEPSSCSV() = %v, want nil", records)
	}
}

func TestParseEPSSCSV_MalformedRows(t *testing.T) {
	data := []byte(`cve,epss,percentile
CVE-2021-44228,0.97565,0.99990
CVE-BAD,notanumber,0.5
CVE-2024-0001,0.5,alsonotanumber
too,few
CVE-2024-0002,0.12345,0.67890
`)
	records, err := ParseEPSSCSV(data)
	if err != nil {
		t.Fatalf("ParseEPSSCSV() error = %v", err)
	}
	// Should skip malformed rows but keep valid ones
	if len(records) != 2 {
		t.Errorf("ParseEPSSCSV() returned %d records, want 2 (skipping malformed)", len(records))
	}
}

func TestFetchEPSS_File(t *testing.T) {
	records, source, err := FetchEPSS("../fixtures/epss_scores.csv")
	if err != nil {
		t.Fatalf("FetchEPSS() error = %v", err)
	}
	if len(records) != 10 {
		t.Errorf("FetchEPSS() returned %d records, want 10", len(records))
	}
	if source != "../fixtures/epss_scores.csv" {
		t.Errorf("source = %q, want file path", source)
	}
}

func TestFetchEPSS_FileNotFound(t *testing.T) {
	_, _, err := FetchEPSS("/nonexistent/path.csv")
	if err == nil {
		t.Error("FetchEPSS(nonexistent) error = nil, want error")
	}
}
