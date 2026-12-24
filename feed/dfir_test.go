package feed

import (
	"os"
	"testing"
)

func TestParseDFIRFeed(t *testing.T) {
	data, err := os.ReadFile("../fixtures/dfir_feed.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	articles, err := ParseDFIRFeed(data)
	if err != nil {
		t.Fatalf("ParseDFIRFeed() error: %v", err)
	}

	if got := len(articles); got != 3 {
		t.Fatalf("ParseDFIRFeed() returned %d articles, want 3", got)
	}

	tests := []struct {
		name     string
		index    int
		wantCVEs int
		wantIPs  int
		wantTTPs int
	}{
		{
			name:     "IcedID to ransomware with IOCs",
			index:    0,
			wantCVEs: 0,
			wantIPs:  2,
			wantTTPs: 3,
		},
		{
			name:     "Qbot with CVE exploitation",
			index:    1,
			wantCVEs: 1,
			wantIPs:  1,
			wantTTPs: 3,
		},
		{
			name:     "BlackBasta callback phishing — no CVEs",
			index:    2,
			wantCVEs: 0,
			wantIPs:  1,
			wantTTPs: 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := articles[tt.index]
			if got := len(a.CVEs); got != tt.wantCVEs {
				t.Errorf("article[%d].CVEs = %d, want %d; got %v", tt.index, got, tt.wantCVEs, a.CVEs)
			}
			if got := len(a.IPs); got != tt.wantIPs {
				t.Errorf("article[%d].IPs = %d, want %d; got %v", tt.index, got, tt.wantIPs, a.IPs)
			}
			if got := len(a.TTPs); got != tt.wantTTPs {
				t.Errorf("article[%d].TTPs = %d, want %d; got %v", tt.index, got, tt.wantTTPs, a.TTPs)
			}
			if a.Source != "dfir" {
				t.Errorf("article[%d].Source = %q, want %q", tt.index, a.Source, "dfir")
			}
		})
	}
}

func TestExtractAllCVEs_DFIR(t *testing.T) {
	data, err := os.ReadFile("../fixtures/dfir_feed.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	articles, err := ParseDFIRFeed(data)
	if err != nil {
		t.Fatalf("ParseDFIRFeed() error: %v", err)
	}

	cves := ExtractAllCVEs(articles)
	if got := len(cves); got != 1 {
		t.Errorf("ExtractAllCVEs() = %d, want 1; got %v", got, cves)
	}

	if len(cves) > 0 && cves[0] != "CVE-2023-23397" {
		t.Errorf("ExtractAllCVEs()[0] = %q, want %q", cves[0], "CVE-2023-23397")
	}
}

func TestExtractAllIOCs_DFIR(t *testing.T) {
	data, err := os.ReadFile("../fixtures/dfir_feed.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	articles, err := ParseDFIRFeed(data)
	if err != nil {
		t.Fatalf("ParseDFIRFeed() error: %v", err)
	}

	ips, domains, hashes := ExtractAllIOCs(articles)

	// 4 unique IPs across all articles
	if got := len(ips); got != 4 {
		t.Errorf("IPs = %d, want 4; got %v", got, ips)
	}

	// Domains (filtered — only non-common)
	if got := len(domains); got < 1 {
		t.Errorf("domains = %d, want >= 1; got %v", got, domains)
	}

	// 1 SHA-256 hash in first article
	if got := len(hashes); got != 1 {
		t.Errorf("hashes = %d, want 1; got %v", got, hashes)
	}
}

func TestParseDFIRFeedEmpty(t *testing.T) {
	data := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Empty</title></channel></rss>`)

	articles, err := ParseDFIRFeed(data)
	if err != nil {
		t.Fatalf("ParseDFIRFeed() error: %v", err)
	}
	if got := len(articles); got != 0 {
		t.Errorf("ParseDFIRFeed() returned %d articles, want 0", got)
	}
}

func TestParseDFIRFeedInvalid(t *testing.T) {
	_, err := ParseDFIRFeed([]byte("not xml"))
	if err == nil {
		t.Error("ParseDFIRFeed(invalid) = nil error, want error")
	}
}
