package feed

import (
	"os"
	"testing"
)

func TestParseTalosFeed(t *testing.T) {
	data, err := os.ReadFile("../fixtures/talos_feed.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	articles, err := ParseTalosFeed(data)
	if err != nil {
		t.Fatalf("ParseTalosFeed() error: %v", err)
	}

	if got := len(articles); got != 3 {
		t.Fatalf("ParseTalosFeed() returned %d articles, want 3", got)
	}

	tests := []struct {
		name     string
		index    int
		wantCVEs int
		wantIPs  int
		wantTTPs int
	}{
		{
			name:     "ASA zero-days with IOCs",
			index:    0,
			wantCVEs: 2,
			wantIPs:  1,
			wantTTPs: 2,
		},
		{
			name:     "living off the land — no CVEs",
			index:    1,
			wantCVEs: 0,
			wantIPs:  1,
			wantTTPs: 2,
		},
		{
			name:     "ransomware with PrintNightmare",
			index:    2,
			wantCVEs: 1,
			wantIPs:  0,
			wantTTPs: 2,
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
			if a.Source != "talos" {
				t.Errorf("article[%d].Source = %q, want %q", tt.index, a.Source, "talos")
			}
		})
	}
}

func TestExtractAllCVEs_Talos(t *testing.T) {
	data, err := os.ReadFile("../fixtures/talos_feed.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	articles, err := ParseTalosFeed(data)
	if err != nil {
		t.Fatalf("ParseTalosFeed() error: %v", err)
	}

	cves := ExtractAllCVEs(articles)
	if got := len(cves); got != 3 {
		t.Errorf("ExtractAllCVEs() = %d, want 3; got %v", got, cves)
	}

	want := map[string]bool{
		"CVE-2024-20353": true,
		"CVE-2024-20359": true,
		"CVE-2021-34527": true,
	}
	for _, c := range cves {
		if !want[c] {
			t.Errorf("ExtractAllCVEs() returned unexpected CVE %q", c)
		}
	}
}

func TestParseTalosFeedEmpty(t *testing.T) {
	data := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Empty</title></channel></rss>`)

	articles, err := ParseTalosFeed(data)
	if err != nil {
		t.Fatalf("ParseTalosFeed() error: %v", err)
	}
	if got := len(articles); got != 0 {
		t.Errorf("ParseTalosFeed() returned %d articles, want 0", got)
	}
}

func TestParseTalosFeedInvalid(t *testing.T) {
	_, err := ParseTalosFeed([]byte("not xml"))
	if err == nil {
		t.Error("ParseTalosFeed(invalid) = nil error, want error")
	}
}
