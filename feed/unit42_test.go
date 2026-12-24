package feed

import (
	"os"
	"testing"
)

func TestParseUnit42Feed(t *testing.T) {
	data, err := os.ReadFile("../fixtures/unit42_feed.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	articles, err := ParseUnit42Feed(data)
	if err != nil {
		t.Fatalf("ParseUnit42Feed() error: %v", err)
	}

	if got := len(articles); got != 3 {
		t.Fatalf("ParseUnit42Feed() returned %d articles, want 3", got)
	}

	tests := []struct {
		name     string
		index    int
		wantCVEs []string
	}{
		{
			name:     "article with CVEs in title + description + content",
			index:    0,
			wantCVEs: []string{"CVE-2024-3400", "CVE-2024-21762"},
		},
		{
			name:     "article with CVEs only in description + content",
			index:    1,
			wantCVEs: []string{"CVE-2023-46805", "CVE-2024-21887", "CVE-2021-44228"},
		},
		{
			name:     "article with no CVEs",
			index:    2,
			wantCVEs: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := articles[tt.index]
			if got, want := len(a.CVEs), len(tt.wantCVEs); got != want {
				t.Errorf("article[%d].CVEs count = %d, want %d", tt.index, got, want)
			}
			for i, want := range tt.wantCVEs {
				if i >= len(a.CVEs) {
					break
				}
				if a.CVEs[i] != want {
					t.Errorf("article[%d].CVEs[%d] = %q, want %q", tt.index, i, a.CVEs[i], want)
				}
			}
		})
	}
}

func TestExtractCVEs(t *testing.T) {
	data, err := os.ReadFile("../fixtures/unit42_feed.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	articles, err := ParseUnit42Feed(data)
	if err != nil {
		t.Fatalf("ParseUnit42Feed() error: %v", err)
	}

	cves := ExtractCVEs(articles)

	if got := len(cves); got != 5 {
		t.Errorf("ExtractCVEs() returned %d CVEs, want 5", got)
	}

	want := map[string]bool{
		"CVE-2024-3400":  true,
		"CVE-2024-21762": true,
		"CVE-2023-46805": true,
		"CVE-2024-21887": true,
		"CVE-2021-44228": true,
	}
	for _, c := range cves {
		if !want[c] {
			t.Errorf("ExtractCVEs() returned unexpected CVE %q", c)
		}
	}
}

func TestExtractIOCs(t *testing.T) {
	data, err := os.ReadFile("../fixtures/unit42_feed.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	articles, err := ParseUnit42Feed(data)
	if err != nil {
		t.Fatalf("ParseUnit42Feed() error: %v", err)
	}

	ips, domains, hashes := ExtractIOCs(articles)

	// IPs: 203.0.113.50, 198.51.100.25, 192.0.2.100 (all public)
	if got := len(ips); got != 3 {
		t.Errorf("ExtractIOCs() IPs = %d, want 3; got %v", got, ips)
	}
	wantIPs := map[string]bool{"203.0.113.50": true, "198.51.100.25": true, "192.0.2.100": true}
	for _, ip := range ips {
		if !wantIPs[ip] {
			t.Errorf("ExtractIOCs() unexpected IP %q", ip)
		}
	}

	// Common domains (example.com, example.org) should be filtered
	for _, d := range domains {
		if isCommonDomain(d) {
			t.Errorf("ExtractIOCs() returned common domain %q", d)
		}
	}

	// SHA-256 from fixture
	wantHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	found := false
	for _, h := range hashes {
		if h == wantHash {
			found = true
		}
	}
	if !found {
		t.Errorf("ExtractIOCs() missing expected SHA-256 hash; got %v", hashes)
	}
}

func TestArticleIOCs(t *testing.T) {
	data, err := os.ReadFile("../fixtures/unit42_feed.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	articles, err := ParseUnit42Feed(data)
	if err != nil {
		t.Fatalf("ParseUnit42Feed() error: %v", err)
	}

	// Article 0 has IPs: 203.0.113.50, 198.51.100.25
	a0 := articles[0]
	if got := len(a0.IPs); got != 2 {
		t.Errorf("article[0].IPs = %d, want 2; got %v", got, a0.IPs)
	}

	// Article 2 has hash + IP
	a2 := articles[2]
	if got := len(a2.Hashes); got != 1 {
		t.Errorf("article[2].Hashes = %d, want 1; got %v", got, a2.Hashes)
	}
	if got := len(a2.IPs); got != 1 {
		t.Errorf("article[2].IPs = %d, want 1; got %v", got, a2.IPs)
	}
}

func TestParseUnit42FeedEmpty(t *testing.T) {
	data := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Empty</title></channel></rss>`)

	articles, err := ParseUnit42Feed(data)
	if err != nil {
		t.Fatalf("ParseUnit42Feed() error: %v", err)
	}
	if got := len(articles); got != 0 {
		t.Errorf("ParseUnit42Feed() returned %d articles, want 0", got)
	}
}

func TestParseUnit42FeedInvalid(t *testing.T) {
	_, err := ParseUnit42Feed([]byte("not xml"))
	if err == nil {
		t.Error("ParseUnit42Feed(invalid) = nil error, want error")
	}
}

func TestIsPrivateIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"192.168.1.1", true},
		{"172.16.0.1", true},
		{"127.0.0.1", true},
		{"8.8.8.8", false},
		{"203.0.113.50", false},
	}
	for _, tt := range tests {
		if got := isPrivateIP(tt.ip); got != tt.want {
			t.Errorf("isPrivateIP(%q) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}
