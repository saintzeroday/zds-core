package threatintel

import (
	"strings"
	"testing"
)

func TestExtractIPv4(t *testing.T) {
	text := "C2 server at 203.0.113.50 and also 198.51.100.10 were observed"
	entries := ExtractIOCsFromText(text, "test")

	var ips []string
	for _, e := range entries {
		if e.Type == IOCTypeIP {
			ips = append(ips, e.Value)
		}
	}
	if len(ips) != 2 {
		t.Errorf("extracted %d IPs, want 2: %v", len(ips), ips)
	}
}

func TestExtractIPv4PrivateFiltering(t *testing.T) {
	text := "Internal: 10.0.0.1 192.168.1.1 172.16.0.1 127.0.0.1 External: 8.8.8.8"
	entries := ExtractIOCsFromText(text, "test")

	var ips []string
	for _, e := range entries {
		if e.Type == IOCTypeIP {
			ips = append(ips, e.Value)
		}
	}
	if len(ips) != 1 {
		t.Fatalf("extracted %d IPs, want 1 (only 8.8.8.8): %v", len(ips), ips)
	}
	if ips[0] != "8.8.8.8" {
		t.Errorf("extracted IP = %q, want %q", ips[0], "8.8.8.8")
	}
}

func TestExtractDomains(t *testing.T) {
	text := "Beacon to evil-c2.net and malware-drop.org detected"
	entries := ExtractIOCsFromText(text, "test")

	var domains []string
	for _, e := range entries {
		if e.Type == IOCTypeDomain {
			domains = append(domains, e.Value)
		}
	}
	if len(domains) != 2 {
		t.Errorf("extracted %d domains, want 2: %v", len(domains), domains)
	}
}

func TestExtractDomainsFiltersCommon(t *testing.T) {
	text := "Traffic to google.com and microsoft.com is normal, but evil-c2.net is not"
	entries := ExtractIOCsFromText(text, "test")

	var domains []string
	for _, e := range entries {
		if e.Type == IOCTypeDomain {
			domains = append(domains, e.Value)
		}
	}
	if len(domains) != 1 {
		t.Fatalf("extracted %d domains, want 1: %v", len(domains), domains)
	}
	if domains[0] != "evil-c2.net" {
		t.Errorf("domain = %q, want %q", domains[0], "evil-c2.net")
	}
}

func TestExtractHashes(t *testing.T) {
	sha256 := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	sha1 := "da39a3ee5e6b4b0d3255bfef95601890afd80709"
	md5 := "d41d8cd98f00b204e9800998ecf8427e"

	text := "Hashes: " + sha256 + " " + sha1 + " " + md5
	entries := ExtractIOCsFromText(text, "test")

	counts := make(map[string]int)
	for _, e := range entries {
		counts[e.Type]++
	}

	if counts[IOCTypeHashSHA256] != 1 {
		t.Errorf("SHA256 count = %d, want 1", counts[IOCTypeHashSHA256])
	}
	if counts[IOCTypeHashSHA1] != 1 {
		t.Errorf("SHA1 count = %d, want 1", counts[IOCTypeHashSHA1])
	}
	if counts[IOCTypeHashMD5] != 1 {
		t.Errorf("MD5 count = %d, want 1", counts[IOCTypeHashMD5])
	}
}

func TestExtractCVEs(t *testing.T) {
	text := "Exploiting CVE-2021-44228 and CVE-2023-12345 in the wild"
	entries := ExtractIOCsFromText(text, "test")

	var cves []string
	for _, e := range entries {
		if e.Type == IOCTypeCVE {
			cves = append(cves, e.Value)
		}
	}
	if len(cves) != 2 {
		t.Fatalf("extracted %d CVEs, want 2: %v", len(cves), cves)
	}
	for _, c := range cves {
		if !strings.HasPrefix(c, "CVE-") {
			t.Errorf("CVE %q does not start with CVE-", c)
		}
	}
}

func TestExtractURLs(t *testing.T) {
	text := "Download from https://evil.com/payload.exe and http://c2.bad.org/cmd"
	entries := ExtractIOCsFromText(text, "test")

	var urls []string
	for _, e := range entries {
		if e.Type == IOCTypeURL {
			urls = append(urls, e.Value)
		}
	}
	if len(urls) != 2 {
		t.Errorf("extracted %d URLs, want 2: %v", len(urls), urls)
	}
}

func TestExtractSourcePreserved(t *testing.T) {
	text := "IP: 8.8.8.8"
	entries := ExtractIOCsFromText(text, "abuse-ch")
	if len(entries) == 0 {
		t.Fatal("no entries extracted")
	}
	if entries[0].Source != "abuse-ch" {
		t.Errorf("source = %q, want %q", entries[0].Source, "abuse-ch")
	}
}
