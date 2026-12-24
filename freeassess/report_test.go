package freeassess

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func sampleResult() *Result {
	return &Result{
		Domain:       "example.com",
		FinishedAt:   time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC),
		PostureScore: 52,
		PostureGrade: "D",
		Shodan: &ShodanResult{
			TotalOpen:  3,
			TotalVulns: 1,
			Hosts: []HostExposure{
				{
					IP:        "93.184.216.35",
					Hostnames: []string{"vpn.example.com"},
					Org:       "Example Org",
					OpenPorts: []int{443, 3389},
					Services:  []HostService{{Port: 443, Product: "nginx", Version: "1.18.0"}},
					Vulns:     []string{"CVE-2019-0708"},
				},
			},
		},
		Findings: []Finding{
			{ID: "exposure-93.184.216.35-3389", Title: "Remote Desktop (RDP) is exposed to the internet on vpn.example.com (93.184.216.35)", Severity: SeverityCritical, Category: "exposure", Description: "Port 3389 is reachable from anywhere.", Fix: "Put RDP behind your VPN."},
			{ID: "email-no-spf", Title: "No SPF record", Severity: SeverityHigh, Category: "email", Description: "Anyone can forge email.", Fix: "Add an SPF TXT record."},
			{ID: "email-no-dmarc", Title: "No DMARC record", Severity: SeverityHigh, Category: "email", Description: "No spoofing protection.", Fix: "Add a DMARC record."},
			{ID: "email-no-dkim", Title: "No DKIM signature", Severity: SeverityMedium, Category: "email", Description: "No signing.", Fix: "Enable DKIM."},
		},
		Limitations: limitations(),
	}
}

func TestRenderHTML(t *testing.T) {
	html, err := RenderHTML(sampleResult(), "https://assess.test/free-assessment/unsubscribe?token=abc")
	if err != nil {
		t.Fatalf("RenderHTML() error: %v", err)
	}
	s := string(html)

	wants := []struct {
		what, substr string
	}{
		{"posture score", "52"},
		{"grade", "GRADE D"},
		{"domain", "example.com"},
		{"top-findings header", "top"},
		{"RDP finding surfaces", "Remote Desktop"},
		{"a concrete fix appears", "How to fix it"},
		{"dedicated shodan section", "exposed to the internet"},
		{"open port shown", "3389"},
		{"limitations section", "can NOT see"},
		{"plain-english port gloss", "numbered door"},
		{"unsubscribe link", "unsubscribe?token=abc"},
	}
	for _, w := range wants {
		if !strings.Contains(s, w.substr) {
			t.Errorf("HTML missing %s (substring %q)", w.what, w.substr)
		}
	}

	// Exactly the three highest-severity findings appear in the "fix first"
	// block (critical, high, high) — the medium DKIM one must not be in the top.
	topBlock := s[strings.Index(s, "fix first"):strings.Index(s, "exposed to the internet")]
	if strings.Contains(topBlock, "No DKIM") {
		t.Error("medium-severity finding leaked into the top-3 block")
	}
}

func TestRenderHTML_EscapesInjection(t *testing.T) {
	r := sampleResult()
	r.Domain = `evil<script>alert(1)</script>`
	html, err := RenderHTML(r, "")
	if err != nil {
		t.Fatalf("RenderHTML() error: %v", err)
	}
	if bytes.Contains(html, []byte("<script>alert(1)")) {
		t.Error("domain was not HTML-escaped — XSS risk in report")
	}
}

func TestRenderPDF(t *testing.T) {
	pdf, err := RenderPDF(sampleResult())
	if err != nil {
		t.Fatalf("RenderPDF() error: %v", err)
	}
	if len(pdf) < 800 {
		t.Errorf("PDF suspiciously small: %d bytes", len(pdf))
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Error("output is not a valid PDF (missing %PDF- header)")
	}
}

func TestRenderHTML_NoFindings(t *testing.T) {
	r := &Result{
		Domain:       "clean.example",
		FinishedAt:   time.Now(),
		PostureScore: 100,
		PostureGrade: "A",
		Limitations:  limitations(),
	}
	html, err := RenderHTML(r, "")
	if err != nil {
		t.Fatalf("RenderHTML() error: %v", err)
	}
	s := string(html)
	if !strings.Contains(s, "GRADE A") || !strings.Contains(s, "can NOT see") {
		t.Error("clean report should still render score and limitations")
	}
}
