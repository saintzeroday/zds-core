package email

import (
	"strings"
	"testing"
)

func TestParseSPF(t *testing.T) {
	record := "v=spf1 include:_spf.google.com ip4:192.168.1.0/24 -all"
	a, err := ParseSPF(record)
	if err != nil {
		t.Fatalf("ParseSPF(%q) error: %v", record, err)
	}
	if a.Version != "spf1" {
		t.Errorf("ParseSPF(%q) version = %q, want %q", record, a.Version, "spf1")
	}
	if a.AllQualifier != "-all" {
		t.Errorf("ParseSPF(%q) AllQualifier = %q, want %q", record, a.AllQualifier, "-all")
	}
	if len(a.Includes) != 1 || a.Includes[0] != "_spf.google.com" {
		t.Errorf("ParseSPF(%q) Includes = %v, want [_spf.google.com]", record, a.Includes)
	}
	if len(a.IPNets) != 1 || a.IPNets[0] != "192.168.1.0/24" {
		t.Errorf("ParseSPF(%q) IPNets = %v, want [192.168.1.0/24]", record, a.IPNets)
	}
	if a.LookupCount != 1 {
		t.Errorf("ParseSPF(%q) LookupCount = %d, want 1", record, a.LookupCount)
	}
	if len(a.Issues) != 0 {
		t.Errorf("ParseSPF(%q) Issues = %v, want none", record, a.Issues)
	}
}

func TestParseSPFTooManyLookups(t *testing.T) {
	record := "v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com include:f.com include:g.com include:h.com include:i.com include:j.com include:k.com -all"
	a, err := ParseSPF(record)
	if err != nil {
		t.Fatalf("ParseSPF() error: %v", err)
	}
	if a.LookupCount != 11 {
		t.Errorf("ParseSPF() LookupCount = %d, want 11", a.LookupCount)
	}
	found := false
	for _, issue := range a.Issues {
		if issue == "too many dns lookups: 11 (limit is 10)" {
			found = true
		}
	}
	if !found {
		t.Errorf("ParseSPF() Issues = %v, want lookup limit warning", a.Issues)
	}
}

func TestParseSPFSoftFail(t *testing.T) {
	record := "v=spf1 include:example.com ~all"
	a, err := ParseSPF(record)
	if err != nil {
		t.Fatalf("ParseSPF() error: %v", err)
	}
	if a.AllQualifier != "~all" {
		t.Errorf("ParseSPF() AllQualifier = %q, want %q", a.AllQualifier, "~all")
	}
	found := false
	for _, issue := range a.Issues {
		if issue == "uses ~all (softfail) instead of -all" {
			found = true
		}
	}
	if !found {
		t.Errorf("ParseSPF() Issues = %v, want softfail warning", a.Issues)
	}
}

func TestAnalyzeSPF(t *testing.T) {
	tests := []struct {
		name      string
		record    string
		wantValid bool
		wantScore int
	}{
		{
			name:      "perfect record",
			record:    "v=spf1 include:_spf.google.com -all",
			wantValid: true,
			wantScore: 100,
		},
		{
			name:      "softfail",
			record:    "v=spf1 include:example.com ~all",
			wantValid: true,
			wantScore: 80,
		},
		{
			name:      "plus all",
			record:    "v=spf1 +all",
			wantValid: true,
			wantScore: 60,
		},
		{
			name:      "neutral all",
			record:    "v=spf1 ?all",
			wantValid: true,
			wantScore: 60,
		},
		{
			name:      "no record",
			record:    "",
			wantValid: false,
			wantScore: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			valid, score, _ := AnalyzeSPF(tc.record)
			if valid != tc.wantValid {
				t.Errorf("AnalyzeSPF(%q) valid = %v, want %v", tc.record, valid, tc.wantValid)
			}
			if score != tc.wantScore {
				t.Errorf("AnalyzeSPF(%q) score = %d, want %d", tc.record, score, tc.wantScore)
			}
		})
	}
}

func TestParseDMARC(t *testing.T) {
	record := "v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.com; ruf=mailto:forensic@example.com; adkim=s; aspf=s"
	a, err := ParseDMARC(record)
	if err != nil {
		t.Fatalf("ParseDMARC(%q) error: %v", record, err)
	}
	if a.Version != "DMARC1" {
		t.Errorf("ParseDMARC() Version = %q, want %q", a.Version, "DMARC1")
	}
	if a.Policy != "reject" {
		t.Errorf("ParseDMARC() Policy = %q, want %q", a.Policy, "reject")
	}
	if a.Pct != 100 {
		t.Errorf("ParseDMARC() Pct = %d, want 100", a.Pct)
	}
	if a.RUA != "mailto:dmarc@example.com" {
		t.Errorf("ParseDMARC() RUA = %q, want %q", a.RUA, "mailto:dmarc@example.com")
	}
	if a.ADKIM != "strict" {
		t.Errorf("ParseDMARC() ADKIM = %q, want %q", a.ADKIM, "strict")
	}
	if a.ASPF != "strict" {
		t.Errorf("ParseDMARC() ASPF = %q, want %q", a.ASPF, "strict")
	}
	if len(a.Issues) != 0 {
		t.Errorf("ParseDMARC() Issues = %v, want none", a.Issues)
	}
}

func TestParseDMARCNone(t *testing.T) {
	record := "v=DMARC1; p=none"
	a, err := ParseDMARC(record)
	if err != nil {
		t.Fatalf("ParseDMARC() error: %v", err)
	}
	if a.Policy != "none" {
		t.Errorf("ParseDMARC() Policy = %q, want %q", a.Policy, "none")
	}
	found := false
	for _, issue := range a.Issues {
		if issue == "policy is none which only monitors without enforcement" {
			found = true
		}
	}
	if !found {
		t.Errorf("ParseDMARC() Issues = %v, want p=none warning", a.Issues)
	}
}

func TestAnalyzeDMARC(t *testing.T) {
	tests := []struct {
		name      string
		record    string
		wantValid bool
		wantScore int
	}{
		{
			name:      "perfect reject with rua",
			record:    "v=DMARC1; p=reject; pct=100; rua=mailto:d@example.com",
			wantValid: true,
			wantScore: 100,
		},
		{
			name:      "quarantine",
			record:    "v=DMARC1; p=quarantine; rua=mailto:d@example.com",
			wantValid: true,
			wantScore: 70,
		},
		{
			name:      "none policy",
			record:    "v=DMARC1; p=none; rua=mailto:d@example.com",
			wantValid: true,
			wantScore: 50,
		},
		{
			name:      "reject low pct no rua",
			record:    "v=DMARC1; p=reject; pct=50",
			wantValid: true,
			wantScore: 80,
		},
		{
			name:      "no record",
			record:    "",
			wantValid: false,
			wantScore: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			valid, score, _ := AnalyzeDMARC(tc.record)
			if valid != tc.wantValid {
				t.Errorf("AnalyzeDMARC(%q) valid = %v, want %v", tc.record, valid, tc.wantValid)
			}
			if score != tc.wantScore {
				t.Errorf("AnalyzeDMARC(%q) score = %d, want %d", tc.record, score, tc.wantScore)
			}
		})
	}
}

func TestParseDMARCReport(t *testing.T) {
	xmlData := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>Google</org_name>
    <email>noreply@google.com</email>
    <report_id>abc123</report_id>
    <date_range>
      <begin>1709510400</begin>
      <end>1709596800</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>example.com</domain>
    <p>reject</p>
  </policy_published>
  <record>
    <row>
      <source_ip>203.0.113.1</source_ip>
      <count>10</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>example.com</header_from>
      <envelope_from>example.com</envelope_from>
    </identifiers>
  </record>
  <record>
    <row>
      <source_ip>198.51.100.5</source_ip>
      <count>3</count>
      <policy_evaluated>
        <disposition>reject</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>example.com</header_from>
      <envelope_from>spoofed.com</envelope_from>
    </identifiers>
  </record>
</feedback>`)

	report, err := ParseDMARCReport(xmlData)
	if err != nil {
		t.Fatalf("ParseDMARCReport() error: %v", err)
	}
	if report.OrgName != "Google" {
		t.Errorf("ParseDMARCReport() OrgName = %q, want %q", report.OrgName, "Google")
	}
	if report.ReportID != "abc123" {
		t.Errorf("ParseDMARCReport() ReportID = %q, want %q", report.ReportID, "abc123")
	}
	if report.Domain != "example.com" {
		t.Errorf("ParseDMARCReport() Domain = %q, want %q", report.Domain, "example.com")
	}
	if report.PolicyPublished != "reject" {
		t.Errorf("ParseDMARCReport() PolicyPublished = %q, want %q", report.PolicyPublished, "reject")
	}
	if len(report.Records) != 2 {
		t.Fatalf("ParseDMARCReport() Records len = %d, want 2", len(report.Records))
	}
	if report.TotalMessages != 13 {
		t.Errorf("ParseDMARCReport() TotalMessages = %d, want 13", report.TotalMessages)
	}
	if report.PassCount != 10 {
		t.Errorf("ParseDMARCReport() PassCount = %d, want 10", report.PassCount)
	}
	if report.FailCount != 3 {
		t.Errorf("ParseDMARCReport() FailCount = %d, want 3", report.FailCount)
	}

	rec := report.Records[1]
	if rec.SourceIP != "198.51.100.5" {
		t.Errorf("ParseDMARCReport() record[1].SourceIP = %q, want %q", rec.SourceIP, "198.51.100.5")
	}
	if rec.Disposition != "reject" {
		t.Errorf("ParseDMARCReport() record[1].Disposition = %q, want %q", rec.Disposition, "reject")
	}
	if rec.EnvelopeFrom != "spoofed.com" {
		t.Errorf("ParseDMARCReport() record[1].EnvelopeFrom = %q, want %q", rec.EnvelopeFrom, "spoofed.com")
	}
}

func TestParseDKIM(t *testing.T) {
	// 128-byte key = 1024 bits, valid
	record := "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC3QFmOGMFH5MRPUrBrpGbFZqfAGaQGIFwdHI7k+JJPmNwMxuQ4CjOFiXCpBKCZA6ggJLeLmSH2k5+9FiGPDnyFJrc/pV5Ph6JSmVPGo6cXMU+ycOdAt5EFCo5mQFBVCzvaMLtrgddVcKMsYAhGD9VBiRa/TNarasVxjPbGMAQSQIDAQAB"
	a, err := ParseDKIM(record)
	if err != nil {
		t.Fatalf("ParseDKIM(%q) error: %v", record, err)
	}
	if a.Version != "DKIM1" {
		t.Errorf("ParseDKIM() Version = %q, want %q", a.Version, "DKIM1")
	}
	if a.KeyType != "rsa" {
		t.Errorf("ParseDKIM() KeyType = %q, want %q", a.KeyType, "rsa")
	}
	if a.PublicKey == "" {
		t.Error("ParseDKIM() PublicKey is empty")
	}
	if len(a.Issues) != 0 {
		t.Errorf("ParseDKIM() Issues = %v, want none", a.Issues)
	}
}

func TestAnalyzeDKIM(t *testing.T) {
	tests := []struct {
		name      string
		record    string
		wantValid bool
		wantScore int
	}{
		{
			name:      "valid 1024 bit key",
			record:    "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC3QFmOGMFH5MRPUrBrpGbFZqfAGaQGIFwdHI7k+JJPmNwMxuQ4CjOFiXCpBKCZA6ggJLeLmSH2k5+9FiGPDnyFJrc/pV5Ph6JSmVPGo6cXMU+ycOdAt5EFCo5mQFBVCzvaMLtrgddVcKMsYAhGD9VBiRa/TNarasVxjPbGMAQSQIDAQAB",
			wantValid: true,
			wantScore: 100,
		},
		{
			name:      "short key",
			record:    "v=DKIM1; k=rsa; p=AQAB",
			wantValid: true,
			wantScore: 80,
		},
		{
			name:      "empty key",
			record:    "v=DKIM1; k=rsa; p=",
			wantValid: false,
			wantScore: 0,
		},
		{
			name:      "no record",
			record:    "",
			wantValid: false,
			wantScore: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			valid, score, _ := AnalyzeDKIM(tc.record)
			if valid != tc.wantValid {
				t.Errorf("AnalyzeDKIM(%q) valid = %v, want %v", tc.record, valid, tc.wantValid)
			}
			if score != tc.wantScore {
				t.Errorf("AnalyzeDKIM(%q) score = %d, want %d", tc.record, score, tc.wantScore)
			}
		})
	}
}

func TestScoreDomain(t *testing.T) {
	tests := []struct {
		name      string
		posture   DomainPosture
		wantScore int
	}{
		{
			name: "perfect posture",
			posture: DomainPosture{
				SPFRecord:   "v=spf1 include:_spf.google.com -all",
				DMARCRecord: "v=DMARC1; p=reject; pct=100; rua=mailto:d@example.com",
				DKIMRecord:  "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC3QFmOGMFH5MRPUrBrpGbFZqfAGaQGIFwdHI7k+JJPmNwMxuQ4CjOFiXCpBKCZA6ggJLeLmSH2k5+9FiGPDnyFJrc/pV5Ph6JSmVPGo6cXMU+ycOdAt5EFCo5mQFBVCzvaMLtrgddVcKMsYAhGD9VBiRa/TNarasVxjPbGMAQSQIDAQAB",
			},
			wantScore: 100,
		},
		{
			name: "no records",
			posture: DomainPosture{
				SPFRecord:   "",
				DMARCRecord: "",
				DKIMRecord:  "",
			},
			wantScore: 0,
		},
		{
			name: "mixed quality",
			posture: DomainPosture{
				SPFRecord:   "v=spf1 include:example.com ~all",
				DMARCRecord: "v=DMARC1; p=quarantine; rua=mailto:d@example.com",
				DKIMRecord:  "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC3QFmOGMFH5MRPUrBrpGbFZqfAGaQGIFwdHI7k+JJPmNwMxuQ4CjOFiXCpBKCZA6ggJLeLmSH2k5+9FiGPDnyFJrc/pV5Ph6JSmVPGo6cXMU+ycOdAt5EFCo5mQFBVCzvaMLtrgddVcKMsYAhGD9VBiRa/TNarasVxjPbGMAQSQIDAQAB",
			},
			wantScore: 82,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			score := ScoreDomain(tc.posture)
			if score != tc.wantScore {
				t.Errorf("ScoreDomain() = %d, want %d", score, tc.wantScore)
			}
		})
	}
}

func TestParsePhishingHeaders(t *testing.T) {
	headers := `Received: from mail.evil.com (unknown [198.51.100.42])
	by mx.example.com (Postfix) with ESMTP id ABC123
	for <victim@example.com>; Thu, 20 Mar 2026 10:00:00 +0000
From: "Support" <support@evil.com>
To: victim@example.com
Subject: Urgent Account Verification`

	ip := ExtractSenderIP(headers)
	if ip != "198.51.100.42" {
		t.Errorf("ExtractSenderIP() = %q, want %q", ip, "198.51.100.42")
	}
}

func TestExtractSenderIPNoIP(t *testing.T) {
	headers := `From: test@example.com
To: user@example.com
Subject: Hello`

	ip := ExtractSenderIP(headers)
	if ip != "" {
		t.Errorf("ExtractSenderIP() = %q, want empty", ip)
	}
}

func TestExtractSenderIPUntrustedReceived(t *testing.T) {
	for _, tc := range []struct{ name, headers, want string }{
		{"subject is not a hop", "Subject: [192.0.2.1]", ""},
		{"invalid octets", "Received: from x [999.999.999.999]", ""},
		{"empty octets", "Received: from x [...]", ""},
		{"ipv6", "Received: from x [IPv6:2001:db8::1]", "2001:db8::1"},
		{"folded", "received: from x\r\n [192.0.2.8]", "192.0.2.8"},
		{"other folded field", "Subject: hello\r\n Received: [192.0.2.1]", ""},
		{"body", "Subject: hello\r\n\r\nReceived: [192.0.2.1]", ""},
		{"skip invalid", "Received: [999.1.1.1] [192.0.2.2]", "192.0.2.2"},
		{"zone invalid", "Received: [fe80::1%eth0]", ""},
		{"oversized", "Received: [192.0.2.1]\r\nX-Large: " + strings.Repeat("x", 32<<10), ""},
		{"raw ipv6", "Received: [2001:db8::8]", "2001:db8::8"},
		{"invalid ipv6", "Received: [2001:db8:::8]", ""},
		{"leading zeros", "Received: [192.000.2.1]", ""},
		{"field order untrusted", "Received: [192.0.2.2]\r\nReceived: [192.0.2.3]", "192.0.2.2"},
		{"malformed field", "Received : [192.0.2.1]", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExtractSenderIP(tc.headers); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
