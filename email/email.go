// Package email assesses a domain's email-authentication posture by parsing and
// scoring its SPF, DKIM, and DMARC DNS records, plus parsing inbound DMARC
// aggregate reports and tracking user phishing reports.
//
// Entry points: ParseSPF/ParseDKIM/ParseDMARC turn a raw TXT record into a
// typed analysis with an Issues list; the Analyze* counterparts return a 0-100
// sub-score. ScoreDomain (scorer.go) combines them into a single weighted
// posture score (SPF 30% / DMARC 40% / DKIM 30%). ParseDMARCReport ingests the
// XML aggregate reports that receivers mail back under a record's rua= address.
//
// Where to look if it breaks: parsers are string/tag based and tolerant of
// whitespace; an unexpectedly low score is usually a real record weakness
// (~all/?all SPF, p=none DMARC, sub-1024-bit DKIM key) flagged in Issues, not a
// parse bug.
package email

import (
	"bufio"
	"net"
	"net/textproto"
	"strings"
	"time"
)

// DomainPosture represents the email security posture of a domain.
type DomainPosture struct {
	Domain       string    `json:"domain"`
	SPFRecord    string    `json:"spf_record"`
	SPFValid     bool      `json:"spf_valid"`
	SPFDetails   string    `json:"spf_details"`
	DKIMSelector string    `json:"dkim_selector"`
	DKIMRecord   string    `json:"dkim_record"`
	DKIMValid    bool      `json:"dkim_valid"`
	DMARCRecord  string    `json:"dmarc_record"`
	DMARCPolicy  string    `json:"dmarc_policy"`
	DMARCPct     int       `json:"dmarc_pct"`
	DMARCRua     string    `json:"dmarc_rua"`
	DMARCRuf     string    `json:"dmarc_ruf"`
	Score        int       `json:"score"`
	Issues       []string  `json:"issues"`
	CheckedAt    time.Time `json:"checked_at"`
}

// PhishingReport represents a user-reported message, not a verified phishing verdict.
// Headers and address fields are untrusted, potentially sensitive private metadata.
// SenderIP, when parsed from raw headers, is an unverified hop claim, not origin identity.
type PhishingReport struct {
	ID           int64     `json:"id"`
	TenantID     int64     `json:"tenant_id"`
	ReportedBy   string    `json:"reported_by"`
	ReportedAt   time.Time `json:"reported_at"`
	Subject      string    `json:"subject"`
	Sender       string    `json:"sender"`
	SenderIP     string    `json:"sender_ip"`
	Recipients   string    `json:"recipients"`
	URLs         []string  `json:"urls"`
	Attachments  []string  `json:"attachments"`
	Headers      string    `json:"headers"`
	Verdict      string    `json:"verdict"`
	AnalystNotes string    `json:"analyst_notes"`
	Severity     string    `json:"severity"`
}

// DMARCReport represents an aggregate DMARC report.
type DMARCReport struct {
	OrgName         string        `json:"org_name"`
	Email           string        `json:"email"`
	ReportID        string        `json:"report_id"`
	DateRangeBegin  time.Time     `json:"date_range_begin"`
	DateRangeEnd    time.Time     `json:"date_range_end"`
	Domain          string        `json:"domain"`
	PolicyPublished string        `json:"policy_published"`
	Records         []DMARCRecord `json:"records"`
	TotalMessages   int           `json:"total_messages"`
	PassCount       int           `json:"pass_count"`
	FailCount       int           `json:"fail_count"`
}

// DMARCRecord is a single row in a DMARC aggregate report.
type DMARCRecord struct {
	SourceIP     string `json:"source_ip"`
	Count        int    `json:"count"`
	Disposition  string `json:"disposition"`
	DKIM         string `json:"dkim"`
	SPF          string `json:"spf"`
	HeaderFrom   string `json:"header_from"`
	EnvelopeFrom string `json:"envelope_from"`
}

// ExtractSenderIP returns the first syntactically valid bracketed IP in an actual
// Received field, in supplied field order. It is a best-effort UNTRUSTED hop claim,
// not authenticated sender identity or an inferred trusted SMTP boundary. Invalid
// headers or inputs exceeding 32 KiB return empty; body text is never inspected.
func ExtractSenderIP(headers string) string {
	if len(headers) > 32<<10 {
		return ""
	}
	h, err := textproto.NewReader(bufio.NewReader(strings.NewReader(headers + "\r\n\r\n"))).ReadMIMEHeader()
	if err != nil {
		return ""
	}
	for _, field := range h.Values("Received") {
		if ip := extractBracketedIP(field); ip != "" {
			return ip
		}
	}
	return ""
}

func extractBracketedIP(field string) string {
	for {
		start := strings.IndexByte(field, '[')
		if start < 0 {
			return ""
		}
		field = field[start+1:]
		end := strings.IndexByte(field, ']')
		if end < 0 {
			return ""
		}
		candidate := field[:end]
		if len(candidate) >= 5 && strings.EqualFold(candidate[:5], "IPv6:") {
			candidate = candidate[5:]
		}
		if ip := net.ParseIP(candidate); ip != nil {
			return ip.String()
		}
		field = field[end+1:]
	}
}
