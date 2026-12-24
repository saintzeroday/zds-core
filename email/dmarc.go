package email

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DMARCAnalysis holds the parsed components of a DMARC record.
type DMARCAnalysis struct {
	Version         string   `json:"version"`
	Policy          string   `json:"policy"`
	SubdomainPolicy string   `json:"subdomain_policy"`
	Pct             int      `json:"pct"`
	RUA             string   `json:"rua"`
	RUF             string   `json:"ruf"`
	ADKIM           string   `json:"adkim"`
	ASPF            string   `json:"aspf"`
	Issues          []string `json:"issues"`
}

// ParseDMARC parses a DMARC TXT record into its components.
func ParseDMARC(record string) (*DMARCAnalysis, error) {
	record = strings.TrimSpace(record)
	if record == "" {
		return nil, fmt.Errorf("empty dmarc record")
	}

	a := &DMARCAnalysis{
		Pct:   100, // default
		ADKIM: "relaxed",
		ASPF:  "relaxed",
	}

	parts := strings.Split(record, ";")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		idx := strings.Index(p, "=")
		if idx < 0 {
			continue
		}
		tag := strings.TrimSpace(p[:idx])
		val := strings.TrimSpace(p[idx+1:])

		switch tag {
		case "v":
			a.Version = val
		case "p":
			a.Policy = val
		case "sp":
			a.SubdomainPolicy = val
		case "pct":
			n, err := strconv.Atoi(val)
			if err == nil {
				a.Pct = n
			}
		case "rua":
			a.RUA = val
		case "ruf":
			a.RUF = val
		case "adkim":
			switch val {
			case "s":
				a.ADKIM = "strict"
			case "r":
				a.ADKIM = "relaxed"
			}
		case "aspf":
			switch val {
			case "s":
				a.ASPF = "strict"
			case "r":
				a.ASPF = "relaxed"
			}
		}
	}

	if a.Version != "DMARC1" {
		return nil, fmt.Errorf("invalid dmarc record: must have v=DMARC1")
	}

	if a.Policy == "" {
		a.Issues = append(a.Issues, "no policy specified")
	} else if a.Policy == "none" {
		a.Issues = append(a.Issues, "policy is none which only monitors without enforcement")
	} else if a.Policy == "quarantine" {
		a.Issues = append(a.Issues, "policy is quarantine instead of reject")
	}

	if a.Pct < 100 {
		a.Issues = append(a.Issues, fmt.Sprintf("pct=%d applies policy to only %d%% of messages", a.Pct, a.Pct))
	}

	if a.RUA == "" {
		a.Issues = append(a.Issues, "no aggregate report uri (rua) configured")
	}

	return a, nil
}

// AnalyzeDMARC scores a DMARC record from 0-100.
func AnalyzeDMARC(record string) (valid bool, score int, issues []string) {
	if strings.TrimSpace(record) == "" {
		return false, 0, []string{"no dmarc record found"}
	}

	a, err := ParseDMARC(record)
	if err != nil {
		return false, 0, []string{err.Error()}
	}

	score = 100

	switch a.Policy {
	case "reject":
		// good
	case "quarantine":
		score -= 30
	case "none":
		score -= 50
	default:
		score -= 50
	}

	if a.Pct < 100 {
		score -= 10
	}

	if a.RUA == "" {
		score -= 10
	}

	issues = a.Issues

	if score < 0 {
		score = 0
	}

	return true, score, issues
}

// xmlFeedback is the top-level XML structure of a DMARC aggregate report.
type xmlFeedback struct {
	XMLName        xml.Name          `xml:"feedback"`
	ReportMetadata xmlReportMetadata `xml:"report_metadata"`
	PolicyPub      xmlPolicyPub      `xml:"policy_published"`
	Records        []xmlRecord       `xml:"record"`
}

type xmlReportMetadata struct {
	OrgName   string       `xml:"org_name"`
	Email     string       `xml:"email"`
	ReportID  string       `xml:"report_id"`
	DateRange xmlDateRange `xml:"date_range"`
}

type xmlDateRange struct {
	Begin int64 `xml:"begin"`
	End   int64 `xml:"end"`
}

type xmlPolicyPub struct {
	Domain string `xml:"domain"`
	P      string `xml:"p"`
}

type xmlRecord struct {
	Row         xmlRow         `xml:"row"`
	Identifiers xmlIdentifiers `xml:"identifiers"`
}

type xmlRow struct {
	SourceIP        string             `xml:"source_ip"`
	Count           int                `xml:"count"`
	PolicyEvaluated xmlPolicyEvaluated `xml:"policy_evaluated"`
}

type xmlPolicyEvaluated struct {
	Disposition string `xml:"disposition"`
	DKIM        string `xml:"dkim"`
	SPF         string `xml:"spf"`
}

type xmlIdentifiers struct {
	HeaderFrom   string `xml:"header_from"`
	EnvelopeFrom string `xml:"envelope_from"`
}

// ParseDMARCReport parses a DMARC aggregate report from XML.
func ParseDMARCReport(xmlData []byte) (*DMARCReport, error) {
	var fb xmlFeedback
	if err := xml.Unmarshal(xmlData, &fb); err != nil {
		return nil, fmt.Errorf("failed to parse dmarc report xml: %w", err)
	}

	report := &DMARCReport{
		OrgName:         fb.ReportMetadata.OrgName,
		Email:           fb.ReportMetadata.Email,
		ReportID:        fb.ReportMetadata.ReportID,
		DateRangeBegin:  time.Unix(fb.ReportMetadata.DateRange.Begin, 0).UTC(),
		DateRangeEnd:    time.Unix(fb.ReportMetadata.DateRange.End, 0).UTC(),
		Domain:          fb.PolicyPub.Domain,
		PolicyPublished: fb.PolicyPub.P,
	}

	for _, r := range fb.Records {
		rec := DMARCRecord{
			SourceIP:     r.Row.SourceIP,
			Count:        r.Row.Count,
			Disposition:  r.Row.PolicyEvaluated.Disposition,
			DKIM:         r.Row.PolicyEvaluated.DKIM,
			SPF:          r.Row.PolicyEvaluated.SPF,
			HeaderFrom:   r.Identifiers.HeaderFrom,
			EnvelopeFrom: r.Identifiers.EnvelopeFrom,
		}
		report.Records = append(report.Records, rec)
		report.TotalMessages += rec.Count
		if rec.DKIM == "pass" && rec.SPF == "pass" {
			report.PassCount += rec.Count
		} else {
			report.FailCount += rec.Count
		}
	}

	return report, nil
}
