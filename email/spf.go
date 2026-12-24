package email

import (
	"fmt"
	"strings"
)

// SPFAnalysis holds the parsed components of an SPF record.
type SPFAnalysis struct {
	Version      string   `json:"version"`
	Mechanisms   []string `json:"mechanisms"`
	AllQualifier string   `json:"all_qualifier"`
	Includes     []string `json:"includes"`
	IPNets       []string `json:"ip_nets"`
	Redirects    []string `json:"redirects"`
	LookupCount  int      `json:"lookup_count"`
	Issues       []string `json:"issues"`
}

// ParseSPF parses an SPF TXT record into its components.
func ParseSPF(record string) (*SPFAnalysis, error) {
	record = strings.TrimSpace(record)
	if record == "" {
		return nil, fmt.Errorf("empty spf record")
	}
	if !strings.HasPrefix(record, "v=spf1") {
		return nil, fmt.Errorf("invalid spf record: must start with v=spf1")
	}

	a := &SPFAnalysis{
		Version: "spf1",
	}

	parts := strings.Fields(record)
	for _, p := range parts[1:] { // skip v=spf1
		a.Mechanisms = append(a.Mechanisms, p)
		lower := strings.ToLower(p)

		switch {
		case lower == "+all" || lower == "all":
			a.AllQualifier = "+all"
		case lower == "-all":
			a.AllQualifier = "-all"
		case lower == "~all":
			a.AllQualifier = "~all"
		case lower == "?all":
			a.AllQualifier = "?all"
		case strings.HasPrefix(lower, "include:"):
			domain := p[len("include:"):]
			a.Includes = append(a.Includes, domain)
			a.LookupCount++
		case strings.HasPrefix(lower, "ip4:") || strings.HasPrefix(lower, "ip6:"):
			a.IPNets = append(a.IPNets, p[4:])
		case strings.HasPrefix(lower, "redirect="):
			domain := p[len("redirect="):]
			a.Redirects = append(a.Redirects, domain)
			a.LookupCount++
		case lower == "a" || strings.HasPrefix(lower, "a:") || strings.HasPrefix(lower, "a/"):
			a.LookupCount++
		case lower == "mx" || strings.HasPrefix(lower, "mx:") || strings.HasPrefix(lower, "mx/"):
			a.LookupCount++
		case lower == "ptr" || strings.HasPrefix(lower, "ptr:"):
			a.LookupCount++
		case strings.HasPrefix(lower, "exists:"):
			a.LookupCount++
		}
	}

	// validate
	if a.AllQualifier == "+all" || a.AllQualifier == "" {
		if a.AllQualifier == "+all" {
			a.Issues = append(a.Issues, "uses +all which allows any server to send")
		}
	}
	if a.AllQualifier == "~all" {
		a.Issues = append(a.Issues, "uses ~all (softfail) instead of -all")
	}
	if a.AllQualifier == "?all" {
		a.Issues = append(a.Issues, "uses ?all (neutral) which provides no protection")
	}
	if a.LookupCount > 10 {
		a.Issues = append(a.Issues, fmt.Sprintf("too many dns lookups: %d (limit is 10)", a.LookupCount))
	}

	return a, nil
}

// AnalyzeSPF scores an SPF record from 0-100.
func AnalyzeSPF(record string) (valid bool, score int, issues []string) {
	if strings.TrimSpace(record) == "" {
		return false, 0, []string{"no spf record found"}
	}

	a, err := ParseSPF(record)
	if err != nil {
		return false, 0, []string{err.Error()}
	}

	score = 100

	switch a.AllQualifier {
	case "-all":
		// good, no deduction
	case "~all":
		score -= 20
	case "+all", "":
		score -= 40
	case "?all":
		score -= 40
	}

	if a.LookupCount > 10 {
		score -= 30
	}

	issues = a.Issues

	if score < 0 {
		score = 0
	}

	return true, score, issues
}
