package datasec

import (
	"fmt"
	"regexp"
	"strings"
)

// DefaultRules returns the built-in data classification rules.
func DefaultRules() []ClassificationRule {
	return []ClassificationRule{
		{
			ID:          "pii-ssn",
			Name:        "Social Security Number",
			Category:    "pii",
			Pattern:     `\b\d{3}-\d{2}-\d{4}\b`,
			Description: "US Social Security Number in XXX-XX-XXXX format",
			Severity:    "critical",
		},
		{
			ID:          "pci-visa",
			Name:        "Credit Card (Visa)",
			Category:    "pci",
			Pattern:     `\b4\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`,
			Description: "Visa credit card number",
			Severity:    "critical",
		},
		{
			ID:          "pci-mc",
			Name:        "Credit Card (Mastercard)",
			Category:    "pci",
			Pattern:     `\b5[1-5]\d{2}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`,
			Description: "Mastercard credit card number",
			Severity:    "critical",
		},
		{
			ID:          "pii-email",
			Name:        "Email Address",
			Category:    "pii",
			Pattern:     `\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`,
			Description: "Email address",
			Severity:    "medium",
		},
		{
			ID:          "pii-phone",
			Name:        "Phone Number",
			Category:    "pii",
			Pattern:     `\b\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}\b`,
			Description: "US phone number",
			Severity:    "medium",
		},
		{
			ID:          "cred-aws",
			Name:        "AWS Access Key",
			Category:    "credentials",
			Pattern:     `\bAKIA[0-9A-Z]{16}\b`,
			Description: "AWS access key ID",
			Severity:    "critical",
		},
		{
			ID:          "cred-privkey",
			Name:        "Private Key",
			Category:    "credentials",
			Pattern:     `-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----`,
			Description: "PEM-encoded private key header",
			Severity:    "critical",
		},
		{
			ID:          "cred-github",
			Name:        "GitHub Token",
			Category:    "credentials",
			Pattern:     `\b(ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9_]{36,}\b`,
			Description: "GitHub personal access token or OAuth token",
			Severity:    "critical",
		},
		{
			ID:          "phi-mrn",
			Name:        "PHI/Medical Record",
			Category:    "phi",
			Pattern:     `(?i)\b(MRN|medical record|patient id|DOB)\b`,
			Description: "Protected health information identifiers",
			Severity:    "high",
		},
		{
			ID:          "cui-marking",
			Name:        "CUI Marking",
			Category:    "cui",
			Pattern:     `(?i)\b(CUI|CONTROLLED UNCLASSIFIED|FOUO)\b`,
			Description: "Controlled Unclassified Information markings",
			Severity:    "high",
		},
	}
}

// ClassifyContent scans content against all provided rules and returns matches.
func ClassifyContent(content []byte, rules []ClassificationRule) ([]ClassificationResult, error) {
	var results []ClassificationResult
	text := string(content)

	for _, rule := range rules {
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid pattern for rule %s: %w", rule.ID, err)
		}

		matches := re.FindAllString(text, -1)
		if len(matches) == 0 {
			continue
		}

		results = append(results, ClassificationResult{
			RuleID:      rule.ID,
			RuleName:    rule.Name,
			Category:    rule.Category,
			MatchCount:  len(matches),
			SampleMatch: RedactMatch(matches[0]),
			Severity:    rule.Severity,
		})
	}

	return results, nil
}

// RedactMatch replaces middle characters with asterisks, keeping first 2 and last 2.
func RedactMatch(match string) string {
	if len(match) <= 4 {
		return match
	}
	middle := strings.Repeat("*", len(match)-4)
	return match[:2] + middle + match[len(match)-2:]
}

// LuhnCheck validates a number string using the Luhn algorithm.
// Spaces and dashes are stripped before validation.
func LuhnCheck(number string) bool {
	// Strip spaces and dashes.
	cleaned := strings.NewReplacer(" ", "", "-", "").Replace(number)
	if len(cleaned) == 0 {
		return false
	}

	sum := 0
	double := false
	for i := len(cleaned) - 1; i >= 0; i-- {
		d := int(cleaned[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}
