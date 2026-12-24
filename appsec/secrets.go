package appsec

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

// SecretRule defines a pattern for detecting secrets in code.
type SecretRule struct {
	ID       string
	Name     string
	Category string
	Pattern  *regexp.Regexp
	Severity string
}

// DefaultSecretRules returns the built-in secret detection rules.
func DefaultSecretRules() []SecretRule {
	return []SecretRule{
		{
			ID:       "aws-access-key",
			Name:     "AWS Access Key",
			Category: "api_key",
			Pattern:  regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
			Severity: "critical",
		},
		{
			ID:       "aws-secret-key",
			Name:     "AWS Secret Key",
			Category: "api_key",
			Pattern:  regexp.MustCompile(`(?i)aws(.{0,20})?['"][0-9a-zA-Z/+]{40}['"]`),
			Severity: "critical",
		},
		{
			ID:       "github-token",
			Name:     "GitHub Token",
			Category: "token",
			Pattern:  regexp.MustCompile(`(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}`),
			Severity: "high",
		},
		{
			ID:       "generic-api-key",
			Name:     "Generic API Key",
			Category: "api_key",
			Pattern:  regexp.MustCompile(`(?i)(api[_-]?key|apikey)\s*[:=]\s*['"][A-Za-z0-9]{20,}['"]`),
			Severity: "medium",
		},
		{
			ID:       "private-key",
			Name:     "Private Key",
			Category: "private_key",
			Pattern:  regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`),
			Severity: "critical",
		},
		{
			ID:       "generic-password",
			Name:     "Generic Password",
			Category: "password",
			Pattern:  regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*['"][^'"]{8,}['"]`),
			Severity: "high",
		},
		{
			ID:       "generic-secret",
			Name:     "Generic Secret",
			Category: "token",
			Pattern:  regexp.MustCompile(`(?i)(secret|token)\s*[:=]\s*['"][A-Za-z0-9+/=]{20,}['"]`),
			Severity: "medium",
		},
		{
			ID:       "jwt",
			Name:     "JWT",
			Category: "token",
			Pattern:  regexp.MustCompile(`eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*`),
			Severity: "high",
		},
		{
			ID:       "slack-webhook",
			Name:     "Slack Webhook",
			Category: "api_key",
			Pattern:  regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+`),
			Severity: "high",
		},
		{
			ID:       "connection-string",
			Name:     "Connection String",
			Category: "password",
			Pattern:  regexp.MustCompile(`(?i)(mongodb|postgres|mysql|redis)://[^\s]+`),
			Severity: "high",
		},
	}
}

// ScanContent scans content against the provided rules and returns secret findings.
func ScanContent(content []byte, filename string, rules []SecretRule) ([]SecretFinding, error) {
	if len(content) == 0 {
		return nil, nil
	}

	lines := strings.Split(string(content), "\n")
	var findings []SecretFinding
	now := time.Now()

	for _, rule := range rules {
		for i, line := range lines {
			matches := rule.Pattern.FindAllString(line, -1)
			for _, match := range matches {
				findings = append(findings, SecretFinding{
					RuleID:     rule.ID,
					Category:   rule.Category,
					FilePath:   filename,
					LineNumber: i + 1,
					Match:      RedactSecret(match),
					Entropy:    ShannonEntropy(match),
					Severity:   rule.Severity,
					State:      "open",
					DetectedAt: now,
				})
			}
		}
	}

	return findings, nil
}

// ShannonEntropy calculates the Shannon entropy of a string.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}

	freq := make(map[rune]float64)
	for _, c := range s {
		freq[c]++
	}

	length := float64(len([]rune(s)))
	var entropy float64
	for _, count := range freq {
		p := count / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return math.Round(entropy*100) / 100
}

// RedactSecret keeps the first 4 characters and replaces the rest with asterisks.
func RedactSecret(match string) string {
	if len(match) <= 4 {
		return strings.Repeat("*", len(match))
	}
	return fmt.Sprintf("%s%s", match[:4], strings.Repeat("*", len(match)-4))
}
