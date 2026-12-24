package shadowbuilder

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
)

// credentialPattern matches a known secret shape and labels its type.
type credentialPattern struct {
	typ string
	re  *regexp.Regexp
}

// credentialPatterns are evaluated in order; first match wins for a given token.
// Patterns are deliberately conservative — they identify high-signal secret
// shapes. The matched text is NEVER retained; only a CredentialFingerprint is.
var credentialPatterns = []credentialPattern{
	{"aws_access_key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"aws_secret_key", regexp.MustCompile(`(?i)aws_secret_access_key\s*[=:]\s*["']?([A-Za-z0-9/+]{40})`)},
	{"github_token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}`)},
	{"slack_token", regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)},
	{"google_api_key", regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)},
	{"openai_key", regexp.MustCompile(`sk-[A-Za-z0-9]{20,}`)},
	{"anthropic_key", regexp.MustCompile(`sk-ant-[A-Za-z0-9\-_]{20,}`)},
	{"salesforce_token", regexp.MustCompile(`(?i)(?:sf|salesforce)[_-]?(?:token|session)\s*[=:]\s*["']?([A-Za-z0-9!._]{20,})`)},
	{"private_key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	{"generic_secret", regexp.MustCompile(`(?i)(?:api[_-]?key|secret|passwd|password|token)\s*[=:]\s*["']?([A-Za-z0-9!@#$%^&*._-]{12,})`)},
}

// Redact scans content for secrets and returns REDACTED fingerprints. The raw
// content and the matched secrets are discarded; callers must never store the
// content itself. The source label records where the content came from (e.g. a
// filename or "served HTML") and is copied into each fingerprint.
//
// Redact is the single chokepoint for the "no raw secret leaves a host" rule:
// every source funnels discovered text through it and keeps only the result.
func Redact(content, source string) []CredentialFingerprint {
	var out []CredentialFingerprint
	seen := make(map[string]bool) // dedup by hash within one scan

	for _, p := range credentialPatterns {
		for _, m := range p.re.FindAllStringSubmatch(content, -1) {
			// Prefer the capture group (the secret value) when present.
			raw := m[0]
			if len(m) > 1 && m[1] != "" {
				raw = m[1]
			}
			fp := fingerprint(p.typ, raw, source)
			if seen[fp.Hash] {
				continue
			}
			seen[fp.Hash] = true
			out = append(out, fp)
		}
	}
	return out
}

// fingerprint builds a redacted reference to a single raw secret. The raw value
// exists only as a local parameter and is never returned or stored.
func fingerprint(typ, raw, source string) CredentialFingerprint {
	sum := sha256.Sum256([]byte(raw))
	last4 := raw
	if len(raw) > 4 {
		last4 = raw[len(raw)-4:]
	}
	return CredentialFingerprint{
		Type:   typ,
		Last4:  last4,
		Hash:   hex.EncodeToString(sum[:]),
		Source: source,
	}
}
