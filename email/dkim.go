package email

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// DKIMAnalysis holds the parsed components of a DKIM record.
type DKIMAnalysis struct {
	Version        string   `json:"version"`
	KeyType        string   `json:"key_type"`
	PublicKey      string   `json:"public_key"`
	HashAlgorithms []string `json:"hash_algorithms"`
	ServiceType    string   `json:"service_type"`
	Flags          string   `json:"flags"`
	Issues         []string `json:"issues"`
}

// ParseDKIM parses a DKIM TXT record into its components.
func ParseDKIM(record string) (*DKIMAnalysis, error) {
	record = strings.TrimSpace(record)
	if record == "" {
		return nil, fmt.Errorf("empty dkim record")
	}

	a := &DKIMAnalysis{
		KeyType: "rsa", // default per RFC 6376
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
		case "k":
			a.KeyType = val
		case "p":
			a.PublicKey = val
		case "h":
			a.HashAlgorithms = strings.Split(val, ":")
		case "s":
			a.ServiceType = val
		case "t":
			a.Flags = val
		}
	}

	if a.PublicKey == "" {
		a.Issues = append(a.Issues, "no public key present (p= is empty)")
	} else {
		keyBytes, err := base64.StdEncoding.DecodeString(a.PublicKey)
		if err == nil {
			keyBits := len(keyBytes) * 8
			if keyBits < 1024 {
				a.Issues = append(a.Issues, fmt.Sprintf("key length %d bits is below recommended 1024 bits", keyBits))
			}
		}
	}

	return a, nil
}

// AnalyzeDKIM scores a DKIM record from 0-100.
func AnalyzeDKIM(record string) (valid bool, score int, issues []string) {
	if strings.TrimSpace(record) == "" {
		return false, 0, []string{"no dkim record found"}
	}

	a, err := ParseDKIM(record)
	if err != nil {
		return false, 0, []string{err.Error()}
	}

	score = 100

	if a.PublicKey == "" {
		return false, 0, a.Issues
	}

	// check key length
	keyBytes, err := base64.StdEncoding.DecodeString(a.PublicKey)
	if err == nil {
		keyBits := len(keyBytes) * 8
		if keyBits < 1024 {
			score -= 20
		}
	}

	issues = a.Issues

	if score < 0 {
		score = 0
	}

	return true, score, issues
}
