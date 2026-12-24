package datasec

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"
)

// DataRecord is retention metadata, not a substitute for the tenant scoped store.
// Protected custody records cannot be deleted by an automated retention sweep.
type DataRecord struct {
	TenantID     int64  `json:"tenant_id"`
	Class        string `json:"class"`
	SHA256       string `json:"sha256"`
	CreatedAt    int64  `json:"created_at"`
	ExpiresAt    int64  `json:"expires_at"`
	Protected    bool   `json:"protected"`
	TombstonedAt int64  `json:"tombstoned_at,omitempty"`
}

type DataPolicy struct {
	Storage                 string
	EncryptionRequired      bool
	Retention               time.Duration
	Export, Backup, Protect bool
}

// PolicyFor returns the conservative local qualification policy. Sensitive
// customer classes need approved encrypted storage before acquisition is allowed.
func PolicyFor(class string) (DataPolicy, bool) {
	day := 24 * time.Hour
	policies := map[string]DataPolicy{
		"public":                {"tenant", false, 30 * day, true, true, false},
		"internal":              {"tenant", true, 30 * day, false, true, false},
		"customer-confidential": {"approved-encrypted-tenant", true, 30 * day, false, false, false},
		"pii":                   {"approved-encrypted-tenant", true, 7 * day, false, false, false},
		"credentials/secrets":   {"credential-vault-only", true, 0, false, false, true},
		"evidence":              {"tenant-custody", true, 90 * day, true, true, true},
		"logs/audit":            {"tenant-audit", true, 90 * day, false, true, true},
		"proof-receipts":        {"tenant-custody", true, 90 * day, true, true, true},
		"raw-connector-imports": {"ephemeral-screened-memory", false, time.Hour, false, false, false},
	}
	p, ok := policies[class]
	return p, ok
}

var ErrGovernance = errors.New("data governance denied")
var governedSecret = regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|authorization|access[_-]?token)\s*[=:]\s*[^\s,;}<]+|-----BEGIN [A-Z ]*PRIVATE KEY-----`)

// Govern records host-assigned classification after acquisition screening.
// It rejects recognized credentials regardless of a caller's classification.
func Govern(tenant int64, class string, data []byte, now time.Time) (DataRecord, error) {
	p, ok := PolicyFor(class)
	if !ok || tenant <= 0 || now.Unix() <= 0 || class == "credentials/secrets" || class == "customer-confidential" || class == "pii" || len(data) > 32<<20 {
		return DataRecord{}, ErrGovernance
	}
	if governedSecret.MatchString(strings.NewReplacer(`\`, "", `"`, "", "'", "").Replace(string(data))) {
		return DataRecord{}, ErrGovernance
	}
	matches, err := ClassifyContent(data, DefaultRules())
	if err != nil {
		return DataRecord{}, ErrGovernance
	}
	for _, m := range matches {
		if m.Category == "credentials" {
			return DataRecord{}, ErrGovernance
		}
	}
	h := sha256.Sum256(data)
	return DataRecord{TenantID: tenant, Class: class, SHA256: hex.EncodeToString(h[:]), CreatedAt: now.Unix(), ExpiresAt: now.Add(p.Retention).Unix(), Protected: p.Protect}, nil
}

func (r DataRecord) Permit(tenant int64, operation string, now time.Time) error {
	p, ok := PolicyFor(r.Class)
	hash, err := hex.DecodeString(r.SHA256)
	if !ok || tenant <= 0 || r.TenantID != tenant || err != nil || len(hash) != 32 || r.CreatedAt <= 0 || r.ExpiresAt-r.CreatedAt != int64(p.Retention/time.Second) || r.CreatedAt > now.Unix() || r.TombstonedAt != 0 || r.Protected != p.Protect {
		return ErrGovernance
	}
	if !r.Protected && now.Unix() >= r.ExpiresAt {
		return ErrGovernance
	}
	switch operation {
	case "read":
		return nil
	case "export":
		if p.Export {
			return nil
		}
	case "backup":
		if p.Backup {
			return nil
		}
	}
	return ErrGovernance
}

// Tombstone removes eligibility, retaining only immutable identity/hash metadata.
// A storage caller must durably save this result and remove payload atomically.
func (r DataRecord) Tombstone(tenant int64, now time.Time) (DataRecord, error) {
	p, ok := PolicyFor(r.Class)
	if !ok || tenant <= 0 || tenant != r.TenantID || r.Protected || p.Protect || now.Unix() < r.ExpiresAt || r.TombstonedAt != 0 {
		return r, ErrGovernance
	}
	r.TombstonedAt = now.Unix()
	return r, nil
}
