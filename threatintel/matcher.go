// matcher.go provides IOC lookup operations against the threat intelligence database.
//
// All lookups normalize values (lowercase, trim whitespace) before querying
// to ensure consistent matching regardless of input format. The Matcher wraps
// store.DB and converts store row types to the package's IOCEntry type.
//
// BulkMatch returns results keyed by "type:value" for efficient multi-IOC lookups.
package threatintel

import (
	"strings"

	"github.com/saintzeroday/zds-core/store"
)

// Matcher performs IOC lookups against the threat intelligence database.
type Matcher struct {
	db *store.DB
}

// NewMatcher creates a new Matcher backed by the given store.
func NewMatcher(db *store.DB) *Matcher {
	return &Matcher{db: db}
}

// Match looks up a single IOC by normalized type and value.
func (m *Matcher) Match(tenantID int64, targetType, value string) ([]IOCEntry, error) {
	value = normalize(value)
	row, err := m.db.LookupThreatIOCByValue(tenantID, targetType, value)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, nil
	}
	return []IOCEntry{iocRowToEntry(row)}, nil
}

// BulkMatch looks up multiple IOC types/values in batch. The targets map is
// keyed by IOC type with a slice of values for each type.
func (m *Matcher) BulkMatch(tenantID int64, targets map[string][]string) (map[string][]IOCEntry, error) {
	results := make(map[string][]IOCEntry)
	for iocType, values := range targets {
		for _, v := range values {
			v = normalize(v)
			row, err := m.db.LookupThreatIOCByValue(tenantID, iocType, v)
			if err != nil {
				return nil, err
			}
			if row != nil {
				key := iocType + ":" + v
				results[key] = append(results[key], iocRowToEntry(row))
			}
		}
	}
	return results, nil
}

// MatchIPs is a convenience method for matching a list of IP addresses.
func (m *Matcher) MatchIPs(tenantID int64, ips []string) ([]IOCEntry, error) {
	var matches []IOCEntry
	for _, ip := range ips {
		ip = normalize(ip)
		row, err := m.db.LookupThreatIOCByValue(tenantID, IOCTypeIP, ip)
		if err != nil {
			return nil, err
		}
		if row != nil {
			matches = append(matches, iocRowToEntry(row))
		}
	}
	return matches, nil
}

// MatchDomains is a convenience method for matching a list of domains.
func (m *Matcher) MatchDomains(tenantID int64, domains []string) ([]IOCEntry, error) {
	var matches []IOCEntry
	for _, d := range domains {
		d = normalize(d)
		row, err := m.db.LookupThreatIOCByValue(tenantID, IOCTypeDomain, d)
		if err != nil {
			return nil, err
		}
		if row != nil {
			matches = append(matches, iocRowToEntry(row))
		}
	}
	return matches, nil
}

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func iocRowToEntry(row *store.ThreatIOCRow) IOCEntry {
	return IOCEntry{
		ID:           row.ID,
		TenantID:     row.TenantID,
		Type:         row.IOCType,
		Value:        row.Value,
		Source:       row.Source,
		Severity:     row.Severity,
		FirstSeen:    row.FirstSeen,
		LastSeen:     row.LastSeen,
		Tags:         splitJSON(row.Tags),
		ThreatActors: splitJSON(row.ThreatActors),
		Campaigns:    splitJSON(row.Campaigns),
		Confidence:   row.Confidence,
		Active:       row.Active,
		Description:  row.Description,
	}
}

// splitJSON splits a JSON array string like `["a","b"]` into a Go slice.
// Falls back to comma-separated splitting for plain strings.
func splitJSON(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" || s == "[]" {
		return nil
	}
	// Strip brackets if present.
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		part = strings.Trim(part, `"`)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
