package model

import "time"

// Software represents a discovered software installation on a specific asset.
// Carries CPE and PURL identifiers for vulnerability matching.
type Software struct {
	ID                int64     `json:"id"`
	TenantID          int64     `json:"tenant_id"`
	AssetID           int64     `json:"asset_id"`
	Name              string    `json:"name"`
	Vendor            string    `json:"vendor"`
	Version           string    `json:"version"`
	VersionNormalized string    `json:"version_normalized"` // semver-style for comparison
	CPE23             string    `json:"cpe23"`              // cpe:2.3:a:vendor:product:version:...
	PURL              string    `json:"purl"`               // pkg:type/namespace/name@version
	SoftwareType      string    `json:"software_type"`      // "os", "application", "library", "driver", "firmware"
	EOLDate           string    `json:"eol_date"`           // YYYY-MM-DD or empty
	EOLExtendedDate   string    `json:"eol_extended_date"`  // YYYY-MM-DD or empty
	FirstSeenAt       time.Time `json:"first_seen_at"`
	LastSeenAt        time.Time `json:"last_seen_at"`
	Source            string    `json:"source"`             // "winrm", "agent", "sbom"
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// IsEOL returns true if the software is past its end-of-life date.
func (s *Software) IsEOL(now time.Time) bool {
	if s.EOLDate == "" {
		return false
	}
	eol, err := time.Parse("2006-01-02", s.EOLDate)
	if err != nil {
		return false
	}
	return now.After(eol)
}
