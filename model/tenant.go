package model

import (
	"regexp"
	"time"
)

// tenantSlugRe constrains tenant slugs: lowercase letters, digits, hyphens, 1-64
// chars. The slug is used by agents at enrollment (-tenant <slug>) and appears in
// URLs, so it must be a tight, predictable token.
var tenantSlugRe = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// ValidTenantSlug reports whether s is an acceptable tenant slug. Enforce this
// server-side on every tenant-create path (client-side pattern attributes are
// advisory only).
func ValidTenantSlug(s string) bool { return tenantSlugRe.MatchString(s) }

// MaxTenantNameLen bounds a tenant display name.
const MaxTenantNameLen = 128

// Tenant represents an organizational unit for multi-tenant isolation.
// In single-instance mode, a default tenant (ID=1, slug="default") is used.
type Tenant struct {
	ID               int64     `json:"id"`
	Name             string    `json:"name"`
	Slug             string    `json:"slug"`
	Frameworks       string    `json:"frameworks"`          // comma-separated: "cmmc,nist-171,hipaa"
	CriticalSLADays  int       `json:"critical_sla_days"`
	HighSLADays      int       `json:"high_sla_days"`
	MediumSLADays    int       `json:"medium_sla_days"`
	LowSLADays       int       `json:"low_sla_days"`
	// EnrollSecret gates agent enrollment into this tenant (an agent must present
	// it to register). Never serialized in API responses — it is a credential,
	// surfaced only at creation/regeneration time via an explicit field.
	EnrollSecret string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}
