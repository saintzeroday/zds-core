// Package shadowbuilder implements ZDS Core's Shadow Builder Governance capability.
//
// A "Shadow Builder" is an employee who builds an application (vibe-coded or not)
// wired to production systems and shipped without IT in the loop. Three discovery
// sources — external perimeter scanning, the endpoint agent, and human intake —
// all write into one canonical ShadowApp model so findings about the same app land
// in a single governed record with one risk model and one lifecycle.
//
// The four article principles are the backbone: discover, map, establish a
// sanctioned path, and make it continuous.
//
// Cross-cutting invariants enforced throughout this package:
//   - Authorization/consent: every source runs only against configured scope.
//   - Non-exploitative: external discovery confirms reachability/missing-auth only.
//   - Redaction at source: secrets are NEVER stored raw — only metadata
//     (type, last 4, hash) survives in a CredentialFingerprint.
package shadowbuilder

import "time"

// Source identifies which discovery channel produced a finding.
const (
	SourceExternal = "external" // perimeter / published-to-web discovery
	SourceEndpoint = "endpoint" // managed-machine agent
	SourceIntake   = "intake"   // human self-report / governance portal
)

// Confidence expresses how strongly a finding is attributed to the client.
const (
	ConfidenceCorporate = "corporate" // matched to a corporate identifier
	ConfidenceLikely    = "likely"    // probable match (brand term, partial signal)
	ConfidenceUnknown   = "unknown"   // discovered but attribution unconfirmed
)

// Lifecycle states for a ShadowApp record. The first three are diff outcomes
// (set automatically run-over-run); the last three are governance dispositions
// (set by reviewers).
const (
	LifecycleNew           = "new"           // first observed this run
	LifecycleChanged       = "changed"       // observed before, posture changed
	LifecycleResolved      = "resolved"      // previously seen, now gone
	LifecycleAccepted      = "accepted"      // reviewer accepted the risk
	LifecycleSanctioned    = "sanctioned"    // approved against the registry
	LifecycleDecommissioned = "decommissioned" // ordered torn down
)

// Auth posture observed at a reachable location. "default_admin" — an admin
// surface served to anyone with the URL — is the worst case.
const (
	AuthUnknown      = "unknown"
	AuthOpen         = "open"          // open landing, no gate
	AuthLoginWall    = "login_wall"    // authentication required
	AuthDefaultAdmin = "default_admin" // admin surface with no auth (worst case)
)

// Reachability of a location.
const (
	ReachUnknown      = "unknown"
	ReachReachable    = "reachable"
	ReachUnreachable  = "unreachable"
	ReachNotApplicable = "n/a" // endpoint/intake records that aren't web-reachable
)

// Risk tiers reuse the platform-wide vocabulary (see riskscore.ClassifyTier).
const (
	RiskCritical = "critical"
	RiskHigh     = "high"
	RiskMedium   = "medium"
	RiskLow      = "low"
	RiskInfo     = "info"
)

// CredentialFingerprint is a REDACTED reference to a credential found in or near
// a shadow app. The raw secret is never copied, uploaded, or stored — only this
// metadata survives. Constructed at the source via Redact.
type CredentialFingerprint struct {
	Type   string `json:"type"`    // e.g. "aws_access_key", "salesforce_token", "generic_api_key"
	Last4  string `json:"last4"`   // last 4 chars only, for human recognition
	Hash   string `json:"hash"`    // SHA-256 of the raw value, hex — for dedup/rotation tracking
	Source string `json:"source"`  // where it was seen, e.g. "config.py", "served HTML"
}

// ConnectedSystem describes a production/corporate system an app touches.
type ConnectedSystem struct {
	Kind       string `json:"kind"`       // "ai_api", "crm", "erp", "bi", "database", "m365", "internal_host"
	Identifier string `json:"identifier"` // host, API domain, OAuth client_id, DB target
	Evidence   string `json:"evidence"`   // how it was detected (redacted)
}

// ShadowApp is the canonical record written to by all three discovery sources.
// Records about the SAME app across sources share a CorrelationID and are merged
// by the correlation engine into one logical app for the unified view.
type ShadowApp struct {
	ID       int64 `json:"id"`
	TenantID int64 `json:"tenant_id"`

	Source     string `json:"source"`     // external | endpoint | intake
	Confidence string `json:"confidence"` // corporate | likely | unknown

	// Identity / location. Exactly one form is populated per source:
	//   external -> URL; endpoint -> Host + Path; intake -> Submitter.
	Name      string `json:"name"`       // best human label for the app
	Platform  string `json:"platform"`   // "replit", "vercel", "python-tkinter", "electron", ...
	Runtime   string `json:"runtime"`    // "node", "python", "static", ...
	URL       string `json:"url"`        // external location
	Host      string `json:"host"`       // endpoint hostname
	Path      string `json:"path"`       // endpoint filesystem path
	Submitter string `json:"submitter"`  // intake submitter (user id / email)

	// Posture.
	Reachability     string `json:"reachability"`      // see Reach* constants
	AuthPosture      string `json:"auth_posture"`      // see Auth* constants
	SensitiveSurface bool   `json:"sensitive_surface"` // PII/financial fields/headers present

	ConnectedSystems     []ConnectedSystem       `json:"connected_systems"`
	EmbeddedCredentials  []CredentialFingerprint `json:"embedded_credentials"` // redacted fingerprints only

	// Governance.
	RiskScore      int    `json:"risk_score"`      // 0-100
	RiskTier       string `json:"risk_tier"`       // critical|high|medium|low|info
	LifecycleState string `json:"lifecycle_state"` // see Lifecycle* constants
	Owner          string `json:"owner"`           // assigned owner (reviewer-set)
	ReviewerNotes  string `json:"reviewer_notes"`

	// Correlation links findings about the SAME app across sources. Records that
	// share a CorrelationID collapse to one logical app in the unified view.
	CorrelationID string `json:"correlation_id"`

	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// IsWebReachable reports whether the app has a network location worth probing.
func (a *ShadowApp) IsWebReachable() bool {
	return a.URL != ""
}

// HasProdCredentials reports whether any redacted credential fingerprint is present.
func (a *ShadowApp) HasProdCredentials() bool {
	return len(a.EmbeddedCredentials) > 0
}

// TouchesCorporateSystem reports whether the app connects to a corporate/prod system
// (anything other than a pure outbound AI API counts as corporate access).
func (a *ShadowApp) TouchesCorporateSystem() bool {
	for _, c := range a.ConnectedSystems {
		switch c.Kind {
		case "crm", "erp", "bi", "database", "m365", "internal_host":
			return true
		}
	}
	return false
}
