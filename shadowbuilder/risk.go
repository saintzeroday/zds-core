package shadowbuilder

import "github.com/saintzeroday/zds-core/riskscore"

// RiskWeights is the config-driven risk model for shadow apps. Every weight is
// adjustable so a tenant can tune what "critical" means without code changes.
// Defaults encode the article's rules:
//
//	public + sensitive-surface + no-auth/default-admin = critical
//	prod-credentials + corporate-system access + no audit = high
//	throwaway with no creds/data = low
//
// Scores are additive and capped at 100; the tier is derived via the
// platform-wide riskscore.ClassifyTier thresholds (critical>=80 ... info<20).
type RiskWeights struct {
	// Exposure
	PublicReachable  int `json:"public_reachable"`  // reachable from the internet
	DefaultAdmin     int `json:"default_admin"`     // admin surface served with no auth (worst case)
	NoAuth           int `json:"no_auth"`           // open, no login wall
	SensitiveSurface int `json:"sensitive_surface"` // PII/financial fields present

	// Data / system access
	EmbeddedCredential int `json:"embedded_credential"`  // any redacted prod credential present
	CorporateSystem    int `json:"corporate_system"`     // touches CRM/ERP/BI/DB/M365/internal
	AIDataEgress       int `json:"ai_data_egress"`       // ships data to an external AI API

	// Governance
	NoGovernance int `json:"no_governance"` // ungoverned: unsanctioned + unowned
}

// DefaultRiskWeights returns the built-in weights. The binary stays
// self-contained — these defaults ship in code and need no config file — but the
// store persists a per-tenant override row so weights are config-driven at runtime.
func DefaultRiskWeights() RiskWeights {
	return RiskWeights{
		PublicReachable:    20,
		DefaultAdmin:       40,
		NoAuth:             15,
		SensitiveSurface:   25,
		EmbeddedCredential: 25,
		CorporateSystem:    20,
		AIDataEgress:       10,
		NoGovernance:       10,
	}
}

// Score computes the risk score (0-100) and tier for an app under the given
// weights, and writes both onto the app. The combination
// public + sensitive-surface + default-admin alone sums to 85 -> critical, which
// matches the article's worst case. It returns the numeric score for convenience.
func (w RiskWeights) Score(app *ShadowApp) int {
	score := 0

	if app.Reachability == ReachReachable {
		score += w.PublicReachable
	}
	switch app.AuthPosture {
	case AuthDefaultAdmin:
		score += w.DefaultAdmin
	case AuthOpen:
		score += w.NoAuth
	}
	if app.SensitiveSurface {
		score += w.SensitiveSurface
	}
	if app.HasProdCredentials() {
		score += w.EmbeddedCredential
	}
	if app.TouchesCorporateSystem() {
		score += w.CorporateSystem
	}
	for _, c := range app.ConnectedSystems {
		if c.Kind == "ai_api" {
			score += w.AIDataEgress
			break
		}
	}
	// Ungoverned: not sanctioned/accepted and nobody owns it.
	if app.Owner == "" &&
		app.LifecycleState != LifecycleSanctioned &&
		app.LifecycleState != LifecycleAccepted {
		score += w.NoGovernance
	}

	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}

	app.RiskScore = score
	app.RiskTier = riskscore.ClassifyTier(float64(score))
	return score
}
