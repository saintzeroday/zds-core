package shadowbuilder

import (
	"strings"
	"time"
)

// SanctionedPath is an entry in the sanctioned-path registry: an approved
// platform together with the data categories that may run on it and the minimum
// authentication standard a builder must meet to be sanctioned. It is the
// "establish a sanctioned path" pillar — the rubric reviewers grade against.
type SanctionedPath struct {
	ID              int64     `json:"id"`
	TenantID        int64     `json:"tenant_id"`
	Platform        string    `json:"platform"`          // e.g. "retool", "vercel", "internal-paas"
	DataCategories  []string  `json:"data_categories"`   // acceptable: e.g. ["public","internal"] (not "pii","financial")
	MinAuthStandard string    `json:"min_auth_standard"` // e.g. "sso", "login_wall" — see Auth* posture
	Notes           string    `json:"notes"`
	CreatedBy       string    `json:"created_by"`
	CreatedAt       time.Time `json:"created_at"`
}

// SanctionDecision is the result of grading an app against the registry.
type SanctionDecision struct {
	Eligible bool     `json:"eligible"` // meets an approved path's bar
	Platform string   `json:"platform"` // the matched registry platform, if any
	Reasons  []string `json:"reasons"`  // why it failed (empty when eligible)
}

// EvaluateSanction grades an app against the sanctioned-path registry. An app is
// eligible only if its platform is approved, its data surface is within the
// allowed categories, and its auth posture meets the platform's minimum. This is
// advisory input for reviewers — it never auto-sanctions; a reviewer still sets
// the lifecycle state.
func EvaluateSanction(app *ShadowApp, registry []SanctionedPath) SanctionDecision {
	var match *SanctionedPath
	for i := range registry {
		if strings.EqualFold(registry[i].Platform, app.Platform) {
			match = &registry[i]
			break
		}
	}
	if match == nil {
		return SanctionDecision{Eligible: false, Reasons: []string{"platform not in sanctioned registry"}}
	}

	d := SanctionDecision{Platform: match.Platform, Eligible: true}

	// Sensitive data surface requires an explicitly allowed sensitive category.
	if app.SensitiveSurface && !allowsSensitive(match.DataCategories) {
		d.Eligible = false
		d.Reasons = append(d.Reasons, "handles sensitive data not permitted on this platform")
	}
	// Auth must meet the platform minimum. Note: this uses security STRENGTH
	// (login wall is strongest), which is the inverse of authRank's worst-case
	// ordering used by correlation/diff.
	if authStrength(app.AuthPosture) < authStrength(minAuthToPosture(match.MinAuthStandard)) {
		d.Eligible = false
		d.Reasons = append(d.Reasons, "auth posture below platform minimum ("+match.MinAuthStandard+")")
	}
	return d
}

// authStrength ranks auth postures by security strength (login wall strongest,
// default-admin weakest). Distinct from authRank, which ranks by risk/worst-case.
func authStrength(a string) int {
	switch a {
	case AuthLoginWall:
		return 3
	case AuthOpen:
		return 1
	case AuthDefaultAdmin:
		return 0
	}
	return 0 // unknown treated as no protection
}

func allowsSensitive(cats []string) bool {
	for _, c := range cats {
		switch strings.ToLower(c) {
		case "pii", "financial", "sensitive", "phi":
			return true
		}
	}
	return false
}

// minAuthToPosture maps a registry auth standard onto the posture vocabulary so
// it can be ranked. "sso" and "login_wall" both require at least a login wall;
// the default minimum is a login wall.
func minAuthToPosture(standard string) string {
	switch strings.ToLower(standard) {
	case "", "none", "open":
		return AuthOpen
	default:
		return AuthLoginWall
	}
}
