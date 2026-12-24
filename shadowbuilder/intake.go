package shadowbuilder

import "strings"

// IntakeSubmission is a builder's self-report of an app they built. The framing
// is deliberately non-punitive — "tell us what you built, we're inventorying,
// not auditing" — so the form asks only for what's needed to inventory and
// govern. Submissions become ShadowApp records (source=intake) and run through
// the SAME correlation engine, so a self-report reconciles against scanner
// findings about the same app instead of creating a duplicate.
type IntakeSubmission struct {
	Submitter       string   `json:"submitter"`        // authenticated user id / email
	Name            string   `json:"name"`             // app name
	Description     string   `json:"description"`      // what it does
	Platform        string   `json:"platform"`         // replit, vercel, python, excel-macro, ...
	Runtime         string   `json:"runtime"`          // node, python, ...
	URL             string   `json:"url"`              // where it runs, if web-reachable
	ConnectedSystems []string `json:"connected_systems"` // free-text systems it touches
	HandlesSensitive bool     `json:"handles_sensitive"` // does it touch PII/financial/health data
	Public          bool     `json:"public"`           // reachable by anyone
	HasAuth         bool     `json:"has_auth"`         // is there a login gate
}

// intakeSystemKind maps a free-text system mention to a ConnectedSystem kind.
func intakeSystemKind(s string) string {
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "salesforce"), strings.Contains(l, "hubspot"), strings.Contains(l, "crm"):
		return "crm"
	case strings.Contains(l, "m365"), strings.Contains(l, "office 365"), strings.Contains(l, "sharepoint"), strings.Contains(l, "graph"):
		return "m365"
	case strings.Contains(l, "openai"), strings.Contains(l, "anthropic"), strings.Contains(l, "claude"), strings.Contains(l, "gpt"), strings.Contains(l, "llm"):
		return "ai_api"
	case strings.Contains(l, "sql"), strings.Contains(l, "database"), strings.Contains(l, "postgres"), strings.Contains(l, "mongo"):
		return "database"
	case strings.Contains(l, "power bi"), strings.Contains(l, "tableau"), strings.Contains(l, "looker"):
		return "bi"
	case strings.Contains(l, "sap"), strings.Contains(l, "netsuite"), strings.Contains(l, "workday"), strings.Contains(l, "erp"):
		return "erp"
	default:
		return "internal_host"
	}
}

// ToShadowApp converts a submission into a ShadowApp and scores it. Confidence
// is corporate — the builder named themselves. Reachability/auth posture are
// taken from the builder's own answers; a scanner finding correlated later can
// overwrite them with observed (worst-case) values during Merge.
func (sub IntakeSubmission) ToShadowApp(w RiskWeights) *ShadowApp {
	app := &ShadowApp{
		Source:         SourceIntake,
		Confidence:     ConfidenceCorporate,
		Name:           sub.Name,
		Platform:       sub.Platform,
		Runtime:        sub.Runtime,
		URL:            sub.URL,
		Submitter:      sub.Submitter,
		Owner:          sub.Submitter, // the builder owns it until governance reassigns
		SensitiveSurface: sub.HandlesSensitive,
		LifecycleState: LifecycleNew,
	}

	switch {
	case !sub.Public:
		app.Reachability = ReachNotApplicable
	default:
		app.Reachability = ReachReachable
	}
	switch {
	case sub.Public && !sub.HasAuth:
		app.AuthPosture = AuthOpen
	case sub.HasAuth:
		app.AuthPosture = AuthLoginWall
	default:
		app.AuthPosture = AuthUnknown
	}

	for _, s := range sub.ConnectedSystems {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		app.ConnectedSystems = append(app.ConnectedSystems, ConnectedSystem{
			Kind:       intakeSystemKind(s),
			Identifier: s,
			Evidence:   "self-reported at intake",
		})
	}

	w.Score(app)
	return app
}
