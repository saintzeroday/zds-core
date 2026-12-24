// Package scuba provides CISA Secure Cloud Business Applications (SCuBA)
// support for ZDS Core: bundled baseline catalogues for Microsoft 365 and
// Google Workspace, parsers for the ScubaGear (PowerShell) and ScubaGoggles
// (Python) output, and an optional runner that invokes those tools when they
// are installed on the host.
//
// CISA's baselines and assessment tools are released under CC0-1.0
// (public domain). We bundle the policy IDs + titles here so ZDS Core can
// surface SCuBA coverage in its dashboard, GRC, and OSCAL exports even when
// the assessment binaries aren't present.
package scuba

import "time"

// BaselineControl is one row from a CISA SCuBA baseline.
type BaselineControl struct {
	ID          string `json:"id"`          // e.g. "MS.AAD.1.1v1" or "GWS.GMAIL.2.1v1"
	Product     string `json:"product"`     // e.g. "Entra ID", "Gmail"
	Suite       string `json:"suite"`       // "M365" or "GWS"
	Criticality string `json:"criticality"` // "SHALL", "SHOULD", "MAY"
	Title       string `json:"title"`
}

// AssessmentResult is one ingested check outcome from a ScubaGear or
// ScubaGoggles run.
type AssessmentResult struct {
	ID         string    `json:"id"`         // matches a BaselineControl.ID
	Status     string    `json:"status"`     // "pass", "fail", "warning", "error", "n/a", "manual"
	Detail     string    `json:"detail"`     // human-readable detail from the tool
	Tenant     string    `json:"tenant"`     // M365 tenant or GWS organization
	OccurredAt time.Time `json:"occurred_at"`
}

// Report groups the results of one SCuBA run.
type Report struct {
	Suite       string             `json:"suite"`        // "M365" or "GWS"
	Tool        string             `json:"tool"`         // "ScubaGear" or "ScubaGoggles"
	ToolVersion string             `json:"tool_version"` // e.g. "1.5.0"
	Tenant      string             `json:"tenant"`
	GeneratedAt time.Time          `json:"generated_at"`
	Results     []AssessmentResult `json:"results"`
	Summary     Summary            `json:"summary"`
}

// Summary is the per-status roll-up for a Report.
type Summary struct {
	Total   int `json:"total"`
	Pass    int `json:"pass"`
	Fail    int `json:"fail"`
	Warning int `json:"warning"`
	Error   int `json:"error"`
	Manual  int `json:"manual"`
	NA      int `json:"n_a"`
}

// Status constants for AssessmentResult.Status.
const (
	StatusPass    = "pass"
	StatusFail    = "fail"
	StatusWarning = "warning"
	StatusError   = "error"
	StatusManual  = "manual"
	StatusNA      = "n/a"
)

// Suite constants.
const (
	SuiteM365 = "M365"
	SuiteGWS  = "GWS"
)

// AllControls returns the union of the bundled M365 and GWS baselines.
func AllControls() []BaselineControl {
	out := make([]BaselineControl, 0, len(M365Baseline())+len(GWSBaseline()))
	out = append(out, M365Baseline()...)
	out = append(out, GWSBaseline()...)
	return out
}

// ControlsByProduct returns controls grouped by Product (e.g. "Entra ID").
func ControlsByProduct(suite string) map[string][]BaselineControl {
	out := map[string][]BaselineControl{}
	var src []BaselineControl
	switch suite {
	case SuiteM365:
		src = M365Baseline()
	case SuiteGWS:
		src = GWSBaseline()
	default:
		src = AllControls()
	}
	for _, c := range src {
		out[c.Product] = append(out[c.Product], c)
	}
	return out
}

// ControlByID returns the bundled control with the given ID, or nil.
func ControlByID(id string) *BaselineControl {
	for _, list := range [][]BaselineControl{M365Baseline(), GWSBaseline()} {
		for i := range list {
			if list[i].ID == id {
				return &list[i]
			}
		}
	}
	return nil
}

// SummarizeReport recomputes the per-status summary for a Report.
func SummarizeReport(r *Report) Summary {
	var s Summary
	for _, res := range r.Results {
		s.Total++
		switch res.Status {
		case StatusPass:
			s.Pass++
		case StatusFail:
			s.Fail++
		case StatusWarning:
			s.Warning++
		case StatusError:
			s.Error++
		case StatusManual:
			s.Manual++
		case StatusNA:
			s.NA++
		}
	}
	return s
}

// CoverageStats reports baseline coverage for a given suite based on a report.
type CoverageStats struct {
	Suite        string  `json:"suite"`
	TotalBaseline int    `json:"total_baseline"`
	Assessed     int     `json:"assessed"`
	Passing      int     `json:"passing"`
	Failing      int     `json:"failing"`
	CoveragePct  float64 `json:"coverage_pct"`
	PassPct      float64 `json:"pass_pct"`
}

// Coverage computes coverage stats for one suite given an ingested report.
func Coverage(suite string, r *Report) CoverageStats {
	var src []BaselineControl
	if suite == SuiteM365 {
		src = M365Baseline()
	} else {
		src = GWSBaseline()
	}
	stats := CoverageStats{Suite: suite, TotalBaseline: len(src)}
	if r == nil {
		return stats
	}
	seen := map[string]string{}
	for _, res := range r.Results {
		seen[res.ID] = res.Status
	}
	for _, c := range src {
		st, ok := seen[c.ID]
		if !ok {
			continue
		}
		stats.Assessed++
		switch st {
		case StatusPass:
			stats.Passing++
		case StatusFail:
			stats.Failing++
		}
	}
	if stats.TotalBaseline > 0 {
		stats.CoveragePct = float64(stats.Assessed) / float64(stats.TotalBaseline) * 100
	}
	if stats.Assessed > 0 {
		stats.PassPct = float64(stats.Passing) / float64(stats.Assessed) * 100
	}
	return stats
}
