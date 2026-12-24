package shadowbuilder

import "sort"

// Rollups are the headline counts for the governance dashboard's Shadow AI tile.
// They are computed over the UNIFIED (correlated + merged) view so a single app
// seen by two sources counts once.
type Rollups struct {
	Total           int `json:"total"`
	Critical        int `json:"critical"`
	High            int `json:"high"`
	Sanctioned      int `json:"sanctioned"`
	Flagged         int `json:"flagged"`          // needs review: new/changed and not yet dispositioned
	PublicReachable int `json:"public_reachable"`
	ProdCredentialed int `json:"prod_credentialed"`
	BySource        map[string]int `json:"by_source"`
	ByRisk          map[string]int `json:"by_risk"`
}

// UnifiedView correlates and merges raw per-source records into one logical app
// per real-world app, scored under the supplied weights, sorted by risk
// descending. This is the single Shadow Builder view that the dashboard, the
// audit report, and the diff all read from.
func UnifiedView(apps []*ShadowApp, w RiskWeights) []*ShadowApp {
	Correlate(apps)

	groups := make(map[string][]*ShadowApp)
	var order []string
	for _, a := range apps {
		if _, ok := groups[a.CorrelationID]; !ok {
			order = append(order, a.CorrelationID)
		}
		groups[a.CorrelationID] = append(groups[a.CorrelationID], a)
	}

	merged := make([]*ShadowApp, 0, len(groups))
	for _, cid := range order {
		merged = append(merged, Merge(groups[cid], w))
	}
	sort.SliceStable(merged, func(i, j int) bool {
		return merged[i].RiskScore > merged[j].RiskScore
	})
	return merged
}

// ComputeRollups summarizes a unified view for the dashboard tile.
func ComputeRollups(view []*ShadowApp) Rollups {
	r := Rollups{BySource: map[string]int{}, ByRisk: map[string]int{}}
	for _, a := range view {
		r.Total++
		r.BySource[a.Source]++
		r.ByRisk[a.RiskTier]++
		switch a.RiskTier {
		case RiskCritical:
			r.Critical++
		case RiskHigh:
			r.High++
		}
		if a.LifecycleState == LifecycleSanctioned {
			r.Sanctioned++
		}
		if a.LifecycleState == LifecycleNew || a.LifecycleState == LifecycleChanged {
			r.Flagged++
		}
		if a.Reachability == ReachReachable {
			r.PublicReachable++
		}
		if a.HasProdCredentials() {
			r.ProdCredentialed++
		}
	}
	return r
}
