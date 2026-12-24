package shadowbuilder

import "strings"

// IdentityKey is the exported form of identity, used by the persistence layer to
// deduplicate a record per source across runs.
func IdentityKey(app *ShadowApp) string { return identity(app) }

// identity is the stable per-source key used to match a record across runs.
// It is the source plus the record's location, so the SAME app seen by the SAME
// source lines up run-over-run even before correlation assigns a group id.
func identity(app *ShadowApp) string {
	loc := app.URL
	if loc == "" {
		loc = app.Host + app.Path
	}
	if loc == "" {
		loc = app.Submitter + "/" + app.Name
	}
	return app.Source + "|" + strings.ToLower(loc)
}

// DriftKind labels a meaningful negative posture change worth alerting on.
type DriftKind string

const (
	DriftAuthWeakened   DriftKind = "auth_weakened"   // e.g. login wall -> default admin
	DriftNewCredential  DriftKind = "new_credential"  // a prod credential appeared
	DriftNewExposure    DriftKind = "new_exposure"    // became publicly reachable
	DriftNewCorpSystem  DriftKind = "new_corp_system" // newly touches a corporate system
	DriftRiskEscalated  DriftKind = "risk_escalated"  // tier moved up into high/critical
)

// DriftEvent records a specific posture regression between two observations of
// the same app. Phase 6 turns high/critical drift into alerts.
type DriftEvent struct {
	Identity string    `json:"identity"`
	Kind     DriftKind `json:"kind"`
	Detail   string    `json:"detail"`
	App      *ShadowApp `json:"app"`
}

// DiffResult is the outcome of comparing a prior run to the current run.
type DiffResult struct {
	New      []*ShadowApp `json:"new"`      // not present in prior run
	Changed  []*ShadowApp `json:"changed"`  // present before, posture changed
	Resolved []*ShadowApp `json:"resolved"` // present before, gone now
	Drift    []DriftEvent `json:"drift"`    // negative changes worth alerting on
}

// Diff compares the prior run against the current run and classifies every
// record as new / changed / resolved, and surfaces drift events for negative
// posture changes. It sets LifecycleState on current records to new/changed and
// on resolved records to resolved, UNLESS the record already carries a
// governance disposition (accepted/sanctioned/decommissioned), which is sticky.
func Diff(prior, current []*ShadowApp) DiffResult {
	priorByID := make(map[string]*ShadowApp, len(prior))
	for _, p := range prior {
		priorByID[identity(p)] = p
	}
	currentByID := make(map[string]bool, len(current))

	var res DiffResult
	for _, c := range current {
		id := identity(c)
		currentByID[id] = true
		p, existed := priorByID[id]
		if !existed {
			setState(c, LifecycleNew)
			res.New = append(res.New, c)
			continue
		}
		if changed, drift := compare(p, c); changed {
			setState(c, LifecycleChanged)
			res.Changed = append(res.Changed, c)
			res.Drift = append(res.Drift, drift...)
		}
	}

	for _, p := range prior {
		if !currentByID[identity(p)] {
			setState(p, LifecycleResolved)
			res.Resolved = append(res.Resolved, p)
		}
	}
	return res
}

// setState applies a diff outcome unless a sticky governance disposition is set.
func setState(app *ShadowApp, state string) {
	if isDisposition(app.LifecycleState) {
		return
	}
	app.LifecycleState = state
}

// compare reports whether posture changed between two observations and returns
// any drift events for negative changes.
func compare(prior, cur *ShadowApp) (bool, []DriftEvent) {
	var drift []DriftEvent
	changed := false
	id := identity(cur)

	if prior.AuthPosture != cur.AuthPosture {
		changed = true
		if authRank(cur.AuthPosture) > authRank(prior.AuthPosture) {
			drift = append(drift, DriftEvent{
				Identity: id, Kind: DriftAuthWeakened, App: cur,
				Detail: prior.AuthPosture + " -> " + cur.AuthPosture,
			})
		}
	}
	if prior.Reachability != ReachReachable && cur.Reachability == ReachReachable {
		changed = true
		drift = append(drift, DriftEvent{
			Identity: id, Kind: DriftNewExposure, App: cur,
			Detail: "became publicly reachable",
		})
	}
	if len(cur.EmbeddedCredentials) > len(prior.EmbeddedCredentials) {
		changed = true
		drift = append(drift, DriftEvent{
			Identity: id, Kind: DriftNewCredential, App: cur,
			Detail: "new embedded credential fingerprint",
		})
	}
	if !prior.TouchesCorporateSystem() && cur.TouchesCorporateSystem() {
		changed = true
		drift = append(drift, DriftEvent{
			Identity: id, Kind: DriftNewCorpSystem, App: cur,
			Detail: "newly connected to a corporate system",
		})
	}
	if prior.SensitiveSurface != cur.SensitiveSurface {
		changed = true
	}
	// Risk escalation into high/critical.
	if tierRank(cur.RiskTier) > tierRank(prior.RiskTier) &&
		(cur.RiskTier == RiskHigh || cur.RiskTier == RiskCritical) {
		changed = true
		drift = append(drift, DriftEvent{
			Identity: id, Kind: DriftRiskEscalated, App: cur,
			Detail: prior.RiskTier + " -> " + cur.RiskTier,
		})
	}
	if len(cur.ConnectedSystems) != len(prior.ConnectedSystems) {
		changed = true
	}
	return changed, drift
}

func tierRank(t string) int {
	switch t {
	case RiskCritical:
		return 4
	case RiskHigh:
		return 3
	case RiskMedium:
		return 2
	case RiskLow:
		return 1
	}
	return 0
}
